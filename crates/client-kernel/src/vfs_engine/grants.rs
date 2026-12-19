use super::*;
use crate::{INIT, Kernel};
use abi::contract::mount_flags;
use abi::{Call, Errno, FdRef};
use futures_util::lock::Mutex;
use serde_json::json;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use vfs::memfs::MemFs;
use vfs::{
    Cred, FileType, FsId, Identity, MountBacking, MountFlags, MountId, MountNamespace, StartAnchor,
    Vfs,
};

#[wasm_bindgen]
impl Kernel {
    /// Reconcile a session's mount namespace against ALL currently active `homed` mounts and
    /// `ext_state` hierarchy overlays (`R3-H7` + `R4-M13`), propagating any mount/reconcile error
    /// and returning `Errno::EAGAIN` if `mount_gen` fails to converge after 4 passes.
    pub(super) async fn sync_active_homed_and_ext_mounts_on(
        &self,
        sess_ns: &Rc<RefCell<MountNamespace>>,
        session_id: Option<&str>,
    ) -> Result<(), Errno> {
        let (vfs, homed_state, ext_state) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.homed_state),
                Rc::clone(&rt.ext_state),
            )
        };
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let mut converged = false;
        for _ in 0..4 {
            let gen_before = (homed_state.borrow().mount_gen, ext_state.borrow().mount_gen);

            // 1. Reconcile active homed mounts onto `sess_ns`.
            let homed_mounts: Vec<(String, String, MountFlags, u64, Rc<MountBacking>)> =
                homed_state
                    .borrow()
                    .active_mounts
                    .values()
                    .map(|m| {
                        (
                            m.mount_point.clone(),
                            m.source_label.clone(),
                            m.mflags,
                            m.locked_flags,
                            Rc::clone(&m.backing),
                        )
                    })
                    .collect();
            for (mp, src_label, mflags, locked_flags, backing) in homed_mounts {
                let already = sess_ns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing));
                if !already {
                    vfs.mount_on_namespace(
                        sess_ns,
                        &root_cred,
                        backing,
                        None,
                        &src_label,
                        &mp,
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await?;
                }
            }

            // 2. Reconcile active/unmerged ext overlays (`/etc`, `/usr`, `/opt`) onto `sess_ns`.
            for hierarchy in ["/etc", "/usr", "/opt"] {
                crate::ext_bridge::sync_hierarchy_overlay_to_namespace(
                    &vfs, &ext_state, sess_ns, hierarchy,
                )
                .await
                .map_err(|e| e.errno)?;
            }

            if let Some(sid) = session_id {
                let updated_baseline: BTreeSet<MountId> =
                    sess_ns.borrow().mounts().keys().copied().collect();
                if let Some(sess) = self.vfs_rt.borrow_mut().sessions.get_mut(sid) {
                    let user_ids: BTreeSet<MountId> =
                        sess.user_mounts.values().map(|u| u.mount_id).collect();
                    sess.baseline_mounts = updated_baseline
                        .into_iter()
                        .filter(|id| !user_ids.contains(id))
                        .collect();
                }
            }

            let gen_after = (homed_state.borrow().mount_gen, ext_state.borrow().mount_gen);
            if gen_after == gen_before {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(Errno::EAGAIN);
        }
        Ok(())
    }

    pub(crate) async fn session_begin_core(
        &self,
        session_id: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<(u64, u64), Errno> {
        if session_id.trim().is_empty() {
            return Err(Errno::EINVAL);
        }
        // `R3-M17`: Serialize concurrent `session_begin_core` calls for the same `session_id`
        // across all async setup steps so a second caller can never clobber an existing entry.
        struct SessionBeginLockCleanup<'a> {
            vfs_rt: &'a RefCell<VfsRuntime>,
            session_id: String,
            lock: Rc<Mutex<()>>,
        }
        impl Drop for SessionBeginLockCleanup<'_> {
            fn drop(&mut self) {
                if let Ok(mut rt) = self.vfs_rt.try_borrow_mut()
                    && rt
                        .session_begin_locks
                        .get(&self.session_id)
                        .is_some_and(|entry| {
                            Rc::ptr_eq(entry, &self.lock) && Rc::strong_count(entry) == 2
                        })
                {
                    rt.session_begin_locks.remove(&self.session_id);
                }
            }
        }
        let begin_lock = {
            let mut rt = self.vfs_rt.borrow_mut();
            Rc::clone(
                rt.session_begin_locks
                    .entry(session_id.clone())
                    .or_insert_with(|| Rc::new(Mutex::new(()))),
            )
        };
        let begin_cleanup = SessionBeginLockCleanup {
            vfs_rt: &self.vfs_rt,
            session_id: session_id.clone(),
            lock: begin_lock,
        };
        let _begin_guard = begin_cleanup.lock.lock().await;

        let existing_ns = {
            let mut rt = self.vfs_rt.borrow_mut();
            let prev_active = rt.active_session_id.clone();
            let ns_opt = if let Some(existing) = rt.sessions.get_mut(&session_id) {
                if existing.uid != uid {
                    return Err(Errno::EACCES);
                }
                let prev_gid = existing.gid;
                let prev_groups = existing.groups.clone();
                existing.gid = gid;
                existing.groups = groups.iter().copied().collect();
                existing.groups.insert(gid);
                Some((
                    existing.mnt_ns.borrow().id().0,
                    existing.generation,
                    Rc::clone(&existing.mnt_ns),
                    prev_gid,
                    prev_groups,
                    prev_active,
                ))
            } else {
                None
            };
            if ns_opt.is_some() {
                rt.active_session_id = Some(session_id.clone());
            }
            ns_opt
        };
        if let Some((ns_id, generation, existing_mnt_ns, prev_gid, prev_groups, prev_active)) =
            existing_ns
        {
            let vfs = self.vfs_rt.borrow().vfs.clone();
            Self::ensure_user_runtime_dir(&vfs, uid, gid).await;
            let _ = self.ensure_cloud_fs_mounted_on(&existing_mnt_ns).await;
            if let Err(err) = Box::pin(
                self.sync_active_homed_and_ext_mounts_on(&existing_mnt_ns, Some(&session_id)),
            )
            .await
            {
                // `R5-M17`: Restore prior credentials and `active_session_id` on failed resume.
                let mut rt = self.vfs_rt.borrow_mut();
                if let Some(existing) = rt.sessions.get_mut(&session_id) {
                    existing.gid = prev_gid;
                    existing.groups = prev_groups;
                }
                if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                    rt.active_session_id = prev_active
                        .filter(|prev| prev == &session_id || rt.sessions.contains_key(prev));
                }
                return Err(err);
            }
            return Ok((ns_id, generation));
        }

        let (vfs, tmp_ids) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let ids = [rt.alloc_tmp_id(), rt.alloc_tmp_id(), rt.alloc_tmp_id()];
            (rt.vfs.clone(), ids)
        };
        Self::ensure_user_runtime_dir(&vfs, uid, gid).await;
        let sys_ns = vfs.system_namespace();
        let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
        // `R6-H3`: Register `sess_ns` immediately in `pending_session_nss` with an RAII guard so
        // `collect_extra_namespaces()` (and failed `activate_homed_user_dynamic` rollback) sweeps
        // it during every async mount/unmount below until `rt.sessions.insert` or error unwind!
        let mut pending_ns_guard = PendingSessionNsGuard::register(&self.vfs_rt, &sess_ns);
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let inherited_shared: Vec<String> = self
            .vfs_rt
            .borrow()
            .shared_user_mounts
            .keys()
            .cloned()
            .collect();
        for shared_target in &inherited_shared {
            let _ = vfs
                .unmount_on_namespace(&sess_ns, &root_cred, shared_target)
                .await;
        }

        for (tmp_id, target, mode) in [
            (tmp_ids[0], "/mnt/local", 0o700u16),
            (tmp_ids[1], "/mnt/shared", 0o755u16),
            (tmp_ids[2], "/opt/private", 0o700u16),
        ] {
            // Replace the inherited system tmpfs carrier in this session's mount namespace
            // instead of stacking a duplicate mount entry at the same path.
            let _ = vfs.unmount_on_namespace(&sess_ns, &root_cred, target).await;
            let fs = Rc::new(MemFs::new(
                FsId(format!("tmpfs:sess:{session_id}:{tmp_id}")),
                tmp_id,
                uid,
                gid,
                mode,
                Box::new(js_now_timespec),
            ));
            let backing = Rc::new(MountBacking::new(fs, vfs::FsType::TmpFs));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                backing,
                None,
                "tmpfs",
                target,
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        }

        let _ = self.ensure_cloud_fs_mounted_on(&sess_ns).await;
        self.ensure_shared_allow_other_mounts_on(&sess_ns).await;

        let ns_id = sess_ns.borrow().id().0;
        let baseline_mounts = sess_ns.borrow().mounts().keys().copied().collect();
        let mut group_set: BTreeSet<u32> = groups.into_iter().collect();
        group_set.insert(gid);
        if self.vfs_rt.borrow().guest_page.is_some() {
            self.session_end_core(String::new()).await;
        }
        let (raced_existing, prev_active_session_id) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let prev_active = rt.active_session_id.clone();
            if let Some(existing) = rt.sessions.get_mut(&session_id) {
                if existing.uid != uid {
                    return Err(Errno::EACCES);
                }
                let prev_gid = existing.gid;
                let prev_groups = existing.groups.clone();
                existing.gid = gid;
                existing.groups = group_set;
                let out = (
                    existing.mnt_ns.borrow().id().0,
                    existing.generation,
                    Rc::clone(&existing.mnt_ns),
                    prev_gid,
                    prev_groups,
                );
                rt.active_session_id = Some(session_id.clone());
                if let Some(tok) = pending_ns_guard.take_token() {
                    rt.pending_session_nss.remove(&tok);
                }
                (Some(out), prev_active)
            } else {
                rt.active_session_id = Some(session_id.clone());
                rt.sessions.insert(
                    session_id.clone(),
                    SessionVfs {
                        epoch: Rc::new(()),
                        page_proxy: None,
                        gui_session_helper: None,
                        session_id: session_id.clone(),
                        uid,
                        gid,
                        groups: group_set,
                        mnt_ns: Rc::clone(&sess_ns),
                        baseline_mounts,
                        generation: 1,
                        user_mounts: BTreeMap::new(),
                        pending_mounts: HashSet::new(),
                        page_fds: HashMap::new(),
                        delegated_uploads: HashMap::new(),
                        next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
                        next_page_fd: CLIENT_PAGE_FD_BASE,
                    },
                );
                if let Some(tok) = pending_ns_guard.take_token() {
                    rt.pending_session_nss.remove(&tok);
                }
                (None, prev_active)
            }
        };
        if let Some((ex_ns_id, ex_gen, ex_mnt_ns, prev_gid, prev_groups)) = raced_existing {
            if let Err(err) =
                Box::pin(self.sync_active_homed_and_ext_mounts_on(&ex_mnt_ns, Some(&session_id)))
                    .await
            {
                let mut rt = self.vfs_rt.borrow_mut();
                if let Some(existing) = rt.sessions.get_mut(&session_id) {
                    existing.gid = prev_gid;
                    existing.groups = prev_groups;
                }
                if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                    rt.active_session_id = prev_active_session_id
                        .filter(|prev| prev == &session_id || rt.sessions.contains_key(prev));
                }
                return Err(err);
            }
            return Ok((ex_ns_id, ex_gen));
        }
        // Re-check in case `cloud_sign_in`, `HOMED_IOC_ACTIVATE`, or `EXT_IOC_*` completed
        // while awaiting setup above (`R3-H7` + `R4-M13` + `R5-M17`). Roll back the new session
        // entry AND restore the predecessor `active_session_id` if mount reconciliation fails!
        let _ = self.ensure_cloud_fs_mounted_on(&sess_ns).await;
        if let Err(err) =
            Box::pin(self.sync_active_homed_and_ext_mounts_on(&sess_ns, Some(&session_id))).await
        {
            self.session_end_core(session_id).await;
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.active_session_id.is_none()
                && let Some(prev) = prev_active_session_id
                && rt.sessions.contains_key(&prev)
            {
                rt.active_session_id = Some(prev);
            }
            return Err(err);
        }
        emit_mounts_changed(&session_id, 1);
        Ok((ns_id, 1u64))
    }

    pub(crate) async fn session_end_core(&self, session_id: String) {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let removed = {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                rt.active_session_id = None;
            }
            let streams: Vec<_> = rt
                .read_streams
                .extract_if(|_, entry| entry.session_id == session_id)
                .map(|(_, e)| e.file)
                .collect();
            rt.exec_tickets
                .retain(|_, ticket| ticket.session_id.as_deref() != Some(&session_id));
            let removed = if session_id.is_empty() {
                rt.guest_page.take()
            } else {
                rt.sessions.remove(&session_id)
            };
            let pending_teardown_guard = removed.as_ref().map(|sess| {
                PendingSessionNsGuard::register_locked(&self.vfs_rt, &mut rt, &sess.mnt_ns)
            });
            (removed, streams, pending_teardown_guard)
        };
        let _pending_teardown_guard = removed.2;
        for file in removed.1 {
            let _ = file.close().await;
        }
        let Some(mut sess) = removed.0 else {
            return;
        };
        if let Some(pid) = sess.page_proxy {
            let _ = self.exit(pid, 0, None, "mount-page").await;
            let _ =
                self.state
                    .borrow_mut()
                    .table
                    .reap_init_child("mount-page", &sess.identity(), pid);
        }
        if let Some(pid) = sess.gui_session_helper {
            let _ = self.exit(pid, 0, None, "gui-session-helper").await;
            let _ = self.state.borrow_mut().table.reap_init_child(
                "gui-session-helper",
                &sess.identity(),
                pid,
            );
        }
        for (_, (remote, _pin)) in sess.delegated_uploads.drain() {
            let _ = remote.close(false).await;
        }
        for (_, fd_entry) in sess.page_fds.drain() {
            if fd_entry.expected_size.is_some() || fd_entry.digest.is_some() || fd_entry.append {
                let _ = Self::discard_created_file(&fd_entry).await;
            }
            let _ = fd_entry.file.close().await;
        }
        let detached_ids: Vec<MountId> = sess.user_mounts.values().map(|u| u.mount_id).collect();
        for (_, um) in sess.user_mounts {
            let _ = sess.mnt_ns.borrow_mut().detach_subtree(um.mount_id);
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            for mid in detached_ids {
                rt.evict_mount_execs(mid);
            }
        }
        drain_releases(&vfs);
        emit_mounts_changed(&session_id, 0);
    }

    /// Derive or resume a private `MountNamespace` for login session `session_id`.
    pub async fn session_begin(
        &self,
        session_id: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<JsValue, JsValue> {
        let (ns_id, generation) = self
            .session_begin_core(session_id, uid, gid, groups)
            .await
            .map_err(|e| match e {
                Errno::EINVAL => vfs_js_err(Errno::EINVAL, "session_id is required"),
                Errno::EACCES => vfs_js_err(
                    Errno::EACCES,
                    "session_id is already bound to a different uid",
                ),
                other => map_errno(other),
            })?;
        json_to_js(&json!({ "nsId": ns_id, "generation": generation }))
    }

    pub fn set_active_session(&self, session_id: Option<String>) {
        self.vfs_rt.borrow_mut().active_session_id = session_id.filter(|s| !s.is_empty());
    }

    /// Tear down login session `session_id` and detach all its user mounts cleanly.
    pub async fn session_end(&self, session_id: String) -> Result<(), JsValue> {
        self.session_end_core(session_id).await;
        Ok(())
    }

    // =========================================================================
    // 2. Process Lifecycle & Service MountNamespaceGrant Instantiation
    // =========================================================================

    pub async fn proc_spawn_init(&self, opts_json: String) -> Result<JsValue, JsValue> {
        let opts: ProcSpawnInitOpts = serde_json::from_str(&opts_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;

        if opts.service_grant.is_some() && opts.parent_pid.is_some() {
            return Err(map_errno(Errno::EPERM));
        }
        let mut groups_set: BTreeSet<u32> = opts.groups.iter().copied().collect();
        groups_set.insert(opts.gid);
        let cred = Cred {
            identity: Identity {
                id: opts.uid,
                group: opts.gid,
                groups: groups_set,
            },
            umask: opts.umask & 0o777,
            token: opts.token.clone(),
        };

        // If `parentPid` is given without a service grant, fork from `parentPid` with `cloneFlags`
        // and update credentials/umask!
        if let Some(parent_pid) = opts.parent_pid
            && opts.service_grant.is_none()
        {
            let (vfs, cloud_mount, parent_sess) = {
                let mut rt = self.vfs_rt.borrow_mut();
                let psess = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|m| m.session_id.clone());
                rt.proc_meta.insert(
                    opts.pid,
                    ProcessVfsMeta::with_cred(
                        opts.session_id.clone().or(psess.clone()),
                        opts.cloud_access,
                        cred.clone(),
                    ),
                );
                rt.apply_device_grant(opts.pid, parent_pid, &[]);
                let generation = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|m| m.login_generation);
                if let Some(child) = rt.proc_meta.get_mut(&opts.pid) {
                    child.login_generation = generation;
                }
                (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), psess)
            };
            let _ = parent_sess;
            let _ = self
                .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                .await;
            cloud_mount.set_cloud_access(opts.pid, opts.cloud_access);
            if let Err(err) = vfs.fork_process(parent_pid, opts.pid, opts.clone_flags) {
                cloud_mount.set_cloud_access(opts.pid, true);
                return Err(map_errno(err));
            }
            vfs.set_cred(opts.pid, cred).map_err(map_errno)?;
            vfs.set_umask(opts.pid, opts.umask).map_err(map_errno)?;
            if let Some(cwd) = &opts.cwd
                && !cwd.is_empty()
            {
                self.with_proc_scope_retry(opts.pid, || vfs.chdir(opts.pid, cwd))
                    .await
                    .map_err(map_errno)?;
            }
            let ns_id = vfs
                .process_namespace(opts.pid)
                .map_err(map_errno)?
                .borrow()
                .id()
                .0;
            return json_to_js(&json!({ "pid": opts.pid, "nsId": ns_id }));
        }

        let (vfs, cloud_mount, base_ns, resolved_sess) = {
            let rt = self.vfs_rt.borrow();
            let vfs = rt.vfs.clone();
            let rc = Rc::clone(&rt.cloud_mount);
            if let Some(grant) = &opts.service_grant {
                let (ns, sid) = resolve_service_namespace_locked(
                    &vfs,
                    &rt.sessions,
                    grant,
                    opts.uid,
                    opts.parent_pid,
                    opts.session_id.as_deref(),
                )
                .map_err(|e| vfs_js_err(e.errno, e.to_string()))?;
                (vfs, rc, ns, sid)
            } else if let Some(sid) = &opts.session_id {
                let sess = rt
                    .sessions
                    .get(sid)
                    .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no such login session"))?;
                (vfs, rc, Rc::clone(&sess.mnt_ns), Some(sid.clone()))
            } else {
                (vfs.clone(), rc, vfs.system_namespace(), None)
            }
        };

        let _ = self
            .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
            .await;
        cloud_mount.set_cloud_access(opts.pid, opts.cloud_access);
        if let Err(err) = vfs.spawn_process(
            opts.pid,
            opts.ppid,
            cred.clone(),
            Some(Rc::clone(&base_ns)),
            None,
            None,
        ) {
            cloud_mount.set_cloud_access(opts.pid, true);
            return Err(map_errno(err));
        }

        if let Some(grant) = &opts.service_grant
            && !grant.bind_mounts.is_empty()
        {
            let mut bind_cred = cred.clone();
            if opts.uid == 0 {
                bind_cred = Cred::root();
            }
            let _ = vfs.set_cred(opts.pid, bind_cred);
            for bm in &grant.bind_mounts {
                let src_res = self
                    .with_proc_scope(opts.pid, apply_service_bind(&vfs, &base_ns, &cred, bm))
                    .await;
                if let Err(err) = src_res {
                    let _ = self
                        .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                        .await;
                    cloud_mount.set_cloud_access(opts.pid, true);
                    return Err(map_errno(err));
                }
            }
            let _ = vfs.set_cred(opts.pid, cred.clone());
        }

        if let Some(cwd) = &opts.cwd
            && !cwd.is_empty()
            && cwd != "/"
            && let Err(err) = self
                .with_proc_scope_retry(opts.pid, || vfs.chdir(opts.pid, cwd))
                .await
        {
            let _ = self
                .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                .await;
            cloud_mount.set_cloud_access(opts.pid, true);
            return Err(map_errno(err));
        }

        let live_cred = self
            .state
            .borrow()
            .table
            .proc(opts.pid)
            .map(|p| Cred {
                identity: p.cred.identity.clone(),
                umask: opts.umask,
                token: p.cred.remote.as_ref().map(|r| r.token.clone()),
            })
            .unwrap_or(cred);
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let mut meta = ProcessVfsMeta::with_cred(resolved_sess, opts.cloud_access, live_cred);
            let state = self.state.borrow();
            if meta.login_session.as_deref() == Some(&state.login_session.id) {
                meta.login_generation = Some(state.login_session.generation());
            }
            if opts.pid == INIT {
                meta.supervisor = true;
            }
            rt.proc_meta.insert(opts.pid, meta);
            rt.apply_device_grant(
                opts.pid,
                opts.parent_pid.unwrap_or(opts.ppid),
                opts.service_grant.as_ref().map_or(&[][..], |g| &g.devices),
            );
        }
        let ns_id = base_ns.borrow().id().0;
        json_to_js(&json!({ "pid": opts.pid, "nsId": ns_id }))
    }

    pub(crate) fn proc_authorize_service_grant_inner(
        &self,
        pid: u32,
        allow_rebind_init: bool,
    ) -> Result<(), Errno> {
        let rt = self.vfs_rt.borrow();
        let parent = rt.proc_meta.get(&pid).ok_or(Errno::EPERM)?;
        if !parent.supervisor {
            return Err(Errno::EPERM);
        }
        if parent
            .login_session
            .as_ref()
            .is_some_and(|s| !rt.sessions.contains_key(s))
        {
            // LIVE E2E #4 + `R6-M17`: A persistent `user-session@UID` (`init --user`) keeps its
            // prior `login_session` across `session_end(old_sid)` until `proc_apply_service_grant`
            // rebinds it on a `"session"` grant. Authorize stale `init --user` ONLY when
            // `allow_rebind_init` is true (pre-fork check / `"session"` grant pre-rebind);
            // non-`"session"` grants (`""`, `"isolated"`) and post-rebind checks MUST reject stale
            // `login_session` with `EPERM`!
            let can_rebind_init = allow_rebind_init
                && parent.unit_image == Some("init")
                && self.is_proc_live(pid)
                && self.kernel_peer_cred(pid).is_ok_and(|peer| {
                    let state = self.state.borrow();
                    state.login_session.uid == peer.uid && state.login_session.shutdown.is_none()
                });
            if !can_rebind_init {
                return Err(Errno::EPERM);
            }
        }
        let ctx = rt.vfs.process_fs_context(pid)?;
        let ns = rt.vfs.process_namespace(pid)?;
        if !ctx.borrow().root.same_anchor(&ns.borrow().root_anchor()) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    pub(crate) fn proc_authorize_service_grant_core(&self, pid: u32) -> Result<(), Errno> {
        self.proc_authorize_service_grant_inner(pid, true)
    }

    pub fn proc_authorize_service_grant(&self, pid: u32) -> Result<(), JsValue> {
        self.proc_authorize_service_grant_core(pid)
            .map_err(map_errno)
    }

    pub(crate) async fn proc_apply_service_grant_core(
        &self,
        pid: u32,
        parent_pid: u32,
        grant: ServiceGrantSpec,
    ) -> Result<u64, abi::Error> {
        if grant.mount_namespace == "session" && self.is_service_image(parent_pid, "init") {
            let peer = self
                .kernel_peer_cred(parent_pid)
                .map_err(abi::Error::from)?;
            let session = {
                let state = self.state.borrow();
                (state.login_session.uid == peer.uid && state.login_session.shutdown.is_none())
                    .then(|| state.login_session.id.clone())
            };
            if let Some(sid) = session {
                if !self.vfs_rt.borrow().sessions.contains_key(&sid) {
                    let groups = self
                        .vfs_rt
                        .borrow()
                        .vfs
                        .process_cred(parent_pid)
                        .map_err(abi::Error::from)?
                        .identity
                        .groups;
                    self.session_begin_core(
                        sid.clone(),
                        peer.uid,
                        peer.gid,
                        groups.into_iter().collect(),
                    )
                    .await
                    .map_err(abi::Error::from)?;
                }
                let mut rt = self.vfs_rt.borrow_mut();
                rt.vfs
                    .check_service_child(parent_pid, pid)
                    .map_err(abi::Error::from)?;
                let previous = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|p| p.login_session.clone());
                let generation = self.state.borrow().login_session.generation();
                let child = rt
                    .proc_meta
                    .get_mut(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
                if child.login_session != previous {
                    return Err(abi::Error::from(Errno::EPERM));
                }
                child.login_session = Some(sid.clone());
                child.login_generation = Some(generation);
                rt.proc_meta
                    .get_mut(&parent_pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                    .login_session = Some(sid);
            }
        }
        let (vfs, cred, base_ns, resolved_sess, parent_uid, mut pending_ns_guard) = {
            // `R6-M17`: Enforce `allow_rebind_init = false` strictly AFTER the `"session"`-only
            // rebind block above so non-`"session"` grants (`""` or `"isolated"`) from a stale
            // `user-session@UID` (`init --user`) are ALWAYS rejected with `EPERM`!
            self.proc_authorize_service_grant_inner(parent_pid, false)
                .map_err(abi::Error::from)?;
            let mut rt = self.vfs_rt.borrow_mut();
            let (parent_uid, parent_unit_image, parent_login_session) = {
                let parent = rt
                    .proc_meta
                    .get(&parent_pid)
                    .ok_or_else(|| abi::Error::from(Errno::EPERM))?;
                (
                    parent.cred.identity.id,
                    parent.unit_image,
                    parent.login_session.clone(),
                )
            };
            if grant.export_impersonate && parent_pid != INIT && parent_unit_image != Some("init") {
                return Err(abi::Error::from(Errno::EPERM));
            }
            rt.vfs
                .check_service_child(parent_pid, pid)
                .map_err(abi::Error::from)?;
            let child_cred = {
                let child = rt
                    .proc_meta
                    .get(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
                if parent_uid != 0
                    && (child.cred.identity.id != parent_uid
                        || child.login_session != parent_login_session
                        || grant.mount_namespace == "system"
                        || grant.user.is_some()
                        || grant.group.is_some())
                {
                    return Err(abi::Error::from(Errno::EPERM));
                }
                child.cred.clone()
            };
            for dev in &grant.devices {
                if dev.is_empty()
                    || dev == "."
                    || dev == ".."
                    || dev.contains('/')
                    || dev.contains('\0')
                {
                    return Err(abi::Error::because(
                        Errno::EINVAL,
                        "invalid device allowlist entry",
                    ));
                }
            }
            let (ns, session) = resolve_service_namespace_locked(
                &rt.vfs,
                &rt.sessions,
                &grant,
                child_cred.identity.id,
                Some(parent_pid),
                parent_login_session.as_deref(),
            )?;
            // `R6-H3`: Track unpublished cloned `base_ns` while `apply_service_bind` awaits.
            let pending_guard = if matches!(grant.mount_namespace.as_str(), "isolated" | "session")
            {
                Some(PendingSessionNsGuard::register_locked(
                    &self.vfs_rt,
                    &mut rt,
                    &ns,
                ))
            } else {
                None
            };
            (
                rt.vfs.clone(),
                child_cred,
                ns,
                session,
                parent_uid,
                pending_guard,
            )
        };
        for bind in &grant.bind_mounts {
            self.with_proc_scope(pid, apply_service_bind(&vfs, &base_ns, &cred, bind))
                .await
                .map_err(abi::Error::from)?;
        }
        // `R6-M17`: Re-authorize strictly WITHOUT `can_rebind_init` AND verify `resolved_sess`
        // is still active in `rt.sessions` and still matches `parent_pid`'s `login_session`!
        self.proc_authorize_service_grant_inner(parent_pid, false)
            .map_err(abi::Error::from)?;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(ref sid) = resolved_sess {
                let sess_still_valid = rt.sessions.get(sid).is_some_and(|s| {
                    grant.mount_namespace != "session" || s.uid == cred.identity.id
                });
                let parent_matches = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|p| p.login_session.as_deref())
                    == Some(sid.as_str());
                if !sess_still_valid || !parent_matches {
                    return Err(abi::Error::from(Errno::EPERM));
                }
            }
            let child = rt
                .proc_meta
                .get(&pid)
                .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
            if child.cred.identity.id != cred.identity.id
                || child.cred.identity.group != cred.identity.group
                || child.cred.identity.groups != cred.identity.groups
            {
                return Err(abi::Error::from(Errno::EPERM));
            }
            vfs.install_service_namespace(parent_pid, pid, Rc::clone(&base_ns))
                .map_err(abi::Error::from)?;
            if let Some(tok) = pending_ns_guard.as_mut().and_then(|g| g.take_token()) {
                rt.pending_session_nss.remove(&tok);
            }
            rt.proc_meta
                .get_mut(&pid)
                .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                .session_id = resolved_sess;
        }
        // Optional `grant.user` / `grant.group` credential drop: ONLY permitted when parent is
        // root (uid 0, e.g. PID 1 spawning `user-session@1000.service` or a group-restricted unit).
        // Drops child local cred to the resolved local user/group and clears ambient remote cred!
        if (grant.user.is_some() || grant.group.is_some()) && parent_uid == 0 {
            let (target_uid, mut target_gid, mut target_groups) =
                if let Some(ref target_user) = grant.user {
                    let acc = self
                        .with_page_scope(false, self.resolve_local_user_account(&vfs, target_user))
                        .await
                        .map_err(abi::Error::from)?;
                    (acc.uid, acc.gid, acc.groups)
                } else {
                    let id = &cred.identity;
                    (id.id, id.group, id.groups.iter().copied().collect())
                };
            if let Some(ref target_group) = grant.group {
                let resolved_gid = self
                    .with_page_scope(false, resolve_local_group_gid(&vfs, target_group))
                    .await
                    .map_err(abi::Error::from)?;
                target_gid = resolved_gid;
                if grant.user.is_none() {
                    target_groups = vec![resolved_gid];
                } else if !target_groups.contains(&resolved_gid) {
                    target_groups.push(resolved_gid);
                }
            }
            let mut gset: BTreeSet<u32> = target_groups.iter().copied().collect();
            gset.insert(target_gid);
            let target_id = Identity {
                id: target_uid,
                group: target_gid,
                groups: gset,
            };
            let revoked = {
                let mut st = self.state.borrow_mut();
                let host = st
                    .table
                    .proc(pid)
                    .map(|p| p.owner_host.clone())
                    .unwrap_or_else(|| "browser".into());
                let rev = st.table.set_cred(&host, pid, target_id.clone(), None)?;
                for tok in &rev {
                    st.stripped_control_tokens.remove(tok);
                }
                st.bump_proc_cred_gen(pid);
                rev
            };
            crate::revoke_remote_tokens_state(&self.state, revoked).await;
            let enable_cloud_root_access = {
                let mut st = self.state.borrow_mut();
                let ok = st.cloud_root_active
                    && target_uid != os_core::permissions::GUEST
                    && st.cloud_session.as_ref().is_some_and(|cs| {
                        !cs.revoked
                            && cs.scope.cloud_fs
                            && (target_uid == cs.local_uid || target_uid == 0)
                    });
                if ok {
                    let host = st
                        .table
                        .proc(pid)
                        .map(|p| p.owner_host.clone())
                        .unwrap_or_else(|| "browser".into());
                    let ep = st.account_epoch;
                    st.proc_account_epoch.insert(pid, ep);
                    st.table
                        .enable_cloud_root_service_access(&host, pid)
                        .is_ok()
                } else {
                    false
                }
            };
            let _ = self.proc_set_creds(
                pid,
                target_uid,
                target_gid,
                target_groups,
                None,
                enable_cloud_root_access,
            );
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            if parent_pid == INIT
                || rt
                    .proc_meta
                    .get(&parent_pid)
                    .is_some_and(|m| m.unit_image == Some("init"))
            {
                rt.proc_meta
                    .get_mut(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                    .pending_unit = Some(grant.export_impersonate);
            }
        }
        self.vfs_rt
            .borrow_mut()
            .apply_device_grant(pid, parent_pid, &grant.devices);
        // Enforce declared `cloud_scope` monotonically (attenuates cloud_access & revokes excess).
        if let Some(scope) = grant.cloud_scope {
            // R7-H14 / R7-H15 (#134): Reject malformed inactive `volume_ids` and enforce
            // `RemoteScope::preserves_volume_pin_for_control` against both per-process ceilings
            // and the active cloud session scope before narrowing `allowed_remote_scope`.
            crate::validate_remote_scope_well_formed(&scope)?;
            let revoked = {
                let mut st = self.state.borrow_mut();
                if let Some(eff_cap) = st.effective_proc_scope_cap(pid) {
                    let narrowed = kernel::proc_table::intersect_remote_scope(&eff_cap, &scope);
                    if !eff_cap.contains(&scope)
                        || !eff_cap.contains(&narrowed)
                        || !crate::intersection_preserves_volume_pin(&eff_cap, &scope, &narrowed)
                    {
                        return Err(abi::Error::from(Errno::EPERM));
                    }
                }
                if let Some(cs) = st.cloud_session.as_ref().filter(|cs| !cs.revoked) {
                    let narrowed = kernel::proc_table::intersect_remote_scope(&cs.scope, &scope);
                    if !crate::intersection_preserves_volume_pin(&cs.scope, &scope, &narrowed) {
                        return Err(abi::Error::from(Errno::EPERM));
                    }
                }
                let host = st
                    .table
                    .proc(pid)
                    .map(|p| p.owner_host.clone())
                    .unwrap_or_else(|| "browser".into());
                let rev = st.table.set_remote_scope_cap(&host, pid, scope)?;
                for tok in &rev {
                    st.stripped_control_tokens.remove(tok);
                }
                st.bump_proc_cred_gen(pid);
                rev
            };
            crate::revoke_remote_tokens_state(&self.state, revoked).await;
            self.sync_vfs_proc_creds(pid);
        }
        Ok(base_ns.borrow().id().0)
    }

    pub async fn proc_apply_service_grant(
        &self,
        pid: u32,
        parent_pid: u32,
        grant_json: String,
    ) -> Result<JsValue, JsValue> {
        let grant: ServiceGrantSpec = serde_json::from_str(&grant_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let ns_id = self
            .proc_apply_service_grant_core(pid, parent_pid, grant)
            .await
            .map_err(|e| vfs_js_err(e.errno, e.to_string()))?;
        json_to_js(&json!({ "pid": pid, "nsId": ns_id }))
    }

    pub fn proc_fork(
        &self,
        parent_pid: u32,
        child_pid: u32,
        clone_flags: u32,
    ) -> Result<JsValue, JsValue> {
        let (vfs, cloud_mount, parent_meta) = {
            let rt = self.vfs_rt.borrow();
            let meta = rt.proc_meta.get(&parent_pid).map(|m| ProcessVfsMeta {
                supervisor: false,
                pending_unit: None,
                unit_image: None,
                verified_builtin_app: None,
                verified_mounts_image: false,
                verified_settings_image: false,
                verified_preview_image: false,
                verified_present_image: false,
                login_session: m.login_session.clone(),
                login_generation: m.login_generation,
                gui_pick_fd: None,
                gui_reads: Default::default(),
                session_id: m.session_id.clone(),
                cloud_access: m.cloud_access,
                cred: m.cred.clone(),
                server_fds: m
                    .server_fds
                    .iter()
                    .filter(|(_, e)| !e.closing)
                    .map(|(&fd, e)| (fd, e.clone()))
                    .collect(),
                next_server_fd: m.next_server_fd,
                guest_dev_fds: HashMap::new(),
                next_guest_dev_fd: GUEST_DEV_FD_BASE,
                attenuated_kfds: m.attenuated_kfds.clone(),
                versioned_kfds: HashMap::new(),
                allowed_devices: m.allowed_devices.clone(),
            });
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), meta)
        };
        vfs.fork_process(parent_pid, child_pid, clone_flags)
            .map_err(map_errno)?;
        if let Some(meta) = parent_meta {
            let parent_usr_denied = cloud_mount.is_pid_cloud_denied(parent_pid);
            cloud_mount.set_cloud_access(child_pid, !parent_usr_denied);
            let mut rt = self.vfs_rt.borrow_mut();
            rt.proc_meta.insert(child_pid, meta);
            rt.apply_device_grant(child_pid, parent_pid, &[]);
        } else {
            cloud_mount.set_cloud_access(child_pid, true);
        }
        let ns_id = vfs
            .process_namespace(child_pid)
            .map_err(map_errno)?
            .borrow()
            .id()
            .0;
        json_to_js(&json!({ "pid": child_pid, "nsId": ns_id }))
    }

    pub async fn proc_exec_preserve(&self, pid: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, {
            let vfs = vfs.clone();
            async move { vfs.exec_preserve(pid).await }
        })
        .await
        .map_err(map_errno)?;
        let mut guest_sfds = Vec::new();
        if let Ok(fds) = vfs.process_fds(pid) {
            let table = fds.borrow();
            if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
                meta.attenuated_kfds
                    .retain(|&kfd, _| table.get(kfd).is_ok());
                meta.versioned_kfds.retain(|&kfd, _| table.get(kfd).is_ok());
                meta.gui_reads.clear();
                guest_sfds = meta
                    .guest_dev_fds
                    .drain()
                    .filter_map(|(_, g)| g.server_fd)
                    .collect();
                if meta
                    .gui_pick_fd
                    .is_some_and(|(fd, _, _)| table.get(fd).is_err())
                {
                    meta.gui_pick_fd = None;
                }
            }
        }
        for sfd in guest_sfds {
            let _ = self
                .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                .await;
        }
        self.close_server_descriptors(pid, true)
            .await
            .map_err(map_errno)
    }

    /// Strip `pid`'s remote cloud token & `proc_meta.cloud_access` in `Vfs` on `LoginAction::End`
    /// without revoking its local `/usr` system image exec grant so shutdown traps can still run
    /// local utilities while being completely blocked from remote cloud access or token minting.
    pub(crate) fn proc_revoke_remote_creds(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<(), JsValue> {
        let (vfs, old_umask) = {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.cloud_access = false;
            }
            let um = rt
                .vfs
                .process_fs_context(pid)
                .map(|c| c.borrow().umask)
                .unwrap_or(0o022);
            (rt.vfs.clone(), um)
        };
        let mut gset: BTreeSet<u32> = groups.into_iter().collect();
        gset.insert(gid);
        let cred = Cred {
            identity: Identity {
                id: uid,
                group: gid,
                groups: gset,
            },
            umask: old_umask,
            token: None,
        };
        vfs.set_cred(pid, cred.clone()).map_err(map_errno)?;
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.cred = cred;
        }
        Ok(())
    }

    pub fn proc_set_creds(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        token: Option<String>,
        cloud_access: bool,
    ) -> Result<(), JsValue> {
        let (vfs, old_umask) = {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.cloud_mount.set_cloud_access(pid, cloud_access);
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                if meta.cred.identity.id != uid {
                    meta.supervisor = false;
                    meta.unit_image = None;
                    meta.verified_builtin_app = None;
                    meta.verified_mounts_image = false;
                    meta.verified_settings_image = false;
                    meta.verified_preview_image = false;
                    meta.verified_present_image = false;
                }
                meta.cloud_access = cloud_access;
            }
            let um = rt
                .vfs
                .process_fs_context(pid)
                .map(|c| c.borrow().umask)
                .unwrap_or(0o022);
            (rt.vfs.clone(), um)
        };
        let mut gset: BTreeSet<u32> = groups.into_iter().collect();
        gset.insert(gid);
        let new_cred = Cred {
            identity: Identity {
                id: uid,
                group: gid,
                groups: gset,
            },
            umask: old_umask,
            token,
        };
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.cred = new_cred.clone();
        }
        vfs.set_cred(pid, new_cred).map_err(map_errno)
    }

    pub fn proc_set_umask(&self, pid: u32, umask: u16) -> Result<u16, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.set_umask(pid, umask).map_err(map_errno)
    }

    pub async fn proc_close_server_fds(&self, pid: u32) {
        self.close_process_server_fds(pid).await;
    }

    pub async fn proc_exit(&self, pid: u32) -> Result<(), JsValue> {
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
        let res = self
            .with_proc_scope(pid, async move { vfs.exit_process(pid).await })
            .await;
        // Ensure any `/api/overlay/detach` triggered by closing this process's `/dev/net/tun` fds
        // completes BEFORE the process's `ServiceAuth v2` credential is revoked on exit.
        self.flush_overlay_detaches().await;
        cloud_mount.set_cloud_access(pid, true);
        res.map_err(map_errno)
    }
}

pub(super) fn check_proc_device_allowlist(
    allowed: Option<&BTreeSet<String>>,
    pin_fstype: Option<vfs::FsType>,
    meta: &vfs::Metadata,
) -> vfs::Result<()> {
    let Some(allow) = allowed else {
        return Ok(());
    };
    if meta.is_dir() {
        return Ok(());
    }
    if pin_fstype == Some(vfs::FsType::DevPts) {
        if allow.contains("ptmx") || allow.contains("pts") || allow.contains("tty") {
            return Ok(());
        }
        return Err(Errno::EPERM);
    }
    let is_dev_node =
        matches!(meta.file_type, FileType::CharDevice) || pin_fstype == Some(vfs::FsType::DevTmpFs);
    if !is_dev_node {
        return Ok(());
    }
    if let Some(rdev) = meta.rdev.as_deref() {
        let name = rdev.split(':').next_back().unwrap_or(rdev);
        if allow.contains(name) || allow.contains(rdev) {
            return Ok(());
        }
        // Standard local device rdev prefixes (e.g. `dev:null`, `pty:ptmx`, `vblk:vd0`).
        if let Some((prefix, rest)) = rdev.split_once(':')
            && (allow.contains(rest)
                || (prefix == "remote" && allow.contains(rest))
                || (prefix == "pty" && allow.contains("ptmx")))
        {
            return Ok(());
        }
    }
    Err(Errno::EPERM)
}

pub(super) async fn resolve_local_group_gid(vfs: &Vfs, group_spec: &str) -> vfs::Result<u32> {
    let (file, entry) = vfs
        .open_file(
            crate::INIT,
            StartAnchor::Root,
            "/etc/group",
            abi::O_RDONLY,
            0,
        )
        .await?;
    let cap = usize::try_from(entry.metadata.size.min(4 * 1024 * 1024)).unwrap_or(0);
    let mut raw = vec![0u8; cap];
    let mut off = 0usize;
    while off < raw.len() {
        match file.read_at(&mut raw[off..], off as u64).await {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) => {
                let _ = file.close().await;
                return Err(e);
            }
        }
    }
    raw.truncate(off);
    let _ = file.close().await;
    let text = std::str::from_utf8(&raw).map_err(|_| Errno::EIO)?;
    let _ = kernel::accounts::parse_group(text).map_err(|_| Errno::EIO)?;
    let dyn_text = match vfs
        .open_file(
            crate::INIT,
            StartAnchor::Root,
            abi::homed::HOMED_USERDB_GROUP,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await
    {
        Ok((df, de)) => {
            let dcap = usize::try_from(de.metadata.size.min(1024 * 1024)).unwrap_or(0);
            let mut draw = vec![0u8; dcap];
            let mut doff = 0usize;
            while doff < draw.len() {
                match df.read_at(&mut draw[doff..], doff as u64).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => doff += n,
                }
            }
            draw.truncate(doff);
            let _ = df.close().await;
            String::from_utf8(draw).unwrap_or_default()
        }
        Err(_) => String::new(),
    };
    let merged = os_core::userdb::merge_group_entries(text, &dyn_text);
    if let Ok(num_gid) = group_spec.parse::<u32>() {
        merged
            .iter()
            .find(|g| g.gid == num_gid)
            .map(|g| g.gid)
            .ok_or(Errno::ENOENT)
    } else {
        merged
            .iter()
            .find(|g| g.name == group_spec)
            .map(|g| g.gid)
            .ok_or(Errno::ENOENT)
    }
}

pub(super) fn resolve_service_namespace_locked(
    vfs: &Vfs,
    sessions: &HashMap<String, SessionVfs>,
    grant: &ServiceGrantSpec,
    uid: u32,
    parent_pid: Option<u32>,
    session_id: Option<&str>,
) -> Result<(Rc<RefCell<MountNamespace>>, Option<String>), abi::Error> {
    match grant.mount_namespace.as_str() {
        "" | "system" => {
            if !grant.bind_mounts.is_empty() {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "bind_mounts require isolated or session mount_namespace",
                ));
            }
            if grant.mount_namespace.is_empty()
                && uid != 0
                && let Some(ppid) = parent_pid
            {
                return Ok((
                    vfs.process_namespace(ppid).map_err(abi::Error::from)?,
                    session_id.map(str::to_owned),
                ));
            }
            Ok((vfs.system_namespace(), None))
        }
        "isolated" => {
            let parent_ns = parent_pid
                .and_then(|pp| vfs.process_namespace(pp).ok())
                .unwrap_or_else(|| vfs.system_namespace());
            let (cloned, _) = vfs.clone_namespace(&parent_ns);
            Ok((cloned, None))
        }
        "session" => {
            if uid == 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "session mount_namespace is forbidden for root units",
                ));
            }
            let sid = session_id
                .ok_or_else(|| abi::Error::because(Errno::EPERM, "missing user session"))?;
            let sess = sessions
                .get(sid)
                .ok_or_else(|| abi::Error::because(Errno::EPERM, "missing user session"))?;
            if sess.uid != uid {
                return Err(abi::Error::because(Errno::EPERM, "session uid mismatch"));
            }
            let (cloned, _) = vfs.clone_namespace(&sess.mnt_ns);
            Ok((cloned, Some(sid.to_string())))
        }
        _ => Err(abi::Error::because(
            Errno::EINVAL,
            "unknown service mount_namespace grant",
        )),
    }
}

pub(super) async fn apply_service_bind(
    vfs: &Vfs,
    ns: &Rc<RefCell<MountNamespace>>,
    cred: &Cred,
    bm: &ServiceBindSpec,
) -> vfs::Result<()> {
    let ns_root = ns.borrow().root_anchor();
    let temp_ctx = vfs::FsContext {
        root: ns_root.clone(),
        cwd: ns_root,
        umask: cred.umask,
    };
    let empty_fds = vfs::FdTable::new();
    let bridge = vfs.proc_bridge().upgrade();
    let walked = vfs::walk::walk(
        cred,
        ns,
        &temp_ctx,
        &empty_fds,
        bridge.as_deref(),
        &StartAnchor::Root,
        &bm.source,
        vfs::WalkFlags::FOLLOW_LAST,
    )
    .await?;
    let vfs::WalkResult::Found {
        pin: src_pin,
        entry: src_entry,
        ..
    } = walked
    else {
        return Err(Errno::ENOENT);
    };
    let mut flags = src_pin.effective_flags();
    let mut locked = src_pin.locked_flags();
    if bm.read_only {
        flags.rdonly = true;
        locked |= mount_flags::MS_RDONLY;
    }
    let source_str = ns
        .borrow()
        .entry(src_pin.id())
        .map(|e| e.source.clone())
        .unwrap_or_else(|| "bind".to_string());
    let owner_uid = src_pin
        .owner_uid()
        .or_else(|| (cred.identity.id != 0).then_some(cred.identity.id));
    vfs.mount_on_namespace(
        ns,
        cred,
        Rc::clone(src_pin.backing()),
        Some((src_entry.handle, bm.source.clone())),
        &source_str,
        &bm.target,
        flags,
        locked,
        owner_uid,
    )
    .await
    .map(|_| ())
}
