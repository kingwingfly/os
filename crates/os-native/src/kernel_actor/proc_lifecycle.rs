use super::boot_policy::MergedHomedAccountFs;
use super::boot_policy::verified_gui_service;
use super::*;
use crate::accounts::VfsAccountFs;
use crate::kernel_rpc::{
    GuestFdEntry, GuestFdKind, LoadedImage, PreparedFork, PreparedSpawn, SpawnProcessReq,
};
use crate::signals::SignalControl;
use abi::contract::{mount_flags, unshare_flags};
use abi::{Call, Creds, Errno, Error, FdRef};
use os_core::permissions::Identity;
use os_kernel::proc_table::{LocalCred, ReexecSpec, SpawnSpec};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use vfs::unix_sock::{InFlightFd, SockId};
use vfs::{Cred, StartAnchor};

impl KernelActor {
    pub(super) async fn prepare_fork(
        &mut self,
        parent_pid: u32,
        parent_fds: BTreeMap<u32, GuestFdEntry>,
    ) -> Result<PreparedFork, Errno> {
        let child = self
            .proc_table
            .borrow_mut()
            .fork(HOST_LABEL, parent_pid, false, now_secs())
            .map_err(|e| e.errno)?;
        let child_pid = child.pid;
        if let Err(e) = self.vfs.fork_process(parent_pid, child_pid, 0) {
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                child_pid,
                1,
                Some(abi::SIGKILL),
                now_secs(),
            );
            let _ =
                self.proc_table
                    .borrow_mut()
                    .waitpid(HOST_LABEL, parent_pid, child_pid as i32, 1);
            return Err(e);
        }

        // Hold AF_UNIX sockets for the forked child; PipeHandle / PtyMasterHandle / PtySlaveHandle
        // maintain refcounts automatically via RAII Clone/Drop.
        let mut child_fds = BTreeMap::new();
        for (gfd, entry) in parent_fds {
            let new_kind = match entry.kind {
                GuestFdKind::UnixSock {
                    sock_id,
                    sock_type,
                    nonblock,
                } => {
                    if let Err(e) = self.socks.hold(child_pid, sock_id as SockId, 1) {
                        self.socks.release_process(child_pid);
                        let _ = self.vfs.exit_process(child_pid).await;
                        let _ = self.proc_table.borrow_mut().exit(
                            HOST_LABEL,
                            child_pid,
                            1,
                            Some(abi::SIGKILL),
                            now_secs(),
                        );
                        let _ = self.proc_table.borrow_mut().waitpid(
                            HOST_LABEL,
                            parent_pid,
                            child_pid as i32,
                            1,
                        );
                        return Err(e);
                    }
                    GuestFdKind::UnixSock {
                        sock_id,
                        sock_type,
                        nonblock,
                    }
                }
                other => other,
            };
            child_fds.insert(
                gfd,
                GuestFdEntry {
                    kind: new_kind,
                    cloexec: entry.cloexec,
                },
            );
        }

        let ctrl = SignalControl::new();
        self.bind_child_cgroup_ctrl(child_pid, &ctrl);
        self.sig_ctrls
            .borrow_mut()
            .insert(child_pid, Arc::clone(&ctrl));
        self.wake.notify();
        Ok((child_pid, ctrl, child_fds))
    }

    pub(super) async fn prepare_exec(
        &mut self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        // Validate multi-thread exec restriction BEFORE mutating any VFS/CLOEXEC state (`#6`).
        if self.proc_table.borrow().live_tids(pid).len() > 1 {
            return Err(Errno::EAGAIN);
        }
        let loaded = self.load_executable(pid, file, argv, env, search).await?;
        let cwd = self.vfs.getcwd(pid).await.ok();
        // Commit `proc_table.reexec` BEFORE closing CLOEXEC descriptors so any fallible error
        // leaves the running process completely untouched.
        let _ = self
            .proc_table
            .borrow_mut()
            .reexec(
                HOST_LABEL,
                pid,
                ReexecSpec {
                    path: loaded.resolved_path.clone(),
                    argv: loaded.argv.clone(),
                    env: loaded.env.clone(),
                    cwd,
                    runtime: Some(
                        if self.release.is_none() {
                            "resources-v1:wasmtime"
                        } else {
                            "wasmtime"
                        }
                        .to_string(),
                    ),
                    cloud_access: false,
                    new_remote: None,
                },
                now_secs(),
            )
            .map_err(|e| e.errno)?;
        let _ = self.vfs.exec_preserve(pid).await;
        // `exec` NEVER grants `export_impersonate`; only PID 1 pivoting into Stage 2 `/usr/bin/init`
        // acquires verified `init` status.
        self.exportd_pids.remove(&pid);
        self.init_pids.remove(&pid);
        self.kubelet_pids.remove(&pid);
        self.netd_pids.remove(&pid);
        self.verified_gui_images.remove(&pid);
        self.gui_unit_images.remove(&pid);
        if let Some(img) = verified_gui_service(
            &loaded.resolved_path,
            &loaded.raw_sha384,
            &self.trusted_gui_digests,
        ) {
            self.verified_gui_images.insert(pid, img);
        }
        if pid == 1
            && loaded.resolved_path == "/usr/bin/init"
            && self
                .init_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.init_pids.insert(1);
        }
        // Once PID 1 pivots into Stage 2 `/usr/bin/init`, ensure `/run/mount/host.sock` is bound.
        // `/run/kubelet/host.sock` is bound LAZILY only when verified `/usr/bin/kubelet` runs!
        if pid == 1 {
            self.mount_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        self.wake.notify();
        Ok(loaded)
    }

    pub(super) async fn prepare_spawn(
        &mut self,
        req: SpawnProcessReq,
    ) -> Result<PreparedSpawn, Errno> {
        let parent_pid = req.parent_pid;
        let parent_cred = self.vfs.process_cred(parent_pid)?;
        let parent_snap = self
            .proc_table
            .borrow()
            .proc_snapshot(parent_pid)
            .ok_or(Errno::ESRCH)?;

        // Resolve target credentials (honoring `ServiceGrant.user/group` for root or `host_uid` for host).
        let mut child_ident = parent_cred.identity.clone();
        if let Some(uid) = req.host_uid {
            let snap = VfsAccountFs::load(&self.vfs, &[])
                .await
                .map_err(|e| e.errno)?;
            if let Ok(pw) = self.accounts.resolve_uid(&snap, uid)
                && let Ok(id) = self.accounts.resolve_user(&snap, &pw.name)
            {
                child_ident = id;
            } else if let Some(active) = self.homed.registry.get_by_uid(uid) {
                let rec = active.record();
                let (gids, _) = self.resolve_homed_groups(&snap, active);
                child_ident = Identity {
                    id: rec.uid,
                    group: rec.gid,
                    groups: gids.into_iter().collect(),
                };
            } else {
                child_ident = Identity {
                    id: uid,
                    group: uid,
                    groups: BTreeSet::from([uid]),
                };
            }
        }
        let parent_is_init = parent_pid == 1 || self.init_pids.contains(&parent_pid);
        if let Some(ref grant) = req.service_grant {
            if grant.export_impersonate && !parent_is_init {
                return Err(Errno::EPERM);
            }
            if parent_cred.identity.id != 0
                && (!grant.devices.is_empty()
                    || grant.mount_namespace == "isolated"
                    || grant.user.is_some()
                    || grant.group.is_some())
            {
                return Err(Errno::EPERM);
            }
            if let Some(ref user_spec) = grant.user {
                if parent_cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let snap = VfsAccountFs::load(&self.vfs, &[])
                    .await
                    .map_err(|e| e.errno)?;
                if let Ok(uid_num) = user_spec.parse::<u32>() {
                    if let Ok(pw) = self.accounts.resolve_uid(&snap, uid_num) {
                        child_ident = self
                            .accounts
                            .resolve_user(&snap, &pw.name)
                            .map_err(|e| e.errno)?;
                    } else if let Some(active) = self.homed.registry.get_by_uid(uid_num) {
                        let rec = active.record();
                        let (gids, _) = self.resolve_homed_groups(&snap, active);
                        child_ident = Identity {
                            id: rec.uid,
                            group: rec.gid,
                            groups: gids.into_iter().collect(),
                        };
                    } else {
                        return Err(Errno::ENOENT);
                    }
                } else if let Ok(ident) = self.accounts.resolve_user(&snap, user_spec) {
                    child_ident = ident;
                } else if let Some(active) = self.homed.registry.get_by_name(user_spec) {
                    let rec = active.record();
                    let (gids, _) = self.resolve_homed_groups(&snap, active);
                    child_ident = Identity {
                        id: rec.uid,
                        group: rec.gid,
                        groups: gids.into_iter().collect(),
                    };
                } else {
                    return Err(Errno::ENOENT);
                }
            }
            if let Some(ref grp_spec) = grant.group {
                if parent_cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let snap = VfsAccountFs::load(&self.vfs, &[])
                    .await
                    .map_err(|e| e.errno)?;
                let groups = self.accounts.list_groups(&snap).map_err(|e| e.errno)?;
                let gid = if let Ok(gnum) = grp_spec.parse::<u32>() {
                    groups
                        .iter()
                        .find(|g| g.gid == gnum)
                        .map(|g| g.gid)
                        .or_else(|| {
                            self.homed
                                .registry
                                .list()
                                .into_iter()
                                .find(|a| a.record().gid == gnum)
                                .map(|a| a.record().gid)
                        })
                        .ok_or(Errno::ENOENT)?
                } else {
                    groups
                        .iter()
                        .find(|g| g.name == *grp_spec)
                        .map(|g| g.gid)
                        .or_else(|| {
                            self.homed
                                .registry
                                .get_by_name(grp_spec)
                                .map(|a| a.record().gid)
                        })
                        .ok_or(Errno::ENOENT)?
                };
                child_ident.group = gid;
                child_ident.groups.insert(gid);
            }
        }

        // Allocate PID in `LocalProcessTable`.
        let child_pid = if req.host_owned {
            let mut spec = SpawnSpec::new(
                req.argv[0].clone(),
                LocalCred::local_only(child_ident.clone(), req.umask),
                HOST_LABEL,
            );
            spec.argv = req.argv.clone();
            spec.env = req.env.clone();
            spec.cwd = req.cwd.clone();
            spec.cgroup = req.cgroup.clone();
            spec.runtime = Some(
                if self.release.is_none() {
                    "resources-v1:wasmtime"
                } else {
                    "wasmtime"
                }
                .to_string(),
            );
            spec.ppid = Some(1);
            spec.pgid = req.pgroup;
            let spawned = self
                .proc_table
                .borrow_mut()
                .spawn(spec, now_secs())
                .map_err(|e| e.errno)?;
            spawned.pid
        } else {
            let forked = self
                .proc_table
                .borrow_mut()
                .fork(HOST_LABEL, parent_pid, true, now_secs())
                .map_err(|e| e.errno)?;
            let pid = forked.pid;
            if let Some(ref cg) = req.cgroup {
                let attach_res = self.proc_table.borrow_mut().cgroup_attach_effects(
                    &parent_cred.identity,
                    pid,
                    cg,
                );
                match attach_res {
                    Ok(batch) => self.apply_cgroup_effects(batch),
                    Err(e) => {
                        let _ = self.proc_table.borrow_mut().exit(
                            HOST_LABEL,
                            pid,
                            1,
                            Some(abi::SIGKILL),
                            now_secs(),
                        );
                        let _ = self
                            .proc_table
                            .borrow_mut()
                            .waitpid(HOST_LABEL, parent_pid, pid as i32, 1);
                        return Err(e.errno);
                    }
                }
            }
            if child_ident.id != parent_cred.identity.id
                || child_ident.group != parent_cred.identity.group
            {
                let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                    HOST_LABEL,
                    pid,
                    child_ident.clone(),
                    None,
                );
            }
            pid
        };

        if let Some(pg) = req.pgroup {
            let target_pg = if pg == 0 { child_pid } else { pg };
            let _ = self.proc_table.borrow_mut().setpgid(
                HOST_LABEL,
                child_pid,
                child_pid as i32,
                target_pg as i32,
            );
        }
        if req.setsid {
            let _ = self.proc_table.borrow_mut().setsid(HOST_LABEL, child_pid);
        }

        // Set up VFS context for child (fork from parent, apply privileged ServiceGrant
        // mount isolation BEFORE dropping child credentials, then apply fd redirections & load).
        if let Err(e) = self.vfs.fork_process(parent_pid, child_pid, 0) {
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                child_pid,
                1,
                Some(abi::SIGKILL),
                now_secs(),
            );
            if req.host_owned {
                let _ = self.proc_table.borrow_mut().reap_init_child(
                    HOST_LABEL,
                    &Identity::root(),
                    child_pid,
                );
            } else {
                let _ = self.proc_table.borrow_mut().waitpid(
                    HOST_LABEL,
                    parent_pid,
                    child_pid as i32,
                    1,
                );
            }
            return Err(e);
        }

        // Helper macro-style closure for rolling back a partially created child on error.
        let mut spawn_err: Option<Errno> = None;

        // Apply `ServiceGrant` devices and isolated mount namespace + bind mounts while child
        // still inherits root (`parent_cred.identity.id == 0`) credentials!
        if let Some(ref grant) = req.service_grant {
            if !grant.devices.is_empty() {
                self.gui_reg.grant(child_pid, &grant.devices);
                self.tun_reg.grant(child_pid, &grant.devices);
            }
            if grant.mount_namespace == "isolated" {
                if let Err(e) = self.vfs.unshare(child_pid, unshare_flags::CLONE_NEWNS) {
                    spawn_err = Some(e);
                } else {
                    for bm in &grant.bind_mounts {
                        let mut mflags = mount_flags::MS_BIND;
                        if bm.read_only {
                            mflags |= mount_flags::MS_RDONLY;
                        }
                        if let Err(e) = self
                            .vfs
                            .mount(child_pid, &bm.source, &bm.target, None, mflags, None)
                            .await
                        {
                            spawn_err = Some(e);
                            break;
                        }
                    }
                }
            }
        }

        let child_vfs_cred = Cred {
            identity: child_ident.clone(),
            umask: req.umask & 0o777,
            token: None,
        };
        let _ = self.vfs.set_cred(child_pid, child_vfs_cred);

        // Apply `dup_kfds` (dup2), `clear_cloexec_kfds` (`dup2(fd, fd)`), and `close_kfds`
        // (overwritten kernel fds) before `exec_preserve` closes CLOEXEC kfds.
        let mut child_fds = req.fds;
        if spawn_err.is_none() {
            for (guest_fd, src_kfd, cloexec) in req.dup_kfds {
                if let Ok(new_kfd) = self.vfs.dup(child_pid, src_kfd, 0, cloexec)
                    && let Some(entry) = child_fds.get_mut(&guest_fd)
                    && let GuestFdKind::Kfd { ref mut kfd, .. } = entry.kind
                {
                    *kfd = new_kfd;
                }
            }
            for kfd in req.clear_cloexec_kfds {
                if let Ok(tbl) = self.vfs.process_fds(child_pid) {
                    let _ = tbl.borrow_mut().set_cloexec(kfd, false);
                }
            }
            for kfd in req.close_kfds {
                let _ = self.vfs.close(child_pid, kfd).await;
            }
            // Hold inherited AF_UNIX sockets; PipeHandle / PtyMasterHandle / PtySlaveHandle
            // are RAII-counted automatically.
            for entry in child_fds.values() {
                if let GuestFdKind::UnixSock { sock_id, .. } = entry.kind
                    && let Err(e) = self.socks.hold(child_pid, sock_id as SockId, 1)
                {
                    spawn_err = Some(e);
                    break;
                }
            }
        }

        if let Some(e) = spawn_err {
            self.gui_reg.process_exit(child_pid);
            self.tun_reg.process_exit(child_pid);
            self.socks.release_process(child_pid);
            let _ = self.vfs.exit_process(child_pid).await;
            let _ = self
                .proc_table
                .borrow_mut()
                .exit(HOST_LABEL, child_pid, 127, None, now_secs());
            if req.host_owned {
                let _ = self.proc_table.borrow_mut().reap_init_child(
                    HOST_LABEL,
                    &Identity::root(),
                    child_pid,
                );
            } else {
                let _ = self.proc_table.borrow_mut().waitpid(
                    HOST_LABEL,
                    parent_pid,
                    child_pid as i32,
                    1,
                );
            }
            return Err(e);
        }

        // Close CLOEXEC kernel fds on the child.
        let _ = self.vfs.exec_preserve(child_pid).await;

        if !req.cwd.is_empty() {
            let _ = self.vfs.chdir(child_pid, &req.cwd).await;
        }
        if let Some(tty) = req.ctty.or(parent_snap.tty) {
            let tty_fds: Vec<u32> = child_fds
                .iter()
                .filter_map(|(&fd, e)| matches!(e.kind, GuestFdKind::PtySlave { .. }).then_some(fd))
                .collect();
            let _ = self
                .proc_table
                .borrow_mut()
                .set_tty(HOST_LABEL, child_pid, tty, tty_fds);
        }

        // Resolve & load executable strictly inside the child's namespace & credentials!
        let search = !req.argv[0].contains('/');
        let loaded = match self
            .load_executable(
                child_pid,
                &req.argv[0],
                req.argv.clone(),
                req.env.clone(),
                search,
            )
            .await
        {
            Ok(img) => img,
            Err(e) => {
                // Clean up ALL child resources on failed spawn (including gui_reg, tun_reg & Host reaper).
                self.gui_reg.process_exit(child_pid);
                self.tun_reg.process_exit(child_pid);
                self.socks.release_process(child_pid);
                let _ = self.vfs.exit_process(child_pid).await;
                let _ =
                    self.proc_table
                        .borrow_mut()
                        .exit(HOST_LABEL, child_pid, 127, None, now_secs());
                if req.host_owned {
                    let _ = self.proc_table.borrow_mut().reap_init_child(
                        HOST_LABEL,
                        &Identity::root(),
                        child_pid,
                    );
                } else {
                    let _ = self.proc_table.borrow_mut().waitpid(
                        HOST_LABEL,
                        parent_pid,
                        child_pid as i32,
                        1,
                    );
                }
                return Err(e);
            }
        };

        let child_cwd = self.vfs.getcwd(child_pid).await.ok();
        let _ = self.proc_table.borrow_mut().reexec(
            HOST_LABEL,
            child_pid,
            ReexecSpec {
                path: loaded.resolved_path.clone(),
                argv: loaded.argv.clone(),
                env: loaded.env.clone(),
                cwd: child_cwd,
                runtime: Some(
                    if self.release.is_none() {
                        "resources-v1:wasmtime"
                    } else {
                        "wasmtime"
                    }
                    .to_string(),
                ),
                cloud_access: false,
                new_remote: None,
            },
            now_secs(),
        );

        let ctrl = SignalControl::new();
        self.bind_child_cgroup_ctrl(child_pid, &ctrl);
        self.sig_ctrls
            .borrow_mut()
            .insert(child_pid, Arc::clone(&ctrl));
        let wants_export_impersonate = req
            .service_grant
            .as_ref()
            .is_some_and(|g| g.export_impersonate);
        if parent_is_init
            && wants_export_impersonate
            && loaded.resolved_path == "/usr/bin/exportd"
            && self
                .exportd_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.exportd_pids.insert(child_pid);
        }
        if parent_is_init
            && loaded.resolved_path == "/usr/bin/init"
            && self
                .init_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.init_pids.insert(child_pid);
        }
        if parent_is_init
            && req.service_grant.is_some()
            && child_ident.id == 0
            && loaded.resolved_path == "/usr/bin/kubelet"
            && self
                .kubelet_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.kubelet_pids.insert(child_pid);
            self.kubelet_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        if parent_is_init
            && req.service_grant.is_some()
            && child_ident.id == 0
            && loaded.resolved_path == "/usr/bin/netd"
            && self
                .netd_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.netd_pids.insert(child_pid);
            self.netd_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        if let Some(img) = verified_gui_service(
            &loaded.resolved_path,
            &loaded.raw_sha384,
            &self.trusted_gui_digests,
        ) {
            self.verified_gui_images.insert(child_pid, img);
            if parent_is_init && matches!(img, "desktop-shell" | "greeter") {
                self.gui_unit_images.insert(child_pid, img);
            }
        }
        self.wake.notify();
        Ok((child_pid, ctrl, child_fds, loaded))
    }

    pub(super) async fn dispose_cancelled_spawn(&mut self, pid: u32, host_owned: bool) {
        self.handle_process_exit(pid, 137, Some(abi::SIGKILL)).await;
        if host_owned {
            let _ =
                self.proc_table
                    .borrow_mut()
                    .reap_init_child(HOST_LABEL, &Identity::root(), pid);
        }
    }

    pub(super) async fn handle_gui_local_greeter_status(
        &self,
        active_uid: u32,
    ) -> Result<crate::gui_host::NativeGreeterStatus, Errno> {
        let passwd_raw = crate::accounts::read_vfs_file_as_root(&self.vfs, "/etc/passwd").await?;
        let passwd_text = std::str::from_utf8(&passwd_raw).map_err(|_| Errno::EIO)?;
        let passwd_entries = os_kernel::accounts::parse_passwd(passwd_text).map_err(|e| e.errno)?;
        let shadow_entries =
            match crate::accounts::read_vfs_file_as_root(&self.vfs, "/etc/shadow").await {
                Ok(raw) => std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| os_kernel::accounts::parse_shadow(s).ok())
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
        let shadow_by_name: HashMap<String, &os_kernel::accounts::ShadowEntry> =
            shadow_entries.iter().map(|e| (e.name.clone(), e)).collect();

        let mut accounts = Vec::new();
        let mut seen_names = HashSet::new();
        let mut seen_uids = HashSet::new();
        for p in passwd_entries {
            let shell_blocked = p.shell.ends_with("/nologin") || p.shell.ends_with("/false");
            if (p.uid != 0 && p.uid < 1000) || shell_blocked {
                continue;
            }
            let shadow = shadow_by_name.get(&p.name).copied();
            if shadow.is_some_and(|s| s.locked) {
                continue;
            }
            let has_password = if p.uid == 0 {
                shadow.is_some_and(|s| !s.password_hash.is_empty())
            } else {
                true
            };
            seen_names.insert(p.name.clone());
            seen_uids.insert(p.uid);
            accounts.push(crate::gui_host::NativeLocalAccountSummary {
                username: p.name,
                uid: p.uid,
                gid: p.gid,
                home: p.home,
                has_password,
                is_homed: false,
                active: true,
            });
        }

        for hu in self.homed.list_all_users(&self.vfs).await {
            if seen_names.contains(&hu.user_name) || seen_uids.contains(&hu.uid) {
                continue;
            }
            seen_names.insert(hu.user_name.clone());
            seen_uids.insert(hu.uid);
            accounts.push(crate::gui_host::NativeLocalAccountSummary {
                username: hu.user_name,
                uid: hu.uid,
                gid: hu.gid,
                home: hu.home_directory,
                has_password: true,
                is_homed: true,
                active: hu.state == abi::homed::HomedUserState::Active,
            });
        }

        accounts.sort_by_key(|a| (a.uid, a.username.clone()));
        let active = accounts
            .iter()
            .find(|a| a.uid == active_uid)
            .cloned()
            .unwrap_or_else(|| crate::gui_host::NativeLocalAccountSummary {
                username: "root".to_string(),
                uid: 0,
                gid: 0,
                home: "/root".to_string(),
                has_password: false,
                is_homed: false,
                active: true,
            });

        Ok(crate::gui_host::NativeGreeterStatus {
            username: active.username,
            uid: active.uid,
            gid: active.gid,
            home: active.home,
            has_password: active.has_password,
            accounts,
        })
    }

    pub(super) async fn handle_gui_local_identity(
        &self,
        active_uid: u32,
    ) -> Result<os_gui_proto::LocalIdentitySummary, Errno> {
        let status = self.handle_gui_local_greeter_status(active_uid).await?;
        let can_sudo = if status.uid == 0 {
            true
        } else if let Some(h) = self.homed.registry.get_by_uid(status.uid) {
            h.record()
                .member_of
                .iter()
                .any(|g| g == "wheel" || g == "sudo")
        } else {
            match crate::accounts::read_vfs_file_as_root(&self.vfs, "/etc/group").await {
                Ok(raw) => std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| os_kernel::accounts::parse_group(s).ok())
                    .is_some_and(|groups| {
                        groups.iter().any(|g| {
                            (g.name == "wheel" || g.name == "sudo" || g.gid == 10)
                                && g.members.iter().any(|m| m == &status.username)
                        })
                    }),
                Err(_) => false,
            }
        };
        Ok(os_gui_proto::LocalIdentitySummary {
            username: status.username,
            uid: status.uid,
            gid: status.gid,
            home: status.home,
            root_volume_uuid: self.root_volume_uuid.borrow().clone(),
            forked_from: None,
            ephemeral_if_unmodified: false,
            can_sudo,
            root_fstype: "cowfs".to_string(),
        })
    }

    pub(super) async fn handle_gui_stage_picked_file(
        &self,
        request_id: u64,
        index: u32,
        total: u32,
        data: &[u8],
    ) -> Result<(), Errno> {
        if data.len() as u64 > os_gui_proto::MAX_EXPORT_FD {
            return Err(Errno::EFBIG);
        }
        let _ = self
            .vfs
            .mkdirat(1, StartAnchor::Root, "/run/gui", 0o755)
            .await;
        let path = if total > 1 {
            format!("/run/gui/pick-{request_id}-{index}")
        } else {
            format!("/run/gui/pick-{request_id}")
        };
        let _ = self.vfs.unlinkat(1, StartAnchor::Root, &path, false).await;
        let fd = self
            .vfs
            .openat(
                1,
                StartAnchor::Root,
                &path,
                abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                0o600,
            )
            .await?;
        let file = self.vfs.get_file(1, fd)?;
        let write_res = async {
            let mut off = 0usize;
            while off < data.len() {
                let end = (off + 262_144).min(data.len());
                file.write_at(&data[off..end], off as u64).await?;
                off = end;
            }
            Ok::<(), Errno>(())
        }
        .await;
        let _ = self.vfs.close(1, fd).await;
        if let Err(err) = write_res {
            let _ = self.vfs.unlinkat(1, StartAnchor::Root, &path, false).await;
            return Err(err);
        }
        let _ = self
            .vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &path,
                &vfs::SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..vfs::SetAttr::default()
                },
                false,
            )
            .await;
        Ok(())
    }

    pub(super) async fn handle_gui_cleanup_picked_files(
        &self,
        request_id: u64,
    ) -> Result<(), Errno> {
        let single = format!("pick-{request_id}");
        let prefix = format!("pick-{request_id}-");
        let Ok(entries) = self.vfs.readdir(1, StartAnchor::Root, "/run/gui").await else {
            return Ok(());
        };
        for entry in entries {
            if entry.name == single || entry.name.starts_with(&prefix) {
                let full = format!("/run/gui/{}", entry.name);
                let _ = self.vfs.unlinkat(1, StartAnchor::Root, &full, false).await;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_gui_read_user_settings(
        &self,
        uid: u32,
    ) -> Result<Option<String>, Errno> {
        let status = self.handle_gui_local_greeter_status(uid).await?;
        let base = status.home.trim_end_matches('/');
        if !base.starts_with('/') || base.contains("..") || base.contains('\0') {
            return Err(Errno::EINVAL);
        }
        let path = format!("{base}/.config/os/settings.json");
        let fd = match self
            .vfs
            .openat(1, StartAnchor::Root, &path, abi::O_RDONLY, 0)
            .await
        {
            Ok(fd) => fd,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(None),
            Err(e) => return Err(e),
        };
        let file = self.vfs.get_file(1, fd)?;
        let mut buf = vec![0u8; 4096];
        let n = file.read_at(&mut buf, 0).await;
        let _ = self.vfs.close(1, fd).await;
        let n = n?;
        buf.truncate(n);
        Ok(String::from_utf8(buf).ok())
    }

    pub(super) async fn handle_gui_write_user_settings(
        &self,
        uid: u32,
        theme: &str,
        dock_autohide: bool,
    ) -> Result<(), Errno> {
        if !matches!(theme, "light" | "dark") {
            return Err(Errno::EINVAL);
        }
        let status = self.handle_gui_local_greeter_status(uid).await?;
        let base = status.home.trim_end_matches('/');
        if !base.starts_with('/') || base.contains("..") || base.contains('\0') {
            return Err(Errno::EINVAL);
        }
        let config_dir = format!("{base}/.config");
        let os_dir = format!("{config_dir}/os");
        let final_path = format!("{os_dir}/settings.json");
        let tmp_path = format!(
            "{os_dir}/.settings.json.tmp.{}",
            crate::dev_backend::new_uuid_v4()
        );
        for dir in [&config_dir, &os_dir] {
            match self.vfs.mkdirat(1, StartAnchor::Root, dir, 0o700).await {
                Ok(_) => {
                    let _ = self
                        .vfs
                        .setattrat(
                            1,
                            StartAnchor::Root,
                            dir,
                            &vfs::SetAttr {
                                mode: Some(0o700),
                                uid: Some(status.uid),
                                gid: Some(status.gid),
                                ..vfs::SetAttr::default()
                            },
                            false,
                        )
                        .await;
                }
                Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
        }
        let payload = format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "version": 1,
                "theme": theme,
                "dock_autohide": dock_autohide,
            }))
            .map_err(|_| Errno::EINVAL)?
        );
        let fd = self
            .vfs
            .openat(
                1,
                StartAnchor::Root,
                &tmp_path,
                abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                0o600,
            )
            .await?;
        let file = self.vfs.get_file(1, fd)?;
        let write_res = file.write_at(payload.as_bytes(), 0).await;
        let _ = self.vfs.close(1, fd).await;
        if let Err(err) = write_res {
            let _ = self
                .vfs
                .unlinkat(1, StartAnchor::Root, &tmp_path, false)
                .await;
            return Err(err);
        }
        let _ = self
            .vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &tmp_path,
                &vfs::SetAttr {
                    mode: Some(0o600),
                    uid: Some(status.uid),
                    gid: Some(status.gid),
                    ..vfs::SetAttr::default()
                },
                false,
            )
            .await;
        self.vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &final_path,
                vfs::RenameFlags::default(),
            )
            .await
    }

    pub(super) async fn handle_gui_local_unlock_verify(
        &self,
        uid: u32,
        password: &str,
    ) -> Result<(), Errno> {
        if let Some(active) = self.homed.registry.get_by_uid(uid) {
            let ok = self
                .homed
                .registry
                .authenticate_password(&active.record().user_name, password.as_bytes())
                .unwrap_or(false);
            return if ok { Ok(()) } else { Err(Errno::EACCES) };
        }
        let snap = crate::accounts::VfsAccountFs::load(&self.vfs, &[])
            .await
            .map_err(|e| e.errno)?;
        let raw_pw =
            os_kernel::accounts::AccountFs::read_file(&snap, "/etc/passwd").map_err(|e| e.errno)?;
        let pw_text = std::str::from_utf8(&raw_pw).map_err(|_| Errno::EIO)?;
        let entries = os_kernel::accounts::parse_passwd(pw_text).map_err(|e| e.errno)?;
        let entry = entries
            .into_iter()
            .find(|e| e.uid == uid)
            .ok_or(Errno::ENOENT)?;
        crate::homed_seam::authenticate_local_bootstrap_at(&snap, &entry.name, password, now_secs())
            .map(|_| ())
            .map_err(|e| e.errno)
    }

    pub(super) async fn handle_gui_local_switch_auth(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<crate::gui_host::NativeLocalAccountSummary, Errno> {
        let user = username.trim();
        if user.is_empty() {
            return Err(Errno::EINVAL);
        }
        if let Some(active) = self.homed.registry.get_by_name(user) {
            let ok = self
                .homed
                .registry
                .authenticate_password(user, password.as_bytes())
                .unwrap_or(false);
            if !ok {
                return Err(Errno::EACCES);
            }
            let rec = active.record();
            return Ok(crate::gui_host::NativeLocalAccountSummary {
                username: rec.user_name.clone(),
                uid: rec.uid,
                gid: rec.gid,
                home: rec.home_directory.clone(),
                has_password: true,
                is_homed: true,
                active: true,
            });
        }
        if let Some(_inactive) = self
            .homed
            .list_all_users(&self.vfs)
            .await
            .into_iter()
            .find(|u| u.user_name == user)
        {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let resp = self
                .homed
                .op_activate(
                    &self.vfs,
                    &dm_reg,
                    abi::homed::HomedActivateReq {
                        user_name: user.to_string(),
                        passphrase: Some(password.to_string()),
                    },
                    Rc::clone(&self.clock),
                )
                .await
                .map_err(|e| e.errno)?;
            return Ok(crate::gui_host::NativeLocalAccountSummary {
                username: resp.user.user_name,
                uid: resp.user.uid,
                gid: resp.user.gid,
                home: resp.user.home_directory,
                has_password: true,
                is_homed: true,
                active: true,
            });
        }
        let snap = crate::accounts::VfsAccountFs::load(&self.vfs, &[])
            .await
            .map_err(|e| e.errno)?;
        let ident =
            crate::homed_seam::authenticate_local_bootstrap_at(&snap, user, password, now_secs())
                .map_err(|e| e.errno)?;
        let raw_pw =
            os_kernel::accounts::AccountFs::read_file(&snap, "/etc/passwd").map_err(|e| e.errno)?;
        let pw_text = std::str::from_utf8(&raw_pw).map_err(|_| Errno::EIO)?;
        let entries = os_kernel::accounts::parse_passwd(pw_text).map_err(|e| e.errno)?;
        let entry = entries
            .into_iter()
            .find(|e| e.name == user)
            .ok_or(Errno::ENOENT)?;
        Ok(crate::gui_host::NativeLocalAccountSummary {
            username: entry.name,
            uid: ident.id,
            gid: entry.gid,
            home: entry.home,
            has_password: ident.id != 0 || !password.is_empty(),
            is_homed: false,
            active: true,
        })
    }

    pub(super) async fn handle_process_exit(&mut self, pid: u32, code: i32, signal: Option<u8>) {
        if pid == 1 {
            let mut reboot = false;
            if let Ok(raw) =
                crate::accounts::read_vfs_file_as_root(&self.vfs, "/run/os/shutdown").await
                && let Ok(val) = serde_json::from_slice::<Value>(&raw)
            {
                reboot = val.get("mode").and_then(Value::as_str) == Some("reboot");
            }
            self.gui_state
                .emit_system(crate::gui_host::NativeSystemLifecycleEvent::Shutdown {
                    reboot,
                    boot_menu: false,
                });
        }
        let live_tids = self.proc_table.borrow().live_tids(pid);
        let addr_space = self.proc_table.borrow().addr_space(pid);
        self.concurrency
            .on_process_exit(pid, addr_space, &self.wake);
        {
            let mut map = self.sig_ctrls.borrow_mut();
            map.remove(&pid);
            for tid in &live_tids {
                if let Some(ctrl) = map.remove(tid) {
                    ctrl.deliver(abi::SIGKILL);
                }
            }
        }
        self.cgroup_rt.remove_pid(pid);
        for tid in &live_tids {
            if *tid != pid {
                self.cgroup_rt.remove_pid(*tid);
            }
        }
        self.exportd_pids.remove(&pid);
        self.init_pids.remove(&pid);
        self.kubelet_pids.remove(&pid);
        self.netd_pids.remove(&pid);
        self.verified_gui_images.remove(&pid);
        self.gui_unit_images.remove(&pid);
        self.netd_host.on_process_exit(pid, &mut self.socks);
        self.export_bridge.release_process(pid).await;
        self.gui_state.on_process_exit(pid);
        self.gui_reg.process_exit(pid);
        self.tun_reg.process_exit(pid);
        let batch = self.socks.release_process(pid);
        for fd in batch.dropped_fds {
            if let InFlightFd::Pty { handle, .. } = fd {
                self.rights_side_table.remove(&handle);
            }
        }
        let _ = self.vfs.exit_process(pid).await;
        let exit_res = self
            .proc_table
            .borrow_mut()
            .exit(HOST_LABEL, pid, code, signal, now_secs());
        if let Ok(report) = exit_res {
            self.deliver_signals(report.signals);
        }
        self.wake.notify();
    }

    pub(super) fn resolve_homed_groups(
        &self,
        snap: &VfsAccountFs,
        active: &crate::homed_seam::ActiveHomedUser,
    ) -> (Vec<u32>, Vec<String>) {
        let rec = active.record();
        let mut gids = vec![rec.gid];
        let mut names = vec![rec.user_name.clone()];
        let merged_group = if let Ok(group_raw) =
            os_kernel::accounts::AccountFs::read_file(snap, "/etc/group")
            && let Ok(group_str) = std::str::from_utf8(&group_raw)
        {
            os_core::userdb::merge_group(group_str, &self.homed.registry.render_userdb_group())
        } else {
            self.homed.registry.render_userdb_group()
        };
        for g in os_core::userdb::parse_group(&merged_group) {
            let member = rec.member_of.iter().any(|m| m == &g.name)
                || g.members.iter().any(|m| m == &rec.user_name);
            if member {
                if !gids.contains(&g.gid) {
                    gids.push(g.gid);
                }
                if !names.contains(&g.name) {
                    names.push(g.name.clone());
                }
            }
        }
        (gids, names)
    }

    pub(super) fn evaluate_homed_sudo(
        &self,
        snap: &VfsAccountFs,
        uid: u32,
        groups: &[u32],
        sid: u32,
        now: u64,
    ) -> Result<os_kernel::accounts::SudoCheck, Error> {
        let merged_fs = MergedHomedAccountFs {
            inner: snap,
            registry: &self.homed.registry,
        };
        let timestamps: BTreeMap<(u32, u32), u64> = self
            .homed_sudo_timestamps
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        self.accounts
            .check_sudo_with_timestamps(&merged_fs, uid, groups, sid, now, &timestamps)
    }

    pub(super) async fn eval_getcreds(&self, pid: u32) -> Result<Creds, Error> {
        let (uid, sid) = {
            let tbl = self.proc_table.borrow();
            let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
            (snap.uid, snap.sid)
        };
        let snap = VfsAccountFs::load(&self.vfs, &[]).await?;
        let now = now_secs();
        match self.accounts.build_creds(&snap, uid, sid, now) {
            Ok(creds) => Ok(creds),
            Err(e) if e.errno == Errno::ENOENT => {
                if let Some(active) = self.homed.registry.get_by_uid(uid) {
                    let rec = active.record();
                    let (groups, group_names) = self.resolve_homed_groups(&snap, active);
                    let sudo_check = self.evaluate_homed_sudo(&snap, uid, &groups, sid, now)?;
                    let can_sudo = !matches!(sudo_check, os_kernel::accounts::SudoCheck::Denied);
                    let sudo_active = matches!(
                        sudo_check,
                        os_kernel::accounts::SudoCheck::AllowedNoPassword
                    );
                    return Ok(Creds {
                        uid: rec.uid,
                        gid: rec.gid,
                        groups,
                        user: rec.user_name.clone(),
                        group: rec.user_name.clone(),
                        group_names,
                        home: rec.home_directory.clone(),
                        signed_in: true,
                        can_sudo,
                        sudo_active,
                    });
                }
                if uid == 0 {
                    // Stage 1 initramfs has no `/etc/passwd` yet; PID 1 is root.
                    Ok(Creds {
                        uid: 0,
                        gid: 0,
                        groups: vec![0],
                        user: "root".into(),
                        group: "root".into(),
                        group_names: vec!["root".into()],
                        home: "/root".into(),
                        signed_in: true,
                        can_sudo: true,
                        sudo_active: true,
                    })
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }

    pub(super) async fn eval_batch(
        &mut self,
        pid: u32,
        umask: u16,
        calls: Vec<Call>,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
    ) -> Vec<abi::Return> {
        let prev_umask = self.vfs.set_umask(pid, umask & 0o777).ok();
        let mut results: Vec<abi::Return> = Vec::with_capacity(calls.len());
        let mut opened_kfds: HashMap<usize, u32> = HashMap::new();

        for (idx, call) in calls.into_iter().enumerate() {
            let res = self
                .eval_single_call(pid, idx, call, guest_fds, &mut opened_kfds)
                .await;
            results.push(res);
        }

        if let Some(prev) = prev_umask {
            let _ = self.vfs.set_umask(pid, prev);
        }
        results
    }

    pub(super) fn resolve_fdref(
        fdref: FdRef,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> Result<u32, Errno> {
        match fdref {
            FdRef::Ref { call } => opened_kfds.get(&call).copied().ok_or(Errno::EBADF),
            FdRef::Fd(n) => {
                if n == abi::OS_FD_ROOT as u32 || n == abi::OS_FD_CWD as u32 {
                    return Ok(n);
                }
                if n >= SYS_KFD_OFFSET {
                    return Ok(n - SYS_KFD_OFFSET);
                }
                if let Some(GuestFdKind::Kfd { kfd, .. }) = guest_fds.get(&n) {
                    return Ok(*kfd);
                }
                Err(Errno::EBADF)
            }
        }
    }

    pub(super) fn anchor_from_dirfd(
        dirfd: FdRef,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> Result<StartAnchor, Errno> {
        let raw = Self::resolve_fdref(dirfd, guest_fds, opened_kfds)?;
        if raw == abi::OS_FD_ROOT as u32 {
            Ok(StartAnchor::Root)
        } else if raw == abi::OS_FD_CWD as u32 {
            Ok(StartAnchor::AtFdCwd)
        } else {
            Ok(StartAnchor::DirFd(raw))
        }
    }
}
