use super::*;
use crate::accounts::{VfsAccountFs, random_salt};
use crate::kernel_rpc::{GuestFdKind, ret_err, ret_ok};
use abi::{Call, Errno, Error, Target};
use os_core::permissions::Identity;
use os_kernel::accounts::{UseraddReq, UsermodReq};
use os_kernel::proc_table::WaitOutcome;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use vfs::{Cred, RenameFlags, SetAttr, StartAnchor, XattrFlags};

impl KernelActor {
    pub(super) async fn eval_single_call(
        &mut self,
        pid: u32,
        idx: usize,
        call: Call,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &mut HashMap<usize, u32>,
    ) -> abi::Return {
        match call {
            Call::Getcreds => match self.eval_getcreds(pid).await {
                Ok(c) => ret_ok(c),
                Err(e) => ret_err(e),
            },
            Call::Stat { path } => match self.vfs.statat(pid, StartAnchor::Root, &path, true).await
            {
                Ok(st) => ret_ok(st),
                Err(e) => ret_err(e),
            },
            Call::Lstat { path } => {
                match self.vfs.statat(pid, StartAnchor::Root, &path, false).await {
                    Ok(st) => ret_ok(st),
                    Err(e) => ret_err(e),
                }
            }
            Call::Getdents {
                path,
                cookie,
                count,
            } => {
                let lim = count.unwrap_or(1024).min(4096) as usize;
                match self
                    .vfs
                    .read_dir_page(pid, StartAnchor::Root, &path, cookie, lim)
                    .await
                {
                    Ok(page) => {
                        let mut out = Vec::with_capacity(page.entries.len());
                        for e in page.entries {
                            let child = if path == "/" {
                                format!("/{}", e.name)
                            } else {
                                format!("{}/{}", path.trim_end_matches('/'), e.name)
                            };
                            let st = self
                                .vfs
                                .statat(pid, StartAnchor::Root, &child, false)
                                .await
                                .ok();
                            out.push(abi::Dirent {
                                name: e.name,
                                stat: st,
                            });
                        }
                        ret_ok(out)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Access { path, mode } => {
                match self
                    .vfs
                    .accessat(pid, StartAnchor::Root, &path, mode, true)
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Readlink { path } => {
                match self.vfs.readlinkat(pid, StartAnchor::Root, &path).await {
                    Ok(target) => ret_ok(target),
                    Err(e) => ret_err(e),
                }
            }
            Call::Mkdir { path, mode } => {
                match self.vfs.mkdirat(pid, StartAnchor::Root, &path, mode).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Mknod { path, mode, rdev } => {
                if let Some(dev) = rdev {
                    match self
                        .vfs
                        .mknodat(pid, StartAnchor::Root, &path, mode, &dev)
                        .await
                    {
                        Ok(_) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    }
                } else {
                    match self
                        .vfs
                        .openat(
                            pid,
                            StartAnchor::Root,
                            &path,
                            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY,
                            mode,
                        )
                        .await
                    {
                        Ok(fd) => {
                            let _ = self.vfs.close(pid, fd).await;
                            ret_ok(Value::Null)
                        }
                        Err(e) => ret_err(e),
                    }
                }
            }
            Call::Rmdir { path } => {
                match self.vfs.unlinkat(pid, StartAnchor::Root, &path, true).await {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Unlink { path } => {
                match self
                    .vfs
                    .unlinkat(pid, StartAnchor::Root, &path, false)
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Rename {
                from,
                to,
                noreplace,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                match self
                    .vfs
                    .renameat(
                        pid,
                        StartAnchor::Root,
                        &from,
                        StartAnchor::Root,
                        &to,
                        rflags,
                    )
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Link { from, to, follow } => match self
                .vfs
                .linkat(
                    pid,
                    StartAnchor::Root,
                    &from,
                    StartAnchor::Root,
                    &to,
                    follow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Symlink { target, path } => {
                match self
                    .vfs
                    .symlinkat(pid, &target, StartAnchor::Root, &path)
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Chmod { path, mode } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        mode: Some(mode & 0o7777),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Chown {
                path,
                uid,
                gid,
                nofollow,
            } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        uid,
                        gid,
                        ..SetAttr::default()
                    },
                    !nofollow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Utimens {
                path,
                atime,
                mtime,
                nofollow,
            } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        atime,
                        mtime,
                        ..SetAttr::default()
                    },
                    !nofollow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Statfs { path } => match self.vfs.statfs(pid, StartAnchor::Root, &path).await {
                Ok(s) => ret_ok(s),
                Err(e) => ret_err(e),
            },
            Call::Fstatfs { fd } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.fstatfs(pid, kfd).await {
                    Ok(s) => ret_ok(s),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => match self
                .mount_checked(
                    pid,
                    &source,
                    &target,
                    fstype.as_deref(),
                    flags,
                    data.as_deref(),
                )
                .await
            {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Umount2 { target, flags } => {
                match self
                    .umount2_and_drain_own_detached(pid, &target, flags)
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Chdir { path } => match self.vfs.chdir(pid, &path).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Fchdir { fd } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.fchdir(pid, kfd).await {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Getcwd => match self.vfs.getcwd(pid).await {
                Ok(cwd) => ret_ok(cwd),
                Err(e) => ret_err(e),
            },
            Call::Chroot { path } => match self.vfs.chroot(pid, &path).await {
                Ok(()) => {
                    if pid == 1
                        && !self.stage2_amutable_applied
                        && self.vfs.system_namespace().borrow().is_root_switched()
                    {
                        // `R2-H5`: Record `stage2_amutable_applied = true` ONLY AFTER layout returns Ok.
                        if let Err(e) = self.apply_stage2_amutable_layout().await {
                            return ret_err(e);
                        }
                        self.stage2_amutable_applied = true;
                    }
                    ret_ok(Value::Null)
                }
                Err(e) => ret_err(e),
            },
            Call::Unshare { flags } => match self.vfs.unshare(pid, flags) {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Setns { fd, nstype } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.setns(pid, kfd, nstype) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::OpenAt {
                dirfd,
                path,
                flags,
                mode,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => {
                    let vfs = self.vfs.clone();
                    let res = crate::io_uring_actor::WithCellValue::new(
                        Rc::clone(&self.gui_caller),
                        Some(pid),
                        async move { vfs.openat(pid, anchor, &path, flags, mode).await },
                    )
                    .await;
                    match res {
                        Ok(kfd) => {
                            opened_kfds.insert(idx, kfd);
                            let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                            ret_ok(opened_with_stat(kfd, st))
                        }
                        Err(e) => ret_err(e),
                    }
                }
                Err(e) => ret_err(e),
            },
            Call::FstatAt {
                dirfd,
                path,
                nofollow,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self.vfs.statat(pid, anchor, &path, !nofollow).await {
                    Ok(st) => ret_ok(st),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::MkdirAt { dirfd, path, mode } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.mkdirat(pid, anchor, &path, mode).await {
                        Ok(_) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::UnlinkAt { dirfd, path, rmdir } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.unlinkat(pid, anchor, &path, rmdir).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::RenameAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                noreplace,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                match (
                    Self::anchor_from_dirfd(from_dirfd, guest_fds, opened_kfds),
                    Self::anchor_from_dirfd(to_dirfd, guest_fds, opened_kfds),
                ) {
                    (Ok(fa), Ok(ta)) => {
                        match self.vfs.renameat(pid, fa, &from, ta, &to, rflags).await {
                            Ok(()) => ret_ok(Value::Null),
                            Err(e) => ret_err(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => ret_err(e),
                }
            }
            Call::LinkAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                follow,
            } => match (
                Self::anchor_from_dirfd(from_dirfd, guest_fds, opened_kfds),
                Self::anchor_from_dirfd(to_dirfd, guest_fds, opened_kfds),
            ) {
                (Ok(fa), Ok(ta)) => match self.vfs.linkat(pid, fa, &from, ta, &to, follow).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                (Err(e), _) | (_, Err(e)) => ret_err(e),
            },
            Call::SymlinkAt {
                target,
                dirfd,
                path,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self.vfs.symlinkat(pid, &target, anchor, &path).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::ReadlinkAt { dirfd, path } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.readlinkat(pid, anchor, &path).await {
                        Ok(target) => ret_ok(target),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::UtimensAt {
                dirfd,
                path,
                atime,
                mtime,
                nofollow,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self
                    .vfs
                    .setattrat(
                        pid,
                        anchor,
                        &path,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                        !nofollow,
                    )
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Getxattr {
                path,
                name,
                nofollow,
            } => match self
                .vfs
                .getxattrat(pid, StartAnchor::Root, &path, &name, !nofollow)
                .await
            {
                Ok(val) => ret_ok(abi::Bytes(val)),
                Err(e) => ret_err(e),
            },
            Call::Setxattr {
                path,
                name,
                value,
                flags,
                nofollow,
            } => {
                let xf = match flags {
                    0 => XattrFlags::empty(),
                    abi::XATTR_CREATE => XattrFlags::CREATE,
                    abi::XATTR_REPLACE => XattrFlags::REPLACE,
                    _ => return ret_err(Errno::EINVAL),
                };
                match self
                    .vfs
                    .setxattrat(
                        pid,
                        StartAnchor::Root,
                        &path,
                        &name,
                        &value.0,
                        xf,
                        !nofollow,
                    )
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Listxattr { path, nofollow } => match self
                .vfs
                .listxattrat(pid, StartAnchor::Root, &path, !nofollow)
                .await
            {
                Ok(names) => ret_ok(names),
                Err(e) => ret_err(e),
            },
            Call::Removexattr {
                path,
                name,
                nofollow,
            } => match self
                .vfs
                .removexattrat(pid, StartAnchor::Root, &path, &name, !nofollow)
                .await
            {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Open {
                path, flags, mode, ..
            } => {
                let vfs = self.vfs.clone();
                let res = crate::io_uring_actor::WithCellValue::new(
                    Rc::clone(&self.gui_caller),
                    Some(pid),
                    async move { vfs.openat(pid, StartAnchor::Root, &path, flags, mode).await },
                )
                .await;
                match res {
                    Ok(kfd) => {
                        opened_kfds.insert(idx, kfd);
                        let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                        ret_ok(opened_with_stat(kfd, st))
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Close { fd } | Call::Discard { fd } => {
                match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                    Ok(kfd) => match self.vfs.close(pid, kfd).await {
                        Ok(()) => ret_ok(abi::Closed::default()),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Fchmod { fd, mode } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self
                    .vfs
                    .fsetattr(
                        pid,
                        kfd,
                        &SetAttr {
                            mode: Some(mode & 0o7777),
                            ..SetAttr::default()
                        },
                    )
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Pread {
                fd,
                path,
                offset,
                count,
            } => {
                let lim = count.min(abi::INLINE_MAX) as usize;
                let mut buf = vec![0u8; lim];
                if let Some(fdref) = fd {
                    match Self::resolve_fdref(fdref, guest_fds, opened_kfds) {
                        Ok(kfd) => match self.vfs.pread(pid, kfd, &mut buf, offset).await {
                            Ok(n) => {
                                buf.truncate(n);
                                let size = self
                                    .vfs
                                    .fstat(pid, kfd)
                                    .await
                                    .map(|s| s.size)
                                    .unwrap_or(n as u64);
                                ret_ok(abi::Data {
                                    data: abi::Bytes(buf),
                                    size,
                                })
                            }
                            Err(e) => ret_err(e),
                        },
                        Err(e) => ret_err(e),
                    }
                } else if let Some(p) = path {
                    match self
                        .vfs
                        .openat(pid, StartAnchor::Root, &p, abi::O_RDONLY, 0)
                        .await
                    {
                        Ok(kfd) => {
                            let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                            let r = self.vfs.pread(pid, kfd, &mut buf, offset).await;
                            let _ = self.vfs.close(pid, kfd).await;
                            match r {
                                Ok(n) => {
                                    buf.truncate(n);
                                    ret_ok(abi::Data {
                                        data: abi::Bytes(buf),
                                        size: st.size,
                                    })
                                }
                                Err(e) => ret_err(e),
                            }
                        }
                        Err(e) => ret_err(e),
                    }
                } else {
                    ret_err(Errno::EINVAL)
                }
            }
            Call::Pwrite { fd, index, data } => {
                match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                    Ok(kfd) => {
                        let off = index.saturating_mul(abi::INLINE_MAX);
                        match self.vfs.pwrite(pid, kfd, &data.0, off).await {
                            Ok(n) => ret_ok(json!({ "written": n })),
                            Err(e) => ret_err(e),
                        }
                    }
                    Err(e) => ret_err(e),
                }
            }

            // ---- Local OS Account Syscalls ----
            Call::Login {
                username,
                password,
                force,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(id) => id,
                    Err(e) => return ret_err(e),
                };
                if force && caller.id != 0 {
                    return ret_err(Errno::EPERM);
                }
                let snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let target_id = if force {
                    match self.accounts.resolve_user(&snap, &username) {
                        Ok(ident) => Ok(ident),
                        Err(e) if e.errno == Errno::ENOENT => {
                            if let Some(active) = self.homed.registry.get_by_name(&username) {
                                let rec = active.record();
                                let (gids, _) = self.resolve_homed_groups(&snap, active);
                                Ok(Identity {
                                    id: rec.uid,
                                    group: rec.gid,
                                    groups: gids.into_iter().collect(),
                                })
                            } else {
                                Err(e)
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    // `B1`: Restrict passwordless root local bootstrap strictly to host-namespace
                    // `uid == 0` callers (never unprivileged, container/unshared-ns, or remote-seat
                    // processes!). All other callers authenticate strictly via `authenticate_at`,
                    // which rejects empty `/etc/shadow` hashes with `EACCES`.
                    let is_host_ns = self
                        .vfs
                        .process_namespace(pid)
                        .is_ok_and(|ns| Rc::ptr_eq(&ns, &self.vfs.system_namespace()));
                    let local_auth = if caller.id == 0 && is_host_ns {
                        crate::homed_seam::authenticate_local_bootstrap_at(
                            &snap,
                            &username,
                            &password,
                            now_secs(),
                        )
                    } else {
                        self.accounts
                            .authenticate_at(&snap, &username, &password, now_secs())
                    };
                    match local_auth {
                        Ok(ident) => Ok(ident),
                        Err(e) if e.errno == Errno::ENOENT => {
                            match self
                                .homed
                                .registry
                                .authenticate_password(&username, password.as_bytes())
                            {
                                Ok(true) => {
                                    if let Some(active) = self.homed.registry.get_by_name(&username)
                                    {
                                        let rec = active.record();
                                        let (gids, _) = self.resolve_homed_groups(&snap, active);
                                        Ok(Identity {
                                            id: rec.uid,
                                            group: rec.gid,
                                            groups: gids.into_iter().collect(),
                                        })
                                    } else {
                                        Err(Error::new(Errno::ENOENT))
                                    }
                                }
                                Ok(false) => Err(Error::new(Errno::EACCES)),
                                Err(he) => Err(Error::because(he.errno(), he.to_string())),
                            }
                        }
                        Err(e) => Err(e),
                    }
                };
                match target_id {
                    Ok(ident) => {
                        self.exportd_pids.remove(&pid);
                        self.init_pids.remove(&pid);
                        self.kubelet_pids.remove(&pid);
                        self.netd_pids.remove(&pid);
                        self.verified_gui_images.remove(&pid);
                        self.gui_unit_images.remove(&pid);
                        let umask = self.vfs.process_cred(pid).map(|c| c.umask).unwrap_or(0o022);
                        let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                            HOST_LABEL,
                            pid,
                            ident.clone(),
                            None,
                        );
                        let _ = self.vfs.set_cred(
                            pid,
                            Cred {
                                identity: ident,
                                umask,
                                token: None,
                            },
                        );
                        match self.eval_getcreds(pid).await {
                            Ok(c) => ret_ok(c),
                            Err(e) => ret_err(e),
                        }
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Logout => ret_ok(Value::Null),
            Call::Sudo { password, revoke } => {
                let (caller, sid) = match (
                    self.identity_for(pid),
                    self.proc_table.borrow().proc_snapshot(pid),
                ) {
                    (Ok(c), Some(s)) => (c, s.sid),
                    _ => return ret_err(Errno::ESRCH),
                };
                if revoke {
                    self.accounts.sudo_revoke(caller.id, sid);
                    self.homed_sudo_timestamps.remove(&(caller.id, sid));
                    return ret_ok(Value::Null);
                }
                let snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let now = now_secs();
                let pw_opt = (!password.is_empty()).then_some(password.as_str());
                // `R2-H9`: Evaluate dynamic `homed` `Call::Sudo` strictly against `/etc/sudoers`
                // using merged userdb accounts (NO hardcoded `"wheel"` fallback!).
                let sudo_res = if let Some(active) = self.homed.registry.get_by_uid(caller.id) {
                    let (gids, _) = self.resolve_homed_groups(&snap, active);
                    match self.evaluate_homed_sudo(&snap, caller.id, &gids, sid, now) {
                        Ok(os_kernel::accounts::SudoCheck::Denied) => Err(Error::because(
                            Errno::EPERM,
                            "user is not authorized for sudo in /etc/sudoers",
                        )),
                        Ok(os_kernel::accounts::SudoCheck::AllowedNoPassword) => {
                            self.homed_sudo_timestamps
                                .insert((caller.id, sid), now.saturating_add(300));
                            Ok(())
                        }
                        Ok(os_kernel::accounts::SudoCheck::RequiresPassword) => {
                            if password.is_empty() {
                                Err(Error::because(Errno::EACCES, "password required for sudo"))
                            } else {
                                match self.homed.registry.authenticate_password(
                                    &active.record().user_name,
                                    password.as_bytes(),
                                ) {
                                    Ok(true) => {
                                        self.homed_sudo_timestamps
                                            .insert((caller.id, sid), now.saturating_add(300));
                                        Ok(())
                                    }
                                    Ok(false) => Err(Error::new(Errno::EACCES)),
                                    Err(he) => Err(Error::because(he.errno(), he.to_string())),
                                }
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    self.accounts
                        .sudo_authenticate(&snap, &caller, sid, pw_opt, now)
                };
                match sudo_res {
                    Ok(()) => {
                        self.exportd_pids.remove(&pid);
                        self.init_pids.remove(&pid);
                        self.kubelet_pids.remove(&pid);
                        self.netd_pids.remove(&pid);
                        let umask = self.vfs.process_cred(pid).map(|c| c.umask).unwrap_or(0o022);
                        let root_id = Identity::root();
                        let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                            HOST_LABEL,
                            pid,
                            root_id.clone(),
                            None,
                        );
                        let _ = self.vfs.set_cred(
                            pid,
                            Cred {
                                identity: root_id,
                                umask,
                                token: None,
                            },
                        );
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Passwd {
                username,
                password,
                current_password,
                force,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let is_homed_target = username
                    .as_deref()
                    .is_some_and(|u| self.homed.registry.get_by_name(u).is_some())
                    || (username.is_none() && self.homed.registry.get_by_uid(caller.id).is_some());
                if is_homed_target {
                    return ret_err(Error::because(
                        Errno::EOPNOTSUPP,
                        "systemd-homed user passwords must be changed via `homectl passwd`",
                    ));
                }
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let res = self.accounts.passwd(
                    &mut snap,
                    &caller,
                    username.as_deref(),
                    current_password.as_deref(),
                    &password,
                    force,
                    match random_salt() {
                        Ok(salt) => salt,
                        Err(e) => return ret_err(e),
                    },
                );
                match res {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Useradd {
                name,
                create_home,
                home,
                group,
                groups,
                password,
                short_password,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let extra = home.as_deref().unwrap_or("");
                let mut snap = match VfsAccountFs::load(&self.vfs, &[extra]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let supp: Vec<String> = groups
                    .as_deref()
                    .unwrap_or("")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let res = self.accounts.useradd(
                    &mut snap,
                    &caller,
                    UseraddReq {
                        name,
                        uid: None,
                        group,
                        groups: supp,
                        gecos: None,
                        home,
                        shell: None,
                        create_home,
                        password,
                        short_password,
                    },
                    match random_salt() {
                        Ok(salt) => salt,
                        Err(e) => return ret_err(e),
                    },
                );
                match res {
                    Ok(entry) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(json!({
                            "name": entry.name,
                            "uid": entry.uid,
                            "gid": entry.gid,
                            "home": entry.home,
                        })),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Usermod {
                name,
                append,
                groups,
                group,
                home,
                move_home,
                rename,
                lock,
                unlock,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let extra = home.as_deref().unwrap_or("");
                let mut snap = match VfsAccountFs::load(&self.vfs, &[extra]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let supp = groups.map(|g| {
                    g.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                });
                let res = self.accounts.usermod(
                    &mut snap,
                    &caller,
                    UsermodReq {
                        name,
                        rename,
                        group,
                        groups: supp,
                        append,
                        gecos: None,
                        home,
                        move_home,
                        shell: None,
                        lock,
                        unlock,
                    },
                );
                match res {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Userdel { name, remove, .. } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let res = self.accounts.userdel(&mut snap, &caller, &name, remove);
                match res {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupadd { name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupadd(&mut snap, &caller, &name) {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupmod { name, new_name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupmod(&mut snap, &caller, &name, &new_name) {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupdel { name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupdel(&mut snap, &caller, &name) {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::InotifyAddWatch { path, mask, .. } => {
                match self
                    .vfs
                    .open_file(pid, StartAnchor::AtFdCwd, &path, abi::O_RDONLY, 0)
                    .await
                {
                    Ok((f, _)) => {
                        let _ = f.close().await;
                        match self
                            .proc_table
                            .borrow_mut()
                            .watches_mut()
                            .add_watch(pid, &path, mask)
                        {
                            Ok(wd) => ret_ok(wd),
                            Err(e) => ret_err(e),
                        }
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::InotifyRmWatch { wd } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .watches_mut()
                    .rm_watch(pid, wd as i32)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }

            // ---- Process / Cgroup Registry Syscalls ----
            Call::Getpid => ret_ok(pid),
            Call::Getpgid { pid: target } => {
                match self.proc_table.borrow().getpgid(HOST_LABEL, pid, target) {
                    Ok(pgid) => ret_ok(json!({ "pgid": pgid })),
                    Err(e) => ret_err(e),
                }
            }
            Call::Getsid { pid: target } => {
                match self.proc_table.borrow().getsid(HOST_LABEL, pid, target) {
                    Ok(sid) => ret_ok(json!({ "sid": sid })),
                    Err(e) => ret_err(e),
                }
            }
            Call::Setpgid { pid: target, pgid } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .setpgid(HOST_LABEL, pid, target, pgid)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Setsid => match self.proc_table.borrow_mut().setsid(HOST_LABEL, pid) {
                Ok(sid) => ret_ok(json!({ "sid": sid })),
                Err(e) => ret_err(e),
            },
            Call::Prctl { option, value } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .prctl(HOST_LABEL, pid, option, value)
                {
                    Ok(v) => ret_ok(v),
                    Err(e) => ret_err(e),
                }
            }
            Call::ProcStopped { signal } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .report_stopped(HOST_LABEL, pid, signal)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Waitpid {
                pid: selector,
                options,
            } => match self
                .proc_table
                .borrow_mut()
                .waitpid(HOST_LABEL, pid, selector, options)
            {
                Ok(WaitOutcome::Pending) => ret_ok(json!({ "nothing": true })),
                Ok(WaitOutcome::Reaped(proc)) => ret_ok(proc),
                Ok(WaitOutcome::Event { pid, status }) => {
                    let stopped = (status & 0xff) == 0x7f;
                    let continued = status == 0xffff;
                    let signal = stopped.then_some(((status >> 8) & 0xff) as u8);
                    ret_ok(json!({
                        "pid": pid,
                        "stopped": stopped,
                        "continued": continued,
                        "signal": signal,
                        "status": status,
                    }))
                }
                Err(e) => ret_err(e),
            },
            Call::CgroupCreate {
                path,
                controllers,
                lifetime,
            } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let create_res = self.proc_table.borrow_mut().cgroup_create(
                    &cred,
                    Some(pid),
                    &path,
                    controllers.as_deref(),
                    lifetime,
                );
                match create_res {
                    Ok(()) => {
                        self.cgroup_rt.sync_from_table(&self.proc_table.borrow());
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupRemove { path } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let res = {
                    let mut tbl = self.proc_table.borrow_mut();
                    tbl.cgroup_remove_effects(&cred, &path)
                };
                match res {
                    Ok(batch) => {
                        self.apply_cgroup_effects(batch);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupSet { path, key, value } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let res = {
                    let mut tbl = self.proc_table.borrow_mut();
                    tbl.cgroup_set_effects(&cred, &path, &key, &value, now_secs())
                };
                match res {
                    Ok(batch) => {
                        self.apply_cgroup_effects(batch);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupAttach { pid: target, path } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let res = {
                    let mut tbl = self.proc_table.borrow_mut();
                    tbl.cgroup_attach_effects(&cred, target, &path)
                };
                match res {
                    Ok(batch) => {
                        self.apply_cgroup_effects(batch);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupStat { path } => {
                {
                    let mut tbl = self.proc_table.borrow_mut();
                    self.cgroup_rt.sync_stats_into_table(&mut tbl);
                }
                match self.proc_table.borrow().cgroup_stat(&path) {
                    Ok(v) => ret_ok(v),
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupList { path } => ret_ok(self.proc_table.borrow().cgroup_list(&path)),
            Call::Kill {
                pid: target,
                signal,
            } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let sig = signal.unwrap_or(abi::SIGTERM);
                let kill_res = self.proc_table.borrow_mut().kill(
                    &cred,
                    Some(pid),
                    Target::of(&target),
                    sig,
                    now_secs(),
                );
                match kill_res {
                    Ok(deliveries) => {
                        self.deliver_signals(deliveries);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Wait { pid: target, .. } => {
                let sel = target.parse::<i32>().unwrap_or(-1);
                match self
                    .proc_table
                    .borrow_mut()
                    .waitpid(HOST_LABEL, pid, sel, 1)
                {
                    Ok(WaitOutcome::Reaped(proc)) => ret_ok(proc),
                    Ok(_) => ret_err(Errno::EAGAIN),
                    Err(e) => ret_err(e),
                }
            }

            // ---- Ioctl dispatch (FICLONE, COWFS_IOC_*, BLK_*, LOOP_*, GUI_IOC_*, PTY) ----
            Call::Ioctl { fd, request, arg } => {
                self.eval_ioctl(pid, fd, request, arg, guest_fds, opened_kfds)
                    .await
            }
        }
    }
}
