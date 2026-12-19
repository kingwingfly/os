use super::boot_init::{
    mkfs_dm_cowfs, parse_bounded_ioctl_payload, parse_fsck_req_for_archive_or_loop,
    parse_mkfs_req_for_dm, repart_grow_dm_cowfs, repart_list_dm_cowfs,
};
use super::*;
use crate::Kernel;
use crate::cloudfs::{installed, page_batch_target, promised};
use abi::accelerator::{self, Operation, PathAt, Submit};
use abi::contract::{cowfs_ioctl, dm_ioctl, loop_ioctl};
use abi::{Batch, Bytes, Call, Errno, FICLONE, FdRef, OS_FD_CWD, OS_FD_ROOT};
use serde_json::{Value, json};
use std::rc::Rc;
use std::sync::Arc;
use vfs::loopdev::parse_loop_rdev;
use vfs::vblk::is_cowfs_or_blk_ioctl;
use vfs::{Cred, FileType, Filesystem, Identity, SetAttr, StartAnchor, Vfs};

impl Kernel {
    pub(super) async fn eval_fchmod(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        mode: u16,
    ) -> std::result::Result<Value, abi::Error> {
        let attr = SetAttr {
            mode: Some(mode),
            ..SetAttr::default()
        };
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let (file, cred) = {
                    let rt = self.vfs_rt.borrow();
                    let sess = rt.page_session(sid).ok_or(Errno::EBADF)?;
                    let file = sess
                        .page_fds
                        .get(&raw_fd)
                        .map(|e| e.file.clone())
                        .ok_or(Errno::EBADF)?;
                    let mut cred = sess.cred(0o022);
                    if page_sudo {
                        cred.identity = Identity::root();
                    }
                    (file, cred)
                };
                file.setattr_as(&cred, &attr).await?;
                return Ok(Value::Null);
            }
            return self
                .forward_server_call(
                    pid,
                    page_sudo,
                    Call::Fchmod {
                        fd: FdRef::Fd(raw_fd),
                        mode,
                    },
                )
                .await;
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Fchmod {
                fd: FdRef::Fd(sfd),
                mode,
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
        self.with_proc_scope(scope_pid, async { vfs.fsetattr(pid, raw_fd, &attr).await })
            .await?;
        Ok(Value::Null)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn eval_pread(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        fd: Option<FdRef>,
        path: Option<String>,
        offset: u64,
        count: u64,
        fd_refs: &[Option<u32>],
    ) -> std::result::Result<Value, abi::Error> {
        let cap = (count as usize).min(abi::INLINE_MAX as usize);
        if let Some(p) = path {
            let (file_ref, entry) = vfs
                .open_file(pid, StartAnchor::AtFdCwd, &p, abi::O_RDONLY, 0)
                .await?;
            if entry.metadata.is_dir() {
                let _ = file_ref.close().await;
                return Err(Errno::EISDIR.into());
            }
            let mut buf = vec![0u8; cap];
            let res = vfs
                .read_file_at_paced(pid, &file_ref, &mut buf, offset)
                .await;
            let meta = file_ref.metadata().await.ok();
            let _ = file_ref.close().await;
            let n = res?;
            buf.truncate(n);
            let mut st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
            let size = meta.map(|m| m.size).unwrap_or(st.size);
            st.size = size;
            self.fill_stat_names(vfs, pid, &mut st).await;
            return Ok(json!({ "data": Bytes(buf), "size": size, "stat": st }));
        }
        let raw_fd = parse_fd_ref(fd.ok_or(Errno::EBADF)?, fd_refs)?;
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let file = {
                    let rt = self.vfs_rt.borrow();
                    rt.page_session(sid)
                        .and_then(|s| s.page_fds.get(&raw_fd))
                        .map(|e| e.file.clone())
                        .ok_or(Errno::EBADF)?
                };
                let mut buf = vec![0u8; cap];
                let n = file.read_at(&mut buf, offset).await?;
                let size = file.metadata().await.map(|m| m.size).unwrap_or(n as u64);
                buf.truncate(n);
                return Ok(json!({ "data": Bytes(buf), "size": size }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                let call = Call::Pread {
                    fd: Some(FdRef::Fd(remote.fd)),
                    path: None,
                    offset,
                    count,
                };
                return remote.call(call, page_sudo).await.map_err(Into::into);
            }
            let call = Call::Pread {
                fd: Some(FdRef::Fd(raw_fd)),
                path: None,
                offset,
                count,
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let bytes_opt = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .and_then(|m| m.guest_dev_fds.get(&raw_fd))
                .and_then(|g| g.cached_read.clone());
            let Some(bytes) = bytes_opt else {
                return Err(Errno::EBADF.into());
            };
            let total = bytes.len() as u64;
            let slice = if offset >= total || cap == 0 {
                Vec::new()
            } else {
                let start = offset as usize;
                let end = (start + cap).min(bytes.len());
                bytes[start..end].to_vec()
            };
            return Ok(json!({ "data": Bytes(slice), "size": total }));
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Pread {
                fd: Some(FdRef::Fd(sfd)),
                path: None,
                offset,
                count,
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        if let Ok(fds) = vfs.process_fds(pid)
            && let Ok(file) = {
                let tbl = fds.borrow();
                tbl.get(raw_fd)
            }
        {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
            let mut buf = vec![0u8; cap];
            let (n, meta) = self
                .with_proc_scope(scope_pid, async {
                    let n = vfs.pread(pid, raw_fd, &mut buf, offset).await?;
                    let meta = file.metadata().await.ok();
                    Ok::<_, Errno>((n, meta))
                })
                .await?;
            let size = meta.map(|m| m.size).unwrap_or(n as u64);
            buf.truncate(n);
            return Ok(json!({ "data": Bytes(buf), "size": size }));
        }
        Err(Errno::EBADF.into())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn eval_pwrite(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        index: u64,
        data: Vec<u8>,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let entry = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.page_fds.get(&raw_fd))
                    .cloned()
                    .ok_or(Errno::EBADF)?;
                let offset = index.checked_mul(entry.chunk_size).ok_or(Errno::EFBIG)?;
                let written = entry.write(entry.file.cred(), &data, offset).await?;
                self.drain_pending_cgroup_effects().await;
                return Ok(json!({ "written": written }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                let call = Call::Pwrite {
                    fd: FdRef::Fd(remote.fd),
                    index,
                    data: Bytes(data),
                };
                return remote.call(call, page_sudo).await.map_err(Into::into);
            }
            let call = Call::Pwrite {
                fd: FdRef::Fd(raw_fd),
                index,
                data: Bytes(data),
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Pwrite {
                fd: FdRef::Fd(sfd),
                index,
                data: Bytes(data),
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        let has_raw_fd = vfs
            .process_fds(pid)
            .ok()
            .is_some_and(|fds| fds.borrow().get(raw_fd).is_ok());
        if has_raw_fd {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
            let offset = index.checked_mul(abi::INLINE_MAX).ok_or(Errno::EFBIG)?;
            let written = self
                .with_proc_scope(scope_pid, async {
                    vfs.pwrite(pid, raw_fd, &data, offset).await
                })
                .await?;
            self.drain_pending_cgroup_effects().await;
            return Ok(json!({ "written": written }));
        }
        Err(Errno::EBADF.into())
    }

    pub(super) async fn eval_inotify_add(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_sudo: bool,
        path: &str,
        mask: u32,
    ) -> std::result::Result<Value, abi::Error> {
        let (file_ref, entry) = vfs
            .open_file(pid, StartAnchor::AtFdCwd, path, abi::O_RDONLY, 0)
            .await?;
        let fstype = file_ref.mount_pin().map(|p| p.fstype());
        let cred = file_ref.cred().clone();
        let _ = file_ref.close().await;
        if fstype == Some(vfs::FsType::Cgroup2) {
            let wd = self
                .state
                .borrow_mut()
                .table
                .watches_mut()
                .add_watch(pid, path, mask)?;
            return Ok(json!(LOCAL_WATCH_WD_BASE + wd as u32));
        }
        if fstype != Some(vfs::FsType::Cloud) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if entry.metadata.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR.into());
        }
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        let cloud_path = cloud_mount
            .canonical_cloud_path(entry.handle.node)
            .unwrap_or_else(|| path.to_string());
        let handle = if cred.token.is_some() {
            let real_handle = cloud_mount.real_cloud_handle(&cred, &entry.handle).await?;
            (!real_handle.proof.is_empty()).then_some(real_handle)
        } else {
            None
        };
        self.forward_server_call(
            pid,
            page_sudo,
            Call::InotifyAddWatch {
                path: cloud_path,
                mask,
                handle,
            },
        )
        .await
    }

    pub(super) async fn cleanup_unmounted_cowfs(&self) -> vfs::Result<()> {
        let ctx = Rc::clone(&self.vfs_rt.borrow().cowfs_ctx);
        let pending = ctx.borrow().pending_close.clone();
        for fs in pending {
            fs.close_clean().await?;
        }
        ctx.borrow_mut().pending_close.retain(|fs| !fs.is_closed());
        crate::remote_volume_bridge::close_mounts(&ctx, false).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn eval_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_sudo: bool,
        raw_fd: u32,
        request: u32,
        mut arg: Value,
        fd_refs: &[Option<u32>],
    ) -> std::result::Result<Value, abi::Error> {
        if request >> 16 == 0x4755 {
            return Ok(self.gui_ioctl(vfs, pid, raw_fd, request, arg).await?);
        }
        if matches!(
            request,
            abi::overlay::tun_ioctl::TUNSETIFF
                | abi::overlay::tun_ioctl::TUNGETIFF
                | abi::overlay::tun_ioctl::TUNGETFEATURES
                | abi::overlay::tun_ioctl::TUN_IOC_INFO
                | abi::overlay::tun_ioctl::TUN_IOC_STATS
                | abi::overlay::tun_ioctl::TUN_IOC_SET_MTU
        ) {
            return self.tun_ioctl(vfs, pid, raw_fd, request, arg).await;
        }
        if crate::ext_bridge::is_ext_ioctl(request) {
            return Box::pin(self.ext_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if crate::homed_bridge::is_homed_ioctl(request) {
            return Box::pin(self.homed_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::boot_ctl::is_boot_ctl_ioctl(request) {
            return Box::pin(self.boot_ctl_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::tpm_ctl::is_tpm_ctl_ioctl(request) {
            return Box::pin(self.tpm_ctl_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::io_uring::is_io_uring_ioctl(request) {
            return Box::pin(self.io_uring_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if matches!(
            request,
            abi::sysroot::CLOUD_CTL_IOCTL | abi::sysroot::CLOUD_ATTACH_IOCTL
        ) {
            let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
            if file.access() == vfs::Access::Path {
                return Err(Errno::EBADF.into());
            }
            return self.cloud_ctl_ioctl(vfs, pid, raw_fd, request, arg).await;
        }
        if request == abi::export_ctl::EXPORT_DIR_IOCTL {
            let unit = crate::export_bridge::ServiceGrant {
                peer: self.kernel_peer_cred(pid)?,
                export_impersonate: self.is_service_image(pid, "exportd"),
            };
            let call = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            let relay = crate::cloudfs::installed("exportRelayCall")
                .ok()
                .map(|(_, f)| f);
            return Ok(self
                .export_dir_ioctl(&self.exports, &unit, raw_fd, call, relay.as_ref())
                .await?);
        }
        // Cowfs range cloning also accepts bind aliases of the same volume.
        if request == FICLONE || request == cowfs_ioctl::FICLONERANGE {
            let (src_fd, range) = if request == FICLONE {
                let src_ref: FdRef =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                (parse_fd_ref(src_ref, fd_refs)?, None)
            } else {
                if let Some(obj) = arg.as_object_mut()
                    && let Some(sf) = obj.get("src_fd").cloned()
                {
                    let src_ref: FdRef =
                        serde_json::from_value(sf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                    obj.insert("src_fd".to_string(), json!(parse_fd_ref(src_ref, fd_refs)?));
                }
                let req: abi::volume::FileCloneRangeReq =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                (req.src_fd, Some(req))
            };
            let fds = vfs.process_fds(pid)?;
            let (src_file, dst_file) = {
                let tbl = fds.borrow();
                (tbl.get(src_fd)?, tbl.get(raw_fd)?)
            };
            let src_pin = src_file.mount_pin().ok_or(Errno::EBADF)?;
            let dst_pin = dst_file.mount_pin().ok_or(Errno::EBADF)?;
            if !dst_file.access().writes() || !src_file.access().reads() {
                return Err(Errno::EBADF.into());
            }
            if let Some(range) = range
                && (src_pin.fstype() == vfs::FsType::Cowfs
                    || range.src_offset != 0
                    || range.dest_offset != 0
                    || range.src_length != 0)
            {
                vfs.ficlone_range(pid, raw_fd, range).await?;
                return Ok(Value::Null);
            }
            if src_pin.fstype() != vfs::FsType::Cloud {
                vfs.ficlone(pid, raw_fd, src_fd).await?;
                return Ok(Value::Null);
            }
            if src_pin.fs().id() != dst_pin.fs().id() {
                return Err(Errno::EXDEV.into());
            }
            if dst_pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            let cloud_mount = {
                let rt = self.vfs_rt.borrow();
                let want_id = src_pin.fs().id();
                if rt.cloud_mount.id() == want_id {
                    Rc::clone(&rt.cloud_mount)
                } else {
                    rt.extra_cloud_mounts
                        .values()
                        .find(|drv| drv.id() == want_id)
                        .cloned()
                        .ok_or(Errno::EXDEV)?
                }
            };
            cloud_mount
                .clone_file(
                    pid,
                    dst_file.cred(),
                    src_file.open_ref(),
                    dst_file.open_ref(),
                )
                .await?;
            return Ok(Value::Null);
        }

        // 1a-dm. Local `/dev/mapper/control` dm-crypt ioctls (`DM_*`).
        if matches!(
            request,
            dm_ioctl::DM_DEV_CREATE
                | dm_ioctl::DM_DEV_REMOVE
                | dm_ioctl::DM_DEV_STATUS
                | dm_ioctl::DM_LIST_DEVICES
        ) {
            struct DmArgGuard(Value);
            impl Drop for DmArgGuard {
                fn drop(&mut self) {
                    if let Some(obj) = self.0.as_object_mut()
                        && let Some(Value::String(s)) = obj.get_mut("volume_key_b64")
                    {
                        zeroize::Zeroize::zeroize(s);
                    }
                }
            }
            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
            let mut arg_guard = DmArgGuard(arg);
            if request == dm_ioctl::DM_DEV_CREATE
                && let Some(obj) = arg_guard.0.as_object_mut()
                && let Some(bf) = obj.get("backing_fd").cloned()
            {
                let backing_ref: FdRef =
                    serde_json::from_value(bf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                obj.insert(
                    "backing_fd".to_string(),
                    json!(parse_fd_ref(backing_ref, fd_refs)?),
                );
            }
            let payload = zeroize::Zeroizing::new(if arg_guard.0.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg_guard.0).map_err(|_| abi::Error::from(Errno::EINVAL))?
            });
            drop(arg_guard);
            let reply_bytes = dm_reg.ioctl_fd(vfs, pid, raw_fd, request, &payload).await?;
            drop(payload);
            let val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            return Ok(val);
        }

        // 1a. Local `/dev/loop-control` and `/dev/loop0..7` ioctls (`LOOP_*`).
        if matches!(
            request,
            loop_ioctl::LOOP_SET_FD
                | loop_ioctl::LOOP_CLR_FD
                | loop_ioctl::LOOP_GET_STATUS64
                | loop_ioctl::LOOP_CTL_ADD
                | loop_ioctl::LOOP_CTL_REMOVE
                | loop_ioctl::LOOP_CTL_GET_FREE
        ) {
            let loop_reg = Rc::clone(&self.vfs_rt.borrow().loop_reg);
            let payload = if request == loop_ioctl::LOOP_SET_FD {
                let backing_ref: FdRef =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                let backing_fd = parse_fd_ref(backing_ref, fd_refs)?;
                serde_json::to_vec(&backing_fd).map_err(|_| abi::Error::from(Errno::EINVAL))?
            } else if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
            };
            let reply_bytes = loop_reg
                .ioctl_fd(vfs, pid, raw_fd, request, &payload)
                .await?;
            let val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            return Ok(val);
        }

        // 1b. Local `/dev/vdN`, mounted `FsType::Cowfs` dir, `/dev/loopN` archive fsck/mkfs, and
        //     `cowfsck --archive` regular-file verification (`BLK_*`, `COWFS_IOC_*`).
        if is_cowfs_or_blk_ioctl(request) {
            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST
                || request == cowfs_ioctl::COWFS_IOC_REPART_GROW
            {
                let cred = vfs.process_cred(pid)?;
                let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
                if file.access() == vfs::Access::Path {
                    return Err(Errno::EBADF.into());
                }
                if !file.is_virtual() {
                    let meta = file.metadata_as(&cred).await?;
                    if meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST {
                                if !file.access().reads() && cred.identity.id != 0 {
                                    return Err(Errno::EBADF.into());
                                }
                                let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                                let resp = repart_list_dm_cowfs(&dm_reg, dm_name).await?;
                                return serde_json::to_value(resp)
                                    .map_err(|_| abi::Error::from(Errno::EIO));
                            }
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                            let grow_req: abi::volume::RepartGrowReq =
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?;
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let resp = repart_grow_dm_cowfs(&dm_reg, dm_name, &grow_req).await?;
                            return serde_json::to_value(resp)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                        if request == cowfs_ioctl::COWFS_IOC_REPART_GROW
                            && let Some(vd_name) = vfs::vblk::parse_vblk_rdev(rdev)
                        {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                            let grow_req: abi::volume::RepartGrowReq =
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?;
                            grow_req
                                .validate()
                                .map_err(|msg| abi::Error::because(Errno::EINVAL, msg))?;
                            let vblk_chk = Rc::clone(&self.vfs_rt.borrow().vblk);
                            vblk_chk.device_for_rdev(rdev)?;
                            let target_vol = grow_req.volume.clone().or_else(|| {
                                vblk_chk.get(vd_name).map(|d| d.volume_id().to_string())
                            });
                            if let Some(ref vol_id) = target_vol {
                                let mounted_fs = {
                                    let rt = self.vfs_rt.borrow();
                                    rt.root_cowfs
                                        .as_ref()
                                        .filter(|f| !f.is_closed() && f.volume_id().0 == *vol_id)
                                        .cloned()
                                        .or_else(|| {
                                            rt.esp_cowfs
                                                .as_ref()
                                                .filter(|f| {
                                                    !f.is_closed() && f.volume_id().0 == *vol_id
                                                })
                                                .cloned()
                                        })
                                        .or_else(|| {
                                            rt.dps_cowfs
                                                .iter()
                                                .find(|f| {
                                                    !f.is_closed() && f.volume_id().0 == *vol_id
                                                })
                                                .cloned()
                                        })
                                        .or_else(|| {
                                            rt.cowfs_ctx
                                                .borrow()
                                                .active_volumes
                                                .get(vol_id)
                                                .filter(|f| !f.is_closed())
                                                .cloned()
                                        })
                                };
                                if let Some(fs) = mounted_fs {
                                    let resp =
                                        cowfs::ioctl::apply_repart_grow_on_fs(&fs, &grow_req)
                                            .await?;
                                    return serde_json::to_value(resp)
                                        .map_err(|_| abi::Error::from(Errno::EIO));
                                }
                            }
                        }
                    }
                }
            }

            // Check `BLK_PROBE` / `BLK_GET_GEOMETRY` on `/dev/mapper/<name>`, `/dev/loopN`
            // (refuse `COWFS_IOC_MKFS` with `EROFS`/`ENOTBLK`; support `COWFS_IOC_FSCK` on bound
            // archive), `--archive` regular file `COWFS_IOC_FSCK`, and active-mount `EBUSY` guard
            // for `COWFS_IOC_MKFS` (including RO-mounted volumes).
            if matches!(
                request,
                cowfs_ioctl::COWFS_IOC_MKFS
                    | cowfs_ioctl::COWFS_IOC_FSCK
                    | cowfs_ioctl::BLK_PROBE
                    | cowfs_ioctl::BLK_GET_GEOMETRY
            ) {
                let cred = vfs.process_cred(pid)?;
                let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
                if file.access() == vfs::Access::Path {
                    return Err(Errno::EBADF.into());
                }
                let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                if !file.is_virtual() {
                    let meta = file.metadata_as(&cred).await?;
                    if matches!(
                        request,
                        cowfs_ioctl::BLK_PROBE | cowfs_ioctl::BLK_GET_GEOMETRY
                    ) && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if vfs::dmcrypt::is_dm_control_rdev(rdev) {
                            return Err(Errno::ENOTTY.into());
                        }
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return Err(Errno::EBADF.into());
                            }
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let dm_dev = dm_reg.get_device(dm_name).ok_or(Errno::ENODEV)?;
                            if request == cowfs_ioctl::BLK_PROBE {
                                let clock: cowfs::CowFsClock =
                                    Rc::new(crate::cowfs_bridge::now_timespec);
                                let resp = cowfs::probe_dm_device(dm_dev, dm_name, clock).await?;
                                return serde_json::to_value(resp)
                                    .map_err(|_| abi::Error::from(Errno::EIO));
                            }
                            let geom = cowfs::dm_geometry(&dm_dev, dm_name);
                            return serde_json::to_value(geom)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if matches!(
                        request,
                        cowfs_ioctl::COWFS_IOC_MKFS | cowfs_ioctl::COWFS_IOC_FSCK
                    ) && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                        && let Some(loop_idx) = parse_loop_rdev(rdev)
                    {
                        let loop_reg = Rc::clone(&self.vfs_rt.borrow().loop_reg);
                        if request == cowfs_ioctl::COWFS_IOC_MKFS {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            if loop_reg.is_bound_read_only(loop_idx) {
                                return Err(Errno::EROFS.into());
                            }
                            return Err(Errno::ENOTBLK.into());
                        }
                        if !file.access().reads() && cred.identity.id != 0 {
                            return Err(Errno::EBADF.into());
                        }
                        let _fsck_req = parse_fsck_req_for_archive_or_loop(&raw_payload, true)?;
                        let (backing_file, _ro, _fmt, file_name) =
                            loop_reg.backing_file(loop_idx)?;
                        let resp = cowfs::verify_archive_file(
                            Rc::new(cowfs::FileRefArchiveReader(backing_file)),
                            &file_name,
                        )
                        .await?;
                        return serde_json::to_value(&resp)
                            .map_err(|_| abi::Error::from(Errno::EIO));
                    }
                    if request == cowfs_ioctl::COWFS_IOC_FSCK && meta.file_type == FileType::File {
                        let fsck_req = parse_fsck_req_for_archive_or_loop(&raw_payload, false)?;
                        if fsck_req.archive {
                            if !file.access().reads() {
                                return Err(Errno::EBADF.into());
                            }
                            let label = vfs
                                .readlinkat(
                                    pid,
                                    StartAnchor::Root,
                                    &format!("/proc/self/fd/{raw_fd}"),
                                )
                                .await
                                .unwrap_or_else(|_| format!("fd:{raw_fd}"));
                            let resp = cowfs::verify_archive_file(
                                Rc::new(cowfs::FileRefArchiveReader(file)),
                                &label,
                            )
                            .await?;
                            return serde_json::to_value(&resp)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if request == cowfs_ioctl::COWFS_IOC_MKFS
                        && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if vfs::dmcrypt::is_dm_control_rdev(rdev) {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            return Err(Errno::ENOTBLK.into());
                        }
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let mkfs_req = parse_mkfs_req_for_dm(&raw_payload)?;
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let info = mkfs_dm_cowfs(
                                &dm_reg,
                                dm_name,
                                &mkfs_req,
                                crate::cowfs_bridge::now_timespec(),
                            )
                            .await?;
                            return serde_json::to_value(info)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if request == cowfs_ioctl::COWFS_IOC_MKFS
                        && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                        && let Some(vd_name) = vfs::vblk::parse_vblk_rdev(rdev)
                    {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM.into());
                        }
                        let vblk_chk = Rc::clone(&self.vfs_rt.borrow().vblk);
                        if arg.get("remote").is_some() {
                            vblk_chk.device_for_rdev(rdev)?;
                            let request = serde_json::from_slice::<
                                abi::remote_volume::RemoteDeviceFormat,
                            >(&raw_payload)
                            .map_err(|_| Errno::EINVAL)?
                            .remote;
                            let id = request.volume.clone().ok_or(Errno::EINVAL)?;
                            let info = crate::remote_volume_bridge::format_remote_cowfs(
                                self.state.clone(),
                                pid,
                                &cred,
                                &id,
                                request,
                            )
                            .await?;
                            return serde_json::to_value(info).map_err(|_| Errno::EIO.into());
                        }
                        let dev = vblk_chk.device_for_rdev(rdev)?;
                        if !dev.is_raw_block() {
                            let mkfs_req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
                                abi::volume::CowfsMkfsReq::default()
                            } else {
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?
                            };
                            let target_vol = mkfs_req.volume.clone().or_else(|| {
                                vblk_chk.get(vd_name).map(|d| d.volume_id().to_string())
                            });
                            if let Some(ref target_vol) = target_vol {
                                let rt = self.vfs_rt.borrow();
                                let root_mounted = rt.root_cowfs.as_ref().is_some_and(|r| {
                                    !r.is_closed() && r.volume_id().0 == *target_vol
                                });
                                let sec_mounted =
                                    rt.cowfs_ctx.borrow().has_mounted_volume(target_vol);
                                if root_mounted || sec_mounted {
                                    return Err(Errno::EBUSY.into());
                                }
                            }
                        }
                    }
                }
            }

            if (request == cowfs_ioctl::COWFS_IOC_SEND
                || request == cowfs_ioctl::COWFS_IOC_RECEIVE
                || request == cowfs_ioctl::COWFS_IOC_OCI_IMPORT
                || request == cowfs_ioctl::COWFS_IOC_OCI_EXPORT)
                && let Some(obj) = arg.as_object_mut()
                && let Some(sf) = obj.get("stream_fd").cloned()
            {
                let stream_ref: FdRef =
                    serde_json::from_value(sf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                obj.insert(
                    "stream_fd".to_string(),
                    json!(parse_fd_ref(stream_ref, fd_refs)?),
                );
            }

            let vblk = Rc::clone(&self.vfs_rt.borrow().vblk);
            let payload = if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
            };
            let reply_bytes = if request == cowfs_ioctl::COWFS_IOC_OCI_PUSH
                || request == cowfs_ioctl::COWFS_IOC_OCI_PULL
            {
                let is_push = request == cowfs_ioctl::COWFS_IOC_OCI_PUSH;
                let ref_str = arg
                    .get("reference")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| abi::Error::from(Errno::EINVAL))?;
                let oci_ref = os_oci::OciReference::parse(ref_str)
                    .ok_or_else(|| abi::Error::from(Errno::EINVAL))?;
                let cred = vfs.process_cred(pid)?;
                let requested_tenant =
                    crate::oci_bridge::extract_oci_ioctl_requested_tenant(&arg, is_push)?;
                let tenant = {
                    let st = self.state.borrow();
                    let proc = st.table.proc(pid);
                    let eff_cap = st.effective_proc_scope_cap(pid);
                    crate::oci_bridge::resolve_oci_ioctl_tenant(
                        requested_tenant,
                        proc.and_then(|p| p.cred.remote.as_ref().map(|r| &r.scope)),
                        eff_cap.as_ref(),
                        st.cloud_session.as_ref().map(|cs| &cs.scope),
                        st.cloud_session.as_ref().map(|cs| cs.cloud_uid),
                    )?
                };
                let transport = crate::oci_bridge::BrowserOciTransport::derive(
                    self.state.clone(),
                    Some(pid),
                    &cred,
                    &oci_ref.repo,
                    is_push,
                    tenant,
                )
                .await?;
                vblk.ioctl_fd_stream(
                    vfs,
                    pid,
                    raw_fd,
                    request,
                    &payload,
                    vfs::vblk::IoctlStream::Oci(Rc::new(transport)),
                )
                .await?
            } else {
                vblk.ioctl_fd(vfs, pid, raw_fd, request, &payload).await?
            };
            let mut val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST
                && let Ok(mut list_resp) =
                    serde_json::from_value::<abi::volume::RepartListResp>(val.clone())
            {
                let rt = self.vfs_rt.borrow();
                for v in &mut list_resp.volumes {
                    let is_mounted = rt
                        .root_cowfs
                        .as_ref()
                        .is_some_and(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt
                            .esp_cowfs
                            .as_ref()
                            .is_some_and(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt
                            .dps_cowfs
                            .iter()
                            .any(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt.cowfs_ctx.borrow().has_mounted_volume(&v.volume);
                    if is_mounted {
                        v.mounted = true;
                    }
                }
                val = serde_json::to_value(&list_resp).map_err(|_| abi::Error::from(Errno::EIO))?;
            }
            return Ok(val);
        }

        // 1b. Guest (cloud-signed-out) remote device ioctl (`/dev/snd/*`).
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let entry = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .and_then(|m| m.guest_dev_fds.get(&raw_fd).cloned())
                .ok_or(Errno::EBADF)?;
            let sfd = match entry.server_fd {
                Some(fd) => fd,
                None => {
                    let opened = self
                        .guest_page_sys_call(Call::Open {
                            path: entry.path.clone(),
                            flags: abi::O_RDONLY,
                            mode: 0,
                            size: None,
                            sha256: None,
                            version: None,
                        })
                        .await?;
                    let fd = opened["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                    if let Some(g) = self
                        .vfs_rt
                        .borrow_mut()
                        .proc_meta
                        .get_mut(&pid)
                        .and_then(|m| m.guest_dev_fds.get_mut(&raw_fd))
                    {
                        g.server_fd = Some(fd);
                    }
                    fd
                }
            };
            return self
                .guest_page_sys_call(Call::Ioctl {
                    fd: FdRef::Fd(sfd),
                    request,
                    arg,
                })
                .await;
        }

        // 2. `/dev/archive` & `/dev/media` (`accelerator::SUBMIT`): translate `PathAt.directory`
        //    client descriptors (`kfd`, `OS_FD_CWD`, `OS_FD_ROOT`) into `PathAt.open` (`OpenRef`)
        //    for `CloudFs`, or a temporary server `O_PATH | O_DIRECTORY` fd for system `/usr`
        //    `ImageFs` directories!
        let (target_rc_opt, mut target_fd, mut active_sysroot, attenuated_dev) =
            if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
                let (trc, att) = self.resolve_process_server_fd_target(pid, raw_fd)?;
                let (sfd, sr) = {
                    let t = trc.borrow();
                    (t.effective_sfd, t.sysroot.clone())
                };
                (Some(trc), sfd, sr, att)
            } else {
                (None, raw_fd, None, None)
            };
        let mut temp_usr_fds: Vec<u32> = Vec::new();
        let mut temp_usr_sysroot: Option<(String, u64)> = None;
        let ioctl_res = async {
            // High #1 (`U-10`): ioctls that resolve external paths or authorize privileged
            // control mutations under the server request token (`accelerator::SUBMIT`,
            // `accelerator::CONFIGURE`, and non-`"status"`
            // `abi::system::CONTROL`) must NEVER delegate a sender's identity to a
            // cloud-denied or lower-privileged receiver. Fail closed with `EACCES` unless
            // the receiver is active, has `cloud_access`, the owner's token is live and
            // unrevoked, and `(uid, gid, groups)` match identically.
            let requires_identity_match = request == accelerator::SUBMIT
                || request == accelerator::CONFIGURE
                || (request == abi::system::CONTROL
                    && arg.get("op").and_then(|v| v.as_str()) != Some("status"));
            if requires_identity_match
                && let Some((owner_pid, owner_tok)) = &attenuated_dev
                && !self.attenuated_owner_identity_matches(pid, *owner_pid, owner_tok)
            {
                return Err(Errno::EACCES.into());
            }
            if request == accelerator::SUBMIT {
                let mut submit: Submit =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                // R2-3: Resolve every Cloud `PathAt` across `rt.cloud_mount` AND
                // `rt.extra_cloud_mounts`, enforcing that all Cloud operands share one claim DO.
                let mut seen_cloud_fs: Option<(vfs::FsId, Option<(String, u64)>)> = None;
                let mut deferred_usr: Vec<(usize, String)> = Vec::new();
                let mut record_cloud =
                    |info: AccelPathResolved, idx: usize| -> Result<(), abi::Error> {
                        match info {
                            AccelPathResolved::Cloud(fs_id, sr) => {
                                if let Some((ref prev_id, _)) = seen_cloud_fs {
                                    if prev_id != &fs_id {
                                        return Err(Errno::EXDEV.into());
                                    }
                                } else {
                                    seen_cloud_fs = Some((fs_id, sr));
                                }
                            }
                            AccelPathResolved::Usr(usr_dir_path) => {
                                deferred_usr.push((idx, usr_dir_path));
                            }
                        }
                        Ok(())
                    };
                match &mut submit.operation {
                    Operation::Create { output, inputs, .. } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, output, true).await?;
                        record_cloud(r, 0)?;
                        for (i, inp) in inputs.iter_mut().enumerate() {
                            let r = self
                                .rewrite_accel_path_at(vfs, pid, &mut inp.source, false)
                                .await?;
                            record_cloud(r, i + 1)?;
                        }
                    }
                    Operation::Extract {
                        source,
                        destination,
                        ..
                    } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, source, false).await?;
                        record_cloud(r, 0)?;
                        let r = self
                            .rewrite_accel_path_at(vfs, pid, destination, true)
                            .await?;
                        record_cloud(r, 1)?;
                    }
                    Operation::List { source, .. } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, source, false).await?;
                        record_cloud(r, 0)?;
                    }
                    Operation::Faststart { file } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, file, true).await?;
                        record_cloud(r, 0)?;
                    }
                }
                let want_sysroot = seen_cloud_fs.as_ref().and_then(|(_, sr)| sr.clone());
                if want_sysroot != active_sysroot {
                    let Some(ref trc) = target_rc_opt else {
                        return Err(Errno::EXDEV.into());
                    };
                    let dev_path = trc.borrow().dev_path.clone().ok_or(Errno::EXDEV)?;
                    let open_dev = Call::Open {
                        path: dev_path,
                        flags: abi::O_RDWR,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    };
                    let want_ref = want_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
                    let reopened = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, open_dev, want_ref,
                            )
                            .await?
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, open_dev, want_ref)
                                .await?
                        }
                    };
                    let new_sfd = reopened["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                    let (old_sfd, old_sr) = {
                        let mut t = trc.borrow_mut();
                        let prev_sfd = t.effective_sfd;
                        let prev_sr = t.sysroot.clone();
                        t.effective_sfd = new_sfd;
                        t.sysroot = want_sysroot.clone();
                        (prev_sfd, prev_sr)
                    };
                    let old_ref = old_sr.as_ref().map(|(s, g)| (s.as_str(), *g));
                    let close_old = Call::Close {
                        fd: FdRef::Fd(old_sfd),
                    };
                    let _ = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, close_old, old_ref,
                            )
                            .await
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, close_old, old_ref)
                                .await
                        }
                    };
                    target_fd = new_sfd;
                    active_sysroot = want_sysroot;
                }
                temp_usr_sysroot = active_sysroot.clone();
                let sr_ref = active_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
                for (idx, usr_dir_path) in deferred_usr {
                    let open_call = Call::Open {
                        path: usr_dir_path,
                        flags: abi::O_PATH | abi::O_DIRECTORY,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    };
                    let opened = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, open_call, sr_ref,
                            )
                            .await?
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, open_call, sr_ref)
                                .await?
                        }
                    };
                    let server_fd = opened
                        .get("fd")
                        .and_then(|v| v.as_u64())
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| abi::Error::from(Errno::EIO))?;
                    temp_usr_fds.push(server_fd);
                    let pat = match &mut submit.operation {
                        Operation::Create { output, inputs, .. } => {
                            if idx == 0 {
                                output
                            } else {
                                &mut inputs[idx - 1].source
                            }
                        }
                        Operation::Extract {
                            source,
                            destination,
                            ..
                        } => {
                            if idx == 0 {
                                source
                            } else {
                                destination
                            }
                        }
                        Operation::List { source, .. } => source,
                        Operation::Faststart { file } => file,
                    };
                    pat.open = None;
                    pat.directory = server_fd;
                }
                arg = serde_json::to_value(submit).map_err(|_| abi::Error::from(Errno::EIO))?;
            }

            let ioctl_call = Call::Ioctl {
                fd: FdRef::Fd(target_fd),
                request,
                arg,
            };
            let sr_ref = active_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            match &attenuated_dev {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        *owner_pid, owner_tok, ioctl_call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, ioctl_call, sr_ref)
                        .await
                }
            }
        }
        .await;
        let usr_sr_ref = temp_usr_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        for sfd in temp_usr_fds {
            let close_call = Call::Close { fd: FdRef::Fd(sfd) };
            let _ = match &attenuated_dev {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        *owner_pid, owner_tok, close_call, usr_sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, close_call, usr_sr_ref)
                        .await
                }
            };
        }
        ioctl_res
    }

    pub(super) fn attenuated_owner_identity_matches(
        &self,
        pid: u32,
        owner_pid: u32,
        owner_tok: &str,
    ) -> bool {
        if self.vfs_rt.borrow().cloud_mount.is_pid_cloud_denied(pid) {
            return false;
        }
        let st = self.state.borrow();
        if st.pending_revocations.iter().any(|t| t == owner_tok) {
            return false;
        }
        let (Some(recv), Some(owner)) = (st.table.proc(pid), st.table.proc(owner_pid)) else {
            return false;
        };
        recv.state != abi::ProcState::Zombie
            && owner.state != abi::ProcState::Zombie
            && recv.cred.cloud_access
            && owner.cred.cloud_access
            && owner
                .cred
                .remote
                .as_ref()
                .is_some_and(|r| r.token == owner_tok)
            && recv.cred.identity.id == owner.cred.identity.id
            && recv.cred.identity.group == owner.cred.identity.group
            && recv.cred.identity.groups == owner.cred.identity.groups
    }

    pub(super) async fn rewrite_accel_path_at(
        &self,
        vfs: &Vfs,
        pid: u32,
        pat: &mut PathAt,
        mutating: bool,
    ) -> std::result::Result<AccelPathResolved, abi::Error> {
        pat.open = None;
        let (cloud_mount, usr_fs_id) = {
            let rt = self.vfs_rt.borrow();
            (Rc::clone(&rt.cloud_mount), rt.usr_fs_id.clone())
        };
        let dir_fd = pat.directory as i32;
        let (pin, handle, open_ref) = if dir_fd == OS_FD_ROOT {
            let fs_ctx = vfs.process_fs_context(pid)?;
            let root_anchor = fs_ctx.borrow().root.clone();
            (
                root_anchor.pin,
                root_anchor.handle,
                root_anchor.open.open_ref().clone(),
            )
        } else if dir_fd == OS_FD_CWD || dir_fd == -100 {
            let fs_ctx = vfs.process_fs_context(pid)?;
            let cwd_anchor = fs_ctx.borrow().cwd.clone();
            (
                cwd_anchor.pin,
                cwd_anchor.handle,
                cwd_anchor.open.open_ref().clone(),
            )
        } else {
            let fds = vfs.process_fds(pid)?;
            let dir_file = fds.borrow().get(pat.directory)?;
            let pin = dir_file.mount_pin().ok_or(Errno::EXDEV)?.clone();
            (pin, dir_file.handle().clone(), dir_file.open_ref().clone())
        };

        if pin.fs().id() == &usr_fs_id {
            if mutating {
                return Err(Errno::EROFS.into());
            }
            if cloud_mount.is_pid_cloud_denied(pid) {
                return Err(Errno::EACCES.into());
            }
            let fs = pin.fs();
            let root_cred = Cred::root();
            let meta = fs.metadata(&root_cred, &handle).await?;
            if !meta.is_dir() {
                return Err(Errno::ENOTDIR.into());
            }
            let mut parts = Vec::new();
            let mut cur = handle;
            let mut seen = std::collections::HashSet::from([cur.node]);
            while let Some((parent_entry, name)) = fs.parent(&root_cred, &cur).await? {
                parts.push(name);
                if !seen.insert(parent_entry.handle.node) {
                    return Err(Errno::ESTALE.into());
                }
                cur = parent_entry.handle;
            }
            parts.reverse();
            let usr_dir_path = if parts.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", parts.join("/"))
            };
            if usr_dir_path != "/usr" && !usr_dir_path.starts_with("/usr/") {
                return Err(Errno::EXDEV.into());
            }
            return Ok(AccelPathResolved::Usr(usr_dir_path));
        }

        if pin.fstype() != vfs::FsType::Cloud {
            return Err(Errno::EXDEV.into());
        }
        if mutating && pin.effective_rdonly() {
            return Err(Errno::EROFS.into());
        }
        let driver = self
            .cloud_driver_for_fs_id(pin.fs().id())
            .ok_or(Errno::EXDEV)?;
        let sysroot_pin = match (
            driver.connector().sysroot_id(),
            driver.connector().claim_generation(),
        ) {
            (Some(sr), Some(claim_gen)) if claim_gen >= 1 => Some((sr.to_owned(), claim_gen)),
            (Some(_), _) => return Err(Errno::EINVAL.into()),
            (None, _) => None,
        };
        let real_open = driver.real_cloud_open_ref(&open_ref).ok_or(Errno::EBADF)?;
        pat.open = Some(real_open);
        Ok(AccelPathResolved::Cloud(driver.id().clone(), sysroot_pin))
    }

    pub(super) async fn forward_server_call(
        &self,
        pid: u32,
        page_sudo: bool,
        call: Call,
    ) -> std::result::Result<Value, abi::Error> {
        self.forward_server_call_on_sysroot(pid, page_sudo, call, None)
            .await
    }

    pub(super) async fn forward_server_call_on_sysroot(
        &self,
        pid: u32,
        page_sudo: bool,
        call: Call,
        sysroot: Option<(&str, u64)>,
    ) -> std::result::Result<Value, abi::Error> {
        let fs_session = self.fs_session_for_sysroot(sysroot);
        let is_page_call = page_sudo || pid >= SCOPED_PAGE_PID_BASE;
        if !is_page_call {
            let existing_rem = self
                .state
                .borrow()
                .table
                .proc(pid)
                .and_then(|p| p.cred.remote.clone());
            let rem = if let Some(rem) = existing_rem {
                let allowed = if rem.cloud_access {
                    true
                } else if !rem.scope.devices.is_empty() {
                    match &call {
                        Call::Open { path, .. } => path
                            .strip_prefix("/dev/")
                            .and_then(|rest| rest.split('/').next())
                            .is_some_and(|driver| rem.scope.allows_device(driver)),
                        Call::Close { .. }
                        | Call::Pread { .. }
                        | Call::Pwrite { .. }
                        | Call::Ioctl { .. }
                        | Call::Discard { .. } => true,
                        _ => false,
                    }
                } else {
                    false
                };
                if !allowed {
                    return Err(Errno::EACCES.into());
                }
                rem
            } else {
                if self.vfs_rt.borrow().cloud_mount.is_pid_cloud_denied(pid)
                    || self
                        .state
                        .borrow()
                        .table
                        .proc(pid)
                        .is_some_and(|p| !p.cred.cloud_access)
                {
                    return Err(Errno::EACCES.into());
                }
                let rem = crate::lazy_mint_remote_cred(&self.state, pid).await?;
                self.sync_vfs_proc_creds(pid);
                rem
            };
            let tok = rem.token;
            let instance_id = self.state.borrow().instance_id.clone();
            let batch = Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: Some(pid),
                process: Some(tok.clone()),
            };
            let Ok((global, post)) = installed("cloudFsPost") else {
                return Err(Errno::ENOTCONN.into());
            };
            let body = serde_json::to_vec(&batch)
                .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            let headers = js_sys::Object::new();
            let _ =
                js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
            js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &tok.into())
                .map_err(|_| Errno::EIO)?;
            if !instance_id.is_empty() {
                js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &instance_id.into())
                    .map_err(|_| Errno::EIO)?;
            }
            if let Some((sr_id, claim_gen)) = sysroot {
                if claim_gen == 0 {
                    return Err(Errno::EINVAL.into());
                }
                js_sys::Reflect::set(&headers, &"X-OS-Sysroot".into(), &sr_id.into())
                    .map_err(|_| Errno::EIO)?;
                js_sys::Reflect::set(
                    &headers,
                    &"X-OS-Sysroot-Generation".into(),
                    &claim_gen.to_string().into(),
                )
                .map_err(|_| Errno::EIO)?;
            }
            if let Some((ref sid, ref secret)) = fs_session
                && !sid.is_empty()
                && !secret.is_empty()
            {
                let _ = js_sys::Reflect::set(&headers, &"X-Fs-Session".into(), &sid.into());
                let _ = js_sys::Reflect::set(&headers, &"X-Fs-Secret".into(), &secret.into());
            }
            let arr = js_sys::Uint8Array::from(body.as_slice());
            let answer = post
                .call3(&global, &"/api/sys".into(), &headers, &arr)
                .map_err(|_| abi::Error::from(Errno::EIO))?;
            let reply = promised(answer).await?;
            let status = js_sys::Reflect::get(&reply, &"status".into())
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u16;
            let raw = js_sys::Reflect::get(&reply, &"body".into())
                .map_err(|_| abi::Error::from(Errno::EIO))?;
            let bytes = js_sys::Uint8Array::new(&raw).to_vec();
            if status != 200 {
                let text = String::from_utf8_lossy(&bytes);
                if let Ok(err_val) = serde_json::from_str::<Value>(&text)
                    && let Some(code) = err_val["errno"].as_str()
                    && let Ok(parsed) =
                        serde_json::from_value::<Errno>(Value::String(code.to_string()))
                {
                    return Err(abi::Error::because(
                        parsed,
                        err_val["error"].as_str().unwrap_or(""),
                    ));
                }
                return Err(abi::Error::because(Errno::EIO, text.into_owned()));
            }
            let res: abi::Results = serde_json::from_slice(&bytes)
                .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            return res
                .results
                .into_iter()
                .next()
                .ok_or_else(|| abi::Error::from(Errno::EIO))?
                .into_result();
        }
        if installed("pageSysPost").is_ok() {
            let mut res = page_batch_target(
                Batch {
                    calls: vec![call],
                    umask: None,
                    sudo: page_sudo,
                    pid: None,
                    process: None,
                },
                fs_session.as_ref().map(|(s, k)| (s.as_str(), k.as_str())),
                None,
                None,
                sysroot,
            )
            .await?;
            return res.pop().ok_or(Errno::EIO)?.into_result();
        }
        Err(Errno::ENOSYS.into())
    }
}

pub(super) enum AccelPathResolved {
    Cloud(vfs::FsId, Option<(String, u64)>),
    Usr(String),
}
