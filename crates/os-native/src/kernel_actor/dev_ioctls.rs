use super::boot_policy::builtin_app_id_for_gui_service;
use super::boot_policy::compute_native_peer_grants;
use super::loop_run::mkfs_dm_cowfs;
use super::loop_run::parse_mkfs_req_for_dm;
use super::*;
use crate::export_host::NativeExportGrant;
use crate::kernel_rpc::{GuestFdKind, ret_err, ret_ok};
use crate::pty::ioctl as pty_ioctl;
use abi::contract::{cowfs_ioctl, dm_ioctl, loop_ioctl};
use abi::overlay::{TUN_RDEV, tun_ioctl};
use abi::socket::PeerCred;
use abi::{Errno, FdRef};
use cowtree::{HeadStore, VolumeId, WriterMode};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use os_gui_proto::gui_ioctl;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use vfs::dmcrypt::{is_dm_control_rdev, parse_dm_rdev};
use vfs::guidev::GuiDevice;
use vfs::loopdev::{is_loop_control_rdev, parse_loop_rdev};
use vfs::unix_sock::SockId;
use vfs::vblk::{VblkRegistry, is_cowfs_or_blk_ioctl, parse_vblk_rdev};
use vfs::{Cred, FileType, Filesystem, FsType};

impl KernelActor {
    pub(super) async fn eval_ioctl(
        &mut self,
        pid: u32,
        fd: FdRef,
        request: u32,
        arg: Value,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> abi::Return {
        // 1. Check PTY ioctls on guest PTY descriptors (only for real guest WASI fds < SYS_KFD_OFFSET).
        if let FdRef::Fd(gfd) = fd
            && gfd < SYS_KFD_OFFSET
            && let Some(kind) = guest_fds.get(&gfd)
        {
            match kind {
                GuestFdKind::PtyMaster { pty, .. } => {
                    return self.eval_pty_ioctl(pid, &pty.pty, true, request, arg);
                }
                GuestFdKind::PtySlave { pty, .. } => {
                    return self.eval_pty_ioctl(pid, &pty.pty, false, request, arg);
                }
                _ => {}
            }
        }

        // 2. Kernel fd ioctls (`FICLONE`, `COWFS_IOC_*`, `BLK_*`, `LOOP_*`, `GUI_IOC_*`).
        let kfd = match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
            Ok(k) => k,
            Err(e) => return ret_err(e),
        };

        if request == abi::export_ctl::EXPORT_DIR_IOCTL {
            let mut call: abi::export_ctl::ExportDirCall = match serde_json::from_value(arg) {
                Ok(c) => c,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            if let abi::export_ctl::ExportDirCall::AdmitLocal {
                ref mut socket_fd, ..
            } = call
            {
                let gfd = *socket_fd;
                match guest_fds.get(&gfd) {
                    Some(GuestFdKind::UnixSock { sock_id, .. }) => *socket_fd = *sock_id as u32,
                    _ => return ret_err(Errno::ENOTSOCK),
                }
            }
            let ident = match self.identity_for(pid) {
                Ok(i) => i,
                Err(e) => return ret_err(e),
            };
            let unit = NativeExportGrant {
                peer: PeerCred {
                    pid,
                    uid: ident.id,
                    gid: ident.group,
                },
                export_impersonate: self.exportd_pids.contains(&pid),
            };
            return match self
                .export_bridge
                .dispatch(&self.vfs, &self.socks, &unit, kfd, call)
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        if request == abi::FICLONE {
            let src_raw = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                Some(n) => n,
                None => return ret_err(Errno::EINVAL),
            };
            let src_kfd = match Self::resolve_fdref(FdRef::Fd(src_raw), guest_fds, opened_kfds) {
                Ok(k) => k,
                Err(e) => return ret_err(e),
            };
            return match self.vfs.ficlone(pid, kfd, src_kfd).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            };
        }

        if request == cowfs_ioctl::FICLONERANGE {
            let mut range_arg = arg.clone();
            if let Some(obj) = range_arg.as_object_mut()
                && let Some(sf) = obj.get("src_fd").cloned()
                && let Ok(src_ref) = serde_json::from_value::<FdRef>(sf)
                && let Ok(src_kfd) = Self::resolve_fdref(src_ref, guest_fds, opened_kfds)
            {
                obj.insert("src_fd".to_string(), json!(src_kfd));
            }
            let req: abi::volume::FileCloneRangeReq = match serde_json::from_value(range_arg) {
                Ok(r) => r,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            return match self.vfs.ficlone_range(pid, kfd, req).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            };
        }

        // Check `GUI_IOC_*`.
        if (0x4755_0000..=0x4755_00ff).contains(&request) {
            return self.eval_gui_ioctl(pid, kfd, request, arg, guest_fds).await;
        }

        let stat = match self.vfs.fstat(pid, kfd).await {
            Ok(s) => s,
            Err(e) => return ret_err(e),
        };

        // Check `/dev/ext-ctl` (`EXT_IOC_*`, `rdev == "ext-ctl"`, Phase 4 #135).
        if crate::ext_ctl::is_ext_ctl_ioctl(request)
            || stat.rdev.as_deref() == Some(crate::ext_ctl::EXT_CTL_RDEV)
        {
            let policy = self.locked_boot_policy();
            let sysext_sel = policy
                .as_ref()
                .map(|p| p.sysext_selectors.as_slice())
                .unwrap_or(&[]);
            let confext_sel = policy
                .as_ref()
                .map(|p| p.confext_selectors.as_slice())
                .unwrap_or(&[]);
            let volatile_mode = policy
                .as_ref()
                .map(|p| p.volatile_mode)
                .unwrap_or(self.boot_volatile_mode);
            let trust = self.release.as_ref().and_then(|r| r.trust.as_ref());
            return match self
                .ext
                .handle_ioctl(
                    &self.vfs,
                    pid,
                    kfd,
                    request,
                    arg,
                    trust,
                    Rc::clone(&self.clock),
                    volatile_mode,
                    sysext_sel,
                    confext_sel,
                    now_secs(),
                )
                .await
            {
                Ok(v) => {
                    if let Some(op_name) = match request {
                        abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE => Some("stage2-auto-merge"),
                        abi::ext_ctl::EXT_IOC_MERGE => Some("merge"),
                        abi::ext_ctl::EXT_IOC_UNMERGE => Some("unmerge"),
                        abi::ext_ctl::EXT_IOC_REFRESH => Some("refresh"),
                        _ => None,
                    } && self.tpm_ctl.has_tpm2()
                    {
                        if let Err(e) = self.tpm_ctl.measure_stage2_extensions(
                            op_name,
                            &self.ext.active_sysext,
                            &self.ext.active_confext,
                        ) {
                            return ret_err(e);
                        }
                        if let Err(e) = crate::tpm_ctl::project_tpm2_measure_log(
                            &self.vfs,
                            &self.tpm_ctl.render_event_log_ndjson(),
                        )
                        .await
                        {
                            return ret_err(e);
                        }
                    }
                    ret_ok(v)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/homed-ctl` (`HOMED_IOC_*`, `rdev == "homed-ctl"`, Phase 4 #135).
        if crate::homed_ctl::is_homed_ctl_ioctl(request)
            || stat.rdev.as_deref() == Some(crate::homed_ctl::HOMED_CTL_RDEV)
        {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let proc_table = Rc::clone(&self.proc_table);
            let volatile_mode = self
                .locked_boot_policy()
                .as_ref()
                .map(|p| p.volatile_mode)
                .unwrap_or(self.boot_volatile_mode);
            let sudo_timestamps = &mut self.homed_sudo_timestamps;
            return match self
                .homed
                .handle_ioctl(
                    &self.vfs,
                    &dm_reg,
                    pid,
                    kfd,
                    request,
                    arg,
                    Rc::clone(&self.clock),
                    volatile_mode,
                    move |uid| {
                        let tbl = proc_table.borrow();
                        tbl.all_pids()
                            .into_iter()
                            .any(|p| tbl.proc_snapshot(p).is_some_and(|s| s.uid == uid))
                    },
                    |uid| {
                        sudo_timestamps.retain(|&(u, _), _| u != uid);
                    },
                )
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/boot-ctl` (`BOOT_IOC_*`, `rdev == "boot-ctl"`, Phase 5 #136).
        if crate::boot_ctl::NativeBootCtlController::is_boot_ctl_request(request)
            || stat.rdev.as_deref() == Some(crate::boot_ctl::BOOT_CTL_RDEV)
        {
            return match self.handle_boot_ctl_ioctl(pid, kfd, request, arg).await {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/tpm-ctl` (`TPM_IOC_*`, `rdev == "tpm-ctl"`, Phase 6 #137).
        if crate::tpm_ctl::NativeTpmCtlController::is_tpm_ctl_request(request)
            || stat.rdev.as_deref() == Some(crate::tpm_ctl::TPM_CTL_RDEV)
        {
            return match self
                .tpm_ctl
                .handle_ioctl(&self.vfs, pid, kfd, request, arg)
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/io-uring` & `anon_inode:[io_uring]` ioctls (`URING_IOC_*`, Phase 2 Priority 3).
        if abi::io_uring::is_io_uring_ioctl(request)
            || stat.rdev.as_deref() == Some(abi::io_uring::IO_URING_RDEV)
        {
            return match crate::io_uring_actor::handle_io_uring_ioctl(
                &self.vfs,
                &self.proc_table,
                &self.concurrency,
                &self.wake,
                pid,
                kfd,
                request,
                arg,
                guest_fds,
            )
            .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `TUN*` ioctls on `/dev/net/tun` (`rdev == "net:tun"`).
        if matches!(
            request,
            tun_ioctl::TUNSETIFF
                | tun_ioctl::TUNGETIFF
                | tun_ioctl::TUNGETFEATURES
                | tun_ioctl::TUN_IOC_INFO
                | tun_ioctl::TUN_IOC_STATS
                | tun_ioctl::TUN_IOC_SET_MTU
        ) || stat.rdev.as_deref() == Some(TUN_RDEV)
        {
            if stat.rdev.as_deref() != Some(TUN_RDEV) {
                return ret_err(Errno::ENOTTY);
            }
            let file = match self.vfs.get_file(pid, kfd) {
                Ok(f) => f,
                Err(e) => return ret_err(e),
            };
            let payload: Vec<u8> = if let Some(arr) = arg.as_array()
                && arr.len() == 40
                && arr.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255))
            {
                arr.iter().map(|v| v.as_u64().unwrap() as u8).collect()
            } else if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).unwrap_or_default()
            };
            if request == tun_ioctl::TUNSETIFF {
                let prepared = match self.tun_reg.prepare_set_iff(file.open_ref(), &payload) {
                    Ok(p) => p,
                    Err(e) => return ret_err(e),
                };
                let pending = match self.overlay.prepare_attach(&prepared).await {
                    Ok(p) => p,
                    Err(e) => return ret_err(e),
                };
                let (tun_id, resp) = match self.tun_reg.commit_set_iff(
                    file.open_ref(),
                    prepared.name,
                    pending.binding.clone(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        pending.abort();
                        return ret_err(e);
                    }
                };
                if let Err(e) = self.overlay.activate_committed(tun_id, pending) {
                    self.tun_reg.rollback_set_iff(file.open_ref());
                    return ret_err(e);
                }
                self.wake.notify();
                return ret_ok(resp);
            }
            return match self.tun_reg.ioctl_sync(file.open_ref(), request, &payload) {
                Ok(bytes) => {
                    if request == tun_ioctl::TUN_IOC_SET_MTU
                        && let Some(tun_id) = self.tun_reg.tun_id_for_open(file.open_ref())
                        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                        && let Some(new_mtu) = val
                            .get("mtu")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| u16::try_from(v).ok())
                    {
                        self.overlay.update_mtu(tun_id, new_mtu);
                    }
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check `DM_*` (`/dev/mapper/control`).
        if matches!(
            request,
            dm_ioctl::DM_DEV_CREATE
                | dm_ioctl::DM_DEV_REMOVE
                | dm_ioctl::DM_DEV_STATUS
                | dm_ioctl::DM_LIST_DEVICES
        ) || (stat.rdev.as_deref().is_some_and(is_dm_control_rdev)
            && !matches!(
                request,
                cowfs_ioctl::COWFS_IOC_MKFS
                    | cowfs_ioctl::COWFS_IOC_REPART_LIST
                    | cowfs_ioctl::COWFS_IOC_REPART_GROW
            ))
        {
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
            let mut arg_guard = DmArgGuard(arg);
            if request == dm_ioctl::DM_DEV_CREATE
                && let Some(obj) = arg_guard.0.as_object_mut()
                && let Some(bf) = obj.get("backing_fd").cloned()
            {
                let backing_ref = match serde_json::from_value::<FdRef>(bf) {
                    Ok(r) => r,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                let backing_kfd = match Self::resolve_fdref(backing_ref, guest_fds, opened_kfds) {
                    Ok(fd) => fd,
                    Err(e) => return ret_err(e),
                };
                obj.insert("backing_fd".to_string(), json!(backing_kfd));
            }
            let payload = zeroize::Zeroizing::new(if arg_guard.0.is_null() {
                Vec::new()
            } else {
                match serde_json::to_vec(&arg_guard.0) {
                    Ok(v) => v,
                    Err(_) => return ret_err(Errno::EINVAL),
                }
            });
            drop(arg_guard);
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let res = dm_reg
                .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                .await;
            drop(payload);
            return match res {
                Ok(bytes) => {
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check `LOOP_*`.
        if matches!(
            request,
            loop_ioctl::LOOP_CTL_ADD
                | loop_ioctl::LOOP_CTL_REMOVE
                | loop_ioctl::LOOP_CTL_GET_FREE
                | loop_ioctl::LOOP_SET_FD
                | loop_ioctl::LOOP_CLR_FD
                | loop_ioctl::LOOP_GET_STATUS64
        ) || stat
            .rdev
            .as_deref()
            .is_some_and(|r| is_loop_control_rdev(r) || parse_loop_rdev(r).is_some())
        {
            let mut effective_arg = arg.clone();
            if request == loop_ioctl::LOOP_SET_FD
                && let Some(g) = arg.as_u64().and_then(|v| u32::try_from(v).ok())
                && let Ok(backing_kfd) = Self::resolve_fdref(FdRef::Fd(g), guest_fds, opened_kfds)
            {
                effective_arg = json!(backing_kfd);
            }
            let payload = serde_json::to_vec(&effective_arg).unwrap_or_default();
            return match self
                .loop_reg
                .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                .await
            {
                Ok(bytes) => {
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check Phase 5 `COWFS_IOC_REPART_{LIST,GROW}` (`0x5457_0701..=0x5457_0702`).
        if matches!(
            request,
            cowfs_ioctl::COWFS_IOC_REPART_LIST | cowfs_ioctl::COWFS_IOC_REPART_GROW
        ) {
            return match self
                .handle_repart_ioctl(pid, kfd, &stat, request, arg)
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `COWFS_IOC_*` & `BLK_*`.
        if is_cowfs_or_blk_ioctl(request) {
            let mut effective_arg = arg.clone();
            if matches!(
                request,
                cowfs_ioctl::COWFS_IOC_SEND
                    | cowfs_ioctl::COWFS_IOC_RECEIVE
                    | cowfs_ioctl::COWFS_IOC_OCI_IMPORT
                    | cowfs_ioctl::COWFS_IOC_OCI_EXPORT
            ) && let Some(obj) = effective_arg.as_object_mut()
                && let Some(sf) = obj.get("stream_fd").cloned()
                && let Ok(stream_ref) = serde_json::from_value::<FdRef>(sf)
                && let Ok(stream_kfd) = Self::resolve_fdref(stream_ref, guest_fds, opened_kfds)
            {
                obj.insert("stream_fd".to_string(), json!(stream_kfd));
            }
            let payload = if effective_arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&effective_arg).unwrap_or_default()
            };
            if matches!(
                request,
                cowfs_ioctl::COWFS_IOC_MKFS
                    | cowfs_ioctl::COWFS_IOC_INFO
                    | cowfs_ioctl::COWFS_IOC_FSCK
                    | cowfs_ioctl::BLK_PROBE
                    | cowfs_ioctl::BLK_GET_GEOMETRY
            ) && stat
                .rdev
                .as_deref()
                .is_some_and(|r| is_dm_control_rdev(r) || parse_dm_rdev(r).is_some())
            {
                let file = match self.vfs.get_file(pid, kfd) {
                    Ok(f) => f,
                    Err(e) => return ret_err(e),
                };
                if file.access() == vfs::Access::Path {
                    return ret_err(Errno::EBADF);
                }
                if file.is_virtual() {
                    return ret_err(Errno::ENOTTY);
                }
                let cred = match self.vfs.process_cred(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let meta = match file.metadata_as(&cred).await {
                    Ok(m) => m,
                    Err(e) => return ret_err(e),
                };
                if meta.file_type == FileType::CharDevice
                    && let Some(rdev) = meta.rdev.as_deref()
                {
                    if is_dm_control_rdev(rdev) {
                        if request == cowfs_ioctl::COWFS_IOC_MKFS {
                            if cred.identity.id != 0 {
                                return ret_err(Errno::EPERM);
                            }
                            return ret_err(Errno::ENOTBLK);
                        }
                        return ret_err(Errno::ENOTTY);
                    }
                    if let Some(dm_name) = parse_dm_rdev(rdev) {
                        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
                        if request == cowfs_ioctl::BLK_PROBE {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return ret_err(Errno::EBADF);
                            }
                            let Some(dm_dev) = dm_reg.get_device(dm_name) else {
                                return ret_err(Errno::ENODEV);
                            };
                            return match os_cowfs::probe_dm_device(
                                dm_dev,
                                dm_name,
                                Rc::clone(&self.clock),
                            )
                            .await
                            {
                                Ok(resp) => match serde_json::to_value(resp) {
                                    Ok(val) => ret_ok(val),
                                    Err(_) => ret_err(Errno::EIO),
                                },
                                Err(e) => ret_err(e),
                            };
                        }
                        if request == cowfs_ioctl::BLK_GET_GEOMETRY {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return ret_err(Errno::EBADF);
                            }
                            let Some(dm_dev) = dm_reg.get_device(dm_name) else {
                                return ret_err(Errno::ENODEV);
                            };
                            return match serde_json::to_value(os_cowfs::dm_geometry(
                                &dm_dev, dm_name,
                            )) {
                                Ok(val) => ret_ok(val),
                                Err(_) => ret_err(Errno::EIO),
                            };
                        }
                        if request == cowfs_ioctl::COWFS_IOC_INFO {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return ret_err(Errno::EBADF);
                            }
                            let Some(dm_dev) = dm_reg.get_device(dm_name) else {
                                return ret_err(Errno::ENODEV);
                            };
                            let backing =
                                Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                            let store = match os_cowfs::open_block_store(backing).await {
                                Ok(s) => s,
                                Err(e) => return ret_err(e),
                            };
                            let vid = store.volume_id();
                            let head = match cowtree::HeadStore::read_head(&store, &vid).await {
                                Ok(h) => h,
                                Err(e) => return ret_err(e),
                            };
                            let resp = abi::volume::CowfsInfoResp {
                                snapshot: None,
                                format_version: head.format_version,
                                volume: head.volume.0,
                                root: cowtree::digest_to_hex(&head.root),
                                incarnation: head.incarnation,
                                fence: head.fence,
                                epoch: head.epoch,
                                writer_model: abi::contract::WriterModel::Local,
                                durability: abi::contract::Durability::TreeCommit,
                                read_only: dm_dev.read_only(),
                                parent_volume: head.parent_volume.map(|v| v.0),
                            };
                            return match serde_json::to_value(resp) {
                                Ok(val) => ret_ok(val),
                                Err(_) => ret_err(Errno::EIO),
                            };
                        }
                        if request == cowfs_ioctl::COWFS_IOC_FSCK {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return ret_err(Errno::EBADF);
                            }
                            let fsck_req: abi::volume::CowfsFsckReq = if payload.is_empty()
                                || payload == b"null"
                            {
                                abi::volume::CowfsFsckReq::default()
                            } else {
                                match serde_json::from_slice(&payload) {
                                    Ok(r) => r,
                                    Err(_) => return ret_err(Errno::EINVAL),
                                }
                            };
                            let Some(dm_dev) = dm_reg.get_device(dm_name) else {
                                return ret_err(Errno::ENODEV);
                            };
                            let backing =
                                Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                            let store = match os_cowfs::open_block_store(backing).await {
                                Ok(s) => s,
                                Err(e) => return ret_err(e),
                            };
                            let vid = store.volume_id();
                            if let Some(ref wanted) = fsck_req.volume
                                && wanted != &vid.0
                            {
                                return ret_err(Errno::ENOENT);
                            }
                            let (head_root, format_version, report) = match fsck_req.snapshot.as_deref() {
                                Some(snap) => {
                                    match os_cowfs::fsck::verify_snapshot(&store, &store, &vid, snap)
                                        .await
                                    {
                                        Ok((root, r)) => (
                                            cowtree::digest_to_hex(&root),
                                            cowtree::COWFS_FORMAT_VERSION,
                                            r,
                                        ),
                                        Err(e) => return ret_err(e),
                                    }
                                }
                                None => {
                                    let head = match cowtree::HeadStore::read_head(&store, &vid).await {
                                        Ok(h) => h,
                                        Err(e) => return ret_err(e),
                                    };
                                    match os_cowfs::fsck::verify_volume(&store, &store, &vid).await {
                                        Ok(r) => (
                                            cowtree::digest_to_hex(&head.root),
                                            head.format_version,
                                            r,
                                        ),
                                        Err(e) => return ret_err(e),
                                    }
                                }
                            };
                            let resp = abi::volume::CowfsFsckResp {
                                ok: report.ok,
                                volume: report.volume,
                                format_version,
                                epoch: report.epoch,
                                root: head_root,
                                subvols_checked: report.subvols_checked,
                                nodes_verified: report.nodes_verified,
                                extents_verified: report.extents_verified,
                                packs_verified: report.packs_verified,
                                orphan_inodes: report.orphan_inodes,
                                errors: report.errors,
                            };
                            return match serde_json::to_value(resp) {
                                Ok(val) => ret_ok(val),
                                Err(_) => ret_err(Errno::EIO),
                            };
                        }
                        if cred.identity.id != 0 {
                            return ret_err(Errno::EPERM);
                        }
                        let mkfs_req = match parse_mkfs_req_for_dm(&payload) {
                            Ok(r) => r,
                            Err(e) => return ret_err(e),
                        };
                        let now = (self.clock)();
                        return match mkfs_dm_cowfs(&dm_reg, dm_name, &mkfs_req, now).await {
                            Ok(info) => match serde_json::to_value(info) {
                                Ok(val) => ret_ok(val),
                                Err(_) => ret_err(Errno::EIO),
                            },
                            Err(e) => ret_err(e),
                        };
                    }
                }
            }
            if stat
                .rdev
                .as_deref()
                .is_some_and(|r| parse_vblk_rdev(r).is_some())
            {
                return match self
                    .vblk
                    .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                    .await
                {
                    Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        ret_ok(val)
                    }
                    Err(e) => ret_err(e),
                };
            }
            // Mounted `CowFs` directory/file `COWFS_IOC_*`.
            if let Ok(file) = self.vfs.get_file(pid, kfd)
                && let Some(pin) = file.mount_pin()
                && let Some(vol_dev) = pin.backing().cowfs_volume_device()
                && let Ok(cred) = self.vfs.process_cred(pid)
            {
                return match VblkRegistry::dispatch_volume_ioctl(
                    &**vol_dev,
                    None,
                    Some((&self.vfs, pid)),
                    &cred,
                    file.access().reads(),
                    pin.effective_flags().rdonly,
                    request,
                    &payload,
                )
                .await
                {
                    Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        ret_ok(val)
                    }
                    Err(e) => ret_err(e),
                };
            }
            return ret_err(Errno::ENOTTY);
        }

        ret_err(Errno::ENOTTY)
    }

    pub(super) async fn read_cowfs_repart_info<
        H: os_cowfs::HeadStore + 'static,
        P: os_cowfs::PackStore + 'static,
    >(
        fs: &CowFs<H, P>,
        fallback_size: u64,
        mounted: bool,
    ) -> abi::volume::RepartVolumeInfo {
        let cred = Cred::root();
        let label = fs
            .getxattr(&cred, &fs.root(), os_cowfs::XATTR_COWFS_LABEL)
            .await
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let role = fs
            .volume_role()
            .await
            .ok()
            .flatten()
            .and_then(|r| abi::volume::VolumeRole::parse(&r));
        let repart_type = fs
            .repart_type()
            .await
            .ok()
            .flatten()
            .and_then(|t| abi::repart::RepartPartitionType::parse(&t));
        let repart_uuid = fs.repart_uuid().await.ok().flatten();
        let factory_reset = fs
            .repart_factory_reset()
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
        let size_bytes = fs
            .repart_size_bytes()
            .await
            .ok()
            .flatten()
            .unwrap_or(fallback_size);
        abi::volume::RepartVolumeInfo {
            volume: fs.volume_id().0.clone(),
            label,
            role,
            repart_type,
            repart_uuid,
            factory_reset,
            size_bytes,
            mounted,
            read_only: fs.is_read_only(),
        }
    }

    pub(super) async fn handle_repart_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        stat: &abi::Stat,
        request: u32,
        arg: Value,
    ) -> Result<Value, abi::Error> {
        let file = self.vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == vfs::Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let cred = self.vfs.process_cred(pid).map_err(abi::Error::from)?;
        if cred.identity.id != 0 {
            return Err(abi::Error::new(Errno::EPERM));
        }
        let is_vblk = stat
            .rdev
            .as_deref()
            .is_some_and(|r| parse_vblk_rdev(r).is_some());
        let dm_name_opt = stat
            .rdev
            .as_deref()
            .and_then(parse_dm_rdev)
            .map(str::to_string);
        let is_dm_ctl = stat.rdev.as_deref().is_some_and(is_dm_control_rdev);
        let mounted_vol_dev = file
            .mount_pin()
            .and_then(|pin| pin.backing().cowfs_volume_device().map(Rc::clone));

        if !is_vblk && dm_name_opt.is_none() && !is_dm_ctl && mounted_vol_dev.is_none() {
            return Err(abi::Error::new(Errno::ENOTTY));
        }

        if request == cowfs_ioctl::COWFS_IOC_REPART_LIST {
            if !file.access().reads() {
                return Err(abi::Error::new(Errno::EBADF));
            }
            let mut volumes = Vec::new();
            let mut seen_vols: HashSet<String> = HashSet::new();

            // 1. All local `NativeSqliteHeadStore` volumes.
            let heads = self
                .head_store
                .list_volumes()
                .await
                .map_err(abi::Error::from)?;
            let mounted_local: Vec<NativeCowFs> = self.cowfs_mounts.borrow().clone();
            for head in heads {
                let vid_str = head.volume.0.clone();
                if let Some(m) = mounted_local.iter().find(|f| f.volume_id().0 == vid_str) {
                    volumes.push(Self::read_cowfs_repart_info(m, 0, true).await);
                    seen_vols.insert(vid_str);
                } else {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    if let Ok(fs) = CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        head.volume.clone(),
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await
                    {
                        volumes.push(Self::read_cowfs_repart_info(&fs, 0, false).await);
                        let _ = fs.abort_close().await;
                        seen_vols.insert(vid_str);
                    }
                }
            }

            // 2. Active `dm-crypt` `BlockStore` `CowFs` volumes (mounted and unmounted).
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let mounted_dm: Vec<crate::homed_ctl::DmCowFs> = self.dm_cowfs_mounts.borrow().clone();
            for dm_fs in &mounted_dm {
                let vid_str = dm_fs.volume_id().0.clone();
                if seen_vols.insert(vid_str) {
                    let total = dm_fs.head_store_rc().total_bytes();
                    volumes.push(Self::read_cowfs_repart_info(dm_fs, total, true).await);
                }
            }
            for st in dm_reg.list_devices() {
                if let Ok((dm_dev, guard)) = dm_reg.acquire_mount(&st.name, false) {
                    let backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                    if let Ok(store) = os_cowfs::open_block_store(backing).await {
                        let store = Rc::new(store);
                        let vid = store.volume_id();
                        if seen_vols.insert(vid.0.clone()) {
                            let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                            if let Ok(fs) = CowFs::open(
                                Rc::clone(&store),
                                Rc::clone(&store),
                                vid,
                                CowFsOpenMode::ReadOnly,
                                cfg,
                            )
                            .await
                            {
                                volumes.push(
                                    Self::read_cowfs_repart_info(&fs, store.total_bytes(), false)
                                        .await,
                                );
                                let _ = fs.abort_close().await;
                            }
                        }
                    }
                    drop(guard);
                }
            }

            return serde_json::to_value(abi::volume::RepartListResp { volumes })
                .map_err(|_| abi::Error::new(Errno::EIO));
        }

        // `COWFS_IOC_REPART_GROW` (`0x5457_0702`, RW, root only).
        if !file.access().writes() {
            return Err(abi::Error::new(Errno::EBADF));
        }
        if is_dm_ctl {
            return Err(abi::Error::new(Errno::ENOTBLK));
        }
        let payload = if arg.is_null() {
            return Err(abi::Error::new(Errno::EINVAL));
        } else {
            serde_json::to_vec(&arg).map_err(|_| abi::Error::new(Errno::EINVAL))?
        };
        if payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
            return Err(abi::Error::new(Errno::E2BIG));
        }
        let req: abi::volume::RepartGrowReq = serde_json::from_slice(&payload).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid RepartGrowReq: {e}"))
        })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        // Branch 1: `/dev/mapper/<name>` -> real `BlockStore::grow_to` + `trusted.repart.*` xattrs.
        if let Some(dm_name) = dm_name_opt {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let dm_status = dm_reg.status(&dm_name).map_err(abi::Error::from)?;
            let mounted_dm = self
                .dm_cowfs_mounts
                .borrow()
                .iter()
                .find(|f| {
                    f.volume_id().0 == format!("dm:{dm_name}")
                        || f.volume_id().0 == dm_status.uuid
                        || req.volume.as_deref() == Some(f.volume_id().0.as_str())
                })
                .cloned();
            if let Some(fs) = mounted_dm {
                if fs.is_read_only() {
                    return Err(abi::Error::new(Errno::EROFS));
                }
                let store = fs.head_store_rc();
                let old_size = store.total_bytes();
                let new_size = store
                    .grow_to(req.new_size_bytes)
                    .await
                    .map_err(abi::Error::from)?;
                fs.set_repart_size_bytes(new_size)
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(pt) = req.repart_type {
                    fs.set_repart_type(pt.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                    if let Some(role) = pt.volume_role()
                        && fs.volume_role().await.ok().flatten().is_none()
                    {
                        fs.set_volume_role(role.as_str())
                            .await
                            .map_err(abi::Error::from)?;
                    }
                }
                if let Some(ref uuid) = req.repart_uuid {
                    fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
                }
                if let Some(fr) = req.factory_reset {
                    fs.set_repart_factory_reset(fr)
                        .await
                        .map_err(abi::Error::from)?;
                }
                fs.commit_tx_group().await.map_err(abi::Error::from)?;
                let factory_reset = fs
                    .repart_factory_reset()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let resp = abi::volume::RepartGrowResp {
                    volume: fs.volume_id().0.clone(),
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    grew: new_size > old_size,
                    factory_reset,
                };
                return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
            }

            // Unmounted `/dev/mapper/<name>`: open `BlockStore` exclusively, grow, stamp xattrs.
            let (dm_dev, dm_guard) = dm_reg
                .acquire_mount(&dm_name, true)
                .map_err(abi::Error::from)?;
            if dm_dev.mount_count() > 1 {
                drop(dm_guard);
                return Err(abi::Error::new(Errno::EBUSY));
            }
            let grow_res: Result<abi::volume::RepartGrowResp, abi::Error> = async {
                let backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                let store = Rc::new(
                    os_cowfs::open_block_store(backing)
                        .await
                        .map_err(abi::Error::from)?,
                );
                let old_size = store.total_bytes();
                let new_size = store
                    .grow_to(req.new_size_bytes)
                    .await
                    .map_err(abi::Error::from)?;
                let vol_id = store.volume_id();
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let fs = CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    vol_id.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?;
                fs.set_repart_size_bytes(new_size)
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(pt) = req.repart_type {
                    fs.set_repart_type(pt.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                    if let Some(role) = pt.volume_role()
                        && fs.volume_role().await.ok().flatten().is_none()
                    {
                        fs.set_volume_role(role.as_str())
                            .await
                            .map_err(abi::Error::from)?;
                    }
                }
                if let Some(ref uuid) = req.repart_uuid {
                    fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
                }
                if let Some(fr) = req.factory_reset {
                    fs.set_repart_factory_reset(fr)
                        .await
                        .map_err(abi::Error::from)?;
                }
                let factory_reset = fs
                    .repart_factory_reset()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                fs.close_clean().await.map_err(abi::Error::from)?;
                dm_dev.sync_all().await.map_err(abi::Error::from)?;
                Ok(abi::volume::RepartGrowResp {
                    volume: vol_id.0,
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    grew: new_size > old_size,
                    factory_reset,
                })
            }
            .await;
            drop(dm_guard);
            let resp = grow_res?;
            return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
        }

        // Branch 2: Logical `os-cowfs` volume via `/dev/vdN` or mounted `CowFs` fd.
        let target_vol_id = if let Some(ref explicit) = req.volume {
            explicit.clone()
        } else if let Some(ref vol_dev) = mounted_vol_dev {
            vol_dev.volume_id().to_string()
        } else if let Some(rdev) = stat.rdev.as_deref()
            && let Ok(dev) = self.vblk.device_for_rdev(rdev)
        {
            dev.volume_id().to_string()
        } else {
            return Err(abi::Error::new(Errno::EINVAL));
        };

        let existing_mounted = self
            .cowfs_mounts
            .borrow()
            .iter()
            .find(|f| f.volume_id().0 == target_vol_id)
            .cloned();
        let (fs, opened_temp) = if let Some(m) = existing_mounted {
            if m.is_read_only() {
                return Err(abi::Error::new(Errno::EROFS));
            }
            (m, false)
        } else {
            let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
            let opened = Rc::new(
                CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    VolumeId(target_vol_id.clone()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            (opened, true)
        };

        let res: Result<abi::volume::RepartGrowResp, abi::Error> = async {
            let old_size = fs
                .repart_size_bytes()
                .await
                .map_err(abi::Error::from)?
                .unwrap_or(0);
            if req.new_size_bytes < old_size {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!(
                        "cannot shrink repart volume '{target_vol_id}' ({} < {old_size})",
                        req.new_size_bytes
                    ),
                ));
            }
            fs.set_repart_size_bytes(req.new_size_bytes)
                .await
                .map_err(abi::Error::from)?;
            if let Some(pt) = req.repart_type {
                fs.set_repart_type(pt.as_str())
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(role) = pt.volume_role()
                    && fs.volume_role().await.ok().flatten().is_none()
                {
                    fs.set_volume_role(role.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                }
            }
            if let Some(ref uuid) = req.repart_uuid {
                fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
            }
            if let Some(fr) = req.factory_reset {
                fs.set_repart_factory_reset(fr)
                    .await
                    .map_err(abi::Error::from)?;
            }
            let factory_reset = fs
                .repart_factory_reset()
                .await
                .ok()
                .flatten()
                .unwrap_or(false);
            fs.commit_tx_group().await.map_err(abi::Error::from)?;
            Ok(abi::volume::RepartGrowResp {
                volume: target_vol_id.clone(),
                old_size_bytes: old_size,
                new_size_bytes: req.new_size_bytes,
                grew: req.new_size_bytes > old_size,
                factory_reset,
            })
        }
        .await;

        if opened_temp {
            let _ = fs.close_clean().await;
        }
        let resp = res?;
        serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
    }

    pub(super) async fn eval_gui_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
    ) -> abi::Return {
        let file = match self.vfs.get_file(pid, kfd) {
            Ok(f) => f,
            Err(e) => return ret_err(e),
        };
        if file
            .mount_pin()
            .is_none_or(|p| p.fstype() != FsType::DevTmpFs)
        {
            return ret_err(Errno::ENOTTY);
        }
        let dev = match self.gui_reg.check(pid, file.open_ref()) {
            Ok(d) => d,
            Err(e) => return ret_err(e),
        };
        if request == gui_ioctl::INFO {
            let versions = match serde_json::from_value::<Vec<u32>>(
                arg.get("versions").cloned().unwrap_or(json!([1])),
            ) {
                Ok(v) => v,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            let caps = match serde_json::from_value::<Vec<String>>(
                arg.get("required").cloned().unwrap_or(json!([])),
            ) {
                Ok(c) => c,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            return match os_gui_proto::negotiate(&versions, &caps) {
                Ok(ver) => ret_ok(json!({
                    "version": ver,
                    "capabilities": os_gui_proto::CAPABILITIES,
                    "epoch": self.gui_reg.epoch(),
                })),
                Err(e) => ret_err(e),
            };
        }
        if dev == GuiDevice::Input && file.access().reads() {
            return match request {
                gui_ioctl::NEXT_EVENT => match self.gui_reg.next() {
                    Ok(ev) => ret_ok(ev),
                    Err(e) => ret_err(e),
                },
                gui_ioctl::POLL => ret_ok(self.gui_reg.ready()),
                _ => ret_err(Errno::EOPNOTSUPP),
            };
        }
        if dev != GuiDevice::Display || !file.access().writes() {
            return ret_err(Errno::EBADF);
        }
        let resolve_kfd = |gfd: u32| -> Result<u32, Errno> {
            if gfd >= SYS_KFD_OFFSET {
                return Ok(gfd - SYS_KFD_OFFSET);
            }
            match guest_fds.get(&gfd) {
                Some(GuestFdKind::Kfd { kfd, .. }) => Ok(*kfd),
                _ => Err(Errno::EBADF),
            }
        };
        match request {
            gui_ioctl::WATCH_SHELL | gui_ioctl::TAKE_SHELL => {
                let nominee: u32 = match serde_json::from_value(arg) {
                    Ok(n) => n,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                let live = self.proc_table.borrow().alive_at_exec(nominee, pid);
                if request == gui_ioctl::TAKE_SHELL {
                    return ret_ok(self.gui_reg.take_shell(nominee) && live);
                }
                if live {
                    self.gui_reg.watch_shell(nominee);
                }
                ret_ok(live)
            }
            gui_ioctl::DISPLAY_CMD => {
                let cmd: os_gui_proto::DisplayCmd = match serde_json::from_value(arg) {
                    Ok(c) => c,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match self.gui_reg.present(cmd) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::BIND_SURFACE => {
                let b: os_gui_proto::BindSurface = match serde_json::from_value(arg) {
                    Ok(b) => b,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                let sock_id = match guest_fds.get(&b.socket_fd) {
                    Some(GuestFdKind::UnixSock { sock_id, .. }) => *sock_id as SockId,
                    _ => return ret_err(Errno::EBADF),
                };
                if self.socks.getsockname(pid, sock_id).ok().as_deref()
                    != Some(os_gui_proto::SOCKET)
                {
                    return ret_err(Errno::EACCES);
                }
                let peer = match self.socks.peer_cred(pid, sock_id) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let peer_sock = match self.socks.peer_socket(pid, sock_id) {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.gui_reg.bind(b.surface_id, peer.pid, peer_sock) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::SIMULATE_LOSS => {
                let Some(id) = arg.as_u64() else {
                    return ret_err(Errno::EINVAL);
                };
                let b = match self.gui_reg.binding(id) {
                    Ok(b) => b,
                    Err(e) => return ret_err(e),
                };
                if !b.pixel {
                    return ret_err(Errno::EINVAL);
                }
                match self.gui_reg.enqueue(os_gui_proto::SeatEvent::Display(
                    os_gui_proto::DisplayEvent::SurfaceDeviceLost {
                        surface_id: id,
                        generation: b.generation,
                        reason: "simulated".into(),
                        fallback: os_gui_proto::PixelBackend::Software2d,
                    },
                )) {
                    Ok(()) => {
                        self.wake.notify();
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::ARM_PICK => {
                let (surface, request_id, gfd): (u64, u64, u32) = match serde_json::from_value(arg)
                {
                    Ok(v) => v,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                let target_kfd = match resolve_kfd(gfd) {
                    Ok(k) => k,
                    Err(e) => return ret_err(e),
                };
                let target_file = match self.vfs.get_file(pid, target_kfd) {
                    Ok(f) => f,
                    Err(e) => return ret_err(e),
                };
                if target_file.access() != vfs::Access::Read {
                    return ret_err(Errno::EBADF);
                }
                self.gui_state
                    .pick_fds
                    .insert(pid, (target_kfd, surface, request_id));
                ret_ok(Value::Null)
            }
            gui_ioctl::CHECK_BUNDLE | gui_ioctl::READ_BUNDLE => {
                let (gfd, offset) = if request == gui_ioctl::CHECK_BUNDLE {
                    match serde_json::from_value::<u32>(arg) {
                        Ok(fd) => (fd, None),
                        Err(_) => return ret_err(Errno::EINVAL),
                    }
                } else {
                    match serde_json::from_value::<(u32, u64)>(arg) {
                        Ok((fd, off)) => (fd, Some(off)),
                        Err(_) => return ret_err(Errno::EINVAL),
                    }
                };
                let target_kfd = match resolve_kfd(gfd) {
                    Ok(k) => k,
                    Err(e) => return ret_err(e),
                };
                let target_file = match self.vfs.get_file(pid, target_kfd) {
                    Ok(f) => f,
                    Err(e) => return ret_err(e),
                };
                if target_file.access() != vfs::Access::Read
                    || !crate::gui_host::is_native_local_bundle_file(
                        &self.vfs,
                        pid,
                        &self.ext,
                        &target_file,
                    )
                {
                    return ret_err(Errno::EACCES);
                }
                let meta = match target_file.metadata().await {
                    Ok(m) => m,
                    Err(e) => return ret_err(e),
                };
                if meta.file_type != FileType::File {
                    return ret_err(Errno::EINVAL);
                }
                if meta.size > os_gui_proto::MAX_BUNDLE as u64 {
                    return ret_err(Errno::E2BIG);
                }
                let Some(offset) = offset else {
                    return ret_ok(meta.size);
                };
                let len = crate::gui_host::GUI_BUNDLE_READ_CHUNK
                    .min(meta.size.saturating_sub(offset) as usize);
                let mut bytes = vec![0u8; len];
                let n = match target_file.read_at(&mut bytes, offset).await {
                    Ok(n) => n,
                    Err(e) => return ret_err(e),
                };
                bytes.truncate(n);
                ret_ok(abi::Bytes(bytes))
            }
            gui_ioctl::PIN_FD => {
                let (surface_id, gfd, max_bytes): (u64, u32, u64) =
                    match serde_json::from_value(arg) {
                        Ok(v) => v,
                        Err(_) => return ret_err(Errno::EINVAL),
                    };
                let cap = max_bytes.min(os_gui_proto::MAX_STREAM_ASSET_RANGE);
                let binding = match self.gui_reg.binding(surface_id) {
                    Ok(b) => b,
                    Err(e) => return ret_err(e),
                };
                let target_kfd = match resolve_kfd(gfd) {
                    Ok(k) => k,
                    Err(e) => return ret_err(e),
                };
                let target_file = match self.vfs.get_file(pid, target_kfd) {
                    Ok(f) => f,
                    Err(e) => return ret_err(e),
                };
                if !target_file.access().reads() {
                    return ret_err(Errno::EBADF);
                }
                let meta = match target_file.metadata().await {
                    Ok(m) => m,
                    Err(e) => return ret_err(e),
                };
                if meta.file_type != FileType::File {
                    return ret_err(Errno::EINVAL);
                }
                if meta.size > cap {
                    return ret_err(Errno::E2BIG);
                }
                let current = match self.gui_reg.binding(surface_id) {
                    Ok(b) => b,
                    Err(e) => return ret_err(e),
                };
                if current.pid != binding.pid || current.endpoint != binding.endpoint {
                    return ret_err(Errno::ESTALE);
                }
                match self
                    .gui_state
                    .pin_fd(surface_id, binding.pid, target_file, meta.size)
                {
                    Ok(pin_id) => ret_ok(json!({ "pin_id": pin_id, "size": meta.size })),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::UNPIN_SURFACE => {
                if let Some(pin_id) = arg.get("pin_id").and_then(Value::as_u64) {
                    self.gui_state.unpin_by_id(pin_id);
                    ret_ok(Value::Null)
                } else if let Some(surface_id) = arg.get("surface_id").and_then(Value::as_u64) {
                    self.gui_state.unpin_surface(surface_id);
                    ret_ok(Value::Null)
                } else {
                    ret_err(Errno::EINVAL)
                }
            }
            gui_ioctl::PEER_ROLES => {
                let sock_gfd = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(n) => n,
                    None => return ret_err(Errno::EINVAL),
                };
                let sock_id = match guest_fds.get(&sock_gfd) {
                    Some(GuestFdKind::UnixSock { sock_id, .. }) => *sock_id as SockId,
                    _ => return ret_err(Errno::EBADF),
                };
                if self.socks.getsockname(pid, sock_id).ok().as_deref()
                    != Some(os_gui_proto::SOCKET)
                {
                    return ret_err(Errno::EACCES);
                }
                let peer_cred = match self.socks.peer_cred(pid, sock_id) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                self.gui_reg.track_peer(peer_cred.pid);
                let live = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(peer_cred.pid)
                    .is_some_and(|p| p.state != abi::ProcState::Zombie);
                let grants = compute_native_peer_grants(
                    live,
                    self.gui_unit_images.get(&peer_cred.pid).copied(),
                    self.verified_gui_images
                        .get(&peer_cred.pid)
                        .copied()
                        .and_then(builtin_app_id_for_gui_service),
                    peer_cred.uid,
                );
                ret_ok(grants)
            }
            _ => ret_err(Errno::EOPNOTSUPP),
        }
    }

    pub(super) fn eval_pty_ioctl(
        &mut self,
        pid: u32,
        pty: &Arc<crate::pty::PtyInstance>,
        is_master: bool,
        request: u32,
        arg: Value,
    ) -> abi::Return {
        match request {
            pty_ioctl::TCGETS => ret_ok(pty.termios()),
            pty_ioctl::TCSETS | pty_ioctl::TCSETSW | pty_ioctl::TCSETSF => {
                let termios: crate::pty::Termios = match serde_json::from_value(arg) {
                    Ok(t) => t,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match pty.set_termios(termios, request == pty_ioctl::TCSETSF) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            pty_ioctl::TIOCGWINSZ => ret_ok(pty.winsize()),
            pty_ioctl::TIOCSWINSZ => {
                let ws: crate::pty::WinSize = match serde_json::from_value(arg) {
                    Ok(w) => w,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match pty.set_winsize(ws) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            pty_ioctl::TIOCGPTN => ret_ok(json!({
                "name": format!("/dev/pts/{}", pty.number),
                "number": pty.number,
            })),
            pty_ioctl::TIOCSPTLCK => {
                if !is_master {
                    return ret_err(Errno::ENOTTY);
                }
                let lock = arg.as_i64().unwrap_or(0) != 0;
                pty.set_locked(lock);
                ret_ok(json!({}))
            }
            pty_ioctl::TIOCGPTLCK => {
                if !is_master {
                    return ret_err(Errno::ENOTTY);
                }
                ret_ok(json!({ "locked": if pty.is_locked() { 1 } else { 0 } }))
            }
            pty_ioctl::TIOCGPGRP => ret_ok(json!({ "pgrp": pty.pgrp() })),
            pty_ioctl::TIOCSPGRP => {
                let pgid = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(p) if p > 0 => p,
                    _ => return ret_err(Errno::EINVAL),
                };
                pty.set_pgrp(pgid);
                ret_ok(Value::Null)
            }
            pty_ioctl::TIOCGSID => {
                let sid = pty.session();
                if sid == 0 {
                    ret_err(Errno::ENOTTY)
                } else {
                    ret_ok(json!({ "sid": sid }))
                }
            }
            pty_ioctl::TIOCSCTTY => {
                let snap = match self.proc_table.borrow().proc_snapshot(pid) {
                    Some(s) => s,
                    None => return ret_err(Errno::ESRCH),
                };
                if snap.sid != pid {
                    return ret_err(Errno::EPERM);
                }
                pty.set_session(snap.sid, snap.pgid);
                let _ = self.proc_table.borrow_mut().set_tty(
                    HOST_LABEL,
                    pid,
                    pty.number,
                    vec![0, 1, 2],
                );
                ret_ok(Value::Null)
            }
            pty_ioctl::TIOCNOTTY => ret_ok(Value::Null),
            _ => ret_err(Errno::ENOTTY),
        }
    }
}
