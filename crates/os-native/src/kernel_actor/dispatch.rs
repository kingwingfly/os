use super::*;
use crate::kernel_rpc::{
    KernelCmd, OpenFileReply, ReaddirEntry, SockPollReply, SockRecvReply, WaitResult,
};
use crate::signals::SignalControl;
use abi::{Errno, Target};
use os_core::permissions::Identity;
use os_kernel::cgroup_accounting::IoDirection;
use os_kernel::proc_table::WaitOutcome;
use std::rc::Rc;
use std::sync::Arc;
use vfs::guidev::GuiDevice;
use vfs::unix_sock::{InFlightFd, SockId, SockType, SocketInodeKey};
use vfs::{FileType, RenameFlags, SeekFrom, SetAttr, StartAnchor};

impl KernelActor {
    /// Execute one `KernelCmd` inside the single-threaded `LocalSet` Kernel Actor.
    pub async fn handle_cmd(&mut self, cmd: KernelCmd) {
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
                let vfs = self.vfs.clone();
                let res = crate::io_uring_actor::WithCellValue::new(
                    Rc::clone(&self.gui_caller),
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
            }
            KernelCmd::CloseKfd { pid, kfd, reply } => {
                if self
                    .gui_state
                    .pick_fds
                    .get(&pid)
                    .is_some_and(|(armed_kfd, _, _)| *armed_kfd == kfd)
                {
                    self.gui_state.pick_fds.remove(&pid);
                }
                let res = self.vfs.close(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::DupKfd {
                pid,
                kfd,
                cloexec,
                reply,
            } => {
                let res = self.vfs.dup(pid, kfd, 0, cloexec);
                let _ = reply.send(res);
            }
            KernelCmd::SetKfdCloexec {
                pid,
                kfd,
                cloexec,
                reply,
            } => {
                let res = self
                    .vfs
                    .process_fds(pid)
                    .and_then(|t| t.borrow_mut().set_cloexec(kfd, cloexec));
                let _ = reply.send(res);
            }
            KernelCmd::GetKfdCloexec { pid, kfd, reply } => {
                let res = self
                    .vfs
                    .process_fds(pid)
                    .and_then(|t| t.borrow().get_cloexec(kfd));
                let _ = reply.send(res);
            }
            KernelCmd::SetKfdAppend {
                pid,
                kfd,
                append,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).map(|f| {
                    f.set_append(append);
                });
                let _ = reply.send(res);
            }
            KernelCmd::IsKfdAppend { pid, kfd, reply } => {
                let res = self.vfs.get_file(pid, kfd).map(|f| f.is_append());
                let _ = reply.send(res);
            }
            KernelCmd::PaceKfdIo {
                pid,
                kfd,
                is_write,
                bytes,
                reply,
            } => {
                let res = match self.vfs.io_device_for_fd(pid, kfd) {
                    Ok(Some((dev, nonblock))) => {
                        let dir = if is_write {
                            IoDirection::Write
                        } else {
                            IoDirection::Read
                        };
                        let now_ms = self.cgroup_rt.now_usec() / 1_000;
                        match self
                            .proc_table
                            .borrow_mut()
                            .pace_local_io(pid, &dev, dir, bytes, 1, now_ms, nonblock)
                        {
                            Ok(dec) => Ok(dec.sleep_ms),
                            Err(e) if e.errno == Errno::EAGAIN => Err(Errno::EAGAIN),
                            Err(_) => Ok(0),
                        }
                    }
                    Ok(None) => Ok(0),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            KernelCmd::ReadKfd {
                pid,
                kfd,
                offset,
                len,
                already_paced,
                reply,
            } => {
                let vfs = self.vfs.clone();
                let pace = Rc::clone(&self.io_pace);
                let res = crate::io_uring_actor::WithCellValue::new(
                    Rc::clone(&self.gui_caller),
                    Some(pid),
                    async move {
                        if already_paced {
                            pace.skip_once_pid.set(Some(pid));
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
                        if pace.skip_once_pid.get() == Some(pid) {
                            pace.skip_once_pid.set(None);
                        }
                        out
                    },
                )
                .await;
                let _ = reply.send(res);
            }
            KernelCmd::WriteKfd {
                pid,
                kfd,
                offset,
                data,
                already_paced,
                reply,
            } => {
                let vfs = self.vfs.clone();
                let pace = Rc::clone(&self.io_pace);
                let res = crate::io_uring_actor::WithCellValue::new(
                    Rc::clone(&self.gui_caller),
                    Some(pid),
                    async move {
                        if already_paced {
                            pace.skip_once_pid.set(Some(pid));
                        }
                        let out = match offset {
                            Some(off) => vfs.pwrite(pid, kfd, &data, off).await,
                            None => vfs.write(pid, kfd, &data).await,
                        };
                        if pace.skip_once_pid.get() == Some(pid) {
                            pace.skip_once_pid.set(None);
                        }
                        out
                    },
                )
                .await;
                let _ = reply.send(res);
            }
            KernelCmd::SeekKfd {
                pid,
                kfd,
                offset,
                whence,
                reply,
            } => {
                let from = match whence {
                    0 => {
                        if offset < 0 {
                            let _ = reply.send(Err(Errno::EINVAL));
                            return;
                        }
                        SeekFrom::Start(offset as u64)
                    }
                    1 => SeekFrom::Current(offset),
                    2 => SeekFrom::End(offset),
                    _ => {
                        let _ = reply.send(Err(Errno::EINVAL));
                        return;
                    }
                };
                let res = self.vfs.lseek(pid, kfd, from).await;
                let _ = reply.send(res);
            }
            KernelCmd::FtruncateKfd {
                pid,
                kfd,
                size,
                reply,
            } => {
                let res = self.vfs.ftruncate(pid, kfd, size).await;
                let _ = reply.send(res);
            }
            KernelCmd::FsyncKfd {
                pid,
                kfd,
                data_only,
                reply,
            } => {
                let res = if data_only {
                    self.vfs.fdatasync(pid, kfd).await
                } else {
                    self.vfs.fsync(pid, kfd).await
                };
                let _ = reply.send(res);
            }
            KernelCmd::FstatKfd { pid, kfd, reply } => {
                let res = self.vfs.fstat(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::FutimensKfd {
                pid,
                kfd,
                atime,
                mtime,
                reply,
            } => {
                let res = self
                    .vfs
                    .fsetattr(
                        pid,
                        kfd,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::ReaddirKfd { pid, kfd, reply } => {
                let res = self.vfs.fd_readdir(pid, kfd).await.map(|list| {
                    list.into_iter()
                        .map(|e| ReaddirEntry {
                            name: e.name,
                            ino: e.node.ino,
                            filetype: match e.file_type {
                                FileType::Dir => crate::errno::WASI_FILETYPE_DIRECTORY,
                                FileType::File => crate::errno::WASI_FILETYPE_REGULAR_FILE,
                                FileType::Symlink => crate::errno::WASI_FILETYPE_SYMBOLIC_LINK,
                                FileType::CharDevice => {
                                    crate::errno::WASI_FILETYPE_CHARACTER_DEVICE
                                }
                                FileType::Socket => crate::errno::WASI_FILETYPE_SOCKET_STREAM,
                                FileType::Fifo => crate::errno::WASI_FILETYPE_UNKNOWN,
                            },
                        })
                        .collect()
                });
                let _ = reply.send(res);
            }
            KernelCmd::StatAt {
                pid,
                anchor,
                path,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .statat(pid, Self::anchor_to_start(anchor), &path, follow)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::MkdirAt {
                pid,
                anchor,
                path,
                mode,
                reply,
            } => {
                let res = self
                    .vfs
                    .mkdirat(pid, Self::anchor_to_start(anchor), &path, mode)
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::UnlinkAt {
                pid,
                anchor,
                path,
                rmdir,
                reply,
            } => {
                let res = self
                    .vfs
                    .unlinkat(pid, Self::anchor_to_start(anchor), &path, rmdir)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::RenameAt {
                pid,
                from_anchor,
                from,
                to_anchor,
                to,
                noreplace,
                reply,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                let res = self
                    .vfs
                    .renameat(
                        pid,
                        Self::anchor_to_start(from_anchor),
                        &from,
                        Self::anchor_to_start(to_anchor),
                        &to,
                        rflags,
                    )
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::LinkAt {
                pid,
                from_anchor,
                from,
                to_anchor,
                to,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .linkat(
                        pid,
                        Self::anchor_to_start(from_anchor),
                        &from,
                        Self::anchor_to_start(to_anchor),
                        &to,
                        follow,
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SymlinkAt {
                pid,
                target,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .symlinkat(pid, &target, Self::anchor_to_start(anchor), &path)
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::ReadlinkAt {
                pid,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .readlinkat(pid, Self::anchor_to_start(anchor), &path)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::UtimensAt {
                pid,
                anchor,
                path,
                atime,
                mtime,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .setattrat(
                        pid,
                        Self::anchor_to_start(anchor),
                        &path,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                        follow,
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::Chdir { pid, path, reply } => {
                let res = self.vfs.chdir(pid, &path).await;
                let _ = reply.send(res);
            }
            KernelCmd::Fchdir { pid, kfd, reply } => {
                let res = self.vfs.fchdir(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::Getcwd { pid, reply } => {
                let res = self.vfs.getcwd(pid).await;
                let _ = reply.send(res);
            }
            KernelCmd::Chroot { pid, path, reply } => {
                let mut res = self.vfs.chroot(pid, &path).await;
                if res.is_ok()
                    && pid == 1
                    && !self.stage2_amutable_applied
                    && self.vfs.system_namespace().borrow().is_root_switched()
                {
                    // `R2-H5`: Record `stage2_amutable_applied = true` ONLY AFTER layout returns Ok.
                    res = self.apply_stage2_amutable_layout().await;
                    if res.is_ok() {
                        self.stage2_amutable_applied = true;
                    }
                }
                let _ = reply.send(res);
            }
            KernelCmd::Mount {
                pid,
                source,
                target,
                fstype,
                flags,
                data,
                reply,
            } => {
                // R6-B1 (#134): Route Wasm `host_mount` (`early_init.wasm` / `switch_root`)
                // through the exact same checked mount helper as RPC `Call::Mount`.
                let res = self
                    .mount_checked(
                        pid,
                        source.as_deref().unwrap_or(""),
                        &target,
                        fstype.as_deref(),
                        flags,
                        data.as_deref(),
                    )
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::Umount2 {
                pid,
                target,
                flags,
                reply,
            } => {
                let res = self
                    .umount2_and_drain_own_detached(pid, &target, flags)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::Statfs {
                pid,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .statfs(pid, Self::anchor_to_start(anchor), &path)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::Fstatfs { pid, kfd, reply } => {
                let res = self.vfs.fstatfs(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::Unshare { pid, flags, reply } => {
                let res = self.vfs.unshare(pid, flags);
                let _ = reply.send(res);
            }
            KernelCmd::Setns {
                pid,
                kfd,
                nstype,
                reply,
            } => {
                let res = self.vfs.setns(pid, kfd, nstype);
                let _ = reply.send(res);
            }
            KernelCmd::SetUmask { pid, umask, reply } => {
                let prev = self.vfs.set_umask(pid, umask & 0o777).unwrap_or(0o022);
                let _ = reply.send(prev);
            }
            KernelCmd::GuiPoll {
                pid,
                kfd,
                writing,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).and_then(|f| {
                    let dev = self.gui_reg.check(pid, f.open_ref())?;
                    Ok(match (dev, writing) {
                        (GuiDevice::Input, false) => self.gui_reg.ready(),
                        (GuiDevice::Display, true) => 1,
                        _ => 0,
                    })
                });
                let _ = reply.send(res);
            }
            KernelCmd::GuiInjectInput { event, reply } => {
                let res = self.gui_reg.enqueue(os_gui_proto::SeatEvent::Input(event));
                if res.is_ok() {
                    self.wake.notify();
                }
                let _ = reply.send(res);
            }
            KernelCmd::GuiInjectDisplay { pid, event, reply } => {
                let res = (|| {
                    let (id, generation) = match &event {
                        os_gui_proto::DisplayEvent::SurfaceDeviceLost {
                            surface_id,
                            generation,
                            ..
                        }
                        | os_gui_proto::DisplayEvent::SurfaceReady {
                            surface_id,
                            generation,
                            ..
                        }
                        | os_gui_proto::DisplayEvent::FramePresented {
                            surface_id,
                            generation,
                            ..
                        }
                        | os_gui_proto::DisplayEvent::FrameDropped {
                            surface_id,
                            generation,
                            ..
                        } => (*surface_id, *generation),
                    };
                    let b = self.gui_reg.binding(id)?;
                    if b.pid != pid || !b.pixel || generation != b.generation {
                        return Err(Errno::EACCES);
                    }
                    // Deliver into `/dev/input` BEFORE retiring in-flight reservations so transient
                    // queue pressure (`EAGAIN`) never silently strands client acknowledgments.
                    let completion = match &event {
                        os_gui_proto::DisplayEvent::FramePresented { frame_id, .. }
                        | os_gui_proto::DisplayEvent::FrameDropped { frame_id, .. } => {
                            Some(Some(*frame_id))
                        }
                        os_gui_proto::DisplayEvent::SurfaceDeviceLost { .. } => Some(None),
                        os_gui_proto::DisplayEvent::SurfaceReady { .. } => None,
                    };
                    self.gui_reg
                        .enqueue(os_gui_proto::SeatEvent::Display(event))?;
                    match completion {
                        Some(Some(fid)) => self.gui_state.complete_scene_slot(id, generation, fid),
                        Some(None) => self.gui_state.clear_scene_slots(id),
                        None => {}
                    }
                    Ok(())
                })();
                if res.is_ok() {
                    self.wake.notify();
                }
                let _ = reply.send(res);
            }
            KernelCmd::GuiSurfaceBinding { surface_id, reply } => {
                let res = (|| {
                    let b = self.gui_reg.binding(surface_id)?;
                    let uid = self
                        .proc_table
                        .borrow()
                        .proc(b.pid)
                        .filter(|p| p.state != abi::ProcState::Zombie)
                        .map(|p| p.cred.identity.id)
                        .ok_or(Errno::ESTALE)?;
                    let verified_service = self
                        .verified_gui_images
                        .get(&b.pid)
                        .map(|s| (*s).to_string());
                    Ok(crate::gui_host::NativeSurfaceBindingInfo {
                        pid: b.pid,
                        endpoint: b.endpoint,
                        generation: b.generation,
                        pixel: b.pixel,
                        uid,
                        verified_service,
                    })
                })();
                let _ = reply.send(res);
            }
            KernelCmd::GuiReadPinnedAsset {
                pin_id,
                surface_id,
                offset,
                length,
                reply,
            } => {
                let res = async {
                    if length == 0 || (length as usize) > crate::gui_host::MAX_GUI_PIN_READ_CHUNK {
                        return Err(Errno::EINVAL);
                    }
                    let (file, size, owner_pid) =
                        self.gui_state.lookup_pinned(pin_id, surface_id)?;
                    let binding = self.gui_reg.binding(surface_id)?;
                    if binding.pid != owner_pid {
                        return Err(Errno::ESTALE);
                    }
                    if offset >= size {
                        return Ok(Vec::new());
                    }
                    let to_read = (length as u64).min(size - offset) as usize;
                    let mut buf = vec![0u8; to_read];
                    let n = file.read_at(&mut buf, offset).await?;
                    buf.truncate(n);
                    Ok(buf)
                }
                .await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiPixelOp { pid, op } => match op {
                crate::gui_host::NativePixelOp::Paint {
                    surface_id,
                    generation,
                    color,
                } => {
                    if let Ok(b) = self.gui_reg.binding(surface_id)
                        && b.pid == pid
                        && b.pixel
                        && b.generation == generation
                    {
                        self.gui_state
                            .emit_pixel(crate::gui_host::NativePixelCmd::Paint {
                                surface_id,
                                owner_pid: pid,
                                generation,
                                color,
                            });
                        self.wake.notify();
                    }
                }
                crate::gui_host::NativePixelOp::Resize {
                    surface_id,
                    generation,
                    width,
                    height,
                } => {
                    if let Ok(b) = self.gui_reg.binding(surface_id)
                        && b.pid == pid
                        && b.pixel
                        && generation.is_none_or(|g| g == b.generation)
                    {
                        self.gui_state
                            .emit_pixel(crate::gui_host::NativePixelCmd::Resize {
                                surface_id,
                                owner_pid: pid,
                                generation: b.generation,
                                width,
                                height,
                            });
                        self.wake.notify();
                    }
                }
                crate::gui_host::NativePixelOp::SubmitScene {
                    surface_id,
                    generation,
                    frame_id,
                    frame,
                } => {
                    if let Ok(b) = self.gui_reg.binding(surface_id)
                        && b.pid == pid
                        && b.pixel
                        && b.generation == generation
                        && frame.validate().is_ok()
                        && frame.frame_id == frame_id
                        && self
                            .gui_state
                            .try_reserve_scene_slot(pid, surface_id, generation, frame_id)
                            .is_ok()
                    {
                        self.gui_state
                            .emit_pixel(crate::gui_host::NativePixelCmd::SubmitScene {
                                surface_id,
                                owner_pid: pid,
                                generation,
                                frame_id,
                                frame,
                            });
                        self.wake.notify();
                    }
                }
            },
            KernelCmd::GuiPixelSubmit {
                pid,
                surface_id,
                generation,
                frame_id,
                frame,
                reply,
            } => {
                let res = (|| {
                    let b = self.gui_reg.binding(surface_id)?;
                    if b.pid != pid || !b.pixel {
                        return Err(Errno::EACCES);
                    }
                    if b.generation != generation {
                        return Err(Errno::ESTALE);
                    }
                    if frame.frame_id != frame_id {
                        return Err(Errno::EINVAL);
                    }
                    frame.validate().map_err(|e| e.to_errno())?;
                    self.gui_state
                        .try_reserve_scene_slot(pid, surface_id, generation, frame_id)?;
                    self.gui_state
                        .emit_pixel(crate::gui_host::NativePixelCmd::SubmitScene {
                            surface_id,
                            owner_pid: pid,
                            generation,
                            frame_id,
                            frame,
                        });
                    self.wake.notify();
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            KernelCmd::GuiLocalGreeterStatus { active_uid, reply } => {
                let res = self.handle_gui_local_greeter_status(active_uid).await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiLocalUnlockVerify {
                uid,
                password,
                reply,
            } => {
                let res = self.handle_gui_local_unlock_verify(uid, &password).await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiLocalSwitchAuth {
                username,
                password,
                reply,
            } => {
                let res = self
                    .handle_gui_local_switch_auth(&username, &password)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiUnpinAsset { pin_id, reply } => {
                self.gui_state.unpin_by_id(pin_id);
                let _ = reply.send(());
            }
            KernelCmd::GuiStagePickedFile {
                request_id,
                index,
                total,
                data,
                reply,
            } => {
                let res = self
                    .handle_gui_stage_picked_file(request_id, index, total, &data)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiCleanupPickedFiles { request_id, reply } => {
                let res = self.handle_gui_cleanup_picked_files(request_id).await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiRegisterHostFolder {
                host_path,
                writable,
                execute,
                owner_uid,
                reply,
            } => {
                let res = self
                    .mount_host
                    .register_host_folder(host_path, writable, execute, owner_uid);
                let _ = reply.send(res);
            }
            KernelCmd::GuiRenewHostFolder {
                source_id,
                writable,
                owner_uid,
                reply,
            } => {
                let res = self
                    .mount_host
                    .renew_host_folder(&source_id, writable, owner_uid);
                let _ = reply.send(res);
            }
            KernelCmd::GuiLocalIdentity { active_uid, reply } => {
                let res = self.handle_gui_local_identity(active_uid).await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiReadUserSettings { uid, reply } => {
                let res = self.handle_gui_read_user_settings(uid).await;
                let _ = reply.send(res);
            }
            KernelCmd::GuiWriteUserSettings {
                uid,
                theme,
                dock_autohide,
                reply,
            } => {
                let res = self
                    .handle_gui_write_user_settings(uid, &theme, dock_autohide)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::TunPoll {
                pid,
                kfd,
                writing,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).and_then(|f| {
                    let st = self.tun_reg.poll_open(f.open_ref(), writing)?;
                    Ok(SockPollReply {
                        ready: st.ready,
                        nbytes: st.nbytes,
                        hangup: st.hangup,
                    })
                });
                let _ = reply.send(res);
            }

            // ---- AF_UNIX ----
            KernelCmd::SockCreate {
                pid,
                sock_type,
                nonblock,
                reply,
            } => {
                let res = (|| {
                    let st = SockType::from_raw(sock_type)?;
                    let cred = self.peer_cred_for(pid)?;
                    let id = self.socks.create(pid, st, cred)?;
                    if nonblock {
                        self.socks.set_nonblock(pid, id, true)?;
                    }
                    Ok(u64::from(id))
                })();
                let _ = reply.send(res);
            }
            KernelCmd::SockPair {
                pid,
                sock_type,
                nonblock,
                reply,
            } => {
                let res = (|| {
                    let st = SockType::from_raw(sock_type)?;
                    let cred = self.peer_cred_for(pid)?;
                    let pair = self.socks.socketpair(pid, st, cred)?;
                    if nonblock {
                        let _ = self.socks.set_nonblock(pid, pair.sock_a, true);
                        let _ = self.socks.set_nonblock(pid, pair.sock_b, true);
                    }
                    Ok((u64::from(pair.sock_a), u64::from(pair.sock_b)))
                })();
                let _ = reply.send(res);
            }
            KernelCmd::SockSetNonblock {
                pid,
                sock_id,
                nonblock,
                reply,
            } => {
                let res = self
                    .socks
                    .set_nonblock(pid, sock_id as SockId, nonblock)
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SockBind {
                pid,
                sock_id,
                path,
                reply,
            } => {
                let sid = sock_id as SockId;
                let res = async {
                    self.socks.begin_bind(pid, sid, &path)?;
                    match self
                        .vfs
                        .mksockat_with_parent(pid, StartAnchor::AtFdCwd, &path, 0o777)
                        .await
                    {
                        Ok((entry, pin, parent, name)) => {
                            let key = SocketInodeKey {
                                fs_id: entry.handle.fs.clone(),
                                node: entry.handle.node,
                            };
                            if let Err(e) = self.socks.finish_bind(pid, sid, key, path.clone()) {
                                self.socks.abort_bind(sid);
                                let _ = self
                                    .vfs
                                    .rollback_created_inode(
                                        pid,
                                        &pin,
                                        &parent,
                                        &name,
                                        entry.handle.node,
                                    )
                                    .await;
                                return Err(e);
                            }
                            Ok(())
                        }
                        Err(e) => {
                            self.socks.abort_bind(sid);
                            Err(e)
                        }
                    }
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockListen {
                pid,
                sock_id,
                backlog,
                reply,
            } => {
                let res = (|| {
                    let cred = self.peer_cred_for(pid)?;
                    self.socks.listen(pid, sock_id as SockId, backlog, cred)
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockAccept {
                pid,
                sock_id,
                nonblock_new,
                reply,
            } => {
                let res = (|| {
                    let cred = self.peer_cred_for(pid)?;
                    match self.socks.accept(pid, sock_id as SockId, cred) {
                        Ok(acc) => {
                            if nonblock_new {
                                let _ = self.socks.set_nonblock(pid, acc.sock_id, true);
                            }
                            Ok(Some((u64::from(acc.sock_id), acc.peer_cred)))
                        }
                        Err(Errno::EAGAIN) => Ok(None),
                        Err(e) => Err(e),
                    }
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockConnect {
                pid,
                sock_id,
                path,
                reply,
            } => {
                let res = async {
                    let cred = self.peer_cred_for(pid)?;
                    let entry = self
                        .vfs
                        .resolve_socket_inode(pid, StartAnchor::AtFdCwd, &path)
                        .await?;
                    let key = SocketInodeKey {
                        fs_id: entry.handle.fs.clone(),
                        node: entry.handle.node,
                    };
                    let conn = self
                        .socks
                        .connect(pid, sock_id as SockId, &key, path, cred)?;
                    Ok(conn.peer_cred)
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockShutdown {
                pid,
                sock_id,
                how,
                reply,
            } => {
                let res = self.socks.shutdown(pid, sock_id as SockId, how).map(|_| ());
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockSendMsg {
                pid,
                sock_id,
                data,
                fds,
                addr,
                flags,
                reply,
            } => {
                let _ = flags;
                let res = async {
                    let cred = self.peer_cred_for(pid)?;
                    let dest_key = if let Some(ref path) = addr {
                        let entry = self
                            .vfs
                            .resolve_socket_inode(pid, StartAnchor::AtFdCwd, path)
                            .await?;
                        Some(SocketInodeKey {
                            fs_id: entry.handle.fs.clone(),
                            node: entry.handle.node,
                        })
                    } else {
                        None
                    };
                    let mut encoded = Vec::with_capacity(fds.len());
                    let mut side_keys = Vec::new();
                    let mut consumed_pick = false;
                    for rfd in fds {
                        match self.encode_rights_fd(pid, sock_id as SockId, rfd) {
                            Ok((in_fd, pick_used)) => {
                                if pick_used {
                                    consumed_pick = true;
                                }
                                if let InFlightFd::Pty { handle, .. } = &in_fd {
                                    side_keys.push(*handle);
                                }
                                encoded.push(in_fd);
                            }
                            Err(e) => {
                                for k in side_keys {
                                    self.rights_side_table.remove(&k);
                                }
                                return Err(e);
                            }
                        }
                    }
                    let outcome = match self.socks.sendmsg(
                        pid,
                        sock_id as SockId,
                        &data,
                        encoded,
                        dest_key.as_ref(),
                        cred,
                        None,
                    ) {
                        Ok(o) => {
                            if consumed_pick {
                                self.gui_state.pick_fds.remove(&pid);
                            }
                            o
                        }
                        Err(e) => {
                            for k in side_keys {
                                self.rights_side_table.remove(&k);
                            }
                            return Err(e);
                        }
                    };
                    Ok(outcome.sent)
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockRecvMsg {
                pid,
                sock_id,
                max_bytes,
                max_fds,
                flags,
                reply,
            } => {
                let cloexec = (flags & abi::socket::MSG_CMSG_CLOEXEC) != 0;
                let res = (|| {
                    let out = self.socks.recvmsg(
                        pid,
                        sock_id as SockId,
                        max_bytes,
                        max_fds,
                        flags,
                        None,
                    )?;
                    for dropped in out.dropped_fds {
                        if let InFlightFd::Pty { handle, .. } = dropped {
                            self.rights_side_table.remove(&handle);
                        }
                    }
                    let mut out_fds = Vec::with_capacity(out.fds.len());
                    let mut out_flags = out.out_flags;
                    for in_fd in out.fds {
                        match self.decode_rights_fd(pid, sock_id as SockId, cloexec, in_fd) {
                            Ok(r) => out_fds.push(r),
                            Err(_) => out_flags |= abi::socket::MSG_CTRUNC,
                        }
                    }
                    let reported_len = if (flags & abi::socket::MSG_TRUNC) != 0 {
                        out.orig_len
                    } else {
                        out.data.len()
                    };
                    Ok(SockRecvReply {
                        data: out.data,
                        reported_len,
                        fds: out_fds,
                        peer_cred: out.peer_cred,
                        out_flags,
                    })
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockPeerCred {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.peer_cred(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetsockname {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.getsockname(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetpeername {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.getpeername(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetsockopt {
                pid,
                sock_id,
                level,
                optname,
                reply,
            } => {
                let res = self
                    .socks
                    .getsockopt(pid, sock_id as SockId, level, optname);
                let _ = reply.send(res);
            }
            KernelCmd::SockSetsockopt {
                pid,
                sock_id,
                level,
                optname,
                val,
                reply,
            } => {
                let res = self
                    .socks
                    .setsockopt(pid, sock_id as SockId, level, optname, val)
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SockPoll {
                pid,
                sock_id,
                writing,
                reply,
            } => {
                let res =
                    self.socks
                        .poll(pid, sock_id as SockId, writing)
                        .map(|st| SockPollReply {
                            ready: st.ready,
                            nbytes: st.nbytes,
                            hangup: st.hangup,
                        });
                let _ = reply.send(res);
            }
            KernelCmd::SockHold {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.hold(pid, sock_id as SockId, 1);
                let _ = reply.send(res);
            }
            KernelCmd::SockClose {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.close(pid, sock_id as SockId, 1).map(|batch| {
                    for fd in batch.dropped_fds {
                        if let InFlightFd::Pty { handle, .. } = fd {
                            self.rights_side_table.remove(&handle);
                        }
                    }
                });
                self.wake.notify();
                let _ = reply.send(res);
            }

            // ---- Process / Signals / Credentials / Batch ----
            KernelCmd::SysBatch {
                pid,
                umask,
                calls,
                guest_fds,
                reply,
            } => {
                self.io_pace.deferred_sleep_ms.set(0);
                let results = crate::io_uring_actor::WithCellValue::new(
                    Rc::clone(&self.io_pace.defer_sleep),
                    true,
                    self.eval_batch(pid, umask, calls, &guest_fds),
                )
                .await;
                let deferred_io_sleep_ms = self.io_pace.deferred_sleep_ms.replace(0);
                let _ = reply.send((results, deferred_io_sleep_ms));
            }
            KernelCmd::GetCreds { pid, reply } => {
                let res = self.eval_getcreds(pid).await;
                let _ = reply.send(res);
            }
            KernelCmd::GetProcParent {
                pid: _,
                target,
                reply,
            } => {
                let res = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(target)
                    .map(|s| s.ppid)
                    .ok_or(Errno::ESRCH);
                let _ = reply.send(res);
            }
            KernelCmd::GetPgid { pid, target, reply } => {
                let res = self
                    .proc_table
                    .borrow()
                    .getpgid(HOST_LABEL, pid, target)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::GetSid { pid, target, reply } => {
                let res = self
                    .proc_table
                    .borrow()
                    .getsid(HOST_LABEL, pid, target)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::SetPgid {
                pid,
                target,
                pgid,
                reply,
            } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .setpgid(HOST_LABEL, pid, target, pgid)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::SetSid { pid, reply } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .setsid(HOST_LABEL, pid)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::Kill {
                pid,
                target,
                signal,
                reply,
            } => {
                let res = (|| {
                    let cred = self.identity_for(pid)?;
                    let deliveries = self
                        .proc_table
                        .borrow_mut()
                        .kill(&cred, Some(pid), Target::of(&target), signal, now_secs())
                        .map_err(|e| e.errno)?;
                    self.deliver_signals(deliveries);
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            KernelCmd::KillPgrp { pgrp, signal } => {
                if pgrp != 0 {
                    let kill_res = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        signal,
                        now_secs(),
                    );
                    if let Ok(deliveries) = kill_res {
                        self.deliver_signals(deliveries);
                    }
                }
            }
            KernelCmd::ReportStopped { pid, signal } => {
                let _ = self
                    .proc_table
                    .borrow_mut()
                    .report_stopped(HOST_LABEL, pid, signal);
                self.wake.notify();
            }
            KernelCmd::Waitpid {
                pid,
                target,
                options,
                host_reap,
                reply,
            } => {
                let res = if host_reap {
                    let target_pid = target.max(0) as u32;
                    let mut tbl = self.proc_table.borrow_mut();
                    match tbl.reap_init_child(HOST_LABEL, &Identity::root(), target_pid) {
                        Ok(proc) => Ok(WaitResult {
                            pid: proc.pid,
                            status: proc.status,
                            signal: proc.signal,
                            stopped: false,
                            continued: false,
                            nothing: false,
                        }),
                        Err(e) if e.errno == Errno::EAGAIN => Ok(WaitResult {
                            pid: 0,
                            status: 0,
                            signal: None,
                            stopped: false,
                            continued: false,
                            nothing: true,
                        }),
                        Err(e) => Err(e.errno),
                    }
                } else {
                    match self
                        .proc_table
                        .borrow_mut()
                        .waitpid(HOST_LABEL, pid, target, options)
                    {
                        Ok(WaitOutcome::Pending) => Ok(WaitResult {
                            pid: 0,
                            status: 0,
                            signal: None,
                            stopped: false,
                            continued: false,
                            nothing: true,
                        }),
                        Ok(WaitOutcome::Reaped(proc)) => Ok(WaitResult {
                            pid: proc.pid,
                            status: proc.status,
                            signal: proc.signal,
                            stopped: false,
                            continued: false,
                            nothing: false,
                        }),
                        Ok(WaitOutcome::Event { pid, status }) => {
                            let stopped = (status & 0xff) == 0x7f;
                            let continued = status == 0xffff;
                            let signal = stopped.then_some(((status >> 8) & 0xff) as u8);
                            Ok(WaitResult {
                                pid,
                                status,
                                signal,
                                stopped,
                                continued,
                                nothing: false,
                            })
                        }
                        Err(e) => Err(e.errno),
                    }
                };
                let _ = reply.send(res);
            }
            KernelCmd::ReserveMemory { pid, bytes, reply } => {
                let (res, batch) = {
                    let mut tbl = self.proc_table.borrow_mut();
                    tbl.reserve_memory_with_effects(HOST_LABEL, pid, bytes, true, now_secs())
                };
                self.apply_cgroup_effects(batch);
                let _ = reply.send(res.map_err(|e| e.errno));
            }
            KernelCmd::AckFreeze {
                pid,
                freeze_gen,
                parked,
            } => {
                let batch = {
                    let mut tbl = self.proc_table.borrow_mut();
                    tbl.ack_freeze(pid, freeze_gen, parked).ok()
                };
                if let Some(batch) = batch {
                    self.apply_cgroup_effects(batch);
                }
            }
            KernelCmd::PrepareFork {
                parent_pid,
                fds,
                reply,
            } => {
                let res = self.prepare_fork(parent_pid, fds).await;
                let _ = reply.send(res);
            }
            KernelCmd::PrepareExec {
                pid,
                file,
                argv,
                env,
                search,
                reply,
            } => {
                let res = self.prepare_exec(pid, &file, argv, env, search).await;
                let _ = reply.send(res);
            }
            KernelCmd::PrepareSpawn {
                req,
                deadline,
                cancel,
                reply,
            } => {
                let is_aborted = |reply: &tokio::sync::oneshot::Sender<
                    Result<crate::kernel_rpc::PreparedSpawn, Errno>,
                >| {
                    reply.is_closed()
                        || cancel
                            .as_ref()
                            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
                        || deadline.is_some_and(|d| std::time::Instant::now() >= d)
                };
                if is_aborted(&reply) {
                    let _ = reply.send(Err(Errno::ETIMEDOUT));
                } else {
                    let host_owned = req.host_owned;
                    match self.prepare_spawn(*req).await {
                        Ok(prepared) => {
                            let child_pid = prepared.0;
                            if is_aborted(&reply) {
                                drop(prepared);
                                self.dispose_cancelled_spawn(child_pid, host_owned).await;
                                let _ = reply.send(Err(Errno::ETIMEDOUT));
                            } else if let Err(Ok(returned)) = reply.send(Ok(prepared)) {
                                drop(returned);
                                self.dispose_cancelled_spawn(child_pid, host_owned).await;
                            }
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
            }
            KernelCmd::ProcessExited {
                pid,
                code,
                signal,
                reply,
            } => {
                self.handle_process_exit(pid, code, signal).await;
                let _ = reply.send(());
            }
            KernelCmd::SpawnThread {
                tgid,
                clear_child_tid,
                tls_base,
                stack_ptr,
                initial_mask,
                reply,
            } => {
                let spawned = {
                    self.proc_table
                        .borrow_mut()
                        .spawn_thread(
                            HOST_LABEL,
                            tgid,
                            clear_child_tid,
                            tls_base,
                            stack_ptr,
                            initial_mask,
                        )
                        .map_err(|e| e.errno)
                };
                let res = spawned.map(|info| {
                    let ctrl = SignalControl::new();
                    ctrl.bind_cgroup_runtime(Arc::clone(&self.cgroup_rt));
                    if info.frozen {
                        ctrl.set_freeze(true, info.freeze_gen);
                    }
                    self.sig_ctrls
                        .borrow_mut()
                        .insert(info.tid, Arc::clone(&ctrl));
                    {
                        let tbl = self.proc_table.borrow();
                        self.cgroup_rt.sync_from_table(&tbl);
                    }
                    crate::kernel_rpc::PreparedThread {
                        tgid: info.tgid,
                        tid: info.tid,
                        addr_space_id: info.addr_space_id,
                        addr_space_gen: info.addr_space_gen,
                        sig_ctrl: ctrl,
                        frozen: info.frozen,
                        freeze_gen: info.freeze_gen,
                    }
                });
                let _ = reply.send(res);
            }
            KernelCmd::ThreadExited {
                tgid,
                tid,
                code,
                reply,
            } => {
                self.sig_ctrls.borrow_mut().remove(&tid);
                self.cgroup_rt.remove_pid(tid);
                self.concurrency.futexes.interrupt_tid(tid);
                let out =
                    self.proc_table
                        .borrow_mut()
                        .thread_exit(HOST_LABEL, tid, code, now_secs());
                let resp = match out {
                    Ok(dispatch) => {
                        if let Some(proc_exit) = dispatch.process_exit {
                            self.deliver_signals(proc_exit.signals);
                        }
                        crate::kernel_rpc::ThreadExitedReply {
                            was_last_thread: dispatch.thread.was_last_thread,
                            clear_child_tid: dispatch.thread.clear_child_tid,
                            group_exit_code: dispatch.thread.group_exit_code,
                            group_exit_signal: dispatch.thread.group_exit_signal,
                        }
                    }
                    Err(_) => crate::kernel_rpc::ThreadExitedReply {
                        was_last_thread: tid == tgid,
                        clear_child_tid: None,
                        group_exit_code: code,
                        group_exit_signal: None,
                    },
                };
                self.wake.notify();
                let _ = reply.send(resp);
            }
            KernelCmd::ExitGroup {
                tgid,
                caller_tid,
                code,
                signal,
                reply,
            } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .exit_group(HOST_LABEL, tgid, Some(caller_tid), code, signal)
                    .map_err(|e| e.errno);
                match res {
                    Ok(out) => {
                        self.concurrency
                            .futexes
                            .interrupt_addr_space(out.addr_space_id, out.addr_space_gen);
                        let _ = self.concurrency.io_urings.borrow_mut().close_for_tgid(tgid);
                        let _ = self.concurrency.reactor.borrow_mut().cancel_for_tgid(tgid);
                        {
                            let map = self.sig_ctrls.borrow();
                            for &sib in &out.sibling_tids {
                                if let Some(ctrl) = map.get(&sib) {
                                    ctrl.deliver(abi::SIGKILL);
                                }
                            }
                        }
                        self.wake.notify();
                        let _ = reply.send(Ok(out.sibling_tids));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            KernelCmd::Tgkill {
                caller_tgid,
                target_tgid,
                target_tid,
                signal,
                reply,
            } => {
                let res = match self.identity_for(caller_tgid) {
                    Ok(cred) => {
                        let fatal = signal == abi::SIGKILL;
                        let tgkill_res = self.proc_table.borrow_mut().tgkill(
                            &cred,
                            target_tgid,
                            target_tid,
                            signal,
                            fatal,
                        );
                        match tgkill_res {
                            Ok(os_kernel::task_table::SignalRoute::FatalGroup {
                                tids,
                                signal: s,
                                ..
                            }) => {
                                let map = self.sig_ctrls.borrow();
                                for tid in tids {
                                    if let Some(ctrl) = map.get(&tid) {
                                        ctrl.deliver(s);
                                    }
                                    self.concurrency.futexes.interrupt_tid(tid);
                                }
                                self.wake.notify();
                                Ok(())
                            }
                            Ok(os_kernel::task_table::SignalRoute::DeliveredToTid {
                                tid,
                                signal: s,
                                ..
                            }) => {
                                if let Some(ctrl) = self.sig_ctrls.borrow().get(&tid) {
                                    ctrl.deliver(s);
                                }
                                self.concurrency.futexes.interrupt_tid(tid);
                                self.wake.notify();
                                Ok(())
                            }
                            Ok(os_kernel::task_table::SignalRoute::QueuedOnGroup { .. }) => Ok(()),
                            Err(e) => Err(e.errno),
                        }
                    }
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            KernelCmd::GetAddrSpace { pid, reply } => {
                let pair = self.proc_table.borrow().addr_space(pid);
                let _ = reply.send(pair);
            }
            KernelCmd::UringGetRingMeta {
                tgid,
                ring_kfd,
                reply,
            } => {
                let res = crate::io_uring_actor::query_ring_meta(
                    &self.vfs,
                    &self.proc_table,
                    &self.concurrency,
                    tgid,
                    ring_kfd,
                );
                let _ = reply.send(res);
            }
            KernelCmd::UringEnter {
                tgid,
                tid: _,
                addr_space_gen,
                ring_kfd,
                expected_ring_id,
                expected_sq_head,
                guest_cq_head,
                ops,
                min_complete,
                flags,
                reply,
            } => {
                let cred = match self.peer_cred_for(tgid) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                if (flags & !abi::io_uring::IORING_ENTER_VALID_FLAGS) != 0 {
                    let _ = reply.send(Err(Errno::EINVAL));
                    return;
                }
                match crate::io_uring_actor::admit_uring_batch_with_socks(
                    &self.vfs,
                    &mut self.socks,
                    &self.proc_table,
                    &self.concurrency,
                    &self.wake,
                    tgid,
                    addr_space_gen,
                    ring_kfd,
                    expected_ring_id,
                    expected_sq_head,
                    guest_cq_head,
                    ops,
                    cred,
                ) {
                    Ok((ring_id, submitted)) => {
                        let want_wait = (flags & abi::io_uring::IORING_ENTER_GETEVENTS) != 0
                            || min_complete > 0;
                        let pt = Rc::clone(&self.proc_table);
                        let conc = self.concurrency.clone_handle();
                        let wake = Arc::clone(&self.wake);
                        let h = tokio::task::spawn_local(async move {
                            // Yield once so immediate LocalSet ops (file reads/writes/fsync) run before draining.
                            tokio::task::yield_now().await;
                            if want_wait {
                                crate::io_uring_actor::wait_for_ring_cqes(
                                    &pt,
                                    &conc,
                                    tgid,
                                    addr_space_gen,
                                    ring_id,
                                    min_complete,
                                )
                                .await;
                            }
                            let res = crate::io_uring_actor::collect_uring_enter_reply(
                                &pt,
                                &conc,
                                &wake,
                                tgid,
                                addr_space_gen,
                                ring_id,
                                submitted,
                            );
                            let _ = reply.send(res);
                        });
                        self.concurrency.track_bg_task(h);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            KernelCmd::AnonPoll { pid, kfd, reply } => {
                let res = self.vfs.get_file(pid, kfd).and_then(|file| {
                    let anon = file.anon_inode_file().ok_or(Errno::EINVAL)?;
                    let ops = anon.ops.as_ref().ok_or(Errno::EINVAL)?;
                    Ok(ops.poll_events())
                });
                let _ = reply.send(res);
            }
            KernelCmd::SetTty {
                pid,
                tty,
                tty_fds,
                reply,
            } => {
                if let Some(tty_num) = tty {
                    let _ = self
                        .proc_table
                        .borrow_mut()
                        .set_tty(HOST_LABEL, pid, tty_num, tty_fds);
                }
                let _ = reply.send(());
            }
            KernelCmd::GetProcTtyInfo { pid, reply } => {
                let info = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(pid)
                    .map(|s| (s.pgid, s.sid, s.tty))
                    .unwrap_or((pid, pid, None));
                let _ = reply.send(info);
            }
            KernelCmd::PtyHangup { number, pgrp, sid } => {
                self.dev_pts.close_pty(number);
                self.ptys.remove(number);
                if pgrp != 0 {
                    let d1 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        abi::SIGHUP,
                        now_secs(),
                    );
                    if let Ok(d) = d1 {
                        self.deliver_signals(d);
                    }
                    let d2 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        abi::SIGCONT,
                        now_secs(),
                    );
                    if let Ok(d) = d2 {
                        self.deliver_signals(d);
                    }
                }
                if sid != 0 && sid != pgrp {
                    let d1 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Pid(sid),
                        abi::SIGHUP,
                        now_secs(),
                    );
                    if let Ok(d) = d1 {
                        self.deliver_signals(d);
                    }
                    let d2 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Pid(sid),
                        abi::SIGCONT,
                        now_secs(),
                    );
                    if let Ok(d) = d2 {
                        self.deliver_signals(d);
                    }
                }
            }
            KernelCmd::AllocPty { pid, locked, reply } => {
                let res = self.identity_for(pid).map(|ident| {
                    let master = self.ptys.allocate_owned(ident.id, ident.group, locked);
                    self.dev_pts
                        .register_pty(master.number, ident.id, ident.group, 0o620);
                    master
                });
                let _ = reply.send(res);
            }
            KernelCmd::RegisterPty {
                number,
                uid,
                gid,
                mode,
                reply,
            } => {
                if let Some(pty) = self.ptys.get(number) {
                    pty.set_owner(uid, gid);
                }
                self.dev_pts.register_pty(number, uid, gid, mode);
                let _ = reply.send(());
            }
            KernelCmd::GetProcCredAndCtty { pid, reply } => {
                let res = self.identity_for(pid).map(|ident| {
                    let ctty = self
                        .proc_table
                        .borrow()
                        .proc_snapshot(pid)
                        .and_then(|s| s.tty);
                    (ident.id, ident.group, ctty)
                });
                let _ = reply.send(res);
            }
            KernelCmd::CommitCowfsNow { reply } => {
                let res = self.commit_all_cowfs().await;
                let _ = reply.send(res);
            }
            KernelCmd::Inspect { reply } => {
                let snap = self.inspect_snapshot().await;
                let _ = reply.send(snap);
            }
            KernelCmd::Shutdown { reply } => {
                // Terminate any remaining guest process threads cleanly before closing CowFs.
                for ctrl in self.sig_ctrls.borrow().values() {
                    ctrl.deliver(abi::SIGKILL);
                }
                self.wake.notify();
                let clean = self.close_all_cowfs_clean_with_retry().await;
                let _ = reply.send(clean);
            }
        }
    }
}
