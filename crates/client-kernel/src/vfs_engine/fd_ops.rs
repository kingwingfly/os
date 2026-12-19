use super::batch_dispatch::{canonical_server_dev_path, content_type_for_path, safe_statfs_for_js};
use super::grants::check_proc_device_allowlist;
use super::*;
use crate::{INIT, Kernel};
use abi::contract::{cowfs_ioctl, unshare_flags};
use abi::{Batch, Errno, LocalExecutable, Time};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use vfs::{
    Cred, FileRef, FileType, FsId, Identity, LockFamily, LockKind, LockRange, MountId,
    MountNamespace, ProviderState, RenameFlags, SeekFrom, SetAttr, StartAnchor, Vfs,
};

#[wasm_bindgen]
impl Kernel {
    pub(super) async fn resolve_page_creds(
        &self,
        vfs: &Vfs,
        session_id: &str,
        umask: u16,
        requested_sudo: bool,
    ) -> vfs::Result<(Rc<RefCell<MountNamespace>>, Cred, bool)> {
        if session_id.is_empty() {
            if requested_sudo {
                return Err(Errno::EPERM);
            }
            let guest = Identity::guest();
            let mut rt = self.vfs_rt.borrow_mut();
            rt.guest_page.get_or_insert_with(|| SessionVfs {
                epoch: Rc::new(()),
                page_proxy: None,
                gui_session_helper: None,
                session_id: String::new(),
                uid: guest.id,
                gid: guest.group,
                groups: guest.groups,
                mnt_ns: vfs.system_namespace(),
                baseline_mounts: BTreeSet::new(),
                generation: 0,
                user_mounts: BTreeMap::new(),
                pending_mounts: HashSet::new(),
                page_fds: HashMap::new(),
                delegated_uploads: HashMap::new(),
                next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
                next_page_fd: CLIENT_PAGE_FD_BASE,
            });
            return Ok((
                vfs.system_namespace(),
                Cred {
                    identity: Identity::guest(),
                    umask,
                    token: None,
                },
                false,
            ));
        }
        let (mnt_ns, mut cred, sess_uid, vfs) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt.sessions.get(session_id).ok_or(Errno::ENOENT)?;
            (
                Rc::clone(&sess.mnt_ns),
                sess.cred(umask),
                sess.uid,
                rt.vfs.clone(),
            )
        };
        if !requested_sudo {
            return Ok((mnt_ns, cred, false));
        }
        // Validate local sudo authorization strictly against local `/etc/sudoers` +
        // `sudo_timestamps` (ZERO network RPCs!).
        if !self.check_local_sudo_authorized(&vfs, sess_uid).await? {
            return Err(Errno::EPERM);
        }
        cred.identity = Identity::root();
        Ok((mnt_ns, cred, true))
    }

    /// Execute a page `abi::Batch` (`POST /api/sys` filesystem calls from `Files` / `shell.rs` /
    /// `upload.mjs`) inside `session_id`'s `MountNamespace`.
    pub async fn vfs_sys(
        &self,
        session_id: String,
        batch_json: String,
        fd_epoch: Option<String>,
    ) -> Result<String, JsValue> {
        let batch: Batch = serde_json::from_str(&batch_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let umask = batch.umask.unwrap_or(0o022);
        let requested_sudo = batch.sudo;

        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let spid = rt.alloc_scoped_pid();
            (rt.vfs.clone(), spid)
        };
        let (mnt_ns, mut cred, effective_sudo) = self
            .resolve_page_creds(&vfs, &session_id, umask, requested_sudo)
            .await
            .map_err(map_errno)?;
        cred.umask = umask;

        vfs.spawn_process(
            scoped_pid,
            INIT,
            cred.clone(),
            Some(Rc::clone(&mnt_ns)),
            None,
            None,
        )
        .map_err(map_errno)?;

        let results = self
            .with_page_scope(effective_sudo, async {
                let results = self
                    .execute_batch_on_pid(
                        &vfs,
                        scoped_pid,
                        Some(session_id.as_str()),
                        fd_epoch.as_deref(),
                        batch.calls,
                        effective_sudo,
                        batch.umask.is_none(),
                        cred.identity.id,
                        cred.umask,
                    )
                    .await;
                let _ = vfs.exit_process(scoped_pid).await;
                results
            })
            .await;
        serde_json::to_string(&abi::Results { results })
            .map_err(|e| vfs_js_err(Errno::EIO, e.to_string()))
    }

    /// Open a streaming read handle for page `/api/file?path=...`, probing size-0 virtual files
    /// (such as `/proc/*`) cleanly and validating HTTP `Range` bounds.
    pub async fn vfs_open_read(
        &self,
        session_id: String,
        path: String,
        range_start: Option<u64>,
        range_end: Option<u64>,
        head_only: bool,
    ) -> Result<JsValue, JsValue> {
        crate::cloudfs::clear_last_page_error();
        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            (rt.vfs.clone(), rt.alloc_scoped_pid())
        };
        let (mnt_ns, cred, _) = self
            .resolve_page_creds(&vfs, &session_id, 0o022, false)
            .await
            .map_err(map_errno)?;

        let epoch = self
            .vfs_rt
            .borrow()
            .page_session(&session_id)
            .ok_or_else(|| map_errno(Errno::ESTALE))?
            .epoch
            .clone();
        vfs.spawn_process(scoped_pid, INIT, cred, Some(mnt_ns), None, None)
            .map_err(map_errno)?;
        enum OpenReadOut {
            Range416 {
                total_size: u64,
            },
            Inline {
                status: u16,
                total_size: u64,
                content_range: Option<String>,
                content_type: &'static str,
                bytes: Vec<u8>,
            },
            Stream {
                status: u16,
                total_size: u64,
                content_range: Option<String>,
                content_type: &'static str,
                file_ref: FileRef,
                offset: u64,
                remaining: u64,
            },
        }
        let content_type = content_type_for_path(&path);
        let out = self
            .with_page_scope(false, async {
                let res = async {
                    let (file_ref, entry) = vfs
                        .open_file(scoped_pid, StartAnchor::Root, &path, abi::O_RDONLY, 0)
                        .await?;
                    if !entry.metadata.is_file() {
                        let _ = file_ref.close().await;
                        return Err(if entry.metadata.is_dir() {
                            Errno::EISDIR
                        } else {
                            Errno::EACCES
                        });
                    }
                    let mut total_size = file_ref.metadata().await?.size;
                    if total_size == 0 {
                        // Virtual files (`/proc/*`, dynamic synthetic nodes) report size 0 until read.
                        let mut probe = vec![0u8; 64 * 1024];
                        let read = file_ref.read_at(&mut probe, 0).await;
                        let _ = file_ref.close().await;
                        let n = read?;
                        drain_releases(&vfs);
                        total_size = n as u64;
                        if total_size == 0 {
                            if range_start.is_some() {
                                return Ok(OpenReadOut::Range416 { total_size: 0 });
                            }
                            return Ok(OpenReadOut::Inline {
                                status: 200,
                                total_size: 0,
                                content_range: None,
                                content_type,
                                bytes: Vec::new(),
                            });
                        }
                        if let Some(start) = range_start {
                            let last = total_size - 1;
                            let end = range_end.unwrap_or(last).min(last);
                            if start >= total_size || start > end {
                                return Ok(OpenReadOut::Range416 { total_size });
                            }
                            let slice = if head_only {
                                Vec::new()
                            } else {
                                probe[start as usize..=(end as usize)].to_vec()
                            };
                            return Ok(OpenReadOut::Inline {
                                status: 206,
                                total_size,
                                content_range: Some(format!("bytes {start}-{end}/{total_size}")),
                                content_type,
                                bytes: slice,
                            });
                        }
                        return Ok(OpenReadOut::Inline {
                            status: 200,
                            total_size,
                            content_range: None,
                            content_type,
                            bytes: if head_only {
                                Vec::new()
                            } else {
                                probe[..n].to_vec()
                            },
                        });
                    }

                    let (status, start, remaining, content_range) = match range_start {
                        Some(start) => {
                            let last = total_size - 1;
                            let end = range_end.unwrap_or(last).min(last);
                            if start >= total_size || start > end {
                                let _ = file_ref.close().await;
                                drain_releases(&vfs);
                                return Ok(OpenReadOut::Range416 { total_size });
                            }
                            (
                                206u16,
                                start,
                                end - start + 1,
                                Some(format!("bytes {start}-{end}/{total_size}")),
                            )
                        }
                        None => (200u16, 0u64, total_size, None),
                    };
                    if head_only || remaining == 0 {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Ok(OpenReadOut::Inline {
                            status,
                            total_size,
                            content_range,
                            content_type,
                            bytes: Vec::new(),
                        });
                    }
                    Ok(OpenReadOut::Stream {
                        status,
                        total_size,
                        content_range,
                        content_type,
                        file_ref,
                        offset: start,
                        remaining,
                    })
                }
                .await;
                let _ = vfs.exit_process(scoped_pid).await;
                res
            })
            .await
            .map_err(map_errno)?;

        let result_obj = js_sys::Object::new();
        match out {
            OpenReadOut::Range416 { total_size } => {
                let _ =
                    js_sys::Reflect::set(&result_obj, &"status".into(), &JsValue::from_f64(416.0));
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
            }
            OpenReadOut::Inline {
                status,
                total_size,
                content_range,
                content_type,
                bytes,
            } => {
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"status".into(),
                    &JsValue::from_f64(f64::from(status)),
                );
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
                if let Some(cr) = content_range {
                    let _ = js_sys::Reflect::set(&result_obj, &"contentRange".into(), &cr.into());
                }
                let _ =
                    js_sys::Reflect::set(&result_obj, &"contentType".into(), &content_type.into());
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"inlineBytes".into(),
                    &js_sys::Uint8Array::from(bytes.as_slice()).into(),
                );
            }
            OpenReadOut::Stream {
                status,
                total_size,
                content_range,
                content_type,
                file_ref,
                offset,
                remaining,
            } => {
                let alloc_stream = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    if !rt
                        .page_session(&session_id)
                        .is_some_and(|s| Rc::ptr_eq(&s.epoch, &epoch))
                    {
                        Err(Errno::EBADF)
                    } else if rt.read_streams.len() >= READ_STREAM_MAX {
                        Err(Errno::EMFILE)
                    } else {
                        let mut id = rt.next_read_stream;
                        while id == 0 || rt.read_streams.contains_key(&id) {
                            id = id.wrapping_add(1).max(1);
                        }
                        rt.next_read_stream = id.wrapping_add(1).max(1);
                        rt.read_streams.insert(
                            id,
                            ReadStreamEntry {
                                session_id,
                                file: file_ref.clone(),
                                offset,
                                remaining,
                            },
                        );
                        Ok(id)
                    }
                };
                let stream_id = match alloc_stream {
                    Ok(id) => id,
                    Err(Errno::EBADF) => {
                        file_ref.close().await.map_err(map_errno)?;
                        return Err(map_errno(Errno::EBADF));
                    }
                    Err(err) => {
                        let _ = file_ref.close().await;
                        return Err(map_errno(err));
                    }
                };
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"status".into(),
                    &JsValue::from_f64(f64::from(status)),
                );
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
                if let Some(cr) = content_range {
                    let _ = js_sys::Reflect::set(&result_obj, &"contentRange".into(), &cr.into());
                }
                let _ =
                    js_sys::Reflect::set(&result_obj, &"contentType".into(), &content_type.into());
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"streamId".into(),
                    &JsValue::from_f64(f64::from(stream_id)),
                );
            }
        }
        Ok(result_obj.into())
    }

    pub async fn vfs_read_stream_chunk(
        &self,
        session_id: String,
        stream_id: u32,
        max_bytes: Option<u32>,
    ) -> Result<Vec<u8>, JsValue> {
        let (file, offset, remaining) = {
            let rt = self.vfs_rt.borrow();
            let entry = rt
                .read_streams
                .get(&stream_id)
                .filter(|e| e.session_id == session_id)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            (entry.file.clone(), entry.offset, entry.remaining)
        };
        if remaining == 0 {
            self.vfs_close_read_stream(session_id, stream_id).await?;
            return Ok(Vec::new());
        }
        let max_req = (max_bytes.unwrap_or(256 * 1024) as usize).clamp(1, 4 * 1024 * 1024);
        let to_read = remaining.min(max_req as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let res = self
            .with_page_scope(false, file.read_at(&mut buf, offset))
            .await;
        match res {
            Ok(0) => {
                let _ = self.vfs_close_read_stream(session_id, stream_id).await;
                Ok(Vec::new())
            }
            Ok(n) => {
                buf.truncate(n);
                let mut rt = self.vfs_rt.borrow_mut();
                {
                    let entry = rt
                        .read_streams
                        .get_mut(&stream_id)
                        .filter(|e| {
                            e.session_id == session_id && e.file.ptr_eq(&file) && e.offset == offset
                        })
                        .ok_or_else(|| map_errno(Errno::EBADF))?;
                    entry.offset = entry.offset.saturating_add(n as u64);
                    entry.remaining = entry.remaining.saturating_sub(n as u64);
                }
                Ok(buf)
            }
            Err(err) => {
                let _ = self.vfs_close_read_stream(session_id, stream_id).await;
                Err(map_errno(err))
            }
        }
    }

    pub async fn vfs_close_read_stream(
        &self,
        session_id: String,
        stream_id: u32,
    ) -> Result<(), JsValue> {
        let removed = {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt
                .read_streams
                .get(&stream_id)
                .is_some_and(|e| e.session_id != session_id)
            {
                return Err(map_errno(Errno::EBADF));
            }
            rt.read_streams.remove(&stream_id)
        };
        if let Some(entry) = removed {
            let _ = self.with_page_scope(false, entry.file.close()).await;
        }
        Ok(())
    }

    /// Write an upload chunk to a client-side page upload `fd` (`>= 0x4000_0000`).
    pub async fn vfs_pwrite_chunk(
        &self,
        session_id: String,
        fd: u32,
        offset: u64,
        bytes: &[u8],
        chunk_index: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        crate::cloudfs::clear_last_page_error();
        let (entry, cred) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            let entry = sess
                .page_fds
                .get(&fd)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            (entry.clone(), sess.cred(0o022))
        };
        let offset = match chunk_index {
            Some(idx) => idx
                .checked_mul(entry.chunk_size)
                .ok_or_else(|| map_errno(Errno::EFBIG))?,
            None => offset,
        };
        let written = self
            .with_page_scope(false, entry.write(&cred, bytes, offset))
            .await
            .map_err(map_errno)?;
        json_to_js(&json!({ "written": written }))
    }

    pub async fn vfs_fstat_fd(&self, session_id: String, fd: u32) -> Result<JsValue, JsValue> {
        let (file_ref, cred) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "no active session"))?;
            let file = sess
                .page_fds
                .get(&fd)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "bad file descriptor"))?
                .file
                .clone();
            (file, sess.cred(0o022))
        };
        let meta = self
            .with_page_scope(false, file_ref.metadata_as(&cred))
            .await
            .map_err(map_errno)?;
        let mut st = vfs::stat::stat(file_ref.fs().id(), file_ref.handle().node, &meta);
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_page_scope(
            false,
            self.fill_stat_names(&vfs, SCOPED_PAGE_PID_BASE, &mut st),
        )
        .await;
        json_to_js(&json!(st))
    }

    pub async fn vfs_fsync_fd(
        &self,
        session_id: String,
        fd: u32,
        data_only: bool,
    ) -> Result<(), JsValue> {
        let file_ref = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "no active session"))?;
            sess.page_fds
                .get(&fd)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "bad file descriptor"))?
                .file
                .clone()
        };
        let res = self
            .with_page_scope(false, async {
                if data_only {
                    file_ref.sync_data().await
                } else {
                    file_ref.sync_all().await
                }
            })
            .await;
        res.map_err(map_errno)
    }

    pub async fn vfs_ftruncate_fd(
        &self,
        session_id: String,
        fd: u32,
        size: u64,
    ) -> Result<(), JsValue> {
        let entry = self
            .vfs_rt
            .borrow()
            .page_session(&session_id)
            .and_then(|s| s.page_fds.get(&fd))
            .cloned()
            .ok_or_else(|| map_errno(Errno::EBADF))?;
        let mut progress = match &entry.digest {
            Some(digest) => Some(digest.sequential.lock().await),
            None => None,
        };
        self.with_page_scope(false, entry.file.set_len(size))
            .await
            .map_err(map_errno)?;
        if let Some(state) = progress.as_deref_mut() {
            if size == 0 {
                *state = Some((0, Sha384::new()));
            } else if state.as_ref().is_none_or(|(n, _)| *n != size) {
                *state = None;
            }
        }
        Ok(())
    }

    // =========================================================================
    // 3. Working Directory, Chroot, Mount, Umount2, Statfs, Unshare, Setns
    // =========================================================================

    pub async fn sys_chdir(&self, pid: u32, path: String) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let path = path.clone();
            async move { vfs.chdir(pid, &path).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn sys_fchdir(&self, pid: u32, kfd: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, async move { vfs.fchdir(pid, kfd).await })
            .await
            .map_err(map_errno)
    }

    pub async fn sys_chroot(&self, pid: u32, path: String) -> Result<(), JsValue> {
        self.sys_chroot_core(pid, path).await.map_err(map_errno)
    }

    pub async fn sys_getcwd(&self, pid: u32) -> Result<String, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, async move { vfs.getcwd(pid).await })
            .await
            .map_err(map_errno)
    }

    pub async fn sys_mount(
        &self,
        pid: u32,
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        flags: JsValue,
        data: Option<String>,
    ) -> Result<(), JsValue> {
        let raw_flags = parse_mount_flags_js(&flags)?;
        self.sys_mount_core(pid, source, target, fstype, raw_flags, data)
            .await
            .map_err(map_errno)
    }

    pub async fn sys_umount2(&self, pid: u32, target: String, flags: u32) -> Result<(), JsValue> {
        self.sys_umount_core(pid, target, flags)
            .await
            .map_err(map_errno)
    }

    pub async fn sys_statfs(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sfs = self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let anchor = anchor.clone();
                let path = path.clone();
                async move { vfs.statfs(pid, anchor, &path).await }
            })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(safe_statfs_for_js(sfs)))
    }

    pub async fn sys_fstatfs(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sfs = self
            .with_proc_scope(scope_pid, async move { vfs.fstatfs(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(safe_statfs_for_js(sfs)))
    }

    pub fn sys_unshare(&self, pid: u32, flags: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.unshare(pid, flags).map_err(map_errno)?;
        if flags & unshare_flags::CLONE_NEWNS != 0
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.session_id = None;
        }
        Ok(())
    }

    pub fn sys_setns(&self, pid: u32, kfd: u32, nstype: i32) -> Result<(), JsValue> {
        if nstype < 0 {
            return Err(map_errno(Errno::EINVAL));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.setns(pid, kfd, nstype as u32).map_err(map_errno)?;
        if (nstype == 0 || (nstype as u32 & unshare_flags::CLONE_NEWNS) != 0)
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.session_id = None;
        }
        Ok(())
    }

    // =========================================================================
    // 4. Per-Process *at Operations, `proc_sys` & Open `kfd_*` Operations
    // =========================================================================

    pub async fn proc_openat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        oflags: u32,
        mode: u16,
        cloexec: Option<bool>,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let (vfs, cloud_mount) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount))
        };
        let cloexec = cloexec.unwrap_or(false) || (oflags & vfs::vfs::O_CLOEXEC != 0);
        let pass_flags = if (oflags & abi::O_PATH) != 0 && (oflags & abi::O_NOFOLLOW) != 0 {
            oflags & !abi::O_DIRECTORY
        } else {
            oflags
        };
        enum OpenOutcome {
            Kfd {
                kfd: u32,
                stat: abi::Stat,
                entry_meta: vfs::Metadata,
                is_ns: bool,
                pin_fstype: Option<vfs::FsType>,
            },
            ServerDev {
                canonical_dev: String,
                stat: abi::Stat,
                device: Option<String>,
            },
        }
        let outcome = match self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let cloud_mount = Rc::clone(&cloud_mount);
                let anchor = anchor.clone();
                let path = path.clone();
                async move {
                    let (file_ref, entry) =
                        vfs.open_file(pid, anchor, &path, pass_flags, mode).await?;
                    if (oflags & abi::O_DIRECTORY) != 0 && !entry.metadata.is_dir() {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Err(Errno::ENOTDIR);
                    }
                    let allowed_devs = self
                        .vfs_rt
                        .borrow()
                        .proc_meta
                        .get(&pid)
                        .and_then(|m| m.allowed_devices.clone());
                    if (oflags & abi::O_PATH) == 0
                        && let Err(e) = check_proc_device_allowlist(
                            allowed_devs.as_ref(),
                            file_ref.mount_pin().map(|p| p.fstype()),
                            &entry.metadata,
                        )
                    {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Err(e);
                    }
                    let mut st =
                        vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
                    if (oflags & abi::O_PATH) == 0
                        && entry.metadata.file_type == FileType::CharDevice
                        && let Some(rdev) = &entry.metadata.rdev
                        && let Some(canonical_dev) =
                            canonical_server_dev_path(&cloud_mount, &entry.handle, rdev)
                    {
                        let device = Some(rdev.clone());
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Ok(OpenOutcome::ServerDev {
                            canonical_dev,
                            stat: st,
                            device,
                        });
                    }
                    let is_ns = file_ref.mount_ns().is_some();
                    let fstype = file_ref.mount_pin().map(|p| p.fstype());
                    let fds = vfs.process_fds(pid)?;
                    let insert_res = fds.borrow_mut().insert(file_ref, cloexec);
                    let fd = match insert_res {
                        Ok(fd) => fd,
                        Err(e) => {
                            drain_releases(&vfs);
                            return Err(e);
                        }
                    };
                    st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
                    Ok::<_, Errno>(OpenOutcome::Kfd {
                        kfd: fd,
                        stat: st,
                        entry_meta: entry.metadata,
                        is_ns,
                        pin_fstype: fstype,
                    })
                }
            })
            .await
        {
            Ok(out) => out,
            Err(e) => return Err(map_errno(e)),
        };

        match outcome {
            OpenOutcome::ServerDev {
                canonical_dev,
                mut stat,
                device,
            } => {
                let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
                self.fill_stat_names(&vfs_for_names, pid, &mut stat).await;
                let (vfd, _) = self
                    .open_server_device_fd(
                        pid,
                        false,
                        canonical_dev,
                        oflags,
                        mode,
                        cloexec,
                        None,
                        None,
                        None,
                    )
                    .await
                    .map_err(|e| vfs_js_err(e.errno, e.detail.unwrap_or_default()))?;
                json_to_js(&json!({
                    "fd": vfd,
                    "kfd": vfd,
                    "serverDev": true,
                    "stat": stat,
                    "isDir": false,
                    "mountNs": false,
                    "device": device,
                    "fstype": "devtmpfs",
                }))
            }
            OpenOutcome::Kfd {
                kfd,
                mut stat,
                entry_meta,
                is_ns,
                pin_fstype,
            } => {
                if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
                    meta.attenuated_kfds.remove(&kfd);
                }
                let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
                self.fill_stat_names(&vfs_for_names, pid, &mut stat).await;
                let device = if entry_meta.file_type == FileType::CharDevice {
                    entry_meta.rdev.clone()
                } else {
                    None
                };
                json_to_js(&json!({
                    "fd": kfd,
                    "kfd": kfd,
                    "serverDev": false,
                    "stat": stat,
                    "isDir": entry_meta.is_dir(),
                    "mountNs": is_ns,
                    "device": device,
                    "fstype": pin_fstype.map(|f| f.as_str()),
                }))
            }
        }
    }

    pub async fn proc_statat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        follow: bool,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let mut st = match self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let anchor = anchor.clone();
                let path = path.clone();
                async move {
                    let mut st = vfs.statat(pid, anchor.clone(), &path, follow).await?;
                    if !follow
                        && st.link.is_none()
                        && (st.mode & abi::S_IFMT) == abi::S_IFLNK
                        && let Ok(target) = vfs.readlinkat(pid, anchor, &path).await
                    {
                        st.link = Some(target);
                    }
                    Ok(st)
                }
            })
            .await
        {
            Ok(s) => s,
            Err(e) => return Err(map_errno(e)),
        };
        let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
        self.fill_stat_names(&vfs_for_names, pid, &mut st).await;
        json_to_js(&json!(st))
    }

    pub async fn proc_accessat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
        follow: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.accessat(pid, anchor, &path, mode, follow).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_mkdirat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.mkdirat(pid, anchor, &path, mode).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_mknodat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
        rdev: Option<String>,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let rdev_str = rdev.unwrap_or_default();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            let rdev_str = rdev_str.clone();
            async move { vfs.mknodat(pid, anchor, &path, mode, &rdev_str).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_unlinkat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        dir: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.unlinkat(pid, anchor, &path, dir).await }
        })
        .await
        .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(())
    }

    pub async fn proc_renameat(
        &self,
        pid: u32,
        old_kfd: i32,
        old_path: String,
        new_kfd: i32,
        new_path: String,
        noreplace: bool,
    ) -> Result<(), JsValue> {
        let from_anchor = parse_anchor(old_kfd).map_err(map_errno)?;
        let to_anchor = parse_anchor(new_kfd).map_err(map_errno)?;
        let flags = if noreplace {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let from_anchor = from_anchor.clone();
            let to_anchor = to_anchor.clone();
            let old_path = old_path.clone();
            let new_path = new_path.clone();
            async move {
                vfs.renameat(pid, from_anchor, &old_path, to_anchor, &new_path, flags)
                    .await
            }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_linkat(
        &self,
        pid: u32,
        old_kfd: i32,
        old_path: String,
        new_kfd: i32,
        new_path: String,
        follow: bool,
    ) -> Result<(), JsValue> {
        let from_anchor = parse_anchor(old_kfd).map_err(map_errno)?;
        let to_anchor = parse_anchor(new_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let from_anchor = from_anchor.clone();
            let to_anchor = to_anchor.clone();
            let old_path = old_path.clone();
            let new_path = new_path.clone();
            async move {
                vfs.linkat(pid, from_anchor, &old_path, to_anchor, &new_path, follow)
                    .await
            }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_symlinkat(
        &self,
        pid: u32,
        target: String,
        dir_kfd: i32,
        link_path: String,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(dir_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let target = target.clone();
            let anchor = anchor.clone();
            let link_path = link_path.clone();
            async move { vfs.symlinkat(pid, &target, anchor, &link_path).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_readlinkat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
    ) -> Result<String, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.readlinkat(pid, anchor, &path).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_utimensat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        atime_json: String,
        mtime_json: String,
        follow: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let atime: Time = serde_json::from_str(&atime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let mtime: Time = serde_json::from_str(&mtime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move {
                vfs.setattrat(
                    pid,
                    anchor,
                    &path,
                    &SetAttr {
                        atime,
                        mtime,
                        ..SetAttr::default()
                    },
                    follow,
                )
                .await
            }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    /// Execute an `abi::Batch` for process `pid` against `Vfs`, forwarding permitted non-VFS
    /// authority calls (`Getcreds`, `/dev/*` device ops, `InotifyAddWatch` with `CloudFs` handle,
    /// `Useradd`/`Passwd`/etc.) to `/api/sys` with `pid`'s process token.
    pub async fn proc_sys(&self, pid: u32, batch_json: String) -> Result<String, JsValue> {
        let batch: Batch = serde_json::from_str(&batch_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        if let Some(um) = batch.umask {
            let _ = vfs.set_umask(pid, um);
        }
        let before_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let results = self
            .with_proc_scope(
                pid,
                self.execute_batch_on_pid(
                    &vfs,
                    pid,
                    None,
                    None,
                    batch.calls,
                    false,
                    false,
                    0,
                    0o022,
                ),
            )
            .await;
        let after_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        if after_uid != before_uid {
            self.sync_vfs_proc_creds(pid);
        }
        serde_json::to_string(&abi::Results { results })
            .map_err(|e| vfs_js_err(Errno::EIO, e.to_string()))
    }

    /// Process-worker stdio with one acknowledged chunk in flight per ioctl.
    pub async fn proc_cowfs_stream(
        &self,
        pid: u32,
        fd: u32,
        request: u32,
        arg: String,
        adapter: JsValue,
    ) -> Result<String, JsValue> {
        let mut endpoint = crate::cowfs_bridge::GuestStream(adapter);
        let stream = match request {
            cowfs_ioctl::COWFS_IOC_SEND | cowfs_ioctl::COWFS_IOC_OCI_EXPORT => {
                vfs::vblk::IoctlStream::Sink(&mut endpoint)
            }
            cowfs_ioctl::COWFS_IOC_RECEIVE | cowfs_ioctl::COWFS_IOC_OCI_IMPORT => {
                vfs::vblk::IoctlStream::Source(&mut endpoint)
            }
            _ => return Err(map_errno(Errno::ENOTTY)),
        };
        let (vfs, devices) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), rt.vblk.clone())
        };
        let bytes = self
            .with_proc_scope(
                pid,
                devices.ioctl_fd_stream(&vfs, pid, fd, request, arg.as_bytes(), stream),
            )
            .await
            .map_err(map_errno)?;
        String::from_utf8(bytes).map_err(|_| map_errno(Errno::EIO))
    }

    pub async fn kfd_read(&self, pid: u32, kfd: u32, len: u32) -> Result<Vec<u8>, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cap = (len as usize).min(abi::remote_fs::DATA_MAX as usize);
        let mut buf = vec![0u8; cap];
        let n = self
            .with_proc_scope(scope_pid, async { vfs.read(pid, kfd, &mut buf).await })
            .await
            .map_err(map_errno)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub async fn kfd_write(&self, pid: u32, kfd: u32, data: &[u8]) -> Result<u32, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let n = self
            .with_proc_scope(scope_pid, async { vfs.write(pid, kfd, data).await })
            .await
            .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(n as u32)
    }

    pub async fn kfd_pread(
        &self,
        pid: u32,
        kfd: u32,
        len: u32,
        offset: u64,
    ) -> Result<Vec<u8>, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cap = (len as usize).min(abi::remote_fs::DATA_MAX as usize);
        let mut buf = vec![0u8; cap];
        let n = self
            .with_proc_scope(scope_pid, async {
                vfs.pread(pid, kfd, &mut buf, offset).await
            })
            .await
            .map_err(map_errno)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub async fn kfd_pwrite(
        &self,
        pid: u32,
        kfd: u32,
        data: &[u8],
        offset: u64,
    ) -> Result<u32, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let n = self
            .with_proc_scope(scope_pid, async {
                vfs.pwrite(pid, kfd, data, offset).await
            })
            .await
            .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(n as u32)
    }

    pub async fn kfd_seek(
        &self,
        pid: u32,
        kfd: u32,
        offset: i64,
        whence: u8,
    ) -> Result<u64, JsValue> {
        let from = match whence {
            0 => SeekFrom::Start(u64::try_from(offset).map_err(|_| map_errno(Errno::EINVAL))?),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move { vfs.lseek(pid, kfd, from).await })
            .await
            .map_err(map_errno)
    }

    pub async fn kfd_readdir(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let entries = self
            .with_proc_scope(scope_pid, async move { vfs.fd_readdir(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "ino": e.node.ino,
                    "type": match e.file_type {
                        FileType::Dir => "dir",
                        FileType::Symlink => "symlink",
                        FileType::CharDevice => "char",
                        FileType::Socket => "socket",
                        FileType::Fifo => "fifo",
                        FileType::File => "file",
                    },
                })
            })
            .collect();
        json_to_js(&Value::Array(out))
    }

    pub async fn kfd_fstat(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let mut st = self
            .with_proc_scope(scope_pid, async move { vfs.fstat(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
        self.fill_stat_names(&vfs_for_names, pid, &mut st).await;
        json_to_js(&json!(st))
    }

    pub async fn kfd_ftruncate(&self, pid: u32, kfd: u32, size: u64) -> Result<(), JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(
            scope_pid,
            async move { vfs.ftruncate(pid, kfd, size).await },
        )
        .await
        .map_err(map_errno)
    }

    pub async fn kfd_futimens(
        &self,
        pid: u32,
        kfd: u32,
        atime_json: String,
        mtime_json: String,
    ) -> Result<(), JsValue> {
        let atime: Time = serde_json::from_str(&atime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let mtime: Time = serde_json::from_str(&mtime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            vfs.fsetattr(
                pid,
                kfd,
                &SetAttr {
                    atime,
                    mtime,
                    ..SetAttr::default()
                },
            )
            .await
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn kfd_fsync(&self, pid: u32, kfd: u32, data_only: bool) -> Result<(), JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            if data_only {
                vfs.fdatasync(pid, kfd).await
            } else {
                vfs.fsync(pid, kfd).await
            }
        })
        .await
        .map_err(map_errno)
    }

    pub fn kfd_set_append(&self, pid: u32, kfd: u32, append: bool) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        let file = fds.borrow().get(kfd).map_err(map_errno)?;
        file.set_append(append);
        Ok(())
    }

    pub fn kfd_is_append(&self, pid: u32, kfd: u32) -> Result<bool, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        let file = fds.borrow().get(kfd).map_err(map_errno)?;
        Ok(file.is_append())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn kfd_lock(
        &self,
        pid: u32,
        kfd: u32,
        family: String,
        kind: String,
        start: u64,
        end: Option<u64>,
        wait: bool,
    ) -> Result<(), JsValue> {
        let fam = match family.as_str() {
            "flock" => LockFamily::Flock,
            "posix" => LockFamily::Posix,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let lk = match kind.as_str() {
            "shared" => LockKind::Shared,
            "exclusive" => LockKind::Exclusive,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cancel = if wait {
            let c = Rc::new(LockCancel::default());
            if let Some(prev) = self
                .vfs_rt
                .borrow_mut()
                .lock_waits
                .insert((pid, kfd), Rc::clone(&c))
            {
                prev.cancel();
            }
            Some(c)
        } else {
            None
        };
        let res = self
            .with_proc_scope(scope_pid, async move {
                let fds = vfs.process_fds(pid)?;
                let file = fds.borrow().get(kfd)?;
                if let Some(c) = &cancel {
                    c.run(file.lock(fam, lk, range)).await
                } else {
                    file.try_lock(fam, lk, range).await
                }
            })
            .await;
        if wait {
            self.vfs_rt.borrow_mut().lock_waits.remove(&(pid, kfd));
        }
        res.map_err(map_errno)
    }

    pub fn kfd_cancel(&self, pid: u32, kfd: u32) {
        if let Some(cancel) = self.vfs_rt.borrow_mut().lock_waits.remove(&(pid, kfd)) {
            cancel.cancel();
        }
    }

    pub async fn kfd_unlock(
        &self,
        pid: u32,
        kfd: u32,
        family: String,
        start: u64,
        end: Option<u64>,
    ) -> Result<(), JsValue> {
        let fam = match family.as_str() {
            "flock" => LockFamily::Flock,
            "posix" => LockFamily::Posix,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            let fds = vfs.process_fds(pid)?;
            let file = fds.borrow().get(kfd)?;
            file.unlock(fam, range).await
        })
        .await
        .map_err(map_errno)
    }

    pub async fn kfd_test_lock(
        &self,
        pid: u32,
        kfd: u32,
        kind: String,
        start: u64,
        end: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        let lk = match kind.as_str() {
            "shared" => LockKind::Shared,
            "exclusive" => LockKind::Exclusive,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let conflict = self
            .with_proc_scope(scope_pid, async move {
                let fds = vfs.process_fds(pid)?;
                let file = fds.borrow().get(kfd)?;
                file.test_lock(lk, range).await
            })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(conflict))
    }

    pub fn kfd_dup(&self, pid: u32, kfd: u32) -> Result<u32, JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .get_mut(&pid)
                .ok_or_else(|| map_errno(Errno::ESRCH))?;
            let (sfd, target, attenuated_token) = {
                let entry = meta
                    .server_fds
                    .get(&kfd)
                    .filter(|e| !e.closing)
                    .ok_or_else(|| map_errno(Errno::EBADF))?;
                (
                    entry.sfd.clone(),
                    entry.target.clone(),
                    entry.attenuated_token.clone(),
                )
            };
            return meta
                .alloc_server_fd_full(sfd, target, false, attenuated_token)
                .map_err(map_errno);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let new_kfd = vfs.dup(pid, kfd, 0, false).map_err(map_errno)?;
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            if let Some(att) = meta.attenuated_kfds.get(&kfd).cloned() {
                meta.attenuated_kfds.insert(new_kfd, att);
            } else {
                meta.attenuated_kfds.remove(&new_kfd);
            }
        }
        Ok(new_kfd)
    }

    pub async fn kfd_dup2(&self, pid: u32, old_kfd: u32, new_kfd: u32) -> Result<u32, JsValue> {
        let old_is_server = (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&old_kfd);
        let new_is_server = (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&new_kfd);
        if old_is_server || new_is_server {
            if !old_is_server || !new_is_server {
                return Err(map_errno(Errno::EBADF));
            }
            let (sfd, target, attenuated_token) = {
                let rt = self.vfs_rt.borrow();
                let meta = rt
                    .proc_meta
                    .get(&pid)
                    .ok_or_else(|| map_errno(Errno::ESRCH))?;
                let entry = meta
                    .server_fds
                    .get(&old_kfd)
                    .filter(|e| !e.closing)
                    .ok_or_else(|| map_errno(Errno::EBADF))?;
                (
                    entry.sfd.clone(),
                    entry.target.clone(),
                    entry.attenuated_token.clone(),
                )
            };
            if old_kfd == new_kfd {
                return Ok(new_kfd);
            }
            let target_occupied = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .is_some_and(|m| m.server_fds.contains_key(&new_kfd));
            if target_occupied {
                // POSIX dup2 ignores errors when closing the replaced target descriptor.
                let _ = self.release_server_fd(pid, new_kfd, false).await;
            }
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .get_mut(&pid)
                .ok_or_else(|| map_errno(Errno::ESRCH))?;
            if !meta.server_fds.contains_key(&new_kfd) && meta.server_fds.len() >= 1024 {
                return Err(map_errno(Errno::EMFILE));
            }
            meta.server_fds.insert(
                new_kfd,
                ServerFdEntry {
                    sfd,
                    target,
                    cloexec: false,
                    closing: false,
                    attenuated_token,
                },
            );
            return Ok(new_kfd);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let res = vfs.dup2(pid, old_kfd, new_kfd).await.map_err(map_errno)?;
        if old_kfd != res
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.forget_gui_fd(res);
            if let Some(att) = meta.attenuated_kfds.get(&old_kfd).cloned() {
                meta.attenuated_kfds.insert(res, att);
            } else {
                meta.attenuated_kfds.remove(&res);
            }
        }
        Ok(res)
    }

    pub fn kfd_set_cloexec(&self, pid: u32, kfd: u32, cloexec: bool) -> Result<(), JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let mut rt = self.vfs_rt.borrow_mut();
            let entry = rt
                .proc_meta
                .get_mut(&pid)
                .and_then(|m| m.server_fds.get_mut(&kfd))
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            entry.cloexec = cloexec;
            return Ok(());
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        fds.borrow_mut()
            .set_cloexec(kfd, cloexec)
            .map_err(map_errno)
    }

    pub fn kfd_is_cloexec(&self, pid: u32, kfd: u32) -> Result<bool, JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let rt = self.vfs_rt.borrow();
            return rt
                .proc_meta
                .get(&pid)
                .and_then(|m| m.server_fds.get(&kfd))
                .map(|e| e.cloexec)
                .ok_or_else(|| map_errno(Errno::EBADF));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        fds.borrow().get_cloexec(kfd).map_err(map_errno)
    }

    pub async fn kfd_close(&self, pid: u32, kfd: u32) -> Result<(), JsValue> {
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.forget_gui_fd(kfd);
        }
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            return self
                .release_server_fd(pid, kfd, false)
                .await
                .map(|_| ())
                .map_err(|e| map_errno(e.errno));
        }
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).unwrap_or(pid);
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.attenuated_kfds.remove(&kfd);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let res = self
            .with_proc_scope(scope_pid, async move { vfs.close(pid, kfd).await })
            .await;
        let should_flush_stage1_releases = res.is_ok()
            && pid == INIT
            && self.vfs_rt.borrow().stage1_fs_weak.strong_count() > 0
            && self
                .vfs_rt
                .borrow()
                .vfs
                .system_namespace()
                .borrow()
                .is_root_switched();
        if should_flush_stage1_releases {
            let vfs = self.vfs_rt.borrow().vfs.clone();
            if let Err(err) = vfs.releases().flush().await {
                let msg = format!("deferred VFS release flush failed on PID 1 close: {err:?}");
                crate::log_kernel_warn(&msg);
                self.vfs_rt.borrow_mut().banners.push(msg);
            }
        }
        res.map_err(map_errno)
    }

    /// Synchronize `/dev/pts/<index>` PTY slave nodes with `web/wasi/devices.mjs`.
    pub fn pty_register(&self, index: u32, uid: u32, gid: u32, mode: u16) {
        self.vfs_rt
            .borrow()
            .dev_pts
            .register_pty(index, uid, gid, mode);
    }

    pub fn pty_close(&self, index: u32) -> bool {
        self.vfs_rt.borrow().dev_pts.close_pty(index)
    }

    // =========================================================================
    // 5. Chroot- & MountNamespace-Faithful Executable + `#!` Shebang Resolution
    // =========================================================================

    pub async fn proc_resolve_exec(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
    ) -> Result<JsValue, JsValue> {
        self.proc_resolve_exec_scoped(pid, file, argv_json, path_env, search_path, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn proc_resolve_exec_scoped(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
        page_sudo: Option<bool>,
        page_session: Option<&str>,
    ) -> Result<JsValue, JsValue> {
        let val = self
            .proc_resolve_exec_scoped_value(
                pid,
                file,
                argv_json,
                path_env,
                search_path,
                page_sudo,
                page_session,
            )
            .await
            .map_err(|(errno, detail)| {
                if detail.is_empty() {
                    map_errno(errno)
                } else {
                    vfs_js_err(errno, detail)
                }
            })?;
        json_to_js(&val)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn proc_resolve_exec_scoped_value(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
        page_sudo: Option<bool>,
        page_session: Option<&str>,
    ) -> Result<Value, (Errno, String)> {
        let argv: Vec<String> = if argv_json.is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&argv_json).map_err(|e| (Errno::EINVAL, e.to_string()))?
        };
        let (vfs, cloud_mount, usr_fs_id, usr_blob_paths) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.cloud_mount),
                rt.usr_fs_id.clone(),
                Rc::clone(&rt.usr_blob_paths),
            )
        };

        let owner = {
            let rt = self.vfs_rt.borrow();
            if let Some(sid) = page_session {
                Some(
                    rt.sessions
                        .get(sid)
                        .map(|v| (sid.to_owned(), v.mnt_ns.clone()))
                        .ok_or_else(|| (Errno::ESTALE, String::new()))?,
                )
            } else {
                // Already-running processes keep their own MountNamespace and ProviderState liveness
                // checks even after login-session rotation or shutdown-scope end (e.g. cleanup
                // handlers forking `/usr/bin/*` after `end-session`, or `sh -i` after login change).
                rt.proc_meta
                    .get(&pid)
                    .and_then(|m| m.login_session.as_ref())
                    .and_then(|s| rt.sessions.get(s).map(|v| (s.clone(), v.mnt_ns.clone())))
            }
        };
        let chrooted = {
            let fs_ctx = vfs
                .process_fs_context(pid)
                .map_err(|e| (e, String::new()))?;
            let ns_root = vfs
                .process_namespace(pid)
                .unwrap_or_else(|_| vfs.system_namespace())
                .borrow()
                .root_anchor();
            let proc_root = fs_ctx.borrow().root.clone();
            !proc_root.same_anchor(&ns_root)
        };

        enum ResolveOut {
            Immediate(Value),
            LocalWasm {
                resolved_path: String,
                argv: Vec<String>,
                nosuid: bool,
                fs_id: FsId,
                mount_id: MountId,
                pin_owner: Option<u32>,
                provider: Rc<ProviderState>,
                bytes: Vec<u8>,
            },
        }

        let runtime = if chrooted {
            "resources-v1:chroot"
        } else {
            "resources-v1:no-usr-fallback"
        };

        let active_pid = if page_sudo.is_some() { None } else { Some(pid) };
        let sudo = page_sudo.unwrap_or(false);
        let out = self
            .with_root_cloud_scope(active_pid, sudo, async {
                let resolved = vfs
                    .resolve_exec(pid, &file, argv, path_env.as_deref(), search_path)
                    .await?;

                // Case 1: System `/usr` `ImageFs` (either directly mounted, bind-mounted inside a
                // `chroot`, OR unmodified in the base lower layer of a `systemd.volatile=yes` or
                // `sysext` `OverlayFs` — LIVE E2E #1!). Any binary copied up/created in a volatile
                // upper (`underlying_lower_origin == None`) or overridden by a higher `sysext`
                // layer (`origin_fs != usr_fs_id`) falls through to Case 2 (`local`, unverified).
                let (origin_fs, origin_ino) = resolved
                    .pin
                    .fs()
                    .underlying_lower_origin(resolved.entry.handle.node)
                    .unwrap_or((resolved.entry.handle.fs.clone(), resolved.entry.handle.node));
                if origin_fs == usr_fs_id
                    && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
                {
                    let canonical_usr_path = asset_url
                        .strip_suffix(".wasm")
                        .unwrap_or(&asset_url)
                        .to_string();
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    if !chrooted {
                        return Ok(ResolveOut::Immediate(json!({
                            "path": resolved.resolved_path,
                            "argv": resolved.argv,
                            "resolvedPath": resolved.resolved_path,
                            "execPath": canonical_usr_path,
                            "asset": asset_url,
                            "runtime": "resources-v1",
                            "noUsrFallback": false,
                            "chroot": false,
                            "chrooted": false,
                            "nosuid": resolved.nosuid,
                            "local": Value::Null,
                        })));
                    }
                    // Inside `chroot` with `/usr` bind-mounted: `/internal/exec` requires `local` when
                    // `chroot == true` so outside-root server `/usr` fallback is completely disabled.
                    let synth_digest = image::digest(asset_url.as_bytes());
                    return Ok(ResolveOut::Immediate(json!({
                        "path": resolved.resolved_path,
                        "argv": resolved.argv,
                        "resolvedPath": resolved.resolved_path,
                        "execPath": canonical_usr_path,
                        "asset": asset_url,
                        "runtime": runtime,
                        "noUsrFallback": true,
                        "chroot": true,
                        "chrooted": true,
                        "nosuid": resolved.nosuid,
                        "local": LocalExecutable {
                            digest: synth_digest,
                            size: 64,
                            cloud: true,
                        },
                    })));
                }

                // Case 2: All non-`/usr` executables (cloud files, Release v2 immutable
                // sysext/confext overlays, local mounts, `tmpfs`, private extension `image`, or
                // chrooted/cloud-attenuated executables) snapshot & verify bytes through `Vfs`
                // and run locally without server `/internal/exec`.
                let size = resolved.entry.metadata.size;
                if size > abi::EXEC_MAX {
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    return Err(Errno::E2BIG);
                }
                let cap = usize::try_from(size).map_err(|_| Errno::E2BIG)?;
                let mut bytes = vec![0u8; cap];
                let mut off = 0usize;
                while off < bytes.len() {
                    let chunk = (bytes.len() - off).min(256 * 1024);
                    match resolved
                        .file
                        .read_at(&mut bytes[off..off + chunk], off as u64)
                        .await
                    {
                        Ok(0) => break,
                        Ok(n) => off += n,
                        Err(err) => {
                            let _ = resolved.file.close().await;
                            drain_releases(&vfs);
                            return Err(err);
                        }
                    }
                }
                bytes.truncate(off);
                let provider_state = Rc::clone(resolved.pin.provider());
                let mount_id = resolved.pin.id();
                let pin_owner = resolved.pin.owner_uid();
                let fs_id = resolved.entry.handle.fs.clone();
                let _ = resolved.file.close().await;
                drain_releases(&vfs);
                // Execute-only (`0o111`) remote CloudFs probe stub cannot be executed as snapshot local bytes.
                if resolved.pin.fstype() == vfs::FsType::Cloud
                    && cloud_mount.is_cloud_signed_in()
                    && bytes.as_slice() == WASM_HEADER_STUB
                {
                    return Err(Errno::EACCES);
                }
                Ok(ResolveOut::LocalWasm {
                    resolved_path: resolved.resolved_path,
                    argv: resolved.argv,
                    nosuid: resolved.nosuid,
                    fs_id,
                    mount_id,
                    pin_owner,
                    provider: provider_state,
                    bytes,
                })
            })
            .await
            .map_err(|e| (e, String::new()))?;

        let (
            resolved_path,
            resolved_argv,
            nosuid,
            fs_id,
            mount_id,
            pin_owner,
            provider_state,
            bytes,
        ) = match out {
            ResolveOut::Immediate(val) => return Ok(val),
            ResolveOut::LocalWasm {
                resolved_path,
                argv,
                nosuid,
                fs_id,
                mount_id,
                pin_owner,
                provider,
                bytes,
            } => (
                resolved_path,
                argv,
                nosuid,
                fs_id,
                mount_id,
                pin_owner,
                provider,
                bytes,
            ),
        };

        if bytes.len() < 8 || !bytes.starts_with(b"\0asm") {
            return Err((Errno::ENOEXEC, String::new()));
        }
        let off = bytes.len();
        let digest = image::digest(&bytes);
        let (cloud_allowed, exec_ticket) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let fs_cloud = rt
                .cloud_exec_by_fs
                .get(&fs_id)
                .copied()
                .unwrap_or_else(|| pin_owner.is_none());
            let proc_cloud = rt
                .proc_meta
                .get(&pid)
                .map(|m| m.cloud_access)
                .unwrap_or(true);
            if let Some((sid, ns)) = &owner
                && !rt
                    .sessions
                    .get(sid)
                    .is_some_and(|s| Rc::ptr_eq(&s.mnt_ns, ns))
            {
                return Err((Errno::ESTALE, String::new()));
            }
            let ticket = rt
                .alloc_exec_ticket(CachedExecTicket {
                    session_id: owner.map(|(sid, _)| sid),
                    bytes: Some(bytes),
                    mount_id,
                    provider: provider_state,
                })
                .map_err(|e| (e, String::new()))?;
            (fs_cloud && proc_cloud, ticket)
        };
        let exec_path = if resolved_path.starts_with('/') {
            resolved_path.clone()
        } else {
            format!("/{resolved_path}")
        };
        let local = LocalExecutable {
            digest: digest.clone(),
            size: off as u64,
            cloud: cloud_allowed,
        };
        Ok(json!({
            "path": resolved_path,
            "argv": resolved_argv,
            "resolvedPath": resolved_path,
            "execPath": exec_path,
            "asset": Value::Null,
            "runtime": runtime,
            "noUsrFallback": true,
            "chroot": chrooted,
            "chrooted": chrooted,
            "nosuid": nosuid,
            "local": local,
            "digest": digest,
            "execTicket": exec_ticket,
        }))
    }

    /// Retrieve cached verified bytes using a one-shot `execTicket` (or check post-compile mount
    /// liveness when `check_only == Some(true)`), checking `ProviderState`.
    pub fn take_local_exec_bytes(
        &self,
        key: String,
        check_only: Option<bool>,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let mut rt = self.vfs_rt.borrow_mut();
        let Some(entry) = rt.exec_tickets.get_mut(&key) else {
            return Ok(None);
        };
        entry.provider.check_health().map_err(map_errno)?;
        if check_only.unwrap_or(false) {
            Ok(Some(vec![1]))
        } else {
            Ok(entry.bytes.take())
        }
    }

    pub fn release_exec_ticket(&self, ticket: String) {
        self.vfs_rt.borrow_mut().exec_tickets.remove(&ticket);
    }

    /// Resolve a `session_begin`-free page execution request (e.g. shell command resolution
    /// against `session_id`'s `MountNamespace`).
    #[allow(clippy::too_many_arguments)]
    pub async fn session_resolve_exec(
        &self,
        session_id: String,
        file: String,
        argv_json: String,
        cwd: String,
        path_env: Option<String>,
        search_path: bool,
        sudo: bool,
    ) -> Result<JsValue, JsValue> {
        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            (rt.vfs.clone(), rt.alloc_scoped_pid())
        };
        let (mnt_ns, mut cred, effective_sudo) = self
            .resolve_page_creds(&vfs, &session_id, 0o022, sudo)
            .await
            .map_err(map_errno)?;
        cred.umask = 0o022;
        vfs.spawn_process(scoped_pid, INIT, cred, Some(mnt_ns), None, None)
            .map_err(map_errno)?;
        self.with_page_scope(effective_sudo, async {
            if !cwd.is_empty()
                && cwd != "/"
                && let Err(err) = vfs.chdir(scoped_pid, &cwd).await
            {
                let _ = vfs.exit_process(scoped_pid).await;
                return Err(map_errno(err));
            }
            let res = self
                .proc_resolve_exec_scoped(
                    scoped_pid,
                    file,
                    argv_json,
                    path_env,
                    search_path,
                    Some(effective_sudo),
                    (!session_id.is_empty()).then_some(session_id.as_str()),
                )
                .await;
            let _ = vfs.exit_process(scoped_pid).await;
            res
        })
        .await
    }
}
