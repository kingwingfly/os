use super::*;
use crate::cloudfs::{AuthorityPageFd, CloudMountDriver, installed, promised};
use crate::{INIT, Kernel};
use abi::contract::unshare_flags;
use abi::{Batch, Bytes, Call, Dirent, Errno, FdRef, Return};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use vfs::{
    Cred, FileType, Filesystem, Handle, RenameFlags, SetAttr, StartAnchor, Vfs, XattrFlags,
    format_mountinfo,
};

/// Clamp large 64-bit `StatFs` counters (e.g. `MemFs` returning `u64::MAX` for `files_free`)
/// to IEEE-754 `Number.MAX_SAFE_INTEGER` before passing through the JS JSON bridge, so
/// `JSON.parse` -> `JSON.stringify` never emits floats `>= 2^64` that fail `serde_json::from_value::<StatFs>`.
pub(super) fn safe_statfs_for_js(mut sfs: abi::StatFs) -> abi::StatFs {
    const MAX_SAFE: u64 = (1u64 << 53) - 1;
    sfs.blocks = sfs.blocks.min(MAX_SAFE);
    sfs.bfree = sfs.bfree.min(MAX_SAFE);
    sfs.bavail = sfs.bavail.min(MAX_SAFE);
    sfs.files = sfs.files.min(MAX_SAFE);
    sfs.ffree = sfs.ffree.min(MAX_SAFE);
    sfs
}

pub(super) fn unescape_mountinfo(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn content_type_for_path(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "txt" | "md" | "csv" | "log" | "sh" | "rs" | "ts" => "text/plain; charset=utf-8",
        "pdf" => "application/pdf",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

pub(super) fn canonical_server_dev_path(
    cloud_mount: &CloudMountDriver,
    handle: &Handle,
    rdev: &str,
) -> Option<String> {
    if rdev.starts_with("snd:") {
        Some(
            cloud_mount
                .canonical_cloud_path(handle.node)
                .unwrap_or_else(|| format!("/dev/{}", rdev.replacen(':', "/", 1))),
        )
    } else if rdev == "snd" {
        Some(
            cloud_mount
                .canonical_cloud_path(handle.node)
                .unwrap_or_else(|| format!("/dev/{rdev}")),
        )
    } else if matches!(rdev, "archive" | "media" | "system") {
        Some(format!("/dev/{rdev}"))
    } else {
        None
    }
}

pub(super) fn is_guest_remote_dev_path(raw: &str, prefix: &str) -> bool {
    if !raw.starts_with(prefix) {
        return false;
    }
    let rest = &raw[prefix.len()..];
    !rest.is_empty() && !rest.contains('/') && !rest.contains('\0') && rest != "." && rest != ".."
}

pub(super) fn strip_proc_self_fd(path: &str) -> Option<&str> {
    let clean = path.trim_end_matches('/');
    clean
        .strip_prefix("/proc/self/fd/")
        .filter(|rest| !rest.is_empty() && !rest.contains('/'))
}

pub(super) async fn resolve_default_creation_umask(
    vfs: &Vfs,
    pid: u32,
    anchor: StartAnchor,
    path: &str,
) -> Option<u16> {
    let trimmed = path.trim_end_matches('/');
    let parent_dir = match trimmed.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((p, _)) if !p.is_empty() => p,
        _ => ".",
    };
    if let Ok(sfs) = vfs.statfs(pid, anchor, parent_dir).await
        && matches!(
            sfs.fstype.as_str(),
            "opfs" | "hostfs" | "helperfs" | "sharefs"
        )
    {
        return vfs.set_umask(pid, 0o077).ok();
    }
    None
}

pub(super) fn require_abs_call_path(path: &str) -> std::result::Result<(), abi::Error> {
    if path.is_empty() {
        return Err(Errno::ENOENT.into());
    }
    if path.contains('\0') {
        return Err(Errno::EINVAL.into());
    }
    if path.len() > abi::PATH_MAX {
        return Err(Errno::ENAMETOOLONG.into());
    }
    if !path.starts_with('/') {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "a path must be absolute",
        ));
    }
    Ok(())
}

pub(super) fn validate_non_at_call_paths(call: &Call) -> std::result::Result<(), abi::Error> {
    match call {
        Call::Stat { path }
        | Call::Lstat { path }
        | Call::Getdents { path, .. }
        | Call::Access { path, .. }
        | Call::Readlink { path }
        | Call::Mkdir { path, .. }
        | Call::Mknod { path, .. }
        | Call::Rmdir { path }
        | Call::Unlink { path }
        | Call::Symlink { path, .. }
        | Call::Chmod { path, .. }
        | Call::Chown { path, .. }
        | Call::Utimens { path, .. }
        | Call::Statfs { path }
        | Call::Getxattr { path, .. }
        | Call::Setxattr { path, .. }
        | Call::Listxattr { path, .. }
        | Call::Removexattr { path, .. }
        | Call::Open { path, .. }
        | Call::InotifyAddWatch { path, .. } => require_abs_call_path(path),
        Call::Rename { from, to, .. } | Call::Link { from, to, .. } => {
            require_abs_call_path(from)?;
            require_abs_call_path(to)
        }
        Call::Pread {
            path: Some(path), ..
        } => require_abs_call_path(path),
        _ => Ok(()),
    }
}

pub(super) enum PageForward {
    Local,
    Server,
    Delegated(AuthorityPageFd),
}

impl Kernel {
    /// Execute a list of `abi::Call`s on `pid` (either a live process in `proc_sys` or a scoped
    /// page caller in `vfs_sys`).
    /// Install temporary aliases for the page's retained descriptors used by this syscall.
    /// Procfs and the *at walker then operate on the real open descriptions.
    pub(super) fn bind_page_descriptors(
        &self,
        vfs: &Vfs,
        pid: u32,
        sid: &str,
        call: &mut Call,
        refs: &[Option<u32>],
        aliases: &mut Vec<u32>,
    ) -> vfs::Result<PageForward> {
        let rt = self.vfs_rt.borrow();
        let session = rt.page_session(sid).ok_or(Errno::EBADF)?;
        let table = vfs.process_fds(pid)?;
        let mut bind = |fd: u32| -> vfs::Result<u32> {
            let entry = session.page_fds.get(&fd).ok_or(Errno::EBADF)?;
            let slot = table
                .borrow_mut()
                .insert(entry.file.clone(), entry.cloexec)?;
            aliases.push(slot);
            Ok(slot)
        };
        let mut dir = |fd: &mut FdRef, path: &str| -> vfs::Result<()> {
            if path.starts_with('/') {
                *fd = FdRef::Fd(abi::OS_FD_ROOT as u32);
                return Ok(());
            }
            let n = parse_fd_ref(*fd, refs)?;
            if !matches!(n as i32, abi::OS_FD_ROOT | abi::OS_FD_CWD | -100) {
                *fd = FdRef::Fd(bind(n)?);
            }
            Ok(())
        };
        match call {
            Call::OpenAt { dirfd, path, .. }
            | Call::ReadlinkAt { dirfd, path }
            | Call::FstatAt { dirfd, path, .. }
            | Call::MkdirAt { dirfd, path, .. }
            | Call::UnlinkAt { dirfd, path, .. }
            | Call::SymlinkAt { dirfd, path, .. }
            | Call::UtimensAt { dirfd, path, .. } => dir(dirfd, path)?,
            Call::RenameAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                ..
            }
            | Call::LinkAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                ..
            } => {
                dir(from_dirfd, from)?;
                dir(to_dirfd, to)?;
            }
            Call::Fstatfs { fd } | Call::Setns { fd, .. } | Call::Fchdir { fd } => {
                let n = parse_fd_ref(*fd, refs)?;
                if is_delegated_upload_fd(n) {
                    let (remote, _) = session.delegated_uploads.get(&n).ok_or(Errno::EBADF)?;
                    *fd = FdRef::Fd(remote.fd);
                    return Ok(PageForward::Delegated(remote.clone()));
                }
                if n < CLIENT_PAGE_FD_BASE {
                    return Ok(PageForward::Server);
                }
                *fd = FdRef::Fd(bind(n)?);
            }
            _ => {}
        }
        let direct_link = matches!(
            call,
            Call::Stat { .. } | Call::Lstat { .. } | Call::Readlink { .. }
        );
        let path = match call {
            Call::Pread { path: Some(p), .. }
            | Call::Stat { path: p }
            | Call::Lstat { path: p }
            | Call::Readlink { path: p }
            | Call::Access { path: p, .. }
            | Call::Open { path: p, .. } => p,
            _ => return Ok(PageForward::Local),
        };
        if let Some((prefix, n)) = path.rsplit_once('/')
            && matches!(prefix, "/proc/self/fdinfo" | "/proc/self/fd")
            && let Ok(n) = n.parse::<u32>()
        {
            if is_delegated_upload_fd(n) {
                let (remote, _) = session.delegated_uploads.get(&n).ok_or(Errno::ENOENT)?;
                *path = format!("{prefix}/{}", remote.fd);
                return Ok(PageForward::Delegated(remote.clone()));
            }
            if n < CLIENT_PAGE_FD_BASE {
                return Ok(PageForward::Server);
            }
            if prefix.ends_with("fdinfo") || !direct_link {
                let kfd = bind(n).map_err(|_| Errno::ENOENT)?;
                *path = format!("{prefix}/{kfd}");
            }
        }
        Ok(PageForward::Local)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_batch_on_pid(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        fd_epoch: Option<&str>,
        calls: Vec<Call>,
        page_sudo: bool,
        default_private_user_umask: bool,
        page_uid: u32,
        page_umask: u16,
    ) -> Vec<Return> {
        let mut results = Vec::with_capacity(calls.len());
        let mut fd_refs: Vec<Option<u32>> = Vec::with_capacity(calls.len());

        for mut call in calls {
            crate::cloudfs::clear_last_page_error();
            let mut aliases = Vec::new();
            let bound = page_session_id.map_or(Ok(PageForward::Local), |sid| {
                self.bind_page_descriptors(vfs, pid, sid, &mut call, &fd_refs, &mut aliases)
            });

            let prev_umask = if default_private_user_umask {
                match &call {
                    Call::Mkdir { path, .. } | Call::Mknod { path, .. } => {
                        resolve_default_creation_umask(vfs, pid, StartAnchor::AtFdCwd, path).await
                    }
                    Call::Open { path, flags, .. } if (flags & abi::O_CREAT) != 0 => {
                        resolve_default_creation_umask(vfs, pid, StartAnchor::AtFdCwd, path).await
                    }
                    Call::MkdirAt { dirfd, path, .. } => {
                        if let Ok(anchor) =
                            parse_fd_ref(*dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32))
                        {
                            resolve_default_creation_umask(vfs, pid, anchor, path).await
                        } else {
                            None
                        }
                    }
                    Call::OpenAt {
                        dirfd, path, flags, ..
                    } if (flags & abi::O_CREAT) != 0 => {
                        if let Ok(anchor) =
                            parse_fd_ref(*dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32))
                        {
                            resolve_default_creation_umask(vfs, pid, anchor, path).await
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            let mut opened_fd: Option<u32> = None;
            let page_sid = page_session_id;
            let outcome: std::result::Result<Value, abi::Error> = match bound {
                Err(e) => Err(e.into()),
                Ok(PageForward::Delegated(remote)) => {
                    remote.call(call, page_sudo).await.map_err(Into::into)
                }
                Ok(PageForward::Server) => {
                    let value = self.forward_server_call(pid, page_sudo, call).await;
                    opened_fd = value
                        .as_ref()
                        .ok()
                        .and_then(|v| v.get("fd"))
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    value
                }
                Ok(PageForward::Local) => {
                    if let Err(err) = validate_non_at_call_paths(&call) {
                        Err(err)
                    } else {
                        match call {
                            Call::Stat { path } => {
                                if let Some(sid) = page_sid
                                    && let Some(fd_str) = strip_proc_self_fd(&path)
                                    && let Ok(fd_num) = fd_str.parse::<u32>()
                                {
                                    self.eval_proc_self_fd_stat(
                                        vfs, pid, sid, page_sudo, fd_num, true,
                                    )
                                    .await
                                } else {
                                    match vfs.statat(pid, StartAnchor::AtFdCwd, &path, true).await {
                                        Ok(mut s) => {
                                            self.fill_stat_names(vfs, pid, &mut s).await;
                                            Ok(json!(s))
                                        }
                                        Err(e) => Err(e.into()),
                                    }
                                }
                            }
                            Call::Lstat { path } => {
                                if let Some(sid) = page_sid
                                    && let Some(fd_str) = strip_proc_self_fd(&path)
                                    && let Ok(fd_num) = fd_str.parse::<u32>()
                                {
                                    self.eval_proc_self_fd_stat(
                                        vfs, pid, sid, page_sudo, fd_num, false,
                                    )
                                    .await
                                } else {
                                    match vfs.statat(pid, StartAnchor::AtFdCwd, &path, false).await
                                    {
                                        Ok(mut s) => {
                                            self.fill_stat_names(vfs, pid, &mut s).await;
                                            self.fill_symlink_target(
                                                vfs,
                                                pid,
                                                StartAnchor::AtFdCwd,
                                                &path,
                                                &mut s,
                                            )
                                            .await;
                                            Ok(json!(s))
                                        }
                                        Err(e) => Err(e.into()),
                                    }
                                }
                            }
                            Call::FstatAt {
                                dirfd,
                                path,
                                nofollow,
                            } => match parse_fd_ref(dirfd, &fd_refs)
                                .and_then(|d| parse_anchor(d as i32))
                            {
                                Ok(anchor) => {
                                    match vfs.statat(pid, anchor.clone(), &path, !nofollow).await {
                                        Ok(mut s) => {
                                            self.fill_stat_names(vfs, pid, &mut s).await;
                                            if nofollow {
                                                self.fill_symlink_target(
                                                    vfs, pid, anchor, &path, &mut s,
                                                )
                                                .await;
                                            }
                                            Ok(json!(s))
                                        }
                                        Err(e) => Err(e.into()),
                                    }
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Getdents {
                                path,
                                cookie,
                                count,
                            } => {
                                self.eval_getdents(
                                    vfs, pid, page_sid, page_sudo, page_uid, page_umask, &path,
                                    cookie, count,
                                )
                                .await
                            }
                            Call::Access { path, mode } => vfs
                                .accessat(pid, StartAnchor::AtFdCwd, &path, mode, true)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::Readlink { path } => {
                                if let Some(sid) = page_sid
                                    && let Some(fd_str) = strip_proc_self_fd(&path)
                                    && let Ok(fd_num) = fd_str.parse::<u32>()
                                {
                                    self.eval_proc_self_fd_readlink(pid, sid, page_sudo, fd_num)
                                        .await
                                } else {
                                    vfs.readlinkat(pid, StartAnchor::AtFdCwd, &path)
                                        .await
                                        .map(|s| json!(s))
                                        .map_err(Into::into)
                                }
                            }
                            Call::ReadlinkAt { dirfd, path } => {
                                match parse_fd_ref(dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32))
                                {
                                    Ok(anchor) => vfs
                                        .readlinkat(pid, anchor, &path)
                                        .await
                                        .map(|s| json!(s))
                                        .map_err(Into::into),
                                    Err(e) => Err(e.into()),
                                }
                            }
                            Call::Mkdir { path, mode } => vfs
                                .mkdirat(pid, StartAnchor::AtFdCwd, &path, mode)
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::MkdirAt { dirfd, path, mode } => {
                                match parse_fd_ref(dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32))
                                {
                                    Ok(anchor) => vfs
                                        .mkdirat(pid, anchor, &path, mode)
                                        .await
                                        .map(|_| Value::Null)
                                        .map_err(Into::into),
                                    Err(e) => Err(e.into()),
                                }
                            }
                            Call::Mknod { path, mode, rdev } => {
                                let server_dev_rdev = match rdev.as_deref() {
                                    Some("snd") if is_guest_remote_dev_path(&path, "/dev/snd/") => {
                                        Some(("snd", "/dev/snd"))
                                    }
                                    _ => None,
                                };
                                let mut forward_cloud_dev = false;
                                let mut cloud_dev_denied: Option<Errno> = None;
                                let cloud_signed_in =
                                    self.vfs_rt.borrow().cloud_mount.is_cloud_signed_in();
                                if let Some((dev_driver, parent_dir)) = server_dev_rdev
                                    && cloud_signed_in
                                    && matches!(
                                        vfs.resolve_open(
                                            pid,
                                            StartAnchor::AtFdCwd,
                                            parent_dir,
                                            abi::O_PATH | abi::O_DIRECTORY,
                                        )
                                        .await,
                                        Ok(vfs::walk::WalkResult::Found { pin, .. })
                                            if pin.fstype() == vfs::FsType::Cloud
                                    )
                                {
                                    let proc_cloud = self
                                        .state
                                        .borrow()
                                        .table
                                        .proc(pid)
                                        .is_none_or(|p| p.cred.cloud_access);
                                    let (meta_cloud, denied_pid, allowed_devs) = {
                                        let rt = self.vfs_rt.borrow();
                                        let meta = rt.proc_meta.get(&pid);
                                        (
                                            meta.is_none_or(|m| m.cloud_access),
                                            rt.cloud_mount.is_pid_cloud_denied(pid),
                                            meta.and_then(|m| m.allowed_devices.clone()),
                                        )
                                    };
                                    if !proc_cloud || !meta_cloud || denied_pid {
                                        cloud_dev_denied = Some(Errno::EACCES);
                                    } else if let Some(allow) = allowed_devs.as_ref()
                                        && !allow.contains(dev_driver)
                                    {
                                        cloud_dev_denied = Some(Errno::EPERM);
                                    } else {
                                        forward_cloud_dev = true;
                                    }
                                }
                                if let Some(err) = cloud_dev_denied {
                                    Err(err.into())
                                } else if forward_cloud_dev {
                                    self.forward_server_call(
                                        pid,
                                        page_sudo,
                                        Call::Mknod { path, mode, rdev },
                                    )
                                    .await
                                } else {
                                    vfs.mknodat(
                                        pid,
                                        StartAnchor::AtFdCwd,
                                        &path,
                                        mode,
                                        rdev.as_deref().unwrap_or(""),
                                    )
                                    .await
                                    .map(|_| Value::Null)
                                    .map_err(Into::into)
                                }
                            }
                            Call::Rmdir { path } => {
                                let res = vfs
                                    .unlinkat(pid, StartAnchor::AtFdCwd, &path, true)
                                    .await
                                    .map(|()| Value::Null)
                                    .map_err(Into::into);
                                if res.is_ok() {
                                    self.drain_pending_cgroup_effects().await;
                                }
                                res
                            }
                            Call::Unlink { path } => vfs
                                .unlinkat(pid, StartAnchor::AtFdCwd, &path, false)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::UnlinkAt { dirfd, path, rmdir } => {
                                match parse_fd_ref(dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32))
                                {
                                    Ok(anchor) => {
                                        let res = vfs
                                            .unlinkat(pid, anchor, &path, rmdir)
                                            .await
                                            .map(|()| Value::Null)
                                            .map_err(Into::into);
                                        if res.is_ok() && rmdir {
                                            self.drain_pending_cgroup_effects().await;
                                        }
                                        res
                                    }
                                    Err(e) => Err(e.into()),
                                }
                            }
                            Call::Rename {
                                from,
                                to,
                                noreplace,
                            } => {
                                let rf = if noreplace {
                                    RenameFlags::NOREPLACE
                                } else {
                                    RenameFlags::empty()
                                };
                                vfs.renameat(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &from,
                                    StartAnchor::AtFdCwd,
                                    &to,
                                    rf,
                                )
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into)
                            }
                            Call::RenameAt {
                                from_dirfd,
                                from,
                                to_dirfd,
                                to,
                                noreplace,
                            } => match (
                                parse_fd_ref(from_dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32)),
                                parse_fd_ref(to_dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32)),
                            ) {
                                (Ok(fa), Ok(ta)) => {
                                    let rf = if noreplace {
                                        RenameFlags::NOREPLACE
                                    } else {
                                        RenameFlags::empty()
                                    };
                                    vfs.renameat(pid, fa, &from, ta, &to, rf)
                                        .await
                                        .map(|()| Value::Null)
                                        .map_err(Into::into)
                                }
                                (Err(e), _) | (_, Err(e)) => Err(e.into()),
                            },
                            Call::Link { from, to, follow } => vfs
                                .linkat(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &from,
                                    StartAnchor::AtFdCwd,
                                    &to,
                                    follow,
                                )
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::LinkAt {
                                from_dirfd,
                                from,
                                to_dirfd,
                                to,
                                follow,
                            } => match (
                                parse_fd_ref(from_dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32)),
                                parse_fd_ref(to_dirfd, &fd_refs)
                                    .and_then(|d| parse_anchor(d as i32)),
                            ) {
                                (Ok(fa), Ok(ta)) => vfs
                                    .linkat(pid, fa, &from, ta, &to, follow)
                                    .await
                                    .map(|_| Value::Null)
                                    .map_err(Into::into),
                                (Err(e), _) | (_, Err(e)) => Err(e.into()),
                            },
                            Call::Symlink { target, path } => vfs
                                .symlinkat(pid, &target, StartAnchor::AtFdCwd, &path)
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::SymlinkAt {
                                target,
                                dirfd,
                                path,
                            } => match parse_fd_ref(dirfd, &fd_refs)
                                .and_then(|d| parse_anchor(d as i32))
                            {
                                Ok(anchor) => vfs
                                    .symlinkat(pid, &target, anchor, &path)
                                    .await
                                    .map(|_| Value::Null)
                                    .map_err(Into::into),
                                Err(e) => Err(e.into()),
                            },
                            Call::Chmod { path, mode } => vfs
                                .setattrat(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &path,
                                    &SetAttr {
                                        mode: Some(mode),
                                        ..SetAttr::default()
                                    },
                                    true,
                                )
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::Chown {
                                path,
                                uid,
                                gid,
                                nofollow,
                            } => vfs
                                .setattrat(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &path,
                                    &SetAttr {
                                        uid,
                                        gid,
                                        ..SetAttr::default()
                                    },
                                    !nofollow,
                                )
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::Utimens {
                                path,
                                atime,
                                mtime,
                                nofollow,
                            } => vfs
                                .setattrat(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &path,
                                    &SetAttr {
                                        atime,
                                        mtime,
                                        ..SetAttr::default()
                                    },
                                    !nofollow,
                                )
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Call::UtimensAt {
                                dirfd,
                                path,
                                atime,
                                mtime,
                                nofollow,
                            } => match parse_fd_ref(dirfd, &fd_refs)
                                .and_then(|d| parse_anchor(d as i32))
                            {
                                Ok(anchor) => vfs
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
                                    .map(|_| Value::Null)
                                    .map_err(Into::into),
                                Err(e) => Err(e.into()),
                            },
                            Call::Statfs { path } => vfs
                                .statfs(pid, StartAnchor::AtFdCwd, &path)
                                .await
                                .map(|s| json!(safe_statfs_for_js(s)))
                                .map_err(Into::into),
                            Call::Fstatfs { fd } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    if page_sid.is_none()
                                        && (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd)
                                    {
                                        match self.resolve_process_server_fd_entry(pid, raw_fd) {
                                            Ok((sfd, sysroot, Some((owner_pid, owner_tok)))) => {
                                                self.forward_server_call_attenuated_on_sysroot(
                                                    owner_pid,
                                                    &owner_tok,
                                                    Call::Fstatfs { fd: FdRef::Fd(sfd) },
                                                    sysroot.as_ref().map(|(s, g)| (s.as_str(), *g)),
                                                )
                                                .await
                                            }
                                            Ok((sfd, sysroot, None)) => {
                                                self.forward_server_call_on_sysroot(
                                                    pid,
                                                    page_sudo,
                                                    Call::Fstatfs { fd: FdRef::Fd(sfd) },
                                                    sysroot.as_ref().map(|(s, g)| (s.as_str(), *g)),
                                                )
                                                .await
                                            }
                                            Err(e) => Err(e),
                                        }
                                    } else {
                                        match self.scope_pid_for_kfd(pid, raw_fd) {
                                            Ok(scope_pid) => self
                                                .with_proc_scope(
                                                    scope_pid,
                                                    vfs.fstatfs(pid, raw_fd),
                                                )
                                                .await
                                                .map(|s| json!(safe_statfs_for_js(s)))
                                                .map_err(Into::into),
                                            Err(e) => Err(e.into()),
                                        }
                                    }
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Mount {
                                source,
                                target,
                                fstype,
                                flags,
                                data,
                            } => {
                                if pid != INIT {
                                    let src_opt = if source.is_empty() {
                                        None
                                    } else {
                                        Some(source)
                                    };
                                    self.sys_mount_core(pid, src_opt, target, fstype, flags, data)
                                        .await
                                        .map(|()| Value::Null)
                                        .map_err(Into::into)
                                } else {
                                    let ns_id =
                                        vfs.process_namespace(pid).map(|n| n.borrow().id()).ok();
                                    let sys_before_ids =
                                        Some(Self::collect_mount_ids(&vfs.system_namespace()));
                                    let res = vfs
                                        .mount(
                                            pid,
                                            &source,
                                            &target,
                                            fstype.as_deref(),
                                            flags,
                                            data.as_deref(),
                                        )
                                        .await
                                        .map(|()| Value::Null)
                                        .map_err(Into::into);
                                    if res.is_ok()
                                        && let Some(nid) = ns_id
                                    {
                                        self.notify_ns_changed(nid);
                                        // Propagate PID 1 system mounts (e.g. `_netdev` / late `/etc/fstab`
                                        // mounts) to existing user session namespaces so active shells observe
                                        // system-level mounts without requiring a fresh login.
                                        if let Some(before_ids) = sys_before_ids
                                            && !target.starts_with("/sysroot")
                                            && !matches!(
                                                target.as_str(),
                                                "/mnt/local" | "/mnt/shared" | "/opt/private"
                                            )
                                        {
                                            let sys_ns = vfs.system_namespace();
                                            let prop_info = {
                                                let ns_b = sys_ns.borrow();
                                                ns_b.mounts().iter().rev().find_map(|(mid, m)| {
                                                    if !before_ids.contains(mid) {
                                                        Some((
                                                            Rc::clone(&m.slot.backing),
                                                            m.source.clone(),
                                                            m.slot.effective_flags(),
                                                        ))
                                                    } else {
                                                        None
                                                    }
                                                })
                                            };
                                            if let Some((backing, src_label, mflags)) = prop_info {
                                                let sess_namespaces: Vec<(
                                                    vfs::NamespaceId,
                                                    Rc<RefCell<vfs::MountNamespace>>,
                                                )> = {
                                                    let rt = self.vfs_rt.borrow();
                                                    rt.sessions
                                                        .values()
                                                        .map(|s| {
                                                            (
                                                                s.mnt_ns.borrow().id(),
                                                                Rc::clone(&s.mnt_ns),
                                                            )
                                                        })
                                                        .collect()
                                                };
                                                let mut root_cred = Cred::root();
                                                root_cred.umask = 0;
                                                let norm_t = {
                                                    let t = target.trim_end_matches('/');
                                                    if t.is_empty() { "/" } else { t }
                                                };
                                                for (snid, sns) in sess_namespaces {
                                                    let root_anchor = sns.borrow().root_anchor();
                                                    let mi = format_mountinfo(
                                                        &root_cred,
                                                        &sns,
                                                        &root_anchor,
                                                        true,
                                                    )
                                                    .await;
                                                    let already = mi.lines().any(|line| {
                                                        line.split_whitespace().nth(4).is_some_and(
                                                            |p| {
                                                                let u = unescape_mountinfo(p);
                                                                let n = u.trim_end_matches('/');
                                                                (if n.is_empty() { "/" } else { n })
                                                                    == norm_t
                                                            },
                                                        )
                                                    });
                                                    if !already
                                                        && vfs
                                                            .mount_on_namespace(
                                                                &sns,
                                                                &root_cred,
                                                                Rc::clone(&backing),
                                                                None,
                                                                &src_label,
                                                                &target,
                                                                mflags,
                                                                0,
                                                                None,
                                                            )
                                                            .await
                                                            .is_ok()
                                                    {
                                                        self.notify_ns_changed(snid);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    res
                                }
                            }
                            Call::Umount2 { target, flags } => self
                                .sys_umount_core(pid, target, flags)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::Chdir { path } => vfs
                                .chdir(pid, &path)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::Fchdir { fd } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(kfd) => vfs
                                    .fchdir(pid, kfd)
                                    .await
                                    .map(|()| Value::Null)
                                    .map_err(Into::into),
                                Err(e) => Err(e.into()),
                            },
                            Call::Getcwd => {
                                vfs.getcwd(pid).await.map(|s| json!(s)).map_err(Into::into)
                            }
                            Call::Chroot { path } => vfs
                                .chroot(pid, &path)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::Unshare { flags } => match vfs.unshare(pid, flags) {
                                Ok(()) => {
                                    if flags & unshare_flags::CLONE_NEWNS != 0
                                        && let Some(meta) =
                                            self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
                                    {
                                        meta.session_id = None;
                                    }
                                    Ok(Value::Null)
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Setns { fd, nstype } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(kfd) => match vfs.setns(pid, kfd, nstype) {
                                    Ok(()) => {
                                        if (nstype == 0
                                            || (nstype & unshare_flags::CLONE_NEWNS) != 0)
                                            && let Some(meta) =
                                                self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
                                        {
                                            meta.session_id = None;
                                        }
                                        Ok(Value::Null)
                                    }
                                    Err(e) => Err(e.into()),
                                },
                                Err(e) => Err(e.into()),
                            },
                            Call::OpenAt {
                                dirfd,
                                path,
                                flags,
                                mode,
                            } => match parse_fd_ref(dirfd, &fd_refs)
                                .and_then(|d| parse_anchor(d as i32))
                            {
                                Ok(anchor) => {
                                    match self
                                        .eval_open_anchor_call(
                                            vfs, pid, anchor, page_sid, page_sudo, &path, flags,
                                            mode, None, None, None,
                                        )
                                        .await
                                    {
                                        Ok((fd, val)) => {
                                            opened_fd = Some(fd);
                                            Ok(val)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Getxattr {
                                path,
                                name,
                                nofollow,
                            } => vfs
                                .getxattrat(pid, StartAnchor::AtFdCwd, &path, &name, !nofollow)
                                .await
                                .map(|b| json!(Bytes(b)))
                                .map_err(Into::into),
                            Call::Setxattr {
                                path,
                                name,
                                value,
                                flags,
                                nofollow,
                            } => match XattrFlags::from_bits(flags) {
                                Some(xf) => vfs
                                    .setxattrat(
                                        pid,
                                        StartAnchor::AtFdCwd,
                                        &path,
                                        &name,
                                        &value.0,
                                        xf,
                                        !nofollow,
                                    )
                                    .await
                                    .map(|()| Value::Null)
                                    .map_err(Into::into),
                                None => Err(Errno::EINVAL.into()),
                            },
                            Call::Listxattr { path, nofollow } => vfs
                                .listxattrat(pid, StartAnchor::AtFdCwd, &path, !nofollow)
                                .await
                                .map(|names| json!(names))
                                .map_err(Into::into),
                            Call::Removexattr {
                                path,
                                name,
                                nofollow,
                            } => vfs
                                .removexattrat(pid, StartAnchor::AtFdCwd, &path, &name, !nofollow)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into),
                            Call::Open {
                                path,
                                flags,
                                mode,
                                size,
                                sha256,
                                version,
                            } => {
                                match self
                                    .eval_open_anchor_call(
                                        vfs,
                                        pid,
                                        StartAnchor::AtFdCwd,
                                        page_sid,
                                        page_sudo,
                                        &path,
                                        flags,
                                        mode,
                                        size,
                                        sha256,
                                        version,
                                    )
                                    .await
                                {
                                    Ok((fd, val)) => {
                                        opened_fd = Some(fd);
                                        Ok(val)
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                            Call::Close { fd } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    self.eval_close_call(
                                        vfs, pid, page_sid, fd_epoch, page_sudo, raw_fd, false,
                                    )
                                    .await
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Discard { fd } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    self.eval_close_call(
                                        vfs, pid, page_sid, fd_epoch, page_sudo, raw_fd, true,
                                    )
                                    .await
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Fchmod { fd, mode } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    self.eval_fchmod(vfs, pid, page_sid, page_sudo, raw_fd, mode)
                                        .await
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::Pread {
                                fd,
                                path,
                                offset,
                                count,
                            } => {
                                self.eval_pread(
                                    vfs, pid, page_sid, page_sudo, fd, path, offset, count,
                                    &fd_refs,
                                )
                                .await
                            }
                            Call::Pwrite { fd, index, data } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    self.eval_pwrite(
                                        vfs, pid, page_sid, page_sudo, raw_fd, index, data.0,
                                    )
                                    .await
                                }
                                Err(e) => Err(e.into()),
                            },
                            Call::InotifyAddWatch { path, mask, .. } => {
                                self.eval_inotify_add(vfs, pid, page_sudo, &path, mask)
                                    .await
                            }
                            Call::InotifyRmWatch { wd } => {
                                if wd >= LOCAL_WATCH_WD_BASE {
                                    let local_wd = (wd - LOCAL_WATCH_WD_BASE) as i32;
                                    self.state
                                        .borrow_mut()
                                        .table
                                        .watches_mut()
                                        .rm_watch(pid, local_wd)
                                        .map(|()| Value::Null)
                                } else {
                                    self.forward_server_call(
                                        pid,
                                        page_sudo,
                                        Call::InotifyRmWatch { wd },
                                    )
                                    .await
                                }
                            }
                            Call::Ioctl { fd, request, arg } => match parse_fd_ref(fd, &fd_refs) {
                                Ok(raw_fd) => {
                                    self.eval_ioctl(
                                        vfs, pid, page_sudo, raw_fd, request, arg, &fd_refs,
                                    )
                                    .await
                                }
                                Err(e) => Err(e.into()),
                            },
                            call @ (Call::Getpid
                            | Call::Getpgid { .. }
                            | Call::Getsid { .. }
                            | Call::Setpgid { .. }
                            | Call::Setsid
                            | Call::Prctl { .. }
                            | Call::ProcStopped { .. }
                            | Call::Waitpid { .. }
                            | Call::CgroupCreate { .. }
                            | Call::CgroupRemove { .. }
                            | Call::CgroupSet { .. }
                            | Call::CgroupAttach { .. }
                            | Call::CgroupStat { .. }
                            | Call::CgroupList { .. }) => {
                                let owner_host = self
                                    .state
                                    .borrow()
                                    .table
                                    .proc(pid)
                                    .map(|p| p.owner_host.clone());
                                if let Some(h) = owner_host {
                                    self.eval_local_process_call(pid, &h, call).await
                                } else if page_sid.is_some() || pid >= SCOPED_PAGE_PID_BASE {
                                    // Page-scoped cgroup operations act as the instance's local account.
                                    match call {
                                        Call::CgroupCreate {
                                            path,
                                            controllers,
                                            lifetime,
                                        } => {
                                            let mut state = self.state.borrow_mut();
                                            let cred = state.account.identity();
                                            state
                                                .table
                                                .cgroup_create(
                                                    &cred,
                                                    None,
                                                    &path,
                                                    controllers.as_deref(),
                                                    lifetime,
                                                )
                                                .map(|()| Value::Null)
                                        }
                                        Call::CgroupRemove { path } => {
                                            let res = {
                                                let mut state = self.state.borrow_mut();
                                                let cred = state.account.identity();
                                                state.table.cgroup_remove_effects(&cred, &path)
                                            };
                                            match res {
                                                Ok(batch) => {
                                                    self.apply_cgroup_effects(batch).await;
                                                    Ok(Value::Null)
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        Call::CgroupSet { path, key, value } => {
                                            let res = {
                                                let mut state = self.state.borrow_mut();
                                                let cred = state.account.identity();
                                                state.table.cgroup_set_effects(
                                                    &cred,
                                                    &path,
                                                    &key,
                                                    &value,
                                                    crate::now_secs(),
                                                )
                                            };
                                            match res {
                                                Ok(batch) => {
                                                    self.apply_cgroup_effects(batch).await;
                                                    Ok(Value::Null)
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        Call::CgroupAttach {
                                            pid: target_pid,
                                            path,
                                        } => {
                                            let res = {
                                                let mut state = self.state.borrow_mut();
                                                let cred = state.account.identity();
                                                state
                                                    .table
                                                    .cgroup_attach_effects(&cred, target_pid, &path)
                                                    .map(|batch| {
                                                        let norm =
                                                    kernel::local_cgroups::normalize_cgroup_path(
                                                        &path,
                                                    )
                                                    .unwrap_or(path);
                                                        let tok = state
                                                            .table
                                                            .proc(target_pid)
                                                            .and_then(|p| {
                                                                p.cred
                                                                    .remote
                                                                    .as_ref()
                                                                    .map(|r| r.token.clone())
                                                            });
                                                        (batch, norm, tok)
                                                    })
                                            };
                                            match res {
                                                Ok((batch, norm, remote_tok)) => {
                                                    self.apply_cgroup_effects(batch).await;
                                                    if let Some(token) = remote_tok {
                                                        self.sync_remote_io_quota_for_token(
                                                            &token, &norm,
                                                        )
                                                        .await;
                                                    }
                                                    Ok(Value::Null)
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        Call::CgroupStat { path } => {
                                            self.state.borrow().table.cgroup_stat(&path)
                                        }
                                        Call::CgroupList { path } => {
                                            Ok(json!(self.state.borrow().table.cgroup_list(&path)))
                                        }
                                        _ => Err(Errno::ENOSYS.into()),
                                    }
                                } else {
                                    Err(Errno::ESRCH.into())
                                }
                            }
                            Call::Kill {
                                pid: target_str,
                                signal,
                            } => {
                                let target = abi::Target::of(&target_str);
                                if !matches!(target, abi::Target::Job(_)) {
                                    let sig = signal.unwrap_or(abi::SIGTERM);
                                    let from = (page_sid.is_none() && pid < SCOPED_PAGE_PID_BASE)
                                        .then_some(pid);
                                    let kill_res = {
                                        let mut state = self.state.borrow_mut();
                                        let caller_cred = if let Some(fp) = from {
                                            state
                                                .table
                                                .proc(fp)
                                                .filter(|p| p.state != abi::ProcState::Zombie)
                                                .map(|p| p.cred.identity.clone())
                                                .ok_or_else(|| abi::Error::from(Errno::ESRCH))
                                        } else {
                                            Ok(state.account.identity())
                                        };
                                        caller_cred.and_then(|cred| {
                                            state.table.kill_with_revocations(
                                                &cred,
                                                from,
                                                target,
                                                sig,
                                                crate::now_secs(),
                                            )
                                        })
                                    };
                                    match kill_res {
                                        Ok((deliveries, revoked)) => {
                                            for d in deliveries {
                                                if d.killed {
                                                    self.cloud_exited(d.pid, None).await;
                                                }
                                            }
                                            crate::revoke_remote_tokens_state(&self.state, revoked)
                                                .await;
                                            Ok(Value::Null)
                                        }
                                        Err(e) => Err(e),
                                    }
                                } else {
                                    self.forward_server_call(
                                        pid,
                                        page_sudo,
                                        Call::Kill {
                                            pid: target_str,
                                            signal,
                                        },
                                    )
                                    .await
                                }
                            }
                            acct @ (Call::Getcreds
                            | Call::Login { .. }
                            | Call::Logout
                            | Call::Sudo { .. }
                            | Call::Passwd { .. }
                            | Call::Useradd { .. }
                            | Call::Usermod { .. }
                            | Call::Userdel { .. }
                            | Call::Groupadd { .. }
                            | Call::Groupmod { .. }
                            | Call::Groupdel { .. }) => {
                                Box::pin(
                                    self.eval_local_account_call(
                                        vfs, pid, page_sid, page_sudo, acct,
                                    ),
                                )
                                .await
                            }
                            other => self.forward_server_call(pid, page_sudo, other).await,
                        }
                    }
                }
            };

            if let Ok(table) = vfs.process_fds(pid) {
                for alias in aliases {
                    let _ = table.borrow_mut().take(alias);
                }
            }
            if let Some(prev) = prev_umask {
                let _ = vfs.set_umask(pid, prev);
            }
            fd_refs.push(opened_fd);
            results.push(match outcome {
                Ok(v) => Return::Ok(v),
                Err(mut e) => {
                    if e.detail.is_none() {
                        e.detail = crate::cloudfs::take_last_page_error_detail(e.errno);
                    }
                    Return::Err(e)
                }
            });
        }

        results
    }

    pub(super) fn cloud_driver_for_fs_id(
        &self,
        want_id: &vfs::FsId,
    ) -> Option<Rc<CloudMountDriver>> {
        let rt = self.vfs_rt.borrow();
        if rt.cloud_mount.id() == want_id {
            Some(Rc::clone(&rt.cloud_mount))
        } else {
            rt.extra_cloud_mounts
                .values()
                .find(|drv| drv.id() == want_id)
                .cloned()
        }
    }

    pub(super) fn fs_session_for_sysroot(
        &self,
        sysroot: Option<(&str, u64)>,
    ) -> Option<(String, String)> {
        let rt = self.vfs_rt.borrow();
        if let Some((sr_id, claim_gen)) = sysroot {
            let key = format!("{sr_id}@{claim_gen}");
            if let Some(drv) = rt.extra_cloud_mounts.get(&key) {
                return drv.current_fs_session();
            }
            if rt.cloud_mount.connector().sysroot_id() == Some(sr_id)
                && rt.cloud_mount.connector().claim_generation() == Some(claim_gen)
            {
                return rt.cloud_mount.current_fs_session();
            }
            return None;
        }
        rt.cloud_mount.current_fs_session()
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn resolve_process_server_fd_target(
        &self,
        pid: u32,
        vfd: u32,
    ) -> std::result::Result<(Rc<RefCell<ServerFdTarget>>, Option<(u32, String)>), abi::Error> {
        let rt = self.vfs_rt.borrow();
        rt.proc_meta
            .get(&pid)
            .and_then(|m| {
                m.server_fds
                    .get(&vfd)
                    .filter(|e| !e.closing)
                    .map(|e| (Rc::clone(&e.target), e.attenuated_token.clone()))
            })
            .ok_or_else(|| Errno::EBADF.into())
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn resolve_process_server_fd_entry(
        &self,
        pid: u32,
        vfd: u32,
    ) -> std::result::Result<(u32, Option<(String, u64)>, Option<(u32, String)>), abi::Error> {
        let (target_rc, att) = self.resolve_process_server_fd_target(pid, vfd)?;
        let tgt = target_rc.borrow();
        Ok((tgt.effective_sfd, tgt.sysroot.clone(), att))
    }

    pub(crate) async fn forward_server_call_attenuated(
        &self,
        owner_pid: u32,
        owner_token: &str,
        call: Call,
    ) -> std::result::Result<Value, abi::Error> {
        self.forward_server_call_attenuated_on_sysroot(owner_pid, owner_token, call, None)
            .await
    }

    pub(crate) async fn forward_server_call_attenuated_on_sysroot(
        &self,
        owner_pid: u32,
        owner_token: &str,
        call: Call,
        sysroot: Option<(&str, u64)>,
    ) -> std::result::Result<Value, abi::Error> {
        // Verify originating token has NOT been revoked locally (e.g. privilege drop / exit / sign-out).
        let (instance_id, revoked_or_gone) = {
            let state = self.state.borrow();
            let gone = state.pending_revocations.iter().any(|t| t == owner_token)
                || !state.table.proc(owner_pid).is_some_and(|p| {
                    p.state != abi::ProcState::Zombie
                        && p.cred
                            .remote
                            .as_ref()
                            .is_some_and(|r| r.token == owner_token)
                });
            (state.instance_id.clone(), gone)
        };
        if revoked_or_gone {
            return Err(Errno::EACCES.into());
        }
        let fs_session = self.fs_session_for_sysroot(sysroot);
        let batch = Batch {
            calls: vec![call],
            umask: None,
            sudo: false,
            pid: Some(owner_pid),
            process: Some(owner_token.to_string()),
        };
        let Ok((global, post)) = installed("cloudFsPost") else {
            return Err(Errno::ENOTCONN.into());
        };
        let body = serde_json::to_vec(&batch)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        let headers = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
        js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &owner_token.into())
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
                && let Ok(parsed) = serde_json::from_value::<Errno>(Value::String(code.to_string()))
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
        res.results
            .into_iter()
            .next()
            .ok_or_else(|| abi::Error::from(Errno::EIO))?
            .into_result()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_server_device_fd(
        &self,
        pid: u32,
        page_sudo: bool,
        canonical_dev: String,
        flags: u32,
        mode: u16,
        cloexec: bool,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        self.open_server_device_fd_on_sysroot(
            pid,
            page_sudo,
            canonical_dev,
            flags,
            mode,
            cloexec,
            size,
            sha256,
            version,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_server_device_fd_on_sysroot(
        &self,
        pid: u32,
        page_sudo: bool,
        canonical_dev: String,
        flags: u32,
        mode: u16,
        cloexec: bool,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
        sysroot: Option<(String, u64)>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        let is_rebindable_accel =
            matches!(canonical_dev.as_str(), "/dev/archive" | "/dev/media") && sysroot.is_none();
        let dev_path = is_rebindable_accel.then(|| canonical_dev.clone());
        let mut val = self
            .forward_server_call_on_sysroot(
                pid,
                page_sudo,
                Call::Open {
                    path: canonical_dev,
                    flags,
                    mode,
                    size,
                    sha256,
                    version,
                },
                sr_ref,
            )
            .await?;
        let sfd = val["fd"].as_u64().ok_or(Errno::EIO)? as u32;
        if pid >= SCOPED_PAGE_PID_BASE || page_sudo {
            if let Some((ref sr_id, claim_gen)) = sysroot
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("sysroot_id".into(), json!(sr_id));
                obj.insert("claim_generation".into(), json!(claim_gen));
            }
            return Ok((sfd, val));
        }
        let target = Rc::new(RefCell::new(ServerFdTarget {
            effective_sfd: sfd,
            sysroot: sysroot.clone(),
            dev_path,
        }));
        let alloc_res = {
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .entry(pid)
                .or_insert_with(|| ProcessVfsMeta::new(None, true));
            meta.alloc_server_fd_full(Rc::new(sfd), target, cloexec, None)
        };
        let vfd = match alloc_res {
            Ok(v) => v,
            Err(e) => {
                let _ = self
                    .forward_server_call_on_sysroot(
                        pid,
                        page_sudo,
                        Call::Close { fd: FdRef::Fd(sfd) },
                        sr_ref,
                    )
                    .await;
                return Err(e.into());
            }
        };
        val["fd"] = json!(vfd);
        if let Some((ref sr_id, claim_gen)) = sysroot
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("sysroot_id".into(), json!(sr_id));
            obj.insert("claim_generation".into(), json!(claim_gen));
        }
        Ok((vfd, val))
    }

    pub(super) async fn eval_proc_self_fd_stat(
        &self,
        vfs: &Vfs,
        pid: u32,
        sid: &str,
        page_sudo: bool,
        fd_num: u32,
        follow: bool,
    ) -> std::result::Result<Value, abi::Error> {
        if is_delegated_upload_fd(fd_num) {
            let remote = self
                .vfs_rt
                .borrow()
                .page_session(sid)
                .and_then(|s| s.delegated_uploads.get(&fd_num).map(|(r, _)| r.clone()))
                .ok_or(Errno::ENOENT)?;
            let path = format!("/proc/self/fd/{}", remote.fd);
            let call = if follow {
                Call::Stat { path }
            } else {
                Call::Lstat { path }
            };
            return remote.call(call, page_sudo).await.map_err(Into::into);
        }
        if fd_num < CLIENT_PAGE_FD_BASE {
            let path = format!("/proc/self/fd/{fd_num}");
            let call = if follow {
                Call::Stat { path }
            } else {
                Call::Lstat { path }
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        let (file, path, uid, gid) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt.page_session(sid).ok_or(Errno::ENOENT)?;
            let entry = sess.page_fds.get(&fd_num).ok_or(Errno::ENOENT)?;
            (entry.file.clone(), entry.path.clone(), sess.uid, sess.gid)
        };
        if follow {
            let meta = file.metadata().await?;
            let mut st = vfs::stat::stat(file.fs().id(), file.handle().node, &meta);
            self.fill_stat_names(vfs, pid, &mut st).await;
            return Ok(json!(st));
        }
        let mut st = abi::Stat {
            dev: 0,
            ino: u64::from(fd_num),
            mode: abi::S_IFLNK | 0o700,
            nlink: 1,
            uid,
            gid,
            size: path.len() as u64,
            link: Some(path),
            ..abi::Stat::default()
        };
        self.fill_stat_names(vfs, pid, &mut st).await;
        Ok(json!(st))
    }

    pub(super) async fn eval_proc_self_fd_readlink(
        &self,
        pid: u32,
        sid: &str,
        page_sudo: bool,
        fd_num: u32,
    ) -> std::result::Result<Value, abi::Error> {
        if is_delegated_upload_fd(fd_num) {
            let remote = self
                .vfs_rt
                .borrow()
                .page_session(sid)
                .and_then(|s| s.delegated_uploads.get(&fd_num).map(|(r, _)| r.clone()))
                .ok_or(Errno::ENOENT)?;
            let call = Call::Readlink {
                path: format!("/proc/self/fd/{}", remote.fd),
            };
            return remote.call(call, page_sudo).await.map_err(Into::into);
        }
        if fd_num < CLIENT_PAGE_FD_BASE {
            let call = Call::Readlink {
                path: format!("/proc/self/fd/{fd_num}"),
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        let rt = self.vfs_rt.borrow();
        let entry = rt
            .page_session(sid)
            .and_then(|s| s.page_fds.get(&fd_num))
            .ok_or(Errno::ENOENT)?;
        Ok(json!(entry.path))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn eval_getdents(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        _page_uid: u32,
        _page_umask: u16,
        path: &str,
        cookie: u64,
        count: Option<u64>,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id
            && matches!(
                path.trim_end_matches('/'),
                "/proc/self/fd" | "/proc/self/fdinfo"
            )
        {
            let mut combined: BTreeMap<String, Dirent> = BTreeMap::new();
            let can_forward_fd = self.state.borrow().remote_attached
                && self.vfs_rt.borrow().cloud_mount.is_cloud_signed_in();
            if can_forward_fd
                && let Ok(val) = self
                    .forward_server_call(
                        pid,
                        page_sudo,
                        Call::Getdents {
                            path: path.to_string(),
                            cookie: 0,
                            count: None,
                        },
                    )
                    .await
                && let Ok(server_entries) = serde_json::from_value::<Vec<Dirent>>(val)
            {
                for item in server_entries {
                    combined.insert(item.name.clone(), item);
                }
            }
            let (local_fds, uid, gid) = {
                let rt = self.vfs_rt.borrow();
                if let Some(sess) = rt.page_session(sid) {
                    let fds: Vec<(u32, String)> = sess
                        .page_fds
                        .iter()
                        .map(|(&k, v)| (k, v.path.clone()))
                        .collect();
                    (fds, sess.uid, sess.gid)
                } else {
                    (Vec::new(), 0, 0)
                }
            };
            let mut checked_etc = false;
            for (fd_num, target_path) in local_fds {
                let name = fd_num.to_string();
                let mut st = abi::Stat {
                    ino: u64::from(fd_num),
                    mode: if path.trim_end_matches('/').ends_with("fdinfo") {
                        abi::S_IFREG | 0o400
                    } else {
                        abi::S_IFLNK | 0o700
                    },
                    nlink: 1,
                    uid,
                    gid,
                    size: target_path.len() as u64,
                    link: (!path.trim_end_matches('/').ends_with("fdinfo")).then_some(target_path),
                    ..abi::Stat::default()
                };
                self.fill_stat_names_inner(vfs, pid, &mut st, Some(&mut checked_etc))
                    .await;
                combined.insert(
                    name.clone(),
                    Dirent {
                        name,
                        stat: Some(st),
                    },
                );
            }
            let all: Vec<Dirent> = combined.into_values().collect();
            let total = all.len();
            let start = (cookie as usize).min(total);
            let max_items = count.map(|c| c as usize).unwrap_or(total);
            let end = start.saturating_add(max_items).min(total);
            return Ok(json!(&all[start..end]));
        }

        let mut checked_etc = false;
        let resolved = vfs
            .resolve_open(
                pid,
                StartAnchor::AtFdCwd,
                path,
                abi::O_PATH | abi::O_DIRECTORY,
            )
            .await?;
        let vfs::walk::WalkResult::Found {
            pin,
            entry: dir_entry,
            ..
        } = resolved
        else {
            return Err(Errno::ENOENT.into());
        };
        let base = if path == "/" {
            ""
        } else {
            path.trim_end_matches('/')
        };

        if pin.fstype() == vfs::FsType::Proc {
            let dir_entries = vfs.readdir(pid, StartAnchor::AtFdCwd, path).await?;
            let total = dir_entries.len();
            let start = usize::try_from(cookie).unwrap_or(total).min(total);
            let max_items = count
                .map(|c| usize::try_from(c).unwrap_or(total))
                .unwrap_or(total);
            let end = start.saturating_add(max_items).min(total);
            let mut out = Vec::with_capacity(end.saturating_sub(start));
            for de in &dir_entries[start..end] {
                let child_path = format!("{base}/{}", de.name);
                let mut stat = vfs
                    .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                    .await
                    .ok();
                if let Some(st) = stat.as_mut() {
                    self.fill_stat_names_inner(vfs, pid, st, Some(&mut checked_etc))
                        .await;
                    if de.name != "." && de.name != ".." {
                        self.fill_symlink_target(vfs, pid, StartAnchor::AtFdCwd, &child_path, st)
                            .await;
                    }
                }
                out.push(Dirent {
                    name: de.name.clone(),
                    stat,
                });
            }
            return Ok(json!(out));
        }

        let cred = vfs.process_cred(pid)?;
        let ns = vfs.process_namespace(pid)?;
        let page_entries: Vec<vfs::DirEntry> =
            if cookie == 0 && count.is_some_and(|c| c <= vfs::DIR_PAGE_MAX as u64) {
                let max_items = count.unwrap_or(0) as usize;
                pin.guard_op(
                    &cred,
                    false,
                    false,
                    pin.fs()
                        .read_dir_page(&cred, &dir_entry.handle, 0, max_items),
                )
                .await?
                .entries
            } else {
                let dir_entries = pin
                    .guard_op(
                        &cred,
                        false,
                        false,
                        pin.fs().read_dir(&cred, &dir_entry.handle),
                    )
                    .await?;
                let total = dir_entries.len();
                let start = usize::try_from(cookie).unwrap_or(total).min(total);
                let max_items = count
                    .map(|c| usize::try_from(c).unwrap_or(total))
                    .unwrap_or(total);
                let end = start.saturating_add(max_items).min(total);
                dir_entries
                    .into_iter()
                    .skip(start)
                    .take(end.saturating_sub(start))
                    .collect()
            };

        let can_fast_lookup = !pin.is_detached() && ns.borrow().id() == pin.ns_id();
        let mut out = Vec::with_capacity(page_entries.len());
        for de in page_entries {
            let use_fallback = !can_fast_lookup
                || de.name == "."
                || de.name == ".."
                || ns.borrow().may_be_mountpoint_name(pin.id(), &de.name);
            let mut stat = if use_fallback {
                let child_path = format!("{base}/{}", de.name);
                let mut st = vfs
                    .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                    .await
                    .ok();
                if let Some(s) = st.as_mut()
                    && de.name != "."
                    && de.name != ".."
                {
                    self.fill_symlink_target(vfs, pid, StartAnchor::AtFdCwd, &child_path, s)
                        .await;
                }
                st
            } else {
                match pin
                    .guard_op(
                        &cred,
                        false,
                        false,
                        pin.fs().lookup(&cred, &dir_entry.handle, &de.name),
                    )
                    .await
                {
                    Ok(child) => {
                        if ns.borrow().is_mountpoint(pin.id(), child.handle.node) {
                            let child_path = format!("{base}/{}", de.name);
                            let mut st = vfs
                                .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                                .await
                                .ok();
                            if let Some(s) = st.as_mut() {
                                self.fill_symlink_target(
                                    vfs,
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &child_path,
                                    s,
                                )
                                .await;
                            }
                            st
                        } else {
                            let mut st = vfs::stat::stat(
                                &child.handle.fs,
                                child.handle.node,
                                &child.metadata,
                            );
                            if child.metadata.file_type == FileType::Symlink
                                && let Ok(target) = pin
                                    .guard_op(
                                        &cred,
                                        false,
                                        false,
                                        pin.fs().read_link(&cred, &child.handle),
                                    )
                                    .await
                            {
                                st.link = Some(target);
                            }
                            Some(st)
                        }
                    }
                    Err(_) => None,
                }
            };
            if let Some(st) = stat.as_mut() {
                self.fill_stat_names_inner(vfs, pid, st, Some(&mut checked_etc))
                    .await;
            }
            out.push(Dirent {
                name: de.name,
                stat,
            });
        }
        Ok(json!(out))
    }
}
