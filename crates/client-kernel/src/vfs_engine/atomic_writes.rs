use super::batch_dispatch::{canonical_server_dev_path, is_guest_remote_dev_path};
use super::grants::check_proc_device_allowlist;
use super::*;
use crate::Kernel;
use crate::cloudfs::{AuthorityPageFd, page_batch_target};
use abi::{Batch, Call, Errno, FdRef};
use futures_util::lock::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::rc::Rc;
use vfs::{Cred, FileRef, FileType, FsId, Handle, Identity, NodeId, SetAttr, StartAnchor, Vfs};

impl Kernel {
    pub(super) async fn restore_rollback_bytes_on_handle(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &Cred,
        handle: &Handle,
        orig: &[u8],
    ) -> vfs::Result<()> {
        fs.setattr(
            cred,
            handle,
            &SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .await?;
        let mut wopts = vfs::OpenOptions::new();
        wopts.write(true);
        let wopen = fs.open(cred, handle, &wopts).await?;
        let write_res: vfs::Result<()> = async {
            let mut off = 0usize;
            while off < orig.len() {
                let w = fs
                    .write_at(&wopen, &orig[off..], vfs::WriteAt::Offset(off as u64))
                    .await?;
                if w.len == 0 {
                    return Err(Errno::EIO);
                }
                off += w.len;
            }
            fs.sync_all(&wopen).await?;
            Ok(())
        }
        .await;
        let rel_res = fs.release(&wopen).await;
        write_res?;
        rel_res?;
        Ok(())
    }

    pub(super) async fn restore_rollback_bytes(file: &FileRef, orig: &[u8]) -> vfs::Result<()> {
        if file.access().writes() {
            file.setattr_as(
                file.cred(),
                &SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                },
            )
            .await?;
            let mut off = 0usize;
            while off < orig.len() {
                let n = file.write_at(&orig[off..], off as u64).await?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                off += n;
            }
            file.sync_all().await?;
            Ok(())
        } else {
            // `O_RDONLY | O_TRUNC` fallback: target already passed write-permission check at open.
            Self::restore_rollback_bytes_on_handle(file.fs(), file.cred(), file.handle(), orig)
                .await
        }
    }

    pub(super) async fn unlink_staged_sibling(
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &Cred,
        parent: &Handle,
        tmp_name: &str,
        tmp_node: vfs::NodeId,
    ) -> vfs::Result<()> {
        pin.guard_op(
            cred,
            true,
            true,
            fs.unlink_if(cred, parent, tmp_name, tmp_node),
        )
        .await
    }

    pub(super) async fn cleanup_uninstalled_open(
        vfs: &Vfs,
        file_ref: FileRef,
        creation: Option<(Handle, String)>,
        rollback_bytes: Option<Vec<u8>>,
    ) {
        if let Some((parent, name)) = creation
            && let Some(pin) = file_ref.mount_pin()
        {
            let _ = Self::unlink_staged_sibling(
                file_ref.fs(),
                pin,
                file_ref.cred(),
                &parent,
                &name,
                file_ref.handle().node,
            )
            .await;
        } else if let Some(orig) = rollback_bytes {
            let _ = Self::restore_rollback_bytes(&file_ref, &orig).await;
        }
        let _ = file_ref.close().await;
        drain_releases(vfs);
    }

    pub(super) async fn discard_created_file(entry: &PageOpenFd) -> vfs::Result<()> {
        if let Some((parent, name)) = &entry.creation {
            let file = &entry.file;
            let pin = file.mount_pin().ok_or(Errno::ESTALE)?;
            Self::unlink_staged_sibling(
                file.fs(),
                pin,
                file.cred(),
                parent,
                name,
                file.handle().node,
            )
            .await?;
        } else if let Some(orig) = &entry.rollback_bytes {
            Self::restore_rollback_bytes(&entry.file, orig).await?;
        }
        Ok(())
    }

    /// Stage a verified `O_TRUNC` overwrite of an existing regular file into a private `0o600`
    /// sibling temp file in the same directory so the live target inode is never truncated or
    /// overwritten until `close` verifies size, SHA-384 digest, and any expected version!
    ///
    /// Preserves the caller's exact descriptor rights (`O_RDONLY`, `O_WRONLY`, `O_RDWR`,
    /// `O_APPEND`), rejects `O_PATH`, and returns `Ok(None)` for non-regular files, hard-linked
    /// targets (`nlink > 1`), or parent directories forbidding temp-file creation.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn try_open_staged_overwrite(
        vfs: &Vfs,
        pin: &vfs::MountPin,
        existing: &vfs::Entry,
        parent_pin: &vfs::MountPin,
        parent_handle: &Handle,
        leaf_name: &str,
        cred: &Cred,
        req_flags: u32,
    ) -> vfs::Result<Option<(FileRef, vfs::Entry, StagedCommit)>> {
        if (req_flags & abi::O_PATH) != 0 || existing.metadata.file_type != FileType::File {
            return Ok(None);
        }
        if parent_pin.fs().id() != pin.fs().id() || parent_pin.effective_rdonly() {
            return Ok(None);
        }
        // Preserve hard-link and foreign-ownership semantics via bounded in-place rollback.
        if existing.metadata.nlink > 1
            || (cred.identity.id != 0 && existing.metadata.uid != cred.identity.id)
        {
            return Ok(None);
        }
        let req_opts = vfs::OpenOptions::from_flags(req_flags)?;
        let req_access = req_opts.access()?;
        if req_access == vfs::Access::Path {
            return Ok(None);
        }
        // Always enforce DAC/RBAC write (and requested read) permission on the target file without
        // truncating it.
        let mut probe_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            probe_opts.read(true);
        }
        probe_opts.write(true);
        let probe_open = pin
            .guard_op(
                cred,
                true,
                true,
                pin.fs().open(cred, &existing.handle, &probe_opts),
            )
            .await?;
        let _ = pin.fs().release(&probe_open).await;

        static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut prefix_end = leaf_name.len().min(180);
        while prefix_end > 0 && !leaf_name.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        let prefix = &leaf_name[..prefix_end];
        let target_mode = existing.metadata.mode & 0o777;
        // H17: Preserve the exact requested descriptor access (`O_RDONLY`/`O_WRONLY`/`O_RDWR` and
        // `O_APPEND`); internal digest/size verification opens a separate handle.
        // H18: Create sibling with strict `0o600` (target `mode & 0o777` applied before publish).
        let mut tmp_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            tmp_opts.read(true);
        }
        if req_access.writes() {
            tmp_opts.write(true);
        }
        if req_opts.is_append() && req_access.writes() {
            tmp_opts.append(true);
        }
        tmp_opts.create(true).create_new(true);
        for _ in 0..8 {
            let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let suffix = Self::random_stage_suffix(seq);
            let tmp_name = format!(".{prefix}.os-stage.{suffix}");
            match parent_pin
                .guard_op(
                    cred,
                    true,
                    true,
                    parent_pin
                        .fs()
                        .create(cred, parent_handle, &tmp_name, 0o600, &tmp_opts),
                )
                .await
            {
                Ok((tmp_entry, tmp_open)) => {
                    let staged = StagedCommit {
                        parent: parent_handle.clone(),
                        tmp_name,
                        target_name: leaf_name.to_owned(),
                        tmp_node: tmp_entry.handle.node,
                        target_node: Some(existing.handle.node),
                        target_mode,
                        target_acl: None,
                    };
                    let fref = FileRef::new_mounted_with_type(
                        parent_pin.clone(),
                        tmp_open,
                        tmp_entry.handle.clone(),
                        Some(FileType::File),
                        cred.clone(),
                        &tmp_opts,
                        vfs.releases(),
                    );
                    return Ok(Some((fref, tmp_entry, staged)));
                }
                Err(Errno::EEXIST) => continue,
                Err(
                    Errno::EACCES
                    | Errno::EPERM
                    | Errno::EROFS
                    | Errno::ENAMETOOLONG
                    | Errno::EOPNOTSUPP,
                ) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    pub(super) fn random_stage_suffix(fallback_seq: u64) -> String {
        let mut buf = [0u8; 16];
        if crate::fill_csprng_bytes(&mut buf).is_ok() {
            image::hex(&buf)
        } else {
            format!("s{fallback_seq}")
        }
    }

    /// R6 H2: Compute exact published `(mode_bits, optional_extended_acl_json)` for a newly
    /// created file matching `os_core::permissions::created`: when the parent directory carries
    /// `system.posix_acl_default`, apply `os_core::acl::inherited` (umask ignored, never
    /// broadening default ACL or extended `mask::`); otherwise fall back to `create_mode & !umask`.
    pub(super) async fn resolve_staged_create_mode(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &Cred,
        parent: &Handle,
        create_mode: u16,
        umask: u16,
    ) -> vfs::Result<(u16, Option<Vec<u8>>)> {
        let req = create_mode & 0o777;
        match fs.getxattr(cred, parent, abi::ACL_DEFAULT).await {
            Ok(raw) => {
                let default_acl: os_core::acl::Entries =
                    serde_json::from_slice(&raw).map_err(|_| Errno::EIO)?;
                let (bits, acl_opt) = os_core::acl::inherited(&default_acl, req);
                let acl_bytes = match acl_opt {
                    Some(acl) => Some(
                        serde_json::to_vec(&os_core::acl::Entries::access(bits, Some(&acl)))
                            .map_err(|_| Errno::EIO)?,
                    ),
                    None => None,
                };
                Ok((bits & 0o777, acl_bytes))
            }
            Err(Errno::ENODATA | Errno::ENOENT | Errno::EOPNOTSUPP) => {
                Ok(((req & !umask) & 0o777, None))
            }
            Err(e) => Err(e),
        }
    }

    /// R5 H4 / R6 H2: Stage a newly created verified file (`size` or `sha256`) inside a private
    /// `0o600` unpredictable hidden sibling and atomically publish it with `RenameFlags::NOREPLACE`
    /// on `close()`, preserving any parent `system.posix_acl_default` without broadening.
    /// Skips `HostFs`/`HelperFs` mounts to preserve their zero-sidecar contract.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn try_open_staged_create(
        vfs: &Vfs,
        parent_pin: &vfs::MountPin,
        parent_handle: &Handle,
        leaf_name: &str,
        cred: &Cred,
        req_flags: u32,
        create_mode: u16,
        umask: u16,
    ) -> vfs::Result<Option<(FileRef, vfs::Entry, StagedCommit)>> {
        if (req_flags & abi::O_PATH) != 0 || parent_pin.effective_rdonly() {
            return Ok(None);
        }
        if !matches!(
            parent_pin.fstype(),
            vfs::FsType::Cloud | vfs::FsType::Cowfs | vfs::FsType::TmpFs | vfs::FsType::Opfs
        ) {
            return Ok(None);
        }
        let req_opts = vfs::OpenOptions::from_flags(req_flags)?;
        let req_access = req_opts.access()?;
        if req_access == vfs::Access::Path {
            return Ok(None);
        }
        let (target_mode, target_acl) = Self::resolve_staged_create_mode(
            parent_pin.fs(),
            cred,
            parent_handle,
            create_mode,
            umask,
        )
        .await?;
        static CREATE_STAGE_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let mut prefix_end = leaf_name.len().min(180);
        while prefix_end > 0 && !leaf_name.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        let prefix = &leaf_name[..prefix_end];
        let mut tmp_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            tmp_opts.read(true);
        }
        if req_access.writes() {
            tmp_opts.write(true);
        }
        tmp_opts.create(true).create_new(true);
        for _ in 0..8 {
            let seq = CREATE_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let suffix = Self::random_stage_suffix(seq);
            let tmp_name = format!(".{prefix}.os-create.{suffix}");
            match parent_pin
                .guard_op(
                    cred,
                    true,
                    true,
                    parent_pin
                        .fs()
                        .create(cred, parent_handle, &tmp_name, 0o600, &tmp_opts),
                )
                .await
            {
                Ok((tmp_entry, tmp_open)) => {
                    let staged = StagedCommit {
                        parent: parent_handle.clone(),
                        tmp_name,
                        target_name: leaf_name.to_owned(),
                        tmp_node: tmp_entry.handle.node,
                        target_node: None,
                        target_mode,
                        target_acl,
                    };
                    let fref = FileRef::new_mounted_with_type(
                        parent_pin.clone(),
                        tmp_open,
                        tmp_entry.handle.clone(),
                        Some(FileType::File),
                        cred.clone(),
                        &tmp_opts,
                        vfs.releases(),
                    );
                    return Ok(Some((fref, tmp_entry, staged)));
                }
                Err(Errno::EEXIST) => continue,
                Err(Errno::ENAMETOOLONG | Errno::EOPNOTSUPP) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        // R6 L1: Exhausting retries on a supported staging backend fails closed rather than
        // exposing unchecked bytes at the final path.
        Err(Errno::EEXIST)
    }

    /// Compute the local file version string AND (when `capture_rollback` and size fits) capture
    /// rollback bytes in a **single** `open` call to eliminate open-to-open races.
    pub(super) async fn compute_local_version_and_rollback(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        capture_rollback: bool,
    ) -> vfs::Result<(String, Option<Vec<u8>>)> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::EISDIR);
            }
            if meta.size > 2_000_000 {
                let ver = format!(
                    "local:v1-meta:{}:{}:{}:{}:{}:{}",
                    handle.fs.0,
                    handle.node.ino,
                    handle.node.generation,
                    meta.size,
                    meta.mtime.sec,
                    meta.mtime.nsec
                );
                let rollback = if capture_rollback && meta.size <= LOCAL_VERSIONED_ROLLBACK_MAX {
                    let mut out = vec![0u8; meta.size as usize];
                    let mut off = 0usize;
                    let mut ok = true;
                    while off < out.len() {
                        match fs.read_at(&open, &mut out[off..], off as u64).await {
                            Ok(0) => {
                                out.truncate(off);
                                break;
                            }
                            Ok(n) => off += n,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    ok.then_some(out)
                } else {
                    None
                };
                return Ok((ver, rollback));
            }
            let mut hash = Sha384::new();
            let mut rollback = (capture_rollback && meta.size <= LOCAL_VERSIONED_ROLLBACK_MAX)
                .then(|| Vec::with_capacity(meta.size as usize));
            let mut buf = vec![0u8; 256 * 1024];
            let mut off = 0u64;
            while off < meta.size {
                let want = (meta.size - off).min(buf.len() as u64) as usize;
                let n = fs.read_at(&open, &mut buf[..want], off).await?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                if let Some(rb) = rollback.as_mut() {
                    rb.extend_from_slice(&buf[..n]);
                }
                off = off.saturating_add(n as u64);
            }
            let ver = format!(
                "local:v1:{}:{}:{}:{}:{}:{}:{}",
                handle.fs.0,
                handle.node.ino,
                handle.node.generation,
                meta.size,
                meta.mtime.sec,
                meta.mtime.nsec,
                image::hex(&hash.finalize())
            );
            Ok((ver, rollback))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    pub(super) async fn verify_page_digest(
        vfs: &Vfs,
        file: &FileRef,
        length: u64,
        digest: &UploadDigest,
        progress: &Option<(u64, Sha384)>,
        force_read_back: bool,
    ) -> vfs::Result<()> {
        let mut hash = Sha384::new();
        if !force_read_back
            && let Some((n, sequential)) = progress
            && *n == length
        {
            hash = sequential.clone();
        } else if length != 0 {
            let pin = file.mount_pin().ok_or(Errno::EBADF)?;
            let mut options = vfs::OpenOptions::new();
            options.read(true);
            // A private driver read of this exact inode verifies sparse or overwritten bytes.
            // The mount guard and remote grant still use the uploader's authority.
            let open = pin
                .guard_op(file.cred(), false, false, async {
                    let fs = file.fs();
                    match fs.open(file.cred(), file.handle(), &options).await {
                        Err(Errno::EACCES) if digest.fresh_contents => {
                            let mut verifier = file.cred().clone();
                            verifier.identity = Identity::root();
                            fs.open(&verifier, file.handle(), &options).await
                        }
                        result => result,
                    }
                })
                .await?;
            let reader = FileRef::new_mounted_with_type(
                pin.clone(),
                open,
                file.handle().clone(),
                Some(FileType::File),
                file.cred().clone(),
                &options,
                vfs.releases(),
            );
            let result = async {
                let mut buf = vec![0; (256 * 1024).min(length) as usize];
                let mut offset = 0;
                while offset < length {
                    let count = (length - offset).min(buf.len() as u64) as usize;
                    let n = reader.read_at(&mut buf[..count], offset).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    offset += n as u64;
                }
                Ok(())
            }
            .await;
            let close = reader.close().await;
            result?;
            close?;
        }
        if !image::hex(&hash.finalize()).eq_ignore_ascii_case(&digest.expected) {
            return Err(Errno::EIO);
        }
        Ok(())
    }

    pub(super) async fn compute_local_file_version_on_fs(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
    ) -> vfs::Result<String> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::EISDIR);
            }
            if meta.size > 2_000_000 {
                return Ok(format!(
                    "local:v1-meta:{}:{}:{}:{}:{}:{}",
                    handle.fs.0,
                    handle.node.ino,
                    handle.node.generation,
                    meta.size,
                    meta.mtime.sec,
                    meta.mtime.nsec
                ));
            }
            let mut hash = Sha384::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut off = 0u64;
            while off < meta.size {
                let want = (meta.size - off).min(buf.len() as u64) as usize;
                let n = fs.read_at(&open, &mut buf[..want], off).await?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                off = off.saturating_add(n as u64);
            }
            Ok(format!(
                "local:v1:{}:{}:{}:{}:{}:{}:{}",
                handle.fs.0,
                handle.node.ino,
                handle.node.generation,
                meta.size,
                meta.mtime.sec,
                meta.mtime.nsec,
                image::hex(&hash.finalize())
            ))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    pub(super) fn check_existing_cloud_digest_open(
        fstype: vfs::FsType,
        truncates: bool,
        has_sha256: bool,
    ) -> std::result::Result<(), Errno> {
        if fstype == vfs::FsType::Cloud && !truncates && has_sha256 {
            return Err(Errno::EEXIST);
        }
        Ok(())
    }

    pub(super) fn check_unstaged_verified_rollback(
        has_staged: bool,
        has_rollback: bool,
        file_size: u64,
        has_constraint: bool,
    ) -> std::result::Result<(), Errno> {
        if !has_staged && !has_rollback && has_constraint {
            let err = if file_size > LOCAL_VERSIONED_ROLLBACK_MAX {
                Errno::EFBIG
            } else {
                Errno::EIO
            };
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn read_local_file_for_rollback(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
    ) -> Option<Vec<u8>> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await.ok()?;
        let res = async {
            let meta = fs.open_metadata(&open).await.ok()?;
            if meta.file_type != FileType::File || meta.size > LOCAL_VERSIONED_ROLLBACK_MAX {
                return None;
            }
            let mut out = vec![0u8; meta.size as usize];
            let mut off = 0usize;
            while off < out.len() {
                let n = fs.read_at(&open, &mut out[off..], off as u64).await.ok()?;
                if n == 0 {
                    out.truncate(off);
                    break;
                }
                off += n;
            }
            Some(out)
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    pub(super) async fn verify_local_file_size_and_sha256(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> vfs::Result<()> {
        if expected_size.is_none() && expected_sha256.is_none() {
            return Ok(());
        }
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if let Some(exp) = expected_size
                && meta.size != exp
            {
                return Err(Errno::EIO);
            }
            if let Some(exp_hex) = expected_sha256 {
                let mut hash = Sha384::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut off = 0u64;
                while off < meta.size {
                    let want = (meta.size - off).min(buf.len() as u64) as usize;
                    let n = fs.read_at(&open, &mut buf[..want], off).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    off = off.saturating_add(n as u64);
                }
                if !image::hex(&hash.finalize()).eq_ignore_ascii_case(exp_hex) {
                    return Err(Errno::EIO);
                }
            }
            Ok(())
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    pub(super) fn acquire_staged_publish_lock(
        &self,
        fs_id: &FsId,
        parent_node: NodeId,
    ) -> Rc<Mutex<()>> {
        let mut rt = self.vfs_rt.borrow_mut();
        rt.staged_publish_locks
            .retain(|_, lock| Rc::strong_count(lock) > 1);
        Rc::clone(
            rt.staged_publish_locks
                .entry((fs_id.clone(), parent_node))
                .or_insert_with(|| Rc::new(Mutex::new(()))),
        )
    }

    pub(super) fn has_live_fd_for_node(&self, vfs: &Vfs, fs_id: &FsId, node: NodeId) -> bool {
        let pids: Vec<u32> = {
            let rt = self.vfs_rt.borrow();
            let page_hit = rt
                .guest_page
                .iter()
                .chain(rt.sessions.values())
                .any(|sess| {
                    sess.page_fds
                        .values()
                        .any(|e| e.file.fs().id() == fs_id && e.file.handle().node == node)
                });
            if page_hit {
                return true;
            }
            rt.proc_meta.keys().copied().collect()
        };
        for p in pids {
            if let Ok(tbl) = vfs.process_fds(p) {
                let guard = tbl.borrow();
                for fd in guard.fds() {
                    if let Ok(fref) = guard.get(fd)
                        && fref.fs().id() == fs_id
                        && fref.handle().node == node
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) async fn read_and_hash_closed_inode(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        fresh_contents: bool,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> vfs::Result<(vfs::Metadata, Option<String>)> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = match fs.open(cred, handle, &opts).await {
            Err(Errno::EACCES) if fresh_contents => {
                let mut verifier = cred.clone();
                verifier.identity = Identity::root();
                fs.open(&verifier, handle, &opts).await?
            }
            other => other?,
        };
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::ESTALE);
            }
            if let Some(exp) = expected_size
                && meta.size != exp
            {
                return Err(Errno::EIO);
            }
            let need_hash = expected_sha256.is_some() || meta.size <= 2_000_000;
            let digest_hex = if need_hash {
                let mut hash = Sha384::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut off = 0u64;
                while off < meta.size {
                    let want = (meta.size - off).min(buf.len() as u64) as usize;
                    let n = fs.read_at(&open, &mut buf[..want], off).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    off = off.saturating_add(n as u64);
                }
                let hex = image::hex(&hash.finalize());
                if let Some(exp_hex) = expected_sha256
                    && !hex.eq_ignore_ascii_case(exp_hex)
                {
                    return Err(Errno::EIO);
                }
                Some(hex)
            } else {
                None
            };
            Ok((meta, digest_hex))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    /// H11: Atomically serialize staged sibling verification, permission restoration (from `0o600`),
    /// destination `(node, version)` re-verification, and `rename` under a per-`(fs_id, parent_node)`
    /// publish mutex after the writer's descriptor is closed. Never trusts in-memory write-stream
    /// digests or widens sibling mode before `close()`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn publish_staged_overwrite(
        &self,
        vfs: &Vfs,
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &vfs::Cred,
        staged: &StagedCommit,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        expected_version: Option<&(Handle, String)>,
        fresh_contents: bool,
    ) -> vfs::Result<vfs::Metadata> {
        let fs_id = fs.id();
        let publish_lock = self.acquire_staged_publish_lock(fs_id, staged.parent.node);
        Self::publish_staged_overwrite_inner(
            fs,
            pin,
            cred,
            staged,
            expected_size,
            expected_sha256,
            expected_version,
            fresh_contents,
            publish_lock,
            || self.has_live_fd_for_node(vfs, fs_id, staged.tmp_node),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn publish_staged_overwrite_inner<F>(
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &vfs::Cred,
        staged: &StagedCommit,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        expected_version: Option<&(Handle, String)>,
        fresh_contents: bool,
        publish_lock: Rc<Mutex<()>>,
        has_live_fd: F,
    ) -> vfs::Result<vfs::Metadata>
    where
        F: Fn() -> bool,
    {
        let _guard = publish_lock.lock().await;

        if has_live_fd() {
            return Err(Errno::ESTALE);
        }
        let cur_tmp = fs
            .lookup(cred, &staged.parent, &staged.tmp_name)
            .await
            .map_err(|_| Errno::ESTALE)?;
        if cur_tmp.handle.node != staged.tmp_node
            || cur_tmp.metadata.file_type != FileType::File
            || cur_tmp.metadata.nlink != 1
        {
            return Err(Errno::ESTALE);
        }
        let (verified_meta, verified_digest) = Self::read_and_hash_closed_inode(
            fs,
            cred,
            &cur_tmp.handle,
            fresh_contents,
            expected_size,
            expected_sha256,
        )
        .await?;
        if verified_meta.nlink != 1 {
            return Err(Errno::ESTALE);
        }

        // Restore exact `target_acl` (when inherited from an extended parent default ACL) or
        // `target_mode` strictly inside the closed, locked publish critical section (R6 H2).
        let cur_mode = verified_meta.mode & 0o777;
        let mut perms_updated = false;
        if let Some(acl_bytes) = staged.target_acl.as_deref() {
            pin.guard_op(
                cred,
                true,
                true,
                fs.setxattr(
                    cred,
                    &cur_tmp.handle,
                    abi::ACL_ACCESS,
                    acl_bytes,
                    abi::fs::XattrFlags::empty(),
                ),
            )
            .await?;
            perms_updated = true;
        } else if cur_mode != staged.target_mode {
            pin.guard_op(
                cred,
                true,
                true,
                fs.setattr(
                    cred,
                    &cur_tmp.handle,
                    &SetAttr {
                        mode: Some(staged.target_mode),
                        ..SetAttr::default()
                    },
                ),
            )
            .await?;
            perms_updated = true;
        }
        if perms_updated && (staged.target_mode & 0o077) != 0 {
            // If published permissions opened access beyond `0o600`, re-read and confirm exact
            // on-disk bytes after permission change so a concurrent writer racing chmod/setfacl
            // cannot slip through.
            let recheck_exp = expected_sha256.or(verified_digest.as_deref());
            let (post_chmod_meta, _) = Self::read_and_hash_closed_inode(
                fs,
                cred,
                &cur_tmp.handle,
                fresh_contents,
                Some(verified_meta.size),
                recheck_exp,
            )
            .await?;
            if post_chmod_meta.nlink != 1 || post_chmod_meta.mtime != verified_meta.mtime {
                return Err(Errno::ESTALE);
            }
        }

        let post_tmp = fs
            .lookup(cred, &staged.parent, &staged.tmp_name)
            .await
            .map_err(|_| Errno::ESTALE)?;
        if post_tmp.handle.node != staged.tmp_node
            || post_tmp.metadata.file_type != FileType::File
            || post_tmp.metadata.nlink != 1
            || post_tmp.metadata.size != verified_meta.size
            || post_tmp.metadata.mtime != verified_meta.mtime
            || (post_tmp.metadata.mode & 0o777) != staged.target_mode
        {
            return Err(Errno::ESTALE);
        }

        let rename_flags = if let Some(target_node) = staged.target_node {
            let cur_dst = fs
                .lookup(cred, &staged.parent, &staged.target_name)
                .await
                .map_err(|_| Errno::ESTALE)?;
            let want_target_node = expected_version.map(|(h, _)| h.node).unwrap_or(target_node);
            if cur_dst.handle.node != want_target_node {
                return Err(Errno::ESTALE);
            }
            if let Some((_, expected_ver)) = expected_version {
                let actual_ver =
                    Self::compute_local_file_version_on_fs(fs, cred, &cur_dst.handle).await?;
                if actual_ver != *expected_ver {
                    return Err(Errno::ESTALE);
                }
                // Tight final revision check immediately prior to `rename` (zero extraneous I/O).
                let re_tmp = fs
                    .lookup(cred, &staged.parent, &staged.tmp_name)
                    .await
                    .map_err(|_| Errno::ESTALE)?;
                if re_tmp.handle.node != staged.tmp_node
                    || re_tmp.metadata.nlink != 1
                    || re_tmp.metadata.size != post_tmp.metadata.size
                    || re_tmp.metadata.mtime != post_tmp.metadata.mtime
                    || re_tmp.metadata.ctime != post_tmp.metadata.ctime
                    || (re_tmp.metadata.mode & 0o777) != staged.target_mode
                {
                    return Err(Errno::ESTALE);
                }
                let re_dst = fs
                    .lookup(cred, &staged.parent, &staged.target_name)
                    .await
                    .map_err(|_| Errno::ESTALE)?;
                if re_dst.handle.node != want_target_node
                    || re_dst.metadata.size != cur_dst.metadata.size
                    || re_dst.metadata.mtime != cur_dst.metadata.mtime
                    || re_dst.metadata.ctime != cur_dst.metadata.ctime
                {
                    return Err(Errno::ESTALE);
                }
            }
            abi::fs::RenameFlags::empty()
        } else {
            // R6 H3→M: Rely directly on atomic `RenameFlags::NOREPLACE` without an extra
            // pre-rename destination `lookup` RTT between verification and rename.
            abi::fs::RenameFlags::NOREPLACE
        };
        if has_live_fd() {
            return Err(Errno::ESTALE);
        }
        pin.guard_op(
            cred,
            true,
            true,
            fs.rename(
                cred,
                &staged.parent,
                &staged.tmp_name,
                &staged.parent,
                &staged.target_name,
                rename_flags,
            ),
        )
        .await?;
        Ok(post_tmp.metadata)
    }

    pub(super) async fn rollback_local_versioned_file(
        file: &FileRef,
        vinfo: &LocalVersionedFd,
    ) -> vfs::Result<()> {
        if vinfo.created || vinfo.commit_rename.is_some() {
            if let Some((parent, name)) = &vinfo.creation {
                let pin = file.mount_pin().ok_or(Errno::ESTALE)?;
                Self::unlink_staged_sibling(
                    file.fs(),
                    pin,
                    file.cred(),
                    parent,
                    name,
                    file.handle().node,
                )
                .await?;
            }
        } else if let Some(orig) = &vinfo.rollback_bytes {
            Self::restore_rollback_bytes(file, orig).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn eval_open_anchor_call(
        &self,
        vfs: &Vfs,
        pid: u32,
        anchor: StartAnchor,
        page_session_id: Option<&str>,
        page_sudo: bool,
        path: &str,
        flags: u32,
        mode: u16,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        let page_sid = page_session_id;
        let epoch = page_sid.and_then(|sid| {
            self.vfs_rt
                .borrow()
                .page_session(sid)
                .map(|s| s.epoch.clone())
        });
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        let pass_flags = if (flags & abi::O_PATH) != 0 && (flags & abi::O_NOFOLLOW) != 0 {
            flags & !abi::O_DIRECTORY
        } else {
            flags
        };
        let cloexec = flags & vfs::vfs::O_CLOEXEC != 0;

        // Signed-out Guest read-only access to `/dev/snd/<name>` without mounting CloudFs.
        if page_sid.is_none()
            && !cloud_mount.is_cloud_signed_in()
            && (flags & abi::O_ACCMODE) == abi::O_RDONLY
            && (flags & abi::O_CREAT) == 0
        {
            let guest_driver = if is_guest_remote_dev_path(path, "/dev/snd/") {
                Some("snd")
            } else {
                None
            };
            if let Some(driver) = guest_driver {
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
                let dev_ok = matches!(
                    vfs.resolve_open(
                        pid,
                        StartAnchor::AtFdCwd,
                        "/dev",
                        abi::O_PATH | abi::O_DIRECTORY,
                    )
                    .await,
                    Ok(vfs::walk::WalkResult::Found { pin, .. })
                        if matches!(pin.fstype(), vfs::FsType::DevTmpFs | vfs::FsType::Cloud)
                );
                if dev_ok {
                    if !proc_cloud || !meta_cloud || denied_pid {
                        return Err(Errno::EACCES.into());
                    }
                    if let Some(allow) = allowed_devs.as_ref()
                        && !allow.contains(driver)
                    {
                        return Err(Errno::EPERM.into());
                    }
                    if driver == "snd" {
                        let mut val = self
                            .guest_page_sys_call(Call::Open {
                                path: path.to_owned(),
                                flags: abi::O_RDONLY,
                                mode: 0,
                                size: None,
                                sha256: None,
                                version: None,
                            })
                            .await?;
                        let sfd = val["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                        let alloc = {
                            let mut rt = self.vfs_rt.borrow_mut();
                            let meta = rt
                                .proc_meta
                                .entry(pid)
                                .or_insert_with(|| ProcessVfsMeta::new(None, true));
                            meta.alloc_guest_dev_fd(GuestDeviceFd {
                                path: path.to_owned(),
                                cached_read: None,
                                server_fd: Some(sfd),
                            })
                        };
                        let gfd = match alloc {
                            Ok(fd) => fd,
                            Err(e) => {
                                let _ = self
                                    .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                                    .await;
                                return Err(e.into());
                            }
                        };
                        val["fd"] = json!(gfd);
                        return Ok((gfd, val));
                    }
                }
            }
        }

        use vfs::walk::WalkResult;

        let resolved = vfs.resolve_open(pid, anchor, path, pass_flags).await?;
        let (pin, node, creation) = match &resolved {
            WalkResult::Found { pin, entry, .. } => (pin, entry.handle.node, None),
            WalkResult::MissingLast {
                parent_pin,
                parent,
                name,
                trailing_slash,
            } => {
                if *trailing_slash || flags & abi::O_DIRECTORY != 0 {
                    return Err(Errno::EISDIR.into());
                }
                (
                    parent_pin,
                    parent.handle.node,
                    Some((parent.handle.clone(), name.clone())),
                )
            }
        };
        let created = creation.is_some();
        let is_streaming_recording = (flags & abi::O_APPEND) != 0
            && (flags & abi::O_ACCMODE) != abi::O_RDONLY
            && (flags & abi::O_CREAT) != 0;
        let is_path_open = (flags & abi::O_PATH) != 0;
        let truncates = !is_path_open && (flags & abi::O_TRUNC) != 0;
        let writes_access = !is_path_open && (flags & abi::O_ACCMODE) != abi::O_RDONLY;
        let mutates_open = writes_access || truncates;
        // R5 H4: Reject `O_APPEND` combined with `sha256` or `size` client-side before delegation
        // or local open (matching server `fds.rs` `EINVAL`).
        if !is_path_open && (flags & abi::O_APPEND) != 0 && (size.is_some() || sha256.is_some()) {
            return Err(Errno::EINVAL.into());
        }
        if page_sid.is_some()
            && !is_path_open
            && (size.is_some() || sha256.is_some() || version.is_some() || is_streaming_recording)
        {
            if pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            if let WalkResult::Found { entry, .. } = &resolved {
                if flags & (abi::O_CREAT | abi::O_EXCL) == abi::O_CREAT | abi::O_EXCL {
                    return Err(Errno::EEXIST.into());
                }
                if entry.metadata.is_symlink() {
                    return Err(Errno::ELOOP.into());
                }
                if entry.metadata.is_dir() {
                    return Err(Errno::EISDIR.into());
                }
            }
            if pin.fstype() == vfs::FsType::Cloud
                && !should_bypass_cloud_delegation(flags, size, sha256.as_deref())
                && let Some(driver) = self.cloud_driver_for_fs_id(pin.fs().id())
                && driver.is_cloud_signed_in()
            {
                use vfs::cloud_http::PageTarget;
                let sysroot_pin = match (
                    driver.connector().sysroot_id(),
                    driver.connector().claim_generation(),
                ) {
                    (Some(sr), Some(claim_gen)) if claim_gen >= 1 => {
                        Some((sr.to_owned(), claim_gen))
                    }
                    (Some(_), _) => return Err(Errno::EINVAL.into()),
                    (None, _) => None,
                };
                let canonical = driver.canonical_cloud_path(node).ok_or(Errno::ESTALE)?;
                let (cloud_path, target) = match &creation {
                    Some((_, leaf)) => (
                        format!("{}/{leaf}", canonical.trim_end_matches('/')),
                        PageTarget::MissingIn(node.ino),
                    ),
                    None => (canonical, PageTarget::Inode(node.ino)),
                };
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                let writer = pin.pin_writer(&vfs.process_cred(pid)?)?;
                let fs_session = driver.current_fs_session();
                let mut results = page_batch_target(
                    Batch {
                        calls: vec![Call::Open {
                            path: cloud_path,
                            flags,
                            mode,
                            size,
                            sha256,
                            version,
                        }],
                        umask: Some(umask),
                        sudo: false,
                        pid: None,
                        process: None,
                    },
                    fs_session
                        .as_ref()
                        .map(|(sid, secret)| (sid.as_str(), secret.as_str())),
                    Some(target),
                    None,
                    sysroot_pin.as_ref().map(|(s, g)| (s.as_str(), *g)),
                )
                .await?;
                let mut value = results.pop().ok_or(Errno::EIO)?.into_result()?;
                let mut remote: AuthorityPageFd =
                    serde_json::from_value(value.clone()).map_err(|_| Errno::EIO)?;
                remote.sysroot = sysroot_pin.clone();
                let raw_remote_fd = remote.fd;
                let raw_remote_epoch = remote.fd_epoch.clone();
                let scoped_epoch = scoped_delegated_fd_epoch(&remote);
                let alloc_res = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    page_sid
                        .and_then(|sid| rt.page_session_mut(sid))
                        .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                        .map(|sess| sess.alloc_delegated_fd(remote.clone(), writer))
                };
                match alloc_res {
                    Some(Ok(virt_fd)) => {
                        if let Some(obj) = value.as_object_mut() {
                            obj.insert("fd".into(), json!(virt_fd));
                            obj.insert("remote_fd".into(), json!(raw_remote_fd));
                            obj.insert("remote_fd_epoch".into(), json!(raw_remote_epoch));
                            obj.insert("fd_epoch".into(), json!(scoped_epoch));
                            if let Some((ref sr_id, claim_gen)) = sysroot_pin {
                                obj.insert("sysroot_id".into(), json!(sr_id));
                                obj.insert("claim_generation".into(), json!(claim_gen));
                            }
                        }
                        return Ok((virt_fd, value));
                    }
                    Some(Err(err)) => {
                        let _ = remote.close(false).await;
                        return Err(err.into());
                    }
                    None => {
                        let _ = remote.close(false).await;
                        return Err(Errno::ESTALE.into());
                    }
                }
            }
            if version.is_some() {
                return Err(Errno::EOPNOTSUPP.into());
            }
            if !created
                && mutates_open
                && (size.is_some() || sha256.is_some())
                && flags & abi::O_TRUNC == 0
            {
                return Err(Errno::EEXIST.into());
            }
            if sha256
                .as_ref()
                .is_some_and(|h| h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Errno::EINVAL.into());
            }
        }
        // H19: Check descriptor table capacity BEFORE staging a sibling or truncating in place.
        if let Some(sid) = page_sid {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(sid)
                .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                .ok_or(Errno::ESTALE)?;
            if sess.page_fds.len() >= 1024 {
                return Err(Errno::EMFILE.into());
            }
        }
        let mut page_rollback_bytes: Option<Vec<u8>> = None;
        let mut creation = creation;
        let mut commit_rename: Option<StagedCommit> = None;
        let mut expected_version: Option<(Handle, String)> = None;
        let mut staged_open: Option<(FileRef, vfs::Entry)> = None;
        // H17: Include `O_RDONLY | O_TRUNC` (never `O_PATH`) in verified overwrite staging.
        let page_verified_overwrite =
            page_sid.is_some() && !created && truncates && (size.is_some() || sha256.is_some());
        if page_verified_overwrite
            && let WalkResult::Found {
                pin,
                entry,
                last_step,
                ..
            } = &resolved
        {
            let cred = vfs.process_cred(pid)?;
            if let Some((parent_pin, parent_handle, leaf_name)) = last_step
                && let Some((fref, tmp_entry, staged)) = Self::try_open_staged_overwrite(
                    vfs,
                    pin,
                    entry,
                    parent_pin,
                    parent_handle,
                    leaf_name,
                    &cred,
                    flags,
                )
                .await?
            {
                creation = Some((parent_handle.clone(), staged.tmp_name.clone()));
                commit_rename = Some(staged);
                staged_open = Some((fref, tmp_entry));
            }
            if staged_open.is_none() {
                page_rollback_bytes =
                    Self::read_local_file_for_rollback(pin.fs(), &cred, &entry.handle).await;
                if page_rollback_bytes.is_none() {
                    let err = if entry.metadata.size > LOCAL_VERSIONED_ROLLBACK_MAX {
                        Errno::EFBIG
                    } else {
                        Errno::EIO
                    };
                    return Err(err.into());
                }
            }
        }
        if page_sid.is_some()
            && created
            && !is_path_open
            && (size.is_some() || sha256.is_some())
            && let WalkResult::MissingLast {
                parent_pin,
                parent,
                name,
                ..
            } = &resolved
        {
            let cred = vfs.process_cred(pid)?;
            let umask = vfs.process_fs_context(pid)?.borrow().umask;
            if let Some((fref, tmp_entry, staged)) = Self::try_open_staged_create(
                vfs,
                parent_pin,
                &parent.handle,
                name,
                &cred,
                flags,
                mode,
                umask,
            )
            .await?
            {
                creation = Some((parent.handle.clone(), staged.tmp_name.clone()));
                commit_rename = Some(staged);
                staged_open = Some((fref, tmp_entry));
            } else if parent_pin.fstype() == vfs::FsType::Cloud && sha256.is_some() {
                return Err(Errno::EIO.into());
            }
        }
        let wasi_versioned = page_sid.is_none()
            && !is_path_open
            && (size.is_some() || sha256.is_some() || version.is_some());
        let mut local_rollback_bytes: Option<Vec<u8>> = None;
        if wasi_versioned {
            if mutates_open && pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            if let WalkResult::Found { entry, .. } = &resolved {
                if flags & (abi::O_CREAT | abi::O_EXCL) == abi::O_CREAT | abi::O_EXCL {
                    return Err(Errno::EEXIST.into());
                }
                if entry.metadata.is_symlink() {
                    return Err(Errno::ELOOP.into());
                }
                if entry.metadata.is_dir() {
                    return Err(Errno::EISDIR.into());
                }
            }
            if sha256
                .as_ref()
                .is_some_and(|h| h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Errno::EINVAL.into());
            }
            if pin.fstype() == vfs::FsType::Cloud
                && !should_bypass_cloud_delegation(flags, size, sha256.as_deref())
                && let Some(driver) = self.cloud_driver_for_fs_id(pin.fs().id())
                && driver.is_cloud_signed_in()
            {
                let sysroot_pin = match (
                    driver.connector().sysroot_id(),
                    driver.connector().claim_generation(),
                ) {
                    (Some(sr), Some(claim_gen)) if claim_gen >= 1 => {
                        Some((sr.to_owned(), claim_gen))
                    }
                    (Some(_), _) => return Err(Errno::EINVAL.into()),
                    (None, _) => None,
                };
                let canonical = driver.canonical_cloud_path(node).ok_or(Errno::ESTALE)?;
                let cloud_path = match &creation {
                    Some((_, leaf)) => format!("{}/{leaf}", canonical.trim_end_matches('/')),
                    None => canonical,
                };
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                let fwd_mutates = mutates_open || created;
                let fwd_version = if fwd_mutates { version.clone() } else { None };
                return self
                    .open_server_device_fd_on_sysroot(
                        pid,
                        false,
                        cloud_path,
                        flags,
                        mode & !umask,
                        cloexec,
                        if fwd_mutates { size } else { None },
                        if fwd_mutates { sha256 } else { None },
                        fwd_version,
                        sysroot_pin,
                    )
                    .await;
            }
            if (mutates_open || created)
                && let Some(ref expected) = version
            {
                if pin.fstype() == vfs::FsType::Cloud && !expected.starts_with("local:") {
                    return Err(Errno::EOPNOTSUPP.into());
                }
                if created {
                    return Err(Errno::ESTALE.into());
                }
                if let WalkResult::Found { pin, entry, .. } = &resolved {
                    let cred = vfs.process_cred(pid)?;
                    let (actual, rb) = Self::compute_local_version_and_rollback(
                        pin.fs(),
                        &cred,
                        &entry.handle,
                        true,
                    )
                    .await?;
                    if actual != *expected {
                        return Err(Errno::ESTALE.into());
                    }
                    local_rollback_bytes = rb;
                    expected_version = Some((entry.handle.clone(), expected.clone()));
                }
            }
            if created
                && (size.is_some() || sha256.is_some())
                && let WalkResult::MissingLast {
                    parent_pin,
                    parent,
                    name,
                    ..
                } = &resolved
            {
                let cred = vfs.process_cred(pid)?;
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                if let Some((fref, tmp_entry, staged)) = Self::try_open_staged_create(
                    vfs,
                    parent_pin,
                    &parent.handle,
                    name,
                    &cred,
                    flags,
                    mode,
                    umask,
                )
                .await?
                {
                    creation = Some((parent.handle.clone(), staged.tmp_name.clone()));
                    commit_rename = Some(staged);
                    staged_open = Some((fref, tmp_entry));
                } else if parent_pin.fstype() == vfs::FsType::Cloud && sha256.is_some() {
                    return Err(Errno::EIO.into());
                }
            }
            if mutates_open
                && !created
                && let WalkResult::Found {
                    pin,
                    entry,
                    last_step,
                    ..
                } = &resolved
            {
                let cred = vfs.process_cred(pid)?;
                if truncates
                    && let Some((parent_pin, parent_handle, leaf_name)) = last_step
                    && let Some((fref, tmp_entry, staged)) = Self::try_open_staged_overwrite(
                        vfs,
                        pin,
                        entry,
                        parent_pin,
                        parent_handle,
                        leaf_name,
                        &cred,
                        flags,
                    )
                    .await?
                {
                    creation = Some((parent_handle.clone(), staged.tmp_name.clone()));
                    commit_rename = Some(staged);
                    staged_open = Some((fref, tmp_entry));
                    local_rollback_bytes = None;
                }
                // R4 H10: Match server `fds.rs:471` by rejecting non-`O_TRUNC` digest-verified
                // writes on existing CloudFS files (`EEXIST`) before paying any rollback read,
                // and never permit an un-staged verified/versioned write (`size` / `sha256` /
                // `version`) without a rollback copy even when `O_TRUNC` is absent (e.g. > 4 MiB).
                Self::check_existing_cloud_digest_open(pin.fstype(), truncates, sha256.is_some())?;
                if staged_open.is_none() && local_rollback_bytes.is_none() {
                    local_rollback_bytes =
                        Self::read_local_file_for_rollback(pin.fs(), &cred, &entry.handle).await;
                }
                Self::check_unstaged_verified_rollback(
                    staged_open.is_some(),
                    local_rollback_bytes.is_some(),
                    entry.metadata.size,
                    size.is_some() || sha256.is_some() || version.is_some(),
                )?;
            }
        }
        // Only an exclusive driver create establishes ownership for abort cleanup.
        let open_flags = if created && (page_sid.is_some() || wasi_versioned) {
            pass_flags | abi::O_EXCL
        } else {
            pass_flags
        };
        let (file_ref, entry) = match staged_open {
            Some(pair) => pair,
            None => vfs.open_resolved(pid, resolved, open_flags, mode).await?,
        };
        if (flags & abi::O_DIRECTORY) != 0 && !entry.metadata.is_dir() {
            Self::cleanup_uninstalled_open(
                vfs,
                file_ref,
                creation,
                page_rollback_bytes.or(local_rollback_bytes),
            )
            .await;
            return Err(Errno::ENOTDIR.into());
        }
        let allowed_devs = self
            .vfs_rt
            .borrow()
            .proc_meta
            .get(&pid)
            .and_then(|m| m.allowed_devices.clone());
        if (flags & abi::O_PATH) == 0
            && let Err(e) = check_proc_device_allowlist(
                allowed_devs.as_ref(),
                file_ref.mount_pin().map(|p| p.fstype()),
                &entry.metadata,
            )
        {
            Self::cleanup_uninstalled_open(
                vfs,
                file_ref,
                creation,
                page_rollback_bytes.or(local_rollback_bytes),
            )
            .await;
            return Err(e.into());
        }
        if (flags & abi::O_PATH) == 0
            && entry.metadata.file_type == FileType::CharDevice
            && let Some(rdev) = &entry.metadata.rdev
            && let Some(canonical_dev) =
                canonical_server_dev_path(&cloud_mount, &entry.handle, rdev)
        {
            let _ = file_ref.close().await;
            drain_releases(vfs);
            return self
                .open_server_device_fd(
                    pid,
                    page_sudo,
                    canonical_dev,
                    flags,
                    mode,
                    cloexec,
                    size,
                    sha256,
                    version,
                )
                .await;
        }

        let metadata =
            if flags & abi::O_NOFOLLOW != 0 && entry.metadata.file_type == FileType::CharDevice {
                match file_ref.metadata().await {
                    Ok(m) => m,
                    Err(e) => {
                        Self::cleanup_uninstalled_open(
                            vfs,
                            file_ref,
                            creation,
                            page_rollback_bytes.or(local_rollback_bytes),
                        )
                        .await;
                        return Err(e.into());
                    }
                }
            } else {
                entry.metadata
            };
        let mut st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &metadata);
        self.fill_stat_names(vfs, pid, &mut st).await;
        if let Some(sid) = page_sid {
            let append = (flags & abi::O_APPEND) != 0;
            let chunk_size = if append {
                abi::INLINE_MAX
            } else {
                abi::remote_fs::DATA_MAX
            };
            let cleanup_file = file_ref.clone();
            let cleanup_creation = creation.clone();
            let alloc_res: vfs::Result<u32> = (|| {
                let mut rt = self.vfs_rt.borrow_mut();
                let sess = rt
                    .page_session_mut(sid)
                    .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                    .ok_or(Errno::ESTALE)?;
                sess.alloc_page_fd(PageOpenFd {
                    file: file_ref,
                    path: path.to_string(),
                    creation,
                    commit_rename,
                    rollback_bytes: page_rollback_bytes.clone(),
                    cloexec,
                    append,
                    created,
                    chunk_size,
                    expected_size: size,
                    digest: sha256.map(|expected| {
                        Rc::new(UploadDigest {
                            expected,
                            sequential: Mutex::new(Some((0, Sha384::new()))),
                            fresh_contents: created || truncates,
                        })
                    }),
                })
            })();
            let pfd = match alloc_res {
                Ok(pfd) => pfd,
                Err(err) => {
                    Self::cleanup_uninstalled_open(
                        vfs,
                        cleanup_file,
                        cleanup_creation,
                        page_rollback_bytes,
                    )
                    .await;
                    return Err(err.into());
                }
            };
            return Ok((
                pfd,
                json!({
                    "fd": pfd,
                    "size": st.size,
                    "chunk_size": chunk_size,
                    "created": created,
                    "stat": st,
                    "committed": [],
                    "resumed": false,
                }),
            ));
        }

        let device = metadata.rdev.as_deref().filter(|tag| {
            metadata.file_type == FileType::CharDevice
                && file_ref
                    .mount_pin()
                    .is_some_and(|p| p.fstype() == vfs::FsType::DevTmpFs)
                && vfs::guidev::GuiDevice::parse(tag).is_some()
        });
        let open_version = if wasi_versioned
            && !mutates_open
            && version.as_deref() == Some("")
            && metadata.file_type == FileType::File
        {
            Self::compute_local_file_version_on_fs(
                file_ref.fs(),
                file_ref.cred(),
                file_ref.handle(),
            )
            .await
            .ok()
        } else {
            None
        };
        let cleanup_file = file_ref.clone();
        let fd = match vfs
            .process_fds(pid)
            .and_then(|fds| fds.borrow_mut().insert(file_ref, cloexec))
        {
            Ok(fd) => {
                drop(cleanup_file);
                fd
            }
            Err(e) => {
                Self::cleanup_uninstalled_open(vfs, cleanup_file, creation, local_rollback_bytes)
                    .await;
                return Err(e.into());
            }
        };
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.attenuated_kfds.remove(&fd);
            if wasi_versioned {
                let mutates_file = mutates_open || created;
                meta.versioned_kfds.insert(
                    fd,
                    LocalVersionedFd {
                        path: path.to_owned(),
                        creation,
                        commit_rename,
                        expected_version,
                        created,
                        mutates: mutates_file,
                        expected_size: if mutates_file { size } else { None },
                        expected_sha256: if mutates_file { sha256 } else { None },
                        rollback_bytes: local_rollback_bytes,
                    },
                );
            } else {
                meta.versioned_kfds.remove(&fd);
            }
        }
        let mut resp = json!({
            "fd": fd,
            "size": st.size,
            "created": created,
            "device": device,
            "stat": st,
        });
        if wasi_versioned {
            resp["chunk_size"] = json!(abi::INLINE_MAX);
            if let Some(ver) = open_version {
                resp["version"] = json!(ver);
            }
        }
        Ok((fd, resp))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn eval_close_call(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        fd_epoch: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        discard: bool,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let removed = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.page_session_mut(sid)
                        .and_then(|s| s.page_fds.remove(&raw_fd))
                };
                let Some(entry) = removed else {
                    return Err(Errno::EBADF.into());
                };
                if discard {
                    let unlink = Self::discard_created_file(&entry).await;
                    entry.file.close().await?;
                    unlink?;
                    drain_releases(vfs);
                    return Ok(Value::Null);
                }
                let verify_upload = entry.expected_size.is_some() || entry.digest.is_some();
                if !verify_upload {
                    let mut pre_stat = entry.file.metadata().await.ok().map(|meta| {
                        vfs::stat::stat(entry.file.fs().id(), entry.file.handle().node, &meta)
                    });
                    let sync = if entry.file.access().writes() {
                        entry.file.sync_all().await
                    } else {
                        Ok(())
                    };
                    let close_res = entry.file.close().await;
                    sync?;
                    drain_releases(vfs);
                    if let Err(err) = close_res
                        && err != Errno::ESTALE
                    {
                        return Err(err.into());
                    }
                    if let Some(st) = pre_stat.as_mut() {
                        self.fill_stat_names(vfs, pid, st).await;
                        return Ok(json!({
                            "path": entry.path,
                            "size": st.size,
                            "created": entry.created,
                            "stat": st,
                        }));
                    }
                    return Ok(json!({
                        "path": entry.path,
                        "created": entry.created,
                    }));
                }
                let progress = match &entry.digest {
                    Some(digest) => Some(digest.sequential.lock().await),
                    None => None,
                };
                let verified_meta: std::result::Result<vfs::Metadata, abi::Error> = async {
                    if entry.file.access().writes() {
                        entry.file.sync_all().await?;
                    }
                    let meta = entry.file.metadata().await?;
                    if let Some(exp_size) = entry.expected_size
                        && meta.size != exp_size
                    {
                        return Err(Errno::EIO.into());
                    }
                    if let (Some(digest), Some(progress)) = (&entry.digest, &progress) {
                        Self::verify_page_digest(
                            vfs,
                            &entry.file,
                            meta.size,
                            digest,
                            progress,
                            entry.commit_rename.is_some(),
                        )
                        .await?;
                    }
                    Ok(meta)
                }
                .await;
                let meta = match verified_meta {
                    Ok(m) => m,
                    Err(err) => {
                        let rb_res = Self::discard_created_file(&entry).await;
                        let _ = entry.file.close().await;
                        drain_releases(vfs);
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err.errno,
                                format!(
                                    "upload verification failed and rollback failed ({rb_err:?})"
                                ),
                            ));
                        }
                        return Err(err);
                    }
                };
                // H18 & H19: Close the staged descriptor BEFORE atomic rename so a fallible
                // `close()` can never leave the destination replaced while returning an error!
                let fs_for_rename = Rc::clone(entry.file.fs());
                let cred_for_rename = entry.file.cred().clone();
                let handle_for_cleanup = entry.file.handle().clone();
                let pin_for_rename = entry.file.mount_pin().cloned();
                let mut st = vfs::stat::stat(entry.file.fs().id(), entry.file.handle().node, &meta);
                if let Err(close_err) = entry.file.close().await {
                    let rb_res = if let (Some(staged), Some(pin)) =
                        (&entry.commit_rename, pin_for_rename.as_ref())
                    {
                        Self::unlink_staged_sibling(
                            &fs_for_rename,
                            pin,
                            &cred_for_rename,
                            &staged.parent,
                            &staged.tmp_name,
                            staged.tmp_node,
                        )
                        .await
                    } else if let (Some((parent, name)), Some(pin)) =
                        (&entry.creation, pin_for_rename.as_ref())
                    {
                        Self::unlink_staged_sibling(
                            &fs_for_rename,
                            pin,
                            &cred_for_rename,
                            parent,
                            name,
                            handle_for_cleanup.node,
                        )
                        .await
                    } else if let Some(orig) = &entry.rollback_bytes {
                        Self::restore_rollback_bytes_on_handle(
                            &fs_for_rename,
                            &cred_for_rename,
                            &handle_for_cleanup,
                            orig,
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drain_releases(vfs);
                    if let Err(rb_err) = rb_res {
                        return Err(abi::Error::because(
                            close_err,
                            format!("close failed and cleanup failed ({rb_err:?})"),
                        ));
                    }
                    return Err(close_err.into());
                }
                drain_releases(vfs);
                if let Some(staged) = &entry.commit_rename {
                    let pin = pin_for_rename.ok_or(Errno::ESTALE)?;
                    let exp_sha = entry.digest.as_ref().map(|d| d.expected.as_str());
                    let fresh = entry.digest.as_ref().is_none_or(|d| d.fresh_contents);
                    let publish_res = self
                        .publish_staged_overwrite(
                            vfs,
                            &fs_for_rename,
                            &pin,
                            &cred_for_rename,
                            staged,
                            entry.expected_size,
                            exp_sha,
                            None,
                            fresh,
                        )
                        .await;
                    match publish_res {
                        Ok(pub_meta) => {
                            st = vfs::stat::stat(
                                fs_for_rename.id(),
                                handle_for_cleanup.node,
                                &pub_meta,
                            );
                        }
                        Err(err) => {
                            let rb_res = Self::unlink_staged_sibling(
                                &fs_for_rename,
                                &pin,
                                &cred_for_rename,
                                &staged.parent,
                                &staged.tmp_name,
                                staged.tmp_node,
                            )
                            .await;
                            if let Err(rb_err) = rb_res {
                                return Err(abi::Error::because(
                                    err,
                                    format!(
                                        "staged publish failed and cleanup failed ({rb_err:?})"
                                    ),
                                ));
                            }
                            return Err(err.into());
                        }
                    }
                }
                self.fill_stat_names(vfs, pid, &mut st).await;
                return Ok(json!({
                    "path": entry.path,
                    "size": st.size,
                    "created": entry.created,
                    "stat": st,
                }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                if let Some(expected) = fd_epoch
                    && scoped_delegated_fd_epoch(&remote) != expected
                {
                    return Err(Errno::EBADF.into());
                }
                let call = if discard {
                    Call::Discard {
                        fd: FdRef::Fd(remote.fd),
                    }
                } else {
                    Call::Close {
                        fd: FdRef::Fd(remote.fd),
                    }
                };
                let result = remote.call(call, page_sudo).await;
                // An incomplete upload may have released its fd while reporting a commit error.
                let released = result.is_ok()
                    || matches!(result, Err(Errno::EBADF))
                    || matches!(remote.close(page_sudo).await, Ok(_) | Err(Errno::EBADF));
                if released {
                    let mut rt = self.vfs_rt.borrow_mut();
                    if let Some(session) = rt.page_session_mut(sid)
                        && let std::collections::hash_map::Entry::Occupied(entry) =
                            session.delegated_uploads.entry(raw_fd)
                        && entry.get().0.fd == remote.fd
                        && entry.get().0.sysroot == remote.sysroot
                        && entry.get().0.fd_epoch == remote.fd_epoch
                    {
                        entry.remove();
                    }
                }
                return result.map_err(Into::into);
            }
            if fd_epoch.is_some() {
                return Err(Errno::EBADF.into());
            }
            let call = if discard {
                Call::Discard {
                    fd: FdRef::Fd(raw_fd),
                }
            } else {
                Call::Close {
                    fd: FdRef::Fd(raw_fd),
                }
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }

        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            return self.release_server_fd(pid, raw_fd, discard).await;
        }
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let removed = self
                .vfs_rt
                .borrow_mut()
                .proc_meta
                .get_mut(&pid)
                .and_then(|m| m.guest_dev_fds.remove(&raw_fd));
            let Some(entry) = removed else {
                return Err(Errno::EBADF.into());
            };
            if let Some(sfd) = entry.server_fd {
                let _ = self
                    .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                    .await;
            }
            return Ok(Value::Null);
        }

        let kfd_file = vfs
            .process_fds(pid)
            .ok()
            .and_then(|fds| fds.borrow().get(raw_fd).ok());
        if let Some(file) = kfd_file {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd).unwrap_or(pid);
            let versioned = self
                .vfs_rt
                .borrow_mut()
                .proc_meta
                .get_mut(&pid)
                .and_then(|meta| {
                    meta.forget_gui_fd(raw_fd);
                    meta.attenuated_kfds.remove(&raw_fd);
                    meta.versioned_kfds.remove(&raw_fd)
                });
            if let Some(vinfo) = versioned {
                let fs = Rc::clone(file.fs());
                let cred = file.cred().clone();
                let handle = file.handle().clone();
                let pin_opt = file.mount_pin().cloned();
                let writes = file.access().writes();
                let mutates = writes || vinfo.mutates;
                if discard {
                    let rb_res = if mutates {
                        self.with_proc_scope(
                            scope_pid,
                            Self::rollback_local_versioned_file(&file, &vinfo),
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drop(file);
                    let close_res = self
                        .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                        .await;
                    drain_releases(vfs);
                    rb_res?;
                    close_res?;
                    return Ok(Value::Null);
                }
                if mutates {
                    let verify_res: vfs::Result<()> = self
                        .with_proc_scope(scope_pid, async {
                            if writes {
                                file.sync_all().await?;
                            }
                            Self::verify_local_file_size_and_sha256(
                                &fs,
                                &cred,
                                &handle,
                                vinfo.expected_size,
                                vinfo.expected_sha256.as_deref(),
                            )
                            .await?;
                            Ok(())
                        })
                        .await;
                    if let Err(err) = verify_res {
                        let rb_res = self
                            .with_proc_scope(
                                scope_pid,
                                Self::rollback_local_versioned_file(&file, &vinfo),
                            )
                            .await;
                        drop(file);
                        let _ = self
                            .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                            .await;
                        drain_releases(vfs);
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err,
                                format!(
                                    "versioned commit verification failed and rollback failed ({rb_err:?})"
                                ),
                            ));
                        }
                        return Err(err.into());
                    }
                }
                // H18 & H19: Close the descriptor BEFORE atomic rename so any close failure keeps
                // the live target intact and unlinks only the staged sibling.
                drop(file);
                if let Err(close_err) = self
                    .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                    .await
                {
                    let rb_res = if let (Some(staged), Some(pin)) =
                        (&vinfo.commit_rename, pin_opt.as_ref())
                    {
                        self.with_proc_scope(
                            scope_pid,
                            Self::unlink_staged_sibling(
                                &fs,
                                pin,
                                &cred,
                                &staged.parent,
                                &staged.tmp_name,
                                staged.tmp_node,
                            ),
                        )
                        .await
                    } else if mutates && vinfo.created {
                        if let (Some((parent, name)), Some(pin)) =
                            (&vinfo.creation, pin_opt.as_ref())
                        {
                            self.with_proc_scope(
                                scope_pid,
                                Self::unlink_staged_sibling(
                                    &fs,
                                    pin,
                                    &cred,
                                    parent,
                                    name,
                                    handle.node,
                                ),
                            )
                            .await
                        } else {
                            Ok(())
                        }
                    } else if mutates && let Some(orig) = &vinfo.rollback_bytes {
                        self.with_proc_scope(
                            scope_pid,
                            Self::restore_rollback_bytes_on_handle(&fs, &cred, &handle, orig),
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drain_releases(vfs);
                    if let Err(rb_err) = rb_res {
                        return Err(abi::Error::because(
                            close_err,
                            format!("close failed and rollback failed ({rb_err:?})"),
                        ));
                    }
                    return Err(close_err.into());
                }
                drain_releases(vfs);
                if mutates && let Some(staged) = &vinfo.commit_rename {
                    let pin = pin_opt.ok_or(Errno::ESTALE)?;
                    let publish_res = self
                        .with_proc_scope(
                            scope_pid,
                            self.publish_staged_overwrite(
                                vfs,
                                &fs,
                                &pin,
                                &cred,
                                staged,
                                vinfo.expected_size,
                                vinfo.expected_sha256.as_deref(),
                                vinfo.expected_version.as_ref(),
                                true,
                            ),
                        )
                        .await;
                    if let Err(err) = publish_res {
                        let rb_res = self
                            .with_proc_scope(
                                scope_pid,
                                Self::unlink_staged_sibling(
                                    &fs,
                                    &pin,
                                    &cred,
                                    &staged.parent,
                                    &staged.tmp_name,
                                    staged.tmp_node,
                                ),
                            )
                            .await;
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err,
                                format!("staged publish failed and rollback failed ({rb_err:?})"),
                            ));
                        }
                        return Err(err.into());
                    }
                }
                let size = fs
                    .metadata(&cred, &handle)
                    .await
                    .map(|m| m.size)
                    .unwrap_or(0);
                let new_ver = Self::compute_local_file_version_on_fs(&fs, &cred, &handle)
                    .await
                    .unwrap_or_default();
                return Ok(json!({
                    "path": vinfo.path,
                    "size": size,
                    "version": new_ver,
                    "created": vinfo.created,
                }));
            }
            drop(file);
            self.with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                .await?;
            return Ok(Value::Null);
        }
        Err(Errno::EBADF.into())
    }
}
