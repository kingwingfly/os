#[cfg(test)]
use super::cowfs_volume_device_for_subvol;
use super::esp::native_cowfs_ensure_dir;
use super::esp::native_cowfs_write_file;
use crate::release::LocalFileBlobStore;
use abi::Errno;
use cowtree::{HeadStore, VolumeId};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use os_image::{Image, Node};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use vfs::{Cred, FileType, Filesystem, OpenOptions, SetAttr, Timespec, WriteAt};
#[cfg(test)]
use vfs::{FsType, MountBacking};

pub(super) const AMUTABLE_ROOT_ONLY_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

pub(super) const AMUTABLE_ROOT_ONLY_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

pub(super) const AMUTABLE_ROOT_ONLY_SHADOW: &str = "\
root::0:0:99999:7:::
exportd:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
";

pub(super) const AMUTABLE_DEFAULT_SUDOERS: &str = "\
root ALL=(ALL:ALL) ALL
%wheel ALL=(ALL:ALL) ALL
";

pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Compute a deterministic SHA-384 digest over the entire base `/etc` tree stored inside `fs`
/// (paths, entry types, modes, uid/gid, file contents, and symlink targets in sorted order),
/// matching `client-kernel/src/cowfs_bridge.rs::compute_canonical_etc_sha384` byte-for-byte
/// with bounded recursion depth and entry count (`H19` / `L14`).
pub(crate) async fn compute_cowfs_etc_sha384<F: Filesystem + ?Sized>(
    fs: &F,
) -> vfs::Result<String> {
    use sha2::{Digest as _, Sha384};
    let cred = Cred::root();
    let etc_h = match fs.lookup(&cred, &fs.root(), "etc").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => {
            let mut h = Sha384::new();
            h.update(b"os.amutable.etc.v1\0empty\0");
            return Ok(os_image::hex(&h.finalize()));
        }
        Err(e) => return Err(e),
    };
    let mut hasher = Sha384::new();
    hasher.update(b"os.amutable.etc.v1\0");
    let mut stack: Vec<(String, abi::fs::Handle, usize)> = vec![("/etc".to_string(), etc_h, 0)];
    let mut visited = 0usize;
    while let Some((dir_path, dir_h, depth)) = stack.pop() {
        if depth > 64 {
            return Err(Errno::ELOOP);
        }
        let mut entries = fs.read_dir(&cred, &dir_h).await?;
        entries.retain(|d| d.name != "." && d.name != "..");
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut subdirs = Vec::new();
        for de in entries {
            visited += 1;
            if visited > 65_536 {
                return Err(Errno::EFBIG);
            }
            let child_path = format!("{dir_path}/{}", de.name);
            let child = fs.lookup(&cred, &dir_h, &de.name).await?;
            let m = &child.metadata;
            hasher.update((child_path.len() as u32).to_be_bytes());
            hasher.update(child_path.as_bytes());
            hasher.update(m.mode.to_be_bytes());
            hasher.update(m.uid.to_be_bytes());
            hasher.update(m.gid.to_be_bytes());
            match m.file_type {
                FileType::Dir => {
                    hasher.update(b"D");
                    subdirs.push((child_path, child.handle, depth + 1));
                }
                FileType::File => {
                    hasher.update(b"F");
                    hasher.update(m.size.to_be_bytes());
                    let mut ro = OpenOptions::new();
                    ro.read(true);
                    let open = fs.open(&cred, &child.handle, &ro).await?;
                    let mut off = 0u64;
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        let n = match fs.read_at(&open, &mut buf, off).await {
                            Ok(n) => n,
                            Err(e) => {
                                let _ = fs.release(&open).await;
                                return Err(e);
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        off += n as u64;
                    }
                    let _ = fs.release(&open).await;
                }
                FileType::Symlink => {
                    hasher.update(b"L");
                    let target = fs.read_link(&cred, &child.handle).await?;
                    hasher.update((target.len() as u32).to_be_bytes());
                    hasher.update(target.as_bytes());
                }
                FileType::CharDevice => {
                    hasher.update(b"C");
                    let rdev = m.rdev.as_deref().unwrap_or("");
                    hasher.update((rdev.len() as u32).to_be_bytes());
                    hasher.update(rdev.as_bytes());
                }
                FileType::Socket => hasher.update(b"S"),
                FileType::Fifo => hasher.update(b"P"),
            }
        }
        // Push subdirs in reverse so lexicographically earliest subdir pops first.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(os_image::hex(&hasher.finalize()))
}

pub(super) async fn ensure_subvol_dir_tree(
    view: &Rc<dyn Filesystem>,
    rel_parts: &[&str],
    leaf_mode: u16,
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut cur = view.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let mode = if idx + 1 == rel_parts.len() {
            leaf_mode
        } else {
            0o755
        };
        cur = match view.lookup(&cred, &cur, seg).await {
            Ok(e) => e.handle,
            Err(Errno::ENOENT) => view.mkdir(&cred, &cur, seg, mode).await?.handle,
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

/// Fail-closed check asserting any mounted root [`Filesystem`] view (including subvolume views
/// reused during `/sysroot` acquisition) carries `trusted.cowfs.layout_version = "amutable-v1"`
/// AND a matching `trusted.cowfs.etc_sha384` verified in constant time (`H19`).
pub(crate) async fn verify_amutable_root_fs_errno(
    fs: &dyn Filesystem,
    volume_uuid: &str,
) -> Result<(), (Errno, String)> {
    let cred = Cred::root();
    let root = fs.root();
    let found = match fs
        .getxattr(&cred, &root, os_cowfs::XATTR_COWFS_LAYOUT_VERSION)
        .await
    {
        Ok(raw) => Some(String::from_utf8(raw).map_err(|_| {
            (
                Errno::EPROTONOSUPPORT,
                format!(
                    "amutable_legacy_etc_reset_required: non-UTF-8 layout_version on '{volume_uuid}'"
                ),
            )
        })?),
        Err(Errno::ENODATA | Errno::EOPNOTSUPP) => None,
        Err(e) => {
            return Err((
                Errno::EIO,
                format!("read trusted.cowfs.layout_version on {volume_uuid}: {e:?}"),
            ));
        }
    };
    if found.as_deref() != Some(os_cowfs::AMUTABLE_LAYOUT_VERSION) {
        return Err((
            Errno::EPROTONOSUPPORT,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' lacks \
                 trusted.cowfs.layout_version=\"{}\" (found {:?})",
                os_cowfs::AMUTABLE_LAYOUT_VERSION,
                found
            ),
        ));
    }
    let stamped_etc = match fs.getxattr(&cred, &root, os_cowfs::XATTR_COWFS_ETC_SHA384).await {
        Ok(raw) => Some(String::from_utf8(raw).map_err(|_| {
            (
                Errno::EACCES,
                format!(
                    "amutable_legacy_etc_reset_required: non-UTF-8 trusted.cowfs.etc_sha384 on '{volume_uuid}'"
                ),
            )
        })?),
        Err(Errno::ENODATA | Errno::EOPNOTSUPP) => None,
        Err(e) => {
            return Err((
                Errno::EACCES,
                format!("read trusted.cowfs.etc_sha384 on {volume_uuid}: {e:?}"),
            ));
        }
    };
    let Some(expected_hex) = stamped_etc else {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' missing trusted.cowfs.etc_sha384"
            ),
        ));
    };
    if !abi::boot::is_lower_hex_sha384(&expected_hex) {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' has invalid trusted.cowfs.etc_sha384"
            ),
        ));
    }
    let actual_hex = compute_cowfs_etc_sha384(fs).await.map_err(|e| {
        (
            Errno::EACCES,
            format!("compute /etc SHA-384 on {volume_uuid}: {e:?}"),
        )
    })?;
    if !ct_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' /etc SHA-384 mismatch against trusted.cowfs.etc_sha384"
            ),
        ));
    }
    Ok(())
}

/// Fail-closed check asserting an existing native root `CowFs` carries
/// `trusted.cowfs.layout_version = "amutable-v1"` AND a matching `trusted.cowfs.etc_sha384`
/// verified in constant time against [`compute_cowfs_etc_sha384`] (`H19`).
pub(crate) async fn verify_amutable_root_layout_errno<
    H: os_cowfs::HeadStore + 'static,
    P: os_cowfs::PackStore + 'static,
>(
    fs: &CowFs<H, P>,
    volume_uuid: &str,
) -> Result<(), (Errno, String)> {
    verify_amutable_root_fs_errno(fs, volume_uuid).await
}

/// Fail-closed check asserting an existing native root `CowFs` carries
/// `trusted.cowfs.layout_version = "amutable-v1"` and matching `trusted.cowfs.etc_sha384` (`H19`).
#[cfg(test)]
pub(crate) async fn verify_amutable_root_layout<
    H: os_cowfs::HeadStore + 'static,
    P: os_cowfs::PackStore + 'static,
>(
    fs: &CowFs<H, P>,
    volume_uuid: &str,
) -> Result<(), String> {
    verify_amutable_root_layout_errno(fs, volume_uuid)
        .await
        .map_err(|(_errno, msg)| msg)
}

/// Detached dirty `DmCowFs` + its `DmMountGuard` awaiting async `close_clean()` (`R4-H7`).
pub type DetachedDmCowFs = (crate::homed_ctl::DmCowFs, Box<dyn std::any::Any>);

/// Wrap a mounted `dm-crypt` `CowFs` in a [`MountBacking`] tracked by `dm_mounts` so
/// periodic flushes and shutdown commit it while mounted, AND on release either drop it
/// immediately when clean (`R3-M8`) or queue `(DmCowFs, dm_guard)` into `detached_to_close`
/// when dirty (e.g., `MNT_DETACH` skipped `sync_fs`, or writes occurred on an open FD after lazy
/// detach) so `drain_detached_dm_cowfs_to_close()` ALWAYS commits/closes it before dropping
/// (`R4-H7`).
#[cfg(test)]
pub(super) fn build_dm_cowfs_mount_backing<G: 'static>(
    dm_mounts: &Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>>,
    detached_to_close: &Rc<RefCell<Vec<DetachedDmCowFs>>>,
    fs: crate::homed_ctl::DmCowFs,
    ro: bool,
    dm_guard: G,
) -> Rc<MountBacking> {
    let fs_weak = Rc::downgrade(&fs);
    let dm_mounts_release = Rc::clone(dm_mounts);
    let detached_release = Rc::clone(detached_to_close);
    dm_mounts.borrow_mut().push(Rc::clone(&fs));
    let vol_dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&fs), fs.subvol()));
    Rc::new(
        MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
            .with_ceilings(ro, false)
            .with_volume_device(vol_dev)
            .with_on_release(move || {
                let mut removed: Vec<_> = {
                    let mut list = dm_mounts_release.borrow_mut();
                    let mut dropped = Vec::new();
                    let mut i = 0;
                    while i < list.len() {
                        if Rc::as_ptr(&list[i]) == fs_weak.as_ptr() {
                            dropped.push(list.swap_remove(i));
                        } else {
                            i += 1;
                        }
                    }
                    dropped
                };
                if !ro
                    && let Some(dirty_fs) = removed.pop()
                    && dirty_fs.has_dirty_overlay()
                {
                    drop(removed);
                    detached_release
                        .borrow_mut()
                        .push((dirty_fs, Box::new(dm_guard)));
                } else {
                    drop(removed);
                    drop(dm_guard);
                }
            }),
    )
}

/// Mount-lifetime group keeping an active `dm-crypt` `CowFs` + `DmMountGuard` alive across
/// simultaneous multi-subvolume mounts (`-o subvol=@`, `-o subvol=@home`, `-o subvol=@var`)
/// without violating `R3-M8` (drops cleanly when the last subvolume view unmounts).
pub(super) struct ActiveDmCowFsGroup {
    pub(super) name: String,
    pub(super) fs: crate::homed_ctl::DmCowFs,
    pub(super) ro: bool,
    pub(super) active_map: Rc<RefCell<HashMap<String, std::rc::Weak<ActiveDmCowFsGroup>>>>,
    pub(super) dm_mounts: Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>>,
    pub(super) detached_to_close: Rc<RefCell<Vec<DetachedDmCowFs>>>,
    pub(super) dm_guard: Option<Box<dyn std::any::Any>>,
}

impl Drop for ActiveDmCowFsGroup {
    fn drop(&mut self) {
        {
            let mut map = self.active_map.borrow_mut();
            if map.get(&self.name).is_some_and(|w| w.strong_count() == 0) {
                map.remove(&self.name);
            }
        }
        let mut removed: Vec<_> = {
            let mut list = self.dm_mounts.borrow_mut();
            let mut dropped = Vec::new();
            let mut i = 0;
            while i < list.len() {
                if Rc::as_ptr(&list[i]) == Rc::as_ptr(&self.fs) {
                    dropped.push(list.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            dropped
        };
        let guard = self.dm_guard.take();
        if !self.ro
            && let Some(dirty_fs) = removed.pop()
            && dirty_fs.has_dirty_overlay()
            && let Some(g) = guard
        {
            drop(removed);
            self.detached_to_close.borrow_mut().push((dirty_fs, g));
        } else {
            drop(removed);
            drop(guard);
        }
    }
}

pub(super) type RawBlockCowFs = Rc<
    CowFs<
        os_cowfs::BlockStore<os_cowfs::VolumeDeviceBlockBacking>,
        os_cowfs::BlockStore<os_cowfs::VolumeDeviceBlockBacking>,
    >,
>;

pub(super) struct ActiveRawBlockCowFsGroup {
    pub(super) slot: String,
    pub(super) fs: RawBlockCowFs,
    pub(super) active_map: Rc<RefCell<HashMap<String, std::rc::Weak<ActiveRawBlockCowFsGroup>>>>,
    pub(super) _lease_guard: Box<dyn std::any::Any>,
}

impl Drop for ActiveRawBlockCowFsGroup {
    fn drop(&mut self) {
        let mut map = self.active_map.borrow_mut();
        if map.get(&self.slot).is_some_and(|w| w.strong_count() == 0) {
            map.remove(&self.slot);
        }
    }
}

/// Normalize an absolute `/etc/fstab` mountpoint target (`//mnt/`, `/mnt/.` -> `/mnt`), returning
/// `None` for non-absolute or traversal (`..`) paths.
pub(crate) fn normalize_fstab_mount_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// Discover DPS volume roles (`trusted.cowfs.role`: `var`, `home`, `usr`) across all formatted
/// non-ESP, non-root `CowFs` volumes in `head_store`, ignoring any role explicitly overridden in
/// `/etc/fstab` or `/etc/crypttab` and failing closed on ambiguous duplicate roles (`#135`).
pub(crate) async fn discover_native_dps_roles(
    head_store: &Rc<NativeSqliteHeadStore>,
    pack_store: &Rc<NativePackStore>,
    clock: &Rc<dyn Fn() -> Timespec>,
    exclude_root_uuid: Option<&str>,
    overridden_roles: &BTreeSet<abi::volume::VolumeRole>,
) -> Result<BTreeMap<abi::volume::VolumeRole, String>, String> {
    let volumes = head_store
        .list_volumes()
        .await
        .map_err(|e| format!("DPS list_volumes: {e:?}"))?;
    let mut found: BTreeMap<abi::volume::VolumeRole, String> = BTreeMap::new();
    let mut sorted_ids: Vec<String> = volumes.into_iter().map(|h| h.volume.0).collect();
    sorted_ids.sort();
    for vol_id in sorted_ids {
        if vol_id == abi::boot::ESP_VOLUME_ID || exclude_root_uuid.is_some_and(|r| r == vol_id) {
            continue;
        }
        let cfg = CowFsConfig::local_native(Rc::clone(clock));
        let Ok(ro_fs) = CowFs::open(
            Rc::clone(head_store),
            Rc::clone(pack_store),
            VolumeId(vol_id.clone()),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        else {
            continue;
        };
        let role_res = ro_fs.volume_role().await;
        let _ = ro_fs.close_clean().await;
        let Some(role_str) = role_res.map_err(|e| format!("DPS role xattr on {vol_id}: {e:?}"))?
        else {
            continue;
        };
        let Some(role) = abi::volume::VolumeRole::parse(&role_str) else {
            return Err(format!("invalid DPS volume role '{role_str}' on {vol_id}"));
        };
        if !matches!(
            role,
            abi::volume::VolumeRole::Var
                | abi::volume::VolumeRole::Home
                | abi::volume::VolumeRole::Usr
        ) {
            continue;
        }
        if overridden_roles.contains(&role) {
            continue;
        }
        if let Some(prev) = found.insert(role, vol_id.clone()) {
            return Err(format!(
                "ambiguous duplicate DPS volume role '{role}': volumes '{prev}' and '{vol_id}'"
            ));
        }
    }
    Ok(found)
}

pub(super) async fn seed_root_template_cowfs(
    fs: &Rc<CowFs<NativeSqliteHeadStore, NativePackStore>>,
    template: &Image,
    blobs: &LocalFileBlobStore,
    volume_uuid: &str,
) -> vfs::Result<()> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());

    for entry in &template.entries {
        if entry.path == "/" || entry.path == "/home/user" || entry.path.starts_with("/home/user/")
        {
            continue;
        }
        let (parent_path, name) = match entry.path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => return Err(Errno::EINVAL),
        };
        let parent_h = handles.get(parent_path).cloned().ok_or(Errno::ENOENT)?;
        match &entry.node {
            Node::Directory => {
                let created = match fs.mkdir(&root_cred, &parent_h, name, entry.mode).await {
                    Ok(e) => e,
                    Err(Errno::EEXIST) => fs.lookup(&root_cred, &parent_h, name).await?,
                    Err(e) => return Err(e),
                };
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } => {
                let data = blobs.read_verified_whole(sha384, *size, *chunk_size, chunks)?;
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                let (created, open) = fs
                    .create(&root_cred, &parent_h, name, entry.mode, &opts)
                    .await?;
                let mut off = 0u64;
                while (off as usize) < data.len() {
                    let w = fs
                        .write_at(&open, &data[off as usize..], WriteAt::Offset(off))
                        .await?;
                    if w.len == 0 {
                        let _ = fs.release(&open).await;
                        return Err(Errno::EIO);
                    }
                    off += w.len as u64;
                }
                fs.release(&open).await?;
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::Symlink { target } => {
                let created = fs.symlink(&root_cred, &parent_h, name, target).await?;
                handles.insert(entry.path.clone(), created.handle);
            }
        }
    }

    // Ensure merged-`/usr` compatibility symlinks exist on the local cowfs root so `/bin/sh` etc.
    // work immediately after `switch_root` once Release v2 `/usr` is mounted.
    let root_h = fs.root();
    for (name, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ] {
        if fs.lookup(&root_cred, &root_h, name).await.is_err() {
            let _ = fs.symlink(&root_cred, &root_h, name, target).await;
        }
    }

    // Ensure Amutable Phase 4 (#135) directories exist on fresh native roots.
    for (parts, mode) in [
        (&["boot"][..], 0o755u16),
        (&[".extra"][..], 0o755u16),
        (&[".extra", "sysext"][..], 0o755u16),
        (&[".extra", "confext"][..], 0o755u16),
        (&[".extra", "credentials"][..], 0o700u16),
        (&["etc"][..], 0o755u16),
        (&["etc", "cryptsetup-keys.d"][..], 0o700u16),
        (&["etc", "os"][..], 0o755u16),
        (&["etc", "os", "homed-keys"][..], 0o755u16),
        (&["etc", "os-trust"][..], 0o755u16),
        (&["usr"][..], 0o755u16),
        (&["usr", "lib"][..], 0o755u16),
        (&["usr", "lib", "repart.d"][..], 0o755u16),
        (&["usr", "lib", "sysupdate.d"][..], 0o755u16),
        (&["opt"][..], 0o755u16),
        (&["opt", "private"][..], 0o755u16),
        (&["home"][..], 0o755u16),
        (&["root"][..], 0o700u16),
        (&["var"][..], 0o755u16),
        (&["var", "lib"][..], 0o755u16),
        (&["var", "lib", "extensions"][..], 0o755u16),
        (&["var", "lib", "confexts"][..], 0o755u16),
        (&["var", "lib", "os"][..], 0o755u16),
        (&["var", "lib", "os", "services"][..], 0o755u16),
        (&["mnt"][..], 0o755u16),
        (&["mnt", "public"][..], 0o755u16),
        (&["mnt", "sysroots"][..], 0o755u16),
    ] {
        let _ = native_cowfs_ensure_dir(fs, parts, mode).await;
    }

    // Seed clean root-only local accounts (NO `user:1000`, passwordless `root::0:0:99999:7:::`)
    // and unified `/etc/os-release` + `/usr/lib/os-release` (`ID="os"`, `VERSION_ID="3"`).
    native_cowfs_write_file(
        fs,
        &["etc"],
        "passwd",
        AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(),
        0o644,
    )
    .await?;
    native_cowfs_write_file(
        fs,
        &["etc"],
        "group",
        AMUTABLE_ROOT_ONLY_GROUP.as_bytes(),
        0o644,
    )
    .await?;
    native_cowfs_write_file(
        fs,
        &["etc"],
        "shadow",
        AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(),
        0o600,
    )
    .await?;
    if let Ok(etc_h) = native_cowfs_ensure_dir(fs, &["etc"], 0o755).await {
        if fs.lookup(&root_cred, &etc_h, "sudoers").await.is_err() {
            native_cowfs_write_file(
                fs,
                &["etc"],
                "sudoers",
                AMUTABLE_DEFAULT_SUDOERS.as_bytes(),
                0o440,
            )
            .await?;
        }
        if fs.lookup(&root_cred, &etc_h, "fstab").await.is_err() {
            let fstab = abi::boot::default_fstab(Some(volume_uuid));
            native_cowfs_write_file(fs, &["etc"], "fstab", fstab.as_bytes(), 0o644).await?;
        }
        if fs.lookup(&root_cred, &etc_h, "crypttab").await.is_err() {
            let crypttab = abi::boot::default_crypttab();
            native_cowfs_write_file(fs, &["etc"], "crypttab", crypttab.as_bytes(), 0o600).await?;
        }
    }
    let os_rel = crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes();
    native_cowfs_write_file(fs, &["etc"], "os-release", os_rel, 0o644).await?;
    native_cowfs_write_file(fs, &["usr", "lib"], "os-release", os_rel, 0o644).await?;

    // Stamp `trusted.cowfs.layout_version = "amutable-v1"`, `trusted.cowfs.etc_sha384`, and
    // `trusted.cowfs.role = "root"` on `ROOT_INO` before committing!
    let etc_sha384 = compute_cowfs_etc_sha384(fs.as_ref()).await?;
    fs.set_layout_version(os_cowfs::AMUTABLE_LAYOUT_VERSION)
        .await?;
    fs.set_etc_sha384(&etc_sha384).await?;
    fs.set_volume_role("root").await?;
    fs.commit_tx_group().await?;

    // Provision companion writable subvolumes (`@var`, `@home`, `@root`) so `/var`, `/home`, and
    // `/root` remain persistently writable while `/` (`@`), `/usr`, `/opt`, and `/etc` stay RO.
    for (subvol, mode) in [("@var", 0o755u16), ("@home", 0o755u16), ("@root", 0o700u16)] {
        if !fs.has_subvol(subvol) {
            fs.create_subvol(subvol, mode).await?;
        }
    }
    if let Ok(var_view) = fs.open_subvol_view("@var") {
        for parts in [
            &["lib"][..],
            &["lib", "extensions"][..],
            &["lib", "confexts"][..],
            &["lib", "os"][..],
            &["lib", "os", "services"][..],
            &["tmp"][..],
            &["log"][..],
        ] {
            let leaf_mode = if parts == ["tmp"] { 0o1777 } else { 0o755 };
            let _ = ensure_subvol_dir_tree(&var_view, parts, leaf_mode).await;
        }
    }

    fs.commit_tx_group().await.map(|_| ())
}
