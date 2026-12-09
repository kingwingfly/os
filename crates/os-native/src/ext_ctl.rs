//! Native `/dev/ext-ctl` (`0x5457_0401..=0x5457_0405`) extension manager, `vpick` DDI scanner,
//! dual-signature (`ML-DSA-87 + SLH-DSA-SHA2-256s`) verifier, Stage 1 RO `/.extra/` stager, and
//! atomic `OverlayFs` mount/refresh controller (Phase 4 #135).

use abi::Errno;
use abi::boot::{
    ExtSelector, ExtraSidecarEntry, LockedBootPolicy, compare_vpick_version, valid_ext_selector_slug,
};
use abi::contract::mount_flags;
use abi::ext_ctl::{
    ActiveExtInfo, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH, EXT_IOC_STATUS, EXT_IOC_UNMERGE,
    ExtCandidateInfo, ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq,
    ExtRefreshResp, ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp, ExtensionClass,
    ExtensionRelease, ExtensionScope, OsRelease, parse_vpick_filename,
};
use abi::fs::{FileType, FsId, Handle, OpenOptions, SetAttr, WriteAt};
use os_cowfs::{
    CowFsConfig, SliceArchiveReader, open_archive_cowfs,
};
use os_image::{DdiKind, PublisherPin, Trust, is_forbidden_extension_entry};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use abi::fs::Access;
use vfs::file::FileRef;
use vfs::fs::memfs::MemFs;
use vfs::fs::overlayfs::{
    MAX_OVERLAY_LOWERS, OVERLAY_OPAQUE_XATTR, OverlayConfig, OverlayFs, OverlayLayer, OverlayUpper,
    default_locked_base_paths_for_target,
};
use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, MountId, StartAnchor, Vfs};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/ext-ctl`.
pub const EXT_CTL_RDEV: &str = "ext-ctl";
/// Maximum serialized JSON payload accepted on `/dev/ext-ctl` ioctls (256 KiB).
pub const MAX_EXT_IOCTL_BYTES: usize = 256 * 1024;
/// Maximum byte length of a single `.raw` extension DDI read into memory (64 MiB).
pub const MAX_RAW_EXT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum byte length of `/etc/os-trust/publisher-pins.json` or `/boot/publisher-pins.json`.
pub const MAX_PUBLISHER_PINS_BYTES: usize = 256 * 1024;
/// Maximum byte length of a single Stage 1 `.extra.d/` sidecar file (`8 MiB`).
pub const STAGE1_EXTRA_PER_FILE_MAX: usize = 8 * 1024 * 1024;
/// Maximum aggregate byte length of all Stage 1 `.extra.d/` sidecars (`16 MiB`).
pub const STAGE1_EXTRA_TOTAL_MAX: usize = 16 * 1024 * 1024;
/// Maximum directory depth allowed while auditing an extension tree.
const MAX_EXT_TREE_DEPTH: usize = 64;
/// Maximum inode count audited inside a single extension tree.
const MAX_EXT_TREE_ENTRIES: usize = 65_536;
/// `MNT_DETACH` flag for lazy detach during atomic overlay swap/unmerge (keeps open fds valid).
const MNT_DETACH: u32 = 2;

/// Unified host `os-release` text seeded into immutable `/etc/os-release` and `/usr/lib/os-release`.
pub const UNIFIED_HOST_OS_RELEASE: &str =
    "NAME=\"OS\"\nID=\"os\"\nVERSION_ID=\"3\"\nPRETTY_NAME=\"OS 3\"\nARCHITECTURE=\"wasm32\"\n";

/// Returns `true` when `request` is one of the five `/dev/ext-ctl` ioctl numbers.
pub fn is_ext_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        EXT_IOC_STATUS | EXT_IOC_LIST | EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH
    )
}

/// Captured immutable base layers and live extension overlay state owned by `KernelActor`.
#[derive(Default)]
pub struct NativeExtController {
    pub base_usr: Option<OverlayLayer>,
    pub base_opt: Option<OverlayLayer>,
    pub base_etc: Option<OverlayLayer>,
    pub volatile_etc_upper: Option<OverlayUpper>,
    pub esp_fs: Option<Rc<dyn Filesystem>>,
    pub host_os_release: Option<OsRelease>,
    pub active_sysext: Vec<ActiveExtInfo>,
    pub active_confext: Vec<ActiveExtInfo>,
    pub sysext_mounts: Vec<(String, MountId)>,
    pub confext_mounts: Vec<(String, MountId)>,
}

struct VerifiedExtCandidate {
    info: ExtCandidateInfo,
    version: String,
    publisher: String,
    root_digest_sha384: String,
    archive_fs: Rc<dyn Filesystem>,
    hierarchies: Vec<String>,
}

/// Stage Stage 1 ESP `.extra.d/` sidecar bytes into an immutable in-memory [`MemFs`] mounted at
/// `/.extra` (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`), re-verifying every file's exact
/// SHA-384 against [`LockedBootPolicy::extra_sidecars`] (zero TOCTOU re-read from ESP!).
pub async fn build_verified_stage1_extra_memfs(
    verified_sidecars: &[(ExtraSidecarEntry, Vec<u8>)],
    locked_policy: &LockedBootPolicy,
    now_fn: Box<dyn Fn() -> (u64, u32)>,
) -> Result<Rc<MemFs>, String> {
    if verified_sidecars.len() != locked_policy.extra_sidecars.len() {
        return Err(
            "Stage 1 /.extra/ sidecar count does not match LockedBootPolicy.extra_sidecars".into(),
        );
    }
    let mut total_bytes = 0usize;
    let mut by_name: BTreeMap<String, (&ExtraSidecarEntry, &[u8])> = BTreeMap::new();
    for ((entry, bytes), pinned) in verified_sidecars
        .iter()
        .zip(locked_policy.extra_sidecars.iter())
    {
        if entry != pinned {
            return Err(format!(
                "Stage 1 /.extra/ sidecar '{}' diverges from LockedBootPolicy",
                entry.name
            ));
        }
        if bytes.len() > STAGE1_EXTRA_PER_FILE_MAX {
            return Err(format!(
                "Stage 1 /.extra/ sidecar '{}' exceeds {} byte limit",
                entry.name, STAGE1_EXTRA_PER_FILE_MAX
            ));
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > STAGE1_EXTRA_TOTAL_MAX {
            return Err(format!(
                "Stage 1 /.extra/ aggregate sidecar size exceeds {} byte limit",
                STAGE1_EXTRA_TOTAL_MAX
            ));
        }
        let actual_sha = os_image::digest(bytes);
        if actual_sha != pinned.sha384 {
            return Err(format!(
                "Stage 1 /.extra/ sidecar '{}' SHA-384 mismatch against LockedBootPolicy",
                entry.name
            ));
        }
        by_name.insert(entry.name.clone(), (entry, bytes.as_slice()));
    }

    let mem = Rc::new(MemFs::new(
        FsId("stage1-extra".to_string()),
        9001,
        0,
        0,
        0o755,
        now_fn,
    ));
    let mut rcred = Cred::root();
    rcred.umask = 0;
    let sysext_dir = mem
        .mkdir(&rcred, &mem.root(), "sysext", 0o755)
        .await
        .map_err(|e| format!("mkdir /.extra/sysext: {e:?}"))?
        .handle;
    let confext_dir = mem
        .mkdir(&rcred, &mem.root(), "confext", 0o755)
        .await
        .map_err(|e| format!("mkdir /.extra/confext: {e:?}"))?
        .handle;
    let mut extra_misc_dir: Option<Handle> = None;

    // Identify raw extension stems (`<stem>.confext.raw`, `<stem>.sysext.raw`) first so companion
    // `.manifest.json` / `.sig.json` / `.delegation.json` files are routed cleanly without
    // ambiguity (`#1315`).
    let mut confext_stems: BTreeSet<String> = BTreeSet::new();
    let mut sysext_stems: BTreeSet<String> = BTreeSet::new();
    for name in by_name.keys() {
        if let Some(stem) = name.strip_suffix(".confext.raw") {
            if stem.is_empty() {
                return Err(format!("invalid empty confext sidecar stem '{name}'"));
            }
            confext_stems.insert(stem.to_string());
        } else if let Some(stem) = name.strip_suffix(".sysext.raw") {
            if stem.is_empty() {
                return Err(format!("invalid empty sysext sidecar stem '{name}'"));
            }
            sysext_stems.insert(stem.to_string());
        }
    }

    let mut staged_confext_files: BTreeSet<String> = BTreeSet::new();
    let mut staged_sysext_files: BTreeSet<String> = BTreeSet::new();

    for (name, (_entry, bytes)) in &by_name {
        let (target_dir, dest_name, seen_set) =
            if let Some(stem) = name.strip_suffix(".confext.raw") {
                (&confext_dir, format!("{stem}.raw"), Some(&mut staged_confext_files))
            } else if let Some(stem) = name.strip_suffix(".sysext.raw") {
                (&sysext_dir, format!("{stem}.raw"), Some(&mut staged_sysext_files))
            } else if let Some((stem, suffix)) = strip_ext_triad_suffix(name, ".confext") {
                (
                    &confext_dir,
                    format!("{stem}{suffix}"),
                    Some(&mut staged_confext_files),
                )
            } else if let Some((stem, suffix)) = strip_ext_triad_suffix(name, ".sysext") {
                (
                    &sysext_dir,
                    format!("{stem}{suffix}"),
                    Some(&mut staged_sysext_files),
                )
            } else if let Some((stem, suffix)) = strip_ext_triad_suffix(name, "") {
                let in_confext = confext_stems.contains(stem);
                let in_sysext = sysext_stems.contains(stem);
                if in_confext && in_sysext {
                    return Err(format!(
                        "ambiguous sidecar '{name}' matches both confext and sysext stems"
                    ));
                }
                if in_confext {
                    (
                        &confext_dir,
                        format!("{stem}{suffix}"),
                        Some(&mut staged_confext_files),
                    )
                } else if in_sysext {
                    (
                        &sysext_dir,
                        format!("{stem}{suffix}"),
                        Some(&mut staged_sysext_files),
                    )
                } else {
                    if extra_misc_dir.is_none() {
                        let d = mem
                            .mkdir(&rcred, &mem.root(), "misc", 0o755)
                            .await
                            .map_err(|e| format!("mkdir /.extra/misc: {e:?}"))?
                            .handle;
                        extra_misc_dir = Some(d);
                    }
                    (extra_misc_dir.as_ref().unwrap(), name.clone(), None)
                }
            } else {
                if extra_misc_dir.is_none() {
                    let d = mem
                        .mkdir(&rcred, &mem.root(), "misc", 0o755)
                        .await
                        .map_err(|e| format!("mkdir /.extra/misc: {e:?}"))?
                        .handle;
                    extra_misc_dir = Some(d);
                }
                (extra_misc_dir.as_ref().unwrap(), name.clone(), None)
            };

        if let Some(seen) = seen_set
            && !seen.insert(dest_name.clone())
        {
            return Err(format!(
                "ambiguous duplicate sidecar mapping to '{dest_name}' (from '{name}')"
            ));
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let (ent, open) = mem
            .create(&rcred, target_dir, &dest_name, 0o444, &opts)
            .await
            .map_err(|e| format!("stage /.extra/{dest_name}: {e:?}"))?;
        if !bytes.is_empty() {
            let mut off = 0u64;
            while (off as usize) < bytes.len() {
                let w = mem
                    .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
                    .await
                    .map_err(|e| format!("write /.extra/{dest_name}: {e:?}"))?;
                if w.len == 0 {
                    let _ = mem.release(&open).await;
                    return Err(format!("short write staging /.extra/{dest_name}"));
                }
                off += w.len as u64;
            }
        }
        mem.release(&open)
            .await
            .map_err(|e| format!("release /.extra/{dest_name}: {e:?}"))?;
        let _ = mem
            .setattr(
                &rcred,
                &ent.handle,
                &SetAttr {
                    mode: Some(0o444),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
    }

    Ok(mem)
}

fn strip_ext_triad_suffix<'a>(name: &'a str, class_tag: &str) -> Option<(&'a str, &'static str)> {
    for suffix in [".manifest.json", ".sig.json", ".delegation.json"] {
        let full = format!("{class_tag}{suffix}");
        if let Some(stem) = name.strip_suffix(&full)
            && !stem.is_empty()
        {
            return Some((stem, suffix));
        }
    }
    None
}

async fn read_fs_file_bounded(
    fs: &dyn Filesystem,
    root: &Handle,
    rel_parts: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, Errno> {
    let cred = Cred::root();
    let mut cur = root.clone();
    for (idx, part) in rel_parts.iter().enumerate() {
        let entry = fs.lookup(&cred, &cur, part).await?;
        let is_last = idx + 1 == rel_parts.len();
        if is_last {
            if entry.metadata.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if entry.metadata.size > max_bytes as u64 {
                return Err(Errno::EFBIG);
            }
            let mut ro = OpenOptions::new();
            ro.read(true);
            let open = fs.open(&cred, &entry.handle, &ro).await?;
            let mut out = Vec::new();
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
                if out.len().saturating_add(n) > max_bytes {
                    let _ = fs.release(&open).await;
                    return Err(Errno::EFBIG);
                }
                out.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            let _ = fs.release(&open).await;
            return Ok(out);
        } else {
            if entry.metadata.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            cur = entry.handle;
        }
    }
    Err(Errno::ENOENT)
}

async fn read_vfs_regular_file_nofollow(
    vfs: &Vfs,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Errno> {
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            path,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let st = match vfs.fstat(1, fd).await {
        Ok(s) => s,
        Err(e) => {
            let _ = vfs.close(1, fd).await;
            return Err(e);
        }
    };
    if !st.is_file() {
        let _ = vfs.close(1, fd).await;
        return Err(Errno::EINVAL);
    }
    if st.size > max_bytes as u64 {
        let _ = vfs.close(1, fd).await;
        return Err(Errno::EFBIG);
    }
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65_536];
    loop {
        match vfs.pread(1, fd, &mut buf, off).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let _ = vfs.close(1, fd).await;
                    return Err(Errno::EFBIG);
                }
                out.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                return Err(e);
            }
        }
    }
    let _ = vfs.close(1, fd).await;
    Ok(out)
}

/// Audit every path, symlink target, whiteout (`CharDevice("0:0")` / `.wh.*`), and opaque dir
/// marker (`trusted.overlay.opaque`) in an extension archive tree against
/// [`os_image::is_forbidden_extension_entry`], and verify `extension-release.<NAME>` against the
/// immutable host [`OsRelease`].
pub async fn audit_extension_archive(
    archive_fs: &dyn Filesystem,
    class: ExtensionClass,
    name: &str,
    host_os: &OsRelease,
    scope: ExtensionScope,
) -> Result<(ExtensionRelease, Vec<String>), String> {
    let ddi_kind = match class {
        ExtensionClass::Sysext => DdiKind::Sysext,
        ExtensionClass::Confext => DdiKind::Confext,
    };
    let cred = Cred::root();
    let mut stack: Vec<(String, Handle, usize)> = vec![("/".to_string(), archive_fs.root(), 0)];
    let mut visited = 0usize;
    let mut present_hierarchies: BTreeSet<String> = BTreeSet::new();

    while let Some((dir_path, dir_h, depth)) = stack.pop() {
        if depth > MAX_EXT_TREE_DEPTH {
            return Err("extension directory depth exceeds safety cap".into());
        }
        let opaque = match archive_fs
            .getxattr(&cred, &dir_h, OVERLAY_OPAQUE_XATTR)
            .await
        {
            Ok(val) => val == b"y",
            Err(Errno::ENODATA | Errno::EOPNOTSUPP | Errno::ENOSYS) => false,
            Err(e) => return Err(format!("getxattr {dir_path}: {e:?}")),
        };
        if is_forbidden_extension_entry(&dir_path, ddi_kind, true, None, opaque) {
            return Err(format!(
                "extension contains forbidden directory or opaque marker at '{dir_path}'"
            ));
        }
        let entries = archive_fs
            .read_dir(&cred, &dir_h)
            .await
            .map_err(|e| format!("readdir {dir_path}: {e:?}"))?;
        for de in entries {
            if de.name == "." || de.name == ".." {
                continue;
            }
            visited += 1;
            if visited > MAX_EXT_TREE_ENTRIES {
                return Err("extension entry count exceeds safety cap".into());
            }
            let child_path = if dir_path == "/" {
                format!("/{}", de.name)
            } else {
                format!("{dir_path}/{}", de.name)
            };
            let child = archive_fs
                .lookup(&cred, &dir_h, &de.name)
                .await
                .map_err(|e| format!("lookup {child_path}: {e:?}"))?;
            let meta = &child.metadata;

            // Reject char-device `0:0` whiteouts targeting protected paths or ancestors.
            if meta.file_type == FileType::CharDevice && meta.rdev.as_deref() == Some("0:0") {
                let wh_path = if dir_path == "/" {
                    format!("/.wh.{}", de.name)
                } else {
                    format!("{dir_path}/.wh.{}", de.name)
                };
                if os_image::is_forbidden_extension_path(&wh_path, ddi_kind) {
                    return Err(format!(
                        "extension whiteout char-device targets protected path '{child_path}'"
                    ));
                }
                continue;
            }

            let is_dir = meta.file_type == FileType::Dir;
            let symlink_target = if meta.file_type == FileType::Symlink {
                Some(
                    archive_fs
                        .read_link(&cred, &child.handle)
                        .await
                        .map_err(|e| format!("readlink {child_path}: {e:?}"))?,
                )
            } else {
                None
            };
            if is_forbidden_extension_entry(
                &child_path,
                ddi_kind,
                is_dir,
                symlink_target.as_deref(),
                false,
            ) {
                return Err(format!(
                    "extension entry '{child_path}' violates immutable path policy"
                ));
            }
            for &h in class.hierarchies() {
                if child_path == h {
                    if !is_dir {
                        return Err(format!(
                            "extension target hierarchy '{h}' must be a directory"
                        ));
                    }
                    present_hierarchies.insert(h.to_string());
                }
            }
            if is_dir {
                stack.push((child_path, child.handle, depth + 1));
            }
        }
    }

    let rel_path = class.release_file_path(name);
    let rel_parts: Vec<&str> = rel_path.trim_start_matches('/').split('/').collect();
    let rel_bytes = read_fs_file_bounded(
        archive_fs,
        &archive_fs.root(),
        &rel_parts,
        abi::ext_ctl::MAX_OS_RELEASE_BYTES,
    )
    .await
    .map_err(|e| format!("missing or unreadable {rel_path}: {e:?}"))?;
    let ext_rel = ExtensionRelease::parse_bytes(&rel_bytes)?;
    ext_rel.matches_host(host_os, class, scope)?;
    Ok((ext_rel, present_hierarchies.into_iter().collect()))
}

impl NativeExtController {
    /// Read immutable base `OsRelease` directly from the captured immutable `/etc` or `/usr`
    /// base layer (NEVER from the merged overlay!).
    pub async fn load_immutable_host_os_release(&mut self) -> Result<OsRelease, String> {
        if let Some(ref cached) = self.host_os_release {
            return Ok(cached.clone());
        }
        if let Some(ref etc) = self.base_etc
            && let Ok(bytes) = read_fs_file_bounded(
                etc.fs.as_ref(),
                &etc.root,
                &["os-release"],
                abi::ext_ctl::MAX_OS_RELEASE_BYTES,
            )
            .await
        {
            let parsed = OsRelease::parse_bytes(&bytes)?;
            self.host_os_release = Some(parsed.clone());
            return Ok(parsed);
        }
        if let Some(ref usr) = self.base_usr
            && let Ok(bytes) = read_fs_file_bounded(
                usr.fs.as_ref(),
                &usr.root,
                &["lib", "os-release"],
                abi::ext_ctl::MAX_OS_RELEASE_BYTES,
            )
            .await
        {
            let parsed = OsRelease::parse_bytes(&bytes)?;
            self.host_os_release = Some(parsed.clone());
            return Ok(parsed);
        }
        let parsed = OsRelease::parse(UNIFIED_HOST_OS_RELEASE)?;
        self.host_os_release = Some(parsed.clone());
        Ok(parsed)
    }

    /// Load trusted `PublisherPin` entries strictly from immutable base `/etc/os-trust/publisher-pins.json`
    /// and Stage 0 ESP `/boot/publisher-pins.json` (NEVER from writable `/var`!).
    pub async fn load_trusted_publisher_pins(&self) -> Result<Vec<PublisherPin>, String> {
        let mut pins = Vec::new();
        if let Some(ref etc) = self.base_etc {
            match read_fs_file_bounded(
                etc.fs.as_ref(),
                &etc.root,
                &["os-trust", "publisher-pins.json"],
                MAX_PUBLISHER_PINS_BYTES,
            )
            .await
            {
                Ok(bytes) => {
                    pins.extend(
                        PublisherPin::parse_list(&bytes)
                            .map_err(|e| format!("invalid /etc/os-trust/publisher-pins.json: {e}"))?,
                    );
                }
                Err(Errno::ENOENT | Errno::ENOTDIR) => {}
                Err(e) => {
                    return Err(format!(
                        "read /etc/os-trust/publisher-pins.json: {e:?}"
                    ));
                }
            }
        }
        if let Some(ref esp) = self.esp_fs {
            match read_fs_file_bounded(
                esp.as_ref(),
                &esp.root(),
                &["publisher-pins.json"],
                MAX_PUBLISHER_PINS_BYTES,
            )
            .await
            {
                Ok(bytes) => {
                    pins.extend(
                        PublisherPin::parse_list(&bytes)
                            .map_err(|e| format!("invalid /boot/publisher-pins.json: {e}"))?,
                    );
                }
                Err(Errno::ENOENT | Errno::ENOTDIR) => {}
                Err(e) => return Err(format!("read /boot/publisher-pins.json: {e:?}")),
            }
        }
        Ok(pins)
    }

    /// Capture immutable base `/etc`, `/usr`, `/opt` layers directly from live VFS mounts before
    /// any extension overlay is merged.
    pub async fn ensure_base_layers_captured(&mut self, vfs: &Vfs) -> Result<(), Errno> {
        async fn capture_dir_layer(vfs: &Vfs, path: &str, label: &str) -> Option<OverlayLayer> {
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    path,
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .ok()?;
            let res = vfs.get_file(1, fd).ok().map(|f: FileRef| OverlayLayer {
                fs: Rc::clone(f.fs()),
                root: f.handle().clone(),
                label: label.into(),
            });
            let _ = vfs.close(1, fd).await;
            res
        }
        if self.base_etc.is_none() {
            self.base_etc = capture_dir_layer(vfs, "/etc", "base:/etc").await;
        }
        if self.base_usr.is_none() {
            self.base_usr = capture_dir_layer(vfs, "/usr", "base:/usr").await;
        }
        if self.base_opt.is_none() {
            self.base_opt = capture_dir_layer(vfs, "/opt", "base:/opt").await;
        }
        Ok(())
    }

    /// Dispatch a `/dev/ext-ctl` ioctl enforcing live caller credentials, `O_PATH` rejection,
    /// character device `rdev == "ext-ctl"` check, and `file.access().writes()` + `uid == 0` for
    /// mutating commands (`MERGE` / `UNMERGE` / `REFRESH`).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_ioctl(
        &mut self,
        vfs: &Vfs,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
        trust: Option<&Trust>,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        volatile_mode: bool,
        policy_sysext_selectors: &[String],
        policy_confext_selectors: &[String],
        now_secs: u64,
    ) -> Result<Value, abi::Error> {
        let file = vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let stat = vfs.fstat(pid, kfd).await.map_err(abi::Error::from)?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(EXT_CTL_RDEV) {
            return Err(abi::Error::new(Errno::ENOTTY));
        }
        let cred = vfs.process_cred(pid).map_err(abi::Error::from)?;

        let mutating = matches!(request, EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH);
        if mutating {
            if !file.access().writes() {
                return Err(abi::Error::new(Errno::EBADF));
            }
            if cred.identity.id != 0 {
                return Err(abi::Error::new(Errno::EPERM));
            }
        }

        let arg_bytes = serde_json::to_vec(&arg).map_err(|_| abi::Error::new(Errno::EINVAL))?;
        if arg_bytes.len() > MAX_EXT_IOCTL_BYTES {
            return Err(abi::Error::new(Errno::EFBIG));
        }

        self.ensure_base_layers_captured(vfs)
            .await
            .map_err(abi::Error::from)?;

        match request {
            EXT_IOC_STATUS => {
                let req: ExtStatusReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let host_os = self.load_immutable_host_os_release().await.ok();
                let (active, merged) = match req.class {
                    ExtensionClass::Sysext => {
                        (self.active_sysext.clone(), !self.sysext_mounts.is_empty())
                    }
                    ExtensionClass::Confext => {
                        (self.active_confext.clone(), !self.confext_mounts.is_empty())
                    }
                };
                let resp = ExtStatusResp {
                    class: req.class,
                    merged,
                    hierarchies: req
                        .class
                        .hierarchies()
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    volatile: volatile_mode,
                    active,
                    host_os_release: host_os,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            EXT_IOC_LIST => {
                let req: ExtListReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let host_os = self
                    .load_immutable_host_os_release()
                    .await
                    .map_err(|e| abi::Error::because(Errno::EIO, e))?;
                let pins = self
                    .load_trusted_publisher_pins()
                    .await
                    .map_err(|e| abi::Error::because(Errno::EACCES, e))?;
                let default_sel = match req.class {
                    ExtensionClass::Sysext => policy_sysext_selectors,
                    ExtensionClass::Confext => policy_confext_selectors,
                };
                let active = match req.class {
                    ExtensionClass::Sysext => &self.active_sysext,
                    ExtensionClass::Confext => &self.active_confext,
                };
                let (all, _) = self
                    .discover_and_verify(
                        vfs,
                        req.class,
                        trust,
                        &pins,
                        &host_os,
                        ExtensionScope::System,
                        default_sel,
                        active,
                        Rc::clone(&clock),
                        now_secs,
                    )
                    .await
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
                let resp = ExtListResp {
                    class: req.class,
                    candidates: all,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            EXT_IOC_MERGE => {
                let req: ExtMergeReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let already_merged = match req.class {
                    ExtensionClass::Sysext => !self.sysext_mounts.is_empty(),
                    ExtensionClass::Confext => !self.confext_mounts.is_empty(),
                };
                if already_merged {
                    return Err(abi::Error::because(
                        Errno::EEXIST,
                        format!("{} already merged; use refresh", req.class),
                    ));
                }
                let effective_sel = req.selector.as_deref().unwrap_or(match req.class {
                    ExtensionClass::Sysext => policy_sysext_selectors,
                    ExtensionClass::Confext => policy_confext_selectors,
                });
                let (active, rejected, reload_manager_requested) = self
                    .apply_merge_or_refresh(
                        vfs,
                        req.class,
                        trust,
                        effective_sel,
                        clock,
                        volatile_mode,
                        now_secs,
                        false,
                    )
                    .await?;
                let resp = ExtMergeResp {
                    class: req.class,
                    active,
                    rejected,
                    reload_manager_requested,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            EXT_IOC_UNMERGE => {
                let req: ExtUnmergeReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let (unmerged, reload) = self.unmerge_class(vfs, req.class).await?;
                let resp = ExtUnmergeResp {
                    class: req.class,
                    unmerged,
                    reload_manager_requested: reload,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            EXT_IOC_REFRESH => {
                let req: ExtRefreshReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let effective_sel = req.selector.as_deref().unwrap_or(match req.class {
                    ExtensionClass::Sysext => policy_sysext_selectors,
                    ExtensionClass::Confext => policy_confext_selectors,
                });
                let (active, rejected, reload_manager_requested) = self
                    .apply_merge_or_refresh(
                        vfs,
                        req.class,
                        trust,
                        effective_sel,
                        clock,
                        volatile_mode,
                        now_secs,
                        true,
                    )
                    .await?;
                let resp = ExtRefreshResp {
                    class: req.class,
                    active,
                    rejected,
                    reload_manager_requested,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn discover_and_verify(
        &self,
        vfs: &Vfs,
        class: ExtensionClass,
        trust: Option<&Trust>,
        pins: &[PublisherPin],
        host_os: &OsRelease,
        scope: ExtensionScope,
        raw_selectors: &[String],
        active_list: &[ActiveExtInfo],
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        now_secs: u64,
    ) -> Result<(Vec<ExtCandidateInfo>, Vec<VerifiedExtCandidate>), String> {
        let mut parsed_selectors = Vec::with_capacity(raw_selectors.len());
        for raw in raw_selectors {
            parsed_selectors.push(ExtSelector::parse(raw)?);
        }
        let disable_all = parsed_selectors
            .iter()
            .any(|s| matches!(s, ExtSelector::None));
        let mut explicit_includes: BTreeSet<String> = BTreeSet::new();
        let mut pinned_versions: BTreeMap<String, String> = BTreeMap::new();
        let mut excluded: BTreeSet<String> = BTreeSet::new();
        for sel in &parsed_selectors {
            match sel {
                ExtSelector::None => {}
                ExtSelector::Include(n) => {
                    explicit_includes.insert(n.clone());
                }
                ExtSelector::PinVersion { name, version } => {
                    explicit_includes.insert(name.clone());
                    pinned_versions.insert(name.clone(), version.clone());
                }
                ExtSelector::Exclude(n) => {
                    excluded.insert(n.clone());
                }
            }
        }
        let restrict_to_includes = !explicit_includes.is_empty();

        let ddi_kind = match class {
            ExtensionClass::Sysext => DdiKind::Sysext,
            ExtensionClass::Confext => DdiKind::Confext,
        };
        let active_paths: BTreeSet<&str> = active_list.iter().map(|a| a.path.as_str()).collect();

        // Priority shadowing by `<name>` across `class.search_dirs()` (highest precedence wins).
        let mut shadowed_names: BTreeSet<String> = BTreeSet::new();
        let mut all_infos: Vec<ExtCandidateInfo> = Vec::new();
        let mut selected_verified: BTreeMap<String, VerifiedExtCandidate> = BTreeMap::new();

        for &dir in class.search_dirs() {
            let entries = match vfs.readdir(1, StartAnchor::Root, dir).await {
                Ok(e) => e,
                Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
                Err(e) => return Err(format!("readdir {dir}: {e:?}")),
            };
            let mut dir_names: Vec<String> = entries
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n != "." && n != ".." && !n.starts_with('.'))
                .collect();
            dir_names.sort();

            let mut groups: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
            for entry_name in dir_names {
                let full_path = format!("{dir}/{entry_name}");
                let Ok(st) = vfs.statat(1, StartAnchor::Root, &full_path, false).await else {
                    continue;
                };
                if st.is_dir()
                    && let Some(ext_name) = entry_name.strip_suffix(".v")
                    && valid_ext_selector_slug(ext_name)
                {
                    if let Ok(sub_entries) = vfs.readdir(1, StartAnchor::Root, &full_path).await {
                        let mut subs: Vec<String> = sub_entries
                            .into_iter()
                            .map(|d| d.name)
                            .filter(|n| n.ends_with(".raw") && !n.starts_with('.'))
                            .collect();
                        subs.sort();
                        for sub in subs {
                            if let Some(ver) = parse_vpick_filename(&sub, ext_name) {
                                let ver_opt = (!ver.is_empty()).then_some(ver);
                                groups
                                    .entry(ext_name.to_string())
                                    .or_default()
                                    .push((format!("{full_path}/{sub}"), ver_opt));
                            }
                        }
                    }
                } else if st.is_file()
                    && let Some(stem) = entry_name.strip_suffix(".raw")
                {
                    // Flat `<name>.raw` or `<name>_<ver>[_wasm32].raw` directly in `dir`.
                    let ext_name = stem.split('_').next().unwrap_or(stem);
                    if valid_ext_selector_slug(ext_name)
                        && let Some(ver) = parse_vpick_filename(&entry_name, ext_name)
                    {
                        let ver_opt = (!ver.is_empty()).then_some(ver);
                        groups
                            .entry(ext_name.to_string())
                            .or_default()
                            .push((full_path, ver_opt));
                    }
                }
            }

            for (ext_name, mut raw_candidates) in groups {
                if shadowed_names.contains(&ext_name) {
                    continue;
                }
                shadowed_names.insert(ext_name.clone());

                // Sort candidates descending by `compare_vpick_version` so highest version comes first.
                raw_candidates.sort_by(|(pa, va), (pb, vb)| {
                    let ord = match (va.as_deref(), vb.as_deref()) {
                        (Some(a), Some(b)) => compare_vpick_version(b, a),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    };
                    ord.then_with(|| pb.cmp(pa))
                });

                let name_allowed = !disable_all
                    && !excluded.contains(&ext_name)
                    && (!restrict_to_includes || explicit_includes.contains(&ext_name));
                let pinned_ver = pinned_versions.get(&ext_name).cloned();

                let mut chosen: Option<VerifiedExtCandidate> = None;
                for (raw_path, file_ver) in raw_candidates {
                    let is_merged = active_paths.contains(raw_path.as_str());
                    let base_stem = raw_path.strip_suffix(".raw").unwrap_or(&raw_path);
                    let manifest_path = format!("{base_stem}.manifest.json");
                    let sig_path = format!("{base_stem}.sig.json");
                    let del_path = format!("{base_stem}.delegation.json");

                    let verify_res: Result<VerifiedExtCandidate, String> = async {
                        let raw_bytes = read_vfs_regular_file_nofollow(
                            vfs,
                            &raw_path,
                            MAX_RAW_EXT_BYTES,
                        )
                        .await
                        .map_err(|e| format!("read {raw_path}: {e:?}"))?;
                        let manifest_bytes = read_vfs_regular_file_nofollow(
                            vfs,
                            &manifest_path,
                            os_image::MANIFEST_MAX,
                        )
                        .await
                        .map_err(|e| format!("read {manifest_path}: {e:?}"))?;
                        let sig_bytes = read_vfs_regular_file_nofollow(
                            vfs,
                            &sig_path,
                            os_image::MANIFEST_MAX,
                        )
                        .await
                        .map_err(|e| format!("read {sig_path}: {e:?}"))?;
                        let del_bytes = match read_vfs_regular_file_nofollow(
                            vfs,
                            &del_path,
                            os_image::MANIFEST_MAX,
                        )
                        .await
                        {
                            Ok(b) => Some(b),
                            Err(Errno::ENOENT) => None,
                            Err(e) => return Err(format!("read {del_path}: {e:?}")),
                        };

                        let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes)));
                        let cfg = CowFsConfig::local_native(Rc::clone(&clock));
                        let archive_cowfs = open_archive_cowfs(
                            reader,
                            format!("ext:{class}:{ext_name}"),
                            cfg,
                        )
                        .await
                        .map_err(|e| format!("open archive {raw_path}: {e:?}"))?;
                        let root_digest_sha384 =
                            os_cowfs::digest_to_hex(&archive_cowfs.current_head().root);

                        let effective_trust = trust.cloned().unwrap_or_default();
                        let (manifest, _dsa_kid, _slh_kid) =
                            os_image::verify_local_extension_manifest_v4(
                                &manifest_bytes,
                                &sig_bytes,
                                ddi_kind,
                                &ext_name,
                                &root_digest_sha384,
                                &effective_trust,
                                del_bytes.as_deref(),
                                pins,
                                now_secs,
                            )
                            .map_err(|e| e.to_string())?;
                        if let Some(ref fv) = file_ver
                            && fv != &manifest.version
                        {
                            return Err(format!(
                                "vpick filename version '{fv}' mismatches signed manifest version '{}'",
                                manifest.version
                            ));
                        }
                        let archive_fs: Rc<dyn Filesystem> = Rc::new(archive_cowfs);
                        let (ext_rel, hierarchies) = audit_extension_archive(
                            archive_fs.as_ref(),
                            class,
                            &ext_name,
                            host_os,
                            scope,
                        )
                        .await?;
                        let info = ExtCandidateInfo {
                            name: ext_name.clone(),
                            version: Some(manifest.version.clone()),
                            path: raw_path.clone(),
                            source_dir: dir.to_string(),
                            selected: false,
                            merged: is_merged,
                            verified: true,
                            rejection_reason: None,
                            scope: ext_rel.sysext_scope,
                            reload_manager: ext_rel.extension_reload_manager,
                            root_digest_sha384: Some(root_digest_sha384.clone()),
                            publisher: Some(manifest.publisher.clone()),
                        };
                        Ok(VerifiedExtCandidate {
                            info,
                            version: manifest.version,
                            publisher: manifest.publisher,
                            root_digest_sha384,
                            archive_fs,
                            hierarchies,
                        })
                    }
                    .await;

                    match verify_res {
                        Ok(mut cand) => {
                            let version_matches_pin = pinned_ver
                                .as_deref()
                                .is_none_or(|p| p == cand.version);
                            if name_allowed && version_matches_pin && chosen.is_none() {
                                cand.info.selected = true;
                                all_infos.push(cand.info.clone());
                                chosen = Some(cand);
                            } else {
                                all_infos.push(cand.info);
                            }
                        }
                        Err(reason) => {
                            all_infos.push(ExtCandidateInfo {
                                name: ext_name.clone(),
                                version: file_ver,
                                path: raw_path,
                                source_dir: dir.to_string(),
                                selected: false,
                                merged: is_merged,
                                verified: false,
                                rejection_reason: Some(reason),
                                scope: Vec::new(),
                                reload_manager: false,
                                root_digest_sha384: None,
                                publisher: None,
                            });
                        }
                    }
                }

                if let Some(winner) = chosen {
                    selected_verified.insert(ext_name, winner);
                }
            }
        }

        // Enforce pinned `<name>@<version>` fail-closed.
        for (pin_name, pin_ver) in &pinned_versions {
            if !excluded.contains(pin_name) && !disable_all {
                let matched = selected_verified
                    .get(pin_name)
                    .is_some_and(|c| c.version == *pin_ver);
                if !matched {
                    return Err(format!(
                        "pinned {class} '{pin_name}@{pin_ver}' not found or failed verification"
                    ));
                }
            }
        }

        // Order selected verified layers for `OverlayFs`: higher lexicographical name FIRST
        // (`90-override` overrides `10-base` above base, per `#1291`).
        let mut ordered: Vec<VerifiedExtCandidate> = selected_verified.into_values().collect();
        ordered.sort_by(|a, b| b.info.name.cmp(&a.info.name));
        Ok((all_infos, ordered))
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_merge_or_refresh(
        &mut self,
        vfs: &Vfs,
        class: ExtensionClass,
        trust: Option<&Trust>,
        raw_selectors: &[String],
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        volatile_mode: bool,
        now_secs: u64,
        is_refresh: bool,
    ) -> Result<(Vec<ActiveExtInfo>, Vec<ExtCandidateInfo>, bool), abi::Error> {
        let host_os = self
            .load_immutable_host_os_release()
            .await
            .map_err(|e| abi::Error::because(Errno::EIO, e))?;
        let pins = self
            .load_trusted_publisher_pins()
            .await
            .map_err(|e| abi::Error::because(Errno::EACCES, e))?;
        let active_prev = match class {
            ExtensionClass::Sysext => self.active_sysext.clone(),
            ExtensionClass::Confext => self.active_confext.clone(),
        };
        let (all, selected) = self
            .discover_and_verify(
                vfs,
                class,
                trust,
                &pins,
                &host_os,
                ExtensionScope::System,
                raw_selectors,
                &active_prev,
                clock,
                now_secs,
            )
            .await
            .map_err(|e| abi::Error::because(Errno::EACCES, e))?;

        let rejected: Vec<ExtCandidateInfo> =
            all.into_iter().filter(|c| !c.verified).collect();
        if selected.len() >= MAX_OVERLAY_LOWERS {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "extension stack exceeds MAX_OVERLAY_LOWERS",
            ));
        }

        // Build all new `OverlayFs` instances BEFORE mutating any mount so failures leave live
        // mounts untouched.
        let mut prepared_mounts: Vec<(String, Rc<MountBacking>, MountFlags, u64)> = Vec::new();
        let cred = Cred::root();
        for &hierarchy in class.hierarchies() {
            let base = match hierarchy {
                "/usr" => self.base_usr.clone(),
                "/opt" => self.base_opt.clone(),
                "/etc" => self.base_etc.clone(),
                _ => None,
            };
            let Some(base_layer) = base else {
                continue;
            };
            let h_name = hierarchy.trim_start_matches('/');
            let mut lowers: Vec<OverlayLayer> = Vec::new();
            for cand in &selected {
                if let Ok(ent) = cand
                    .archive_fs
                    .lookup(&cred, &cand.archive_fs.root(), h_name)
                    .await
                    && ent.metadata.file_type == FileType::Dir
                {
                    lowers.push(OverlayLayer {
                        fs: Rc::clone(&cand.archive_fs),
                        root: ent.handle,
                        label: format!("{class}:{}@{}", cand.info.name, cand.version),
                    });
                }
            }
            if lowers.is_empty() {
                continue;
            }
            lowers.push(base_layer);
            let locked_base_paths = default_locked_base_paths_for_target(hierarchy);
            let use_volatile_upper =
                hierarchy == "/etc" && volatile_mode && self.volatile_etc_upper.is_some();
            let (overlay_fs, mflags, locked_flags) = if use_volatile_upper {
                let upper = self.volatile_etc_upper.clone().unwrap();
                let cfg = OverlayConfig {
                    locked_base_paths,
                    max_lowers: MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: true,
                };
                let ofs = OverlayFs::new_rw(lowers, upper, cfg).map_err(abi::Error::from)?;
                (
                    Rc::new(ofs) as Rc<dyn Filesystem>,
                    MountFlags {
                        rdonly: false,
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                )
            } else {
                let cfg = OverlayConfig {
                    locked_base_paths,
                    max_lowers: MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: false,
                };
                let ofs = OverlayFs::new_ro(lowers, cfg).map_err(abi::Error::from)?;
                let is_etc = hierarchy == "/etc";
                (
                    Rc::new(ofs) as Rc<dyn Filesystem>,
                    MountFlags {
                        rdonly: true,
                        nosuid: is_etc,
                        nodev: true,
                        noexec: is_etc,
                        ..MountFlags::default()
                    },
                    if is_etc {
                        mount_flags::MS_RDONLY
                            | mount_flags::MS_NOSUID
                            | mount_flags::MS_NODEV
                            | mount_flags::MS_NOEXEC
                    } else {
                        mount_flags::MS_RDONLY | mount_flags::MS_NODEV
                    },
                )
            };
            let backing = Rc::new(
                MountBacking::new(overlay_fs, FsType::Overlay)
                    .with_ceilings(!use_volatile_upper, false),
            );
            prepared_mounts.push((hierarchy.to_string(), backing, mflags, locked_flags));
        }

        // Detach prior extension overlays on refresh before mounting replacements so mounts never
        // stack redundantly; open fds remain pinned on the detached `MountPin`.
        if is_refresh {
            let _ = self.unmerge_class(vfs, class).await?;
        }

        let sys_ns = vfs.system_namespace();
        let mut mounted_now: Vec<(String, MountId)> = Vec::new();
        for (target, backing, mflags, locked_flags) in prepared_mounts {
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &cred,
                    backing,
                    None,
                    &format!("overlay:{class}"),
                    &target,
                    mflags,
                    locked_flags,
                    None,
                )
                .await
            {
                Ok(mid) => mounted_now.push((target, mid)),
                Err(e) => {
                    for (prev_t, prev_id) in mounted_now.into_iter().rev() {
                        let _ = vfs
                            .umount2_expected(1, &prev_t, MNT_DETACH, Some(prev_id))
                            .await;
                    }
                    return Err(abi::Error::from(e));
                }
            }
        }

        let reload_manager_requested = selected.iter().any(|c| c.info.reload_manager);
        let active_infos: Vec<ActiveExtInfo> = selected
            .into_iter()
            .map(|c| ActiveExtInfo {
                name: c.info.name,
                version: c.version,
                path: c.info.path,
                source_dir: c.info.source_dir,
                hierarchies: c.hierarchies,
                scope: c.info.scope,
                reload_manager: c.info.reload_manager,
                root_digest_sha384: c.root_digest_sha384,
                publisher: c.publisher,
            })
            .collect();

        match class {
            ExtensionClass::Sysext => {
                self.sysext_mounts = mounted_now;
                self.active_sysext = active_infos.clone();
            }
            ExtensionClass::Confext => {
                self.confext_mounts = mounted_now;
                self.active_confext = active_infos.clone();
            }
        }
        Ok((active_infos, rejected, reload_manager_requested))
    }

    async fn unmerge_class(
        &mut self,
        vfs: &Vfs,
        class: ExtensionClass,
    ) -> Result<(Vec<String>, bool), abi::Error> {
        let (mounts, active) = match class {
            ExtensionClass::Sysext => (
                std::mem::take(&mut self.sysext_mounts),
                std::mem::take(&mut self.active_sysext),
            ),
            ExtensionClass::Confext => (
                std::mem::take(&mut self.confext_mounts),
                std::mem::take(&mut self.active_confext),
            ),
        };
        for (target, mid) in mounts.into_iter().rev() {
            let _ = vfs.umount2_expected(1, &target, MNT_DETACH, Some(mid)).await;
        }
        let reload = active.iter().any(|a| a.reload_manager);
        let names = active.into_iter().map(|a| a.name).collect();
        Ok((names, reload))
    }
}
