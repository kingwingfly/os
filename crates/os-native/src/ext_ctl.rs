//! Native `/dev/ext-ctl` (`0x5457_0401..=0x5457_0405`) extension manager, `vpick` DDI scanner,
//! dual-signature (`ML-DSA-87 + SLH-DSA-SHA2-256s`) verifier, Stage 1 RO `/.extra/` stager, and
//! atomic `OverlayFs` mount/refresh controller (Phase 4 #135).

use abi::Errno;
use abi::boot::{
    ExtSelector, ExtraSidecarEntry, LockedBootPolicy, compare_vpick_version, valid_ext_selector_slug,
};
use abi::contract::fs_magic;
use abi::contract::mount_flags;
use abi::ext_ctl::{
    ActiveExtInfo, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH, EXT_IOC_STATUS, EXT_IOC_UNMERGE,
    ExtCandidateInfo, ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq,
    ExtRefreshResp, ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp, ExtensionClass,
    ExtensionRelease, ExtensionScope, OsRelease, parse_vpick_filename,
};
use abi::fs::{Access, FileType, FsId, Handle, OpenOptions, SetAttr, WriteAt};
use os_cowfs::{
    CowFsConfig, FileRefArchiveReader, SliceArchiveReader, open_archive_cowfs,
};
use os_image::{DdiKind, PublisherPin, Trust, is_forbidden_extension_entry};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use vfs::file::FileRef;
use vfs::fs::memfs::MemFs;
use vfs::fs::overlayfs::{
    MAX_OVERLAY_LOWERS, OVERLAY_OPAQUE_XATTR, OverlayConfig, OverlayFs, OverlayLayer, OverlayUpper,
    default_locked_base_paths_for_target,
};
use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, MountId, StartAnchor, Vfs};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/ext-ctl`.
pub const EXT_CTL_RDEV: &str = "ext-ctl";
/// Canonical Stage 1 / Stage 2 volatile `/etc` upper+work directory (`0700 root:root`, `H20`).
pub const VOLATILE_ETC_DIR: &str = "/run/os/etc-volatile";
/// Canonical Stage 1 directory where verified early `confext` archives are mounted RO (`B8`).
pub const EARLY_CONFEXT_MOUNT_DIR: &str = "/run/os/early-confexts";
/// Canonical Stage 1 manifest consumed by `early_init` to merge early `confext`s onto `/sysroot/etc`.
pub const EARLY_CONFEXT_LOWERS_PATH: &str = "/run/os/early-confext-lowers";
/// Temporary hold directory used to preserve `/opt/private` via `MS_MOVE` across `/opt` overlay swaps.
const OPT_PRIVATE_HOLD_PATH: &str = "/run/.ext-opt-private-hold";
/// Maximum serialized JSON payload accepted on `/dev/ext-ctl` ioctls (256 KiB).
pub const MAX_EXT_IOCTL_BYTES: usize = 256 * 1024;
/// Maximum byte length of a single `.raw` extension DDI (64 MiB).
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
/// Maximum entries scanned in one extension search directory (`H7` DoS guard).
const MAX_EXT_DIR_ENTRIES: usize = 512;
/// Maximum total extension candidates verified in a single discovery pass (`H7` DoS guard).
const MAX_EXT_CANDIDATES: usize = 128;
/// `MNT_DETACH` flag for lazy detach during atomic overlay swap/unmerge (keeps open fds valid).
const MNT_DETACH: u32 = 2;

/// Unified host `os-release` text seeded into immutable `/etc/os-release` and `/usr/lib/os-release`.
pub const UNIFIED_HOST_OS_RELEASE: &str =
    "NAME=\"OS\"\nID=\"os\"\nVERSION_ID=\"3\"\nPRETTY_NAME=\"OS 3\"\nARCHITECTURE=\"wasm32\"\n";

/// Build an empty, schema-valid v4 [`Trust`] bundle (`version: 4, epoch: 1`, zero root/release
/// keys) so offline publisher-pinned extensions pass `Trust::validate()` while official DDIs
/// continue to fail closed (`H7`).
pub fn empty_v4_trust() -> Trust {
    Trust {
        format: "os.trust".to_string(),
        version: os_image::TRUST_VERSION,
        epoch: 1,
        ..Trust::default()
    }
}

/// Returns `true` when `request` is one of the five `/dev/ext-ctl` ioctl numbers.
pub fn is_ext_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        EXT_IOC_STATUS | EXT_IOC_LIST | EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH
    )
}

/// Bookkeeping for one live `OverlayFs` mount managed by [`NativeExtController`] (Stage 1/2
/// base overlays + merged extension overlays) enabling atomic swap & rollback (`H21`).
#[derive(Clone)]
pub struct TrackedOverlayMount {
    pub mount_id: MountId,
    pub backing: Rc<MountBacking>,
    pub flags: MountFlags,
    pub locked_flags: u64,
}

/// Verified Stage 1 early `confext` archive ready to mount into `/run/os/early-confexts/<name>`
/// and list in `/run/os/early-confext-lowers` (`B8`).
pub struct VerifiedEarlyConfext {
    pub info: ActiveExtInfo,
    pub archive_fs: Rc<dyn Filesystem>,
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
    pub sysext_merged: bool,
    pub confext_merged: bool,
    pub overlay_mounts: BTreeMap<String, TrackedOverlayMount>,
    pub early_confext_mount_ids: Vec<(String, MountId)>,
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
        if entry.metadata.file_type == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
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

fn is_forbidden_symlink_target_defense(link_path: &str, target: &str) -> bool {
    if target.is_empty() || target.contains('\0') {
        return true;
    }
    let mut stack: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        link_path
            .rsplit_once('/')
            .map(|(p, _)| p)
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    };
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                // Escapes above `/`!
                return true;
            }
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        // Resolves to `/`!
        return true;
    }
    let resolved = format!("/{}", stack.join("/"));
    os_image::protected(&resolved) || os_image::is_protected_ancestor(&resolved)
}

async fn verify_dir_no_symlinks(vfs: &Vfs, abs_dir: &str) -> Result<bool, Errno> {
    let mut cur = String::new();
    for seg in abs_dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(1, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.is_dir() => {}
            Ok(_) => return Err(Errno::ELOOP),
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn parse_selector_list(raw_selectors: &[String]) -> Result<Vec<ExtSelector>, abi::Error> {
    let mut parsed = Vec::with_capacity(raw_selectors.len());
    let mut has_none = false;
    let mut has_positive = false;
    let mut seen_pins: BTreeMap<String, String> = BTreeMap::new();
    for raw in raw_selectors {
        let sel = ExtSelector::parse(raw).map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        match &sel {
            ExtSelector::None => has_none = true,
            ExtSelector::Include(_) => has_positive = true,
            ExtSelector::PinVersion { name, version } => {
                has_positive = true;
                if let Some(prev) = seen_pins.insert(name.clone(), version.clone())
                    && prev != *version
                {
                    return Err(abi::Error::because(
                        Errno::EINVAL,
                        format!(
                            "conflicting version pins for '{name}': '{prev}' vs '{version}'"
                        ),
                    ));
                }
            }
            ExtSelector::Exclude(_) => {}
        }
        parsed.push(sel);
    }
    if has_none && has_positive {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "selector 'none' cannot be combined with explicit include/pin selectors",
        ));
    }
    Ok(parsed)
}

fn decode_ext_ioctl_arg_bytes(arg: &Value) -> Result<Vec<u8>, abi::Error> {
    let bytes = match arg {
        Value::Null => b"{}".to_vec(),
        Value::String(s) => s.as_bytes().to_vec(),
        other => serde_json::to_vec(other).map_err(|_| abi::Error::new(Errno::EINVAL))?,
    };
    if bytes.len() > MAX_EXT_IOCTL_BYTES {
        return Err(abi::Error::new(Errno::EFBIG));
    }
    Ok(bytes)
}

/// Audit every path, mode (`0o6000` setuid/setgid rejected), special device/FIFO/socket,
/// symlink target, whiteout (`CharDevice("0:0")` / `.wh.*`), directory cycle, and opaque dir
/// marker (`trusted.overlay.opaque`) in an extension archive tree against
/// [`os_image::is_forbidden_extension_entry`], and verify `extension-release.<NAME>` against the
/// immutable host [`OsRelease`] (`H8`).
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
    let root_h = archive_fs.root();
    let mut stack: Vec<(String, Handle, usize)> = vec![("/".to_string(), root_h.clone(), 0)];
    let mut seen_dirs: BTreeSet<u64> = BTreeSet::new();
    seen_dirs.insert(root_h.node.ino);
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
            if de.name.is_empty()
                || de.name.contains(['/', '\0'])
                || de.name.len() > abi::NAME_MAX
            {
                return Err(format!("invalid extension filename '{}'", de.name));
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

            // Reject setuid/setgid (`0o6000`) on EVERY extension entry (`H8`).
            if (meta.mode & 0o6000) != 0 {
                return Err(format!(
                    "extension entry '{child_path}' sets forbidden setuid/setgid mode ({:#o})",
                    meta.mode
                ));
            }

            let is_dir = meta.file_type == FileType::Dir;
            if dir_path == "/" {
                if !is_dir || !class.hierarchies().contains(&child_path.as_str()) {
                    return Err(format!(
                        "forbidden top-level entry '{child_path}' for {class}"
                    ));
                }
                present_hierarchies.insert(child_path.clone());
            }

            match meta.file_type {
                FileType::File | FileType::Dir => {}
                FileType::Symlink => {}
                FileType::CharDevice => {
                    if meta.rdev.as_deref() != Some("0:0") {
                        return Err(format!(
                            "extension contains forbidden character device '{child_path}' (rdev={:?})",
                            meta.rdev
                        ));
                    }
                    let wh_path = if dir_path == "/" {
                        format!("/.wh.{}", de.name)
                    } else {
                        format!("{dir_path}/.wh.{}", de.name)
                    };
                    if os_image::protected(&child_path)
                        || os_image::is_protected_ancestor(&child_path)
                        || os_image::is_forbidden_extension_path(&wh_path, ddi_kind)
                    {
                        return Err(format!(
                            "extension whiteout char-device targets protected path '{child_path}'"
                        ));
                    }
                    continue;
                }
                FileType::Socket | FileType::Fifo => {
                    return Err(format!(
                        "extension contains forbidden special file {:?} at '{child_path}'",
                        meta.file_type
                    ));
                }
            }

            let symlink_target = if meta.file_type == FileType::Symlink {
                let target = archive_fs
                    .read_link(&cred, &child.handle)
                    .await
                    .map_err(|e| format!("readlink {child_path}: {e:?}"))?;
                if is_forbidden_symlink_target_defense(&child_path, &target) {
                    return Err(format!(
                        "extension symlink '{child_path}' -> '{target}' targets root or protected path"
                    ));
                }
                Some(target)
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
            if is_dir {
                if !seen_dirs.insert(child.handle.node.ino) {
                    return Err(format!("directory cycle detected at '{child_path}'"));
                }
                stack.push((child_path, child.handle, depth + 1));
            }
        }
    }

    if present_hierarchies.is_empty() {
        return Err(format!(
            "{class} image contains no permitted hierarchy directory"
        ));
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
    /// Register a live Stage 1 or Stage 2 `OverlayFs` mount (e.g. `/etc` or `/opt`) so
    /// `systemd-confext` / `systemd-sysext` merge, refresh, and unmerge swap cleanly without
    /// stacking overlays (`H21`).
    pub fn record_overlay_mount(
        &mut self,
        hierarchy: &str,
        mount_id: MountId,
        backing: Rc<MountBacking>,
        flags: MountFlags,
        locked_flags: u64,
    ) {
        self.overlay_mounts.insert(
            hierarchy.to_string(),
            TrackedOverlayMount {
                mount_id,
                backing,
                flags,
                locked_flags,
            },
        );
    }

    /// Read immutable base `OsRelease` directly from the captured immutable `/etc` or `/usr`
    /// base layer (NEVER from the merged overlay, failing closed when absent!).
    pub async fn load_immutable_host_os_release(&mut self) -> Result<OsRelease, String> {
        if let Some(ref cached) = self.host_os_release {
            return Ok(cached.clone());
        }
        if let Some(ref etc) = self.base_etc {
            match read_fs_file_bounded(
                etc.fs.as_ref(),
                &etc.root,
                &["os-release"],
                abi::ext_ctl::MAX_OS_RELEASE_BYTES,
            )
            .await
            {
                Ok(bytes) => {
                    let parsed = OsRelease::parse_bytes(&bytes)?;
                    self.host_os_release = Some(parsed.clone());
                    return Ok(parsed);
                }
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(format!("read immutable /etc/os-release: {e:?}")),
            }
        }
        if let Some(ref usr) = self.base_usr {
            match read_fs_file_bounded(
                usr.fs.as_ref(),
                &usr.root,
                &["lib", "os-release"],
                abi::ext_ctl::MAX_OS_RELEASE_BYTES,
            )
            .await
            {
                Ok(bytes) => {
                    let parsed = OsRelease::parse_bytes(&bytes)?;
                    self.host_os_release = Some(parsed.clone());
                    return Ok(parsed);
                }
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(format!("read immutable /usr/lib/os-release: {e:?}")),
            }
        }
        Err("missing immutable /etc/os-release and /usr/lib/os-release".into())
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
                Err(Errno::ENOENT) => {}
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
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(format!("read /boot/publisher-pins.json: {e:?}")),
            }
        }
        Ok(pins)
    }

    /// Capture immutable base `/etc`, `/usr`, `/opt` layers directly from live VFS mounts before
    /// any extension overlay is merged (refusing to capture an `OverlayFs` as a base layer, `M23`).
    pub async fn ensure_base_layers_captured(&mut self, vfs: &Vfs) -> Result<(), Errno> {
        async fn capture_dir_layer(vfs: &Vfs, path: &str, label: &str) -> Option<OverlayLayer> {
            if vfs
                .statfs(1, StartAnchor::Root, path)
                .await
                .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC)
            {
                return None;
            }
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

    /// Capture the volatile `/etc` overlay upper/work pair from [`VOLATILE_ETC_DIR`] (`H20`).
    pub async fn try_capture_volatile_etc_upper(&mut self, vfs: &Vfs) -> Option<OverlayUpper> {
        if let Some(ref existing) = self.volatile_etc_upper {
            return Some(existing.clone());
        }
        let upper_path = format!("{VOLATILE_ETC_DIR}/upper");
        let work_path = format!("{VOLATILE_ETC_DIR}/work");
        let (Ok(up_fd), Ok(wk_fd)) = (
            vfs.openat(
                1,
                StartAnchor::Root,
                &upper_path,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await,
            vfs.openat(
                1,
                StartAnchor::Root,
                &work_path,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await,
        ) else {
            return None;
        };
        let captured = match (vfs.get_file(1, up_fd), vfs.get_file(1, wk_fd)) {
            (Ok(up_file), Ok(wk_file)) => Some(OverlayUpper {
                fs: Rc::clone(up_file.fs()),
                upper_root: up_file.handle().clone(),
                work_root: wk_file.handle().clone(),
            }),
            _ => None,
        };
        let _ = vfs.close(1, up_fd).await;
        let _ = vfs.close(1, wk_fd).await;
        if let Some(ref upper) = captured {
            self.volatile_etc_upper = Some(upper.clone());
        }
        captured
    }

    /// Dual-verify Stage 1 early `confext` images directly from the staged immutable RO `/.extra`
    /// `MemFs` under [`ExtensionScope::Initrd`] (`B8`), honoring `raw_selectors` fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_early_extra_confexts(
        &self,
        extra_fs: &MemFs,
        host_os: &OsRelease,
        trust: Option<&Trust>,
        pins: &[PublisherPin],
        raw_selectors: &[String],
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        now_secs: u64,
    ) -> Result<(Vec<VerifiedEarlyConfext>, Vec<ExtCandidateInfo>), abi::Error> {
        let parsed_selectors = parse_selector_list(raw_selectors)?;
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
        if disable_all {
            return Ok((Vec::new(), Vec::new()));
        }
        let restrict_to_includes = !explicit_includes.is_empty();
        let cred = Cred::root();
        let confext_dir = match extra_fs.lookup(&cred, &extra_fs.root(), "confext").await {
            Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
            Ok(_) => return Err(abi::Error::new(Errno::ENOTDIR)),
            Err(Errno::ENOENT) => {
                for req_name in &explicit_includes {
                    if !excluded.contains(req_name) {
                        return Err(abi::Error::because(
                            Errno::ENOENT,
                            format!("required early confext '{req_name}' not found in /.extra/confext"),
                        ));
                    }
                }
                return Ok((Vec::new(), Vec::new()));
            }
            Err(e) => return Err(abi::Error::from(e)),
        };

        let mut entries = extra_fs
            .read_dir(&cred, &confext_dir)
            .await
            .map_err(abi::Error::from)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut groups: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
        for de in entries {
            if de.name == "." || de.name == ".." || !de.name.ends_with(".raw") {
                continue;
            }
            if de.name.starts_with('.') {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "dotfile forbidden in /.extra/confext",
                ));
            }
            let stem = de.name.strip_suffix(".raw").unwrap_or(&de.name);
            let ext_name = stem.split('_').next().unwrap_or(stem);
            if !valid_ext_selector_slug(ext_name) {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!("invalid early confext slug '{ext_name}'"),
                ));
            }
            let Some(ver) = parse_vpick_filename(&de.name, ext_name) else {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!("invalid early confext filename '{}'", de.name),
                ));
            };
            let ver_opt = (!ver.is_empty()).then_some(ver);
            groups
                .entry(ext_name.to_string())
                .or_default()
                .push((de.name, ver_opt));
        }

        let effective_trust = trust.cloned().unwrap_or_else(empty_v4_trust);
        let mut selected_verified: BTreeMap<String, VerifiedEarlyConfext> = BTreeMap::new();
        let mut rejected: Vec<ExtCandidateInfo> = Vec::new();

        for (ext_name, raw_candidates) in groups {
            let name_allowed = !excluded.contains(&ext_name)
                && (!restrict_to_includes || explicit_includes.contains(&ext_name));
            let pinned_ver = pinned_versions.get(&ext_name).cloned();
            let mut verified_for_name: Vec<VerifiedExtCandidate> = Vec::new();

            for (fname, file_ver) in raw_candidates {
                let raw_path = format!("/.extra/confext/{fname}");
                let base_stem = fname.strip_suffix(".raw").unwrap_or(&fname);
                let manifest_name = format!("{base_stem}.manifest.json");
                let sig_name = format!("{base_stem}.sig.json");
                let del_name = format!("{base_stem}.delegation.json");

                let check: Result<VerifiedExtCandidate, String> = async {
                    let raw_bytes = read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[fname.as_str()],
                        STAGE1_EXTRA_PER_FILE_MAX,
                    )
                    .await
                    .map_err(|e| format!("read {raw_path}: {e:?}"))?;
                    let manifest_bytes = read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[manifest_name.as_str()],
                        os_image::MANIFEST_MAX,
                    )
                    .await
                    .map_err(|e| format!("read /.extra/confext/{manifest_name}: {e:?}"))?;
                    let sig_bytes = read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[sig_name.as_str()],
                        os_image::MANIFEST_MAX,
                    )
                    .await
                    .map_err(|e| format!("read /.extra/confext/{sig_name}: {e:?}"))?;
                    let del_bytes = match read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[del_name.as_str()],
                        os_image::MANIFEST_MAX,
                    )
                    .await
                    {
                        Ok(b) => Some(b),
                        Err(Errno::ENOENT) => None,
                        Err(e) => return Err(format!("read /.extra/confext/{del_name}: {e:?}")),
                    };

                    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes)));
                    let cfg = CowFsConfig::local_native(Rc::clone(&clock));
                    let archive_cowfs = open_archive_cowfs(
                        reader,
                        format!("early-confext:{ext_name}"),
                        cfg,
                    )
                    .await
                    .map_err(|e| format!("open archive {raw_path}: {e:?}"))?;
                    let root_digest_sha384 =
                        os_cowfs::digest_to_hex(&archive_cowfs.current_head().root);

                    let (manifest, _dsa_kid, _slh_kid) =
                        os_image::verify_local_extension_manifest_v4(
                            &manifest_bytes,
                            &sig_bytes,
                            DdiKind::Confext,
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
                        ExtensionClass::Confext,
                        &ext_name,
                        host_os,
                        ExtensionScope::Initrd,
                    )
                    .await?;
                    let info = ExtCandidateInfo {
                        name: ext_name.clone(),
                        version: Some(manifest.version.clone()),
                        path: raw_path.clone(),
                        source_dir: "/.extra/confext".to_string(),
                        selected: false,
                        merged: false,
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

                match check {
                    Ok(cand) => verified_for_name.push(cand),
                    Err(reason) => rejected.push(ExtCandidateInfo {
                        name: ext_name.clone(),
                        version: file_ver,
                        path: raw_path,
                        source_dir: "/.extra/confext".to_string(),
                        selected: false,
                        merged: false,
                        verified: false,
                        rejection_reason: Some(reason),
                        scope: Vec::new(),
                        reload_manager: false,
                        root_digest_sha384: None,
                        publisher: None,
                    }),
                }
            }

            // Pick highest signed manifest version (descending `compare_vpick_version`).
            verified_for_name.sort_by(|a, b| {
                compare_vpick_version(&b.version, &a.version)
                    .then_with(|| b.info.path.cmp(&a.info.path))
            });
            if name_allowed
                && let Some(winner) = verified_for_name
                    .into_iter()
                    .find(|c| pinned_ver.as_deref().is_none_or(|p| p == c.version))
            {
                let info = ActiveExtInfo {
                    name: winner.info.name,
                    version: winner.version,
                    path: winner.info.path,
                    source_dir: winner.info.source_dir,
                    hierarchies: winner.hierarchies,
                    scope: winner.info.scope,
                    reload_manager: winner.info.reload_manager,
                    root_digest_sha384: winner.root_digest_sha384,
                    publisher: winner.publisher,
                };
                selected_verified.insert(
                    ext_name,
                    VerifiedEarlyConfext {
                        info,
                        archive_fs: winner.archive_fs,
                    },
                );
            }
        }

        // Enforce explicit `os.confext=` include and pin selectors fail-closed!
        for req_name in &explicit_includes {
            if excluded.contains(req_name) {
                continue;
            }
            if let Some(pin_ver) = pinned_versions.get(req_name) {
                let matched = selected_verified
                    .get(req_name)
                    .is_some_and(|c| c.info.version == *pin_ver);
                if !matched {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        format!(
                            "pinned early confext '{req_name}@{pin_ver}' not found or failed verification"
                        ),
                    ));
                }
            } else if !selected_verified.contains_key(req_name) {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "required early confext '{req_name}' not found or failed verification"
                    ),
                ));
            }
        }

        let mut ordered: Vec<VerifiedEarlyConfext> = selected_verified.into_values().collect();
        ordered.sort_by(|a, b| b.info.name.cmp(&a.info.name));
        if ordered.len() >= MAX_OVERLAY_LOWERS {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "early confext stack exceeds MAX_OVERLAY_LOWERS",
            ));
        }
        Ok((ordered, rejected))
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

        let arg_bytes = decode_ext_ioctl_arg_bytes(&arg)?;

        self.ensure_base_layers_captured(vfs)
            .await
            .map_err(abi::Error::from)?;

        match request {
            EXT_IOC_STATUS => {
                let req: ExtStatusReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let host_os = self.load_immutable_host_os_release().await.ok();
                let (active, merged) = match req.class {
                    ExtensionClass::Sysext => (self.active_sysext.clone(), self.sysext_merged),
                    ExtensionClass::Confext => (self.active_confext.clone(), self.confext_merged),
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
                let (all, selected_cands) = self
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
                        false,
                    )
                    .await?;
                // Drop archive handles immediately so `_raw_pin` / `FileRef`s are released cleanly (`H7`).
                drop(selected_cands);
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
                    ExtensionClass::Sysext => self.sysext_merged,
                    ExtensionClass::Confext => self.confext_merged,
                };
                if already_merged {
                    return Err(abi::Error::because(
                        Errno::EBUSY,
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
                let (unmerged, reload) = self.unmerge_class(vfs, req.class, volatile_mode).await?;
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

    /// Stage 2 automatic merge of `confext` and `sysext` (fail-closed on mandatory selectors, `B8`).
    #[allow(clippy::too_many_arguments)]
    pub async fn auto_merge_stage2(
        &mut self,
        vfs: &Vfs,
        trust: Option<&Trust>,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        volatile_mode: bool,
        policy_sysext_selectors: &[String],
        policy_confext_selectors: &[String],
        now_secs: u64,
    ) -> Result<(), abi::Error> {
        self.ensure_base_layers_captured(vfs)
            .await
            .map_err(abi::Error::from)?;
        if self.load_immutable_host_os_release().await.is_err() {
            return Ok(());
        }
        for (class, sels) in [
            (ExtensionClass::Confext, policy_confext_selectors),
            (ExtensionClass::Sysext, policy_sysext_selectors),
        ] {
            let has_selectors = !sels.is_empty();
            let res = self
                .apply_merge_or_refresh(
                    vfs,
                    class,
                    trust,
                    sels,
                    Rc::clone(&clock),
                    volatile_mode,
                    now_secs,
                    true,
                )
                .await;
            match res {
                Ok(_) => {}
                Err(e) if has_selectors => return Err(e),
                Err(_) => {}
            }
        }
        Ok(())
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
        enforce_required_selectors: bool,
    ) -> Result<(Vec<ExtCandidateInfo>, Vec<VerifiedExtCandidate>), abi::Error> {
        let parsed_selectors = parse_selector_list(raw_selectors)?;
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
        let effective_trust = trust.cloned().unwrap_or_else(empty_v4_trust);

        // Priority shadowing by `<name>` across `class.search_dirs()` (highest precedence wins).
        let mut shadowed_names: BTreeSet<String> = BTreeSet::new();
        let mut all_infos: Vec<ExtCandidateInfo> = Vec::new();
        let mut selected_verified: BTreeMap<String, VerifiedExtCandidate> = BTreeMap::new();
        let mut total_candidates_scanned = 0usize;

        for &dir in class.search_dirs() {
            match verify_dir_no_symlinks(vfs, dir).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    return Err(abi::Error::because(
                        e,
                        format!("search directory {dir} traverses a symlink"),
                    ));
                }
            }
            let entries = match vfs.readdir(1, StartAnchor::Root, dir).await {
                Ok(e) => e,
                Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
                Err(e) => return Err(abi::Error::because(e, format!("readdir {dir}: {e:?}"))),
            };
            let mut dir_names: Vec<String> = entries
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n != "." && n != ".." && !n.starts_with('.'))
                .collect();
            dir_names.sort();
            dir_names.truncate(MAX_EXT_DIR_ENTRIES);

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
                        subs.truncate(MAX_EXT_DIR_ENTRIES);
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

            for (ext_name, raw_candidates) in groups {
                if shadowed_names.contains(&ext_name) {
                    continue;
                }

                let name_allowed = !disable_all
                    && !excluded.contains(&ext_name)
                    && (!restrict_to_includes || explicit_includes.contains(&ext_name));
                let pinned_ver = pinned_versions.get(&ext_name).cloned();

                let mut verified_for_name: Vec<VerifiedExtCandidate> = Vec::new();
                for (raw_path, file_ver) in raw_candidates {
                    if total_candidates_scanned >= MAX_EXT_CANDIDATES {
                        break;
                    }
                    total_candidates_scanned += 1;
                    let is_merged = active_paths.contains(raw_path.as_str());
                    let base_stem = raw_path.strip_suffix(".raw").unwrap_or(&raw_path);
                    let manifest_path = format!("{base_stem}.manifest.json");
                    let sig_path = format!("{base_stem}.sig.json");
                    let del_path = format!("{base_stem}.delegation.json");

                    let verify_res: Result<VerifiedExtCandidate, String> = async {
                        // Stream `.raw` directly via pinned `O_RDONLY | O_NOFOLLOW` `FileRef`
                        // (zero 64 MiB heap copy, and close kfd immediately after cloning `FileRef`, `H7`).
                        let raw_fd = vfs
                            .openat(
                                1,
                                StartAnchor::Root,
                                &raw_path,
                                abi::O_RDONLY | abi::O_NOFOLLOW,
                                0,
                            )
                            .await
                            .map_err(|e| format!("open {raw_path}: {e:?}"))?;
                        let raw_file_res: Result<FileRef, String> = async {
                            let st = vfs
                                .fstat(1, raw_fd)
                                .await
                                .map_err(|e| format!("fstat {raw_path}: {e:?}"))?;
                            if !st.is_file() {
                                return Err(format!("{raw_path} is not a regular file"));
                            }
                            if st.size > MAX_RAW_EXT_BYTES as u64 {
                                return Err(format!(
                                    "{raw_path} exceeds {MAX_RAW_EXT_BYTES} byte limit"
                                ));
                            }
                            vfs.get_file(1, raw_fd)
                                .map_err(|e| format!("pin {raw_path}: {e:?}"))
                        }
                        .await;
                        let _ = vfs.close(1, raw_fd).await;
                        let raw_file = raw_file_res?;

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

                        let reader = Rc::new(FileRefArchiveReader(raw_file));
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
                        Ok(cand) => verified_for_name.push(cand),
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

                // Only shadow lower-priority search directories once a verified candidate exists
                // in this directory, and select strictly by signed `manifest.version` (`M17`/`M19`).
                if !verified_for_name.is_empty() {
                    shadowed_names.insert(ext_name.clone());
                    verified_for_name.sort_by(|a, b| {
                        compare_vpick_version(&b.version, &a.version)
                            .then_with(|| b.info.path.cmp(&a.info.path))
                    });
                    let mut chosen: Option<VerifiedExtCandidate> = None;
                    for mut cand in verified_for_name {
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
                    if let Some(winner) = chosen {
                        selected_verified.insert(ext_name, winner);
                    }
                }
            }
        }

        // Enforce explicit `Include` and `PinVersion` selectors fail-closed on merge/refresh (`M19`).
        if enforce_required_selectors && !disable_all {
            for req_name in &explicit_includes {
                if excluded.contains(req_name) {
                    continue;
                }
                if let Some(pin_ver) = pinned_versions.get(req_name) {
                    let matched = selected_verified
                        .get(req_name)
                        .is_some_and(|c| c.version == *pin_ver);
                    if !matched {
                        return Err(abi::Error::because(
                            Errno::EACCES,
                            format!(
                                "pinned {class} '{req_name}@{pin_ver}' not found or failed verification"
                            ),
                        ));
                    }
                } else if !selected_verified.contains_key(req_name) {
                    return Err(abi::Error::because(
                        Errno::ENOENT,
                        format!(
                            "required {class} '{req_name}' not found or failed verification"
                        ),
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

    fn build_hierarchy_overlay(
        &self,
        hierarchy: &str,
        mut ext_lowers: Vec<OverlayLayer>,
        base_layer: OverlayLayer,
        volatile_upper: Option<OverlayUpper>,
    ) -> Result<(Rc<MountBacking>, MountFlags, u64), abi::Error> {
        ext_lowers.push(base_layer);
        let locked_base_paths = default_locked_base_paths_for_target(hierarchy);
        let is_etc = hierarchy == "/etc";
        if let Some(upper) = volatile_upper {
            let cfg = OverlayConfig {
                locked_base_paths,
                max_lowers: MAX_OVERLAY_LOWERS,
                allow_volatile_upper: true,
            };
            let ofs = OverlayFs::new_rw(ext_lowers, upper, cfg).map_err(abi::Error::from)?;
            let mflags = MountFlags {
                rdonly: false,
                nosuid: true,
                nodev: true,
                noexec: is_etc,
                ..MountFlags::default()
            };
            let locked = mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | if is_etc { mount_flags::MS_NOEXEC } else { 0 };
            let backing = Rc::new(
                MountBacking::new(Rc::new(ofs) as Rc<dyn Filesystem>, FsType::Overlay)
                    .with_ceilings(false, false),
            );
            Ok((backing, mflags, locked))
        } else {
            let cfg = OverlayConfig {
                locked_base_paths,
                max_lowers: MAX_OVERLAY_LOWERS,
                allow_volatile_upper: false,
            };
            let ofs = OverlayFs::new_ro(ext_lowers, cfg).map_err(abi::Error::from)?;
            // Mount ALL extension overlays (`/etc`, `/usr`, `/opt`) with `MS_NOSUID | MS_NODEV` (`H8`).
            let mflags = MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: is_etc,
                ..MountFlags::default()
            };
            let locked = mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | if is_etc { mount_flags::MS_NOEXEC } else { 0 };
            let backing = Rc::new(
                MountBacking::new(Rc::new(ofs) as Rc<dyn Filesystem>, FsType::Overlay)
                    .with_ceilings(true, false),
            );
            Ok((backing, mflags, locked))
        }
    }

    /// Atomically swap the `OverlayFs` mount on `hierarchy` (`/etc`, `/usr`, or `/opt`),
    /// preserving `/opt/private` via `MS_MOVE`, retaining the previous verified `MountBacking`
    /// for full rollback on mount OR `/opt/private` restore failure, and keeping open fds valid
    /// on detached `MountPin`s (`H21`).
    async fn atomic_swap_hierarchy_overlay(
        &mut self,
        vfs: &Vfs,
        hierarchy: &str,
        new_mount: Option<(Rc<MountBacking>, MountFlags, u64)>,
    ) -> Result<Option<TrackedOverlayMount>, abi::Error> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let old = self.overlay_mounts.get(hierarchy).cloned();

        // Preserve `/opt/private` carrier subtree across `/opt` overlay swap via `MS_MOVE` (`H21`).
        let mut moved_opt_private = false;
        if hierarchy == "/opt"
            && let (Ok(opt_st), Ok(priv_st)) = (
                vfs.statat(1, StartAnchor::Root, "/opt", false).await,
                vfs.statat(1, StartAnchor::Root, "/opt/private", false)
                    .await,
            )
            && priv_st.is_dir()
            && priv_st.dev != opt_st.dev
        {
            let _ = vfs.mkdirat(1, StartAnchor::Root, "/run", 0o755).await;
            match vfs.mkdirat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, 0o700).await {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(abi::Error::from(e)),
            }
            vfs.mount(
                1,
                "/opt/private",
                OPT_PRIVATE_HOLD_PATH,
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .map_err(abi::Error::from)?;
            moved_opt_private = true;
        }

        if let Some(ref prev) = old
            && let Err(e) = vfs
                .umount2_expected(1, hierarchy, MNT_DETACH, Some(prev.mount_id))
                .await
            && e != Errno::EINVAL
            && e != Errno::ENOENT
        {
            if moved_opt_private {
                let _ = vfs
                    .mount(
                        1,
                        OPT_PRIVATE_HOLD_PATH,
                        "/opt/private",
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await;
                let _ = vfs
                    .unlinkat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, true)
                    .await;
            }
            return Err(abi::Error::from(e));
        }

        let new_id_res: Result<Option<MountId>, abi::Error> = match new_mount {
            Some((backing, flags, locked_flags)) => {
                match vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(&backing),
                        None,
                        "overlay",
                        hierarchy,
                        flags,
                        locked_flags,
                        None,
                    )
                    .await
                {
                    Ok(new_id) => {
                        self.record_overlay_mount(hierarchy, new_id, backing, flags, locked_flags);
                        Ok(Some(new_id))
                    }
                    Err(e) => Err(abi::Error::from(e)),
                }
            }
            None => {
                self.overlay_mounts.remove(hierarchy);
                Ok(None)
            }
        };

        let mut final_res: Result<(), abi::Error> = match &new_id_res {
            Ok(_) => Ok(()),
            Err(e) => Err(e.clone()),
        };

        if final_res.is_ok() && moved_opt_private {
            if let Err(move_err) = vfs
                .mount(
                    1,
                    OPT_PRIVATE_HOLD_PATH,
                    "/opt/private",
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
            {
                // Roll back the new `/opt` overlay so `/opt/private` is NEVER buried or stranded!
                if let Ok(Some(new_id)) = new_id_res {
                    let _ = vfs
                        .umount2_expected(1, hierarchy, MNT_DETACH, Some(new_id))
                        .await;
                }
                self.overlay_mounts.remove(hierarchy);
                final_res = Err(abi::Error::because(
                    move_err,
                    "failed to restore /opt/private after /opt overlay swap",
                ));
            } else {
                let _ = vfs
                    .unlinkat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, true)
                    .await;
                moved_opt_private = false;
            }
        }

        if let Err(err) = final_res {
            if let Some(ref prev) = old
                && let Ok(rb_id) = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(&prev.backing),
                        None,
                        "overlay",
                        hierarchy,
                        prev.flags,
                        prev.locked_flags,
                        None,
                    )
                    .await
            {
                self.record_overlay_mount(
                    hierarchy,
                    rb_id,
                    Rc::clone(&prev.backing),
                    prev.flags,
                    prev.locked_flags,
                );
            }
            if moved_opt_private {
                let _ = vfs
                    .mount(
                        1,
                        OPT_PRIVATE_HOLD_PATH,
                        "/opt/private",
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await;
                let _ = vfs
                    .unlinkat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, true)
                    .await;
            }
            return Err(err);
        }

        Ok(old)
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
        _is_refresh: bool,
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
                true,
            )
            .await?;

        let rejected: Vec<ExtCandidateInfo> =
            all.into_iter().filter(|c| !c.verified).collect();
        if selected.len() >= MAX_OVERLAY_LOWERS {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "extension stack exceeds MAX_OVERLAY_LOWERS",
            ));
        }

        // Fail closed in volatile mode if the volatile `/etc` upper directory is missing (`H20`).
        let volatile_etc_upper = if class == ExtensionClass::Confext && volatile_mode {
            Some(
                self.try_capture_volatile_etc_upper(vfs)
                    .await
                    .ok_or_else(|| {
                        abi::Error::because(
                            Errno::EROFS,
                            format!(
                                "volatile /etc upper directory missing under {VOLATILE_ETC_DIR}"
                            ),
                        )
                    })?,
            )
        } else {
            None
        };

        // Pre-build EVERY hierarchy overlay BEFORE mutating ANY live mount (`H21`).
        type PlannedMount = (Rc<MountBacking>, MountFlags, u64);
        let mut planned: Vec<(&'static str, Option<PlannedMount>)> = Vec::new();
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
                if hierarchy == "/etc" {
                    // Always maintain the locked `/etc` overlay (RO or volatile RW) even when zero
                    // confexts are active so Stage 1/2 protection & volatile edits stay intact!
                    let built = self.build_hierarchy_overlay(
                        hierarchy,
                        Vec::new(),
                        base_layer,
                        volatile_etc_upper.clone(),
                    )?;
                    planned.push((hierarchy, Some(built)));
                } else if hierarchy == "/opt" && self.overlay_mounts.contains_key("/opt") {
                    let built =
                        self.build_hierarchy_overlay(hierarchy, Vec::new(), base_layer, None)?;
                    planned.push((hierarchy, Some(built)));
                } else if self.overlay_mounts.contains_key(hierarchy) {
                    planned.push((hierarchy, None));
                }
                continue;
            }
            let upper = if hierarchy == "/etc" {
                volatile_etc_upper.clone()
            } else {
                None
            };
            let built = self.build_hierarchy_overlay(hierarchy, lowers, base_layer, upper)?;
            planned.push((hierarchy, Some(built)));
        }

        // Apply swaps atomically; if any later hierarchy fails, roll back earlier swapped
        // hierarchies back to their retained prior verified `MountBacking`s (`H21`).
        let mut swapped: Vec<(&'static str, Option<TrackedOverlayMount>)> = Vec::new();
        for (hierarchy, new_mount) in planned {
            match self
                .atomic_swap_hierarchy_overlay(vfs, hierarchy, new_mount)
                .await
            {
                Ok(prev) => swapped.push((hierarchy, prev)),
                Err(err) => {
                    for (rb_h, rb_prev) in swapped.into_iter().rev() {
                        let rb_spec =
                            rb_prev.map(|p| (p.backing, p.flags, p.locked_flags));
                        let _ = self
                            .atomic_swap_hierarchy_overlay(vfs, rb_h, rb_spec)
                            .await;
                    }
                    return Err(err);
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
                self.sysext_merged = !active_infos.is_empty();
                self.active_sysext = active_infos.clone();
            }
            ExtensionClass::Confext => {
                self.confext_merged = !active_infos.is_empty();
                self.active_confext = active_infos.clone();
            }
        }
        Ok((active_infos, rejected, reload_manager_requested))
    }

    async fn unmerge_class(
        &mut self,
        vfs: &Vfs,
        class: ExtensionClass,
        volatile_mode: bool,
    ) -> Result<(Vec<String>, bool), abi::Error> {
        let volatile_etc_upper = if class == ExtensionClass::Confext && volatile_mode {
            Some(
                self.try_capture_volatile_etc_upper(vfs)
                    .await
                    .ok_or_else(|| {
                        abi::Error::because(
                            Errno::EROFS,
                            format!(
                                "volatile /etc upper directory missing under {VOLATILE_ETC_DIR}"
                            ),
                        )
                    })?,
            )
        } else {
            None
        };

        type PlannedMount = (Rc<MountBacking>, MountFlags, u64);
        let mut planned: Vec<(&'static str, Option<PlannedMount>)> = Vec::new();
        for &hierarchy in class.hierarchies() {
            if !self.overlay_mounts.contains_key(hierarchy) {
                continue;
            }
            if hierarchy == "/etc"
                && let Some(base_etc) = self.base_etc.clone()
            {
                let built = self.build_hierarchy_overlay(
                    "/etc",
                    Vec::new(),
                    base_etc,
                    volatile_etc_upper.clone(),
                )?;
                planned.push(("/etc", Some(built)));
            } else if hierarchy == "/opt"
                && let Some(base_opt) = self.base_opt.clone()
            {
                let built = self.build_hierarchy_overlay("/opt", Vec::new(), base_opt, None)?;
                planned.push(("/opt", Some(built)));
            } else {
                planned.push((hierarchy, None));
            }
        }

        let mut swapped: Vec<(&'static str, Option<TrackedOverlayMount>)> = Vec::new();
        for (hierarchy, new_mount) in planned {
            match self
                .atomic_swap_hierarchy_overlay(vfs, hierarchy, new_mount)
                .await
            {
                Ok(prev) => swapped.push((hierarchy, prev)),
                Err(err) => {
                    for (rb_h, rb_prev) in swapped.into_iter().rev() {
                        let rb_spec = rb_prev.map(|p| (p.backing, p.flags, p.locked_flags));
                        let _ = self
                            .atomic_swap_hierarchy_overlay(vfs, rb_h, rb_spec)
                            .await;
                    }
                    return Err(err);
                }
            }
        }

        let active = match class {
            ExtensionClass::Sysext => {
                self.sysext_merged = false;
                std::mem::take(&mut self.active_sysext)
            }
            ExtensionClass::Confext => {
                self.confext_merged = false;
                std::mem::take(&mut self.active_confext)
            }
        };
        let reload = active.iter().any(|a| a.reload_manager);
        let names = active.into_iter().map(|a| a.name).collect();
        Ok((names, reload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::memfs::MemFs;

    fn test_host_os() -> OsRelease {
        OsRelease::parse(UNIFIED_HOST_OS_RELEASE).expect("unified host os-release")
    }

    async fn build_base_sysext_memfs(name: &str) -> (Rc<MemFs>, Handle) {
        let fs = Rc::new(MemFs::new(
            FsId(format!("mem:ext-audit-{name}")),
            901,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let mut cred = Cred::root();
        cred.umask = 0;
        let usr = fs.mkdir(&cred, &fs.root(), "usr", 0o755).await.unwrap().handle;
        let lib = fs.mkdir(&cred, &usr, "lib", 0o755).await.unwrap().handle;
        let erd = fs
            .mkdir(&cred, &lib, "extension-release.d", 0o755)
            .await
            .unwrap()
            .handle;
        let mut wo = vfs::OpenOptions::new();
        wo.write(true).create_new(true);
        let (_, oh) = fs
            .create(&cred, &erd, &format!("extension-release.{name}"), 0o644, &wo)
            .await
            .unwrap();
        let rel = b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n";
        fs.write_at(&oh, rel, abi::fs::WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&oh).await.unwrap();
        let bin = fs.mkdir(&cred, &usr, "bin", 0o755).await.unwrap().handle;
        (fs, bin)
    }

    #[test]
    fn h7_empty_v4_trust_has_no_embedded_keys() {
        let trust = empty_v4_trust();
        assert!(trust.root_mldsa_keys.is_empty());
        assert!(trust.root_slh_keys.is_empty());
        assert!(trust.release_keys.is_empty());
        assert!(trust.delegations.is_empty());
        assert!(trust.homed_keys.is_empty());
    }

    #[test]
    fn h8_audit_extension_archive_rejects_suid_sgid_specials_and_bad_symlinks() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let host_os = test_host_os();
            let mut cred = Cred::root();
            cred.umask = 0;
            let mut wo = vfs::OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. Clean sysext with regular 0755 binary + OverlayFS 0:0 whiteout passes.
            let (clean, bin) = build_base_sysext_memfs("demo").await;
            let (_, oh) = clean.create(&cred, &bin, "tool", 0o755, &wo).await.unwrap();
            clean
                .write_at(&oh, b"ok", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            clean.release(&oh).await.unwrap();
            clean
                .mknod(&cred, &bin, "removed-tool", abi::S_IFCHR as u16, "0:0")
                .await
                .unwrap();
            let (rel, hierarchies) = audit_extension_archive(
                clean.as_ref(),
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect("clean sysext with 0:0 whiteout must pass");
            assert_eq!(rel.id, "os");
            assert_eq!(hierarchies, vec!["/usr".to_string()]);

            // 2. Setuid 04755 MUST be rejected.
            let (suid, bin) = build_base_sysext_memfs("demo").await;
            let (_, oh) = suid.create(&cred, &bin, "suid-bin", 0o4755, &wo).await.unwrap();
            suid.release(&oh).await.unwrap();
            let err = audit_extension_archive(
                suid.as_ref(),
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("setuid binary must be rejected");
            assert!(err.contains("setuid/setgid"), "err={err}");

            // 3. Setgid 02755 MUST be rejected.
            let (sgid, bin) = build_base_sysext_memfs("demo").await;
            let (_, oh) = sgid.create(&cred, &bin, "sgid-bin", 0o2755, &wo).await.unwrap();
            sgid.release(&oh).await.unwrap();
            let err = audit_extension_archive(
                sgid.as_ref(),
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("setgid binary must be rejected");
            assert!(err.contains("setuid/setgid"), "err={err}");

            // 4. Non-0:0 char device MUST be rejected.
            let (chr, bin) = build_base_sysext_memfs("demo").await;
            chr.mknod(&cred, &bin, "null", (abi::S_IFCHR as u16) | 0o666, "1:3")
                .await
                .unwrap();
            let err = audit_extension_archive(
                chr.as_ref(),
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("non-0:0 char device must be rejected");
            assert!(
                err.contains("character device") || err.contains("whiteout") || err.contains("special"),
                "err={err}"
            );

            // 5. FIFO MUST be rejected (MemFs masks S_IFMT in mknod, so wrap with a minimal
            //    Filesystem delegator exposing `FileType::Fifo` on `"pipe"`).
            struct FifoOverlayFs {
                inner: Rc<MemFs>,
                fifo_ino: u64,
            }
            impl Filesystem for FifoOverlayFs {
                fn id(&self) -> &FsId {
                    self.inner.id()
                }
                fn capabilities(&self) -> abi::contract::FsCapabilities {
                    self.inner.capabilities()
                }
                fn root(&self) -> Handle {
                    self.inner.root()
                }
                fn lookup<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, vfs::Entry> {
                    let inner = Rc::clone(&self.inner);
                    let fifo_ino = self.fifo_ino;
                    Box::pin(async move {
                        let mut e = inner.lookup(cred, dir, name).await?;
                        if e.handle.node.ino == fifo_ino {
                            e.metadata.file_type = FileType::Fifo;
                        }
                        Ok(e)
                    })
                }
                fn walk<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    names: &'a [String],
                ) -> vfs::BoxFuture<'a, vfs::Walked> {
                    self.inner.walk(cred, dir, names)
                }
                fn parent<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                ) -> vfs::BoxFuture<'a, Option<(vfs::Entry, String)>> {
                    self.inner.parent(cred, dir)
                }
                fn metadata<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                ) -> vfs::BoxFuture<'a, vfs::Metadata> {
                    let inner = Rc::clone(&self.inner);
                    let fifo_ino = self.fifo_ino;
                    Box::pin(async move {
                        let mut m = inner.metadata(cred, h).await?;
                        if h.node.ino == fifo_ino {
                            m.file_type = FileType::Fifo;
                        }
                        Ok(m)
                    })
                }
                fn setattr<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                    attr: &'a vfs::SetAttr,
                ) -> vfs::BoxFuture<'a, vfs::Metadata> {
                    self.inner.setattr(cred, h, attr)
                }
                fn read_dir<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                ) -> vfs::BoxFuture<'a, Vec<vfs::DirEntry>> {
                    self.inner.read_dir(cred, dir)
                }
                fn read_link<'a>(
                    &'a self,
                    cred: &'a Cred,
                    link: &'a Handle,
                ) -> vfs::BoxFuture<'a, String> {
                    self.inner.read_link(cred, link)
                }
                fn create<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                    mode: u16,
                    opts: &'a vfs::OpenOptions,
                ) -> vfs::BoxFuture<'a, (vfs::Entry, vfs::OpenRef)> {
                    self.inner.create(cred, dir, name, mode, opts)
                }
                fn mkdir<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                    mode: u16,
                ) -> vfs::BoxFuture<'a, vfs::Entry> {
                    self.inner.mkdir(cred, dir, name, mode)
                }
                fn mknod<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                    mode: u16,
                    rdev: &'a str,
                ) -> vfs::BoxFuture<'a, vfs::Entry> {
                    self.inner.mknod(cred, dir, name, mode, rdev)
                }
                fn symlink<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                    target: &'a str,
                ) -> vfs::BoxFuture<'a, vfs::Entry> {
                    self.inner.symlink(cred, dir, name, target)
                }
                fn link<'a>(
                    &'a self,
                    cred: &'a Cred,
                    target: &'a Handle,
                    dir: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, vfs::Entry> {
                    self.inner.link(cred, target, dir, name)
                }
                fn unlink<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.unlink(cred, dir, name)
                }
                fn rmdir<'a>(
                    &'a self,
                    cred: &'a Cred,
                    dir: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.rmdir(cred, dir, name)
                }
                fn rename<'a>(
                    &'a self,
                    cred: &'a Cred,
                    from_dir: &'a Handle,
                    from: &'a str,
                    to_dir: &'a Handle,
                    to: &'a str,
                    flags: vfs::RenameFlags,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.rename(cred, from_dir, from, to_dir, to, flags)
                }
                fn getxattr<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, Vec<u8>> {
                    self.inner.getxattr(cred, h, name)
                }
                fn setxattr<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                    name: &'a str,
                    val: &'a [u8],
                    flags: vfs::XattrFlags,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.setxattr(cred, h, name, val, flags)
                }
                fn listxattr<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                ) -> vfs::BoxFuture<'a, Vec<String>> {
                    self.inner.listxattr(cred, h)
                }
                fn removexattr<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                    name: &'a str,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.removexattr(cred, h, name)
                }
                fn statfs<'a>(&'a self, cred: &'a Cred) -> vfs::BoxFuture<'a, vfs::StatFs> {
                    self.inner.statfs(cred)
                }
                fn open<'a>(
                    &'a self,
                    cred: &'a Cred,
                    h: &'a Handle,
                    opts: &'a vfs::OpenOptions,
                ) -> vfs::BoxFuture<'a, vfs::OpenRef> {
                    self.inner.open(cred, h, opts)
                }
                fn open_metadata<'a>(&'a self, oh: &'a vfs::OpenRef) -> vfs::BoxFuture<'a, vfs::Metadata> {
                    self.inner.open_metadata(oh)
                }
                fn read_at<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    buf: &'a mut [u8],
                    off: u64,
                ) -> vfs::BoxFuture<'a, usize> {
                    self.inner.read_at(oh, buf, off)
                }
                fn write_at<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    data: &'a [u8],
                    at: vfs::WriteAt,
                ) -> vfs::BoxFuture<'a, vfs::Written> {
                    self.inner.write_at(oh, data, at)
                }
                fn set_len<'a>(&'a self, oh: &'a vfs::OpenRef, len: u64) -> vfs::BoxFuture<'a, ()> {
                    self.inner.set_len(oh, len)
                }
                fn sync_all<'a>(&'a self, oh: &'a vfs::OpenRef) -> vfs::BoxFuture<'a, ()> {
                    self.inner.sync_all(oh)
                }
                fn release<'a>(&'a self, oh: &'a vfs::OpenRef) -> vfs::BoxFuture<'a, ()> {
                    self.inner.release(oh)
                }
                fn lock<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    fam: vfs::LockFamily,
                    kind: vfs::LockKind,
                    range: vfs::LockRange,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.lock(oh, fam, kind, range)
                }
                fn try_lock<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    fam: vfs::LockFamily,
                    kind: vfs::LockKind,
                    range: vfs::LockRange,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.try_lock(oh, fam, kind, range)
                }
                fn unlock<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    fam: vfs::LockFamily,
                    range: vfs::LockRange,
                ) -> vfs::BoxFuture<'a, ()> {
                    self.inner.unlock(oh, fam, range)
                }
                fn test_lock<'a>(
                    &'a self,
                    oh: &'a vfs::OpenRef,
                    kind: vfs::LockKind,
                    range: vfs::LockRange,
                ) -> vfs::BoxFuture<'a, Option<vfs::Conflict>> {
                    self.inner.test_lock(oh, kind, range)
                }
            }
            let (fifo, bin) = build_base_sysext_memfs("demo").await;
            let (pipe_ent, pipe_oh) = fifo.create(&cred, &bin, "pipe", 0o644, &wo).await.unwrap();
            fifo.release(&pipe_oh).await.unwrap();
            let fifo_fs = FifoOverlayFs {
                inner: fifo,
                fifo_ino: pipe_ent.handle.node.ino,
            };
            let err = audit_extension_archive(
                &fifo_fs,
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("FIFO must be rejected");
            assert!(err.contains("special"), "err={err}");

            // 6. Unix socket MUST be rejected.
            let (sock, bin) = build_base_sysext_memfs("demo").await;
            sock.mksock(&cred, &bin, "ctl.sock", 0o755).await.unwrap();
            let err = audit_extension_archive(
                sock.as_ref(),
                ExtensionClass::Sysext,
                "demo",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("socket must be rejected");
            assert!(err.contains("special"), "err={err}");

            // 7. Symlinks resolving to `/` or protected ancestors (`/etc/os`, `/etc/os-release`) MUST fail.
            for bad_target in ["/", "../..", "/etc/os", "/etc/os-release", "/etc/os/homed-keys"] {
                let (sym, bin) = build_base_sysext_memfs("demo").await;
                sym.symlink(&cred, &bin, "escape", bad_target).await.unwrap();
                let err = audit_extension_archive(
                    sym.as_ref(),
                    ExtensionClass::Sysext,
                    "demo",
                    &host_os,
                    ExtensionScope::System,
                )
                .await
                .unwrap_err();
                assert!(
                    err.contains("forbidden symlink")
                        || err.contains("forbidden")
                        || err.contains("targets root or protected"),
                    "bad_target={bad_target} err={err}"
                );
            }

            // 8. Forbidden top-level directory (`/var`) in sysext MUST fail.
            let (bad_top, _) = build_base_sysext_memfs("demo").await;
            bad_top
                .mkdir(&cred, &bad_top.root(), "var", 0o755)
                .await
                .unwrap();
            assert!(
                audit_extension_archive(
                    bad_top.as_ref(),
                    ExtensionClass::Sysext,
                    "demo",
                    &host_os,
                    ExtensionScope::System,
                )
                .await
                .is_err()
            );
        }));
    }

    #[test]
    fn ext_ioctl_arg_and_selector_validation() {
        assert_eq!(decode_ext_ioctl_arg_bytes(&Value::Null).unwrap(), b"{}");
        assert_eq!(
            decode_ext_ioctl_arg_bytes(&Value::String("{\"class\":\"sysext\"}".into())).unwrap(),
            b"{\"class\":\"sysext\"}"
        );
        assert!(parse_selector_list(&["none".into(), "demo".into()]).is_err());
        assert!(parse_selector_list(&["demo@1.0".into(), "demo@2.0".into()]).is_err());
        assert!(parse_selector_list(&["demo@1.0".into(), "demo@1.0".into()]).is_ok());
    }
}
