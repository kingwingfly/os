//! Native `/dev/ext-ctl` (`0x5457_0401..=0x5457_0406`) extension manager, `vpick` DDI scanner,
//! dual-signature (`ML-DSA-87 + SLH-DSA-SHA2-256s`) verifier, Stage 1 RO `/.extra/` stager, and
//! atomic `OverlayFs` mount/refresh controller (Phase 4 #135).

use abi::Errno;
use abi::boot::{
    ExtSelector, ExtraSidecarEntry, LockedBootPolicy, compare_vpick_version, valid_ext_selector_slug,
};
use abi::contract::fs_magic;
use abi::contract::mount_flags;
use abi::ext_ctl::{
    ActiveExtInfo, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH, EXT_IOC_STAGE2_AUTO_MERGE,
    EXT_IOC_STATUS, EXT_IOC_UNMERGE, ExtCandidateInfo, ExtListReq, ExtListResp, ExtMergeReq,
    ExtMergeResp, ExtRefreshReq, ExtRefreshResp, ExtStage2AutoMergeReq, ExtStage2AutoMergeResp,
    ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp, ExtensionClass, ExtensionRelease,
    ExtensionScope, OsRelease, parse_vpick_filename,
};
use abi::fs::{Access, FileType, FsId, Handle, OpenOptions, SetAttr, WriteAt};
use os_cowfs::{
    CowFsConfig, FileRefArchiveReader, SliceArchiveReader, open_archive_cowfs,
};
use os_image::{DdiKind, PublisherPin, Trust, is_forbidden_extension_entry};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
/// Safety depth ceiling for pure immutable base subtrees during composed symlink audits (`R4-M21`).
const MAX_BASE_TREE_DEPTH: usize = 256;
/// Safety entry ceiling for pure immutable base subtrees during composed symlink audits (`R4-M21`).
const MAX_BASE_TREE_ENTRIES: usize = 1_048_576;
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

/// Returns `true` when `request` is one of the six `/dev/ext-ctl` ioctl numbers.
pub fn is_ext_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        EXT_IOC_STATUS
            | EXT_IOC_LIST
            | EXT_IOC_MERGE
            | EXT_IOC_UNMERGE
            | EXT_IOC_REFRESH
            | EXT_IOC_STAGE2_AUTO_MERGE
    )
}

/// Boot-captured state of ESP `/boot/publisher-pins.json` (`R2-H3`), locked at Stage 0/1 so
/// post-boot tampering or creation on a writable ESP can NEVER alter trusted publishers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootEspPublisherPinsState {
    /// `/boot/publisher-pins.json` was absent at Stage 0/1; post-boot creation MUST fail closed.
    Absent,
    /// `/boot/publisher-pins.json` was present at Stage 0/1 with these exact verified bytes & digest.
    Present { bytes: Vec<u8>, sha384: String },
}

/// Constant-time byte-slice equality helper for digest verification.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Capture and validate `/boot/publisher-pins.json` directly from an ESP [`Filesystem`] at
/// Stage 0/1 boot (`R2-H3`).
pub async fn capture_esp_publisher_pins_from_fs(
    esp: &dyn Filesystem,
) -> Result<BootEspPublisherPinsState, String> {
    match read_fs_file_bounded(
        esp,
        &esp.root(),
        &["publisher-pins.json"],
        MAX_PUBLISHER_PINS_BYTES,
    )
    .await
    {
        Ok(bytes) => {
            PublisherPin::parse_list(&bytes)
                .map_err(|e| format!("invalid /boot/publisher-pins.json: {e}"))?;
            let sha384 = os_image::digest(&bytes);
            Ok(BootEspPublisherPinsState::Present { bytes, sha384 })
        }
        Err(Errno::ENOENT) => Ok(BootEspPublisherPinsState::Absent),
        Err(e) => Err(format!("read /boot/publisher-pins.json: {e:?}")),
    }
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
    /// Boot-locked snapshot of `/boot/publisher-pins.json` (`R2-H3`).
    pub boot_esp_publisher_pins: Option<BootEspPublisherPinsState>,
    pub host_os_release: Option<OsRelease>,
    pub active_sysext: Vec<ActiveExtInfo>,
    pub active_confext: Vec<ActiveExtInfo>,
    pub active_sysext_fs_ids: Vec<FsId>,
    pub active_confext_fs_ids: Vec<FsId>,
    pub sysext_merged: bool,
    pub confext_merged: bool,
    /// Set `true` ONLY after Stage 2 `EXT_IOC_STAGE2_AUTO_MERGE` completes cleanly (`R2-B3`).
    pub stage2_auto_merge_done: bool,
    /// Mandatory `os.confext=` extensions that were verified and applied strictly as
    /// `ExtensionScope::Initrd`-only confexts during Stage 1 (`name -> verified_version`, `R3-H5`).
    pub stage1_satisfied_initrd_confexts: BTreeMap<String, String>,
    pub overlay_mounts: BTreeMap<String, TrackedOverlayMount>,
    pub early_confext_mount_ids: Vec<(String, MountId)>,
    #[cfg(test)]
    pub(crate) fail_opt_private_restore_detach: Option<Errno>,
}

#[derive(Debug)]
struct SwapFailure {
    err: abi::Error,
    rollback_errors: Vec<String>,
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
    let creds_dir = mem
        .mkdir(&rcred, &mem.root(), "credentials", 0o700)
        .await
        .map_err(|e| format!("mkdir /.extra/credentials: {e:?}"))?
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
    let mut staged_cred_files: BTreeSet<String> = BTreeSet::new();

    for (name, (_entry, bytes)) in &by_name {
        let (target_dir, dest_name, file_mode, seen_set) =
            if let Some(stem) = name.strip_suffix(".confext.raw") {
                (
                    &confext_dir,
                    format!("{stem}.raw"),
                    0o444u16,
                    Some(&mut staged_confext_files),
                )
            } else if let Some(stem) = name.strip_suffix(".sysext.raw") {
                (
                    &sysext_dir,
                    format!("{stem}.raw"),
                    0o444u16,
                    Some(&mut staged_sysext_files),
                )
            } else if let Some((stem, suffix)) = strip_ext_triad_suffix(name, ".confext") {
                (
                    &confext_dir,
                    format!("{stem}{suffix}"),
                    0o444u16,
                    Some(&mut staged_confext_files),
                )
            } else if let Some((stem, suffix)) = strip_ext_triad_suffix(name, ".sysext") {
                (
                    &sysext_dir,
                    format!("{stem}{suffix}"),
                    0o444u16,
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
                        0o444u16,
                        Some(&mut staged_confext_files),
                    )
                } else if in_sysext {
                    (
                        &sysext_dir,
                        format!("{stem}{suffix}"),
                        0o444u16,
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
                    (extra_misc_dir.as_ref().unwrap(), name.clone(), 0o444u16, None)
                }
            } else if let Some(stem) = name
                .strip_suffix(".cred")
                .or_else(|| name.strip_suffix(".creds"))
            {
                if stem.is_empty() {
                    return Err(format!("invalid empty credential sidecar stem '{name}'"));
                }
                (
                    &creds_dir,
                    name.clone(),
                    0o400u16,
                    Some(&mut staged_cred_files),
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
                (extra_misc_dir.as_ref().unwrap(), name.clone(), 0o444u16, None)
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
            .create(&rcred, target_dir, &dest_name, file_mode, &opts)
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
                    mode: Some(file_mode),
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
    let mut seen_positive_names: BTreeSet<String> = BTreeSet::new();
    let mut seen_excluded_names: BTreeSet<String> = BTreeSet::new();
    for raw in raw_selectors {
        let sel = ExtSelector::parse(raw).map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        match &sel {
            ExtSelector::None => has_none = true,
            ExtSelector::Include(name) => {
                has_positive = true;
                seen_positive_names.insert(name.clone());
            }
            ExtSelector::PinVersion { name, version } => {
                has_positive = true;
                seen_positive_names.insert(name.clone());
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
            ExtSelector::Exclude(name) => {
                seen_excluded_names.insert(name.clone());
            }
        }
        parsed.push(sel);
    }
    if has_none && has_positive {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "selector 'none' cannot be combined with explicit include/pin selectors",
        ));
    }
    // `R2-M23`: Reject conflicting include/pin + exclude selectors for the same extension name!
    for name in &seen_positive_names {
        if seen_excluded_names.contains(name) {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!("conflicting include/pin and exclude selectors for '{name}'"),
            ));
        }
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
/// full symlink chain (`os_image::audit_extension_tree_symlinks`, `R2-H14`), whiteout
/// (`CharDevice("0:0")` / `.wh.*`), directory cycle, and opaque dir marker
/// (`trusted.overlay.opaque`) in an extension archive tree, and parse `extension-release.<NAME>`.
async fn audit_extension_archive_tree_and_release(
    archive_fs: &dyn Filesystem,
    class: ExtensionClass,
    name: &str,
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
    let mut symlinks: Vec<(String, String)> = Vec::new();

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
                symlinks.push((child_path.clone(), target.clone()));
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

    // `R2-H14`: Audit the full symlink map across multi-hop chains so intermediate symlinks can
    // never escape the extension root or redirect onto protected paths (`/etc/os/homed-keys`, etc.).
    os_image::audit_extension_tree_symlinks(
        ddi_kind,
        symlinks.iter().map(|(p, t)| (p.as_str(), t.as_str())),
    )
    .map_err(|e| e.to_string())?;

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
    Ok((ext_rel, present_hierarchies.into_iter().collect()))
}

/// Audit every path, mode (`0o6000` setuid/setgid rejected), special device/FIFO/socket,
/// symlink chain (`R2-H14`), whiteout (`CharDevice("0:0")` / `.wh.*`), directory cycle, and
/// opaque dir marker (`trusted.overlay.opaque`) in an extension archive tree against
/// [`os_image::is_forbidden_extension_entry`], and verify `extension-release.<NAME>` against the
/// immutable host [`OsRelease`] (`H8`).
pub async fn audit_extension_archive(
    archive_fs: &dyn Filesystem,
    class: ExtensionClass,
    name: &str,
    host_os: &OsRelease,
    scope: ExtensionScope,
) -> Result<(ExtensionRelease, Vec<String>), String> {
    let (ext_rel, hierarchies) =
        audit_extension_archive_tree_and_release(archive_fs, class, name).await?;
    ext_rel.matches_host(host_os, class, scope)?;
    Ok((ext_rel, hierarchies))
}

/// Returns `true` when `norm_target` is `/var` or a Stage 2 extension discovery subtree under
/// `/var` (including `.v` version directory descendants under `/var/lib/extensions/` and
/// `/var/lib/confexts/`) whose mount must complete before `EXT_IOC_STAGE2_AUTO_MERGE` runs
/// (`R3-H4` / `R4-M20`).
fn is_var_extension_mount_target(norm_target: &str) -> bool {
    matches!(
        norm_target,
        "/var" | "/var/lib" | "/var/lib/extensions" | "/var/lib/confexts"
    ) || norm_target.starts_with("/var/lib/extensions/")
        || norm_target.starts_with("/var/lib/confexts/")
}

/// Inspect `/etc/fstab` against the live system mount namespace (`/proc/1/mountinfo` equivalent)
/// and return any active (non-`noauto`, non-swap/ignore) `/var` (or `/var/lib{,/extensions,/confexts}`)
/// fstab mount targets that are NOT yet mounted (`(target, is_netdev)`, `R3-H4`).
async fn pending_var_fstab_mounts(vfs: &Vfs) -> Result<Vec<(String, bool)>, abi::Error> {
    let fstab_raw = match crate::accounts::read_vfs_file_as_root(vfs, abi::boot::FSTAB_PATH).await {
        Ok(b) => b,
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(abi::Error::from(e)),
    };
    let fstab_text = std::str::from_utf8(&fstab_raw)
        .map_err(|_| abi::Error::because(Errno::EINVAL, "/etc/fstab is not valid UTF-8"))?;
    let sys_ns = vfs.system_namespace();
    let root_anchor = sys_ns.borrow().root_anchor();
    let mountinfo = vfs::format_mountinfo(&Cred::root(), &sys_ns, &root_anchor, true).await;
    let mut mounted: BTreeSet<String> = BTreeSet::new();
    for line in mountinfo.lines() {
        let pre = line.split_once(" - ").map_or(line, |(p, _)| p);
        let cols: Vec<&str> = pre.split_whitespace().collect();
        if cols.len() >= 5 {
            let target = abi::mount_ctl::unescape_mountinfo(cols[4]);
            if let Some(norm) = crate::kernel_actor::normalize_fstab_mount_path(&target) {
                mounted.insert(norm);
            }
        }
    }
    let mut pending: Vec<(String, bool)> = Vec::new();
    for entry in abi::boot::parse_fstab(fstab_text) {
        if entry.is_swap_or_ignore() {
            continue;
        }
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        let Some(norm) = crate::kernel_actor::normalize_fstab_mount_path(&entry.file) else {
            continue;
        };
        if is_var_extension_mount_target(&norm) && !mounted.contains(&norm) {
            pending.push((norm, opts.netdev));
        }
    }
    Ok(pending)
}

fn path_in_ddi_extension_roots(path: &str, ddi_kind: DdiKind) -> bool {
    match ddi_kind {
        DdiKind::Sysext => {
            path == "/usr"
                || path.starts_with("/usr/")
                || path == "/opt"
                || path.starts_with("/opt/")
        }
        DdiKind::Confext => path == "/etc" || path.starts_with("/etc/"),
        _ => false,
    }
}

fn parent_path_str(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ComposedLayerKind {
    VolatileUpper,
    Extension,
    Base,
}

impl ComposedLayerKind {
    fn is_ext_or_volatile(self) -> bool {
        matches!(self, Self::VolatileUpper | Self::Extension)
    }
}

type ComposedDirLayer = (Rc<dyn Filesystem>, Handle, ComposedLayerKind);

/// Walk a stack of overlay layers rooted at `hierarchy` (highest precedence first), respecting
/// opaque directories, whiteouts, directory-vs-non-directory shadowing, and `(FsId, ino)` cycle
/// tracking (`R4-H9`), appending every visible symlink into `composed_symlinks`.
async fn collect_composed_hierarchy_symlinks(
    hierarchy: &str,
    root_layers: Vec<ComposedDirLayer>,
    max_ext_entries: usize,
    ext_visited: &mut usize,
    base_visited: &mut usize,
    seen_dirs: &mut BTreeSet<(FsId, u64)>,
    composed_symlinks: &mut BTreeMap<String, (String, ComposedLayerKind)>,
) -> Result<(), abi::Error> {
    if root_layers.is_empty() {
        return Ok(());
    }
    let cred = Cred::root();
    let mut stack: Vec<(String, Vec<ComposedDirLayer>, usize)> =
        vec![(hierarchy.to_string(), root_layers, 0)];

    while let Some((dir_path, active_layers, depth)) = stack.pop() {
        let has_ext_or_vol = active_layers
            .iter()
            .any(|(_, _, kind)| kind.is_ext_or_volatile());
        if has_ext_or_vol {
            if depth > MAX_EXT_TREE_DEPTH {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "composed extension directory depth exceeds safety cap",
                ));
            }
        } else if depth > MAX_BASE_TREE_DEPTH {
            return Err(abi::Error::because(
                Errno::EACCES,
                "composed base directory depth exceeds safety cap",
            ));
        }

        struct EffectiveDirLayer {
            fs: Rc<dyn Filesystem>,
            handle: Handle,
            kind: ComposedLayerKind,
            entries: BTreeSet<String>,
            whiteouts: BTreeSet<String>,
        }
        let mut effective: Vec<EffectiveDirLayer> = Vec::new();
        let mut child_names: BTreeSet<String> = BTreeSet::new();

        for (fs, dir_h, kind) in active_layers {
            // `R4-H9`: Key `seen_dirs` by `(fs.id(), ino)` so separate base volumes (`/usr` DPS
            // volume vs `/opt` root volume) with colliding inode numbers NEVER skip each other!
            if !seen_dirs.insert((fs.id().clone(), dir_h.node.ino)) {
                continue;
            }
            let opaque_xattr = match fs.getxattr(&cred, &dir_h, OVERLAY_OPAQUE_XATTR).await {
                Ok(val) => val == b"y",
                Err(Errno::ENODATA | Errno::EOPNOTSUPP | Errno::ENOSYS) => false,
                Err(e) => {
                    return Err(abi::Error::because(
                        e,
                        format!("composed symlink audit getxattr {dir_path}: {e:?}"),
                    ));
                }
            };
            let raw_entries = fs.read_dir(&cred, &dir_h).await.map_err(|e| {
                abi::Error::because(
                    e,
                    format!("composed symlink audit readdir {dir_path}: {e:?}"),
                )
            })?;
            let mut entries = BTreeSet::new();
            let mut whiteouts = BTreeSet::new();
            let mut opaque_file = false;
            for de in raw_entries {
                if de.name == "." || de.name == ".." {
                    continue;
                }
                if de.name == ".wh..wh..opq" {
                    opaque_file = true;
                    continue;
                }
                if let Some(target_name) = de.name.strip_prefix(".wh.") {
                    if !target_name.is_empty() && !target_name.starts_with(".wh.") {
                        whiteouts.insert(target_name.to_string());
                    }
                    continue;
                }
                child_names.insert(de.name.clone());
                entries.insert(de.name);
            }
            effective.push(EffectiveDirLayer {
                fs,
                handle: dir_h,
                kind,
                entries,
                whiteouts,
            });
            if opaque_xattr || opaque_file {
                break;
            }
        }

        for child_name in child_names {
            if has_ext_or_vol {
                *ext_visited += 1;
                if *ext_visited > max_ext_entries {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "composed extension entry count exceeds safety cap",
                    ));
                }
            } else {
                *base_visited += 1;
                if *base_visited > MAX_BASE_TREE_ENTRIES {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "composed base entry count exceeds safety cap",
                    ));
                }
            }

            let child_path = format!("{dir_path}/{child_name}");
            let mut child_dir_layers: Vec<ComposedDirLayer> = Vec::new();

            for layer in &effective {
                if layer.whiteouts.contains(&child_name) {
                    break;
                }
                if !layer.entries.contains(&child_name) {
                    continue;
                }
                let ent = layer
                    .fs
                    .lookup(&cred, &layer.handle, &child_name)
                    .await
                    .map_err(|e| {
                        abi::Error::because(
                            e,
                            format!("composed symlink audit lookup {child_path}: {e:?}"),
                        )
                    })?;
                match ent.metadata.file_type {
                    FileType::CharDevice if ent.metadata.rdev.as_deref() == Some("0:0") => {
                        break;
                    }
                    FileType::Dir => {
                        child_dir_layers.push((Rc::clone(&layer.fs), ent.handle, layer.kind));
                    }
                    _ if !child_dir_layers.is_empty() => {
                        // Higher layer already has a directory at `child_path`, shadowing
                        // this lower non-directory entry.
                        break;
                    }
                    FileType::Symlink => {
                        let target = layer
                            .fs
                            .read_link(&cred, &ent.handle)
                            .await
                            .map_err(|e| {
                                abi::Error::because(
                                    e,
                                    format!("composed symlink audit readlink {child_path}: {e:?}"),
                                )
                            })?;
                        composed_symlinks.insert(child_path.clone(), (target, layer.kind));
                        break;
                    }
                    _ => {
                        // Winning non-symlink file shadows any lower symlink or dir.
                        break;
                    }
                }
            }

            if !child_dir_layers.is_empty() {
                stack.push((child_path, child_dir_layers, depth + 1));
            }
        }
    }

    Ok(())
}

impl NativeExtController {
    /// Record verified Stage 1 early confexts and track which initrd-only confexts were satisfied
    /// in Stage 1 so Stage 2 `ExtensionScope::System` enforcement does not fail `ENOENT` on them
    /// (`R3-H5`).
    pub fn record_stage1_early_confexts(&mut self, active_infos: Vec<ActiveExtInfo>) {
        self.stage1_satisfied_initrd_confexts.clear();
        for info in &active_infos {
            if info.scope.contains(&ExtensionScope::Initrd)
                && !info.scope.contains(&ExtensionScope::System)
            {
                self.stage1_satisfied_initrd_confexts
                    .insert(info.name.clone(), info.version.clone());
            }
        }
        self.confext_merged = !active_infos.is_empty();
        self.active_confext = active_infos;
    }

    /// Audit the composed symlink graph across ALL selected extension layers (highest precedence
    /// first, respecting overlay precedence, opaque directories, and whiteouts), any active
    /// volatile upper layer (`R4-H9`), and the underlying base layers (`/etc` for `Confext`;
    /// `/usr` + `/opt` for `Sysext`) before overlay assembly (`R3-H10` / `R4-H9` / `R4-M21`).
    pub async fn audit_composed_symlinks(
        &self,
        class: ExtensionClass,
        ext_layers: &[Rc<dyn Filesystem>],
    ) -> Result<(), abi::Error> {
        let volatile_upper = if class == ExtensionClass::Confext {
            self.volatile_etc_upper.as_ref()
        } else {
            None
        };
        self.audit_composed_symlinks_with_upper(class, ext_layers, volatile_upper)
            .await
    }

    /// Audit composed symlinks across `volatile_upper` (highest precedence when `Confext`),
    /// `ext_layers`, and underlying base layers (`R4-H9` / `R4-M21`).
    pub async fn audit_composed_symlinks_with_upper(
        &self,
        class: ExtensionClass,
        ext_layers: &[Rc<dyn Filesystem>],
        volatile_upper: Option<&OverlayUpper>,
    ) -> Result<(), abi::Error> {
        if ext_layers.is_empty() {
            return Ok(());
        }
        let cred = Cred::root();
        let mut hierarchy_specs: Vec<(&'static str, Vec<ComposedDirLayer>, Option<ComposedDirLayer>)> =
            Vec::new();
        for &hierarchy in class.hierarchies() {
            let h_name = hierarchy.trim_start_matches('/');
            let mut active_layers: Vec<ComposedDirLayer> = Vec::new();
            if hierarchy == "/etc"
                && let Some(upper) = volatile_upper
            {
                active_layers.push((
                    Rc::clone(&upper.fs),
                    upper.upper_root.clone(),
                    ComposedLayerKind::VolatileUpper,
                ));
            }
            for ext_fs in ext_layers {
                if let Ok(ent) = ext_fs.lookup(&cred, &ext_fs.root(), h_name).await
                    && ent.metadata.file_type == FileType::Dir
                {
                    active_layers.push((
                        Rc::clone(ext_fs),
                        ent.handle,
                        ComposedLayerKind::Extension,
                    ));
                }
            }
            let base_opt = match hierarchy {
                "/usr" => self.base_usr.as_ref(),
                "/opt" => self.base_opt.as_ref(),
                "/etc" => self.base_etc.as_ref(),
                _ => None,
            }
            .map(|base| {
                (
                    Rc::clone(&base.fs),
                    base.root.clone(),
                    ComposedLayerKind::Base,
                )
            });
            hierarchy_specs.push((hierarchy, active_layers, base_opt));
        }

        self.audit_composed_hierarchy_specs(class, hierarchy_specs)
            .await
    }

    /// Audit pre-rooted `/etc` overlay layers (used by Stage 1 volatile `/sysroot/etc` overlay
    /// mounting when early confexts and a volatile upper layer are composed together, `R4-H9`).
    pub async fn audit_composed_etc_overlay_layers(
        &self,
        ext_etc_layers: &[OverlayLayer],
        base_etc: Option<&OverlayLayer>,
        volatile_upper: Option<&OverlayUpper>,
    ) -> Result<(), abi::Error> {
        if ext_etc_layers.is_empty() {
            return Ok(());
        }
        let mut active_layers: Vec<ComposedDirLayer> = Vec::new();
        if let Some(upper) = volatile_upper {
            active_layers.push((
                Rc::clone(&upper.fs),
                upper.upper_root.clone(),
                ComposedLayerKind::VolatileUpper,
            ));
        }
        for ext_layer in ext_etc_layers {
            active_layers.push((
                Rc::clone(&ext_layer.fs),
                ext_layer.root.clone(),
                ComposedLayerKind::Extension,
            ));
        }
        let base_opt = base_etc.map(|base| {
            (
                Rc::clone(&base.fs),
                base.root.clone(),
                ComposedLayerKind::Base,
            )
        });
        self.audit_composed_hierarchy_specs(
            ExtensionClass::Confext,
            vec![("/etc", active_layers, base_opt)],
        )
        .await
    }

    async fn audit_composed_hierarchy_specs(
        &self,
        class: ExtensionClass,
        hierarchy_specs: Vec<(&'static str, Vec<ComposedDirLayer>, Option<ComposedDirLayer>)>,
    ) -> Result<(), abi::Error> {
        let ddi_kind = match class {
            ExtensionClass::Sysext => DdiKind::Sysext,
            ExtensionClass::Confext => DdiKind::Confext,
        };
        let max_entries = MAX_EXT_TREE_ENTRIES.saturating_mul(4);

        // `R4-M21`: First scan ONLY the extension + volatile upper layers (without walking the
        // immutable base tree!). If they contain ZERO visible symlinks, skip the full base-tree
        // walk cleanly so link-free extensions on deep/large bases are never rejected.
        let mut pre_ext_visited: usize = 0;
        let mut pre_base_visited: usize = 0;
        let mut pre_seen_dirs: BTreeSet<(FsId, u64)> = BTreeSet::new();
        let mut pre_symlinks: BTreeMap<String, (String, ComposedLayerKind)> = BTreeMap::new();
        for (hierarchy, active_layers, _) in &hierarchy_specs {
            collect_composed_hierarchy_symlinks(
                hierarchy,
                active_layers.clone(),
                max_entries,
                &mut pre_ext_visited,
                &mut pre_base_visited,
                &mut pre_seen_dirs,
                &mut pre_symlinks,
            )
            .await?;
        }
        if pre_symlinks.is_empty() {
            return Ok(());
        }

        // At least one extension or volatile upper symlink exists — now walk the complete composed
        // view (volatile upper -> extension layers -> immutable base) with `(FsId, ino)` directory
        // tracking (`R4-H9`).
        let mut ext_visited: usize = 0;
        let mut base_visited: usize = 0;
        let mut seen_dirs: BTreeSet<(FsId, u64)> = BTreeSet::new();
        let mut composed_symlinks: BTreeMap<String, (String, ComposedLayerKind)> = BTreeMap::new();
        for (hierarchy, mut root_layers, base_opt) in hierarchy_specs {
            if let Some(base) = base_opt {
                root_layers.push(base);
            }
            collect_composed_hierarchy_symlinks(
                hierarchy,
                root_layers,
                max_entries,
                &mut ext_visited,
                &mut base_visited,
                &mut seen_dirs,
                &mut composed_symlinks,
            )
            .await?;
        }

        if !composed_symlinks
            .values()
            .any(|(_, kind)| kind.is_ext_or_volatile())
        {
            return Ok(());
        }

        // 1. Reject any extension/volatile symlink placed beneath ANY composed symlink ancestor.
        for (link_path, (_, kind)) in &composed_symlinks {
            if kind.is_ext_or_volatile() {
                let mut anc = parent_path_str(link_path);
                while anc != "/" {
                    if composed_symlinks.contains_key(anc) {
                        return Err(abi::Error::because(
                            Errno::EACCES,
                            format!(
                                "composed {class} symlink '{link_path}' lies beneath symlink ancestor '{anc}'"
                            ),
                        ));
                    }
                    anc = parent_path_str(anc);
                }
            }
        }

        // 2. Expand every symlink through the COMPLETE composed map (volatile upper + extension +
        //    base) so no extension/volatile symlink can chain through volatile or base links to
        //    escape allowed roots or reach a protected path, while collecting ONLY the
        //    extension/volatile-involved symlink chains (`R4-M21`).
        let mut involved_paths: BTreeSet<String> = BTreeSet::new();
        for (link_path, (_, start_kind)) in &composed_symlinks {
            let mut todo: VecDeque<String> = link_path[1..]
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let mut parts: Vec<String> = Vec::new();
            let mut hops: usize = 0;
            let mut touched_active = start_kind.is_ext_or_volatile();
            let mut skipped_pure_base = false;
            let mut deferred_forbidden: Option<String> = None;
            let mut chain_nodes: Vec<String> = Vec::new();

            while let Some(seg) = todo.pop_front() {
                match seg.as_str() {
                    "" | "." => continue,
                    ".." => {
                        if parts.is_empty() {
                            if touched_active {
                                return Err(abi::Error::because(
                                    Errno::EACCES,
                                    format!(
                                        "composed {class} symlink '{link_path}' escapes filesystem root"
                                    ),
                                ));
                            }
                            skipped_pure_base = true;
                            break;
                        }
                        if !path_in_ddi_extension_roots(&format!("/{}", parts[0]), ddi_kind) {
                            let msg = format!(
                                "composed {class} symlink '{link_path}' traverses outside {class} roots"
                            );
                            if touched_active {
                                return Err(abi::Error::because(Errno::EACCES, msg));
                            }
                            deferred_forbidden.get_or_insert(msg);
                        }
                        parts.pop();
                        continue;
                    }
                    name => {
                        if name.len() > abi::NAME_MAX || name.contains('\0') {
                            if touched_active {
                                return Err(abi::Error::because(
                                    Errno::EACCES,
                                    format!(
                                        "composed {class} symlink '{link_path}' contains invalid component"
                                    ),
                                ));
                            }
                            skipped_pure_base = true;
                            break;
                        }
                        parts.push(name.to_string());
                    }
                }

                let current = format!("/{}", parts.join("/"));
                if let Some((target, hit_kind)) = composed_symlinks.get(current.as_str()) {
                    chain_nodes.push(current.clone());
                    if hit_kind.is_ext_or_volatile() {
                        touched_active = true;
                        if let Some(msg) = deferred_forbidden.take() {
                            return Err(abi::Error::because(Errno::EACCES, msg));
                        }
                    }
                    hops += 1;
                    if hops > 40 {
                        if touched_active {
                            return Err(abi::Error::because(
                                Errno::EACCES,
                                format!(
                                    "composed {class} symlink '{link_path}' exceeds maximum hop depth (loop)"
                                ),
                            ));
                        }
                        skipped_pure_base = true;
                        break;
                    }
                    if target.is_empty() || target.len() > 4096 || target.contains('\0') {
                        if touched_active {
                            return Err(abi::Error::because(
                                Errno::EACCES,
                                format!(
                                    "composed {class} symlink '{link_path}' expands invalid target"
                                ),
                            ));
                        }
                        skipped_pure_base = true;
                        break;
                    }
                    parts.pop();
                    if target.starts_with('/') {
                        parts.clear();
                    }
                    for tseg in target.split('/').rev() {
                        todo.push_front(tseg.to_string());
                    }
                } else if !todo.is_empty()
                    && (!path_in_ddi_extension_roots(&format!("/{}", parts[0]), ddi_kind)
                        || os_image::protected(&current)
                        || os_image::is_forbidden_extension_path(&current, ddi_kind))
                {
                    let msg = format!(
                        "composed {class} symlink '{link_path}' traverses forbidden intermediate path '{current}'"
                    );
                    if touched_active {
                        return Err(abi::Error::because(Errno::EACCES, msg));
                    }
                    deferred_forbidden.get_or_insert(msg);
                }
            }

            if skipped_pure_base || !touched_active {
                continue;
            }
            if let Some(msg) = deferred_forbidden {
                return Err(abi::Error::because(Errno::EACCES, msg));
            }
            let resolved = if parts.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", parts.join("/"))
            };
            if resolved == "/"
                || os_image::is_protected_ancestor(&resolved)
                || os_image::is_forbidden_extension_path(&resolved, ddi_kind)
                || is_forbidden_symlink_target_defense(link_path, &resolved)
            {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "composed {class} symlink '{link_path}' physically resolves to forbidden target '{resolved}'"
                    ),
                ));
            }
            for node in chain_nodes {
                involved_paths.insert(node);
            }
        }

        // 3. Validate ONLY extension/volatile-involved symlink chains via
        //    `os_image::audit_extension_tree_symlinks` (never failing on unrelated immutable
        //    base-only links or base-only loops, `R4-M21`).
        let involved_iter = involved_paths.iter().filter_map(|p| {
            let (target, kind) = composed_symlinks.get(p)?;
            if kind.is_ext_or_volatile()
                || !os_image::is_forbidden_extension_symlink(p, target, ddi_kind)
            {
                Some((p.as_str(), target.as_str()))
            } else {
                None
            }
        });
        os_image::audit_extension_tree_symlinks(ddi_kind, involved_iter)
            .map_err(|e| abi::Error::because(Errno::EACCES, e.to_string()))?;

        Ok(())
    }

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

    /// Capture and lock the Stage 0/1 state of ESP `/boot/publisher-pins.json` (`R2-H3`).
    pub async fn capture_boot_esp_publisher_pins(&mut self) -> Result<(), String> {
        if let Some(ref esp) = self.esp_fs {
            let state = capture_esp_publisher_pins_from_fs(esp.as_ref()).await?;
            self.boot_esp_publisher_pins = Some(state);
        } else {
            self.boot_esp_publisher_pins = None;
        }
        Ok(())
    }

    /// Load trusted `PublisherPin` entries strictly from immutable base
    /// `/etc/os-trust/publisher-pins.json` and Stage 0/1 boot-locked ESP
    /// `/boot/publisher-pins.json` (NEVER from writable `/var` or unpinned post-boot ESP edits,
    /// `R2-H3`!).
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
            let Some(ref locked_state) = self.boot_esp_publisher_pins else {
                return Err(
                    "ESP /boot/publisher-pins.json was not locked at Stage 0/1 boot".into(),
                );
            };
            let live_read = read_fs_file_bounded(
                esp.as_ref(),
                &esp.root(),
                &["publisher-pins.json"],
                MAX_PUBLISHER_PINS_BYTES,
            )
            .await;
            match (locked_state, live_read) {
                (BootEspPublisherPinsState::Absent, Err(Errno::ENOENT)) => {}
                (BootEspPublisherPinsState::Absent, Ok(_)) => {
                    return Err(
                        "post-boot /boot/publisher-pins.json created after Stage 0/1 locked Absent"
                            .into(),
                    );
                }
                (BootEspPublisherPinsState::Absent, Err(e)) => {
                    return Err(format!("read /boot/publisher-pins.json: {e:?}"));
                }
                (
                    BootEspPublisherPinsState::Present {
                        bytes: pinned_bytes,
                        sha384: pinned_sha384,
                    },
                    Ok(live_bytes),
                ) => {
                    let live_sha384 = os_image::digest(&live_bytes);
                    if !ct_eq_bytes(live_sha384.as_bytes(), pinned_sha384.as_bytes())
                        || !ct_eq_bytes(&live_bytes, pinned_bytes)
                    {
                        return Err(
                            "live /boot/publisher-pins.json SHA-384 mismatch against Stage 0/1 boot pin"
                                .into(),
                        );
                    }
                    pins.extend(
                        PublisherPin::parse_list(pinned_bytes)
                            .map_err(|e| format!("invalid /boot/publisher-pins.json: {e}"))?,
                    );
                }
                (BootEspPublisherPinsState::Present { .. }, Err(Errno::ENOENT)) => {
                    return Err(
                        "boot-pinned /boot/publisher-pins.json removed from ESP after boot".into(),
                    );
                }
                (BootEspPublisherPinsState::Present { .. }, Err(e)) => {
                    return Err(format!("read /boot/publisher-pins.json: {e:?}"));
                }
            }
        } else if let Some(BootEspPublisherPinsState::Present { ref bytes, .. }) =
            self.boot_esp_publisher_pins
        {
            pins.extend(
                PublisherPin::parse_list(bytes)
                    .map_err(|e| format!("invalid /boot/publisher-pins.json: {e}"))?,
            );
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

    /// Capture the volatile `/etc` overlay upper/work pair from [`VOLATILE_ETC_DIR`] (`H20`),
    /// closing any partially-opened descriptor cleanly on error (`R2-L11`).
    pub async fn try_capture_volatile_etc_upper(&mut self, vfs: &Vfs) -> Option<OverlayUpper> {
        if let Some(ref existing) = self.volatile_etc_upper {
            return Some(existing.clone());
        }
        let upper_path = format!("{VOLATILE_ETC_DIR}/upper");
        let work_path = format!("{VOLATILE_ETC_DIR}/work");
        let Ok(up_fd) = vfs
            .openat(
                1,
                StartAnchor::Root,
                &upper_path,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await
        else {
            return None;
        };
        let wk_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &work_path,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await
        {
            Ok(fd) => fd,
            Err(_) => {
                let _ = vfs.close(1, up_fd).await;
                return None;
            }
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
                // `R2-H4`: Missing `/.extra/confext` MUST NOT fail Stage 1 boot for `/var`-only
                // or `System`-scoped confext selectors (those are enforced in Stage 2
                // `EXT_IOC_STAGE2_AUTO_MERGE`).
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
        // `R2-H4`: Track extension names present in `/.extra/confext` that are initrd-scoped (or
        // failed non-scope verification). Selectors absent from `/.extra/confext` or strictly
        // `System`-scoped are deferred to Stage 2 `EXT_IOC_STAGE2_AUTO_MERGE`.
        let mut initrd_relevant_names: BTreeSet<String> = BTreeSet::new();

        enum EarlyCheckOutcome {
            Verified(Box<VerifiedExtCandidate>),
            SkippedNonInitrd(String),
            Rejected(String),
        }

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

                let check: EarlyCheckOutcome = async {
                    let raw_bytes = match read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[fname.as_str()],
                        STAGE1_EXTRA_PER_FILE_MAX,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            return EarlyCheckOutcome::Rejected(format!("read {raw_path}: {e:?}"));
                        }
                    };
                    let manifest_bytes = match read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[manifest_name.as_str()],
                        os_image::MANIFEST_MAX,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            return EarlyCheckOutcome::Rejected(format!(
                                "read /.extra/confext/{manifest_name}: {e:?}"
                            ));
                        }
                    };
                    let sig_bytes = match read_fs_file_bounded(
                        extra_fs,
                        &confext_dir,
                        &[sig_name.as_str()],
                        os_image::MANIFEST_MAX,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            return EarlyCheckOutcome::Rejected(format!(
                                "read /.extra/confext/{sig_name}: {e:?}"
                            ));
                        }
                    };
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
                        Err(e) => {
                            return EarlyCheckOutcome::Rejected(format!(
                                "read /.extra/confext/{del_name}: {e:?}"
                            ));
                        }
                    };

                    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes)));
                    let cfg = CowFsConfig::local_native(Rc::clone(&clock));
                    let archive_cowfs = match open_archive_cowfs(
                        reader,
                        format!("early-confext:{ext_name}"),
                        cfg,
                    )
                    .await
                    {
                        Ok(fs) => fs,
                        Err(e) => {
                            return EarlyCheckOutcome::Rejected(format!(
                                "open archive {raw_path}: {e:?}"
                            ));
                        }
                    };
                    let root_digest_sha384 =
                        os_cowfs::digest_to_hex(&archive_cowfs.current_head().root);

                    let (manifest, _dsa_kid, _slh_kid) =
                        match os_image::verify_local_extension_manifest_v4(
                            &manifest_bytes,
                            &sig_bytes,
                            DdiKind::Confext,
                            &ext_name,
                            &root_digest_sha384,
                            &effective_trust,
                            del_bytes.as_deref(),
                            pins,
                            now_secs,
                        ) {
                            Ok(v) => v,
                            Err(e) => return EarlyCheckOutcome::Rejected(e.to_string()),
                        };
                    if let Some(ref fv) = file_ver
                        && fv != &manifest.version
                    {
                        return EarlyCheckOutcome::Rejected(format!(
                            "vpick filename version '{fv}' mismatches signed manifest version '{}'",
                            manifest.version
                        ));
                    }
                    let archive_fs: Rc<dyn Filesystem> = Rc::new(archive_cowfs);
                    let (ext_rel, hierarchies) = match audit_extension_archive_tree_and_release(
                        archive_fs.as_ref(),
                        ExtensionClass::Confext,
                        &ext_name,
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => return EarlyCheckOutcome::Rejected(e),
                    };
                    if let Err(e) = ext_rel.validate() {
                        return EarlyCheckOutcome::Rejected(e);
                    }
                    if !ext_rel.sysext_scope.contains(&ExtensionScope::Initrd) {
                        return EarlyCheckOutcome::SkippedNonInitrd(
                            "extension does not permit scope 'initrd'".into(),
                        );
                    }
                    if let Err(e) =
                        ext_rel.matches_host(host_os, ExtensionClass::Confext, ExtensionScope::Initrd)
                    {
                        return EarlyCheckOutcome::Rejected(e);
                    }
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
                    EarlyCheckOutcome::Verified(Box::new(VerifiedExtCandidate {
                        info,
                        version: manifest.version,
                        publisher: manifest.publisher,
                        root_digest_sha384,
                        archive_fs,
                        hierarchies,
                    }))
                }
                .await;

                match check {
                    EarlyCheckOutcome::Verified(cand) => {
                        initrd_relevant_names.insert(ext_name.clone());
                        verified_for_name.push(*cand);
                    }
                    EarlyCheckOutcome::SkippedNonInitrd(reason) => {
                        rejected.push(ExtCandidateInfo {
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
                        });
                    }
                    EarlyCheckOutcome::Rejected(reason) => {
                        initrd_relevant_names.insert(ext_name.clone());
                        rejected.push(ExtCandidateInfo {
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
                        });
                    }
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

        // `R2-H4`: Enforce explicit `os.confext=` include and pin selectors ONLY for initrd-scoped
        // (or tampered `/.extra/confext`) candidates; `/var`-only and `System`-scoped selectors
        // are enforced in Stage 2 `EXT_IOC_STAGE2_AUTO_MERGE`!
        for req_name in &explicit_includes {
            if !initrd_relevant_names.contains(req_name) {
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

        let mutating = matches!(
            request,
            EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH | EXT_IOC_STAGE2_AUTO_MERGE
        );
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
                let allow_stage1_satisfied_initrd = req.selector.is_none();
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
                        allow_stage1_satisfied_initrd,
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
                let allow_stage1_satisfied_initrd = req.selector.is_none();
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
                        allow_stage1_satisfied_initrd,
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
            EXT_IOC_STAGE2_AUTO_MERGE => {
                let _req: ExtStage2AutoMergeReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                if self.stage2_auto_merge_done {
                    let resp = ExtStage2AutoMergeResp { merged: false };
                    return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
                }
                // `R3-H4`: Do NOT run Stage 2 auto-merge (or lock `stage2_auto_merge_done = true`)
                // while an active `/etc/fstab` `/var` (or `/var/lib{,/extensions,/confexts}`) mount
                // — local or `_netdev` — is still unmounted! Preserves Stage 1 early confexts and
                // lets Stage 2 auto-merge run as soon as `/var` actually mounts.
                let pending_var = pending_var_fstab_mounts(vfs).await?;
                if !pending_var.is_empty() {
                    let summary: Vec<String> = pending_var
                        .iter()
                        .map(|(t, netdev)| {
                            if *netdev {
                                format!("{t} (_netdev)")
                            } else {
                                format!("{t} (local)")
                            }
                        })
                        .collect();
                    return Err(abi::Error::because(
                        Errno::EAGAIN,
                        format!(
                            "deferred Stage 2 extension auto-merge: waiting for /etc/fstab mount(s): {}",
                            summary.join(", ")
                        ),
                    ));
                }
                self.auto_merge_stage2(
                    vfs,
                    trust,
                    clock,
                    volatile_mode,
                    policy_sysext_selectors,
                    policy_confext_selectors,
                    now_secs,
                )
                .await?;
                self.stage2_auto_merge_done = true;
                let resp = ExtStage2AutoMergeResp { merged: true };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    /// Stage 2 automatic merge of `confext` and `sysext` (fail-closed on mandatory selectors,
    /// missing immutable `os-release` when mandatory selectors exist, or tampered boot pins,
    /// `R2-B3` / `R2-H3` / `R2-H4`).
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
        let parsed_sysext = parse_selector_list(policy_sysext_selectors)?;
        let parsed_confext = parse_selector_list(policy_confext_selectors)?;
        let has_mandatory = parsed_sysext
            .iter()
            .chain(parsed_confext.iter())
            .any(|s| matches!(s, ExtSelector::Include(_) | ExtSelector::PinVersion { .. }));
        if let Err(msg) = self.load_immutable_host_os_release().await {
            if has_mandatory {
                return Err(abi::Error::because(
                    Errno::EIO,
                    format!(
                        "mandatory extension selectors require immutable host os-release: {msg}"
                    ),
                ));
            }
            return Ok(());
        }
        // Fail closed immediately if boot-pinned `/boot/publisher-pins.json` was tampered with (`R2-H3`).
        let _ = self
            .load_trusted_publisher_pins()
            .await
            .map_err(|e| abi::Error::because(Errno::EACCES, e))?;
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
        allow_stage1_satisfied_initrd: bool,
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

        // Enforce explicit `Include` and `PinVersion` selectors fail-closed on merge/refresh (`M19`/`R2-M23`),
        // honoring initrd-only `os.confext=` selectors that were already verified and applied in
        // Stage 1 so Stage 2 `ExtensionScope::System` enforcement does not fail `ENOENT` on them (`R3-H5`).
        if enforce_required_selectors && !disable_all {
            for req_name in &explicit_includes {
                let satisfied_in_stage1_initrd = allow_stage1_satisfied_initrd
                    && class == ExtensionClass::Confext
                    && scope == ExtensionScope::System
                    && self
                        .stage1_satisfied_initrd_confexts
                        .contains_key(req_name);
                if let Some(pin_ver) = pinned_versions.get(req_name) {
                    let matched = selected_verified
                        .get(req_name)
                        .is_some_and(|c| c.version == *pin_ver)
                        || (satisfied_in_stage1_initrd
                            && self
                                .stage1_satisfied_initrd_confexts
                                .get(req_name)
                                .is_some_and(|v| v == pin_ver));
                    if !matched {
                        return Err(abi::Error::because(
                            Errno::EACCES,
                            format!(
                                "pinned {class} '{req_name}@{pin_ver}' not found or failed verification"
                            ),
                        ));
                    }
                } else if !selected_verified.contains_key(req_name) && !satisfied_in_stage1_initrd {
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
    /// for full rollback on mount OR `/opt/private` restore failure, reporting ANY rollback
    /// failure explicitly so live and reported state never silently diverge (`H21`/`R2-M18`).
    async fn atomic_swap_hierarchy_overlay(
        &mut self,
        vfs: &Vfs,
        hierarchy: &str,
        new_mount: Option<(Rc<MountBacking>, MountFlags, u64)>,
    ) -> Result<Option<TrackedOverlayMount>, SwapFailure> {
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
                Err(e) => {
                    return Err(SwapFailure {
                        err: abi::Error::from(e),
                        rollback_errors: Vec::new(),
                    });
                }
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
            .map_err(|e| SwapFailure {
                err: abi::Error::from(e),
                rollback_errors: Vec::new(),
            })?;
            moved_opt_private = true;
        }

        if let Some(ref prev) = old {
            if let Err(e) = vfs
                .umount2_expected(1, hierarchy, MNT_DETACH, Some(prev.mount_id))
                .await
                && e != Errno::EINVAL
                && e != Errno::ENOENT
            {
                let mut rollback_errors = Vec::new();
                if moved_opt_private {
                    if let Err(priv_err) = vfs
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
                        rollback_errors.push(format!(
                            "restore /opt/private from {OPT_PRIVATE_HOLD_PATH}: {priv_err:?}"
                        ));
                    } else {
                        let _ = vfs
                            .unlinkat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, true)
                            .await;
                    }
                }
                return Err(SwapFailure {
                    err: abi::Error::from(e),
                    rollback_errors,
                });
            }
            // Detached: clear tracked mount immediately so a failed restore NEVER leaves a stale
            // detached `MountId` in `self.overlay_mounts` (`R2-M18`).
            self.overlay_mounts.remove(hierarchy);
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
            None => Ok(None),
        };

        let mut final_res: Result<(), abi::Error> = match &new_id_res {
            Ok(_) => Ok(()),
            Err(e) => Err(e.clone()),
        };

        let mut pre_rollback_errors: Vec<String> = Vec::new();
        let mut new_mount_still_attached = false;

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
                // `R3-M4`: Roll back the new `/opt` overlay so `/opt/private` is NEVER buried or
                // stranded, checking detach errors explicitly so a failed detach neither drops
                // tracking of the still-attached mount nor stacks `prev` on top of it!
                if let Ok(Some(new_id)) = new_id_res {
                    let detach_res: Result<(), Errno> = {
                        #[cfg(test)]
                        if let Some(errno) = self.fail_opt_private_restore_detach.take() {
                            Err(errno)
                        } else {
                            vfs.umount2_expected(1, hierarchy, MNT_DETACH, Some(new_id))
                                .await
                        }
                        #[cfg(not(test))]
                        vfs.umount2_expected(1, hierarchy, MNT_DETACH, Some(new_id))
                            .await
                    };
                    match detach_res {
                        Ok(()) | Err(Errno::EINVAL | Errno::ENOENT) => {
                            self.overlay_mounts.remove(hierarchy);
                        }
                        Err(detach_err) => {
                            new_mount_still_attached = true;
                            pre_rollback_errors.push(format!(
                                "detach failed new {hierarchy} overlay mount {new_id:?}: {detach_err:?}"
                            ));
                        }
                    }
                } else {
                    self.overlay_mounts.remove(hierarchy);
                }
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
            let mut rollback_errors = pre_rollback_errors;
            if !new_mount_still_attached
                && let Some(ref prev) = old
            {
                match vfs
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
                    Ok(rb_id) => {
                        self.record_overlay_mount(
                            hierarchy,
                            rb_id,
                            Rc::clone(&prev.backing),
                            prev.flags,
                            prev.locked_flags,
                        );
                    }
                    Err(rb_err) => {
                        rollback_errors.push(format!(
                            "restore prior {hierarchy} overlay mount: {rb_err:?}"
                        ));
                    }
                }
            }
            if moved_opt_private {
                match vfs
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
                    Ok(()) => {
                        let _ = vfs
                            .unlinkat(1, StartAnchor::Root, OPT_PRIVATE_HOLD_PATH, true)
                            .await;
                    }
                    Err(priv_err) => {
                        rollback_errors.push(format!(
                            "restore /opt/private from {OPT_PRIVATE_HOLD_PATH}: {priv_err:?}"
                        ));
                    }
                }
            }
            return Err(SwapFailure {
                err,
                rollback_errors,
            });
        }

        Ok(old)
    }

    fn clear_degraded_class_state(&mut self, class: ExtensionClass) {
        match class {
            ExtensionClass::Sysext => {
                self.sysext_merged = false;
                self.active_sysext.clear();
                self.active_sysext_fs_ids.clear();
            }
            ExtensionClass::Confext => {
                self.confext_merged = false;
                self.active_confext.clear();
                self.active_confext_fs_ids.clear();
            }
        }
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
        allow_stage1_satisfied_initrd: bool,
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
                allow_stage1_satisfied_initrd,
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

        // Fail closed in volatile mode if the volatile `/etc` upper directory is missing (`H20`),
        // AND capture it BEFORE auditing composed symlinks so existing volatile upper entries are
        // included in `audit_composed_symlinks_with_upper` BEFORE attaching the overlay (`R4-H9`).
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

        // `R3-H10` / `R4-H9` / `R4-M21`: Validate the composed symlink graph across any existing
        // volatile upper, ALL selected extension layers (respecting precedence, opaque dirs, and
        // whiteouts), AND the underlying base layers BEFORE building or mutating any live overlay!
        let selected_ext_layers: Vec<Rc<dyn Filesystem>> = selected
            .iter()
            .map(|c| Rc::clone(&c.archive_fs))
            .collect();
        self.audit_composed_symlinks_with_upper(
            class,
            &selected_ext_layers,
            volatile_etc_upper.as_ref(),
        )
        .await?;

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
        // hierarchies back to their retained prior verified `MountBacking`s, explicitly reporting
        // and reconciling any rollback failure so live/reported state never diverges (`H21`/`R2-M18`).
        let mut swapped: Vec<(&'static str, Option<TrackedOverlayMount>)> = Vec::new();
        for (hierarchy, new_mount) in planned {
            match self
                .atomic_swap_hierarchy_overlay(vfs, hierarchy, new_mount)
                .await
            {
                Ok(prev) => swapped.push((hierarchy, prev)),
                Err(mut swap_err) => {
                    for (rb_h, rb_prev) in swapped.into_iter().rev() {
                        let rb_spec = rb_prev.map(|p| (p.backing, p.flags, p.locked_flags));
                        if let Err(rb_fail) = self
                            .atomic_swap_hierarchy_overlay(vfs, rb_h, rb_spec)
                            .await
                        {
                            swap_err.rollback_errors.push(format!(
                                "rollback {rb_h}: {}",
                                rb_fail.err
                            ));
                            swap_err.rollback_errors.extend(rb_fail.rollback_errors);
                        }
                    }
                    if !swap_err.rollback_errors.is_empty() {
                        self.clear_degraded_class_state(class);
                        let detail = format!(
                            "{}; rollback failed (mount state degraded): {}",
                            swap_err.err,
                            swap_err.rollback_errors.join("; ")
                        );
                        eprintln!("os-native: ext_ctl {class} swap rollback failure: {detail}");
                        return Err(abi::Error::because(swap_err.err.errno, detail));
                    }
                    return Err(swap_err.err);
                }
            }
        }

        let reload_manager_requested = selected.iter().any(|c| c.info.reload_manager);
        let active_fs_ids: Vec<FsId> = selected
            .iter()
            .map(|c| c.archive_fs.id().clone())
            .collect();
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
                self.active_sysext_fs_ids = active_fs_ids;
            }
            ExtensionClass::Confext => {
                self.confext_merged = !active_infos.is_empty();
                self.active_confext = active_infos.clone();
                self.active_confext_fs_ids = active_fs_ids;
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
                Err(mut swap_err) => {
                    for (rb_h, rb_prev) in swapped.into_iter().rev() {
                        let rb_spec = rb_prev.map(|p| (p.backing, p.flags, p.locked_flags));
                        if let Err(rb_fail) = self
                            .atomic_swap_hierarchy_overlay(vfs, rb_h, rb_spec)
                            .await
                        {
                            swap_err.rollback_errors.push(format!(
                                "rollback {rb_h}: {}",
                                rb_fail.err
                            ));
                            swap_err.rollback_errors.extend(rb_fail.rollback_errors);
                        }
                    }
                    if !swap_err.rollback_errors.is_empty() {
                        self.clear_degraded_class_state(class);
                        let detail = format!(
                            "{}; rollback failed (mount state degraded): {}",
                            swap_err.err,
                            swap_err.rollback_errors.join("; ")
                        );
                        eprintln!("os-native: ext_ctl {class} unmerge rollback failure: {detail}");
                        return Err(abi::Error::because(swap_err.err.errno, detail));
                    }
                    return Err(swap_err.err);
                }
            }
        }

        let active = match class {
            ExtensionClass::Sysext => {
                self.sysext_merged = false;
                self.active_sysext_fs_ids.clear();
                std::mem::take(&mut self.active_sysext)
            }
            ExtensionClass::Confext => {
                self.confext_merged = false;
                self.active_confext_fs_ids.clear();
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
        // `R2-M23`: Conflicting include/pin + exclude for the same name MUST be rejected!
        let conflict1 = parse_selector_list(&["demo".into(), "-demo".into()]).unwrap_err();
        assert_eq!(conflict1.errno, Errno::EINVAL);
        assert!(
            conflict1.detail.as_deref().unwrap_or("").contains("conflicting"),
            "expected conflict error, got: {conflict1:?}"
        );
        let conflict2 = parse_selector_list(&["demo@1.0".into(), "-demo".into()]).unwrap_err();
        assert_eq!(conflict2.errno, Errno::EINVAL);
        assert!(
            conflict2.detail.as_deref().unwrap_or("").contains("conflicting"),
            "expected conflict error, got: {conflict2:?}"
        );
        let conflict3 = parse_selector_list(&["-demo".into(), "demo".into()]).unwrap_err();
        assert_eq!(conflict3.errno, Errno::EINVAL);
        assert!(
            conflict3.detail.as_deref().unwrap_or("").contains("conflicting"),
            "expected conflict error, got: {conflict3:?}"
        );
        assert!(parse_selector_list(&["demo".into(), "-other".into()]).is_ok());
    }

    #[test]
    fn r2_h14_audit_extension_archive_rejects_multi_hop_symlink_chains() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let host_os = OsRelease::parse_bytes(UNIFIED_HOST_OS_RELEASE.as_bytes()).unwrap();
            let mut cred = Cred::root();
            cred.umask = 0;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);

            async fn build_confext(name: &str) -> (Rc<MemFs>, Handle) {
                let mem = Rc::new(MemFs::new(
                    FsId(format!("mem:confext-h14-{name}")),
                    961,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let mut c = Cred::root();
                c.umask = 0;
                let etc = mem.mkdir(&c, &mem.root(), "etc", 0o755).await.unwrap().handle;
                let rd = mem
                    .mkdir(&c, &etc, "extension-release.d", 0o755)
                    .await
                    .unwrap()
                    .handle;
                let mut w = OpenOptions::new();
                w.write(true).create_new(true);
                let (_, oh) = mem
                    .create(&c, &rd, &format!("extension-release.{name}"), 0o644, &w)
                    .await
                    .unwrap();
                mem.write_at(&oh, b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n", WriteAt::Offset(0))
                    .await
                    .unwrap();
                mem.release(&oh).await.unwrap();
                (mem, etc)
            }

            // 1. Two-hop symlink targeting protected `/etc/os/homed-keys` via intermediate `/etc/l1`:
            //    `/etc/l1 -> /etc/os/sub`, `/etc/l2 -> /etc/l1/../homed-keys`
            let (mem1, etc1) = build_confext("hop1").await;
            mem1.symlink(&cred, &etc1, "l1", "/etc/os/sub").await.unwrap();
            mem1.symlink(&cred, &etc1, "l2", "/etc/l1/../homed-keys")
                .await
                .unwrap();
            let err = audit_extension_archive(
                mem1.as_ref(),
                ExtensionClass::Confext,
                "hop1",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("multi-hop symlink targeting /etc/os/homed-keys must fail");
            assert!(
                err.contains("forbidden") || err.contains("symlink"),
                "err={err}"
            );

            // 2. Two-hop symlink escaping `/etc` root into `/var/evil`:
            //    `/etc/a/b/c/l1 -> /etc/x`, `/etc/a/b/c/l2 -> l1/../../var/evil`
            let (mem2, etc2) = build_confext("hop2").await;
            let a = mem2.mkdir(&cred, &etc2, "a", 0o755).await.unwrap().handle;
            let b = mem2.mkdir(&cred, &a, "b", 0o755).await.unwrap().handle;
            let cdir = mem2.mkdir(&cred, &b, "c", 0o755).await.unwrap().handle;
            mem2.symlink(&cred, &cdir, "l1", "/etc/x").await.unwrap();
            mem2.symlink(&cred, &cdir, "l2", "l1/../../var/evil")
                .await
                .unwrap();
            let err = audit_extension_archive(
                mem2.as_ref(),
                ExtensionClass::Confext,
                "hop2",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect_err("multi-hop symlink escaping /etc must fail");
            assert!(
                err.contains("forbidden") || err.contains("symlink"),
                "err={err}"
            );

            // 3. Valid internal non-escaping symlink chain succeeds!
            let (mem3, etc3) = build_confext("ok").await;
            let (_, oh) = mem3
                .create(&cred, &etc3, "real.conf", 0o644, &wo)
                .await
                .unwrap();
            mem3.write_at(&oh, b"ok=1\n", WriteAt::Offset(0)).await.unwrap();
            mem3.release(&oh).await.unwrap();
            mem3.symlink(&cred, &etc3, "l1", "real.conf").await.unwrap();
            mem3.symlink(&cred, &etc3, "l2", "l1").await.unwrap();
            audit_extension_archive(
                mem3.as_ref(),
                ExtensionClass::Confext,
                "ok",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect("safe internal symlink chain must pass");
        }));
    }

    #[test]
    fn r2_h3_boot_esp_publisher_pins_locked_absent_and_present() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut cred = Cred::root();
            cred.umask = 0;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. Stage 0/1 captured `Absent`: runtime allows absent, REJECTS post-boot creation!
            let esp_absent = Rc::new(MemFs::new(
                FsId("mem:esp-absent-h3".into()),
                962,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut ctl = NativeExtController {
                esp_fs: Some(Rc::clone(&esp_absent) as Rc<dyn Filesystem>),
                ..NativeExtController::default()
            };
            // Uncaptured ESP MUST fail closed!
            assert!(ctl.load_trusted_publisher_pins().await.is_err());

            ctl.capture_boot_esp_publisher_pins().await.unwrap();
            assert_eq!(
                ctl.boot_esp_publisher_pins,
                Some(BootEspPublisherPinsState::Absent)
            );
            assert!(ctl.load_trusted_publisher_pins().await.unwrap().is_empty());

            // Post-boot attacker writes `/boot/publisher-pins.json` onto writable ESP -> REJECT!
            let (_, oh) = esp_absent
                .create(&cred, &esp_absent.root(), "publisher-pins.json", 0o644, &wo)
                .await
                .unwrap();
            esp_absent
                .write_at(&oh, b"[]", WriteAt::Offset(0))
                .await
                .unwrap();
            esp_absent.release(&oh).await.unwrap();
            let err = ctl
                .load_trusted_publisher_pins()
                .await
                .expect_err("post-boot creation after Absent must fail closed");
            assert!(err.contains("Absent"), "err={err}");

            // 2. Stage 0/1 captured `Present { bytes, sha384 }`: rejects tampering & deletion!
            let esp_present = Rc::new(MemFs::new(
                FsId("mem:esp-present-h3".into()),
                963,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (_, oh) = esp_present
                .create(&cred, &esp_present.root(), "publisher-pins.json", 0o644, &wo)
                .await
                .unwrap();
            esp_present
                .write_at(&oh, b"[]\n", WriteAt::Offset(0))
                .await
                .unwrap();
            esp_present.release(&oh).await.unwrap();

            let mut ctl2 = NativeExtController {
                esp_fs: Some(Rc::clone(&esp_present) as Rc<dyn Filesystem>),
                ..NativeExtController::default()
            };
            ctl2.capture_boot_esp_publisher_pins().await.unwrap();
            assert!(matches!(
                ctl2.boot_esp_publisher_pins,
                Some(BootEspPublisherPinsState::Present { .. })
            ));
            assert!(ctl2.load_trusted_publisher_pins().await.unwrap().is_empty());

            // Tamper with `/boot/publisher-pins.json` -> SHA-384 mismatch MUST fail closed!
            esp_present
                .unlink(&cred, &esp_present.root(), "publisher-pins.json")
                .await
                .unwrap();
            let (_, oh) = esp_present
                .create(&cred, &esp_present.root(), "publisher-pins.json", 0o644, &wo)
                .await
                .unwrap();
            esp_present
                .write_at(&oh, b"  []  \n", WriteAt::Offset(0))
                .await
                .unwrap();
            esp_present.release(&oh).await.unwrap();
            let err = ctl2
                .load_trusted_publisher_pins()
                .await
                .expect_err("tampered /boot/publisher-pins.json must fail closed");
            assert!(err.contains("mismatch"), "err={err}");

            // Delete `/boot/publisher-pins.json` -> MUST fail closed!
            esp_present
                .unlink(&cred, &esp_present.root(), "publisher-pins.json")
                .await
                .unwrap();
            let err = ctl2
                .load_trusted_publisher_pins()
                .await
                .expect_err("deleted /boot/publisher-pins.json must fail closed");
            assert!(err.contains("removed"), "err={err}");
        }));
    }

    #[test]
    fn r2_h4_stage1_defers_non_initrd_selectors_and_stage2_fails_closed_without_os_release() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let host_os = OsRelease::parse_bytes(UNIFIED_HOST_OS_RELEASE.as_bytes()).unwrap();
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let mut cred = Cred::root();
            cred.umask = 0;

            // 1. Stage 1 `verify_early_extra_confexts` with missing `/.extra/confext` MUST NOT
            //    fail for a `/var`-only selector (`os.confext=var-only`).
            let extra_empty = MemFs::new(
                FsId("mem:extra-empty-h4".into()),
                964,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            );
            let ctl = NativeExtController::default();
            let (ver, rej) = ctl
                .verify_early_extra_confexts(
                    &extra_empty,
                    &host_os,
                    None,
                    &[],
                    &["var-only".into()],
                    Rc::clone(&clk),
                    1_700_000_000,
                )
                .await
                .expect("/var-only confext selector must not fail Stage 1");
            assert!(ver.is_empty());
            assert!(rej.is_empty());

            // 2. Tampered candidate present in `/.extra/confext` for a required selector MUST
            //    still fail closed in Stage 1 (`EACCES`).
            let cdir = extra_empty
                .mkdir(&cred, &extra_empty.root(), "confext", 0o755)
                .await
                .unwrap()
                .handle;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = extra_empty
                .create(&cred, &cdir, "early-bad.raw", 0o644, &wo)
                .await
                .unwrap();
            extra_empty
                .write_at(&oh, b"not-a-cowpack", WriteAt::Offset(0))
                .await
                .unwrap();
            extra_empty.release(&oh).await.unwrap();
            let err = ctl
                .verify_early_extra_confexts(
                    &extra_empty,
                    &host_os,
                    None,
                    &[],
                    &["early-bad".into()],
                    Rc::clone(&clk),
                    1_700_000_000,
                )
                .await
                .err()
                .expect("tampered early confext must fail closed");
            assert_eq!(err.errno, Errno::EACCES);

            // 3. Stage 2 `auto_merge_stage2` when immutable `os-release` is missing:
            //    - MUST fail closed when mandatory selectors exist (`sysext` or `confext`),
            //    - succeeds when no mandatory selectors exist.
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:stage2-no-osrel-h4".into()),
                965,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let vfs = Vfs::boot(
                "ext-h4",
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();
            let mut ctl2 = NativeExtController::default();
            assert_eq!(
                ctl2.auto_merge_stage2(
                    &vfs,
                    None,
                    Rc::clone(&clk),
                    false,
                    &["required-tool".into()],
                    &[],
                    1_700_000_000,
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO,
                "Stage 2 must fail closed without os-release when mandatory sysext selector exists"
            );
            assert_eq!(
                ctl2.auto_merge_stage2(
                    &vfs,
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &["required-cfg@1.0".into()],
                    1_700_000_000,
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO,
                "Stage 2 must fail closed without os-release when mandatory confext selector exists"
            );
            ctl2.auto_merge_stage2(
                &vfs,
                None,
                Rc::clone(&clk),
                false,
                &[],
                &[],
                1_700_000_000,
            )
            .await
            .expect("empty selectors may proceed without os-release");
        }));
    }

    #[test]
    fn r2_l11_try_capture_volatile_etc_upper_closes_fd_on_partial_failure() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:l11-fd-leak".into()),
                966,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            let run = root_mem
                .mkdir(&cred, &root_mem.root(), "run", 0o755)
                .await
                .unwrap()
                .handle;
            let osd = root_mem.mkdir(&cred, &run, "os", 0o755).await.unwrap().handle;
            let ev = root_mem
                .mkdir(&cred, &osd, "etc-volatile", 0o700)
                .await
                .unwrap()
                .handle;
            // Create `upper` WITHOUT `work` so the second open fails.
            root_mem.mkdir(&cred, &ev, "upper", 0o700).await.unwrap();

            let vfs = Vfs::boot(
                "ext-l11",
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();

            let mut ctl = NativeExtController::default();
            // Probe initial next FD number before partial failures.
            let probe_before = vfs
                .openat(1, StartAnchor::Root, "/run", abi::O_PATH | abi::O_DIRECTORY, 0)
                .await
                .unwrap();
            vfs.close(1, probe_before).await.unwrap();

            for _ in 0..8 {
                assert!(ctl.try_capture_volatile_etc_upper(&vfs).await.is_none());
            }

            let probe_after = vfs
                .openat(1, StartAnchor::Root, "/run", abi::O_PATH | abi::O_DIRECTORY, 0)
                .await
                .unwrap();
            vfs.close(1, probe_after).await.unwrap();
            assert_eq!(
                probe_before, probe_after,
                "partial volatile upper open must close up_fd without leaking descriptors"
            );
        }));
    }

    #[test]
    fn r2_m18_swap_rollback_failure_clears_degraded_state_and_surfaces_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:m18-rollback".into()),
                967,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            for d in ["usr", "opt", "run", "etc"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&cred, &root_mem.root(), "etc").await.unwrap().handle;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = root_mem
                .create(&cred, &etc_h, "os-release", 0o444, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(&oh, UNIFIED_HOST_OS_RELEASE.as_bytes(), WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();

            let vfs = Vfs::boot(
                "ext-m18",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();

            let mut ctl = NativeExtController::default();
            ctl.ensure_base_layers_captured(&vfs).await.unwrap();

            // Mount a tracked `/usr` overlay, then delete the underlying `/usr` directory AFTER
            // tracking so unmerging `/usr` fails restoring AND rolling back!
            let base_usr = ctl.base_usr.clone().unwrap();
            let (b_usr, f_usr, l_usr) = ctl
                .build_hierarchy_overlay("/usr", Vec::new(), base_usr, None)
                .unwrap();
            ctl.atomic_swap_hierarchy_overlay(&vfs, "/usr", Some((b_usr, f_usr, l_usr)))
                .await
                .unwrap();
            // Also track a non-existent `/opt` mountpoint where restoring fails!
            let base_opt = ctl.base_opt.clone().unwrap();
            let (b_opt, f_opt, l_opt) = ctl
                .build_hierarchy_overlay("/opt", Vec::new(), base_opt, None)
                .unwrap();
            ctl.atomic_swap_hierarchy_overlay(&vfs, "/opt", Some((b_opt, f_opt, l_opt)))
                .await
                .unwrap();
            ctl.sysext_merged = true;
            ctl.active_sysext.push(ActiveExtInfo {
                name: "demo".into(),
                version: "1.0".into(),
                path: "/var/lib/extensions/demo.raw".into(),
                source_dir: "/var/lib/extensions".into(),
                hierarchies: vec!["/usr".into(), "/opt".into()],
                scope: vec![ExtensionScope::System],
                reload_manager: false,
                root_digest_sha384: "00".repeat(48),
                publisher: "test".into(),
            });

            // Remove `/opt` directory on the underlying root so after detaching `/opt` overlay,
            // both the replacement mount AND restoring `old` fail with ENOENT!
            root_mem.rmdir(&cred, &root_mem.root(), "opt").await.unwrap();
            let err = ctl
                .unmerge_class(&vfs, ExtensionClass::Sysext, false)
                .await
                .expect_err("failed rollback must return degraded error");
            assert!(
                err.to_string().contains("rollback failed"),
                "rollback error must not be discarded: {err}"
            );
            assert!(
                !ctl.sysext_merged && ctl.active_sysext.is_empty(),
                "degraded rollback must clear stale active_sysext state"
            );
            assert!(
                !ctl.overlay_mounts.contains_key("/opt"),
                "failed restore must not retain stale detached MountId"
            );
        }));
    }

    fn build_signed_test_ddi(
        kind: DdiKind,
        slug: &str,
        version: &str,
        entries: &[os_cowfs::CowPackEntry],
        now_u64: u64,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        use os_cowfs::{CowPackOptions, pack_entries_to_cowpack_vec};
        use os_image::{CatalogDdiManifestV4, CatalogScope};

        let mldsa_seed = [0x82u8; 32];
        let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
            "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
             61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
             6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
             a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
        )
        .expect("valid test SLH-DSA secret key");
        let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
        let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
        let pub_key_id = "r3-ext-pub-k1".to_string();
        let pin = PublisherPin {
            key_id: pub_key_id.clone(),
            mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
            slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
            scope: CatalogScope::Private,
            publisher: "r3-ext-pub".into(),
            revoked: false,
        };
        let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
        let (raw, res) = pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
        let manifest = CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            publisher: "r3-ext-pub".into(),
            scope: CatalogScope::Private,
            kind,
            slug: slug.into(),
            version: version.into(),
            publisher_key_id: pub_key_id,
            key_epoch: 1,
            root_digest_sha384: res.root_digest.to_hex(),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw.len() as u64),
            created_at: Some(now_u64),
            release_seq: None,
        };
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let sig = os_image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
        let sig_json = serde_json::to_vec(&sig).unwrap();
        (raw, manifest_json, sig_json, pins_json)
    }

    fn mk_pack_file(path: &str, mode: u16, content: &[u8]) -> os_cowfs::CowPackEntry {
        os_cowfs::CowPackEntry {
            path: path.to_string(),
            kind: os_cowfs::CowPackEntryKind::File(content.to_vec()),
            mode,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec { sec: 0, nsec: 0 },
            xattrs: BTreeMap::new(),
        }
    }

    fn mk_pack_symlink(path: &str, target: &str) -> os_cowfs::CowPackEntry {
        os_cowfs::CowPackEntry {
            path: path.to_string(),
            kind: os_cowfs::CowPackEntryKind::Symlink(target.to_string()),
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec { sec: 0, nsec: 0 },
            xattrs: BTreeMap::new(),
        }
    }

    async fn write_root_mem_file(mem: &MemFs, dir: &Handle, name: &str, mode: u16, data: &[u8]) {
        let mut cred = Cred::root();
        cred.umask = 0;
        let mut wo = OpenOptions::new();
        wo.write(true).create_new(true);
        let (_, oh) = mem.create(&cred, dir, name, mode, &wo).await.unwrap();
        mem.write_at(&oh, data, WriteAt::Offset(0)).await.unwrap();
        mem.release(&oh).await.unwrap();
    }

    #[test]
    fn r3_h4_ext_ctl_does_not_lock_stage2_auto_merge_while_var_fstab_pending() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let now_u64 = 1_700_000_000u64;
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (var_raw, var_man, var_sig, pins_json) = build_signed_test_ddi(
                DdiKind::Sysext,
                "20-netvar-tool",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/usr/lib/extension-release.d/extension-release.20-netvar-tool",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_file("/usr/bin/netvar-hello", 0o755, b"#!/bin/sh\necho hi\n"),
                ],
                now_u64,
            );

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-h4-root".into()),
                968,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            for d in ["etc", "usr", "opt", "var", "run", "dev"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&cred, &root_mem.root(), "etc").await.unwrap().handle;
            let trust_h = root_mem.mkdir(&cred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            write_root_mem_file(
                &root_mem,
                &etc_h,
                "os-release",
                0o444,
                UNIFIED_HOST_OS_RELEASE.as_bytes(),
            )
            .await;
            write_root_mem_file(&root_mem, &trust_h, "publisher-pins.json", 0o444, &pins_json)
                .await;
            // `/etc/fstab` declares `/var` as a `_netdev` mount not yet mounted!
            write_root_mem_file(
                &root_mem,
                &etc_h,
                "fstab",
                0o644,
                b"remote:/var /var cloud _netdev,defaults 0 0\n",
            )
            .await;
            let dev_h = root_mem.lookup(&cred, &root_mem.root(), "dev").await.unwrap().handle;
            root_mem
                .mknod(&cred, &dev_h, "ext-ctl", (abi::S_IFCHR | 0o600) as u16, EXT_CTL_RDEV)
                .await
                .unwrap();

            let vfs = Vfs::boot(
                "ext-r3-h4",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();

            let mut ctl = NativeExtController::default();
            ctl.ensure_base_layers_captured(&vfs).await.unwrap();
            ctl.record_stage1_early_confexts(vec![ActiveExtInfo {
                name: "10-early".into(),
                version: "1.0.0".into(),
                path: "/.extra/confext/10-early_1.0.0.raw".into(),
                source_dir: "/.extra/confext".into(),
                hierarchies: vec!["/etc".into()],
                scope: vec![ExtensionScope::Initrd],
                reload_manager: false,
                root_digest_sha384: "00".repeat(48),
                publisher: "r3-ext-pub".into(),
            }]);

            let fd = vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Before `_netdev` `/var` mounts: MUST return `EAGAIN`, MUST NOT lock
            //    `stage2_auto_merge_done = true`, and MUST NOT wipe Stage 1 early confext state!
            let err = ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    fd,
                    EXT_IOC_STAGE2_AUTO_MERGE,
                    serde_json::json!({}),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect_err("Stage 2 auto-merge must defer while _netdev /var is unmounted");
            assert_eq!(err.errno, Errno::EAGAIN);
            assert!(!ctl.stage2_auto_merge_done);
            assert!(
                ctl.confext_merged && ctl.active_confext.len() == 1,
                "deferred Stage 2 auto-merge must preserve Stage 1 early confexts"
            );

            // 2. Mount `/var` carrying `/var/lib/extensions/20-netvar-tool`!
            let var_mem = Rc::new(MemFs::new(
                FsId("mem:r3-h4-var".into()),
                969,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let lib_h = var_mem.mkdir(&cred, &var_mem.root(), "lib", 0o755).await.unwrap().handle;
            let ext_h = var_mem
                .mkdir(&cred, &lib_h, "extensions", 0o755)
                .await
                .unwrap()
                .handle;
            write_root_mem_file(&var_mem, &ext_h, "20-netvar-tool_1.0.0.raw", 0o644, &var_raw).await;
            write_root_mem_file(
                &var_mem,
                &ext_h,
                "20-netvar-tool_1.0.0.manifest.json",
                0o644,
                &var_man,
            )
            .await;
            write_root_mem_file(&var_mem, &ext_h, "20-netvar-tool_1.0.0.sig.json", 0o644, &var_sig)
                .await;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &cred,
                Rc::new(MountBacking::new(var_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
                "remote:/var",
                "/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // 3. Now `EXT_IOC_STAGE2_AUTO_MERGE` succeeds, discovers `/var` sysext, and locks done!
            let resp = ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    fd,
                    EXT_IOC_STAGE2_AUTO_MERGE,
                    serde_json::json!({}),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("Stage 2 auto-merge must succeed once /var is mounted");
            assert_eq!(resp, serde_json::json!({ "merged": true }));
            assert!(ctl.stage2_auto_merge_done);
            assert_eq!(ctl.active_sysext.len(), 1);
            assert_eq!(ctl.active_sysext[0].name, "20-netvar-tool");
            assert!(
                vfs.statat(1, StartAnchor::Root, "/usr/bin/netvar-hello", false)
                    .await
                    .is_ok()
            );
            vfs.close(1, fd).await.unwrap();
        }));
    }

    #[test]
    fn r3_h5_mandatory_initrd_only_confext_selector_succeeds_in_stage2() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let now_u64 = 1_700_000_000u64;
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (early_raw, early_man, early_sig, pins_json) = build_signed_test_ddi(
                DdiKind::Confext,
                "10-early-initrd",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.10-early-initrd",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=initrd\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_file("/etc/early-only.conf", 0o644, b"early=1\n"),
                ],
                now_u64,
            );
            let (sys_raw, sys_man, sys_sig, _) = build_signed_test_ddi(
                DdiKind::Confext,
                "20-sys-cfg",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.20-sys-cfg",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_file("/etc/sys-cfg.conf", 0o644, b"sys=1\n"),
                ],
                now_u64,
            );
            let (extra_raw, extra_man, extra_sig, _) = build_signed_test_ddi(
                DdiKind::Confext,
                "99-unselected",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.99-unselected",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_file("/etc/unselected.conf", 0o644, b"no=1\n"),
                ],
                now_u64,
            );

            let host_os = test_host_os();
            let mut cred = Cred::root();
            cred.umask = 0;

            // 1. Stage 1 verifies initrd-only mandatory confext `10-early-initrd@1.0.0`.
            let extra_fs = MemFs::new(
                FsId("mem:r3-h5-extra".into()),
                970,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            );
            let cdir = extra_fs
                .mkdir(&cred, &extra_fs.root(), "confext", 0o755)
                .await
                .unwrap()
                .handle;
            write_root_mem_file(&extra_fs, &cdir, "10-early-initrd_1.0.0.raw", 0o644, &early_raw)
                .await;
            write_root_mem_file(
                &extra_fs,
                &cdir,
                "10-early-initrd_1.0.0.manifest.json",
                0o644,
                &early_man,
            )
            .await;
            write_root_mem_file(
                &extra_fs,
                &cdir,
                "10-early-initrd_1.0.0.sig.json",
                0o644,
                &early_sig,
            )
            .await;

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-h5-root".into()),
                971,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&cred, &root_mem.root(), "etc").await.unwrap().handle;
            let trust_h = root_mem.mkdir(&cred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            write_root_mem_file(
                &root_mem,
                &etc_h,
                "os-release",
                0o444,
                UNIFIED_HOST_OS_RELEASE.as_bytes(),
            )
            .await;
            write_root_mem_file(&root_mem, &trust_h, "publisher-pins.json", 0o444, &pins_json)
                .await;

            let var_h = root_mem.lookup(&cred, &root_mem.root(), "var").await.unwrap().handle;
            let lib_h = root_mem.mkdir(&cred, &var_h, "lib", 0o755).await.unwrap().handle;
            let conf_h = root_mem
                .mkdir(&cred, &lib_h, "confexts", 0o755)
                .await
                .unwrap()
                .handle;
            for (n, raw, man, sig) in [
                ("20-sys-cfg_1.0.0", &sys_raw, &sys_man, &sys_sig),
                ("99-unselected_1.0.0", &extra_raw, &extra_man, &extra_sig),
            ] {
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.raw"), 0o644, raw).await;
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.manifest.json"), 0o644, man)
                    .await;
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.sig.json"), 0o644, sig)
                    .await;
            }

            let vfs = Vfs::boot(
                "ext-r3-h5",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();

            let mut ctl = NativeExtController::default();
            ctl.ensure_base_layers_captured(&vfs).await.unwrap();
            let pins = ctl.load_trusted_publisher_pins().await.unwrap();
            let policy_sels = vec!["10-early-initrd@1.0.0".to_string(), "20-sys-cfg".to_string()];
            let (verified_early, _) = ctl
                .verify_early_extra_confexts(
                    &extra_fs,
                    &host_os,
                    None,
                    &pins,
                    &policy_sels,
                    Rc::clone(&clk),
                    now_u64,
                )
                .await
                .expect("Stage 1 must verify initrd-only confext");
            assert_eq!(verified_early.len(), 1);
            ctl.record_stage1_early_confexts(
                verified_early.into_iter().map(|v| v.info).collect(),
            );
            assert_eq!(
                ctl.stage1_satisfied_initrd_confexts.get("10-early-initrd").map(String::as_str),
                Some("1.0.0")
            );

            // 2. Stage 2 `auto_merge_stage2` with mandatory `10-early-initrd@1.0.0` + `20-sys-cfg`
            //    MUST SUCCEED (NOT fail `ENOENT` on initrd-only `10-early-initrd`!), merge
            //    `20-sys-cfg`, and NOT merge unselected `99-unselected`!
            ctl.auto_merge_stage2(
                &vfs,
                None,
                Rc::clone(&clk),
                false,
                &[],
                &policy_sels,
                now_u64,
            )
            .await
            .expect("R3-H5: Stage 2 must not fail ENOENT on Stage-1-satisfied initrd-only confext");
            assert_eq!(ctl.active_confext.len(), 1);
            assert_eq!(ctl.active_confext[0].name, "20-sys-cfg");
            assert!(
                vfs.statat(1, StartAnchor::Root, "/etc/sys-cfg.conf", false)
                    .await
                    .is_ok()
            );
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, "/etc/unselected.conf", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // 3. A still-missing Stage 2 system selector MUST still fail closed (`ENOENT`), and a
            //    mismatched pin version for the initrd-only selector MUST fail closed (`EACCES`)!
            assert_eq!(
                ctl.auto_merge_stage2(
                    &vfs,
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &["10-early-initrd".into(), "missing-sys".into()],
                    now_u64,
                )
                .await
                .unwrap_err()
                .errno,
                Errno::ENOENT
            );
            assert_eq!(
                ctl.auto_merge_stage2(
                    &vfs,
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &["10-early-initrd@9.9.9".into()],
                    now_u64,
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES
            );
        }));
    }

    #[test]
    fn r3_h10_composed_cross_layer_and_base_symlink_chains_rejected() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut cred = Cred::root();
            cred.umask = 0;

            // Helper to create a clean confext MemFs with extension-release.<name>.
            async fn mk_confext(name: &str) -> (Rc<MemFs>, Handle) {
                let fs = Rc::new(MemFs::new(
                    FsId(format!("mem:r3-h10-{name}")),
                    972,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let mut c = Cred::root();
                c.umask = 0;
                let etc = fs.mkdir(&c, &fs.root(), "etc", 0o755).await.unwrap().handle;
                let erd = fs
                    .mkdir(&c, &etc, "extension-release.d", 0o755)
                    .await
                    .unwrap()
                    .handle;
                write_root_mem_file(
                    &fs,
                    &erd,
                    &format!("extension-release.{name}"),
                    0o644,
                    b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                )
                .await;
                (fs, etc)
            }

            let host_os = test_host_os();

            // 1. Cross-extension chain escaping `/etc` into `/var/evil`:
            //    - `10-base` has `/etc/a/b/l1 -> /etc/x` (passes single-archive audit!)
            //    - `90-override` has `/etc/a/b/l2 -> l1/../../var/evil` (passes single-archive audit!)
            let (ext_low, etc_low) = mk_confext("10-base").await;
            let a_low = ext_low.mkdir(&cred, &etc_low, "a", 0o755).await.unwrap().handle;
            let b_low = ext_low.mkdir(&cred, &a_low, "b", 0o755).await.unwrap().handle;
            ext_low.symlink(&cred, &b_low, "l1", "/etc/x").await.unwrap();
            audit_extension_archive(
                ext_low.as_ref(),
                ExtensionClass::Confext,
                "10-base",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect("10-base passes single-archive audit");

            let (ext_hi, etc_hi) = mk_confext("90-override").await;
            let a_hi = ext_hi.mkdir(&cred, &etc_hi, "a", 0o755).await.unwrap().handle;
            let b_hi = ext_hi.mkdir(&cred, &a_hi, "b", 0o755).await.unwrap().handle;
            ext_hi
                .symlink(&cred, &b_hi, "l2", "l1/../../var/evil")
                .await
                .unwrap();
            audit_extension_archive(
                ext_hi.as_ref(),
                ExtensionClass::Confext,
                "90-override",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect("90-override passes single-archive audit");

            let ctl = NativeExtController::default();
            let err = ctl
                .audit_composed_symlinks(
                    ExtensionClass::Confext,
                    &[
                        Rc::clone(&ext_hi) as Rc<dyn Filesystem>,
                        Rc::clone(&ext_low) as Rc<dyn Filesystem>,
                    ],
                )
                .await
                .expect_err("R3-H10: cross-extension escape chain must be rejected");
            assert_eq!(err.errno, Errno::EACCES);

            // 2. Cross-extension chain reaching protected `/etc/os/homed-keys`:
            let (ext_p1, etc_p1) = mk_confext("10-prot").await;
            ext_p1.symlink(&cred, &etc_p1, "l1", "/etc/os/sub").await.unwrap();
            let (ext_p2, etc_p2) = mk_confext("90-prot").await;
            ext_p2
                .symlink(&cred, &etc_p2, "l2", "l1/../homed-keys")
                .await
                .unwrap();
            assert_eq!(
                ctl.audit_composed_symlinks(
                    ExtensionClass::Confext,
                    &[
                        Rc::clone(&ext_p2) as Rc<dyn Filesystem>,
                        Rc::clone(&ext_p1) as Rc<dyn Filesystem>,
                    ],
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES
            );

            // 3. Whiteout in higher layer (`90-prot`) removing lower symlink `/etc/l1` breaks the
            //    chain so `/etc/l2 -> l1/../homed-keys` resolves harmlessly to `/etc/homed-keys`!
            ext_p2
                .mknod(&cred, &etc_p2, "l1", abi::S_IFCHR as u16, "0:0")
                .await
                .unwrap();
            ctl.audit_composed_symlinks(
                ExtensionClass::Confext,
                &[
                    Rc::clone(&ext_p2) as Rc<dyn Filesystem>,
                    Rc::clone(&ext_p1) as Rc<dyn Filesystem>,
                ],
            )
            .await
            .expect("whiteout removing lower symlink must be respected by composed audit");

            // 4. Base-layer symlink chained with extension symlink:
            //    Base `/usr` has legitimate `/usr/lib64 -> lib` (must NOT break benign sysext!),
            //    while malicious sysext `/usr/bin/bad -> /usr/lib64/os-release` MUST be rejected!
            let base_usr_fs = Rc::new(MemFs::new(
                FsId("mem:r3-h10-base-usr".into()),
                973,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let base_usr_h = base_usr_fs
                .mkdir(&cred, &base_usr_fs.root(), "usr", 0o755)
                .await
                .unwrap()
                .handle;
            base_usr_fs
                .mkdir(&cred, &base_usr_h, "lib", 0o755)
                .await
                .unwrap();
            base_usr_fs
                .symlink(&cred, &base_usr_h, "lib64", "lib")
                .await
                .unwrap();
            let base_etc_fs = Rc::new(MemFs::new(
                FsId("mem:r3-h10-base-etc".into()),
                974,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let base_etc_h = base_etc_fs
                .mkdir(&cred, &base_etc_fs.root(), "etc", 0o755)
                .await
                .unwrap()
                .handle;
            base_etc_fs
                .symlink(&cred, &base_etc_h, "mtab", "/proc/self/mounts")
                .await
                .unwrap();

            let ctl_base = NativeExtController {
                base_usr: Some(OverlayLayer {
                    fs: base_usr_fs as Rc<dyn Filesystem>,
                    root: base_usr_h,
                    label: "base:/usr".into(),
                }),
                base_etc: Some(OverlayLayer {
                    fs: base_etc_fs as Rc<dyn Filesystem>,
                    root: base_etc_h,
                    label: "base:/etc".into(),
                }),
                ..NativeExtController::default()
            };

            let (good_sys, good_bin) = build_base_sysext_memfs("good").await;
            good_sys
                .symlink(&cred, &good_bin, "tool", "/usr/bin/coreutils")
                .await
                .unwrap();
            ctl_base
                .audit_composed_symlinks(
                    ExtensionClass::Sysext,
                    &[good_sys as Rc<dyn Filesystem>],
                )
                .await
                .expect("benign sysext must pass even with base /usr/lib64 -> lib");

            let (bad_sys, bad_bin) = build_base_sysext_memfs("bad").await;
            bad_sys
                .symlink(&cred, &bad_bin, "steal", "/usr/lib64/os-release")
                .await
                .unwrap();
            audit_extension_archive(
                bad_sys.as_ref(),
                ExtensionClass::Sysext,
                "bad",
                &host_os,
                ExtensionScope::System,
            )
            .await
            .expect("single-archive audit alone cannot see base /usr/lib64");
            assert_eq!(
                ctl_base
                    .audit_composed_symlinks(
                        ExtensionClass::Sysext,
                        &[bad_sys as Rc<dyn Filesystem>],
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES,
                "R3-H10: sysext chaining through base /usr/lib64 -> lib to /usr/lib/os-release must fail"
            );

            let (bad_conf, bad_etc) = mk_confext("bad-mtab").await;
            bad_conf
                .symlink(&cred, &bad_etc, "sneaky", "/etc/mtab")
                .await
                .unwrap();
            assert_eq!(
                ctl_base
                    .audit_composed_symlinks(
                        ExtensionClass::Confext,
                        &[bad_conf as Rc<dyn Filesystem>],
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES,
                "R3-H10: confext chaining through base /etc/mtab -> /proc/self/mounts must fail"
            );

            // End-to-end `apply_merge_or_refresh` rejects composed cross-layer symlinks via signed archives!
            let now_u64 = 1_700_000_000u64;
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (raw1, man1, sig1, pins_json) = build_signed_test_ddi(
                DdiKind::Confext,
                "10-chain-a",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.10-chain-a",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_symlink("/etc/l1", "/etc/os/sub"),
                ],
                now_u64,
            );
            let (raw2, man2, sig2, _) = build_signed_test_ddi(
                DdiKind::Confext,
                "90-chain-b",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.90-chain-b",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_symlink("/etc/l2", "l1/../homed-keys"),
                ],
                now_u64,
            );
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-h10-e2e".into()),
                975,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&cred, &root_mem.root(), "etc").await.unwrap().handle;
            let trust_h = root_mem.mkdir(&cred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            write_root_mem_file(
                &root_mem,
                &etc_h,
                "os-release",
                0o444,
                UNIFIED_HOST_OS_RELEASE.as_bytes(),
            )
            .await;
            write_root_mem_file(&root_mem, &trust_h, "publisher-pins.json", 0o444, &pins_json)
                .await;
            let var_h = root_mem.lookup(&cred, &root_mem.root(), "var").await.unwrap().handle;
            let lib_h = root_mem.mkdir(&cred, &var_h, "lib", 0o755).await.unwrap().handle;
            let conf_h = root_mem
                .mkdir(&cred, &lib_h, "confexts", 0o755)
                .await
                .unwrap()
                .handle;
            for (n, raw, man, sig) in [
                ("10-chain-a_1.0.0", &raw1, &man1, &sig1),
                ("90-chain-b_1.0.0", &raw2, &man2, &sig2),
            ] {
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.raw"), 0o644, raw).await;
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.manifest.json"), 0o644, man)
                    .await;
                write_root_mem_file(&root_mem, &conf_h, &format!("{n}.sig.json"), 0o644, sig)
                    .await;
            }
            let vfs = Vfs::boot(
                "ext-r3-h10-e2e",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();
            let mut ctl_e2e = NativeExtController::default();
            ctl_e2e.ensure_base_layers_captured(&vfs).await.unwrap();
            let err = ctl_e2e
                .apply_merge_or_refresh(
                    &vfs,
                    ExtensionClass::Confext,
                    None,
                    &[],
                    clk,
                    false,
                    now_u64,
                    false,
                    true,
                )
                .await
                .expect_err("apply_merge_or_refresh must reject composed cross-layer symlink chain");
            assert_eq!(err.errno, Errno::EACCES);
            assert!(!ctl_e2e.confext_merged);
        }));
    }

    #[test]
    fn r3_m4_opt_private_restore_detach_failure_surfaces_rollback_error_and_keeps_tracking() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m4-root".into()),
                976,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            for d in ["opt", "run"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let opt_h = root_mem.lookup(&cred, &root_mem.root(), "opt").await.unwrap().handle;
            root_mem.mkdir(&cred, &opt_h, "private", 0o755).await.unwrap();

            let vfs = Vfs::boot(
                "ext-r3-m4",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();

            let mut ctl = NativeExtController::default();
            ctl.ensure_base_layers_captured(&vfs).await.unwrap();

            // Mount initial `/opt` overlay and a `/opt/private` tmpfs child mount.
            let base_opt = ctl.base_opt.clone().unwrap();
            let (b_old, f_old, l_old) = ctl
                .build_hierarchy_overlay("/opt", Vec::new(), base_opt, None)
                .unwrap();
            ctl.atomic_swap_hierarchy_overlay(&vfs, "/opt", Some((b_old, f_old, l_old)))
                .await
                .unwrap();
            let old_mid = ctl.overlay_mounts["/opt"].mount_id;

            let priv_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m4-priv".into()),
                977,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &cred,
                Rc::new(MountBacking::new(priv_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
                "tmpfs",
                "/opt/private",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // Build a replacement `/opt` overlay whose base lacks `private/` so restoring
            // `/opt/private` fails with ENOENT, AND inject detach failure (`EBUSY`) on the new `/opt`!
            let no_priv_fs = Rc::new(MemFs::new(
                FsId("mem:r3-m4-no-priv".into()),
                978,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let no_priv_opt = no_priv_fs
                .mkdir(&cred, &no_priv_fs.root(), "opt", 0o755)
                .await
                .unwrap()
                .handle;
            let (b_new, f_new, l_new) = ctl
                .build_hierarchy_overlay(
                    "/opt",
                    Vec::new(),
                    OverlayLayer {
                        fs: no_priv_fs as Rc<dyn Filesystem>,
                        root: no_priv_opt,
                        label: "no-priv:/opt".into(),
                    },
                    None,
                )
                .unwrap();
            ctl.fail_opt_private_restore_detach = Some(Errno::EBUSY);
            let fail = ctl
                .atomic_swap_hierarchy_overlay(&vfs, "/opt", Some((b_new, f_new, l_new)))
                .await
                .err()
                .expect("failed /opt/private restore with detach failure must return SwapFailure");
            assert!(
                fail.rollback_errors
                    .iter()
                    .any(|e| e.contains("detach failed new /opt")),
                "detach rollback failure must be recorded explicitly: {:?}",
                fail.rollback_errors
            );
            let tracked = ctl
                .overlay_mounts
                .get("/opt")
                .expect("tracking for still-attached new /opt mount must NOT be dropped");
            assert_ne!(
                tracked.mount_id, old_mid,
                "must keep tracking the actually-attached new mount without over-stacking prev"
            );
        }));
    }

    #[test]
    fn r4_h9_r4_m20_r4_m21_composed_symlink_inode_collision_volatile_upper_and_v_dir_mounts() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut cred = Cred::root();
            cred.umask = 0;

            // 1. R4-M20: `is_var_extension_mount_target` MUST match `.v` version directories under
            //    `/var/lib/extensions/` and `/var/lib/confexts/`, while excluding unrelated siblings.
            assert!(is_var_extension_mount_target("/var"));
            assert!(is_var_extension_mount_target("/var/lib"));
            assert!(is_var_extension_mount_target("/var/lib/extensions"));
            assert!(is_var_extension_mount_target("/var/lib/confexts"));
            assert!(is_var_extension_mount_target(
                "/var/lib/extensions/myext.raw.v"
            ));
            assert!(is_var_extension_mount_target(
                "/var/lib/confexts/10-corp.raw.v"
            ));
            assert!(!is_var_extension_mount_target("/var/lib/extensions-other"));
            assert!(!is_var_extension_mount_target("/var/lib/os"));

            // 2. R4-H9 (#1): `/usr` (separate DPS volume) and `/opt` (root volume) base directories
            //    with IDENTICAL colliding inode numbers MUST NOT skip each other in `seen_dirs`!
            let dps_usr_fs = Rc::new(MemFs::new(
                FsId("cowfs:dps-usr".into()),
                981,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let root_opt_fs = Rc::new(MemFs::new(
                FsId("cowfs:root-vol".into()),
                982,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let base_usr_h = dps_usr_fs
                .mkdir(&cred, &dps_usr_fs.root(), "usr", 0o755)
                .await
                .unwrap()
                .handle;
            let base_opt_h = root_opt_fs
                .mkdir(&cred, &root_opt_fs.root(), "opt", 0o755)
                .await
                .unwrap()
                .handle;
            // Prove the two base directories literally have the EXACT same inode number!
            assert_eq!(
                base_usr_h.node.ino, base_opt_h.node.ino,
                "test setup must reproduce colliding directory inodes across separate /usr and /opt volumes"
            );
            let usr_sub = dps_usr_fs
                .mkdir(&cred, &base_usr_h, "sub", 0o755)
                .await
                .unwrap()
                .handle;
            let opt_sub = root_opt_fs
                .mkdir(&cred, &base_opt_h, "sub", 0o755)
                .await
                .unwrap()
                .handle;
            assert_eq!(usr_sub.node.ino, opt_sub.node.ino);
            // Put an escape symlink inside `/opt/sub` on the root volume.
            root_opt_fs
                .symlink(&cred, &opt_sub, "escape", "/var/secret")
                .await
                .unwrap();

            let ctl_collide = NativeExtController {
                base_usr: Some(OverlayLayer {
                    fs: dps_usr_fs as Rc<dyn Filesystem>,
                    root: base_usr_h,
                    label: "base:/usr".into(),
                }),
                base_opt: Some(OverlayLayer {
                    fs: root_opt_fs as Rc<dyn Filesystem>,
                    root: base_opt_h,
                    label: "base:/opt".into(),
                }),
                ..NativeExtController::default()
            };
            let ext_opt_chain = Rc::new(MemFs::new(
                FsId("mem:r4-h9-sysext".into()),
                983,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let ext_opt_h = ext_opt_chain
                .mkdir(&cred, &ext_opt_chain.root(), "opt", 0o755)
                .await
                .unwrap()
                .handle;
            let ext_opt_bin = ext_opt_chain
                .mkdir(&cred, &ext_opt_h, "bin", 0o755)
                .await
                .unwrap()
                .handle;
            ext_opt_chain
                .symlink(&cred, &ext_opt_bin, "steal", "/opt/sub/escape")
                .await
                .unwrap();
            assert_eq!(
                ctl_collide
                    .audit_composed_symlinks(
                        ExtensionClass::Sysext,
                        &[ext_opt_chain as Rc<dyn Filesystem>],
                    )
                    .await
                    .expect_err("R4-H9: /opt base symlink must NOT be skipped due to /usr inode collision")
                    .errno,
                Errno::EACCES
            );

            // 3. R4-H9 (#2): Existing volatile `/etc` upper layer entries MUST be audited together
            //    with extension layers BEFORE attaching the overlay (catching BOTH ext -> volatile
            //    AND volatile -> ext chains)!
            let vol_fs = Rc::new(MemFs::new(
                FsId("tmpfs:r4-h9-vol-etc".into()),
                984,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let vol_upper = vol_fs
                .mkdir(&cred, &vol_fs.root(), "upper", 0o755)
                .await
                .unwrap()
                .handle;
            let vol_work = vol_fs
                .mkdir(&cred, &vol_fs.root(), "work", 0o755)
                .await
                .unwrap()
                .handle;
            vol_fs
                .symlink(&cred, &vol_upper, "vlink", "/etc/os/sub")
                .await
                .unwrap();
            let overlay_upper = OverlayUpper {
                fs: Rc::clone(&vol_fs) as Rc<dyn Filesystem>,
                upper_root: vol_upper.clone(),
                work_root: vol_work,
            };

            let ext_chain_vol = Rc::new(MemFs::new(
                FsId("mem:r4-h9-confext-vol".into()),
                985,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let ext_etc = ext_chain_vol
                .mkdir(&cred, &ext_chain_vol.root(), "etc", 0o755)
                .await
                .unwrap()
                .handle;
            ext_chain_vol
                .symlink(&cred, &ext_etc, "sneaky", "vlink/../homed-keys")
                .await
                .unwrap();

            let ctl_vol = NativeExtController::default();
            // Without volatile upper, `vlink/../homed-keys` resolves harmlessly to `/etc/homed-keys`.
            ctl_vol
                .audit_composed_symlinks_with_upper(
                    ExtensionClass::Confext,
                    &[Rc::clone(&ext_chain_vol) as Rc<dyn Filesystem>],
                    None,
                )
                .await
                .expect("without volatile upper, /etc/sneaky resolves harmlessly");
            // With volatile upper present, `/etc/sneaky -> vlink/../homed-keys` chains through
            // volatile `/etc/vlink -> /etc/os/sub` to protected `/etc/os/homed-keys` -> EACCES!
            assert_eq!(
                ctl_vol
                    .audit_composed_symlinks_with_upper(
                        ExtensionClass::Confext,
                        &[ext_chain_vol as Rc<dyn Filesystem>],
                        Some(&overlay_upper),
                    )
                    .await
                    .expect_err("R4-H9: extension chaining through volatile upper symlink must fail EACCES")
                    .errno,
                Errno::EACCES
            );

            // End-to-end `apply_merge_or_refresh` in `volatile_mode = true` MUST capture
            // `/run/os/etc-volatile/upper` and reject chaining BEFORE attaching `/etc` overlay!
            let now_u64 = 1_700_000_000u64;
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (raw_v, man_v, sig_v, pins_json) = build_signed_test_ddi(
                DdiKind::Confext,
                "10-vol-chain",
                "1.0.0",
                &[
                    mk_pack_file(
                        "/etc/extension-release.d/extension-release.10-vol-chain",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_pack_symlink("/etc/sneaky", "vlink/../homed-keys"),
                ],
                now_u64,
            );
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r4-h9-e2e".into()),
                986,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "run"] {
                root_mem
                    .mkdir(&cred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&cred, &root_mem.root(), "etc").await.unwrap().handle;
            let trust_h = root_mem.mkdir(&cred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            write_root_mem_file(
                &root_mem,
                &etc_h,
                "os-release",
                0o444,
                UNIFIED_HOST_OS_RELEASE.as_bytes(),
            )
            .await;
            write_root_mem_file(&root_mem, &trust_h, "publisher-pins.json", 0o444, &pins_json)
                .await;
            let var_h = root_mem.lookup(&cred, &root_mem.root(), "var").await.unwrap().handle;
            let lib_h = root_mem.mkdir(&cred, &var_h, "lib", 0o755).await.unwrap().handle;
            let conf_h = root_mem.mkdir(&cred, &lib_h, "confexts", 0o755).await.unwrap().handle;
            write_root_mem_file(&root_mem, &conf_h, "10-vol-chain_1.0.0.raw", 0o644, &raw_v).await;
            write_root_mem_file(
                &root_mem,
                &conf_h,
                "10-vol-chain_1.0.0.manifest.json",
                0o644,
                &man_v,
            )
            .await;
            write_root_mem_file(
                &root_mem,
                &conf_h,
                "10-vol-chain_1.0.0.sig.json",
                0o644,
                &sig_v,
            )
            .await;
            // Pre-populate `/run/os/etc-volatile/upper/vlink -> /etc/os/sub` before merge!
            let run_h = root_mem.lookup(&cred, &root_mem.root(), "run").await.unwrap().handle;
            let run_os = root_mem.mkdir(&cred, &run_h, "os", 0o755).await.unwrap().handle;
            let vol_dir = root_mem.mkdir(&cred, &run_os, "etc-volatile", 0o700).await.unwrap().handle;
            let e2e_upper = root_mem.mkdir(&cred, &vol_dir, "upper", 0o755).await.unwrap().handle;
            root_mem.mkdir(&cred, &vol_dir, "work", 0o755).await.unwrap();
            root_mem
                .symlink(&cred, &e2e_upper, "vlink", "/etc/os/sub")
                .await
                .unwrap();

            let vfs = Vfs::boot(
                "ext-r4-h9-e2e",
                Rc::new(MountBacking::new(
                    Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();
            let mut ctl_e2e = NativeExtController::default();
            ctl_e2e.ensure_base_layers_captured(&vfs).await.unwrap();
            let err = ctl_e2e
                .apply_merge_or_refresh(
                    &vfs,
                    ExtensionClass::Confext,
                    None,
                    &[],
                    Rc::clone(&clk),
                    true,
                    now_u64,
                    false,
                    false,
                )
                .await
                .expect_err("R4-H9: volatile apply_merge_or_refresh must reject volatile upper symlink chain BEFORE attaching overlay");
            assert_eq!(err.errno, Errno::EACCES);
            assert!(
                !ctl_e2e.overlay_mounts.contains_key("/etc"),
                "R4-H9: failed audit must NOT attach /etc overlay"
            );

            // 4. R4-M21: Link-free extension on a deep base (> MAX_EXT_TREE_DEPTH = 64) AND
            //    benign extension alongside an unrelated immutable base-only symlink loop MUST pass!
            let deep_base = Rc::new(MemFs::new(
                FsId("mem:r4-m21-deep-base".into()),
                987,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let deep_usr_h = deep_base
                .mkdir(&cred, &deep_base.root(), "usr", 0o755)
                .await
                .unwrap()
                .handle;
            let mut cur_h = deep_usr_h.clone();
            for lvl in 0..72 {
                cur_h = deep_base
                    .mkdir(&cred, &cur_h, &format!("d{lvl}"), 0o755)
                    .await
                    .unwrap()
                    .handle;
            }
            // Also create an unrelated base-only symlink loop under `/usr/share`!
            let share_h = deep_base
                .mkdir(&cred, &deep_usr_h, "share", 0o755)
                .await
                .unwrap()
                .handle;
            deep_base
                .symlink(&cred, &share_h, "loop_a", "loop_b")
                .await
                .unwrap();
            deep_base
                .symlink(&cred, &share_h, "loop_b", "loop_a")
                .await
                .unwrap();

            let ctl_m21 = NativeExtController {
                base_usr: Some(OverlayLayer {
                    fs: deep_base as Rc<dyn Filesystem>,
                    root: deep_usr_h,
                    label: "base:/usr".into(),
                }),
                ..NativeExtController::default()
            };

            // 4a. Link-free sysext on 72-deep base -> skips base walk cleanly and succeeds!
            let (link_free_sys, _) = build_base_sysext_memfs("link-free").await;
            ctl_m21
                .audit_composed_symlinks(
                    ExtensionClass::Sysext,
                    &[link_free_sys as Rc<dyn Filesystem>],
                )
                .await
                .expect("R4-M21: link-free extension on 72-deep base must pass without walking base");

            // 4b. Benign sysext with its own symlink on 72-deep base WITH unrelated base-only loop ->
            //     MUST pass (never failing on unrelated base-only loop or base depth > 64)!
            let (good_sys, good_bin) = build_base_sysext_memfs("good-m21").await;
            good_sys
                .symlink(&cred, &good_bin, "tool", "/usr/bin/coreutils")
                .await
                .unwrap();
            ctl_m21
                .audit_composed_symlinks(
                    ExtensionClass::Sysext,
                    &[good_sys as Rc<dyn Filesystem>],
                )
                .await
                .expect("R4-M21: benign extension symlink must not fail on unrelated base-only loop");

            // 4c. Malicious sysext pointing INTO the base loop MUST still fail closed `EACCES`!
            let (bad_loop_sys, bad_bin) = build_base_sysext_memfs("bad-loop").await;
            bad_loop_sys
                .symlink(&cred, &bad_bin, "evil", "/usr/share/loop_a")
                .await
                .unwrap();
            assert_eq!(
                ctl_m21
                    .audit_composed_symlinks(
                        ExtensionClass::Sysext,
                        &[bad_loop_sys as Rc<dyn Filesystem>],
                    )
                    .await
                    .expect_err("extension symlink chaining into base loop must fail EACCES")
                    .errno,
                Errno::EACCES
            );
        }));
    }

    #[test]
    fn stage1_extra_memfs_routes_cred_and_creds_sidecars_into_credentials_dir() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let cred_a = b"PQC-CRED-A-CIPHERTEXT".to_vec();
            let cred_b = b"PQC-CREDS-B-CIPHERTEXT".to_vec();
            let misc = b"misc-sidecar".to_vec();
            let sidecars = vec![
                (
                    ExtraSidecarEntry {
                        name: "demo.service.dbpass.cred".into(),
                        kind: "cred".into(),
                        sha384: os_image::digest(&cred_a),
                        path: "/loader/entries/os-local.conf.extra.d/demo.service.dbpass.cred"
                            .into(),
                    },
                    cred_a.clone(),
                ),
                (
                    ExtraSidecarEntry {
                        name: "shared-token.creds".into(),
                        kind: "cred".into(),
                        sha384: os_image::digest(&cred_b),
                        path: "/loader/entries/os-local.conf.extra.d/shared-token.creds".into(),
                    },
                    cred_b.clone(),
                ),
                (
                    ExtraSidecarEntry {
                        name: "readme.txt".into(),
                        kind: "extra".into(),
                        sha384: os_image::digest(&misc),
                        path: "/loader/entries/os-local.conf.extra.d/readme.txt".into(),
                    },
                    misc.clone(),
                ),
            ];
            let locked = LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: os_image::digest(b"uki"),
                initrd_sha384: Some(os_image::digest(b"initrd")),
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: sidecars.iter().map(|(e, _)| e.clone()).collect(),
                effective_cmdline: "root=cowfs:UUID=auto ro".into(),
                root_target: abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: None,
                    subvol: "@root".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: Some(1),
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };

            let mem = build_verified_stage1_extra_memfs(&sidecars, &locked, Box::new(|| (10, 0)))
                .await
                .expect("build verified stage1 extra memfs with .cred/.creds");
            let rcred = Cred::root();
            let creds_ent = mem
                .lookup(&rcred, &mem.root(), "credentials")
                .await
                .expect("credentials dir must exist");
            assert_eq!(creds_ent.metadata.mode & 0o777, 0o700);
            assert_eq!(creds_ent.metadata.uid, 0);
            assert_eq!(creds_ent.metadata.gid, 0);

            for (name, expected_bytes) in [
                ("demo.service.dbpass.cred", &cred_a),
                ("shared-token.creds", &cred_b),
            ] {
                let ent = mem
                    .lookup(&rcred, &creds_ent.handle, name)
                    .await
                    .expect("cred sidecar must be routed into /.extra/credentials/");
                assert_eq!(ent.metadata.mode & 0o777, 0o400);
                assert_eq!(ent.metadata.uid, 0);
                assert_eq!(ent.metadata.gid, 0);
                let mut opts = abi::fs::OpenOptions::new();
                opts.read(true);
                let open = mem.open(&rcred, &ent.handle, &opts).await.unwrap();
                let mut buf = vec![0u8; expected_bytes.len() + 16];
                let n = mem.read_at(&open, &mut buf, 0).await.unwrap();
                mem.release(&open).await.unwrap();
                assert_eq!(&buf[..n], expected_bytes.as_slice());
            }

            // Unrecognized non-cred sidecar stays in `/.extra/misc/` rather than `credentials/`.
            assert_eq!(
                mem.lookup(&rcred, &creds_ent.handle, "readme.txt")
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            let misc_dir = mem
                .lookup(&rcred, &mem.root(), "misc")
                .await
                .expect("misc dir");
            mem.lookup(&rcred, &misc_dir.handle, "readme.txt")
                .await
                .expect("misc sidecar routed to /.extra/misc/");

            // Reject empty stem `.cred`.
            let bad_bytes = b"bad".to_vec();
            let bad_entry = ExtraSidecarEntry {
                name: ".cred".into(),
                kind: "cred".into(),
                sha384: os_image::digest(&bad_bytes),
                path: "/loader/entries/os-local.conf.extra.d/.cred".into(),
            };
            let mut bad_locked = locked;
            bad_locked.extra_sidecars = vec![bad_entry.clone()];
            let err = match build_verified_stage1_extra_memfs(
                &[(bad_entry, bad_bytes)],
                &bad_locked,
                Box::new(|| (10, 0)),
            )
            .await
            {
                Ok(_) => panic!("empty .cred stem must be rejected"),
                Err(e) => e,
            };
            assert!(err.contains("empty credential sidecar stem"), "got: {err}");
        }));
    }
}
