//! `vpick` dual-signed `sysext` / `confext` extension verifier, Stage 1/2 overlay manager, and
//! `/dev/ext-ctl` ioctl handler (Phase 4 #135).
//!
//! Security invariants enforced fail-closed:
//! - Discovers flat `<name>.raw` and `vpick` versioned `<name>.v/<name>_<ver>[_wasm32].raw` across
//!   shadowing-priority search dirs (`/.extra/...` highest), rejecting symlinks (`ELOOP`),
//!   dotfiles, `..`, control characters, and non-regular files.
//! - Opens and pins `.raw` via `O_NOFOLLOW` `FileRef` (zero TOCTOU re-open) and reads companion
//!   `.manifest.json`, `.sig.json`, and optional `.delegation.json` bounded to `<= 256 KiB` with
//!   `O_NOFOLLOW`.
//! - Verifies mandatory dual `ML-DSA-87 + SLH-DSA-SHA2-256s` v4 signatures
//!   (`image::verify_local_extension_manifest_v4` / `verify_official_catalog_ddi_v4`) strictly
//!   against kernel-pinned `Trust` or immutable RO `/etc/os-trust/publisher-pins.json` + root-only
//!   ESP `/boot/publisher-pins.json` — **NEVER** writable `/var`!
//! - Verifies `manifest.root_digest_sha384 == hex(footer.root_digest)` on the pinned archive.
//! - Matches `extension-release.d/extension-release.<NAME>` against the **immutable base**
//!   `OsRelease` captured at boot BEFORE any overlay is mounted (never from the merged overlay).
//! - Walks the entire DDI tree rejecting ANY `image::is_forbidden_extension_entry` path (blocks
//!   `/etc/os-release`, `/usr/lib/os-release`, `/etc/initrd-release`, `/usr/lib/initrd-release`,
//!   `/etc/os-trust`, `/etc/os/homed-keys`, `/etc/{passwd,group,shadow,gshadow,sudoers*}`,
//!   `.wh.` whiteouts & `0:0` char devices targeting them, opaque markers on protected dirs or
//!   ancestors, non-`0:0` device nodes, fifos/sockets, and escaping symlinks).
//! - Stacks verified extensions lexicographically (`90-override` above `10-base` above base) and
//!   swaps `OverlayFs` atomically while preserving existing open fds on old `MountPin`s, rolling
//!   back unchanged on ANY failure. Preserves ephemeral `tmpfs` upperdir **strictly** when
//!   `LockedBootPolicy.volatile_mode == true`.

use crate::{INIT, Kernel};
use abi::boot::{ExtSelector, compare_vpick_version, valid_ext_selector_slug};
use abi::contract::{mount_flags, umount_flags};
use abi::ext_ctl::{
    ActiveExtInfo, EXT_CTL_DEVICE, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH, EXT_IOC_STATUS,
    EXT_IOC_UNMERGE, ExtCandidateInfo, ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp,
    ExtRefreshReq, ExtRefreshResp, ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp,
    ExtensionClass, ExtensionRelease, ExtensionScope, MAX_OS_RELEASE_BYTES, OsRelease,
    parse_vpick_filename,
};
use abi::fs::{FileType, FsId, OpenOptions, SetAttr};
use abi::{Errno, Error, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use cowfs::CowFsConfig;
use cowtree::ArenaConfig;
use cowtree::archive::ArchiveReader;
use futures_util::lock::Mutex;
use image::{DdiKind, PublisherPin, Trust};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use vfs::memfs::MemFs;
use vfs::overlayfs::{
    MAX_OVERLAY_LOWERS, OVERLAY_OPAQUE_XATTR, OverlayConfig, OverlayFs, OverlayLayer, OverlayUpper,
    default_locked_base_paths_for_target,
};
use vfs::{
    BoxFuture, Cred, FdTable, FileRef, Filesystem, FsContext, FsType, Handle, MountAttachment,
    MountBacking, MountFlags, MountId, MountNamespace, ReleaseQueue, StartAnchor, Vfs, WalkFlags,
    WalkResult,
};

/// Maximum companion JSON (`.manifest.json`, `.sig.json`, `.delegation.json`, `publisher-pins.json`)
/// and ioctl request payload size (256 KiB).
pub const MAX_EXT_META_BYTES: usize = 256 * 1024;
/// Maximum directory recursion depth when walking a DDI archive tree.
const MAX_EXT_WALK_DEPTH: usize = 64;
/// Maximum total directory entries inspected in a single DDI archive walk.
const MAX_EXT_WALK_ENTRIES: usize = image::ENTRIES_MAX;
/// Maximum candidate files scanned in one search directory.
const MAX_EXT_DIR_ENTRIES: usize = 512;
/// Candidate count ceiling for unprivileged (`uid != 0`) `EXT_IOC_LIST` requests (`H7`).
const UNPRIV_LIST_MAX_CANDIDATES: usize = 32;
/// Cumulative archive byte budget for unprivileged (`uid != 0`) `EXT_IOC_LIST` requests (`H7`).
const UNPRIV_LIST_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum cumulative archive bytes for root `discover_and_verify_extensions` scan.
const MAX_EXT_SCAN_BYTES: u64 = 512 * 1024 * 1024;
/// Build an empty, schema-valid v4 `Trust` bundle (zero trusted root/release/homed keys,
/// `epoch: 1`) so offline/local boots without a cloud trust bundle still pass `Trust::validate()`
/// when verifying local publisher-pinned extensions while continuing to fail closed on official DDIs.
pub fn empty_v4_trust() -> Trust {
    Trust {
        format: "os.trust".to_string(),
        version: image::TRUST_VERSION,
        epoch: 1,
        ..Trust::default()
    }
}

/// Canonical baked RO publisher pins path inside `/etc`.
pub const ETC_PUBLISHER_PINS_PATH: &str = "/etc/os-trust/publisher-pins.json";
/// Canonical root-only Stage 0 ESP publisher pins path.
pub const ESP_PUBLISHER_PINS_PATH: &str = "/boot/publisher-pins.json";

/// Zero-copy `ArchiveReader` backed by a pinned `O_NOFOLLOW` `FileRef` (eliminating TOCTOU).
struct PinnedFileArchiveReader {
    file: FileRef,
    size: u64,
}

impl ArchiveReader for PinnedFileArchiveReader {
    fn size(&self) -> BoxFuture<'_, u64> {
        let sz = self.size;
        Box::pin(async move { Ok(sz) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let end = offset.checked_add(len as u64).ok_or(Errno::EINVAL)?;
            if end > self.size {
                return Err(Errno::EIO);
            }
            let mut out = vec![0u8; len];
            let mut done = 0usize;
            while done < len {
                let n = self
                    .file
                    .read_at(&mut out[done..], offset + done as u64)
                    .await?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                done += n;
            }
            Ok(out)
        })
    }
}

/// Zero-copy `ArchiveReader` backed by an in-memory `Rc<Vec<u8>>` (for Stage 1 `/.extra/` MemFs).
struct MemArchiveReader(Rc<Vec<u8>>);

impl ArchiveReader for MemArchiveReader {
    fn size(&self) -> BoxFuture<'_, u64> {
        let sz = self.0.len() as u64;
        Box::pin(async move { Ok(sz) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let start = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
            let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
            if end > self.0.len() {
                return Err(Errno::EIO);
            }
            Ok(self.0[start..end].to_vec())
        })
    }
}

/// One verified, opened, and pinned extension layer kept alive while merged.
#[derive(Clone)]
pub struct VerifiedExtLayer {
    pub info: ActiveExtInfo,
    pub fs: Rc<dyn Filesystem>,
    /// Pinned underlying `.raw` file descriptor keeping the archive inode alive (None for MemFs).
    _raw_pin: Option<FileRef>,
}

/// Kernel runtime state tracking base immutable layers, active extension overlays, and trust pins.
pub struct ExtManagerState {
    /// Immutable host `os-release` captured at boot BEFORE any overlay mounted.
    pub(crate) host_os_release: Option<OsRelease>,
    /// Strictly copied from `LockedBootPolicy.volatile_mode`.
    pub(crate) volatile_mode: bool,
    /// Pinned immutable base layers keyed by hierarchy (`"/etc"`, `"/usr"`, `"/opt"`).
    pub(crate) base_layers: BTreeMap<String, OverlayLayer>,
    /// Currently mounted overlay `MountId` keyed by hierarchy (`"/etc"`, `"/usr"`, `"/opt"`).
    pub(crate) overlay_mount_ids: BTreeMap<String, MountId>,
    /// Currently mounted overlay `MountBacking` keyed by hierarchy for rollback on swap failure.
    pub(crate) overlay_backings: BTreeMap<String, Rc<MountBacking>>,
    /// Ephemeral `tmpfs` upperdirs created STRICTLY when `volatile_mode == true`.
    pub(crate) volatile_uppers: BTreeMap<String, OverlayUpper>,
    /// Active verified `sysext` layers (ordered lex-desc: highest precedence first).
    pub(crate) active_sysext: Vec<VerifiedExtLayer>,
    /// Active verified `confext` layers (ordered lex-desc: highest precedence first).
    pub(crate) active_confext: Vec<VerifiedExtLayer>,
    pub(crate) sysext_merged: bool,
    pub(crate) confext_merged: bool,
    /// Set once Stage 2 system-scope extension auto-merge (or explicit `merge`/`refresh`/`unmerge`) has run.
    pub(crate) stage2_merged: bool,
    /// Kernel-pinned `Trust` bundle loaded at boot (fallback if `current_boot_trust` is None).
    pub(crate) boot_trust: Option<Trust>,
    /// Verified publisher pins read strictly from immutable base `/etc/os-trust/publisher-pins.json`.
    pub(crate) base_publisher_pins: Vec<PublisherPin>,
    /// Optional Stage 0/1 SHA-384 digest pin of `/boot/publisher-pins.json` when present at boot (`H5`).
    pub(crate) esp_publisher_pins_sha384: Option<String>,
    /// Boot-locked selectors from `LockedBootPolicy`.
    pub(crate) boot_sysext_selectors: Vec<String>,
    pub(crate) boot_confext_selectors: Vec<String>,
    /// Serializes mutating `/dev/ext-ctl` operations.
    pub(crate) op_lock: Rc<Mutex<()>>,
}

impl Default for ExtManagerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtManagerState {
    pub fn new() -> Self {
        Self {
            host_os_release: None,
            volatile_mode: false,
            base_layers: BTreeMap::new(),
            overlay_mount_ids: BTreeMap::new(),
            overlay_backings: BTreeMap::new(),
            volatile_uppers: BTreeMap::new(),
            active_sysext: Vec::new(),
            active_confext: Vec::new(),
            sysext_merged: false,
            confext_merged: false,
            stage2_merged: false,
            boot_trust: None,
            base_publisher_pins: Vec::new(),
            esp_publisher_pins_sha384: None,
            boot_sysext_selectors: Vec::new(),
            boot_confext_selectors: Vec::new(),
            op_lock: Rc::new(Mutex::new(())),
        }
    }

    pub fn host_os_release(&self) -> Option<&OsRelease> {
        self.host_os_release.as_ref()
    }

    pub fn set_boot_trust(&mut self, trust: Option<Trust>) {
        self.boot_trust = trust;
    }

    pub fn set_base_publisher_pins(&mut self, pins: Vec<PublisherPin>) {
        self.base_publisher_pins = pins;
    }

    pub fn set_esp_publisher_pins_sha384(&mut self, sha384: Option<String>) {
        self.esp_publisher_pins_sha384 = sha384;
    }

    pub fn configure_boot(
        &mut self,
        host_os_release: Option<OsRelease>,
        volatile_mode: bool,
        sysext_selectors: Vec<String>,
        confext_selectors: Vec<String>,
        boot_trust: Option<Trust>,
        base_publisher_pins: Vec<PublisherPin>,
    ) {
        self.host_os_release = host_os_release;
        self.volatile_mode = volatile_mode;
        self.boot_sysext_selectors = sysext_selectors;
        self.boot_confext_selectors = confext_selectors;
        if boot_trust.is_some() {
            self.boot_trust = boot_trust;
        }
        self.base_publisher_pins = base_publisher_pins;
        if !volatile_mode {
            self.volatile_uppers.clear();
        }
    }

    pub fn set_base_layer(&mut self, hierarchy: &str, layer: OverlayLayer) {
        self.base_layers.insert(hierarchy.to_string(), layer);
    }

    pub fn record_overlay_mount(
        &mut self,
        hierarchy: &str,
        mount_id: MountId,
        backing: Rc<MountBacking>,
    ) {
        self.overlay_mount_ids
            .insert(hierarchy.to_string(), mount_id);
        self.overlay_backings.insert(hierarchy.to_string(), backing);
    }

    pub fn active_for(&self, class: ExtensionClass) -> &[VerifiedExtLayer] {
        match class {
            ExtensionClass::Sysext => &self.active_sysext,
            ExtensionClass::Confext => &self.active_confext,
        }
    }

    pub fn is_merged(&self, class: ExtensionClass) -> bool {
        match class {
            ExtensionClass::Sysext => self.sysext_merged,
            ExtensionClass::Confext => self.confext_merged,
        }
    }
}

fn ddi_kind_for(class: ExtensionClass) -> DdiKind {
    match class {
        ExtensionClass::Sysext => DdiKind::Sysext,
        ExtensionClass::Confext => DdiKind::Confext,
    }
}

/// Create an isolated ephemeral `tmpfs` `(upper_root, work_root)` pair for `systemd.volatile=yes`.
pub async fn make_ephemeral_volatile_upper(
    label: &str,
    clock: Box<dyn Fn() -> (u64, u32)>,
) -> vfs::Result<OverlayUpper> {
    let mem = Rc::new(MemFs::new(
        FsId(format!("tmpfs:volatile-{label}")),
        1,
        0,
        0,
        0o755,
        clock,
    ));
    let mut cred = Cred::root();
    cred.umask = 0;
    let root = mem.root();
    let upper = mem.mkdir(&cred, &root, "upper", 0o755).await?;
    let work = mem.mkdir(&cred, &root, "work", 0o700).await?;
    Ok(OverlayUpper {
        fs: mem as Rc<dyn Filesystem>,
        upper_root: upper.handle,
        work_root: work.handle,
    })
}

/// Canonical mount flags & locked flags for `/etc`, `/usr`, and `/opt` extension overlays.
/// Phase 4 R2 (`H8`): ALL extension overlays (`/etc`, `/usr`, `/opt`) enforce `MS_NOSUID | MS_NODEV`!
fn hierarchy_overlay_flags(target: &str, ro: bool) -> (MountFlags, u64) {
    let is_etc = target == "/etc" || target.ends_with("/etc");
    let flags = MountFlags {
        rdonly: ro,
        nodev: true,
        nosuid: true,
        noexec: is_etc,
        ..MountFlags::default()
    };
    let locked = mount_flags::MS_NODEV
        | mount_flags::MS_NOSUID
        | if ro { mount_flags::MS_RDONLY } else { 0 }
        | if is_etc { mount_flags::MS_NOEXEC } else { 0 };
    (flags, locked)
}

/// Build an immutable RO (or ephemeral volatile RW when `volatile_upper.is_some()`) `OverlayFs`
/// for `target` (`/etc`, `/usr`, `/opt`) locking protected base paths (e.g. `/os-release`,
/// `/initrd-release`, `/os-trust`, `/os/homed-keys`) with `MS_NOSUID | MS_NODEV` (`H8`).
pub fn build_hierarchy_overlay(
    target: &str,
    lowers: Vec<OverlayLayer>,
    volatile_upper: Option<OverlayUpper>,
) -> vfs::Result<(Rc<MountBacking>, MountFlags, u64)> {
    let locked_base_paths = default_locked_base_paths_for_target(target);
    let (fs, flags, locked_flags, ceiling_ro): (Rc<dyn Filesystem>, MountFlags, u64, bool) =
        match volatile_upper {
            Some(upper) => {
                let config = OverlayConfig {
                    locked_base_paths,
                    max_lowers: MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: true,
                };
                let ov = Rc::new(OverlayFs::new_rw(lowers, upper, config)?);
                let (flags, locked) = hierarchy_overlay_flags(target, false);
                (ov, flags, locked, false)
            }
            None => {
                let config = OverlayConfig {
                    locked_base_paths,
                    max_lowers: MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: false,
                };
                let ov = Rc::new(OverlayFs::new_ro(lowers, config)?);
                let (flags, locked) = hierarchy_overlay_flags(target, true);
                (ov, flags, locked, true)
            }
        };
    let mut backing = MountBacking::new(fs, FsType::Overlay);
    if ceiling_ro {
        backing = backing.with_ceilings(true, false);
    }
    Ok((Rc::new(backing), flags, locked_flags))
}

/// Read an `OsRelease` directly from an immutable underlying `Filesystem` (never merged overlay!).
pub async fn read_immutable_os_release<F: Filesystem + ?Sized>(
    root_fs: &F,
) -> Result<OsRelease, String> {
    let root = root_fs.root();
    read_immutable_os_release_at(root_fs, &root).await
}

/// Like [`read_immutable_os_release_at`], returning `Ok(None)` strictly when neither
/// `/etc/os-release` nor `/usr/lib/os-release` exists (`ENOENT`), and failing closed (`Err`) on
/// symlinks (`ELOOP`), non-regular files, size caps (`EFBIG`), I/O errors, or parse errors (`H5`).
pub async fn read_immutable_os_release_opt_at<F: Filesystem + ?Sized>(
    root_fs: &F,
    root_handle: &Handle,
) -> Result<Option<OsRelease>, Error> {
    let cred = Cred::root();
    for parts in [&["etc", "os-release"][..], &["usr", "lib", "os-release"][..]] {
        let mut cur = root_handle.clone();
        let mut missing = false;
        for (i, seg) in parts.iter().enumerate() {
            let is_last = i + 1 == parts.len();
            match root_fs.lookup(&cred, &cur, seg).await {
                Ok(e) => {
                    if e.metadata.file_type == FileType::Symlink {
                        return Err(Error::because(
                            Errno::ELOOP,
                            format!("immutable /{} must not be a symlink", parts.join("/")),
                        ));
                    }
                    if is_last {
                        if e.metadata.file_type != FileType::File {
                            return Err(Error::because(
                                Errno::EINVAL,
                                format!("immutable /{} is not a regular file", parts.join("/")),
                            ));
                        }
                        if e.metadata.size > MAX_OS_RELEASE_BYTES as u64 {
                            return Err(Error::because(
                                Errno::EFBIG,
                                "immutable os-release exceeds 64 KiB",
                            ));
                        }
                    } else if e.metadata.file_type != FileType::Dir {
                        return Err(Error::because(
                            Errno::ENOTDIR,
                            format!("immutable /{} parent is not a directory", parts.join("/")),
                        ));
                    }
                    cur = e.handle;
                }
                Err(Errno::ENOENT) => {
                    missing = true;
                    break;
                }
                Err(e) => {
                    return Err(Error::because(
                        e,
                        format!("read /{}: {e:?}", parts.join("/")),
                    ));
                }
            }
        }
        if missing {
            continue;
        }
        let bytes = read_fs_handle_capped(root_fs, &cur, MAX_OS_RELEASE_BYTES)
            .await
            .map_err(|e| Error::because(e, format!("read /{}: {e:?}", parts.join("/"))))?;
        let parsed = OsRelease::parse_bytes(&bytes)
            .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
        return Ok(Some(parsed));
    }
    Ok(None)
}

/// Read immutable base `os-release` directly from an underlying `Filesystem` rooted at `root`.
pub async fn read_immutable_os_release_at<F: Filesystem + ?Sized>(
    root_fs: &F,
    root_handle: &Handle,
) -> Result<OsRelease, String> {
    let cred = Cred::root();
    for parts in [&["etc", "os-release"][..], &["usr", "lib", "os-release"][..]] {
        let mut cur = root_handle.clone();
        let mut ok = true;
        for (i, seg) in parts.iter().enumerate() {
            let is_last = i + 1 == parts.len();
            match root_fs.lookup(&cred, &cur, seg).await {
                Ok(e) => {
                    if e.metadata.file_type == FileType::Symlink {
                        return Err(format!("immutable /{} must not be a symlink", parts.join("/")));
                    }
                    if is_last {
                        if e.metadata.file_type != FileType::File {
                            return Err(format!(
                                "immutable /{} is not a regular file",
                                parts.join("/")
                            ));
                        }
                        if e.metadata.size > MAX_OS_RELEASE_BYTES as u64 {
                            return Err("immutable os-release exceeds 64 KiB".into());
                        }
                    } else if e.metadata.file_type != FileType::Dir {
                        ok = false;
                        break;
                    }
                    cur = e.handle;
                }
                Err(Errno::ENOENT) => {
                    ok = false;
                    break;
                }
                Err(e) => return Err(format!("read /{}: {e:?}", parts.join("/"))),
            }
        }
        if !ok {
            continue;
        }
        let bytes = read_fs_handle_capped(root_fs, &cur, MAX_OS_RELEASE_BYTES)
            .await
            .map_err(|e| format!("read /{}: {e:?}", parts.join("/")))?;
        return OsRelease::parse_bytes(&bytes);
    }
    Err("missing immutable /etc/os-release and /usr/lib/os-release".into())
}

/// Read baked RO `/etc/os-trust/publisher-pins.json` directly from an immutable root `Filesystem`.
pub async fn read_base_publisher_pins<F: Filesystem + ?Sized>(
    etc_fs: &F,
    etc_handle: &Handle,
) -> vfs::Result<Vec<PublisherPin>> {
    let cred = Cred::root();
    let trust_dir = match etc_fs.lookup(&cred, etc_handle, "os-trust").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let pins_entry = match etc_fs
        .lookup(&cred, &trust_dir, "publisher-pins.json")
        .await
    {
        Ok(e) if e.metadata.file_type == FileType::File => e,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::EINVAL),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let bytes = read_fs_handle_capped(etc_fs, &pins_entry.handle, MAX_EXT_META_BYTES).await?;
    PublisherPin::parse_list(&bytes).map_err(|_| Errno::EINVAL)
}

async fn read_fs_handle_capped<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &Handle,
    max_bytes: usize,
) -> vfs::Result<Vec<u8>> {
    let cred = Cred::root();
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = fs.open(&cred, handle, &opts).await?;
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16_384];
    let mut off = 0u64;
    loop {
        let n = match fs.read_at(&open, &mut chunk, off).await {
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
        out.extend_from_slice(&chunk[..n]);
        off += n as u64;
    }
    let _ = fs.release(&open).await;
    Ok(out)
}

/// Recursively walk an opened DDI archive `Filesystem`, verifying **zero** forbidden paths,
/// whiteouts, `0:0` char devices targeting protected paths, non-`0:0` device nodes, sockets/fifos,
/// forbidden opaque directory markers, or escaping symlinks.
pub async fn validate_extension_tree<F: Filesystem + ?Sized>(
    fs: &F,
    class: ExtensionClass,
) -> Result<Vec<String>, String> {
    let ddi_kind = ddi_kind_for(class);
    let cred = Cred::root();
    let mut visited_entries = 0usize;
    let mut found_hierarchies = BTreeSet::new();
    let mut stack: Vec<(Handle, String, usize)> = vec![(fs.root(), "/".to_string(), 0)];
    let mut seen_dirs: BTreeSet<u64> = BTreeSet::new();
    seen_dirs.insert(fs.root().node.ino);

    while let Some((dir_h, dir_path, depth)) = stack.pop() {
        if depth > MAX_EXT_WALK_DEPTH {
            return Err(format!(
                "extension directory depth exceeds limit ({MAX_EXT_WALK_DEPTH}) at {dir_path}"
            ));
        }
        let entries = fs
            .read_dir(&cred, &dir_h)
            .await
            .map_err(|e| format!("read_dir {dir_path}: {e:?}"))?;
        for de in entries {
            if de.name == "." || de.name == ".." {
                continue;
            }
            visited_entries += 1;
            if visited_entries > MAX_EXT_WALK_ENTRIES {
                return Err(format!(
                    "extension exceeds maximum of {MAX_EXT_WALK_ENTRIES} entries"
                ));
            }
            if de.name.is_empty()
                || de.name.contains(['/', '\\', '\0'])
                || de.name.chars().any(char::is_control)
            {
                return Err(format!("invalid extension filename '{}'", de.name));
            }
            let child_path = if dir_path == "/" {
                format!("/{}", de.name)
            } else {
                format!("{dir_path}/{}", de.name)
            };
            let entry = fs
                .lookup(&cred, &dir_h, &de.name)
                .await
                .map_err(|e| format!("lookup {child_path}: {e:?}"))?;
            let meta = &entry.metadata;
            if (meta.mode & 0o6000) != 0 {
                return Err(format!(
                    "forbidden setuid/setgid mode 0o{:o} on extension entry '{child_path}'",
                    meta.mode
                ));
            }
            let is_dir = meta.file_type == FileType::Dir;
            let mut symlink_target: Option<String> = None;
            let mut is_opaque_dir = false;

            match meta.file_type {
                FileType::File => {
                    if child_path == "/opt/.wh.private" {
                        return Err(format!(
                            "forbidden whiteout targeting /opt/private: '{child_path}'"
                        ));
                    }
                }
                FileType::Dir => {
                    if let Ok(val) = fs
                        .getxattr(&cred, &entry.handle, OVERLAY_OPAQUE_XATTR)
                        .await
                        && val == b"y"
                    {
                        is_opaque_dir = true;
                        if child_path == "/opt"
                            || child_path == "/opt/private"
                            || child_path.starts_with("/opt/private/")
                        {
                            return Err(format!(
                                "forbidden opaque directory hiding /opt/private: '{child_path}'"
                            ));
                        }
                    }
                    if dir_path == "/" {
                        match (class, child_path.as_str()) {
                            (ExtensionClass::Sysext, "/usr" | "/opt")
                            | (ExtensionClass::Confext, "/etc") => {
                                found_hierarchies.insert(child_path.clone());
                            }
                            _ => {
                                return Err(format!(
                                    "forbidden top-level directory '{child_path}' for {class}"
                                ));
                            }
                        }
                    }
                }
                FileType::Symlink => {
                    let target = fs
                        .read_link(&cred, &entry.handle)
                        .await
                        .map_err(|e| format!("read_link {child_path}: {e:?}"))?;
                    symlink_target = Some(target);
                }
                FileType::CharDevice => {
                    if meta.rdev.as_deref() != Some("0:0") {
                        return Err(format!(
                            "forbidden character device '{child_path}' (rdev={:?})",
                            meta.rdev
                        ));
                    }
                    // OverlayFS `0:0` whiteout targeting `child_path`.
                    if child_path == "/opt/private"
                        || child_path.starts_with("/opt/private/")
                        || image::protected(&child_path)
                        || image::is_protected_ancestor(&child_path)
                    {
                        return Err(format!(
                            "forbidden whiteout device targeting protected path '{child_path}'"
                        ));
                    }
                }
                FileType::Socket | FileType::Fifo => {
                    return Err(format!(
                        "forbidden special file type {:?} at '{child_path}'",
                        meta.file_type
                    ));
                }
            }

            if image::is_forbidden_extension_entry(
                &child_path,
                ddi_kind,
                is_dir,
                symlink_target.as_deref(),
                is_opaque_dir,
            ) {
                return Err(format!(
                    "forbidden extension entry '{child_path}' for {class}"
                ));
            }

            if is_dir {
                if !seen_dirs.insert(entry.handle.node.ino) {
                    return Err(format!("directory cycle detected at '{child_path}'"));
                }
                stack.push((entry.handle, child_path, depth + 1));
            }
        }
    }

    if found_hierarchies.is_empty() {
        return Err(format!(
            "{class} image contains no permitted hierarchy directory"
        ));
    }
    Ok(found_hierarchies.into_iter().collect())
}

async fn read_extension_release<F: Filesystem + ?Sized>(
    fs: &F,
    class: ExtensionClass,
    name: &str,
) -> Result<ExtensionRelease, String> {
    let rel_path = class.release_file_path(name);
    let cred = Cred::root();
    let mut cur = fs.root();
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, seg) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        let entry = fs
            .lookup(&cred, &cur, seg)
            .await
            .map_err(|e| format!("missing {rel_path} ({e:?})"))?;
        if entry.metadata.file_type == FileType::Symlink {
            return Err(format!("{rel_path} must not contain symlinks"));
        }
        if is_last {
            if entry.metadata.file_type != FileType::File {
                return Err(format!("{rel_path} must be a regular file"));
            }
            if entry.metadata.size > MAX_OS_RELEASE_BYTES as u64 {
                return Err(format!("{rel_path} exceeds 64 KiB"));
            }
        } else if entry.metadata.file_type != FileType::Dir {
            return Err(format!("{rel_path} parent is not a directory"));
        }
        cur = entry.handle;
    }
    let bytes = read_fs_handle_capped(fs, &cur, MAX_OS_RELEASE_BYTES)
        .await
        .map_err(|e| format!("read {rel_path}: {e:?}"))?;
    ExtensionRelease::parse_bytes(&bytes)
}

#[allow(clippy::too_many_arguments)]
async fn verify_opened_archive<F: Filesystem + 'static>(
    fs: Rc<F>,
    root_digest_hex: &str,
    class: ExtensionClass,
    scope: ExtensionScope,
    name: &str,
    filename_version: &str,
    path: String,
    source_dir: String,
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    delegation_bytes: Option<&[u8]>,
    host_os_release: &OsRelease,
    trust: &Trust,
    publisher_pins: &[PublisherPin],
    now: u64,
    raw_pin: Option<FileRef>,
) -> Result<(VerifiedExtLayer, ExtCandidateInfo), String> {
    let (manifest, _dsa_kid, _slh_kid) = image::verify_local_extension_manifest_v4(
        manifest_bytes,
        sig_bytes,
        ddi_kind_for(class),
        name,
        root_digest_hex,
        trust,
        delegation_bytes,
        publisher_pins,
        now,
    )
    .map_err(|e| format!("dual-signature verification failed: {e}"))?;

    if !filename_version.is_empty() && manifest.version != filename_version {
        return Err(format!(
            "filename version '{filename_version}' does not match signed manifest version '{}'",
            manifest.version
        ));
    }

    let ext_rel = read_extension_release(&*fs, class, name).await?;
    ext_rel.matches_host(host_os_release, class, scope)?;

    let hierarchies = validate_extension_tree(&*fs, class).await?;

    let info = ActiveExtInfo {
        name: name.to_string(),
        version: manifest.version.clone(),
        path: path.clone(),
        source_dir: source_dir.clone(),
        hierarchies,
        scope: ext_rel.sysext_scope.clone(),
        reload_manager: ext_rel.extension_reload_manager,
        root_digest_sha384: root_digest_hex.to_string(),
        publisher: manifest.publisher.clone(),
    };
    let cand = ExtCandidateInfo {
        name: name.to_string(),
        version: Some(manifest.version),
        path,
        source_dir,
        selected: false,
        merged: false,
        verified: true,
        rejection_reason: None,
        scope: ext_rel.sysext_scope,
        reload_manager: ext_rel.extension_reload_manager,
        root_digest_sha384: Some(root_digest_hex.to_string()),
        publisher: Some(manifest.publisher),
    };
    Ok((
        VerifiedExtLayer {
            info,
            fs: fs as Rc<dyn Filesystem>,
            _raw_pin: raw_pin,
        },
        cand,
    ))
}

/// Verify early Stage 1 `confext` images directly from the staged RO `/.extra` `MemFs` (zero
/// TOCTOU!) under [`ExtensionScope::Initrd`], honoring `confext_selectors`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_early_extra_confexts(
    extra_fs: &MemFs,
    host_os_release: &OsRelease,
    trust: &Trust,
    publisher_pins: &[PublisherPin],
    selector_tokens: &[String],
    now: u64,
) -> Result<(Vec<VerifiedExtLayer>, Vec<ExtCandidateInfo>), Error> {
    let selectors = parse_selector_list(selector_tokens)?;
    if selectors.iter().any(|s| matches!(s, ExtSelector::None)) {
        return Ok((Vec::new(), Vec::new()));
    }
    let cred = Cred::root();
    let confext_dir = match extra_fs.lookup(&cred, &extra_fs.root(), "confext").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(_) => return Err(Error::from(Errno::ENOTDIR)),
        Err(Errno::ENOENT) => {
            ensure_required_selectors_satisfied(&selectors, &[])?;
            return Ok((Vec::new(), Vec::new()));
        }
        Err(e) => return Err(Error::from(e)),
    };
    let mut entries = extra_fs
        .read_dir(&cred, &confext_dir)
        .await
        .map_err(Error::from)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    // Group by logical extension name.
    let mut raw_files: Vec<(String, String, String)> = Vec::new(); // (name, filename_ver, fname)
    for de in entries {
        if de.name == "." || de.name == ".." || !de.name.ends_with(".raw") {
            continue;
        }
        if de.name.starts_with('.') {
            return Err(Error::because(
                Errno::EINVAL,
                "dotfile forbidden in /.extra/confext",
            ));
        }
        let stem = de.name.strip_suffix(".raw").expect("ends_with .raw");
        let name = if let Some((prefix, _rest)) = stem.split_once('_') {
            prefix
        } else {
            stem
        };
        let Some(ver) = parse_vpick_filename(&de.name, name) else {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid early confext filename '{}'", de.name),
            ));
        };
        raw_files.push((name.to_string(), ver, de.name));
    }

    let mut by_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (name, ver, fname) in raw_files {
        by_name.entry(name).or_default().push((ver, fname));
    }

    let mut verified_by_name: BTreeMap<String, Vec<VerifiedExtLayer>> = BTreeMap::new();
    let mut rejected = Vec::new();
    for (name, mut versions) in by_name {
        versions.sort_by(|a, b| compare_vpick_version(&b.0, &a.0));
        for (ver, fname) in versions {
            let base = fname.strip_suffix(".raw").expect("ends_with .raw");
            let path = format!("/.extra/confext/{fname}");
            let check: Result<VerifiedExtLayer, String> = async {
                let raw_entry = extra_fs
                    .lookup(&cred, &confext_dir, &fname)
                    .await
                    .map_err(|e| format!("lookup {fname}: {e:?}"))?;
                if raw_entry.metadata.file_type != FileType::File {
                    return Err(format!("{fname} is not a regular file"));
                }
                let raw_bytes = Rc::new(
                    read_fs_handle_capped(
                        extra_fs,
                        &raw_entry.handle,
                        crate::linux_boot::MAX_EXTRA_SIDECAR_FILE_BYTES,
                    )
                    .await
                    .map_err(|e| format!("read {fname}: {e:?}"))?,
                );
                let mf_name = format!("{base}.manifest.json");
                let sig_name = format!("{base}.sig.json");
                let del_name = format!("{base}.delegation.json");
                let mf_h = extra_fs
                    .lookup(&cred, &confext_dir, &mf_name)
                    .await
                    .map_err(|_| format!("missing companion {mf_name}"))?
                    .handle;
                let sig_h = extra_fs
                    .lookup(&cred, &confext_dir, &sig_name)
                    .await
                    .map_err(|_| format!("missing companion {sig_name}"))?
                    .handle;
                let mf_bytes = read_fs_handle_capped(extra_fs, &mf_h, MAX_EXT_META_BYTES)
                    .await
                    .map_err(|e| format!("read {mf_name}: {e:?}"))?;
                let sig_bytes = read_fs_handle_capped(extra_fs, &sig_h, MAX_EXT_META_BYTES)
                    .await
                    .map_err(|e| format!("read {sig_name}: {e:?}"))?;
                let del_bytes = match extra_fs.lookup(&cred, &confext_dir, &del_name).await {
                    Ok(e) if e.metadata.file_type == FileType::File => Some(
                        read_fs_handle_capped(extra_fs, &e.handle, MAX_EXT_META_BYTES)
                            .await
                            .map_err(|err| format!("read {del_name}: {err:?}"))?,
                    ),
                    Ok(_) => return Err(format!("{del_name} is not a regular file")),
                    Err(Errno::ENOENT) => None,
                    Err(e) => return Err(format!("lookup {del_name}: {e:?}")),
                };
                let reader = Rc::new(MemArchiveReader(raw_bytes));
                let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                    .with_arena(ArenaConfig::fixed_32mib());
                let archive_fs = Rc::new(
                    cowfs::open_archive_cowfs(reader, format!("early-confext:{base}"), cfg)
                        .await
                        .map_err(|e| format!("open archive {fname}: {e:?}"))?,
                );
                let digest_hex = archive_fs.current_head().root.to_hex();
                let (layer, _) = verify_opened_archive(
                    archive_fs,
                    &digest_hex,
                    ExtensionClass::Confext,
                    ExtensionScope::Initrd,
                    &name,
                    &ver,
                    path.clone(),
                    "/.extra/confext".to_string(),
                    &mf_bytes,
                    &sig_bytes,
                    del_bytes.as_deref(),
                    host_os_release,
                    trust,
                    publisher_pins,
                    now,
                    None,
                )
                .await?;
                Ok(layer)
            }
            .await;
            match check {
                Ok(layer) => verified_by_name.entry(name.clone()).or_default().push(layer),
                Err(reason) => rejected.push(ExtCandidateInfo {
                    name: name.clone(),
                    version: (!ver.is_empty()).then_some(ver),
                    path,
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
    }

    let selected = select_verified_layers(&selectors, verified_by_name)?;
    Ok((selected, rejected))
}

fn parse_selector_list(tokens: &[String]) -> Result<Vec<ExtSelector>, Error> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut has_none = false;
    let mut has_positive = false;
    for tok in tokens {
        let sel = ExtSelector::parse(tok).map_err(|e| Error::because(Errno::EINVAL, e))?;
        match &sel {
            ExtSelector::None => has_none = true,
            ExtSelector::Include(_) | ExtSelector::PinVersion { .. } => has_positive = true,
            ExtSelector::Exclude(_) => {}
        }
        out.push(sel);
    }
    if has_none && has_positive {
        return Err(Error::because(
            Errno::EINVAL,
            "selector 'none' cannot be combined with explicit include/pin selectors",
        ));
    }
    Ok(out)
}

fn ensure_required_selectors_satisfied(
    selectors: &[ExtSelector],
    selected: &[VerifiedExtLayer],
) -> Result<(), Error> {
    let excluded: BTreeSet<&str> = selectors
        .iter()
        .filter_map(|s| match s {
            ExtSelector::Exclude(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    for sel in selectors {
        match sel {
            ExtSelector::Include(name)
                if !excluded.contains(name.as_str())
                    && !selected.iter().any(|l| &l.info.name == name) =>
            {
                return Err(Error::because(
                    Errno::ENOENT,
                    format!("required extension '{name}' was not found or failed verification"),
                ));
            }
            ExtSelector::PinVersion { name, version }
                if !excluded.contains(name.as_str())
                    && !selected
                        .iter()
                        .any(|l| &l.info.name == name && &l.info.version == version) =>
            {
                return Err(Error::because(
                    Errno::ENOENT,
                    format!(
                        "pinned extension '{name}@{version}' was not found or failed verification"
                    ),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Pick verified layers according to `selectors` and sort lexicographically **descending**
/// (`90-override` before `10-base` so `OverlayFs` gives `90-override` highest precedence!).
fn select_verified_layers(
    selectors: &[ExtSelector],
    mut verified_by_name: BTreeMap<String, Vec<VerifiedExtLayer>>,
) -> Result<Vec<VerifiedExtLayer>, Error> {
    if selectors.iter().any(|s| matches!(s, ExtSelector::None)) {
        return Ok(Vec::new());
    }
    let excluded: BTreeSet<&str> = selectors
        .iter()
        .filter_map(|s| match s {
            ExtSelector::Exclude(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    let mut pins: BTreeMap<&str, &str> = BTreeMap::new();
    let mut includes: BTreeSet<&str> = BTreeSet::new();
    let mut allowlist_mode = false;
    for sel in selectors {
        match sel {
            ExtSelector::Include(n) => {
                allowlist_mode = true;
                includes.insert(n.as_str());
            }
            ExtSelector::PinVersion { name, version } => {
                allowlist_mode = true;
                if let Some(prev) = pins.insert(name.as_str(), version.as_str())
                    && prev != version.as_str()
                {
                    return Err(Error::because(
                        Errno::EINVAL,
                        format!("conflicting pinned versions for extension '{name}': {prev} vs {version}"),
                    ));
                }
                includes.insert(name.as_str());
            }
            ExtSelector::Exclude(_) | ExtSelector::None => {}
        }
    }

    let mut chosen = Vec::new();
    for (name, mut layers) in std::mem::take(&mut verified_by_name) {
        if excluded.contains(name.as_str()) {
            continue;
        }
        if allowlist_mode && !includes.contains(name.as_str()) {
            continue;
        }
        // Sort by manifest version descending via systemd `vpick` ordering.
        layers.sort_by(|a, b| compare_vpick_version(&b.info.version, &a.info.version));
        if let Some(&want_ver) = pins.get(name.as_str()) {
            if let Some(pos) = layers.iter().position(|l| l.info.version == want_ver) {
                chosen.push(layers.swap_remove(pos));
            }
        } else if let Some(best) = layers.into_iter().next() {
            chosen.push(best);
        }
    }

    ensure_required_selectors_satisfied(selectors, &chosen)?;
    // Higher-lexicographical overrides lower-lexicographical above base (`90-override` > `10-base`).
    chosen.sort_by(|a, b| b.info.name.cmp(&a.info.name));
    Ok(chosen)
}

async fn reject_symlink_ancestors_vfs(vfs: &Vfs, abs_path: &str) -> vfs::Result<()> {
    let mut cur = String::new();
    for seg in abs_path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == S_IFLNK => return Err(Errno::ELOOP),
            Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn open_pinned_file_nofollow(vfs: &Vfs, path: &str) -> vfs::Result<(FileRef, u64)> {
    reject_symlink_ancestors_vfs(vfs, path).await?;
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            path,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let file_res = vfs.process_fds(INIT).and_then(|t| t.borrow().get(fd));
    let st_res = vfs.fstat(INIT, fd).await;
    let _ = vfs.close(INIT, fd).await;
    let file = file_res?;
    let st = st_res?;
    if st.kind() != S_IFREG {
        let _ = file.close().await;
        return Err(Errno::EINVAL);
    }
    Ok((file, st.size))
}

async fn read_companion_json_nofollow(vfs: &Vfs, path: &str) -> vfs::Result<Vec<u8>> {
    let (file, size) = open_pinned_file_nofollow(vfs, path).await?;
    if size > MAX_EXT_META_BYTES as u64 {
        let _ = file.close().await;
        return Err(Errno::EFBIG);
    }
    let mut out = Vec::with_capacity(size as usize);
    let mut buf = vec![0u8; 16_384];
    let mut off = 0u64;
    loop {
        let n = match file.read_at(&mut buf, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = file.close().await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_EXT_META_BYTES {
            let _ = file.close().await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = file.close().await;
    Ok(out)
}

struct DiscoveredRawCandidate {
    name: String,
    filename_version: String,
    path: String,
    base_no_ext: String,
    source_dir: String,
}

/// Strictly load effective publisher pins from immutable base `/etc/os-trust/publisher-pins.json`
/// plus optional root-only ESP `/boot/publisher-pins.json`, opened ONCE with `O_NOFOLLOW`
/// (checking `fstat` regular file, `uid == 0`, no group/world write `(mode & 0o022) == 0`, bounded
/// size) and verifying exact SHA-384 digest when pinned at Stage 0/1 boot (`H5`).
pub async fn load_effective_publisher_pins(
    vfs: &Vfs,
    base_pins: &[PublisherPin],
    locked_esp_sha384: Option<&str>,
) -> Result<Vec<PublisherPin>, Error> {
    let mut pins = base_pins.to_vec();
    match reject_symlink_ancestors_vfs(vfs, ESP_PUBLISHER_PINS_PATH).await {
        Ok(()) => {}
        Err(Errno::ENOENT) => {
            if locked_esp_sha384.is_some() {
                return Err(Error::because(
                    Errno::EACCES,
                    "boot-pinned /boot/publisher-pins.json is missing",
                ));
            }
            return Ok(pins);
        }
        Err(e) => return Err(Error::because(e, "invalid /boot/publisher-pins.json path")),
    }
    let fd = match vfs
        .openat(
            INIT,
            StartAnchor::Root,
            ESP_PUBLISHER_PINS_PATH,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await
    {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => {
            if locked_esp_sha384.is_some() {
                return Err(Error::because(
                    Errno::EACCES,
                    "boot-pinned /boot/publisher-pins.json is missing",
                ));
            }
            return Ok(pins);
        }
        Err(e) => return Err(Error::because(e, "open /boot/publisher-pins.json failed")),
    };
    let read_res: Result<Vec<u8>, Error> = async {
        let st = vfs.fstat(INIT, fd).await.map_err(Error::from)?;
        if st.kind() != S_IFREG {
            return Err(Error::because(
                Errno::EINVAL,
                "/boot/publisher-pins.json must be a regular file",
            ));
        }
        if st.uid != 0 || (st.mode & 0o022) != 0 {
            return Err(Error::because(
                Errno::EACCES,
                "/boot/publisher-pins.json must be root-owned and not group/world-writable",
            ));
        }
        if st.size > MAX_EXT_META_BYTES as u64 {
            return Err(Error::because(
                Errno::EFBIG,
                "/boot/publisher-pins.json exceeds maximum size",
            ));
        }
        let mut out = Vec::with_capacity(st.size as usize);
        let mut buf = vec![0u8; 16_384];
        let mut off = 0u64;
        loop {
            let n = vfs.pread(INIT, fd, &mut buf, off).await.map_err(Error::from)?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > MAX_EXT_META_BYTES {
                return Err(Error::because(
                    Errno::EFBIG,
                    "/boot/publisher-pins.json exceeds maximum size",
                ));
            }
            out.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        Ok(out)
    }
    .await;
    let _ = vfs.close(INIT, fd).await;
    let bytes = read_res?;
    if let Some(expected_sha) = locked_esp_sha384 {
        let actual_sha = image::digest(&bytes);
        if actual_sha != expected_sha {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "/boot/publisher-pins.json SHA-384 mismatch (expected {expected_sha}, got {actual_sha})"
                ),
            ));
        }
    }
    let esp_pins = PublisherPin::parse_list(&bytes)
        .map_err(|e| Error::because(Errno::EINVAL, format!("invalid /boot/publisher-pins.json: {e}")))?;
    pins.extend(esp_pins);
    Ok(pins)
}

async fn close_layer_pins(layers: impl IntoIterator<Item = VerifiedExtLayer>) {
    for mut layer in layers {
        if let Some(pin) = layer._raw_pin.take() {
            let _ = pin.close().await;
        }
    }
}

/// Scan all shadowing-priority search dirs for `class` (`vpick` `.v/` dirs + flat `.raw` files),
/// verifying every candidate with zero TOCTOU and returning `(verified_by_name, all_candidates)`.
#[allow(clippy::too_many_arguments)]
pub async fn discover_and_verify_extensions(
    vfs: &Vfs,
    class: ExtensionClass,
    scope: ExtensionScope,
    host_os_release: &OsRelease,
    trust: &Trust,
    publisher_pins: &[PublisherPin],
    currently_merged_paths: &BTreeSet<String>,
    now: u64,
) -> (BTreeMap<String, Vec<VerifiedExtLayer>>, Vec<ExtCandidateInfo>) {
    discover_and_verify_extensions_bounded(
        vfs,
        class,
        scope,
        host_os_release,
        trust,
        publisher_pins,
        currently_merged_paths,
        now,
        true,
        MAX_EXT_DIR_ENTRIES,
        MAX_EXT_SCAN_BYTES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn discover_and_verify_extensions_bounded(
    vfs: &Vfs,
    class: ExtensionClass,
    scope: ExtensionScope,
    host_os_release: &OsRelease,
    trust: &Trust,
    publisher_pins: &[PublisherPin],
    currently_merged_paths: &BTreeSet<String>,
    now: u64,
    retain_pins: bool,
    max_candidates: usize,
    max_total_bytes: u64,
) -> (BTreeMap<String, Vec<VerifiedExtLayer>>, Vec<ExtCandidateInfo>) {
    let mut verified_by_name: BTreeMap<String, Vec<VerifiedExtLayer>> = BTreeMap::new();
    let mut all_candidates: Vec<ExtCandidateInfo> = Vec::new();
    let mut claimed_dir_for_name: BTreeMap<String, String> = BTreeMap::new();
    let mut processed_candidates = 0usize;
    let mut cumulative_bytes = 0u64;

    for &search_dir in class.search_dirs() {
        if reject_symlink_ancestors_vfs(vfs, search_dir).await.is_err() {
            continue;
        }
        let Ok(dir_fd) = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                search_dir,
                abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await
        else {
            continue;
        };
        let mut dir_entries = vfs
            .readdir(INIT, StartAnchor::DirFd(dir_fd), ".")
            .await
            .unwrap_or_default();
        let _ = vfs.close(INIT, dir_fd).await;
        dir_entries.sort_by(|a, b| a.name.cmp(&b.name));
        dir_entries.truncate(MAX_EXT_DIR_ENTRIES);

        let mut dir_raws: Vec<DiscoveredRawCandidate> = Vec::new();
        for de in dir_entries {
            if de.name == "." || de.name == ".." || de.name.starts_with('.') {
                continue;
            }
            if de.name.contains("..")
                || de.name.contains(['/', '\\', '\0'])
                || de.name.chars().any(char::is_control)
            {
                continue;
            }
            let entry_path = format!("{search_dir}/{}", de.name);
            let Ok(st) = vfs.statat(INIT, StartAnchor::Root, &entry_path, false).await else {
                continue;
            };
            if st.kind() == S_IFLNK {
                all_candidates.push(ExtCandidateInfo {
                    name: de.name.clone(),
                    version: None,
                    path: entry_path,
                    source_dir: search_dir.to_string(),
                    selected: false,
                    merged: false,
                    verified: false,
                    rejection_reason: Some("symlink rejected (ELOOP)".into()),
                    scope: Vec::new(),
                    reload_manager: false,
                    root_digest_sha384: None,
                    publisher: None,
                });
                continue;
            }

            if let Some(vname) = de.name.strip_suffix(".v") {
                if !valid_ext_selector_slug(vname) || st.kind() != S_IFDIR {
                    continue;
                }
                let Ok(vfd) = vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        &entry_path,
                        abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                else {
                    continue;
                };
                let mut sub_entries = vfs
                    .readdir(INIT, StartAnchor::DirFd(vfd), ".")
                    .await
                    .unwrap_or_default();
                let _ = vfs.close(INIT, vfd).await;
                sub_entries.sort_by(|a, b| a.name.cmp(&b.name));
                sub_entries.truncate(MAX_EXT_DIR_ENTRIES);
                for sub in sub_entries {
                    if sub.name == "." || sub.name == ".." || sub.name.starts_with('.') {
                        continue;
                    }
                    if !sub.name.ends_with(".raw") {
                        continue;
                    }
                    let sub_path = format!("{entry_path}/{}", sub.name);
                    match vfs.statat(INIT, StartAnchor::Root, &sub_path, false).await {
                        Ok(sst) if sst.kind() == S_IFLNK => {
                            all_candidates.push(ExtCandidateInfo {
                                name: vname.to_string(),
                                version: None,
                                path: sub_path,
                                source_dir: search_dir.to_string(),
                                selected: false,
                                merged: false,
                                verified: false,
                                rejection_reason: Some("symlink rejected (ELOOP)".into()),
                                scope: Vec::new(),
                                reload_manager: false,
                                root_digest_sha384: None,
                                publisher: None,
                            });
                            continue;
                        }
                        Ok(sst) if sst.kind() == S_IFREG => {}
                        _ => continue,
                    }
                    let Some(ver) = parse_vpick_filename(&sub.name, vname) else {
                        all_candidates.push(ExtCandidateInfo {
                            name: vname.to_string(),
                            version: None,
                            path: sub_path,
                            source_dir: search_dir.to_string(),
                            selected: false,
                            merged: false,
                            verified: false,
                            rejection_reason: Some(format!(
                                "invalid vpick filename '{}' in {}.v",
                                sub.name, vname
                            )),
                            scope: Vec::new(),
                            reload_manager: false,
                            root_digest_sha384: None,
                            publisher: None,
                        });
                        continue;
                    };
                    let base_no_ext = sub_path.strip_suffix(".raw").expect(".raw").to_string();
                    dir_raws.push(DiscoveredRawCandidate {
                        name: vname.to_string(),
                        filename_version: ver,
                        path: sub_path,
                        base_no_ext,
                        source_dir: search_dir.to_string(),
                    });
                }
            } else if let Some(stem) = de.name.strip_suffix(".raw") {
                if st.kind() != S_IFREG {
                    continue;
                }
                let name = if let Some((prefix, _)) = stem.split_once('_') {
                    prefix
                } else {
                    stem
                };
                let Some(ver) = parse_vpick_filename(&de.name, name) else {
                    all_candidates.push(ExtCandidateInfo {
                        name: name.to_string(),
                        version: None,
                        path: entry_path,
                        source_dir: search_dir.to_string(),
                        selected: false,
                        merged: false,
                        verified: false,
                        rejection_reason: Some(format!("invalid extension filename '{}'", de.name)),
                        scope: Vec::new(),
                        reload_manager: false,
                        root_digest_sha384: None,
                        publisher: None,
                    });
                    continue;
                };
                let base_no_ext = entry_path.strip_suffix(".raw").expect(".raw").to_string();
                dir_raws.push(DiscoveredRawCandidate {
                    name: name.to_string(),
                    filename_version: ver,
                    path: entry_path,
                    base_no_ext,
                    source_dir: search_dir.to_string(),
                });
            }
        }

        // Shadowing check: only verified candidates claim `claimed_dir_for_name` so wrong-scope
        // (e.g. `initrd`-only) entries in `/.extra` do not shadow valid lower-priority extensions (`M7`).
        let mut names_in_this_dir = BTreeSet::new();
        for raw in dir_raws {
            if let Some(winner_dir) = claimed_dir_for_name.get(&raw.name) {
                all_candidates.push(ExtCandidateInfo {
                    name: raw.name,
                    version: (!raw.filename_version.is_empty()).then_some(raw.filename_version),
                    path: raw.path,
                    source_dir: raw.source_dir,
                    selected: false,
                    merged: false,
                    verified: false,
                    rejection_reason: Some(format!(
                        "shadowed by higher-priority directory '{winner_dir}'"
                    )),
                    scope: Vec::new(),
                    reload_manager: false,
                    root_digest_sha384: None,
                    publisher: None,
                });
                continue;
            }
            if processed_candidates >= max_candidates {
                let is_merged = currently_merged_paths.contains(&raw.path);
                all_candidates.push(ExtCandidateInfo {
                    name: raw.name,
                    version: (!raw.filename_version.is_empty()).then_some(raw.filename_version),
                    path: raw.path,
                    source_dir: raw.source_dir,
                    selected: false,
                    merged: is_merged,
                    verified: false,
                    rejection_reason: Some(format!(
                        "extension inspection budget exceeded ({max_candidates} candidates)"
                    )),
                    scope: Vec::new(),
                    reload_manager: false,
                    root_digest_sha384: None,
                    publisher: None,
                });
                continue;
            }
            processed_candidates += 1;
            let is_merged = currently_merged_paths.contains(&raw.path);

            let verify_res: Result<(VerifiedExtLayer, ExtCandidateInfo), String> = async {
                let (file, size) = open_pinned_file_nofollow(vfs, &raw.path)
                    .await
                    .map_err(|e| format!("open {} failed: {e:?}", raw.path))?;
                if cumulative_bytes.saturating_add(size) > max_total_bytes {
                    let _ = file.close().await;
                    return Err(format!(
                        "extension inspection byte budget exceeded ({max_total_bytes} bytes)"
                    ));
                }
                cumulative_bytes = cumulative_bytes.saturating_add(size);
                let mf_path = format!("{}.manifest.json", raw.base_no_ext);
                let sig_path = format!("{}.sig.json", raw.base_no_ext);
                let del_path = format!("{}.delegation.json", raw.base_no_ext);
                let mf_bytes = match read_companion_json_nofollow(vfs, &mf_path).await {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = file.close().await;
                        return Err(format!("read companion {mf_path}: {e:?}"));
                    }
                };
                let sig_bytes = match read_companion_json_nofollow(vfs, &sig_path).await {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = file.close().await;
                        return Err(format!("read companion {sig_path}: {e:?}"));
                    }
                };
                let del_bytes = match read_companion_json_nofollow(vfs, &del_path).await {
                    Ok(b) => Some(b),
                    Err(Errno::ENOENT) => None,
                    Err(e) => {
                        let _ = file.close().await;
                        return Err(format!("read companion {del_path}: {e:?}"));
                    }
                };
                let reader = Rc::new(PinnedFileArchiveReader {
                    file: file.clone(),
                    size,
                });
                let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                    .with_arena(ArenaConfig::fixed_32mib());
                let archive_fs = match cowfs::open_archive_cowfs(
                    reader,
                    format!("{}:{}", class.as_str(), raw.name),
                    cfg,
                )
                .await
                {
                    Ok(f) => Rc::new(f),
                    Err(e) => {
                        let _ = file.close().await;
                        return Err(format!("open archive {}: {e:?}", raw.path));
                    }
                };
                let digest_hex = archive_fs.current_head().root.to_hex();
                let pin_for_layer = if retain_pins { Some(file.clone()) } else { None };
                let verified = verify_opened_archive(
                    archive_fs,
                    &digest_hex,
                    class,
                    scope,
                    &raw.name,
                    &raw.filename_version,
                    raw.path.clone(),
                    raw.source_dir.clone(),
                    &mf_bytes,
                    &sig_bytes,
                    del_bytes.as_deref(),
                    host_os_release,
                    trust,
                    publisher_pins,
                    now,
                    pin_for_layer,
                )
                .await;
                match verified {
                    Ok(pair) => {
                        if !retain_pins {
                            // Drop archive handle cleanly and close raw pin so `EXT_IOC_LIST` leaks 0 FDs (`H7`).
                            let _ = file.close().await;
                        }
                        Ok(pair)
                    }
                    Err(reason) => {
                        let _ = file.close().await;
                        Err(reason)
                    }
                }
            }
            .await;

            match verify_res {
                Ok((layer, mut cand)) => {
                    names_in_this_dir.insert(raw.name.clone());
                    cand.merged = is_merged;
                    verified_by_name
                        .entry(raw.name.clone())
                        .or_default()
                        .push(layer);
                    all_candidates.push(cand);
                }
                Err(reason) => {
                    all_candidates.push(ExtCandidateInfo {
                        name: raw.name,
                        version: (!raw.filename_version.is_empty()).then_some(raw.filename_version),
                        path: raw.path,
                        source_dir: raw.source_dir,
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
        for name in names_in_this_dir {
            claimed_dir_for_name.insert(name, search_dir.to_string());
        }
    }

    (verified_by_name, all_candidates)
}

async fn ensure_hold_dir(vfs: &Vfs, path: &str) -> vfs::Result<()> {
    match vfs.statat(INIT, StartAnchor::Root, path, false).await {
        Ok(st) if st.kind() == S_IFDIR => Ok(()),
        Ok(_) => Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => {
            vfs.mkdirat(INIT, StartAnchor::Root, path, 0o700).await?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn find_mount_id_at_path(
    ns: &Rc<RefCell<MountNamespace>>,
    cred: &Cred,
    target_path: &str,
) -> Option<MountId> {
    let root_anchor = ns.borrow().root_anchor();
    let mi = vfs::format_mountinfo(cred, ns, &root_anchor, true).await;
    let norm_want = target_path.trim_end_matches('/');
    let mut found = None;
    for line in mi.lines() {
        let mut parts = line.split_whitespace();
        let Some(id_str) = parts.next() else {
            continue;
        };
        let Some(mp_raw) = parts.nth(3) else {
            continue;
        };
        let norm_mp = mp_raw.trim_end_matches('/');
        if norm_mp == norm_want
            && let Ok(id) = id_str.parse::<u64>()
        {
            found = Some(MountId(id));
        }
    }
    found
}

async fn move_mount_in_namespace(
    ns: &Rc<RefCell<MountNamespace>>,
    cred: &Cred,
    mount_id: MountId,
    target_path: &str,
) -> vfs::Result<()> {
    let ns_root = ns.borrow().root_anchor();
    let temp_ctx = FsContext {
        root: ns_root.clone(),
        cwd: ns_root,
        umask: cred.umask,
    };
    let empty_fds = FdTable::new();
    let resolved = vfs::walk::walk(
        cred,
        ns,
        &temp_ctx,
        &empty_fds,
        None,
        &StartAnchor::Root,
        target_path,
        WalkFlags::FOLLOW_LAST,
    )
    .await?;
    let WalkResult::Found {
        pin: dst_pin,
        entry: dst_entry,
        last_step,
        ..
    } = resolved
    else {
        return Err(Errno::ENOENT);
    };
    if dst_entry.metadata.file_type != FileType::Dir {
        return Err(Errno::ENOTDIR);
    }
    let mut opts = OpenOptions::new();
    opts.path(true);
    let open = dst_pin.fs().open(cred, &dst_entry.handle, &opts).await?;
    let mountpoint_open = FileRef::new(
        Rc::clone(dst_pin.fs()),
        open,
        dst_entry.handle.clone(),
        cred.clone(),
        &opts,
        &ReleaseQueue::new(),
    );
    let (mp_parent_node, mp_parent_handle, mp_name) = match last_step {
        Some((_p_pin, p_handle, name)) => (Some(p_handle.node), Some(p_handle), Some(name)),
        None => (None, None, None),
    };
    let att = MountAttachment {
        parent_pin: dst_pin,
        mountpoint: dst_entry.handle,
        mountpoint_open,
        mp_parent_node,
        mp_parent_handle,
        mp_name,
    };
    let move_res = ns.borrow_mut().try_move_mount(mount_id, att);
    match move_res {
        Ok(()) => Ok(()),
        Err(boxed) => {
            let (err, rejected) = *boxed;
            let _ = rejected.mountpoint_open.close().await;
            Err(err)
        }
    }
}

/// Propagate an overlay swap on `hierarchy` (`/etc`, `/usr`, or `/opt`) into one cloned session
/// namespace (`H1`), preserving any session-private `/opt/private` mount via `move_mount`.
async fn propagate_overlay_swap_to_namespace(
    vfs: &Vfs,
    sns: &Rc<RefCell<MountNamespace>>,
    root_cred: &Cred,
    hierarchy: &str,
    old_backing: Option<&Rc<MountBacking>>,
    new_mount: Option<&(Rc<MountBacking>, MountFlags, u64)>,
    hold_path: &str,
) {
    let old_id_in_ns = old_backing.and_then(|ob| {
        sns.borrow()
            .mounts()
            .iter()
            .rev()
            .find_map(|(&id, m)| Rc::ptr_eq(&m.slot.backing, ob).then_some(id))
    });

    let mut moved_priv_id: Option<MountId> = None;
    if hierarchy == "/opt"
        && let Some(priv_id) = find_mount_id_at_path(sns, root_cred, "/opt/private").await
        && ensure_hold_dir(vfs, hold_path).await.is_ok()
        && move_mount_in_namespace(sns, root_cred, priv_id, hold_path)
            .await
            .is_ok()
    {
        moved_priv_id = Some(priv_id);
    }

    if let Some(oid) = old_id_in_ns {
        let _ = sns.borrow_mut().detach_subtree(oid);
    }

    if let Some((backing, flags, locked_flags)) = new_mount {
        let _ = vfs
            .mount_on_namespace(
                sns,
                root_cred,
                Rc::clone(backing),
                None,
                "overlay",
                hierarchy,
                *flags,
                *locked_flags,
                None,
            )
            .await;
    }

    if let Some(priv_id) = moved_priv_id {
        let _ = move_mount_in_namespace(sns, root_cred, priv_id, "/opt/private").await;
    }
}

/// Atomically swap the `OverlayFs` mount on `hierarchy` (`/etc`, `/usr`, or `/opt`) across
/// `system_namespace` AND all live cloned session namespaces (`H1`), keeping any existing open fds
/// pinned on detached `MountPin`s and preserving `/opt/private` child mounts. Rolls back unchanged
/// on failure (`M7`).
async fn atomic_swap_hierarchy_overlay(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    hierarchy: &str,
    new_mount: Option<(Rc<MountBacking>, MountFlags, u64)>,
) -> Result<(), Error> {
    let sys_ns = vfs.system_namespace();
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let (old_id, old_backing) = {
        let st = state.borrow();
        (
            st.overlay_mount_ids.get(hierarchy).copied(),
            st.overlay_backings.get(hierarchy).cloned(),
        )
    };

    // Preserve `/opt/private` carrier subtree across `/opt` overlay swap via `MS_MOVE`.
    let mut moved_opt_private = false;
    let hold_path = "/run/.ext-opt-private-hold";
    if hierarchy == "/opt"
        && let (Ok(opt_st), Ok(priv_st)) = (
            vfs.statat(INIT, StartAnchor::Root, "/opt", false).await,
            vfs.statat(INIT, StartAnchor::Root, "/opt/private", false)
                .await,
        )
        && priv_st.kind() == S_IFDIR
        && priv_st.dev != opt_st.dev
        && ensure_hold_dir(vfs, hold_path).await.is_ok()
        && vfs
            .mount(
                INIT,
                "/opt/private",
                hold_path,
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .is_ok()
    {
        moved_opt_private = true;
    }

    if let Some(prev_id) = old_id
        && let Err(e) = vfs
            .umount2_expected(INIT, hierarchy, umount_flags::MNT_DETACH, Some(prev_id))
            .await
        && e != Errno::EINVAL
        && e != Errno::ENOENT
    {
        if moved_opt_private {
            let _ = vfs
                .mount(
                    INIT,
                    hold_path,
                    "/opt/private",
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await;
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, hold_path, true)
                .await;
        }
        return Err(Error::from(e));
    }

    let mut installed_new_id: Option<MountId> = None;
    let mount_res = match &new_mount {
        Some((backing, flags, locked_flags)) => {
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(backing),
                    None,
                    "overlay",
                    hierarchy,
                    *flags,
                    *locked_flags,
                    None,
                )
                .await
            {
                Ok(new_id) => {
                    installed_new_id = Some(new_id);
                    let mut st = state.borrow_mut();
                    st.overlay_mount_ids.insert(hierarchy.to_string(), new_id);
                    st.overlay_backings
                        .insert(hierarchy.to_string(), Rc::clone(backing));
                    Ok(())
                }
                Err(e) => {
                    // Roll back to previous overlay backing if present.
                    if let Some(ref prev_backing) = old_backing {
                        let (rb_flags, rb_locked) =
                            hierarchy_overlay_flags(hierarchy, prev_backing.ceiling_rdonly);
                        if let Ok(rb_id) = vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                Rc::clone(prev_backing),
                                None,
                                "overlay",
                                hierarchy,
                                rb_flags,
                                rb_locked,
                                None,
                            )
                            .await
                        {
                            let mut st = state.borrow_mut();
                            st.overlay_mount_ids.insert(hierarchy.to_string(), rb_id);
                            st.overlay_backings
                                .insert(hierarchy.to_string(), Rc::clone(prev_backing));
                        }
                    }
                    Err(Error::from(e))
                }
            }
        }
        None => {
            let mut st = state.borrow_mut();
            st.overlay_mount_ids.remove(hierarchy);
            st.overlay_backings.remove(hierarchy);
            Ok(())
        }
    };

    if moved_opt_private {
        let restore_res = vfs
            .mount(
                INIT,
                hold_path,
                "/opt/private",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
        if let Err(restore_err) = restore_res {
            // Roll back `/opt` overlay if restoring `/opt/private` failed so `/opt/private` is
            // never stranded at `/run/.ext-opt-private-hold` (`M7`).
            if let Some(nid) = installed_new_id {
                let _ = vfs
                    .umount2_expected(INIT, hierarchy, umount_flags::MNT_DETACH, Some(nid))
                    .await;
            }
            if let Some(ref prev_backing) = old_backing {
                let (rb_flags, rb_locked) =
                    hierarchy_overlay_flags(hierarchy, prev_backing.ceiling_rdonly);
                if let Ok(rb_id) = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(prev_backing),
                        None,
                        "overlay",
                        hierarchy,
                        rb_flags,
                        rb_locked,
                        None,
                    )
                    .await
                {
                    let mut st = state.borrow_mut();
                    st.overlay_mount_ids.insert(hierarchy.to_string(), rb_id);
                    st.overlay_backings
                        .insert(hierarchy.to_string(), Rc::clone(prev_backing));
                }
            } else {
                let mut st = state.borrow_mut();
                st.overlay_mount_ids.remove(hierarchy);
                st.overlay_backings.remove(hierarchy);
            }
            let _ = vfs
                .mount(
                    INIT,
                    hold_path,
                    "/opt/private",
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await;
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, hold_path, true)
                .await;
            return Err(Error::because(
                restore_err,
                "failed to restore /opt/private after /opt overlay swap",
            ));
        }
    }

    if mount_res.is_ok() {
        for sns in extra_nss {
            if !Rc::ptr_eq(sns, &sys_ns) {
                propagate_overlay_swap_to_namespace(
                    vfs,
                    sns,
                    &root_cred,
                    hierarchy,
                    old_backing.as_ref(),
                    new_mount.as_ref(),
                    hold_path,
                )
                .await;
            }
        }
    }

    if hierarchy == "/opt" {
        let _ = vfs
            .unlinkat(INIT, StartAnchor::Root, hold_path, true)
            .await;
    }

    mount_res
}

async fn apply_extension_layers(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    class: ExtensionClass,
    layers: Vec<VerifiedExtLayer>,
    mark_merged: bool,
) -> Result<(), Error> {
    let volatile_mode = state.borrow().volatile_mode;
    let cred = Cred::root();

    // Pre-build EVERY hierarchy overlay BEFORE detaching/swapping ANY live mount!
    type BuiltOverlaySpec = (Rc<MountBacking>, MountFlags, u64);
    let mut planned: Vec<(&'static str, Option<BuiltOverlaySpec>)> = Vec::new();
    for &hierarchy in class.hierarchies() {
        let sub_name = hierarchy.trim_start_matches('/');
        let mut ext_lowers: Vec<OverlayLayer> = Vec::new();
        for layer in &layers {
            if let Ok(entry) = layer.fs.lookup(&cred, &layer.fs.root(), sub_name).await
                && entry.metadata.file_type == FileType::Dir
            {
                ext_lowers.push(OverlayLayer {
                    fs: Rc::clone(&layer.fs),
                    root: entry.handle,
                    label: format!("{class}:{}", layer.info.name),
                });
            }
        }

        let base_opt = state.borrow().base_layers.get(hierarchy).cloned();
        if ext_lowers.is_empty() && hierarchy != "/etc" && !volatile_mode {
            // Unmerge `/usr` or `/opt` back to its underlying immutable base mount.
            planned.push((hierarchy, None));
            continue;
        }
        let Some(base_layer) = base_opt else {
            if ext_lowers.is_empty() {
                planned.push((hierarchy, None));
                continue;
            }
            return Err(Error::because(
                Errno::ENODEV,
                format!("immutable base layer for {hierarchy} is not registered"),
            ));
        };
        ext_lowers.push(base_layer);

        let volatile_upper = if volatile_mode {
            let existing = state.borrow().volatile_uppers.get(hierarchy).cloned();
            match existing {
                Some(u) => Some(u),
                None => {
                    let u = make_ephemeral_volatile_upper(
                        sub_name,
                        Box::new(|| {
                            let ts = crate::cowfs_bridge::now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    )
                    .await
                    .map_err(Error::from)?;
                    state
                        .borrow_mut()
                        .volatile_uppers
                        .insert(hierarchy.to_string(), u.clone());
                    Some(u)
                }
            }
        } else {
            None
        };

        let built = build_hierarchy_overlay(hierarchy, ext_lowers, volatile_upper)
            .map_err(Error::from)?;
        planned.push((hierarchy, Some(built)));
    }

    // Apply planned swaps; on partial failure for multi-hierarchy `sysext`, roll back earlier ones.
    let mut swapped: Vec<(&'static str, Option<Rc<MountBacking>>)> = Vec::new();
    for (hierarchy, new_mount) in planned {
        let prev = state.borrow().overlay_backings.get(hierarchy).cloned();
        if let Err(err) =
            Box::pin(atomic_swap_hierarchy_overlay(vfs, state, extra_nss, hierarchy, new_mount))
                .await
        {
            for (rb_h, rb_backing) in swapped.into_iter().rev() {
                let rb = rb_backing.map(|b| {
                    let (f, l) = hierarchy_overlay_flags(rb_h, b.ceiling_rdonly);
                    (b, f, l)
                });
                let _ =
                    Box::pin(atomic_swap_hierarchy_overlay(vfs, state, extra_nss, rb_h, rb)).await;
            }
            return Err(err);
        }
        swapped.push((hierarchy, prev));
    }

    let old_layers = {
        let mut st = state.borrow_mut();
        match class {
            ExtensionClass::Sysext => {
                st.sysext_merged = mark_merged && !layers.is_empty();
                std::mem::replace(&mut st.active_sysext, layers)
            }
            ExtensionClass::Confext => {
                st.confext_merged = mark_merged && !layers.is_empty();
                std::mem::replace(&mut st.active_confext, layers)
            }
        }
    };
    close_layer_pins(old_layers).await;
    Ok(())
}

/// Core merge/refresh helper (shared by Stage 2 auto-merge, `/dev/ext-ctl`, and native unit tests).
#[allow(clippy::too_many_arguments)]
pub async fn merge_or_refresh_extensions_core(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    class: ExtensionClass,
    scope: ExtensionScope,
    selector_override: Option<Vec<String>>,
    allow_already_merged: bool,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<(Vec<ActiveExtInfo>, Vec<ExtCandidateInfo>, bool), Error> {
    merge_or_refresh_extensions_in_namespaces(
        vfs,
        state,
        &[],
        class,
        scope,
        selector_override,
        allow_already_merged,
        fallback_trust,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn merge_or_refresh_extensions_in_namespaces(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    class: ExtensionClass,
    scope: ExtensionScope,
    selector_override: Option<Vec<String>>,
    allow_already_merged: bool,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<(Vec<ActiveExtInfo>, Vec<ExtCandidateInfo>, bool), Error> {
    if !allow_already_merged && state.borrow().is_merged(class) {
        return Err(Error::because(
            Errno::EBUSY,
            format!("{class} extensions are already merged (use refresh to atomically swap)"),
        ));
    }
    let (host_os_release, trust, base_pins, esp_sha384, default_selectors, merged_paths) = {
        let st = state.borrow();
        let os_rel = st.host_os_release.clone().ok_or_else(|| {
            Error::because(
                Errno::EINVAL,
                "immutable host os-release was not captured at boot",
            )
        })?;
        let trust = st
            .boot_trust
            .clone()
            .or(fallback_trust)
            .unwrap_or_else(empty_v4_trust);
        let pins = st.base_publisher_pins.clone();
        let esp_sha = st.esp_publisher_pins_sha384.clone();
        let sels = match class {
            ExtensionClass::Sysext => st.boot_sysext_selectors.clone(),
            ExtensionClass::Confext => st.boot_confext_selectors.clone(),
        };
        let merged_paths: BTreeSet<String> = st
            .active_for(class)
            .iter()
            .map(|l| l.info.path.clone())
            .collect();
        (os_rel, trust, pins, esp_sha, sels, merged_paths)
    };
    let effective_tokens = selector_override.unwrap_or(default_selectors);
    let selectors = parse_selector_list(&effective_tokens)?;
    let publisher_pins =
        load_effective_publisher_pins(vfs, &base_pins, esp_sha384.as_deref()).await?;

    let (verified_by_name, all_candidates) = Box::pin(discover_and_verify_extensions_bounded(
        vfs,
        class,
        scope,
        &host_os_release,
        &trust,
        &publisher_pins,
        &merged_paths,
        now,
        true,
        MAX_EXT_DIR_ENTRIES,
        MAX_EXT_SCAN_BYTES,
    ))
    .await;

    let all_verified_for_cleanup: Vec<VerifiedExtLayer> = verified_by_name
        .values()
        .flat_map(|v| v.iter().cloned())
        .collect();
    let selected = match select_verified_layers(&selectors, verified_by_name) {
        Ok(s) => s,
        Err(e) => {
            close_layer_pins(all_verified_for_cleanup).await;
            return Err(e);
        }
    };
    let selected_paths: BTreeSet<String> = selected.iter().map(|l| l.info.path.clone()).collect();
    let unselected: Vec<VerifiedExtLayer> = all_verified_for_cleanup
        .into_iter()
        .filter(|l| !selected_paths.contains(&l.info.path))
        .collect();
    close_layer_pins(unselected).await;

    let reload_manager = selected.iter().any(|l| l.info.reload_manager);
    let active_infos: Vec<ActiveExtInfo> = selected.iter().map(|l| l.info.clone()).collect();
    let rejected: Vec<ExtCandidateInfo> = all_candidates
        .into_iter()
        .filter(|c| !c.verified)
        .collect();

    Box::pin(apply_extension_layers(
        vfs,
        state,
        extra_nss,
        class,
        selected,
        !active_infos.is_empty(),
    ))
    .await?;
    if scope == ExtensionScope::System {
        state.borrow_mut().stage2_merged = true;
    }
    Ok((active_infos, rejected, reload_manager))
}

/// Core unmerge helper restoring immutable base mounts (or empty volatile `tmpfs` upper on `/etc`).
pub async fn unmerge_extensions_core(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    class: ExtensionClass,
) -> Result<ExtUnmergeResp, Error> {
    unmerge_extensions_in_namespaces(vfs, state, &[], class).await
}

pub async fn unmerge_extensions_in_namespaces(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    class: ExtensionClass,
) -> Result<ExtUnmergeResp, Error> {
    let (unmerged, reload_manager_requested): (Vec<String>, bool) = {
        let st = state.borrow();
        let cur = st.active_for(class);
        (
            cur.iter().map(|l| l.info.name.clone()).collect(),
            cur.iter().any(|l| l.info.reload_manager),
        )
    };
    apply_extension_layers(vfs, state, extra_nss, class, Vec::new(), false).await?;
    state.borrow_mut().stage2_merged = true;
    Ok(ExtUnmergeResp {
        class,
        unmerged,
        reload_manager_requested,
    })
}

/// Core `EXT_IOC_LIST` helper (`H7`): uses `empty_v4_trust()` fallback so offline publisher-pinned
/// extensions verify, closes raw pins immediately (`retain_pins = false`), and caps unprivileged
/// candidate/byte budgets.
pub async fn list_extensions_core(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    class: ExtensionClass,
    caller_uid: u32,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<ExtListResp, Error> {
    let (host_os_release, trust, base_pins, esp_sha384, default_selectors, merged_paths) = {
        let st = state.borrow();
        let os_rel = st.host_os_release.clone().ok_or_else(|| {
            Error::because(
                Errno::EINVAL,
                "immutable host os-release was not captured at boot",
            )
        })?;
        let trust = st
            .boot_trust
            .clone()
            .or(fallback_trust)
            .unwrap_or_else(empty_v4_trust);
        let sels = match class {
            ExtensionClass::Sysext => st.boot_sysext_selectors.clone(),
            ExtensionClass::Confext => st.boot_confext_selectors.clone(),
        };
        let merged_paths: BTreeSet<String> = st
            .active_for(class)
            .iter()
            .map(|l| l.info.path.clone())
            .collect();
        (
            os_rel,
            trust,
            st.base_publisher_pins.clone(),
            st.esp_publisher_pins_sha384.clone(),
            sels,
            merged_paths,
        )
    };
    let publisher_pins =
        load_effective_publisher_pins(vfs, &base_pins, esp_sha384.as_deref()).await?;
    let (max_cands, max_bytes) = if caller_uid == 0 {
        (MAX_EXT_DIR_ENTRIES, MAX_EXT_SCAN_BYTES)
    } else {
        (UNPRIV_LIST_MAX_CANDIDATES, UNPRIV_LIST_MAX_BYTES)
    };
    let (verified_by_name, mut candidates) = discover_and_verify_extensions_bounded(
        vfs,
        class,
        ExtensionScope::System,
        &host_os_release,
        &trust,
        &publisher_pins,
        &merged_paths,
        now,
        false,
        max_cands,
        max_bytes,
    )
    .await;
    if let Ok(selectors) = parse_selector_list(&default_selectors)
        && let Ok(selected) = select_verified_layers(&selectors, verified_by_name)
    {
        let sel_paths: BTreeSet<String> = selected.into_iter().map(|l| l.info.path).collect();
        for cand in &mut candidates {
            if cand.verified && sel_paths.contains(&cand.path) {
                cand.selected = true;
            }
        }
    }
    Ok(ExtListResp { class, candidates })
}

/// Auto-merge Stage 2 `confext` and `sysext` once `/var` is mounted.
/// If explicit `os.sysext=` / `os.confext=` selectors require a missing/invalid extension, fails
/// closed (`Err`); otherwise merges all valid verified extensions and returns warning strings for
/// rejected candidates.
pub async fn auto_merge_stage2_extensions(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<Vec<String>, Error> {
    let mut warnings = Vec::new();
    for class in [ExtensionClass::Confext, ExtensionClass::Sysext] {
        // Keep any existing early-boot confexts unless new Stage 2 confexts refresh `/etc`.
        let has_selectors = {
            let st = state.borrow();
            match class {
                ExtensionClass::Sysext => !st.boot_sysext_selectors.is_empty(),
                ExtensionClass::Confext => !st.boot_confext_selectors.is_empty(),
            }
        };
        let has_host_release = state.borrow().host_os_release.is_some();
        if !has_host_release {
            continue;
        }
        let early_count = state.borrow().active_for(class).len();
        let res = Box::pin(merge_or_refresh_extensions_core(
            vfs,
            state,
            class,
            ExtensionScope::System,
            None,
            true,
            fallback_trust.clone(),
            now,
        ))
        .await;
        match res {
            Ok((active, rejected, _)) => {
                for r in rejected {
                    if let Some(reason) = r.rejection_reason {
                        warnings.push(format!(
                            "rejected {class} candidate {} ({}): {reason}",
                            r.name, r.path
                        ));
                    }
                }
                if active.is_empty() && early_count > 0 && class == ExtensionClass::Confext {
                    // Already had initrd-only confext; Stage 2 system scope intentionally replaced
                    // `/etc` with system-scope set (standard systemd-confext transition).
                }
            }
            Err(e) if has_selectors => return Err(e),
            Err(e) => warnings.push(format!("stage2 {class} auto-merge skipped: {e}")),
        }
    }
    Ok(warnings)
}

/// Capture an `OverlayLayer` for `sub_dir` (`"etc"`, `"opt"`, `"usr"`) directly from an underlying
/// `Filesystem` handle rooted at `root_handle`.
pub async fn lookup_base_dir_layer_at(
    fs: Rc<dyn Filesystem>,
    root_handle: &Handle,
    sub_dir: &str,
) -> Option<OverlayLayer> {
    let cred = Cred::root();
    let entry = fs.lookup(&cred, root_handle, sub_dir).await.ok()?;
    if entry.metadata.file_type == FileType::Dir {
        Some(OverlayLayer {
            fs,
            root: entry.handle,
            label: format!("base:/{sub_dir}"),
        })
    } else {
        None
    }
}

/// Capture an `OverlayLayer` for `sub_dir` (`"etc"`, `"opt"`, `"usr"`) directly from an underlying
/// `Filesystem` handle (e.g. root `CowFs` or `ImageFs`).
pub async fn lookup_base_dir_layer(
    fs: Rc<dyn Filesystem>,
    sub_dir: &str,
) -> Option<OverlayLayer> {
    let root = fs.root();
    lookup_base_dir_layer_at(fs, &root, sub_dir).await
}

/// Set mode/owner metadata helper kept minimal for Stage 1 `/.extra/` setup.
#[allow(dead_code)]
pub(crate) async fn seal_dir_mode(mem: &MemFs, handle: &Handle, mode: u16) {
    let _ = mem
        .setattr(
            &Cred::root(),
            handle,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await;
}

pub(crate) fn is_ext_ioctl(request: u32) -> bool {
    matches!(
        request,
        EXT_IOC_STATUS | EXT_IOC_LIST | EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH
    )
}

fn parse_strict_ext_req<T: serde::de::DeserializeOwned>(arg: &Value) -> Result<T, Error> {
    let bytes = if arg.is_null() {
        b"{}".to_vec()
    } else if let Some(s) = arg.as_str() {
        s.as_bytes().to_vec()
    } else {
        serde_json::to_vec(arg).map_err(|_| Error::from(Errno::EINVAL))?
    };
    if bytes.len() > MAX_EXT_META_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            format!("{EXT_CTL_DEVICE} payload exceeds {MAX_EXT_META_BYTES} bytes"),
        ));
    }
    image::parse(&bytes).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))
}

async fn verify_ext_ctl_fd(
    vfs: &Vfs,
    pid: u32,
    raw_fd: u32,
    require_admin_write: bool,
) -> Result<u32, Error> {
    let file = vfs
        .process_fds(pid)
        .map_err(Error::from)?
        .borrow()
        .get(raw_fd)
        .map_err(Error::from)?;
    if file.access() == vfs::Access::Path {
        return Err(Error::from(Errno::EBADF));
    }
    let meta = file.metadata().await.map_err(Error::from)?;
    let is_chr =
        (u32::from(meta.mode) & S_IFMT) == S_IFCHR || meta.file_type == FileType::CharDevice;
    if !is_chr || meta.rdev.as_deref() != Some("ext-ctl") {
        return Err(Error::from(Errno::ENOTTY));
    }
    let cred = vfs.process_cred(pid).map_err(Error::from)?;
    if require_admin_write {
        if !file.access().writes() {
            return Err(Error::from(Errno::EBADF));
        }
        if cred.identity.id != 0 {
            return Err(Error::from(Errno::EPERM));
        }
    }
    Ok(cred.identity.id)
}

impl Kernel {
    pub(crate) async fn ext_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Error> {
        let is_mutating = matches!(request, EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH);
        let serialize_op = is_mutating || request == EXT_IOC_LIST;
        let mut caller_uid = verify_ext_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;

        let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
        let op_lock = Rc::clone(&ext_state.borrow().op_lock);
        let _guard = if serialize_op {
            let g = op_lock.lock().await;
            caller_uid = verify_ext_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;
            Some(g)
        } else {
            None
        };
        let fallback_trust = {
            let inst_id = self.state.borrow().instance_id.to_string();
            crate::oci_trust_for_instance(&inst_id)
                .trust
                .or_else(crate::current_boot_trust)
        };
        let now = crate::now_secs();

        match request {
            EXT_IOC_STATUS => {
                let req: ExtStatusReq = parse_strict_ext_req(&arg)?;
                let st = ext_state.borrow();
                let resp = ExtStatusResp {
                    class: req.class,
                    merged: st.is_merged(req.class),
                    hierarchies: req
                        .class
                        .hierarchies()
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    volatile: st.volatile_mode,
                    active: st
                        .active_for(req.class)
                        .iter()
                        .map(|l| l.info.clone())
                        .collect(),
                    host_os_release: st.host_os_release.clone(),
                };
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_LIST => {
                let req: ExtListReq = parse_strict_ext_req(&arg)?;
                let resp = Box::pin(list_extensions_core(
                    vfs,
                    &ext_state,
                    req.class,
                    caller_uid,
                    fallback_trust,
                    now,
                ))
                .await?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_MERGE => {
                let req: ExtMergeReq = parse_strict_ext_req(&arg)?;
                let extra_nss = self.collect_extra_namespaces(vfs);
                let (active, rejected, reload_manager_requested) =
                    Box::pin(merge_or_refresh_extensions_in_namespaces(
                        vfs,
                        &ext_state,
                        &extra_nss,
                        req.class,
                        ExtensionScope::System,
                        req.selector,
                        false,
                        fallback_trust,
                        now,
                    ))
                    .await?;
                self.notify_namespaces_changed(vfs, &extra_nss);
                Ok(serde_json::to_value(ExtMergeResp {
                    class: req.class,
                    active,
                    rejected,
                    reload_manager_requested,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_UNMERGE => {
                let req: ExtUnmergeReq = parse_strict_ext_req(&arg)?;
                let extra_nss = self.collect_extra_namespaces(vfs);
                let resp = Box::pin(unmerge_extensions_in_namespaces(
                    vfs,
                    &ext_state,
                    &extra_nss,
                    req.class,
                ))
                .await?;
                self.notify_namespaces_changed(vfs, &extra_nss);
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_REFRESH => {
                let req: ExtRefreshReq = parse_strict_ext_req(&arg)?;
                let extra_nss = self.collect_extra_namespaces(vfs);
                let (active, rejected, reload_manager_requested) =
                    Box::pin(merge_or_refresh_extensions_in_namespaces(
                        vfs,
                        &ext_state,
                        &extra_nss,
                        req.class,
                        ExtensionScope::System,
                        req.selector,
                        true,
                        fallback_trust,
                        now,
                    ))
                    .await?;
                self.notify_namespaces_changed(vfs, &extra_nss);
                Ok(serde_json::to_value(ExtRefreshResp {
                    class: req.class,
                    active,
                    rejected,
                    reload_manager_requested,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            _ => Err(Error::from(Errno::ENOTTY)),
        }
    }
}
