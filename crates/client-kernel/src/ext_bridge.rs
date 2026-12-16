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
    ActiveExtInfo, EXT_CTL_DEVICE, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH,
    EXT_IOC_STAGE2_AUTO_MERGE, EXT_IOC_STATUS, EXT_IOC_UNMERGE, ExtCandidateInfo, ExtListReq,
    ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq, ExtRefreshResp,
    ExtStage2AutoMergeReq, ExtStage2AutoMergeResp, ExtStatusReq, ExtStatusResp, ExtUnmergeReq,
    ExtUnmergeResp, ExtensionClass, ExtensionRelease, ExtensionScope, MAX_OS_RELEASE_BYTES,
    OsRelease, parse_vpick_filename,
};
use abi::fs::{FileType, FsId, OpenOptions, SetAttr};
use abi::{Errno, Error, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use cowfs::CowFsConfig;
use cowtree::ArenaConfig;
use cowtree::archive::ArchiveReader;
use futures_util::lock::Mutex;
use image::{DdiKind, PublisherPin, Trust};
use serde_json::Value;
use sha2::{Digest as _, Sha384};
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
/// Candidate count ceiling for unprivileged (`uid != 0`) `EXT_IOC_LIST` requests (`H7` + `R2-M13`).
const UNPRIV_LIST_MAX_CANDIDATES: usize = 32;
/// Total directory entries scanned across search dirs & `.v/` subdirs for unprivileged `EXT_IOC_LIST` (`R2-M13`).
const UNPRIV_LIST_MAX_SCAN_ENTRIES: usize = 128;
/// Maximum rejection records allocated for unprivileged `EXT_IOC_LIST` (`R2-M13`).
const UNPRIV_LIST_MAX_REJECTIONS: usize = 32;
/// Total directory entries scanned across search dirs & `.v/` subdirs for root callers (`R2-M13`).
const ROOT_MAX_SCAN_ENTRIES: usize = MAX_EXT_DIR_ENTRIES * 4;
/// Maximum rejection records allocated for root callers (`R2-M13`).
const ROOT_MAX_REJECTIONS: usize = MAX_EXT_DIR_ENTRIES;
/// Cumulative archive byte budget for unprivileged (`uid != 0`) `EXT_IOC_LIST` requests (`H7`).
const UNPRIV_LIST_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum cumulative archive bytes for root `discover_and_verify_extensions` scan.
const MAX_EXT_SCAN_BYTES: u64 = 512 * 1024 * 1024;

/// Boot-pinned state of Stage 0 ESP `/boot/publisher-pins.json` (`R2-H3`).
///
/// Pinning **absence** as well as a present SHA-384 digest prevents post-boot creation of
/// `/boot/publisher-pins.json` on a writable ESP from injecting untrusted publisher pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspPinBootState {
    Absent,
    Present([u8; 48]),
}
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

#[cfg(test)]
impl VerifiedExtLayer {
    pub(crate) fn new_for_test(info: ActiveExtInfo, fs: Rc<dyn Filesystem>) -> Self {
        Self {
            info,
            fs,
            _raw_pin: None,
        }
    }

    pub(crate) fn new_for_test_with_pin(
        info: ActiveExtInfo,
        fs: Rc<dyn Filesystem>,
        raw_pin: FileRef,
    ) -> Self {
        Self {
            info,
            fs,
            _raw_pin: Some(raw_pin),
        }
    }

    pub(crate) fn raw_pin(&self) -> Option<&FileRef> {
        self._raw_pin.as_ref()
    }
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
    /// Exact `FsId`s of every managed extension/volatile overlay created per hierarchy (`R4-H3`)
    /// so `sync_hierarchy_overlay_to_namespace` NEVER detaches unrelated user/test `OverlayFs`
    /// mounts!
    pub(crate) managed_ext_fs_ids: BTreeMap<String, BTreeSet<FsId>>,
    /// Ephemeral `tmpfs` upperdirs created STRICTLY when `volatile_mode == true`.
    pub(crate) volatile_uppers: BTreeMap<String, OverlayUpper>,
    /// Active verified `sysext` layers (ordered lex-desc: highest precedence first).
    pub(crate) active_sysext: Vec<VerifiedExtLayer>,
    /// Active verified `confext` layers (ordered lex-desc: highest precedence first).
    pub(crate) active_confext: Vec<VerifiedExtLayer>,
    pub(crate) sysext_merged: bool,
    pub(crate) confext_merged: bool,
    /// Per-class Stage 2 auto-merge completion flags (`R2-H4`) so a failed mandatory `Sysext`
    /// is never skipped on retry after `Confext` succeeded.
    pub(crate) stage2_confext_merged: bool,
    pub(crate) stage2_sysext_merged: bool,
    /// Kernel-pinned `Trust` bundle loaded at boot (fallback if `current_boot_trust` is None).
    pub(crate) boot_trust: Option<Trust>,
    /// Verified publisher pins read strictly from immutable base `/etc/os-trust/publisher-pins.json`.
    pub(crate) base_publisher_pins: Vec<PublisherPin>,
    /// Stage 0/1 boot-pinned state of ESP `/boot/publisher-pins.json` (`R2-H3`: pins absence too!).
    pub(crate) esp_publisher_pins_state: EspPinBootState,
    /// Boot-locked selectors from `LockedBootPolicy`.
    pub(crate) boot_sysext_selectors: Vec<String>,
    pub(crate) boot_confext_selectors: Vec<String>,
    /// Monotonic counter bumped whenever `overlay_backings` changes so concurrent
    /// `session_begin_core` reconciles newly merged/unmerged overlays (`R3-H7`).
    pub(crate) mount_gen: u64,
    /// Serializes mutating `/dev/ext-ctl` operations (and root `EXT_IOC_LIST`).
    pub(crate) op_lock: Rc<Mutex<()>>,
    /// Dedicated concurrency guard for unprivileged `EXT_IOC_LIST` so unprivileged directory
    /// scans can never stall root `MERGE`/`UNMERGE`/`REFRESH` (`R3-M3`).
    pub(crate) unpriv_list_lock: Rc<Mutex<()>>,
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
            managed_ext_fs_ids: BTreeMap::new(),
            volatile_uppers: BTreeMap::new(),
            active_sysext: Vec::new(),
            active_confext: Vec::new(),
            sysext_merged: false,
            confext_merged: false,
            stage2_confext_merged: false,
            stage2_sysext_merged: false,
            boot_trust: None,
            base_publisher_pins: Vec::new(),
            esp_publisher_pins_state: EspPinBootState::Absent,
            boot_sysext_selectors: Vec::new(),
            boot_confext_selectors: Vec::new(),
            mount_gen: 0,
            op_lock: Rc::new(Mutex::new(())),
            unpriv_list_lock: Rc::new(Mutex::new(())),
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

    pub fn set_esp_publisher_pins_state(&mut self, state: EspPinBootState) {
        self.esp_publisher_pins_state = state;
    }

    pub fn esp_publisher_pins_state(&self) -> EspPinBootState {
        self.esp_publisher_pins_state
    }

    pub fn stage2_auto_merge_complete(&self) -> bool {
        self.stage2_confext_merged && self.stage2_sysext_merged
    }

    pub fn has_mandatory_stage2_selectors(&self) -> bool {
        (!self.stage2_confext_merged && !self.boot_confext_selectors.is_empty())
            || (!self.stage2_sysext_merged && !self.boot_sysext_selectors.is_empty())
    }

    pub fn is_stage2_merged(&self, class: ExtensionClass) -> bool {
        match class {
            ExtensionClass::Confext => self.stage2_confext_merged,
            ExtensionClass::Sysext => self.stage2_sysext_merged,
        }
    }

    pub(crate) fn mark_stage2_merged(&mut self, class: ExtensionClass) {
        match class {
            ExtensionClass::Confext => self.stage2_confext_merged = true,
            ExtensionClass::Sysext => self.stage2_sysext_merged = true,
        }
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
        self.managed_ext_fs_ids
            .entry(hierarchy.to_string())
            .or_default()
            .insert(backing.fs.id().clone());
        self.overlay_mount_ids
            .insert(hierarchy.to_string(), mount_id);
        self.overlay_backings.insert(hierarchy.to_string(), backing);
        self.mount_gen = self.mount_gen.wrapping_add(1);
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
    let mut symlinks: Vec<(String, String)> = Vec::new();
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
                    symlinks.push((child_path.clone(), target.clone()));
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

    // R2-H14: Audit full multi-hop symlink graph across the entire extension tree so chained
    // intermediate symlinks can never escape the extension roots or target protected paths.
    image::audit_extension_tree_symlinks(
        ddi_kind,
        symlinks.iter().map(|(p, t)| (p.as_str(), t.as_str())),
    )
    .map_err(|e| format!("forbidden symlink chain in {class}: {e}"))?;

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
/// size) and enforcing Stage 0/1 [`EspPinBootState`] (`R2-H3`: pins BOTH absence and exact SHA-384
/// digest so post-boot creation on a writable ESP is strictly rejected!).
pub async fn load_effective_publisher_pins(
    vfs: &Vfs,
    base_pins: &[PublisherPin],
    esp_pin_state: EspPinBootState,
) -> Result<Vec<PublisherPin>, Error> {
    let mut pins = base_pins.to_vec();
    match reject_symlink_ancestors_vfs(vfs, ESP_PUBLISHER_PINS_PATH).await {
        Ok(()) => {}
        Err(Errno::ENOENT) => {
            if matches!(esp_pin_state, EspPinBootState::Present(_)) {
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
            if matches!(esp_pin_state, EspPinBootState::Present(_)) {
                return Err(Error::because(
                    Errno::EACCES,
                    "boot-pinned /boot/publisher-pins.json is missing",
                ));
            }
            return Ok(pins);
        }
        Err(e) => return Err(Error::because(e, "open /boot/publisher-pins.json failed")),
    };
    let expected_sha = match esp_pin_state {
        EspPinBootState::Absent => {
            let _ = vfs.close(INIT, fd).await;
            return Err(Error::because(
                Errno::EACCES,
                "/boot/publisher-pins.json was absent at Stage 0 boot and cannot be added post-boot",
            ));
        }
        EspPinBootState::Present(digest) => digest,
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
    let actual_sha: [u8; 48] = Sha384::digest(&bytes).into();
    if actual_sha != expected_sha {
        return Err(Error::because(
            Errno::EACCES,
            "/boot/publisher-pins.json SHA-384 mismatch against Stage 0 boot pin",
        ));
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
        ROOT_MAX_SCAN_ENTRIES,
        ROOT_MAX_REJECTIONS,
    )
    .await
}

/// Bound directory entries BEFORE sorting/allocating full candidate sets (`R3-M3`).
///
/// - When `preserve_lex_order == false` (unprivileged `EXT_IOC_LIST`), selects at most `limit`
///   valid non-dot entries first and sorts ONLY that bounded `<= limit` slice (never sorting an
///   unbounded directory).
/// - When `preserve_lex_order == true` (root `MERGE`/`REFRESH`/`LIST`), keeps at most `limit`
///   lexicographically smallest valid entries using a bounded `BinaryHeap` (`O(K)` memory).
fn take_bounded_dir_entries(
    entries: Vec<vfs::DirEntry>,
    limit: usize,
    preserve_lex_order: bool,
) -> (Vec<vfs::DirEntry>, bool) {
    if limit == 0 {
        let any_valid = entries.iter().any(|de| {
            !(de.name == "."
                || de.name == ".."
                || de.name.starts_with('.')
                || de.name.contains("..")
                || de.name.contains(['/', '\\', '\0'])
                || de.name.chars().any(char::is_control))
        });
        return (Vec::new(), any_valid);
    }
    let is_valid = |de: &vfs::DirEntry| {
        !(de.name == "."
            || de.name == ".."
            || de.name.starts_with('.')
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control))
    };
    if !preserve_lex_order {
        let mut out = Vec::with_capacity(limit.min(entries.len()));
        let mut truncated = false;
        for de in entries {
            if !is_valid(&de) {
                continue;
            }
            if out.len() >= limit {
                truncated = true;
                break;
            }
            out.push(de);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        return (out, truncated);
    }
    struct ByName(vfs::DirEntry);
    impl PartialEq for ByName {
        fn eq(&self, other: &Self) -> bool {
            self.0.name == other.0.name
        }
    }
    impl Eq for ByName {}
    impl PartialOrd for ByName {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for ByName {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.0.name.cmp(&other.0.name)
        }
    }
    let mut heap: std::collections::BinaryHeap<ByName> =
        std::collections::BinaryHeap::with_capacity(limit.min(entries.len()).saturating_add(1));
    let mut truncated = false;
    for de in entries {
        if !is_valid(&de) {
            continue;
        }
        if heap.len() < limit {
            heap.push(ByName(de));
        } else {
            truncated = true;
            if let Some(top) = heap.peek()
                && de.name < top.0.name
            {
                heap.pop();
                heap.push(ByName(de));
            }
        }
    }
    let mut out: Vec<vfs::DirEntry> = heap.into_iter().map(|b| b.0).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    (out, truncated)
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
    max_scan_entries: usize,
    max_rejections: usize,
) -> (BTreeMap<String, Vec<VerifiedExtLayer>>, Vec<ExtCandidateInfo>) {
    let preserve_lex_order = retain_pins || max_scan_entries > UNPRIV_LIST_MAX_SCAN_ENTRIES;
    let mut verified_by_name: BTreeMap<String, Vec<VerifiedExtLayer>> = BTreeMap::new();
    let mut all_candidates: Vec<ExtCandidateInfo> = Vec::new();
    let mut claimed_dir_for_name: BTreeMap<String, String> = BTreeMap::new();
    let mut processed_candidates = 0usize;
    let mut cumulative_bytes = 0u64;
    let mut scanned_entries = 0usize;
    let mut rejection_count = 0usize;
    let mut budget_truncated = false;

    let push_rejection = |all_candidates: &mut Vec<ExtCandidateInfo>,
                          rejection_count: &mut usize,
                          info: ExtCandidateInfo| {
        if *rejection_count < max_rejections {
            *rejection_count += 1;
            all_candidates.push(info);
        }
    };

    for &search_dir in class.search_dirs() {
        if scanned_entries >= max_scan_entries || processed_candidates >= max_candidates {
            budget_truncated = true;
            break;
        }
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
        let raw_dir_entries = vfs
            .readdir(INIT, StartAnchor::DirFd(dir_fd), ".")
            .await
            .unwrap_or_default();
        let _ = vfs.close(INIT, dir_fd).await;
        let dir_budget = max_scan_entries
            .saturating_sub(scanned_entries)
            .min(MAX_EXT_DIR_ENTRIES);
        let (dir_entries, dir_trunc) =
            take_bounded_dir_entries(raw_dir_entries, dir_budget, preserve_lex_order);
        if dir_trunc {
            budget_truncated = true;
        }

        let mut dir_raws: Vec<DiscoveredRawCandidate> = Vec::new();
        for de in dir_entries {
            if scanned_entries >= max_scan_entries {
                budget_truncated = true;
                break;
            }
            scanned_entries += 1;
            let entry_path = format!("{search_dir}/{}", de.name);
            let Ok(st) = vfs.statat(INIT, StartAnchor::Root, &entry_path, false).await else {
                continue;
            };
            if st.kind() == S_IFLNK {
                push_rejection(
                    &mut all_candidates,
                    &mut rejection_count,
                    ExtCandidateInfo {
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
                    },
                );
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
                let raw_sub_entries = vfs
                    .readdir(INIT, StartAnchor::DirFd(vfd), ".")
                    .await
                    .unwrap_or_default();
                let _ = vfs.close(INIT, vfd).await;
                let sub_budget = max_scan_entries
                    .saturating_sub(scanned_entries)
                    .min(MAX_EXT_DIR_ENTRIES);
                let (sub_entries, sub_trunc) =
                    take_bounded_dir_entries(raw_sub_entries, sub_budget, preserve_lex_order);
                if sub_trunc {
                    budget_truncated = true;
                }
                for sub in sub_entries {
                    if scanned_entries >= max_scan_entries {
                        budget_truncated = true;
                        break;
                    }
                    if !sub.name.ends_with(".raw") {
                        continue;
                    }
                    scanned_entries += 1;
                    let sub_path = format!("{entry_path}/{}", sub.name);
                    match vfs.statat(INIT, StartAnchor::Root, &sub_path, false).await {
                        Ok(sst) if sst.kind() == S_IFLNK => {
                            push_rejection(
                                &mut all_candidates,
                                &mut rejection_count,
                                ExtCandidateInfo {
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
                                },
                            );
                            continue;
                        }
                        Ok(sst) if sst.kind() == S_IFREG => {}
                        _ => continue,
                    }
                    let Some(ver) = parse_vpick_filename(&sub.name, vname) else {
                        push_rejection(
                            &mut all_candidates,
                            &mut rejection_count,
                            ExtCandidateInfo {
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
                            },
                        );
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
                    push_rejection(
                        &mut all_candidates,
                        &mut rejection_count,
                        ExtCandidateInfo {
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
                        },
                    );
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
                push_rejection(
                    &mut all_candidates,
                    &mut rejection_count,
                    ExtCandidateInfo {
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
                    },
                );
                continue;
            }
            if processed_candidates >= max_candidates {
                budget_truncated = true;
                let is_merged = currently_merged_paths.contains(&raw.path);
                push_rejection(
                    &mut all_candidates,
                    &mut rejection_count,
                    ExtCandidateInfo {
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
                    },
                );
                break;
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
                    push_rejection(
                        &mut all_candidates,
                        &mut rejection_count,
                        ExtCandidateInfo {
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
                        },
                    );
                }
            }
        }
        for name in names_in_this_dir {
            claimed_dir_for_name.insert(name, search_dir.to_string());
        }
    }

    if budget_truncated && rejection_count < max_rejections {
        all_candidates.push(ExtCandidateInfo {
            name: "<truncated>".to_string(),
            version: None,
            path: String::new(),
            source_dir: String::new(),
            selected: false,
            merged: false,
            verified: false,
            rejection_reason: Some(format!(
                "extension discovery truncated at budget (entries={max_scan_entries}, candidates={max_candidates})"
            )),
            scope: Vec::new(),
            reload_manager: false,
            root_digest_sha384: None,
            publisher: None,
        });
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
/// namespace (`R2-H6` + `R3-H7`), preserving any session-private `/opt/private` mount via
/// `move_mount`, propagating errors, and recording EVERY rollback restoration error rather than
/// discarding them.
#[cfg(test)]
async fn propagate_overlay_swap_to_namespace(
    vfs: &Vfs,
    sns: &Rc<RefCell<MountNamespace>>,
    root_cred: &Cred,
    hierarchy: &str,
    old_backing: Option<&Rc<MountBacking>>,
    new_mount: Option<&(Rc<MountBacking>, MountFlags, u64)>,
    hold_path: &str,
) -> Result<(), Error> {
    propagate_overlay_swap_to_namespace_checked(
        vfs,
        sns,
        root_cred,
        hierarchy,
        old_backing,
        None,
        new_mount,
        hold_path,
    )
    .await
}

/// Synchronously verify inside a `MountNamespace` borrow that `mid` is currently attached
/// directly at top-level `hierarchy` (`"/etc"`, `"/usr"`, or `"/opt"`) — either on `/` or
/// stacked on a mount at `hierarchy` — and has NOT been concurrently moved elsewhere (`R6-M18`).
fn is_mount_attached_at_hierarchy(ns: &MountNamespace, mid: MountId, hierarchy: &str) -> bool {
    let want_name = hierarchy.trim_start_matches('/');
    if want_name.is_empty() || want_name.contains('/') {
        return false;
    }
    let root_id = ns.root_mount_id();
    let mut cur = mid;
    let mut matched_component = false;
    for _ in 0..128 {
        if cur == root_id {
            return matched_component;
        }
        let Some(entry) = ns.entry(cur) else {
            return false;
        };
        let Some(att) = entry.parent.as_ref() else {
            return false;
        };
        let parent_root = att.parent_pin.root_node();
        if att.mp_name.is_none() {
            if att.mountpoint.node != parent_root {
                return false;
            }
        } else {
            if matched_component
                || att.mp_name.as_deref() != Some(want_name)
                || att.mp_parent_node != Some(parent_root)
            {
                return false;
            }
            matched_component = true;
        }
        cur = att.parent_pin.id();
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn propagate_overlay_swap_to_namespace_checked(
    vfs: &Vfs,
    sns: &Rc<RefCell<MountNamespace>>,
    root_cred: &Cred,
    hierarchy: &str,
    old_backing: Option<&Rc<MountBacking>>,
    managed_ids: Option<&BTreeSet<FsId>>,
    new_mount: Option<&(Rc<MountBacking>, MountFlags, u64)>,
    hold_path: &str,
) -> Result<(), Error> {
    // `R5-H4`: Resolve the exact `MountId` attached at `hierarchy` via `find_mount_id_at_path`
    // rather than reverse-searching all mounts by backing pointer, so unrelated bind mounts of a
    // managed overlay at other paths are NEVER matched as `already_new` or detached!
    let mount_at_hierarchy = find_mount_id_at_path(sns, root_cred, hierarchy).await;
    if let Some((new_b, _, _)) = new_mount
        && let Some(cur_id) = mount_at_hierarchy
        && sns
            .borrow()
            .entry(cur_id)
            .is_some_and(|m| Rc::ptr_eq(&m.slot.backing, new_b))
    {
        return Ok(());
    }
    let old_entry_meta = mount_at_hierarchy.and_then(|cur_id| {
        sns.borrow().entry(cur_id).and_then(|m| {
            let matches_old = old_backing.is_some_and(|ob| Rc::ptr_eq(&m.slot.backing, ob))
                || managed_ids.is_some_and(|ids| {
                    m.slot.backing.fstype == FsType::Overlay
                        && ids.contains(m.slot.backing.fs.id())
                });
            matches_old.then(|| {
                (
                    cur_id,
                    Rc::clone(&m.slot.backing),
                    m.source.clone(),
                    m.slot.effective_flags(),
                    m.slot.locked_flags(),
                )
            })
        })
    });

    let mut moved_priv_id: Option<MountId> = None;
    if hierarchy == "/opt"
        && let Some(priv_id) = find_mount_id_at_path(sns, root_cred, "/opt/private").await
    {
        ensure_hold_dir(vfs, hold_path).await.map_err(Error::from)?;
        move_mount_in_namespace(sns, root_cred, priv_id, hold_path)
            .await
            .map_err(Error::from)?;
        moved_priv_id = Some(priv_id);
    }

    let mut detached_old = false;
    if let Some((oid, _, _, _, _)) = &old_entry_meta {
        let detach_res: vfs::Result<()> = {
            let mut ns_mut = sns.borrow_mut();
            if !ns_mut.contains_mount(*oid) {
                Err(Errno::ENOENT)
            } else if !is_mount_attached_at_hierarchy(&ns_mut, *oid, hierarchy) {
                // `R6-M18`: Re-verify inside the namespace borrow immediately before detaching
                // that `*oid` is STILL attached at `hierarchy` (closing async TOCTOU if `*oid`
                // was concurrently `MS_MOVE`d elsewhere across `.await`).
                Err(Errno::EAGAIN)
            } else {
                ns_mut.detach_subtree(*oid).map(|_| ())
            }
        };
        if let Err(e) = detach_res
            && e != Errno::EINVAL
            && e != Errno::ENOENT
        {
            if let Some(priv_id) = moved_priv_id
                && let Err(rb_e) =
                    move_mount_in_namespace(sns, root_cred, priv_id, "/opt/private").await
            {
                return Err(Error::because(
                    e,
                    format!(
                        "detach {hierarchy} overlay failed ({e:?}); rollback restoring /opt/private failed ({rb_e:?})"
                    ),
                ));
            }
            return Err(Error::from(e));
        }
        if detach_res.is_ok() {
            detached_old = true;
        }
    }

    let mut new_id_in_ns: Option<MountId> = None;
    if let Some((backing, flags, locked_flags)) = new_mount {
        match vfs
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
            .await
        {
            Ok(id) => new_id_in_ns = Some(id),
            Err(e) => {
                // Restore prior overlay and `/opt/private` cleanly on failure, recording every
                // rollback failure (`R3-H7`).
                let mut rollback_errs: Vec<String> = Vec::new();
                if detached_old
                    && let Some((_, ob, src, fl, lfl)) = &old_entry_meta
                    && let Err(rb_e) = vfs
                        .mount_on_namespace(
                            sns,
                            root_cred,
                            Rc::clone(ob),
                            None,
                            src,
                            hierarchy,
                            *fl,
                            *lfl,
                            None,
                        )
                        .await
                {
                    rollback_errs.push(format!("restore prior {hierarchy} overlay: {rb_e:?}"));
                }
                if let Some(priv_id) = moved_priv_id
                    && let Err(rb_e) =
                        move_mount_in_namespace(sns, root_cred, priv_id, "/opt/private").await
                {
                    rollback_errs.push(format!("restore /opt/private: {rb_e:?}"));
                }
                if rollback_errs.is_empty() {
                    return Err(Error::from(e));
                }
                return Err(Error::because(
                    e,
                    format!(
                        "mount {hierarchy} overlay in session namespace failed ({e:?}); rollback errors: {}",
                        rollback_errs.join("; ")
                    ),
                ));
            }
        }
    }

    if let Some(priv_id) = moved_priv_id
        && let Err(restore_err) =
            move_mount_in_namespace(sns, root_cred, priv_id, "/opt/private").await
    {
        let mut rollback_errs: Vec<String> = Vec::new();
        if let Some(nid) = new_id_in_ns
            && let Err(rb_e) = sns.borrow_mut().detach_subtree(nid)
        {
            rollback_errs.push(format!("detach new {hierarchy} overlay: {rb_e:?}"));
        }
        if detached_old
            && let Some((_, ob, src, fl, lfl)) = &old_entry_meta
            && let Err(rb_e) = vfs
                .mount_on_namespace(
                    sns,
                    root_cred,
                    Rc::clone(ob),
                    None,
                    src,
                    hierarchy,
                    *fl,
                    *lfl,
                    None,
                )
                .await
        {
            rollback_errs.push(format!("restore prior {hierarchy} overlay: {rb_e:?}"));
        }
        if let Err(rb_e) = move_mount_in_namespace(sns, root_cred, priv_id, "/opt/private").await {
            rollback_errs.push(format!("restore /opt/private on rollback: {rb_e:?}"));
        }
        let msg = if rollback_errs.is_empty() {
            "failed to restore /opt/private in session namespace after /opt overlay swap"
                .to_string()
        } else {
            format!(
                "failed to restore /opt/private in session namespace after /opt overlay swap; rollback errors: {}",
                rollback_errs.join("; ")
            )
        };
        return Err(Error::because(restore_err, msg));
    }

    Ok(())
}

/// Reconcile a single session mount namespace against `state.overlay_backings` for `hierarchy`
/// (`/etc`, `/usr`, or `/opt`) — called by `session_begin_core` right after registering a new
/// session so concurrent `EXT_IOC_*` swaps across async setup can never be missed (`R3-H7`).
pub(crate) async fn sync_hierarchy_overlay_to_namespace(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    sns: &Rc<RefCell<MountNamespace>>,
    hierarchy: &str,
) -> Result<(), Error> {
    let (desired, managed_ids) = {
        let st = state.borrow();
        (
            st.overlay_backings.get(hierarchy).cloned(),
            st.managed_ext_fs_ids
                .get(hierarchy)
                .cloned()
                .unwrap_or_default(),
        )
    };
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    // `R4-H3` + `R5-H4`: Check BOTH `already` and managed-overlay ownership strictly on the
    // exact `MountId` attached at `hierarchy` — NEVER by scanning unrelated bind mounts!
    let cur_mid = find_mount_id_at_path(sns, &root_cred, hierarchy).await;
    if let Some(ref des_b) = desired
        && let Some(mid) = cur_mid
        && sns
            .borrow()
            .entry(mid)
            .is_some_and(|m| Rc::ptr_eq(&m.slot.backing, des_b))
    {
        return Ok(());
    }

    let cur_overlay_backing = cur_mid.and_then(|mid| {
        sns.borrow().entry(mid).and_then(|e| {
            (e.slot.backing.fstype == FsType::Overlay
                && managed_ids.contains(e.slot.backing.fs.id()))
            .then(|| Rc::clone(&e.slot.backing))
        })
    });

    if desired.is_none() && cur_overlay_backing.is_none() {
        return Ok(());
    }

    let new_mount = desired.map(|b| {
        let (f, l) = hierarchy_overlay_flags(hierarchy, b.ceiling_rdonly);
        (b, f, l)
    });
    let hold_path = "/run/.ext-opt-private-hold";
    let res = propagate_overlay_swap_to_namespace_checked(
        vfs,
        sns,
        &root_cred,
        hierarchy,
        cur_overlay_backing.as_ref(),
        Some(&managed_ids),
        new_mount.as_ref(),
        hold_path,
    )
    .await;
    if hierarchy == "/opt" {
        let _ = vfs
            .unlinkat(INIT, StartAnchor::Root, hold_path, true)
            .await;
    }
    res
}

/// Compute the path prefix in `sys_ns` corresponding to PID 1's current chroot root.
///
/// Normally PID 1's root matches `sys_ns.root_anchor()` and this returns `""`. During Stage 1
/// `pivot_stage1_mounts` (`before_promotion`) or pre-pivot `switch_root` Stage 2 auto-merge, PID 1
/// is temporarily chrooted into `/sysroot` while `sys_ns` has not yet called `switch_root_move`,
/// so `vfs.mount_on_namespace(&sys_ns, ...)` must resolve targets under `"/sysroot"` (matching
/// `vfs.umount2_expected(INIT, hierarchy, ...)` which resolves inside PID 1's chroot).
async fn mount_path_in_sys_ns(
    sys_ns: &Rc<RefCell<MountNamespace>>,
    start_mount: MountId,
    start_handle: Handle,
) -> Result<String, Error> {
    let (ns_root, root_id) = {
        let ns_ref = sys_ns.borrow();
        (ns_ref.root_anchor(), ns_ref.root_mount_id())
    };
    let root_cred = Cred::root();
    let mut cur_mount = start_mount;
    let mut cur_handle = start_handle;
    let mut segments: Vec<String> = Vec::new();
    for _ in 0..64 {
        if cur_mount == root_id && cur_handle.node == ns_root.handle.node {
            segments.reverse();
            return Ok(if segments.is_empty() {
                String::new()
            } else {
                format!("/{}", segments.join("/"))
            });
        }
        let step = {
            let ns_ref = sys_ns.borrow();
            let entry = ns_ref
                .entry(cur_mount)
                .ok_or_else(|| Error::from(Errno::ESTALE))?;
            if cur_handle.node == entry.root.node {
                let att = entry
                    .parent
                    .as_ref()
                    .ok_or_else(|| Error::from(Errno::ESTALE))?;
                Ok((att.parent_pin.id(), att.mountpoint.clone()))
            } else {
                Err(Rc::clone(&entry.slot.backing.fs))
            }
        };
        match step {
            Ok((parent_mount, mp_handle)) => {
                cur_mount = parent_mount;
                cur_handle = mp_handle;
            }
            Err(fs) => match fs.parent(&root_cred, &cur_handle).await? {
                Some((parent_entry, name)) => {
                    segments.push(name);
                    cur_handle = parent_entry.handle;
                }
                None => return Err(Error::from(Errno::ESTALE)),
            },
        }
    }
    Err(Error::from(Errno::ELOOP))
}

async fn sys_ns_mount_prefix(vfs: &Vfs) -> Result<String, Error> {
    let sys_ns = vfs.system_namespace();
    let init_root = vfs.process_fs_context(INIT)?.borrow().root.clone();
    let (ns_root, is_switched) = {
        let ns_ref = sys_ns.borrow();
        (ns_ref.root_anchor(), ns_ref.is_root_switched())
    };
    if init_root.same_anchor(&ns_root) {
        return Ok(String::new());
    }
    if is_switched || init_root.handle.node != init_root.pin.root_node() {
        return Err(Error::because(
            Errno::ESTALE,
            "PID 1 root anchor diverged from system mount namespace",
        ));
    }
    mount_path_in_sys_ns(&sys_ns, init_root.pin.id(), init_root.handle).await
}

/// Atomically swap the `OverlayFs` mount on `hierarchy` (`/etc`, `/usr`, or `/opt`) across
/// `system_namespace` AND all live cloned session namespaces (`H1` + `R3-H7`), collecting live
/// session namespaces AFTER updating `sys_ns`, keeping open fds pinned on detached `MountPin`s,
/// preserving `/opt/private` child mounts, and propagating any rollback errors (`M7` + `R3-H7`).
async fn atomic_swap_hierarchy_overlay(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    hierarchy: &str,
    new_mount: Option<(Rc<MountBacking>, MountFlags, u64)>,
) -> Result<(), Error> {
    let sys_ns = vfs.system_namespace();
    let sys_prefix = sys_ns_mount_prefix(vfs).await?;
    let sys_target = if sys_prefix.is_empty() {
        hierarchy.to_string()
    } else {
        format!("{sys_prefix}{hierarchy}")
    };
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
        let mut rb_err = None;
        if moved_opt_private {
            if let Err(re) = vfs
                .mount(
                    INIT,
                    hold_path,
                    "/opt/private",
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
            {
                rb_err = Some(re);
            }
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, hold_path, true)
                .await;
        }
        return match rb_err {
            Some(re) => Err(Error::because(
                e,
                format!("detach {hierarchy} failed ({e:?}); rollback restoring /opt/private failed ({re:?})"),
            )),
            None => Err(Error::from(e)),
        };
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
                    &sys_target,
                    *flags,
                    *locked_flags,
                    None,
                )
                .await
            {
                Ok(new_id) => {
                    installed_new_id = Some(new_id);
                    state
                        .borrow_mut()
                        .record_overlay_mount(hierarchy, new_id, Rc::clone(backing));
                    Ok(())
                }
                Err(e) => {
                    // Roll back to previous overlay backing if present, recording rollback errors (`R3-H7`).
                    let mut rollback_errs: Vec<String> = Vec::new();
                    if let Some(ref prev_backing) = old_backing {
                        let (rb_flags, rb_locked) =
                            hierarchy_overlay_flags(hierarchy, prev_backing.ceiling_rdonly);
                        match vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                Rc::clone(prev_backing),
                                None,
                                "overlay",
                                &sys_target,
                                rb_flags,
                                rb_locked,
                                None,
                            )
                            .await
                        {
                            Ok(rb_id) => {
                                state.borrow_mut().record_overlay_mount(
                                    hierarchy,
                                    rb_id,
                                    Rc::clone(prev_backing),
                                );
                            }
                            Err(rb_e) => rollback_errs
                                .push(format!("restore prior {hierarchy} overlay: {rb_e:?}")),
                        }
                    }
                    if rollback_errs.is_empty() {
                        Err(Error::from(e))
                    } else {
                        Err(Error::because(
                            e,
                            format!(
                                "mount {hierarchy} overlay failed ({e:?}); rollback errors: {}",
                                rollback_errs.join("; ")
                            ),
                        ))
                    }
                }
            }
        }
        None => {
            let mut st = state.borrow_mut();
            st.overlay_mount_ids.remove(hierarchy);
            st.overlay_backings.remove(hierarchy);
            st.mount_gen = st.mount_gen.wrapping_add(1);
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
            // never stranded at `/run/.ext-opt-private-hold` (`M7` + `R3-H7`).
            let mut rollback_errs: Vec<String> = Vec::new();
            if let Some(nid) = installed_new_id
                && let Err(rb_e) = vfs
                    .umount2_expected(INIT, hierarchy, umount_flags::MNT_DETACH, Some(nid))
                    .await
            {
                rollback_errs.push(format!("detach new {hierarchy} overlay: {rb_e:?}"));
            }
            if let Some(ref prev_backing) = old_backing {
                let (rb_flags, rb_locked) =
                    hierarchy_overlay_flags(hierarchy, prev_backing.ceiling_rdonly);
                match vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(prev_backing),
                        None,
                        "overlay",
                        &sys_target,
                        rb_flags,
                        rb_locked,
                        None,
                    )
                    .await
                {
                    Ok(rb_id) => {
                        state.borrow_mut().record_overlay_mount(
                            hierarchy,
                            rb_id,
                            Rc::clone(prev_backing),
                        );
                    }
                    Err(rb_e) => {
                        rollback_errs.push(format!("restore prior {hierarchy} overlay: {rb_e:?}"));
                    }
                }
            } else {
                let mut st = state.borrow_mut();
                st.overlay_mount_ids.remove(hierarchy);
                st.overlay_backings.remove(hierarchy);
                st.mount_gen = st.mount_gen.wrapping_add(1);
            }
            if let Err(rb_e) = vfs
                .mount(
                    INIT,
                    hold_path,
                    "/opt/private",
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
            {
                rollback_errs.push(format!("restore /opt/private on rollback: {rb_e:?}"));
            }
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, hold_path, true)
                .await;
            let detail = if rollback_errs.is_empty() {
                "failed to restore /opt/private after /opt overlay swap".to_string()
            } else {
                format!(
                    "failed to restore /opt/private after /opt overlay swap; rollback errors: {}",
                    rollback_errs.join("; ")
                )
            };
            return Err(Error::because(restore_err, detail));
        }
    }

    let mut final_res = mount_res;
    if final_res.is_ok() {
        // `R3-H7`: Collect ALL live session namespaces AFTER swapping `sys_ns` and updating
        // `state.overlay_backings`/`mount_gen`, so concurrent `session_begin_core` calls during
        // async verification/overlay construction are never missed!
        let live_extra_nss = collect_extra_nss();
        let managed_ids = state
            .borrow()
            .managed_ext_fs_ids
            .get(hierarchy)
            .cloned()
            .unwrap_or_default();
        let mut applied_nss: Vec<Rc<RefCell<MountNamespace>>> = Vec::new();
        for sns in &live_extra_nss {
            if !Rc::ptr_eq(sns, &sys_ns) {
                if let Err(err) = propagate_overlay_swap_to_namespace_checked(
                    vfs,
                    sns,
                    &root_cred,
                    hierarchy,
                    old_backing.as_ref(),
                    Some(&managed_ids),
                    new_mount.as_ref(),
                    hold_path,
                )
                .await
                {
                    // R2-H6 + R3-H7: Roll back every already-propagated session namespace AND
                    // `sys_ns` (preserving `/opt/private`), recording every rollback failure!
                    let mut rollback_errs: Vec<String> = Vec::new();
                    let rb_spec = old_backing.as_ref().map(|b| {
                        let (f, l) = hierarchy_overlay_flags(hierarchy, b.ceiling_rdonly);
                        (Rc::clone(b), f, l)
                    });
                    let new_backing_ref = new_mount.as_ref().map(|(b, _, _)| b);
                    for prev_ns in applied_nss.into_iter().rev() {
                        if let Err(rb_e) = propagate_overlay_swap_to_namespace_checked(
                            vfs,
                            &prev_ns,
                            &root_cred,
                            hierarchy,
                            new_backing_ref,
                            None,
                            rb_spec.as_ref(),
                            hold_path,
                        )
                        .await
                        {
                            rollback_errs.push(format!("rollback session ns: {rb_e}"));
                        }
                    }
                    // Roll back `sys_ns` cleanly (moving `/opt/private` out and back if `/opt`).
                    let mut rb_moved_priv = false;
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
                        rb_moved_priv = true;
                    }
                    if let Some(nid) = installed_new_id
                        && let Err(rb_e) = vfs
                            .umount2_expected(INIT, hierarchy, umount_flags::MNT_DETACH, Some(nid))
                            .await
                    {
                        rollback_errs.push(format!("detach sys_ns {hierarchy}: {rb_e:?}"));
                    }
                    if let Some((rb_b, rb_f, rb_l)) = rb_spec {
                        match vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                Rc::clone(&rb_b),
                                None,
                                "overlay",
                                &sys_target,
                                rb_f,
                                rb_l,
                                None,
                            )
                            .await
                        {
                            Ok(rb_id) => {
                                state
                                    .borrow_mut()
                                    .record_overlay_mount(hierarchy, rb_id, rb_b);
                            }
                            Err(rb_e) => rollback_errs
                                .push(format!("restore sys_ns {hierarchy} overlay: {rb_e:?}")),
                        }
                    } else {
                        let mut st = state.borrow_mut();
                        st.overlay_mount_ids.remove(hierarchy);
                        st.overlay_backings.remove(hierarchy);
                        st.mount_gen = st.mount_gen.wrapping_add(1);
                    }
                    if rb_moved_priv
                        && let Err(rb_e) = vfs
                            .mount(
                                INIT,
                                hold_path,
                                "/opt/private",
                                None,
                                mount_flags::MS_MOVE,
                                None,
                            )
                            .await
                    {
                        rollback_errs.push(format!("restore sys_ns /opt/private: {rb_e:?}"));
                    }
                    final_res = if rollback_errs.is_empty() {
                        Err(err)
                    } else {
                        let errno = err.errno;
                        Err(Error::because(
                            errno,
                            format!("{err}; rollback errors: {}", rollback_errs.join("; ")),
                        ))
                    };
                    break;
                }
                applied_nss.push(Rc::clone(sns));
            }
        }
    }

    if hierarchy == "/opt" {
        let _ = vfs
            .unlinkat(INIT, StartAnchor::Root, hold_path, true)
            .await;
    }

    final_res
}

const MAX_COMPOSED_SYMLINK_AUDIT_ENTRIES: usize = 65_536;
const MAX_COMPOSED_SYMLINK_AUDIT_DEPTH: usize = 64;

fn is_path_blocked(path: &str, blocked: &BTreeSet<String>) -> bool {
    if blocked.contains(path) {
        return true;
    }
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if blocked.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn has_opaque_ancestor(path: &str, opaque_dirs: &BTreeSet<String>) -> bool {
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if opaque_dirs.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn is_ext_root_component(first: &str, class: ExtensionClass) -> bool {
    match class {
        ExtensionClass::Sysext => matches!(first, "usr" | "opt"),
        ExtensionClass::Confext => first == "etc",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditLayerKind {
    VolatileUpper,
    Ext,
    Base,
}

/// Borrowed per-hierarchy layers passed into [`audit_composed_extension_symlinks_with_uppers`]:
/// `(hierarchy, optional_existing_volatile_upper, ext_layers, optional_base_layer)`.
pub type HierarchyAuditInput<'a> = (
    &'a str,
    Option<&'a OverlayLayer>,
    &'a [OverlayLayer],
    Option<&'a OverlayLayer>,
);

/// Composed symlink audit across ALL selected extension layers (respecting precedence,
/// `CharDevice("0:0")` & `.wh.<name>` whiteouts, `trusted.overlay.opaque == "y"` /
/// `.wh..wh..opq` opaque dirs, and higher-priority directories shadowing lower non-directories,
/// `R4-M16`) PLUS optional existing volatile upper layers (`R4-H9`) and underlying base layer(s)
/// (`R3-H10`).
pub async fn audit_composed_extension_symlinks(
    class: ExtensionClass,
    hierarchies: &[(&str, &[OverlayLayer], Option<&OverlayLayer>)],
) -> Result<(), Error> {
    let with_uppers: Vec<HierarchyAuditInput<'_>> = hierarchies
        .iter()
        .map(|&(h, exts, base)| (h, None, exts, base))
        .collect();
    audit_composed_extension_symlinks_with_uppers(class, &with_uppers).await
}

/// Like [`audit_composed_extension_symlinks`], also auditing any pre-existing volatile upper layer
/// (highest precedence, walked BEFORE extension and base layers, `R4-H9`) so extension symlinks
/// can never chain through unaudited symlinks in a volatile upper!
pub async fn audit_composed_extension_symlinks_with_uppers(
    class: ExtensionClass,
    hierarchies: &[HierarchyAuditInput<'_>],
) -> Result<(), Error> {
    let has_any_ext = hierarchies.iter().any(|(_, _, exts, _)| !exts.is_empty());
    if !has_any_ext {
        return Ok(());
    }
    let cred = Cred::root();
    let ddi_kind = ddi_kind_for(class);

    // `R5-M16`: Pre-scan ONLY untrusted extension layers first (enforcing entry & depth caps on
    // extension trees); if selected extension layers contain ZERO symlinks, skip walking volatile
    // upper and base OS trees completely!
    let mut pre_entries: usize = 0;
    let mut any_ext_symlink = false;
    'pre_scan: for &(hierarchy, _, ext_layers, _) in hierarchies {
        for layer in ext_layers {
            let mut stack: Vec<(Handle, String, usize)> =
                vec![(layer.root.clone(), hierarchy.to_string(), 0)];
            while let Some((dir_handle, dir_path, depth)) = stack.pop() {
                let entries = layer
                    .fs
                    .read_dir(&cred, &dir_handle)
                    .await
                    .map_err(Error::from)?;
                for de in entries {
                    if de.name == "." || de.name == ".." {
                        continue;
                    }
                    pre_entries += 1;
                    if pre_entries > MAX_COMPOSED_SYMLINK_AUDIT_ENTRIES {
                        return Err(Error::because(
                            Errno::EFBIG,
                            format!(
                                "composed {class} tree exceeded {MAX_COMPOSED_SYMLINK_AUDIT_ENTRIES} entries during symlink audit"
                            ),
                        ));
                    }
                    if de.name == vfs::overlayfs::OVERLAY_WH_OPAQUE
                        || de.name.starts_with(vfs::overlayfs::OVERLAY_WH_PREFIX)
                    {
                        continue;
                    }
                    let child_path = format!("{dir_path}/{}", de.name);
                    let entry = layer
                        .fs
                        .lookup(&cred, &dir_handle, &de.name)
                        .await
                        .map_err(Error::from)?;
                    match entry.metadata.file_type {
                        FileType::Dir => {
                            if depth + 1 > MAX_COMPOSED_SYMLINK_AUDIT_DEPTH {
                                return Err(Error::because(
                                    Errno::ELOOP,
                                    format!(
                                        "composed {class} directory depth exceeded {MAX_COMPOSED_SYMLINK_AUDIT_DEPTH} at '{child_path}'"
                                    ),
                                ));
                            }
                            stack.push((entry.handle, child_path, depth + 1));
                        }
                        FileType::Symlink => {
                            any_ext_symlink = true;
                            break 'pre_scan;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if !any_ext_symlink {
        return Ok(());
    }

    let mut volatile_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut ext_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut base_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut visited_entries: usize = 0;

    for &(hierarchy, volatile_upper, ext_layers, base_layer) in hierarchies {
        let mut terminal_blocked: BTreeSet<String> = BTreeSet::new();
        let mut opaque_dirs: BTreeSet<String> = BTreeSet::new();
        // `R4-M16`: Track directories seen in strictly higher layers so a lower non-directory
        // (including a lower symlink or whiteout) at the same path is shadowed by the winning
        // directory AND stops layers below it from merging into that directory (matching
        // `OverlayFs` dir-vs-non-dir semantics!).
        let mut higher_dirs: BTreeSet<String> = BTreeSet::new();
        let all_layers: Vec<(&OverlayLayer, AuditLayerKind)> = volatile_upper
            .into_iter()
            .map(|u| (u, AuditLayerKind::VolatileUpper))
            .chain(ext_layers.iter().map(|l| (l, AuditLayerKind::Ext)))
            .chain(base_layer.into_iter().map(|b| (b, AuditLayerKind::Base)))
            .collect();

        for (layer, layer_kind) in all_layers {
            let mut new_terminal: Vec<String> = Vec::new();
            let mut new_opaque: Vec<String> = Vec::new();
            let mut new_dirs: Vec<String> = Vec::new();
            let mut stack: Vec<(Handle, String, usize)> =
                vec![(layer.root.clone(), hierarchy.to_string(), 0)];

            while let Some((dir_handle, dir_path, depth)) = stack.pop() {
                if is_path_blocked(&dir_path, &terminal_blocked)
                    || has_opaque_ancestor(&dir_path, &opaque_dirs)
                {
                    continue;
                }
                let xattr_opaque = layer
                    .fs
                    .getxattr(&cred, &dir_handle, vfs::overlayfs::OVERLAY_OPAQUE_XATTR)
                    .await
                    .is_ok_and(|v| v == b"y");
                if xattr_opaque {
                    new_opaque.push(dir_path.clone());
                }
                let entries = layer
                    .fs
                    .read_dir(&cred, &dir_handle)
                    .await
                    .map_err(Error::from)?;
                for de in entries {
                    if de.name == "." || de.name == ".." {
                        continue;
                    }
                    visited_entries += 1;
                    if visited_entries > MAX_COMPOSED_SYMLINK_AUDIT_ENTRIES {
                        return Err(Error::because(
                            Errno::EFBIG,
                            format!(
                                "composed {class} tree exceeded {MAX_COMPOSED_SYMLINK_AUDIT_ENTRIES} entries during symlink audit"
                            ),
                        ));
                    }
                    if de.name == vfs::overlayfs::OVERLAY_WH_OPAQUE {
                        new_opaque.push(dir_path.clone());
                        continue;
                    }
                    if let Some(wh_name) = de.name.strip_prefix(vfs::overlayfs::OVERLAY_WH_PREFIX) {
                        let wh_path = format!("{dir_path}/{wh_name}");
                        if !is_path_blocked(&wh_path, &terminal_blocked)
                            && !has_opaque_ancestor(&wh_path, &opaque_dirs)
                        {
                            if higher_dirs.contains(&wh_path) {
                                new_opaque.push(wh_path);
                            } else {
                                new_terminal.push(wh_path);
                            }
                        }
                        continue;
                    }
                    let child_path = format!("{dir_path}/{}", de.name);
                    if is_path_blocked(&child_path, &terminal_blocked)
                        || has_opaque_ancestor(&child_path, &opaque_dirs)
                    {
                        continue;
                    }
                    let entry = layer
                        .fs
                        .lookup(&cred, &dir_handle, &de.name)
                        .await
                        .map_err(Error::from)?;
                    match entry.metadata.file_type {
                        FileType::CharDevice if entry.metadata.rdev.as_deref() == Some("0:0") => {
                            if higher_dirs.contains(&child_path) {
                                new_opaque.push(child_path);
                            } else {
                                new_terminal.push(child_path);
                            }
                        }
                        FileType::Dir => {
                            if depth + 1 > MAX_COMPOSED_SYMLINK_AUDIT_DEPTH {
                                return Err(Error::because(
                                    Errno::ELOOP,
                                    format!(
                                        "composed {class} directory depth exceeded {MAX_COMPOSED_SYMLINK_AUDIT_DEPTH} at '{child_path}'"
                                    ),
                                ));
                            }
                            new_dirs.push(child_path.clone());
                            stack.push((entry.handle, child_path, depth + 1));
                        }
                        FileType::Symlink => {
                            if higher_dirs.contains(&child_path) {
                                // `R4-M16`: Winning higher-priority directory shadows this lower
                                // symlink and terminates merging of deeper layers beneath it.
                                new_opaque.push(child_path);
                            } else {
                                let target = layer
                                    .fs
                                    .read_link(&cred, &entry.handle)
                                    .await
                                    .map_err(Error::from)?;
                                new_terminal.push(child_path.clone());
                                match layer_kind {
                                    AuditLayerKind::VolatileUpper => {
                                        volatile_symlinks.insert(child_path, target);
                                    }
                                    AuditLayerKind::Ext => {
                                        ext_symlinks.insert(child_path, target);
                                    }
                                    AuditLayerKind::Base => {
                                        base_symlinks.insert(child_path, target);
                                    }
                                }
                            }
                        }
                        _ => {
                            if higher_dirs.contains(&child_path) {
                                new_opaque.push(child_path);
                            } else {
                                new_terminal.push(child_path);
                            }
                        }
                    }
                }
            }
            opaque_dirs.extend(new_opaque);
            terminal_blocked.extend(new_terminal);
            higher_dirs.extend(new_dirs);
        }
    }

    if ext_symlinks.is_empty() {
        return Ok(());
    }

    // 1. Expand EVERY visible extension symlink through the FULL composed symlink graph
    //    (including base-only OS symlinks AND existing volatile upper symlinks, `R4-H9`) so
    //    extension symlinks can NEVER chain through base or volatile upper symlinks to escape or
    //    hit protected paths, while recording ONLY the symlinks actually touched by extension
    //    symlink chains (`R5-M16`) so unrelated volatile-upper cycles never reject valid extensions!
    let mut full_composed: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in &base_symlinks {
        full_composed.insert(k.as_str(), v.as_str());
    }
    for (k, v) in &ext_symlinks {
        full_composed.insert(k.as_str(), v.as_str());
    }
    for (k, v) in &volatile_symlinks {
        full_composed.insert(k.as_str(), v.as_str());
    }
    let mut touched_links: BTreeSet<String> = BTreeSet::new();
    for link_path in ext_symlinks.keys() {
        // Reject any extension symlink placed beneath a symlink ancestor (extension OR base).
        let mut anc = link_path.as_str();
        while let Some((p, _)) = anc.rsplit_once('/') {
            if p.is_empty() {
                break;
            }
            if full_composed.contains_key(p) {
                return Err(Error::because(
                    Errno::EACCES,
                    format!(
                        "composed {class} symlink '{link_path}' lies beneath symlink ancestor '{p}'"
                    ),
                ));
            }
            anc = p;
        }

        let mut todo: std::collections::VecDeque<String> = link_path[1..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut hops: usize = 0;

        while let Some(seg) = todo.pop_front() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if parts.is_empty() || !is_ext_root_component(&parts[0], class) {
                        return Err(Error::because(
                            Errno::EACCES,
                            format!(
                                "composed {class} symlink '{link_path}' escapes {class} roots via '..'"
                            ),
                        ));
                    }
                    parts.pop();
                    continue;
                }
                name => {
                    if name.len() > 255 || name.contains('\0') {
                        return Err(Error::because(
                            Errno::EACCES,
                            format!("composed {class} symlink '{link_path}' has invalid component"),
                        ));
                    }
                    parts.push(name.to_string());
                }
            }

            let current = format!("/{}", parts.join("/"));
            if let Some(&target) = full_composed.get(current.as_str()) {
                touched_links.insert(current.clone());
                hops += 1;
                if hops > 40 {
                    return Err(Error::because(
                        Errno::EACCES,
                        format!(
                            "composed {class} symlink '{link_path}' exceeded hop limit (loop)"
                        ),
                    ));
                }
                if target.is_empty() || target.len() > 4096 || target.contains('\0') {
                    return Err(Error::because(
                        Errno::EACCES,
                        format!("composed {class} symlink '{link_path}' expanded invalid target"),
                    ));
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                for tseg in target.split('/').rev() {
                    todo.push_front(tseg.to_string());
                }
            } else if !todo.is_empty()
                && (!is_ext_root_component(&parts[0], class) || image::protected(&current))
            {
                return Err(Error::because(
                    Errno::EACCES,
                    format!(
                        "composed {class} symlink '{link_path}' traverses forbidden intermediate path '{current}'"
                    ),
                ));
            }
        }

        let resolved = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if image::is_forbidden_extension_symlink(link_path, &resolved, ddi_kind) {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "composed {class} symlink '{link_path}' resolves to forbidden target '{resolved}'"
                ),
            ));
        }
    }

    // 2. Validate ALL visible extension symlinks + ONLY the base/volatile-upper symlinks actually
    //    traversed by extension symlink chains via `os_image::audit_extension_tree_symlinks`
    //    (`R5-M16`), so unrelated volatile-upper cycles never reject valid extensions!
    let mut involved_composed: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in &ext_symlinks {
        involved_composed.insert(k.as_str(), v.as_str());
    }
    for (k, v) in base_symlinks.iter().chain(volatile_symlinks.iter()) {
        if touched_links.contains(k)
            && !involved_composed.contains_key(k.as_str())
            && !image::is_forbidden_extension_symlink(k, v, ddi_kind)
        {
            involved_composed.insert(k.as_str(), v.as_str());
        }
    }
    image::audit_extension_tree_symlinks(ddi_kind, involved_composed.iter().map(|(&k, &v)| (k, v)))
        .map_err(|e| {
            Error::because(
                Errno::EACCES,
                format!("composed {class} symlink audit failed: {e}"),
            )
        })?;

    Ok(())
}

async fn apply_extension_layers(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    class: ExtensionClass,
    layers: Vec<VerifiedExtLayer>,
    mark_merged: bool,
) -> Result<(), Error> {
    apply_extension_layers_inner(
        vfs,
        state,
        collect_extra_nss,
        class,
        layers,
        mark_merged,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_extension_layers_inner(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    class: ExtensionClass,
    layers: Vec<VerifiedExtLayer>,
    mark_merged: bool,
    defer_old_pins: Option<&mut Vec<VerifiedExtLayer>>,
) -> Result<(), Error> {
    let volatile_mode = state.borrow().volatile_mode;
    let cred = Cred::root();

    // `R3-H10` + `R4-H9`: Collect per-hierarchy existing volatile uppers (if `volatile_mode == true`),
    // extension layers, and underlying base layers first, then audit the FULL composed symlink
    // graph BEFORE constructing or swapping ANY overlay mount!
    struct HierarchyLayerInput {
        hierarchy: &'static str,
        existing_upper: Option<OverlayLayer>,
        ext_lowers: Vec<OverlayLayer>,
        base_opt: Option<OverlayLayer>,
    }
    let mut hierarchy_inputs: Vec<HierarchyLayerInput> = Vec::new();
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
        let (base_opt, existing_upper) = {
            let st = state.borrow();
            let base = st.base_layers.get(hierarchy).cloned();
            let upper = if volatile_mode {
                st.volatile_uppers.get(hierarchy).map(|u| OverlayLayer {
                    fs: Rc::clone(&u.fs),
                    root: u.upper_root.clone(),
                    label: format!("volatile-upper:{hierarchy}"),
                })
            } else {
                None
            };
            (base, upper)
        };
        hierarchy_inputs.push(HierarchyLayerInput {
            hierarchy,
            existing_upper,
            ext_lowers,
            base_opt,
        });
    }

    if !layers.is_empty() {
        let audit_slices: Vec<HierarchyAuditInput<'_>> = hierarchy_inputs
            .iter()
            .map(|h| {
                (
                    h.hierarchy,
                    h.existing_upper.as_ref(),
                    h.ext_lowers.as_slice(),
                    h.base_opt.as_ref(),
                )
            })
            .collect();
        audit_composed_extension_symlinks_with_uppers(class, &audit_slices).await?;
    }

    // Pre-build EVERY hierarchy overlay BEFORE detaching/swapping ANY live mount!
    type BuiltOverlaySpec = (Rc<MountBacking>, MountFlags, u64);
    let mut planned: Vec<(&'static str, Option<BuiltOverlaySpec>)> = Vec::new();
    for HierarchyLayerInput {
        hierarchy,
        existing_upper: _,
        mut ext_lowers,
        base_opt,
    } in hierarchy_inputs
    {
        let sub_name = hierarchy.trim_start_matches('/');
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

    // Apply planned swaps; on partial failure for multi-hierarchy `sysext`, roll back earlier ones
    // and record any rollback errors (`R3-H7`).
    let mut swapped: Vec<(&'static str, Option<Rc<MountBacking>>)> = Vec::new();
    for (hierarchy, new_mount) in planned {
        let prev = state.borrow().overlay_backings.get(hierarchy).cloned();
        if let Err(err) = Box::pin(atomic_swap_hierarchy_overlay(
            vfs,
            state,
            collect_extra_nss,
            hierarchy,
            new_mount,
        ))
        .await
        {
            let mut rollback_errs: Vec<String> = Vec::new();
            for (rb_h, rb_backing) in swapped.into_iter().rev() {
                let rb = rb_backing.map(|b| {
                    let (f, l) = hierarchy_overlay_flags(rb_h, b.ceiling_rdonly);
                    (b, f, l)
                });
                if let Err(rb_e) = Box::pin(atomic_swap_hierarchy_overlay(
                    vfs,
                    state,
                    collect_extra_nss,
                    rb_h,
                    rb,
                ))
                .await
                {
                    rollback_errs.push(format!("rollback {rb_h}: {rb_e}"));
                }
            }
            if rollback_errs.is_empty() {
                return Err(err);
            }
            let errno = err.errno;
            return Err(Error::because(
                errno,
                format!("{err}; rollback errors: {}", rollback_errs.join("; ")),
            ));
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
    if let Some(buf) = defer_old_pins {
        buf.extend(old_layers);
    } else {
        close_layer_pins(old_layers).await;
    }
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
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    merge_or_refresh_extensions_dynamic(
        vfs,
        state,
        &|| snapshot.clone(),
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
pub(crate) async fn merge_or_refresh_extensions_dynamic(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    class: ExtensionClass,
    scope: ExtensionScope,
    selector_override: Option<Vec<String>>,
    allow_already_merged: bool,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<(Vec<ActiveExtInfo>, Vec<ExtCandidateInfo>, bool), Error> {
    merge_or_refresh_extensions_dynamic_inner(
        vfs,
        state,
        collect_extra_nss,
        class,
        scope,
        selector_override,
        allow_already_merged,
        fallback_trust,
        now,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn merge_or_refresh_extensions_dynamic_inner(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    class: ExtensionClass,
    scope: ExtensionScope,
    selector_override: Option<Vec<String>>,
    allow_already_merged: bool,
    fallback_trust: Option<Trust>,
    now: u64,
    defer_old_pins: Option<&mut Vec<VerifiedExtLayer>>,
) -> Result<(Vec<ActiveExtInfo>, Vec<ExtCandidateInfo>, bool), Error> {
    if !allow_already_merged && state.borrow().is_merged(class) {
        return Err(Error::because(
            Errno::EBUSY,
            format!("{class} extensions are already merged (use refresh to atomically swap)"),
        ));
    }
    let (host_os_release, trust, base_pins, esp_pin_state, default_selectors, merged_paths) = {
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
        let esp_state = st.esp_publisher_pins_state;
        let sels = match class {
            ExtensionClass::Sysext => st.boot_sysext_selectors.clone(),
            ExtensionClass::Confext => st.boot_confext_selectors.clone(),
        };
        let merged_paths: BTreeSet<String> = st
            .active_for(class)
            .iter()
            .map(|l| l.info.path.clone())
            .collect();
        (os_rel, trust, pins, esp_state, sels, merged_paths)
    };
    let effective_tokens = selector_override.unwrap_or(default_selectors);
    let selectors = parse_selector_list(&effective_tokens)?;
    let publisher_pins = load_effective_publisher_pins(vfs, &base_pins, esp_pin_state).await?;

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
        ROOT_MAX_SCAN_ENTRIES,
        ROOT_MAX_REJECTIONS,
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

    Box::pin(apply_extension_layers_inner(
        vfs,
        state,
        collect_extra_nss,
        class,
        selected,
        !active_infos.is_empty(),
        defer_old_pins,
    ))
    .await?;
    if scope == ExtensionScope::System {
        state.borrow_mut().mark_stage2_merged(class);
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
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    unmerge_extensions_dynamic(vfs, state, &|| snapshot.clone(), class).await
}

pub(crate) async fn unmerge_extensions_dynamic(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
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
    apply_extension_layers(vfs, state, collect_extra_nss, class, Vec::new(), false).await?;
    state.borrow_mut().mark_stage2_merged(class);
    Ok(ExtUnmergeResp {
        class,
        unmerged,
        reload_manager_requested,
    })
}

/// Core `EXT_IOC_LIST` helper (`H7` + `R2-M13`): uses `empty_v4_trust()` fallback so offline
/// publisher-pinned extensions verify, closes raw pins immediately (`retain_pins = false`), and
/// caps unprivileged directory scans, rejection allocations, and candidate/byte budgets.
pub async fn list_extensions_core(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    class: ExtensionClass,
    caller_uid: u32,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<ExtListResp, Error> {
    let (host_os_release, trust, base_pins, esp_pin_state, default_selectors, merged_paths) = {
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
            st.esp_publisher_pins_state,
            sels,
            merged_paths,
        )
    };
    let publisher_pins = load_effective_publisher_pins(vfs, &base_pins, esp_pin_state).await?;
    let (max_cands, max_bytes, max_scan_entries, max_rejections) = if caller_uid == 0 {
        (
            MAX_EXT_DIR_ENTRIES,
            MAX_EXT_SCAN_BYTES,
            ROOT_MAX_SCAN_ENTRIES,
            ROOT_MAX_REJECTIONS,
        )
    } else {
        (
            UNPRIV_LIST_MAX_CANDIDATES,
            UNPRIV_LIST_MAX_BYTES,
            UNPRIV_LIST_MAX_SCAN_ENTRIES,
            UNPRIV_LIST_MAX_REJECTIONS,
        )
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
        max_scan_entries,
        max_rejections,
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

/// Auto-merge Stage 2 `confext` and `sysext` once `/var` is mounted (`R2-B3` + `R2-H4`).
///
/// - Tracks `stage2_confext_merged` and `stage2_sysext_merged` separately so a failed mandatory
///   `Sysext` is never skipped on retry after `Confext` succeeded.
/// - Fails closed when immutable `host_os_release` is missing and mandatory selectors exist.
pub async fn auto_merge_stage2_extensions(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<Vec<String>, Error> {
    auto_merge_stage2_extensions_in_namespaces(vfs, state, &[], fallback_trust, now).await
}

pub async fn auto_merge_stage2_extensions_in_namespaces(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<Vec<String>, Error> {
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    auto_merge_stage2_extensions_dynamic(vfs, state, &|| snapshot.clone(), fallback_trust, now).await
}

pub(crate) async fn auto_merge_stage2_extensions_dynamic(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    fallback_trust: Option<Trust>,
    now: u64,
) -> Result<Vec<String>, Error> {
    auto_merge_stage2_extensions_inner(vfs, state, collect_extra_nss, fallback_trust, now, None)
        .await
}

async fn auto_merge_stage2_extensions_inner(
    vfs: &Vfs,
    state: &Rc<RefCell<ExtManagerState>>,
    collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    fallback_trust: Option<Trust>,
    now: u64,
    mut defer_old_pins: Option<&mut Vec<VerifiedExtLayer>>,
) -> Result<Vec<String>, Error> {
    let mut warnings = Vec::new();
    for class in [ExtensionClass::Confext, ExtensionClass::Sysext] {
        if state.borrow().is_stage2_merged(class) {
            continue;
        }
        let (has_selectors, has_host_release) = {
            let st = state.borrow();
            let has_sel = match class {
                ExtensionClass::Sysext => !st.boot_sysext_selectors.is_empty(),
                ExtensionClass::Confext => !st.boot_confext_selectors.is_empty(),
            };
            (has_sel, st.host_os_release.is_some())
        };
        if !has_host_release {
            if has_selectors {
                return Err(Error::because(
                    Errno::ENOENT,
                    format!(
                        "immutable host os-release missing; cannot satisfy mandatory {class} selectors"
                    ),
                ));
            }
            state.borrow_mut().mark_stage2_merged(class);
            continue;
        }
        let early_count = state.borrow().active_for(class).len();
        let res = Box::pin(merge_or_refresh_extensions_dynamic_inner(
            vfs,
            state,
            collect_extra_nss,
            class,
            ExtensionScope::System,
            None,
            true,
            fallback_trust.clone(),
            now,
            defer_old_pins.as_deref_mut(),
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
            Err(e) => {
                state.borrow_mut().mark_stage2_merged(class);
                warnings.push(format!("stage2 {class} auto-merge skipped: {e}"));
            }
        }
    }
    Ok(warnings)
}

/// Transactional guard for pre-pivot Stage 2 extension auto-merge (`R5-H1` + `R5-H6`):
/// snapshots Stage 1 overlay backings, active layers, completion flags, and defers closing
/// replaced Stage 1 layer pins until BOTH `Confext` + `Sysext` AND the root pivot commit!
pub(crate) struct Stage2AutoMergeTx {
    pub(crate) pre_overlay_mount_ids: BTreeMap<String, MountId>,
    pub(crate) pre_overlay_backings: BTreeMap<String, Rc<MountBacking>>,
    pre_active_confext: Vec<VerifiedExtLayer>,
    pre_active_sysext: Vec<VerifiedExtLayer>,
    pre_confext_merged: bool,
    pre_sysext_merged: bool,
    pre_stage2_confext_merged: bool,
    pre_stage2_sysext_merged: bool,
    deferred_old_pins: Vec<VerifiedExtLayer>,
}

fn collect_unreferenced_pins(
    candidates: impl IntoIterator<Item = VerifiedExtLayer>,
    keep: &[&[VerifiedExtLayer]],
) -> Vec<VerifiedExtLayer> {
    let mut out: Vec<VerifiedExtLayer> = Vec::new();
    for cand in candidates {
        let is_kept = keep
            .iter()
            .any(|group| group.iter().any(|k| Rc::ptr_eq(&cand.fs, &k.fs)));
        if !is_kept && !out.iter().any(|e| Rc::ptr_eq(&e.fs, &cand.fs)) {
            out.push(cand);
        }
    }
    out
}

fn collect_discarded_new_pins(
    current: Vec<VerifiedExtLayer>,
    kept: &[VerifiedExtLayer],
) -> Vec<VerifiedExtLayer> {
    collect_unreferenced_pins(current, &[kept])
}

impl Stage2AutoMergeTx {
    pub(crate) fn begin(state: &Rc<RefCell<ExtManagerState>>) -> Self {
        let st = state.borrow();
        Self {
            pre_overlay_mount_ids: st.overlay_mount_ids.clone(),
            pre_overlay_backings: st.overlay_backings.clone(),
            pre_active_confext: st.active_confext.clone(),
            pre_active_sysext: st.active_sysext.clone(),
            pre_confext_merged: st.confext_merged,
            pre_sysext_merged: st.sysext_merged,
            pre_stage2_confext_merged: st.stage2_confext_merged,
            pre_stage2_sysext_merged: st.stage2_sysext_merged,
            deferred_old_pins: Vec::new(),
        }
    }

    pub(crate) async fn run_auto_merge(
        &mut self,
        vfs: &Vfs,
        state: &Rc<RefCell<ExtManagerState>>,
        collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
        fallback_trust: Option<Trust>,
        now: u64,
    ) -> Result<Vec<String>, Error> {
        auto_merge_stage2_extensions_inner(
            vfs,
            state,
            collect_extra_nss,
            fallback_trust,
            now,
            Some(&mut self.deferred_old_pins),
        )
        .await
    }

    pub(crate) async fn commit(self) {
        close_layer_pins(self.deferred_old_pins).await;
    }

    /// Roll back overlays, completion flags, and active layers while PID 1's root is still
    /// anchored at the candidate root where `run_auto_merge` executed (`R5-H1`).
    pub(crate) async fn rollback_in_current_root(
        self,
        vfs: &Vfs,
        state: &Rc<RefCell<ExtManagerState>>,
        collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    ) {
        for &hierarchy in &["/opt", "/usr", "/etc"] {
            let changed = {
                let st = state.borrow();
                st.overlay_mount_ids.get(hierarchy) != self.pre_overlay_mount_ids.get(hierarchy)
                    || match (
                        st.overlay_backings.get(hierarchy),
                        self.pre_overlay_backings.get(hierarchy),
                    ) {
                        (Some(a), Some(b)) => !Rc::ptr_eq(a, b),
                        (None, None) => false,
                        _ => true,
                    }
            };
            if changed {
                let rb = self.pre_overlay_backings.get(hierarchy).map(|b| {
                    let (f, l) = hierarchy_overlay_flags(hierarchy, b.ceiling_rdonly);
                    (Rc::clone(b), f, l)
                });
                let _ = Box::pin(atomic_swap_hierarchy_overlay(
                    vfs,
                    state,
                    collect_extra_nss,
                    hierarchy,
                    rb,
                ))
                .await;
            }
        }
        let discarded = {
            let mut st = state.borrow_mut();
            let old_cfx = std::mem::replace(&mut st.active_confext, self.pre_active_confext);
            let old_sys = std::mem::replace(&mut st.active_sysext, self.pre_active_sysext);
            st.confext_merged = self.pre_confext_merged;
            st.sysext_merged = self.pre_sysext_merged;
            st.stage2_confext_merged = self.pre_stage2_confext_merged;
            st.stage2_sysext_merged = self.pre_stage2_sysext_merged;
            st.mount_gen = st.mount_gen.wrapping_add(1);
            let mut d = collect_discarded_new_pins(old_cfx, &st.active_confext);
            d.extend(collect_discarded_new_pins(old_sys, &st.active_sysext));
            d
        };
        // Drop `deferred_old_pins` WITHOUT closing (clones remain live in `st.active_*`).
        drop(self.deferred_old_pins);
        close_layer_pins(discarded).await;
    }

    /// Roll back after `move_mount_root_expected(..., Some(cand_id))` failed (`R5-H1`), even if
    /// `src` was swapped to another mount covering `cand_id`: detach every newly created Stage 2
    /// overlay by exact `MountId`, restore prior overlays if `cand_id` is still visible, and
    /// restore Stage 2 completion flags + active layers cleanly.
    pub(crate) async fn rollback_after_move_failure(
        self,
        vfs: &Vfs,
        state: &Rc<RefCell<ExtManagerState>>,
        cand_id: MountId,
        collect_extra_nss: &impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    ) {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let (post_ids, post_backings) = {
            let st = state.borrow();
            (st.overlay_mount_ids.clone(), st.overlay_backings.clone())
        };
        let extra_nss = collect_extra_nss();
        let hold_path = "/run/.ext-opt-private-hold";

        for &hierarchy in &["/opt", "/usr", "/etc"] {
            if post_ids.get(hierarchy) != self.pre_overlay_mount_ids.get(hierarchy) {
                if let Some(&pid) = post_ids.get(hierarchy) {
                    let _ = sys_ns.borrow_mut().detach_subtree(pid);
                }
                let pre_spec = self.pre_overlay_backings.get(hierarchy).map(|b| {
                    let (f, l) = hierarchy_overlay_flags(hierarchy, b.ceiling_rdonly);
                    (Rc::clone(b), f, l)
                });
                let post_b = post_backings.get(hierarchy);
                for sns in &extra_nss {
                    if !Rc::ptr_eq(sns, &sys_ns) {
                        let _ = propagate_overlay_swap_to_namespace_checked(
                            vfs,
                            sns,
                            &root_cred,
                            hierarchy,
                            post_b,
                            None,
                            pre_spec.as_ref(),
                            hold_path,
                        )
                        .await;
                    }
                }
            }
        }

        let cand_visible_prefix: Option<String> = {
            let cand_root = sys_ns.borrow().entry(cand_id).map(|e| e.root.clone());
            if let Some(root_h) = cand_root {
                match mount_path_in_sys_ns(&sys_ns, cand_id, root_h).await {
                    Ok(prefix) if !prefix.is_empty() => {
                        if find_mount_id_at_path(&sys_ns, &root_cred, &prefix).await
                            == Some(cand_id)
                        {
                            Some(prefix)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        };

        let mut restored_ids = BTreeMap::new();
        let mut restored_backings = BTreeMap::new();
        let mut retained_post_hiers = BTreeSet::new();
        let mut restored_pre_hiers = BTreeSet::new();
        let mut failed_restore_hiers = BTreeSet::new();
        for (hier, old_id) in &self.pre_overlay_mount_ids {
            if sys_ns.borrow().contains_mount(*old_id) {
                restored_ids.insert(hier.clone(), *old_id);
                if let Some(b) = self.pre_overlay_backings.get(hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                restored_pre_hiers.insert(hier.clone());
            } else if let Some(&post_id) = post_ids.get(hier)
                && post_id != *old_id
                && sys_ns.borrow().contains_mount(post_id)
            {
                restored_ids.insert(hier.clone(), post_id);
                if let Some(b) = post_backings.get(hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                retained_post_hiers.insert(hier.clone());
            } else if let (Some(prefix), Some(old_b)) =
                (cand_visible_prefix.as_deref(), self.pre_overlay_backings.get(hier))
            {
                let target = format!("{prefix}{hier}");
                let (flags, locked) = hierarchy_overlay_flags(hier, old_b.ceiling_rdonly);
                if let Ok(remounted_id) = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(old_b),
                        None,
                        "overlay",
                        &target,
                        flags,
                        locked,
                        None,
                    )
                    .await
                {
                    if sys_ns.borrow().is_mount_ancestor(cand_id, remounted_id) {
                        restored_ids.insert(hier.clone(), remounted_id);
                        restored_backings.insert(hier.clone(), Rc::clone(old_b));
                        restored_pre_hiers.insert(hier.clone());
                    } else {
                        let _ = sys_ns.borrow_mut().detach_subtree(remounted_id);
                        failed_restore_hiers.insert(hier.clone());
                    }
                } else {
                    failed_restore_hiers.insert(hier.clone());
                }
            } else if self.pre_overlay_backings.contains_key(hier) {
                failed_restore_hiers.insert(hier.clone());
            }
        }
        for (hier, post_id) in post_ids {
            if !restored_ids.contains_key(&hier) && sys_ns.borrow().contains_mount(post_id) {
                restored_ids.insert(hier.clone(), post_id);
                if let Some(b) = post_backings.get(&hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                retained_post_hiers.insert(hier);
            }
        }

        let discarded = {
            let mut st = state.borrow_mut();
            st.overlay_mount_ids = restored_ids;
            st.overlay_backings = restored_backings;
            let mut candidate_discard = self.deferred_old_pins;
            if retained_post_hiers.contains("/etc") {
                candidate_discard.extend(self.pre_active_confext);
            } else if failed_restore_hiers.contains("/etc") {
                candidate_discard.extend(std::mem::take(&mut st.active_confext));
                candidate_discard.extend(self.pre_active_confext);
                st.confext_merged = false;
                st.stage2_confext_merged = false;
            } else {
                let old_cfx = std::mem::replace(&mut st.active_confext, self.pre_active_confext);
                candidate_discard.extend(old_cfx);
                st.confext_merged = self.pre_confext_merged;
                st.stage2_confext_merged = self.pre_stage2_confext_merged;
            }
            let sysext_retained_post =
                retained_post_hiers.contains("/usr") || retained_post_hiers.contains("/opt");
            let sysext_restored_pre =
                restored_pre_hiers.contains("/usr") || restored_pre_hiers.contains("/opt");
            let sysext_failed_restore =
                failed_restore_hiers.contains("/usr") || failed_restore_hiers.contains("/opt");
            if sysext_retained_post {
                if sysext_restored_pre {
                    for pre_l in self.pre_active_sysext {
                        if !st.active_sysext.iter().any(|k| Rc::ptr_eq(&k.fs, &pre_l.fs)) {
                            st.active_sysext.push(pre_l);
                        }
                    }
                } else {
                    candidate_discard.extend(self.pre_active_sysext);
                }
                st.sysext_merged = !st.active_sysext.is_empty();
            } else if sysext_failed_restore {
                if sysext_restored_pre {
                    let old_sys = std::mem::replace(&mut st.active_sysext, self.pre_active_sysext);
                    candidate_discard.extend(old_sys);
                    st.sysext_merged = self.pre_sysext_merged;
                    st.stage2_sysext_merged = false;
                } else {
                    candidate_discard.extend(std::mem::take(&mut st.active_sysext));
                    candidate_discard.extend(self.pre_active_sysext);
                    st.sysext_merged = false;
                    st.stage2_sysext_merged = false;
                }
            } else {
                let old_sys = std::mem::replace(&mut st.active_sysext, self.pre_active_sysext);
                candidate_discard.extend(old_sys);
                st.sysext_merged = self.pre_sysext_merged;
                st.stage2_sysext_merged = self.pre_stage2_sysext_merged;
            }
            st.mount_gen = st.mount_gen.wrapping_add(1);
            collect_unreferenced_pins(
                candidate_discard,
                &[&st.active_confext, &st.active_sysext],
            )
        };
        drop(self.pre_overlay_backings);
        close_layer_pins(discarded).await;
    }

    /// Roll back after `pivot_stage1_mounts` failed (`R5-H6` + `R6-H4`): `pivot_stage1_mounts`
    /// has attempted to unmount newly created Stage 2 overlays and restored PID 1 to Stage 1 `/`.
    /// - Tracks any blocked-rollback `post_id` overlay that remained mounted, NEVER closing layer
    ///   pins referenced by a still-mounted Stage 2 overlay and keeping `active_confext`/
    ///   `active_sysext` accurate for any retained Stage 2 overlay.
    /// - Before remounting any Stage 1 `pre_overlay_backings` onto `{newroot_prefix}{hier}`,
    ///   verifies `newroot_prefix` still resolves to `expected_newroot_id` (and verifies the
    ///   remounted overlay is a descendant of `expected_newroot_id` immediately after mounting),
    ///   NEVER attaching candidate A's Stage 1 overlay onto a swapped candidate B!
    /// - Surfaces all blocked-rollback / swapped-newroot / remount errors instead of silently
    ///   ignoring them and restoring stale `pre_active_*` metadata!
    pub(crate) async fn rollback_after_pivot_failure(
        self,
        vfs: &Vfs,
        state: &Rc<RefCell<ExtManagerState>>,
        newroot_prefix: &str,
        expected_newroot_id: Option<MountId>,
    ) -> Result<(), Error> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let (post_ids, post_backings) = {
            let st = state.borrow();
            (st.overlay_mount_ids.clone(), st.overlay_backings.clone())
        };
        let mut restored_ids = BTreeMap::new();
        let mut restored_backings = BTreeMap::new();
        let mut retained_post_hiers = BTreeSet::new();
        let mut restored_pre_hiers = BTreeSet::new();
        let mut failed_restore_hiers = BTreeSet::new();
        let mut rollback_errs: Vec<(Errno, String)> = Vec::new();

        for (hier, old_id) in &self.pre_overlay_mount_ids {
            if sys_ns.borrow().contains_mount(*old_id) {
                restored_ids.insert(hier.clone(), *old_id);
                if let Some(b) = self.pre_overlay_backings.get(hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                restored_pre_hiers.insert(hier.clone());
            } else if let Some(&post_id) = post_ids.get(hier)
                && post_id != *old_id
                && sys_ns.borrow().contains_mount(post_id)
            {
                // `R6-H4`: Blocked rollback left the Stage 2 `post_id` overlay mounted; reflect
                // live state accurately and retain its layer pins open!
                restored_ids.insert(hier.clone(), post_id);
                if let Some(b) = post_backings.get(hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                retained_post_hiers.insert(hier.clone());
                rollback_errs.push((
                    Errno::EBUSY,
                    format!(
                        "blocked rollback retained Stage 2 overlay mount {} at {hier}",
                        post_id.0
                    ),
                ));
            } else if let Some(old_b) = self.pre_overlay_backings.get(hier) {
                // `R6-H4`: Verify `newroot_prefix` still resolves to `expected_newroot_id` BEFORE
                // remounting Stage 1 `old_b` so candidate A's overlay is NEVER mounted onto a
                // swapped candidate B!
                if let Some(expected_id) = expected_newroot_id {
                    let current_at_prefix =
                        find_mount_id_at_path(&sys_ns, &root_cred, newroot_prefix).await;
                    if current_at_prefix != Some(expected_id) {
                        failed_restore_hiers.insert(hier.clone());
                        rollback_errs.push((
                            Errno::EACCES,
                            format!(
                                "refusing to remount Stage 1 {hier} overlay onto {newroot_prefix}: expected newroot mount {}, found {:?}",
                                expected_id.0,
                                current_at_prefix.map(|m| m.0)
                            ),
                        ));
                        continue;
                    }
                }
                let target = format!("{newroot_prefix}{hier}");
                let (flags, locked) = hierarchy_overlay_flags(hier, old_b.ceiling_rdonly);
                match vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(old_b),
                        None,
                        "overlay",
                        &target,
                        flags,
                        locked,
                        None,
                    )
                    .await
                {
                    Ok(remounted_id) => {
                        let wrong_parent = expected_newroot_id.is_some_and(|expected_id| {
                            !sys_ns
                                .borrow()
                                .is_mount_ancestor(expected_id, remounted_id)
                        });
                        if wrong_parent {
                            let _ = sys_ns.borrow_mut().detach_subtree(remounted_id);
                            failed_restore_hiers.insert(hier.clone());
                            rollback_errs.push((
                                Errno::EACCES,
                                format!(
                                    "Stage 1 {hier} overlay remount landed outside expected newroot mount {:?}; detached",
                                    expected_newroot_id.map(|m| m.0)
                                ),
                            ));
                        } else {
                            restored_ids.insert(hier.clone(), remounted_id);
                            restored_backings.insert(hier.clone(), Rc::clone(old_b));
                            restored_pre_hiers.insert(hier.clone());
                        }
                    }
                    Err(e) => {
                        failed_restore_hiers.insert(hier.clone());
                        rollback_errs.push((
                            e,
                            format!("failed to remount Stage 1 {hier} overlay at {target}: {e:?}"),
                        ));
                    }
                }
            }
        }
        // Preserve any blocked-rollback Stage 2 post overlay for hierarchies that had no pre-overlay.
        for (hier, post_id) in post_ids {
            if !restored_ids.contains_key(&hier) && sys_ns.borrow().contains_mount(post_id) {
                restored_ids.insert(hier.clone(), post_id);
                if let Some(b) = post_backings.get(&hier) {
                    restored_backings.insert(hier.clone(), Rc::clone(b));
                }
                retained_post_hiers.insert(hier.clone());
                rollback_errs.push((
                    Errno::EBUSY,
                    format!(
                        "blocked rollback retained Stage 2 overlay mount {} at {hier}",
                        post_id.0
                    ),
                ));
            }
        }

        let confext_retained_post = retained_post_hiers.contains("/etc");
        let confext_failed_restore = failed_restore_hiers.contains("/etc");
        let sysext_retained_post =
            retained_post_hiers.contains("/usr") || retained_post_hiers.contains("/opt");
        let sysext_restored_pre =
            restored_pre_hiers.contains("/usr") || restored_pre_hiers.contains("/opt");
        let sysext_failed_restore =
            failed_restore_hiers.contains("/usr") || failed_restore_hiers.contains("/opt");

        let discarded = {
            let mut st = state.borrow_mut();
            st.overlay_mount_ids = restored_ids;
            st.overlay_backings = restored_backings;

            let mut candidate_discard = self.deferred_old_pins;
            if confext_retained_post {
                // Keep Stage 2 `st.active_confext`, `st.confext_merged`, `st.stage2_confext_merged`
                // so pins backing the still-mounted Stage 2 `/etc` overlay remain open!
                candidate_discard.extend(self.pre_active_confext);
            } else if confext_failed_restore {
                // Stage 2 `/etc` detached and Stage 1 `/etc` could NOT be remounted: do NOT
                // restore stale `pre_active_confext` / `pre_confext_merged`!
                candidate_discard.extend(std::mem::take(&mut st.active_confext));
                candidate_discard.extend(self.pre_active_confext);
                st.confext_merged = false;
                st.stage2_confext_merged = false;
            } else {
                let old_cfx = std::mem::replace(&mut st.active_confext, self.pre_active_confext);
                candidate_discard.extend(old_cfx);
                st.confext_merged = self.pre_confext_merged;
                st.stage2_confext_merged = self.pre_stage2_confext_merged;
            }

            if sysext_retained_post {
                if sysext_restored_pre {
                    for pre_l in self.pre_active_sysext {
                        if !st.active_sysext.iter().any(|k| Rc::ptr_eq(&k.fs, &pre_l.fs)) {
                            st.active_sysext.push(pre_l);
                        }
                    }
                } else {
                    candidate_discard.extend(self.pre_active_sysext);
                }
                st.sysext_merged = !st.active_sysext.is_empty();
            } else if sysext_failed_restore {
                if sysext_restored_pre {
                    let old_sys = std::mem::replace(&mut st.active_sysext, self.pre_active_sysext);
                    candidate_discard.extend(old_sys);
                    st.sysext_merged = self.pre_sysext_merged;
                    st.stage2_sysext_merged = false;
                } else {
                    candidate_discard.extend(std::mem::take(&mut st.active_sysext));
                    candidate_discard.extend(self.pre_active_sysext);
                    st.sysext_merged = false;
                    st.stage2_sysext_merged = false;
                }
            } else {
                let old_sys = std::mem::replace(&mut st.active_sysext, self.pre_active_sysext);
                candidate_discard.extend(old_sys);
                st.sysext_merged = self.pre_sysext_merged;
                st.stage2_sysext_merged = self.pre_stage2_sysext_merged;
            }

            st.mount_gen = st.mount_gen.wrapping_add(1);
            collect_unreferenced_pins(
                candidate_discard,
                &[&st.active_confext, &st.active_sysext],
            )
        };
        drop(self.pre_overlay_backings);
        close_layer_pins(discarded).await;
        if let Some((first_errno, _)) = rollback_errs.first() {
            let first_errno = *first_errno;
            let msg = rollback_errs
                .into_iter()
                .map(|(_, m)| m)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(Error::because(first_errno, msg));
        }
        Ok(())
    }
}

/// Capture an `OverlayLayer` for `sub_dir` (`"etc"`, `"opt"`, `"usr"`) directly from an underlying
/// `Filesystem` handle rooted at `root_handle`, failing closed on any non-`ENOENT` lookup error or
/// symlink (`R2-H3`) so baked `/etc/os/homed-keys` revocations can never be silently dropped.
pub async fn lookup_base_dir_layer_at(
    fs: Rc<dyn Filesystem>,
    root_handle: &Handle,
    sub_dir: &str,
) -> vfs::Result<Option<OverlayLayer>> {
    let cred = Cred::root();
    match fs.lookup(&cred, root_handle, sub_dir).await {
        Ok(entry) if entry.metadata.file_type == FileType::Dir => Ok(Some(OverlayLayer {
            fs,
            root: entry.handle,
            label: format!("base:/{sub_dir}"),
        })),
        Ok(entry) if entry.metadata.file_type == FileType::Symlink => Err(Errno::ELOOP),
        Ok(_) => Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Capture an `OverlayLayer` for `sub_dir` (`"etc"`, `"opt"`, `"usr"`) directly from an underlying
/// `Filesystem` handle (e.g. root `CowFs` or `ImageFs`), failing closed on non-`ENOENT` errors.
pub async fn lookup_base_dir_layer(
    fs: Rc<dyn Filesystem>,
    sub_dir: &str,
) -> vfs::Result<Option<OverlayLayer>> {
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
        EXT_IOC_STATUS
            | EXT_IOC_LIST
            | EXT_IOC_MERGE
            | EXT_IOC_UNMERGE
            | EXT_IOC_REFRESH
            | EXT_IOC_STAGE2_AUTO_MERGE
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
        let is_mutating = matches!(
            request,
            EXT_IOC_MERGE | EXT_IOC_UNMERGE | EXT_IOC_REFRESH | EXT_IOC_STAGE2_AUTO_MERGE
        );
        let mut caller_uid = verify_ext_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;

        // `R3-M3`: Never hold `op_lock` for unprivileged `EXT_IOC_LIST` scans! Serialize
        // unprivileged list calls on their own `unpriv_list_lock` so unprivileged directory scans
        // can never stall root `MERGE`/`UNMERGE`/`REFRESH`/`STAGE2_AUTO_MERGE`.
        let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
        let (op_lock, unpriv_list_lock) = {
            let st = ext_state.borrow();
            (Rc::clone(&st.op_lock), Rc::clone(&st.unpriv_list_lock))
        };
        let serialize_op = is_mutating || (request == EXT_IOC_LIST && caller_uid == 0);
        let serialize_unpriv_list = request == EXT_IOC_LIST && caller_uid != 0;
        let _op_guard = if serialize_op {
            let g = op_lock.lock().await;
            caller_uid = verify_ext_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;
            Some(g)
        } else {
            None
        };
        let _unpriv_guard = if serialize_unpriv_list {
            let g = unpriv_list_lock.lock().await;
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
                let (active, rejected, reload_manager_requested) =
                    Box::pin(merge_or_refresh_extensions_dynamic(
                        vfs,
                        &ext_state,
                        &|| self.collect_extra_namespaces(vfs),
                        req.class,
                        ExtensionScope::System,
                        req.selector,
                        false,
                        fallback_trust,
                        now,
                    ))
                    .await?;
                let live_nss = self.collect_extra_namespaces(vfs);
                self.notify_namespaces_changed(vfs, &live_nss);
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
                let resp = Box::pin(unmerge_extensions_dynamic(
                    vfs,
                    &ext_state,
                    &|| self.collect_extra_namespaces(vfs),
                    req.class,
                ))
                .await?;
                let live_nss = self.collect_extra_namespaces(vfs);
                self.notify_namespaces_changed(vfs, &live_nss);
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_REFRESH => {
                let req: ExtRefreshReq = parse_strict_ext_req(&arg)?;
                let (active, rejected, reload_manager_requested) =
                    Box::pin(merge_or_refresh_extensions_dynamic(
                        vfs,
                        &ext_state,
                        &|| self.collect_extra_namespaces(vfs),
                        req.class,
                        ExtensionScope::System,
                        req.selector,
                        true,
                        fallback_trust,
                        now,
                    ))
                    .await?;
                let live_nss = self.collect_extra_namespaces(vfs);
                self.notify_namespaces_changed(vfs, &live_nss);
                Ok(serde_json::to_value(ExtRefreshResp {
                    class: req.class,
                    active,
                    rejected,
                    reload_manager_requested,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            EXT_IOC_STAGE2_AUTO_MERGE => {
                let _req: ExtStage2AutoMergeReq = parse_strict_ext_req(&arg)?;
                if ext_state.borrow().stage2_auto_merge_complete() {
                    if vfs.system_namespace().borrow().is_root_switched() {
                        let mut rt = self.vfs_rt.borrow_mut();
                        if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                            rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                        }
                    }
                    return serde_json::to_value(ExtStage2AutoMergeResp { merged: true })
                        .map_err(|_| Error::from(Errno::EIO));
                }
                let warnings = Box::pin(auto_merge_stage2_extensions_dynamic(
                    vfs,
                    &ext_state,
                    &|| self.collect_extra_namespaces(vfs),
                    fallback_trust,
                    now,
                ))
                .await?;
                if !warnings.is_empty() {
                    self.vfs_rt.borrow_mut().banners.extend(warnings);
                }
                if vfs.system_namespace().borrow().is_root_switched()
                    && ext_state.borrow().stage2_auto_merge_complete()
                {
                    let mut rt = self.vfs_rt.borrow_mut();
                    if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                        rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                    }
                }
                let live_nss = self.collect_extra_namespaces(vfs);
                self.notify_namespaces_changed(vfs, &live_nss);
                Ok(serde_json::to_value(ExtStage2AutoMergeResp { merged: true })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            _ => Err(Error::from(Errno::ENOTTY)),
        }
    }
}

#[cfg(test)]
mod r3_unit_tests {
    use super::*;
    use abi::ext_ctl::{EXT_IOC_STAGE2_AUTO_MERGE, ExtStage2AutoMergeResp};

    #[test]
    fn r2_h3_lookup_base_dir_layer_at_fails_closed_on_symlink_and_non_dir() {
        let mem = Rc::new(MemFs::new(
            FsId("r2-h3-base".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let cred = Cred::root();
        vfs::now_or_never(async {
            mem.mkdir(&cred, &mem.root(), "etc", 0o755).await.unwrap();
            mem.symlink(&cred, &mem.root(), "sym", "/etc")
                .await
                .unwrap();
            let mut opts = OpenOptions::new();
            opts.write(true).create(true);
            let (_, fh) = mem.create(&cred, &mem.root(), "reg", 0o644, &opts).await.unwrap();
            mem.release(&fh).await.unwrap();

            let fs_dyn: Rc<dyn Filesystem> = mem.clone();
            assert!(
                lookup_base_dir_layer(Rc::clone(&fs_dyn), "etc")
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                lookup_base_dir_layer(Rc::clone(&fs_dyn), "missing")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                lookup_base_dir_layer(Rc::clone(&fs_dyn), "sym")
                    .await
                    .err(),
                Some(Errno::ELOOP)
            );
            assert_eq!(
                lookup_base_dir_layer(Rc::clone(&fs_dyn), "reg")
                    .await
                    .err(),
                Some(Errno::ENOTDIR)
            );
        })
        .unwrap();
    }

    #[test]
    fn r2_h4_stage2_auto_merge_tracks_classes_separately_and_fails_closed_without_os_release() {
        let kernel = Kernel::new("boot-r2-h4", "inst-r2-h4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::new(RefCell::new(ExtManagerState::new()));
        vfs::now_or_never(async {
            // 1. Missing immutable `host_os_release` with mandatory selector MUST fail closed (`ENOENT`)!
            ext_state.borrow_mut().boot_sysext_selectors = vec!["required-ext".to_string()];
            let err = auto_merge_stage2_extensions(&vfs, &ext_state, None, 100)
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOENT);
            assert!(!ext_state.borrow().stage2_sysext_merged);
            assert!(!ext_state.borrow().stage2_auto_merge_complete());

            // 2. With `host_os_release` present, Confext (optional) succeeds while mandatory Sysext
            //    fails: `stage2_confext_merged == true`, `stage2_sysext_merged == false`, and a
            //    retry MUST NOT skip `Sysext`!
            let os_rel = OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap();
            ext_state.borrow_mut().host_os_release = Some(os_rel);
            let err2 = auto_merge_stage2_extensions(&vfs, &ext_state, None, 100)
                .await
                .unwrap_err();
            assert_eq!(err2.errno, Errno::ENOENT);
            assert!(ext_state.borrow().stage2_confext_merged);
            assert!(!ext_state.borrow().stage2_sysext_merged);
            assert!(!ext_state.borrow().stage2_auto_merge_complete());

            // Retrying MUST still fail because `Sysext` was NOT marked complete!
            let err3 = auto_merge_stage2_extensions(&vfs, &ext_state, None, 100)
                .await
                .unwrap_err();
            assert_eq!(err3.errno, Errno::ENOENT);
            assert!(!ext_state.borrow().stage2_auto_merge_complete());

            // Clearing the unsatisfied selector lets retry finish `Sysext` and complete Stage 2.
            ext_state.borrow_mut().boot_sysext_selectors.clear();
            auto_merge_stage2_extensions(&vfs, &ext_state, None, 100)
                .await
                .unwrap();
            assert!(ext_state.borrow().stage2_auto_merge_complete());
        })
        .unwrap();
    }

    #[test]
    fn r2_b3_ext_ioc_stage2_auto_merge_enforces_root_rw_and_is_idempotent() {
        let kernel = Kernel::new("boot-r2-b3", "inst-r2-b3").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            // Prepare minimal `/etc` + immutable `host_os_release` in kernel's `ext_state`.
            let os_rel = OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap();
            kernel.vfs_rt.borrow().ext_state.borrow_mut().host_os_release = Some(os_rel);

            // Spawn unprivileged process (uid 60001) with `/dev/ext-ctl` opened O_RDONLY.
            let unpriv_pid = 42u32;
            let unpriv_cred = Cred::new(os_core::permissions::Identity {
                id: 60_001,
                group: 60_001,
                groups: [60_001].into_iter().collect(),
            });
            vfs.spawn_process(unpriv_pid, INIT, unpriv_cred, None, None, None)
                .unwrap();

            // Root `O_RDONLY` fd -> `EBADF`!
            let ro_fd = vfs
                .openat(INIT, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                kernel
                    .ext_ioctl(&vfs, INIT, ro_fd, EXT_IOC_STAGE2_AUTO_MERGE, Value::Null)
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            let _ = vfs.close(INIT, ro_fd).await;

            // Unprivileged caller on `O_RDONLY` fd -> `EBADF` (and cannot even open O_RDWR since 0644).
            assert_eq!(
                vfs.openat(unpriv_pid, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDWR, 0)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );
            let unpriv_ro = vfs
                .openat(unpriv_pid, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                kernel
                    .ext_ioctl(
                        &vfs,
                        unpriv_pid,
                        unpriv_ro,
                        EXT_IOC_STAGE2_AUTO_MERGE,
                        Value::Null
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            let _ = vfs.close(unpriv_pid, unpriv_ro).await;

            // Root `O_RDWR` succeeds and marks both Stage 2 classes complete.
            let rw_fd = vfs
                .openat(INIT, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let val = kernel
                .ext_ioctl(&vfs, INIT, rw_fd, EXT_IOC_STAGE2_AUTO_MERGE, Value::Null)
                .await
                .unwrap();
            let resp: ExtStage2AutoMergeResp = serde_json::from_value(val).unwrap();
            assert!(resp.merged);
            assert!(
                kernel
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow()
                    .stage2_auto_merge_complete()
            );

            // Second call is idempotent `Ok(ExtStage2AutoMergeResp { merged: true })`!
            let val2 = kernel
                .ext_ioctl(&vfs, INIT, rw_fd, EXT_IOC_STAGE2_AUTO_MERGE, Value::Null)
                .await
                .unwrap();
            let resp2: ExtStage2AutoMergeResp = serde_json::from_value(val2).unwrap();
            assert!(resp2.merged);
            let _ = vfs.close(INIT, rw_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r2_h6_propagate_overlay_swap_propagates_error_and_restores_prior_overlay() {
        let kernel = Kernel::new("boot-r2-h6-ext", "inst-r2-h6-ext").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/opt", 0o755).await;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/opt/private", 0o700)
                .await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/run", 0o755).await;

            // Clone a session namespace that has `/opt` mounted to `old_backing` AND a private
            // `/opt/private` mount, then attempt to mount a new overlay at a non-existent path
            // `/nonexistent-hierarchy` -> MUST return `Err` AND preserve `old_backing`!
            let sys_ns = vfs.system_namespace();
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            let old_mem = Rc::new(MemFs::new(
                FsId("old-opt".into()),
                10,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            old_mem
                .mkdir(&root_cred, &old_mem.root(), "private", 0o700)
                .await
                .unwrap();
            let old_backing = Rc::new(MountBacking::new(old_mem, FsType::TmpFs));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                Rc::clone(&old_backing),
                None,
                "overlay",
                "/opt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // New backing that LACKS `/opt/private` directory -> moving `/opt/private` back fails,
            // forcing `propagate_overlay_swap_to_namespace` to roll back to `old_backing` AND restore
            // `/opt/private`!
            let priv_mem = Rc::new(MemFs::new(
                FsId("priv-opt".into()),
                11,
                0,
                0,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let priv_backing = Rc::new(MountBacking::new(priv_mem, FsType::TmpFs));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                Rc::clone(&priv_backing),
                None,
                "tmpfs",
                "/opt/private",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            let bad_new_mem = Rc::new(MemFs::new(
                FsId("bad-new-opt".into()),
                12,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bad_new_backing = Rc::new(MountBacking::new(bad_new_mem, FsType::TmpFs));

            let err = propagate_overlay_swap_to_namespace(
                &vfs,
                &sess_ns,
                &root_cred,
                "/opt",
                Some(&old_backing),
                Some(&(Rc::clone(&bad_new_backing), MountFlags::default(), 0)),
                "/run/.ext-opt-private-hold",
            )
            .await
            .expect_err("missing /opt/private in new overlay must fail and roll back");
            assert_eq!(err.errno, Errno::ENOENT);

            // Prior overlay AND `/opt/private` must both be restored in `sess_ns`!
            let has_old = sess_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| Rc::ptr_eq(&m.slot.backing, &old_backing));
            let has_bad = sess_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| Rc::ptr_eq(&m.slot.backing, &bad_new_backing));
            assert!(has_old, "R2-H6: prior overlay must be restored on failure");
            assert!(!has_bad, "R2-H6: failed new overlay must be detached on rollback");
            assert!(
                find_mount_id_at_path(&sess_ns, &root_cred, "/opt/private")
                    .await
                    .is_some(),
                "R2-H6: /opt/private must be restored cleanly on rollback"
            );
        })
        .unwrap();
    }

    #[test]
    fn r2_h3_esp_pin_absence_rejects_post_boot_creation() {
        let kernel = Kernel::new("boot-r2-h3-abs", "inst-r2-h3-abs").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();

        vfs::now_or_never(async {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/boot", 0o755).await;
            // While `/boot/publisher-pins.json` remains absent, loading succeeds with empty pins.
            let pins = load_effective_publisher_pins(&vfs, &[], EspPinBootState::Absent)
                .await
                .unwrap();
            assert!(pins.is_empty());

            // Inject `/boot/publisher-pins.json` POST-BOOT: pinned `Absent` MUST fail closed (`EACCES`)!
            let fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    ESP_PUBLISHER_PINS_PATH,
                    abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            let _ = vfs.write(INIT, fd, b"[]").await.unwrap();
            let _ = vfs.close(INIT, fd).await;

            let err = load_effective_publisher_pins(&vfs, &[], EspPinBootState::Absent)
                .await
                .expect_err("post-boot creation of /boot/publisher-pins.json must be rejected");
            assert_eq!(err.errno, Errno::EACCES);
        })
        .unwrap();
    }

    #[test]
    fn r2_m13_unprivileged_ext_list_bounds_scan_entries_and_rejections() {
        let kernel = Kernel::new("boot-r2-m13", "inst-r2-m13").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();

        vfs::now_or_never(async {
            kernel.vfs_rt.borrow().ext_state.borrow_mut().host_os_release =
                Some(OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
            for d in ["/var", "/var/lib", "/var/lib/extensions"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            // Populate 140 malformed `.raw` entries (> UNPRIV_LIST_MAX_SCAN_ENTRIES = 128).
            for i in 0..140u32 {
                let p = format!("/var/lib/extensions/bad-{i:03}.raw");
                let fd = vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        &p,
                        abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                        0o644,
                    )
                    .await
                    .unwrap();
                let _ = vfs.write(INIT, fd, b"not-a-valid-cowpack").await.unwrap();
                let _ = vfs.close(INIT, fd).await;
            }

            let unpriv_pid = 77u32;
            let unpriv_cred = Cred::new(os_core::permissions::Identity {
                id: 60_001,
                group: 60_001,
                groups: [60_001].into_iter().collect(),
            });
            vfs.spawn_process(unpriv_pid, INIT, unpriv_cred, None, None, None)
                .unwrap();

            let ro_fd = vfs
                .openat(unpriv_pid, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            let val = kernel
                .ext_ioctl(
                    &vfs,
                    unpriv_pid,
                    ro_fd,
                    EXT_IOC_LIST,
                    serde_json::to_value(ExtListReq {
                        class: ExtensionClass::Sysext,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            let resp: ExtListResp = serde_json::from_value(val).unwrap();
            let rejected_count = resp.candidates.iter().filter(|c| !c.verified).count();
            assert!(
                rejected_count <= UNPRIV_LIST_MAX_REJECTIONS,
                "R2-M13: unprivileged rejection list {} exceeded cap {}",
                rejected_count,
                UNPRIV_LIST_MAX_REJECTIONS
            );
            assert_eq!(rejected_count, UNPRIV_LIST_MAX_REJECTIONS);
            let _ = vfs.close(unpriv_pid, ro_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r4_h10_composed_symlink_audit_blocks_cross_layer_and_base_chain_escapes() {
        vfs::now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            let mk_layer = |id: &str| {
                Rc::new(MemFs::new(
                    FsId(id.into()),
                    1,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ))
            };

            // 1. Cross-layer confext escape: Layer A has `/etc/a/b/c/l1 -> /etc/x`, Layer B has
            //    `/etc/a/b/c/l2 -> l1/../../var/secret`. Each layer passes individual validation,
            //    yet the composed tree escapes `/etc` -> MUST fail closed (`EACCES`)!
            let la = mk_layer("r4-h10-la");
            let la_a = la.mkdir(&root_cred, &la.root(), "a", 0o755).await.unwrap().handle;
            let la_b = la.mkdir(&root_cred, &la_a, "b", 0o755).await.unwrap().handle;
            let la_c = la.mkdir(&root_cred, &la_b, "c", 0o755).await.unwrap().handle;
            let _ = la.symlink(&root_cred, &la_c, "l1", "/etc/x").await.unwrap();

            let lb = mk_layer("r4-h10-lb");
            let lb_a = lb.mkdir(&root_cred, &lb.root(), "a", 0o755).await.unwrap().handle;
            let lb_b = lb.mkdir(&root_cred, &lb_a, "b", 0o755).await.unwrap().handle;
            let lb_c = lb.mkdir(&root_cred, &lb_b, "c", 0o755).await.unwrap().handle;
            let _ = lb
                .symlink(&root_cred, &lb_c, "l2", "l1/../../var/secret")
                .await
                .unwrap();

            let base_etc = mk_layer("r4-h10-base-etc");
            let layers_ab = vec![
                OverlayLayer {
                    fs: Rc::clone(&la) as Rc<dyn Filesystem>,
                    root: la.root(),
                    label: "confext:a".into(),
                },
                OverlayLayer {
                    fs: Rc::clone(&lb) as Rc<dyn Filesystem>,
                    root: lb.root(),
                    label: "confext:b".into(),
                },
            ];
            let base_etc_layer = OverlayLayer {
                fs: Rc::clone(&base_etc) as Rc<dyn Filesystem>,
                root: base_etc.root(),
                label: "base:/etc".into(),
            };
            let cross_err = audit_composed_extension_symlinks(
                ExtensionClass::Confext,
                &[("/etc", &layers_ab, Some(&base_etc_layer))],
            )
            .await
            .expect_err("R3-H10: cross-layer symlink escape must be rejected");
            assert_eq!(cross_err.errno, Errno::EACCES);

            // 2. Whiteout shadowing: a higher-precedence Layer 0 whiting out `/etc/a/b/c/l1` via
            //    `CharDevice("0:0")` hides `l1` so `l2` no longer chains through `l1` -> ALLOWED!
            let l0 = mk_layer("r4-h10-l0-wh");
            let l0_a = l0.mkdir(&root_cred, &l0.root(), "a", 0o755).await.unwrap().handle;
            let l0_b = l0.mkdir(&root_cred, &l0_a, "b", 0o755).await.unwrap().handle;
            let l0_c = l0.mkdir(&root_cred, &l0_b, "c", 0o755).await.unwrap().handle;
            let _ = l0.mknod(&root_cred, &l0_c, "l1", 0o600, "0:0").await.unwrap();
            let layers_wh = vec![
                OverlayLayer {
                    fs: Rc::clone(&l0) as Rc<dyn Filesystem>,
                    root: l0.root(),
                    label: "confext:wh".into(),
                },
                layers_ab[0].clone(),
                layers_ab[1].clone(),
            ];
            audit_composed_extension_symlinks(
                ExtensionClass::Confext,
                &[("/etc", &layers_wh, Some(&base_etc_layer))],
            )
            .await
            .expect("R3-H10: whited-out lower symlink must not cause false positive");

            // 3. Base-layer chain escape through base-only OS symlink `/usr/lib64 -> lib`:
            //    - Benign sysext with `/usr/bin/hello -> dash` MUST SUCCEED (zero false positives
            //      from legitimate base OS `/usr/lib64 -> lib`!).
            //    - Malicious sysext with `/usr/local/leak -> /usr/lib64/os-release` chains through
            //      base `/usr/lib64 -> lib` to reach protected `/usr/lib/os-release` -> MUST FAIL!
            let base_usr = mk_layer("r4-h10-base-usr");
            let _ = base_usr
                .symlink(&root_cred, &base_usr.root(), "lib64", "lib")
                .await
                .unwrap();
            let bu_bin = base_usr
                .mkdir(&root_cred, &base_usr.root(), "bin", 0o755)
                .await
                .unwrap()
                .handle;
            let _ = base_usr
                .symlink(&root_cred, &bu_bin, "sh", "dash")
                .await
                .unwrap();
            let base_usr_layer = OverlayLayer {
                fs: Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                root: base_usr.root(),
                label: "base:/usr".into(),
            };

            let good_sys = mk_layer("r4-h10-good-sys");
            let gs_bin = good_sys
                .mkdir(&root_cred, &good_sys.root(), "bin", 0o755)
                .await
                .unwrap()
                .handle;
            let _ = good_sys
                .symlink(&root_cred, &gs_bin, "hello", "dash")
                .await
                .unwrap();
            let good_layers = vec![OverlayLayer {
                fs: Rc::clone(&good_sys) as Rc<dyn Filesystem>,
                root: good_sys.root(),
                label: "sysext:good".into(),
            }];
            audit_composed_extension_symlinks(
                ExtensionClass::Sysext,
                &[("/usr", &good_layers, Some(&base_usr_layer))],
            )
            .await
            .expect("R3-H10: legitimate base /usr/lib64 -> lib must not block benign sysext");

            let bad_sys = mk_layer("r4-h10-bad-sys");
            let bs_local = bad_sys
                .mkdir(&root_cred, &bad_sys.root(), "local", 0o755)
                .await
                .unwrap()
                .handle;
            let _ = bad_sys
                .symlink(&root_cred, &bs_local, "leak", "/usr/lib64/os-release")
                .await
                .unwrap();
            let bad_layers = vec![OverlayLayer {
                fs: Rc::clone(&bad_sys) as Rc<dyn Filesystem>,
                root: bad_sys.root(),
                label: "sysext:bad".into(),
            }];
            let base_chain_err = audit_composed_extension_symlinks(
                ExtensionClass::Sysext,
                &[("/usr", &bad_layers, Some(&base_usr_layer))],
            )
            .await
            .expect_err("R3-H10: sysext chaining through base /usr/lib64 to /usr/lib/os-release must fail");
            assert_eq!(base_chain_err.errno, Errno::EACCES);
        })
        .unwrap();
    }

    #[test]
    fn r4_m3_unprivileged_ext_list_bounds_before_sort_and_does_not_hold_op_lock() {
        // 1. `take_bounded_dir_entries` bounds unprivileged scans before sorting and preserves
        //    exact lexicographic smallest selection for root scans.
        let make_entries = || -> Vec<vfs::DirEntry> {
            (0..500u32)
                .rev()
                .map(|i| vfs::DirEntry {
                    name: format!("ext-{i:04}.raw"),
                    node: abi::fs::NodeId {
                        ino: u64::from(i) + 1,
                        generation: 0,
                    },
                    file_type: FileType::File,
                })
                .collect()
        };
        let (unpriv_sel, unpriv_trunc) =
            take_bounded_dir_entries(make_entries(), UNPRIV_LIST_MAX_SCAN_ENTRIES, false);
        assert!(unpriv_trunc);
        assert_eq!(unpriv_sel.len(), UNPRIV_LIST_MAX_SCAN_ENTRIES);
        // Because unprivileged mode truncates BEFORE sorting, it sees the first 128 raw entries
        // (ext-0499..ext-0372) rather than sorting all 500 entries first!
        assert_eq!(unpriv_sel[0].name, "ext-0372.raw");

        let (root_sel, root_trunc) =
            take_bounded_dir_entries(make_entries(), UNPRIV_LIST_MAX_SCAN_ENTRIES, true);
        assert!(root_trunc);
        assert_eq!(root_sel.len(), UNPRIV_LIST_MAX_SCAN_ENTRIES);
        assert_eq!(root_sel[0].name, "ext-0000.raw");

        // 2. Unprivileged `EXT_IOC_LIST` MUST NOT block on `op_lock` while a root mutating op holds it!
        let kernel = Kernel::new("boot-r4-m3", "inst-r4-m3").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            kernel.vfs_rt.borrow().ext_state.borrow_mut().host_os_release =
                Some(OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap());
            let op_lock = Rc::clone(&kernel.vfs_rt.borrow().ext_state.borrow().op_lock);
            let _held_root_op = op_lock.lock().await;

            let unpriv_pid = 88u32;
            let unpriv_cred = Cred::new(os_core::permissions::Identity {
                id: 60_001,
                group: 60_001,
                groups: [60_001].into_iter().collect(),
            });
            vfs.spawn_process(unpriv_pid, INIT, unpriv_cred, None, None, None)
                .unwrap();
            let ro_fd = vfs
                .openat(unpriv_pid, StartAnchor::Root, EXT_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            let val = kernel
                .ext_ioctl(
                    &vfs,
                    unpriv_pid,
                    ro_fd,
                    EXT_IOC_LIST,
                    serde_json::to_value(ExtListReq {
                        class: ExtensionClass::Sysext,
                    })
                    .unwrap(),
                )
                .await
                .expect("R3-M3: unprivileged EXT_IOC_LIST must not block on root op_lock");
            let resp: ExtListResp = serde_json::from_value(val).unwrap();
            assert_eq!(resp.class, ExtensionClass::Sysext);
            let _ = vfs.close(unpriv_pid, ro_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r4_h7_propagate_overlay_swap_surfaces_rollback_errors() {
        let kernel = Kernel::new("boot-r4-h7-rb", "inst-r4-h7-rb").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/opt", 0o755).await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/opt/private", 0o700).await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/run", 0o755).await;

            let sys_ns = vfs.system_namespace();
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            let old_mem = Rc::new(MemFs::new(
                FsId("old-opt-rb".into()),
                15,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            old_mem
                .mkdir(&root_cred, &old_mem.root(), "private", 0o700)
                .await
                .unwrap();
            let old_backing = Rc::new(MountBacking::new(
                Rc::clone(&old_mem) as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                Rc::clone(&old_backing),
                None,
                "overlay",
                "/opt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let priv_mem = Rc::new(MemFs::new(
                FsId("priv-opt-rb".into()),
                16,
                0,
                0,
                0o700,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                Rc::new(MountBacking::new(priv_mem, FsType::TmpFs)),
                None,
                "tmpfs",
                "/opt/private",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            // Remove `private` dir inside `old_mem` directly so rollback moving `/opt/private`
            // back onto restored `old_backing` ALSO fails `ENOENT`!
            old_mem
                .rmdir(&root_cred, &old_mem.root(), "private")
                .await
                .unwrap();

            let bad_new_mem = Rc::new(MemFs::new(
                FsId("bad-new-opt-rb".into()),
                17,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bad_new_backing = Rc::new(MountBacking::new(bad_new_mem, FsType::TmpFs));

            let err = propagate_overlay_swap_to_namespace(
                &vfs,
                &sess_ns,
                &root_cred,
                "/opt",
                Some(&old_backing),
                Some(&(bad_new_backing, MountFlags::default(), 0)),
                "/run/.ext-opt-private-hold",
            )
            .await
            .expect_err("must fail when /opt/private cannot be restored");
            assert!(
                err.to_string().contains("rollback errors:"),
                "R3-H7: rollback restoration failure must be surfaced in error, got: {err}"
            );
        })
        .unwrap();
    }

    #[test]
    fn r5_h3_sync_hierarchy_overlay_preserves_unrelated_user_overlay() {
        let kernel = Kernel::new("boot-r5-h3", "inst-r5-h3").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        vfs::now_or_never(async {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/opt", 0o755).await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/etc", 0o755).await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/run", 0o755).await;

            let sys_ns = vfs.system_namespace();
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            // Mount an UNRELATED user `OverlayFs` at `/opt` (NEVER registered in `ext_state`).
            let user_lower = Rc::new(MemFs::new(
                FsId("r5-h3-user-lower".into()),
                201,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let f = user_lower
                .create(
                    &root_cred,
                    &user_lower.root(),
                    "user-marker",
                    0o644,
                    &wo,
                )
                .await
                .unwrap();
            let _ = user_lower.release(&f.1).await;
            let user_ov = Rc::new(
                OverlayFs::new_ro(
                    vec![OverlayLayer {
                        fs: Rc::clone(&user_lower) as Rc<dyn Filesystem>,
                        root: user_lower.root(),
                        label: "user-opt".to_string(),
                    }],
                    OverlayConfig::default(),
                )
                .unwrap(),
            );
            let user_backing = Rc::new(MountBacking::new(user_ov, FsType::Overlay));
            let user_mid = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&user_backing),
                    None,
                    "overlay",
                    "/opt",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // `ext_state.overlay_backings` has NO entry for `/opt`: reconciling `sess_ns` MUST NOT
            // detach the unrelated user overlay!
            sync_hierarchy_overlay_to_namespace(&vfs, &ext_state, &sess_ns, "/opt")
                .await
                .unwrap();
            assert!(
                sess_ns.borrow().entry(user_mid).is_some(),
                "R4-H3: unrelated user OverlayFs at /opt MUST NOT be detached on session reconcile"
            );

            // Conversely, a previously MANAGED extension overlay at `/etc` whose `FsId` IS tracked
            // in `managed_ext_fs_ids` MUST still be detached once unmerged (`overlay_backings` = None).
            let ext_lower = Rc::new(MemFs::new(
                FsId("r5-h3-ext-lower".into()),
                202,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (managed_backing, mflags, lflags) = build_hierarchy_overlay(
                "/etc",
                vec![OverlayLayer {
                    fs: ext_lower.clone() as Rc<dyn Filesystem>,
                    root: ext_lower.root(),
                    label: "managed-etc".to_string(),
                }],
                None,
            )
            .unwrap();
            let managed_mid = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&managed_backing),
                    None,
                    "overlay",
                    "/etc",
                    mflags,
                    lflags,
                    None,
                )
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.record_overlay_mount("/etc", MountId(900), managed_backing);
                // Simulate unmerge clearing active `overlay_backings` while keeping `managed_ext_fs_ids`.
                st.overlay_mount_ids.remove("/etc");
                st.overlay_backings.remove("/etc");
            }
            sync_hierarchy_overlay_to_namespace(&vfs, &ext_state, &sess_ns, "/etc")
                .await
                .unwrap();
            assert!(
                sess_ns.borrow().entry(managed_mid).is_none(),
                "R4-H3: previously managed extension overlay MUST still be detached after unmerge"
            );
            assert!(
                sess_ns.borrow().entry(user_mid).is_some(),
                "R4-H3: unrelated /opt overlay remains untouched"
            );
        })
        .unwrap();
    }

    #[test]
    fn r5_h9_composed_audit_includes_existing_volatile_upper_and_rejects_escape_chain() {
        vfs::now_or_never(async {
            let mut cred = Cred::root();
            cred.umask = 0;

            let vol_upper = make_ephemeral_volatile_upper("etc-r5-h9", Box::new(|| (1, 0)))
                .await
                .unwrap();
            // Pre-existing volatile upper symlink pointing outside `/etc` to `/var/secret`.
            vol_upper
                .fs
                .symlink(&cred, &vol_upper.upper_root, "vol_escape", "/var/secret")
                .await
                .unwrap();

            let ext_mem = Rc::new(MemFs::new(
                FsId("r5-h9-ext".into()),
                203,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            // Individually valid symlink `/etc/ext_link -> vol_escape` (stays inside `/etc` alone,
            // but chains through volatile upper's `/etc/vol_escape -> /var/secret`!).
            ext_mem
                .symlink(&cred, &ext_mem.root(), "ext_link", "vol_escape")
                .await
                .unwrap();

            let base_mem = Rc::new(MemFs::new(
                FsId("r5-h9-base".into()),
                204,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));

            let vol_layer = OverlayLayer {
                fs: Rc::clone(&vol_upper.fs),
                root: vol_upper.upper_root.clone(),
                label: "volatile-upper:/etc".to_string(),
            };
            let ext_layer = OverlayLayer {
                fs: Rc::clone(&ext_mem) as Rc<dyn Filesystem>,
                root: ext_mem.root(),
                label: "confext:ext".to_string(),
            };
            let base_layer = OverlayLayer {
                fs: Rc::clone(&base_mem) as Rc<dyn Filesystem>,
                root: base_mem.root(),
                label: "base:/etc".to_string(),
            };

            // Without volatile upper, the extension link alone looks harmless (`/etc/vol_escape`).
            audit_composed_extension_symlinks(
                ExtensionClass::Confext,
                &[("/etc", std::slice::from_ref(&ext_layer), Some(&base_layer))],
            )
            .await
            .expect("without volatile upper, relative /etc/ext_link -> vol_escape is within /etc");

            // With existing volatile upper included (`R4-H9`), chaining through `/etc/vol_escape`
            // -> `/var/secret` MUST be rejected (`EACCES`) BEFORE attaching the overlay!
            let err = audit_composed_extension_symlinks_with_uppers(
                ExtensionClass::Confext,
                &[("/etc", Some(&vol_layer), &[ext_layer], Some(&base_layer))],
            )
            .await
            .expect_err("R4-H9: extension symlink chaining through volatile upper must fail EACCES");
            assert_eq!(err.errno, Errno::EACCES);

            // Also verify `apply_extension_layers` in volatile mode enforces the same audit!
            let kernel = Kernel::new("boot-r5-h9", "inst-r5-h9").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            let ext_root_mem = Rc::new(MemFs::new(
                FsId("r5-h9-ext-full".into()),
                205,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_dir = ext_root_mem
                .mkdir(&cred, &ext_root_mem.root(), "etc", 0o755)
                .await
                .unwrap();
            ext_root_mem
                .symlink(&cred, &etc_dir.handle, "ext_link", "vol_escape")
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.volatile_mode = true;
                st.set_base_layer("/etc", base_layer);
                st.volatile_uppers.insert("/etc".to_string(), vol_upper);
            }
            let layer = VerifiedExtLayer {
                info: ActiveExtInfo {
                    name: "ext-r5-h9".to_string(),
                    version: "1".to_string(),
                    path: "/var/lib/confexts/ext-r5-h9.raw".to_string(),
                    source_dir: "/var/lib/confexts".to_string(),
                    hierarchies: vec!["/etc".to_string()],
                    scope: vec![ExtensionScope::System],
                    reload_manager: false,
                    root_digest_sha384: "0".repeat(96),
                    publisher: "test".to_string(),
                },
                fs: ext_root_mem as Rc<dyn Filesystem>,
                _raw_pin: None,
            };
            let apply_err = apply_extension_layers(
                &vfs,
                &ext_state,
                &Vec::new,
                ExtensionClass::Confext,
                vec![layer],
                true,
            )
            .await
            .expect_err("R4-H9: apply_extension_layers must reject volatile-upper symlink chain");
            assert_eq!(apply_err.errno, Errno::EACCES);
            assert!(
                !ext_state.borrow().overlay_backings.contains_key("/etc"),
                "R4-H9: overlay must NOT be attached when volatile-upper audit fails"
            );
        })
        .unwrap();
    }

    #[test]
    fn r5_m16_higher_priority_dir_shadows_lower_symlink_without_leaking() {
        vfs::now_or_never(async {
            let mut cred = Cred::root();
            cred.umask = 0;

            // Higher-priority extension layer has DIRECTORY `/etc/confdir` containing a valid
            // symlink `/etc/confdir/good -> /etc/safe`.
            let top_ext = Rc::new(MemFs::new(
                FsId("r5-m16-top".into()),
                206,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let confdir = top_ext
                .mkdir(&cred, &top_ext.root(), "confdir", 0o755)
                .await
                .unwrap();
            top_ext
                .symlink(&cred, &confdir.handle, "good", "/etc/safe")
                .await
                .unwrap();

            // Lower layer has a SYMLINK at the exact same path `/etc/confdir -> /root/secret`.
            // Per `OverlayFs`, the higher directory shadows the lower symlink completely AND
            // terminates deeper layers beneath `/etc/confdir`!
            let mid_lower = Rc::new(MemFs::new(
                FsId("r5-m16-mid".into()),
                207,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            mid_lower
                .symlink(&cred, &mid_lower.root(), "confdir", "/root/secret")
                .await
                .unwrap();

            // Even deeper base layer has `/etc/confdir/escape -> /var/secret` which MUST ALSO be
            // hidden because `mid_lower`'s non-dir at `/etc/confdir` stopped merging deeper layers!
            let deep_base = Rc::new(MemFs::new(
                FsId("r5-m16-deep".into()),
                208,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let deep_confdir = deep_base
                .mkdir(&cred, &deep_base.root(), "confdir", 0o755)
                .await
                .unwrap();
            deep_base
                .symlink(&cred, &deep_confdir.handle, "safe_trap", "/var/secret")
                .await
                .unwrap();
            // Add a symlink in `top_ext` pointing at `/etc/confdir/safe_trap`: since `deep_base`
            // is occluded beneath `mid_lower`'s shadowed symlink, `/etc/confdir/safe_trap` does NOT
            // exist in the composed overlay and MUST NOT leak `/var/secret` into `full_composed`!
            top_ext
                .symlink(&cred, &confdir.handle, "check_opaque", "safe_trap")
                .await
                .unwrap();

            let top_layer = OverlayLayer {
                fs: Rc::clone(&top_ext) as Rc<dyn Filesystem>,
                root: top_ext.root(),
                label: "confext:top".to_string(),
            };
            let mid_layer = OverlayLayer {
                fs: Rc::clone(&mid_lower) as Rc<dyn Filesystem>,
                root: mid_lower.root(),
                label: "confext:mid".to_string(),
            };
            let deep_layer = OverlayLayer {
                fs: Rc::clone(&deep_base) as Rc<dyn Filesystem>,
                root: deep_base.root(),
                label: "base:/etc".to_string(),
            };

            // Must SUCCEED: higher directory `/etc/confdir` shadows `mid_lower`'s symlink
            // `/etc/confdir -> /root/secret` (so `/etc/confdir/good` is NOT falsely rejected as
            // lying beneath a symlink ancestor) AND stops `deep_base`'s `/etc/confdir/safe_trap`
            // from leaking into the composed overlay!
            audit_composed_extension_symlinks(
                ExtensionClass::Confext,
                &[("/etc", &[top_layer.clone(), mid_layer.clone()], Some(&deep_layer))],
            )
            .await
            .expect("R4-M16: winning higher dir must shadow lower symlink and deeper layers beneath it");

            // Confirm `OverlayFs` itself agrees: `/confdir` is a directory, `safe_trap` is ENOENT!
            let ov = OverlayFs::new_ro(
                vec![top_layer, mid_layer, deep_layer],
                OverlayConfig::default(),
            )
            .unwrap();
            let dir_entry = ov.lookup(&cred, &ov.root(), "confdir").await.unwrap();
            assert_eq!(dir_entry.metadata.file_type, FileType::Dir);
            assert_eq!(
                ov.lookup(&cred, &dir_entry.handle, "safe_trap").await.unwrap_err(),
                Errno::ENOENT
            );
        })
        .unwrap();
    }

    #[test]
    fn r6_h4_overlay_swap_targets_hierarchy_mount_preserving_unrelated_bind_mount() {
        let kernel = Kernel::new("boot-r6-h4", "inst-r6-h4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        vfs::now_or_never(async {
            for d in ["/etc", "/tmp", "/tmp/etc-bind", "/tmp/new-bind", "/run"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            let sys_ns = vfs.system_namespace();
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            let old_lower = Rc::new(MemFs::new(
                FsId("r6-h4-old-lower".into()),
                220,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let new_lower = Rc::new(MemFs::new(
                FsId("r6-h4-new-lower".into()),
                221,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (old_backing, old_flags, old_locked) = build_hierarchy_overlay(
                "/etc",
                vec![OverlayLayer {
                    fs: Rc::clone(&old_lower) as Rc<dyn Filesystem>,
                    root: old_lower.root(),
                    label: "base:/etc".to_string(),
                }],
                None,
            )
            .unwrap();
            let (new_backing, _, _) = build_hierarchy_overlay(
                "/etc",
                vec![OverlayLayer {
                    fs: Rc::clone(&new_lower) as Rc<dyn Filesystem>,
                    root: new_lower.root(),
                    label: "new:/etc".to_string(),
                }],
                None,
            )
            .unwrap();

            // Mount `old_backing` at `/etc`, THEN create an unrelated bind mount of `old_backing`
            // at `/tmp/etc-bind` (strictly HIGHER MountId!) AND bind-mount `new_backing` at
            // `/tmp/new-bind`!
            let etc_old_id = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&old_backing),
                    None,
                    "overlay",
                    "/etc",
                    old_flags,
                    old_locked,
                    None,
                )
                .await
                .unwrap();
            let bind_old_id = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&old_backing),
                    None,
                    "overlay",
                    "/tmp/etc-bind",
                    old_flags,
                    old_locked,
                    None,
                )
                .await
                .unwrap();
            let bind_new_id = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&new_backing),
                    None,
                    "overlay",
                    "/tmp/new-bind",
                    old_flags,
                    old_locked,
                    None,
                )
                .await
                .unwrap();
            assert!(bind_old_id.0 > etc_old_id.0);

            {
                let mut st = ext_state.borrow_mut();
                st.record_overlay_mount("/etc", MountId(901), Rc::clone(&old_backing));
                st.record_overlay_mount("/etc", MountId(902), Rc::clone(&new_backing));
            }

            // Reconcile `/etc` in `sess_ns` to `new_backing`:
            // 1. `/tmp/new-bind` MUST NOT trick `already_new` into skipping `/etc`!
            // 2. `/etc` (`etc_old_id`) MUST be replaced with `new_backing`!
            // 3. `/tmp/etc-bind` (`bind_old_id`, higher MountId!) MUST NOT be detached!
            sync_hierarchy_overlay_to_namespace(&vfs, &ext_state, &sess_ns, "/etc")
                .await
                .unwrap();
            assert!(
                sess_ns.borrow().entry(etc_old_id).is_none(),
                "R5-H4: stale overlay at /etc must be detached"
            );
            assert!(
                sess_ns.borrow().entry(bind_old_id).is_some(),
                "R5-H4: unrelated bind mount at /tmp/etc-bind MUST NOT be detached"
            );
            assert!(
                sess_ns.borrow().entry(bind_new_id).is_some(),
                "R5-H4: unrelated bind mount at /tmp/new-bind MUST NOT be detached"
            );
            let new_at_etc = find_mount_id_at_path(&sess_ns, &root_cred, "/etc")
                .await
                .expect("/etc mount present");
            assert!(
                sess_ns
                    .borrow()
                    .entry(new_at_etc)
                    .is_some_and(|m| Rc::ptr_eq(&m.slot.backing, &new_backing)),
                "R5-H4: /etc must now point to new_backing"
            );
        })
        .unwrap();
    }

    #[test]
    fn r6_m16_skips_walk_without_ext_symlinks_and_ignores_unrelated_volatile_cycle() {
        vfs::now_or_never(async {
            let mut cred = Cred::root();
            cred.umask = 0;

            // Volatile upper contains an UNRELATED two-link cycle (`/etc/vol_a -> vol_b` and
            // `/etc/vol_b -> vol_a`) PLUS deep nesting beyond `MAX_COMPOSED_SYMLINK_AUDIT_DEPTH`.
            let vol_fs = Rc::new(MemFs::new(
                FsId("r6-m16-vol".into()),
                225,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vol_fs
                .symlink(&cred, &vol_fs.root(), "vol_a", "vol_b")
                .await
                .unwrap();
            vol_fs
                .symlink(&cred, &vol_fs.root(), "vol_b", "vol_a")
                .await
                .unwrap();
            let vol_layer = OverlayLayer {
                fs: Rc::clone(&vol_fs) as Rc<dyn Filesystem>,
                root: vol_fs.root(),
                label: "volatile-upper:/etc".to_string(),
            };

            // 1. Extension layer with ZERO symlinks: skips volatile/base walk completely even if
            //    base/volatile has excessive nesting!
            let deep_base = Rc::new(MemFs::new(
                FsId("r6-m16-deep-base".into()),
                226,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cur = deep_base.root();
            for i in 0..=MAX_COMPOSED_SYMLINK_AUDIT_DEPTH + 2 {
                cur = deep_base
                    .mkdir(&cred, &cur, &format!("d{i}"), 0o755)
                    .await
                    .unwrap()
                    .handle;
            }
            let deep_base_layer = OverlayLayer {
                fs: Rc::clone(&deep_base) as Rc<dyn Filesystem>,
                root: deep_base.root(),
                label: "base:/etc".to_string(),
            };
            let plain_ext = Rc::new(MemFs::new(
                FsId("r6-m16-plain-ext".into()),
                227,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let (_, fh) = plain_ext
                .create(&cred, &plain_ext.root(), "plain.conf", 0o644, &wo)
                .await
                .unwrap();
            plain_ext.release(&fh).await.unwrap();
            let plain_ext_layer = OverlayLayer {
                fs: Rc::clone(&plain_ext) as Rc<dyn Filesystem>,
                root: plain_ext.root(),
                label: "confext:plain".to_string(),
            };
            audit_composed_extension_symlinks_with_uppers(
                ExtensionClass::Confext,
                &[(
                    "/etc",
                    Some(&vol_layer),
                    &[plain_ext_layer],
                    Some(&deep_base_layer),
                )],
            )
            .await
            .expect("R5-M16: zero-symlink extension must skip volatile/base walk cleanly");

            // 2. Valid extension WITH a safe symlink `/etc/ext_ok -> /etc/target`: MUST NOT be
            //    rejected because of the unrelated volatile-upper cycle `vol_a <-> vol_b`!
            let ok_ext = Rc::new(MemFs::new(
                FsId("r6-m16-ok-ext".into()),
                228,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            ok_ext
                .symlink(&cred, &ok_ext.root(), "ext_ok", "target.conf")
                .await
                .unwrap();
            let ok_ext_layer = OverlayLayer {
                fs: Rc::clone(&ok_ext) as Rc<dyn Filesystem>,
                root: ok_ext.root(),
                label: "confext:ok".to_string(),
            };
            audit_composed_extension_symlinks_with_uppers(
                ExtensionClass::Confext,
                &[("/etc", Some(&vol_layer), &[ok_ext_layer], None)],
            )
            .await
            .expect("R5-M16: unrelated volatile-upper cycle must NOT reject valid extension");

            // 3. Extension symlink entering the volatile-upper cycle (`/etc/ext_loop -> vol_a`)
            //    MUST STILL be rejected with `EACCES`!
            let bad_ext = Rc::new(MemFs::new(
                FsId("r6-m16-bad-ext".into()),
                229,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            bad_ext
                .symlink(&cred, &bad_ext.root(), "ext_loop", "vol_a")
                .await
                .unwrap();
            let bad_ext_layer = OverlayLayer {
                fs: Rc::clone(&bad_ext) as Rc<dyn Filesystem>,
                root: bad_ext.root(),
                label: "confext:bad".to_string(),
            };
            let err = audit_composed_extension_symlinks_with_uppers(
                ExtensionClass::Confext,
                &[("/etc", Some(&vol_layer), &[bad_ext_layer], None)],
            )
            .await
            .expect_err("R5-M16: extension symlink entering volatile-upper cycle must fail EACCES");
            assert_eq!(err.errno, Errno::EACCES);
        })
        .unwrap();
    }

    #[test]
    fn r7_m18_is_mount_attached_at_hierarchy_rejects_moved_overlay_before_detach() {
        let kernel = Kernel::new("boot-r7-m18", "inst-r7-m18").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let sys_ns = vfs.system_namespace();
        vfs::now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            for dir in ["/etc", "/mnt", "/mnt/relocated", "/mnt/relocated/etc"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            let etc_fs = Rc::new(MemFs::new(
                FsId("r7-m18-etc".into()),
                241,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let ov_backing = build_hierarchy_overlay(
                "/etc",
                vec![OverlayLayer {
                    fs: Rc::clone(&etc_fs) as Rc<dyn Filesystem>,
                    root: etc_fs.root(),
                    label: "base:/etc".to_string(),
                }],
                None,
            )
            .unwrap()
            .0;
            let etc_id = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/etc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert!(
                is_mount_attached_at_hierarchy(&sess_ns.borrow(), etc_id, "/etc"),
                "R6-M18: mount attached directly at /etc must match /etc"
            );
            assert!(
                !is_mount_attached_at_hierarchy(&sess_ns.borrow(), etc_id, "/usr"),
                "R6-M18: mount at /etc must not match /usr"
            );

            // Stack a second mount on top of `/etc` -> still attached at `/etc`!
            let stacked_id = vfs
                .mount_on_namespace(
                    &sess_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/etc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert!(
                is_mount_attached_at_hierarchy(&sess_ns.borrow(), stacked_id, "/etc"),
                "R6-M18: mount stacked on top of /etc must still match /etc"
            );

            // Move `stacked_id` to `/mnt/relocated/etc` -> MUST NOT match `/etc`!
            move_mount_in_namespace(&sess_ns, &root_cred, stacked_id, "/mnt/relocated/etc")
                .await
                .unwrap();
            assert!(
                !is_mount_attached_at_hierarchy(&sess_ns.borrow(), stacked_id, "/etc"),
                "R6-M18: overlay moved to /mnt/relocated/etc MUST NOT match /etc!"
            );

            // Also move `etc_id` to `/mnt/relocated` -> MUST NOT match `/etc`!
            move_mount_in_namespace(&sess_ns, &root_cred, etc_id, "/mnt/relocated")
                .await
                .unwrap();
            assert!(
                !is_mount_attached_at_hierarchy(&sess_ns.borrow(), etc_id, "/etc"),
                "R6-M18: overlay moved to /mnt/relocated MUST NOT match /etc!"
            );
        })
        .unwrap();
    }
}
