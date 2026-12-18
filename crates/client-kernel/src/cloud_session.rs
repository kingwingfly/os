//! Standalone `os-cowfs` root boot cutover (`boot_cowfs_root`, `close_clean_root`, `boot_status`)
//! and explicit Cloud / Cluster Sign-In lifecycle (`cloud_sign_in`, `cloud_sign_out`,
//! `cloud_status`, `revoke_cloud_tokens_only`, `#56` L3c + `#57` L3d).
//!
//! Enforces Contract v2 invariants:
//! - Default `/` is local `os-cowfs` (with `ForkOnBusy` default and `EPROTONOSUPPORT` -> Stage 1
//!   recovery; NEVER silently wipes incompatible user volumes).
//! - Cloud Sign-In is 100% explicit, NEVER modifies local `/etc/passwd` or local UIDs, writes
//!   `/run/user/<uid>/cloud-creds.json` (`0600`), mounts optional `FsType::Cloud` at `/mnt/cloud`,
//!   and attaches only explicitly scoped remote devices.
//! - Cloud Sign-Out unmounts `/mnt/cloud`, detaches remote devices, revokes all `ServiceAuth v2`
//!   tokens, clears ambient process remote creds WITHOUT killing or signalling any local process.

use crate::boot_stage::{
    BOOT_PROFILE_PATH, BootProfile, BootStage, BootWriterMode, COWFSCK_REPORT_PATH,
    MOUNTED_ROOT_INFO_PATH, MountedRootInfo, RecoveryReason, RecoveryState, RootSpec,
};
use crate::cowfs_bridge::{
    BootOpenError, DirtyFlushGuard, JsCowfsStore, bind_dirty_flush_timer,
    close_clean_with_prune_fs, cowfsck_volume_stores, now_timespec,
    open_for_boot_stores_detailed_pinned,
};
use crate::local_accounts::seed_fresh_cowfs_root;
use crate::release_v2::{VerifiedAssetBlobStore, read_verified_image_file};
use crate::vfs_engine::BootVfsOptions;
use crate::{
    CloudSession, INIT, Kernel, LocalAccount, ensure_remote_attached_state, fail, now_secs,
    revoke_remote_tokens_state, service_auth_request,
};
use std::collections::BTreeSet;
use abi::auth_v2::{self, DetachInstance, MintServiceCred, RemoteScope};
use abi::contract::{fs_magic, mount_flags, umount_flags};
use abi::{Errno, Error, S_IFDIR, S_IFREG};
use cowfs::{CowFs, CowFsConfig, CowFsVolumeDevice};
use cowtree::{ArenaConfig, COWFS_FORMAT_VERSION, HeadStore, VolumeId};
use image::{Image, Kind, Node};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use vfs::imagefs::{BuildAssetSizes, ImageFs};
use vfs::memfs::MemFs;
use vfs::{
    Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, OpenOptions, SetAttr, StartAnchor,
    Vfs, WriteAt,
};
use wasm_bindgen::prelude::*;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KernelBootSecurityOpts {
    #[serde(default, alias = "trust_json")]
    trust_json: Option<String>,
    #[serde(default, alias = "kernel_json")]
    kernel_json: Option<String>,
    #[serde(default, alias = "kernel_sig")]
    kernel_sig: Option<String>,
    #[serde(default, alias = "initramfs_desc_json")]
    initramfs_desc_json: Option<String>,
    #[serde(default, alias = "initramfs_sig")]
    initramfs_sig: Option<String>,
    #[serde(default, alias = "release_json")]
    release_json: Option<String>,
    #[serde(default, alias = "release_sig")]
    release_sig: Option<String>,
    #[serde(default, alias = "allow_unsigned_kernel")]
    allow_unsigned_kernel: bool,
}

struct ParsedKernelBootSecurity {
    trust: Option<image::Trust>,
    trust_raw: Option<Vec<u8>>,
    kernel_raw: Option<Vec<u8>>,
    kernel_sig: Option<Vec<u8>>,
    initramfs_desc_raw: Option<Vec<u8>>,
    initramfs_sig: Option<Vec<u8>>,
    binding: Option<crate::linux_boot::ReleaseKernelBinding>,
    allow_unsigned_kernel: bool,
}

impl ParsedKernelBootSecurity {
    fn from_opts_json(opts_json: Option<&str>) -> Result<Self, Error> {
        let raw_opts: KernelBootSecurityOpts = match opts_json
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "null")
        {
            Some(s) => serde_json::from_str(s).map_err(|e| {
                Error::because(Errno::EINVAL, format!("invalid boot security opts: {e}"))
            })?,
            None => KernelBootSecurityOpts::default(),
        };
        let (trust, trust_raw) = match raw_opts
            .trust_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(s) => (
                Some(image::Trust::parse(s.as_bytes()).map_err(|e| {
                    Error::because(Errno::EINVAL, format!("invalid trustJson bundle: {e}"))
                })?),
                Some(s.as_bytes().to_vec()),
            ),
            None => (None, None),
        };
        let release_raw = raw_opts
            .release_json
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let release_sig = raw_opts
            .release_sig
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let binding = if let Some(ref trust) = trust {
            let Some(rel_str) = release_raw else {
                return Err(Error::because(
                    Errno::EACCES,
                    "authenticated boot requires releaseJson",
                ));
            };
            let Some(sig_str) = release_sig else {
                return Err(Error::because(
                    Errno::EACCES,
                    "authenticated boot requires releaseSig",
                ));
            };
            Some(
                crate::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
                    rel_str.as_bytes(),
                    sig_str.as_bytes(),
                    trust,
                )
                .map_err(|e| {
                    Error::because(e, "releaseJson authentication or floor check failed")
                })?,
            )
        } else {
            if release_raw.is_some() || release_sig.is_some() {
                return Err(Error::because(
                    Errno::EACCES,
                    "releaseJson/releaseSig cannot be used without trustJson",
                ));
            }
            None
        };
        let kernel_raw = raw_opts
            .kernel_json
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let kernel_sig = raw_opts
            .kernel_sig
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let initramfs_desc_raw = raw_opts
            .initramfs_desc_json
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let initramfs_sig = raw_opts
            .initramfs_sig
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        Ok(Self {
            trust,
            trust_raw,
            kernel_raw,
            kernel_sig,
            initramfs_desc_raw,
            initramfs_sig,
            binding,
            allow_unsigned_kernel: raw_opts.allow_unsigned_kernel,
        })
    }

    fn verify_mounted_initramfs_bytes(&self, raw: &[u8]) -> vfs::Result<()> {
        if let Some(ref binding) = self.binding {
            binding.verify_initramfs_image_bytes(raw)
        } else if self.trust.is_some() {
            Err(Errno::EACCES)
        } else {
            Ok(())
        }
    }

    fn verify_before_esp(&self) -> vfs::Result<()> {
        if self.trust.is_none() {
            if !self.allow_unsigned_kernel || self.binding.is_some() {
                return Err(Errno::EACCES);
            }
            return Ok(());
        }
        let trust = self.trust.as_ref().expect("checked above");
        let Some(ref binding) = self.binding else {
            return Err(Errno::EACCES);
        };
        match (
            self.kernel_raw.as_deref(),
            self.kernel_sig.as_deref(),
            self.initramfs_desc_raw.as_deref(),
            self.initramfs_sig.as_deref(),
        ) {
            (Some(k_raw), Some(k_sig), Some(i_raw), Some(i_sig)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(
                    trust, binding, k_raw, k_sig, i_raw, i_sig,
                )?;
                Ok(())
            }
            (None, None, None, None) => Ok(()),
            _ => Err(Errno::EACCES),
        }
    }

    fn esp_seed_artifacts(&self) -> crate::linux_boot::EspSeedArtifacts<'_> {
        let authenticated_upgrade = match (
            self.trust.as_ref(),
            self.binding.as_ref(),
            self.kernel_raw.as_deref(),
            self.kernel_sig.as_deref(),
            self.initramfs_desc_raw.as_deref(),
            self.initramfs_sig.as_deref(),
        ) {
            (Some(t), Some(b), Some(kr), Some(ks), Some(ir), Some(is)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(t, b, kr, ks, ir, is).ok()
            }
            _ => None,
        };
        crate::linux_boot::EspSeedArtifacts {
            kernel_raw: self.kernel_raw.as_deref(),
            kernel_sig: self.kernel_sig.as_deref(),
            initramfs_desc_raw: self.initramfs_desc_raw.as_deref(),
            initramfs_sig: self.initramfs_sig.as_deref(),
            initramfs_sha384: self.binding.as_ref().map(|b| b.initramfs_sha384.as_str()),
            authenticated_upgrade,
        }
    }

    fn policy(&self) -> crate::linux_boot::KernelVerificationPolicy<'_> {
        crate::linux_boot::KernelVerificationPolicy {
            trust: self.trust.as_ref(),
            binding: self.binding.as_ref(),
            allow_unsigned_kernel: self.allow_unsigned_kernel,
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_cmdline_root_read_only(cmdline: &str) -> bool {
    let mut read_only = false;
    for tok in cmdline.split_whitespace() {
        match tok {
            "ro" => read_only = true,
            "rw" => read_only = false,
            _ => {}
        }
    }
    if let Some(rootflags) = abi::boot::cmdline_param(cmdline, "rootflags") {
        for opt in rootflags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match opt {
                "ro" => read_only = true,
                "rw" => read_only = false,
                _ => {}
            }
        }
    }
    read_only
}

pub(crate) fn validate_boot_cloud_scope(
    boot_stage: BootStage,
    scope: &RemoteScope,
) -> Result<(), Error> {
    if boot_stage == BootStage::Stage2 {
        return Ok(());
    }
    if scope.volumes
        && (scope.volume_ids.is_empty()
            || !scope.volume_ids.iter().all(|id| abi::auth_v2::valid_id(id)))
    {
        return Err(Error::because(
            Errno::EINVAL,
            "Stage 0/1 remote volume boot scope requires explicit valid volume_ids (wildcards forbidden)",
        ));
    }
    if (scope.registry_pull || scope.registry_push)
        && (scope.registry_repos.is_empty()
            || !scope
                .registry_repos
                .iter()
                .all(|repo| os_oci::valid_repo_name(repo) && !repo.contains('*')))
    {
        return Err(Error::because(
            Errno::EINVAL,
            "Stage 0/1 OCI boot scope requires explicit non-wildcard registry_repos",
        ));
    }
    Ok(())
}

/// Resolve the underlying `(parent_mount_id, mountpoint_handle)` for `target` inside `ns`,
/// crossing intermediate mountpoints (such as `/mnt` tmpfs under `#1338` #2) while stopping
/// BEFORE any mount stacked on the final path component itself.
async fn resolve_mountpoint_in_ns(
    ns: &Rc<RefCell<vfs::MountNamespace>>,
    cred: &Cred,
    target: &str,
) -> Option<(vfs::MountId, vfs::Handle)> {
    let segs: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let (mut cur_mid, mut cur_fs, mut cur_handle) = {
        let guard = ns.borrow();
        let root = guard.root_entry();
        (
            guard.root_mount_id(),
            Rc::clone(&root.slot.backing.fs),
            root.root.clone(),
        )
    };
    for (idx, seg) in segs.iter().enumerate() {
        let ent = cur_fs.lookup(cred, &cur_handle, seg).await.ok()?;
        if !ent.metadata.is_dir() {
            return None;
        }
        if idx + 1 == segs.len() {
            return Some((cur_mid, ent.handle));
        }
        if let Some((slot, child_root)) = ns.borrow().top_mount_at(cur_mid, ent.handle.node) {
            cur_mid = slot.id;
            cur_fs = Rc::clone(&slot.backing.fs);
            cur_handle = child_root;
        } else {
            cur_handle = ent.handle;
        }
    }
    None
}

pub(crate) async fn ensure_dir_vfs(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    let mut cur = String::new();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(part);
        let is_last = i + 1 == parts.len();
        let m = if is_last { mode } else { 0o755 };
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == S_IFDIR => continue,
            Ok(_) => return Err(Errno::ENOTDIR),
            Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }
        match vfs.mkdirat(INIT, StartAnchor::Root, &cur, m).await {
            Ok(_) | Err(Errno::EEXIST) => {
                let st = vfs.statat(INIT, StartAnchor::Root, &cur, false).await?;
                if st.kind() != S_IFDIR {
                    return Err(Errno::ENOTDIR);
                }
                if is_last {
                    let _ = vfs
                        .setattrat(
                            INIT,
                            StartAnchor::Root,
                            &cur,
                            &SetAttr {
                                mode: Some(mode),
                                ..SetAttr::default()
                            },
                            false,
                        )
                        .await;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn populate_ephemeral_memfs(fs: &MemFs, root_template: Option<&Image>) -> vfs::Result<()> {
    let Some(tpl) = root_template else {
        return crate::local_accounts::seed_fresh_cowfs_root(fs).await;
    };
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let blobs = VerifiedAssetBlobStore;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());
    for entry in &tpl.entries {
        if entry.path == "/" {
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
                let data =
                    read_verified_image_file(&blobs, sha384, *size, *chunk_size, chunks).await?;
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
    // Ensure core Stage 2 mountpoint directories exist on volatile tmpfs BEFORE any `ro` mount.
    let root_h = fs.root();
    for (dir_path, mode) in [
        ("/.extra", 0o755u16),
        ("/.extra/sysext", 0o755u16),
        ("/.extra/confext", 0o755u16),
        ("/boot", 0o755u16),
        ("/dev", 0o755u16),
        ("/etc", 0o755u16),
        ("/etc/os", 0o755u16),
        ("/etc/os/homed-keys", 0o755u16),
        ("/etc/cryptsetup-keys.d", 0o700u16),
        ("/home", 0o755u16),
        ("/mnt", 0o755u16),
        ("/mnt/local", 0o755u16),
        ("/mnt/public", 0o755u16),
        ("/mnt/shared", 0o755u16),
        ("/mnt/sysroots", 0o755u16),
        ("/opt", 0o755u16),
        ("/opt/private", 0o755u16),
        ("/proc", 0o555u16),
        ("/root", 0o700u16),
        ("/run", 0o755u16),
        ("/sys", 0o555u16),
        ("/tmp", 0o1777u16),
        ("/usr", 0o755u16),
        ("/usr/lib", 0o755u16),
        ("/var", 0o755u16),
        ("/var/lib", 0o755u16),
        ("/var/lib/extensions", 0o755u16),
        ("/var/lib/confexts", 0o755u16),
        ("/var/lib/os", 0o755u16),
        ("/var/lib/os/services", 0o755u16),
    ] {
        let mut cur = root_h.clone();
        let segs: Vec<&str> = dir_path.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, seg) in segs.iter().enumerate() {
            let is_last = idx + 1 == segs.len();
            let seg_mode = if is_last { mode } else { 0o755u16 };
            match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => cur = e.handle,
                Err(Errno::ENOENT) => {
                    let created = fs.mkdir(&root_cred, &cur, seg, seg_mode).await?;
                    let _ = fs
                        .setattr(
                            &root_cred,
                            &created.handle,
                            &SetAttr {
                                mode: Some(seg_mode),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                    cur = created.handle;
                }
                Err(e) => return Err(e),
            }
        }
    }
    // Seed unified `/etc/os-release` & `/usr/lib/os-release` if absent in root_template.
    for (dir_parts, file_name) in [
        (&["etc"][..], "os-release"),
        (&["usr", "lib"][..], "os-release"),
    ] {
        let mut cur = root_h.clone();
        let mut ok = true;
        for seg in dir_parts {
            match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => cur = e.handle,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && matches!(fs.lookup(&root_cred, &cur, file_name).await, Err(Errno::ENOENT)) {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let (_created, open) = fs.create(&root_cred, &cur, file_name, 0o644, &opts).await?;
            let _ = fs
                .write_at(
                    &open,
                    crate::local_accounts::UNIFIED_OS_RELEASE.as_bytes(),
                    WriteAt::Offset(0),
                )
                .await?;
            fs.release(&open).await?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Stage1BootAttempt {
    sysroot: Option<vfs::MountId>,
    /// R7-H10 (#134): Exact `MountId`s allocated by this `Stage1BootAttempt` (`self.sysroot` plus
    /// every Stage-1 submount created beneath it) so unblocked cleanup uses
    /// `detach_subtree_if_owned` and refuses (`EBUSY`) to detach unrelated foreign child mounts.
    owned_mount_ids: std::collections::BTreeSet<vfs::MountId>,
    /// R6-H11 / R7-H9 / R7-H10 (#134): When bind rollback, carrier restoration, or owned-subtree
    /// verification encounters an un-unwound boot mount, foreign descendant, or preserved carrier
    /// under `/sysroot`, refuse to detach `/sysroot` AND retain all backing handles open.
    preserve_sysroot_on_cleanup: bool,
    crypt_mappers: Vec<String>,
    root: Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
    root_dirty: Option<DirtyFlushGuard>,
    dps: Vec<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
    dps_dirty: Vec<DirtyFlushGuard>,
    esp: Option<crate::linux_boot::OpenedEsp<JsCowfsStore, JsCowfsStore>>,
    esp_dirty: Option<DirtyFlushGuard>,
    cloud_esp: Option<vfs::MountedFs>,
    policy_locked: bool,
}

/// R7-H9 (#134): Shared helper that either retains a still-mounted `CowFs` backing handle +
/// `active_volumes`/`vd0` slot intact when `/sysroot` was preserved (`EBUSY`), or cleanly detaches
/// `vd0` and calls `close_clean()` once `/sysroot` is detached.
async fn finalize_root_cowfs_on_cleanup<
    H: cowtree::HeadStore + 'static,
    P: cowtree::PackStore + 'static,
>(
    preserve_backing: bool,
    fs: Rc<CowFs<H, P>>,
    active_volumes: &mut std::collections::HashMap<String, Rc<CowFs<H, P>>>,
    devices: &vfs::vblk::VblkRegistry,
) -> std::result::Result<Option<Rc<CowFs<H, P>>>, (Errno, Rc<CowFs<H, P>>)> {
    if preserve_backing {
        return Ok(Some(fs));
    }
    if active_volumes
        .remove(&fs.current_head().volume.0)
        .is_some()
    {
        let _ = devices.detach("vd0");
    }
    match fs.close_clean().await {
        Ok(()) => Ok(None),
        Err(e) => Err((e, fs)),
    }
}

impl Stage1BootAttempt {
    fn record_sysroot(&mut self, id: vfs::MountId) {
        self.sysroot = Some(id);
        self.owned_mount_ids.insert(id);
    }

    fn record_mount(&mut self, id: vfs::MountId) {
        self.owned_mount_ids.insert(id);
    }

    fn clear_sysroot_handoff(&mut self) {
        self.sysroot = None;
        self.owned_mount_ids.clear();
    }

    fn detach_sysroot_on_cleanup(
        &mut self,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
    ) -> vfs::Result<()> {
        if let Some(id) = self.sysroot {
            if self.preserve_sysroot_on_cleanup {
                // R6-H11 (#134): Preserve the contaminated `/sysroot` subtree so foreign
                // overmounts / descendants and un-restored carriers are NOT detached.
                return Err(Errno::EBUSY);
            }
            // R7-H10 (#134): Detach ONLY when `id` and every descendant belong to this attempt's
            // recorded `owned_mount_ids`. If any foreign child mount sits beneath `/sysroot`,
            // fail closed with `EBUSY` and preserve both `/sysroot` and its backing handles.
            let mut owned = self.owned_mount_ids.clone();
            owned.insert(id);
            let detach_res = ns.borrow_mut().detach_subtree_if_owned(id, &owned);
            match detach_res {
                Ok(_detached) => {}
                Err(Errno::EBUSY) => {
                    self.preserve_sysroot_on_cleanup = true;
                    return Err(Errno::EBUSY);
                }
                Err(e) => {
                    if ns.borrow().contains_mount(id) {
                        self.preserve_sysroot_on_cleanup = true;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn cleanup(mut self, kernel: &Kernel) -> vfs::Result<()> {
        let mut result = if self.sysroot.is_some() {
            let ns = kernel.vfs_rt.borrow().vfs.system_namespace();
            self.detach_sysroot_on_cleanup(&ns)
        } else {
            Ok(())
        };
        let preserve_backing = self.preserve_sysroot_on_cleanup;
        if preserve_backing {
            // R7-H9 (#134): `/sysroot` remained attached (`EBUSY`); do NOT detach `vd0`, drop
            // `active_volumes`, remove crypt mappers, or call `close_clean()` / `close_mounts()`
            // on still-mounted backing handles (which would leave live mounts returning `EBADF`).
            // Transfer any owned handles & dirty guards into `VfsRuntime` recovery state instead.
            let mut rt = kernel.vfs_rt.borrow_mut();
            if let Some(fs) = self.root {
                rt.root_cowfs = Some(fs);
                rt.root_dirty_guard = self.root_dirty;
            }
            if !self.dps.is_empty() {
                rt.dps_cowfs.extend(self.dps);
                rt.dps_dirty_guards.extend(self.dps_dirty);
            }
            if let Some(esp) = self.esp {
                rt.esp_cowfs = Some(esp.fs);
                rt.esp_dirty_guard = self.esp_dirty;
            }
            // Keep `cloud_esp`'s underlying remote mount open in `cowfs_ctx` (do not call
            // `remote_volume_bridge::close_mounts`).
            drop(self.cloud_esp);
            rt.last_shutdown = Some(json!({"clean":false,"errno":Errno::EBUSY}));
        } else {
            if !self.crypt_mappers.is_empty() {
                let dm_reg = kernel.vfs_rt.borrow().dm_reg.clone();
                let root_cred = Cred::root();
                for name in self.crypt_mappers.into_iter().rev() {
                    if let Err(e) = dm_reg.remove_mapping(&root_cred, &name).await
                        && e != Errno::ENOENT
                    {
                        result = result.and(Err(e));
                    }
                }
            }
            drop(self.dps_dirty);
            for dps_fs in self.dps.into_iter().rev() {
                if let Err(e) = dps_fs.close_clean().await {
                    let mut rt = kernel.vfs_rt.borrow_mut();
                    rt.dps_cowfs.push(dps_fs);
                    rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                    result = result.and(Err(e));
                }
            }
            if let Some(fs) = self.root {
                let (ctx, devices) = {
                    let rt = kernel.vfs_rt.borrow();
                    (rt.cowfs_ctx.clone(), rt.vblk.clone())
                };
                let mut active = std::mem::take(&mut ctx.borrow_mut().active_volumes);
                let close_res =
                    finalize_root_cowfs_on_cleanup(false, fs, &mut active, &devices).await;
                ctx.borrow_mut().active_volumes.extend(active);
                if let Err((e, fs)) = close_res {
                    let mut rt = kernel.vfs_rt.borrow_mut();
                    rt.root_cowfs = Some(fs);
                    rt.root_dirty_guard = self.root_dirty;
                    rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                    result = result.and(Err(e));
                }
            }
            if let Some(esp) = self.esp
                && let Err(e) = esp.fs.close_clean().await
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.esp_cowfs = Some(esp.fs);
                rt.esp_dirty_guard = self.esp_dirty;
                rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                result = result.and(Err(e));
            }
            if let Some(cloud_esp) = self.cloud_esp {
                drop(cloud_esp);
                let ctx = kernel.vfs_rt.borrow().cowfs_ctx.clone();
                if let Err(e) = crate::remote_volume_bridge::close_mounts(&ctx, false).await {
                    result = result.and(Err(e));
                }
            }
        }
        if self.policy_locked {
            let vfs = {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.boot_policy.reset_for_reboot();
                rt.ext_state = Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new()));
                rt.homed_state = Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
                rt.vfs.clone()
            };
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, abi::boot::BOOT_POLICY_PATH, false)
                .await;
        }
        result
    }
}

/// Populate Stage 1 `tmpfs` `/` from a verified `Kind::Initramfs` image and mount Stage 1 `/usr`
/// (`ro,nodev`), shared by standalone console boot and signed Release v2 desktop Stage 1 boot
/// (`WEB-R3-P1-02`).
async fn populate_stage1_initramfs_on_vfs(
    vfs: &Vfs,
    initramfs: &Image,
    now: abi::fs::Timespec,
    drop_desktop_carriers: bool,
) -> Result<usize, Error> {
    let sys_ns = vfs.system_namespace();
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let drops: &[&str] = if drop_desktop_carriers {
        &[
            "/usr",
            "/tmp",
            "/mnt/local",
            "/mnt/public",
            "/mnt/shared",
            "/opt/private",
        ]
    } else {
        &["/usr", "/tmp", "/mnt/public"]
    };
    for stage1_drop in drops {
        let _ = vfs
            .umount2(INIT, stage1_drop, umount_flags::MNT_DETACH)
            .await;
    }
    let stage1_usr_entries = crate::release_v2::image_to_vfs_entries(initramfs);
    let stage1_usr_fs = ImageFs::new(
        FsId("image:stage1-usr".to_string()),
        true,
        now,
        stage1_usr_entries,
        VerifiedAssetBlobStore,
    )
    .map_err(Error::from)?;
    if let Some(subroot) = stage1_usr_fs
        .handle_at("/usr")
        .map(|h| (h, "/usr".to_string()))
    {
        let usr_backing = Rc::new(
            MountBacking::new(Rc::new(stage1_usr_fs), FsType::Image).with_ceilings(true, false),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            usr_backing,
            Some(subroot),
            "initramfs-usr",
            "/usr",
            MountFlags {
                rdonly: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
            None,
        )
        .await
        .map_err(Error::from)?;
    }
    // Remove pre-seeded merged-`/usr` symlinks on Stage 1 `tmpfs` so `Kind::Initramfs`
    // directories like `/bin` populate cleanly without hitting `ENOTDIR`.
    for link in ["/bin", "/sbin", "/lib", "/lib64"] {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, link, false).await;
    }
    let mut stage1_entry_count = 0usize;
    for entry in &initramfs.entries {
        if entry.path == "/" || entry.path.starts_with("/usr/") {
            continue;
        }
        stage1_entry_count += 1;
        match &entry.node {
            Node::Directory => {
                let _ = ensure_dir_vfs(vfs, &entry.path, entry.mode).await;
            }
            Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } => {
                let data = read_verified_image_file(
                    &VerifiedAssetBlobStore,
                    sha384,
                    *size,
                    *chunk_size,
                    chunks,
                )
                .await
                .map_err(Error::from)?;
                write_file_vfs(vfs, &entry.path, &data, entry.mode)
                    .await
                    .map_err(Error::from)?;
            }
            Node::Symlink { target } => {
                let _ = vfs
                    .unlinkat(INIT, StartAnchor::Root, &entry.path, false)
                    .await;
                let _ = vfs
                    .symlinkat(INIT, target, StartAnchor::Root, &entry.path)
                    .await;
            }
        }
    }
    Ok(stage1_entry_count.max(1))
}

async fn write_file_vfs(vfs: &Vfs, path: &str, data: &[u8], mode: u16) -> vfs::Result<()> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir_vfs(vfs, parent, 0o755).await?;
    }
    let _ = vfs.unlinkat(INIT, StartAnchor::Root, path, false).await;
    let (file, _) = vfs
        .open_file(
            INIT,
            StartAnchor::Root,
            path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 256 * 1024).min(data.len());
        match file.write_at(&data[off..end], off as u64).await {
            Ok(w) if w > 0 => off += w,
            Ok(_) => {
                let _ = file.close().await;
                return Err(Errno::EIO);
            }
            Err(e) => {
                let _ = file.close().await;
                return Err(e);
            }
        }
    }
    let _ = file.close().await;
    let _ = vfs
        .setattrat(
            INIT,
            StartAnchor::Root,
            path,
            &SetAttr {
                mode: Some(mode),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    Ok(())
}

fn unlink_oldroot_bounded<'a>(
    vfs: &'a Vfs,
    dir_fd: u32,
    oldroot_dev: u64,
    reclaimed: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
    Box::pin(async move {
        let mut names = Vec::new();
        let mut cookie = 0u64;
        loop {
            let Ok(page) = vfs
                .read_dir_page(INIT, StartAnchor::DirFd(dir_fd), ".", cookie, 256)
                .await
            else {
                break;
            };
            for e in page.entries {
                if e.name != "." && e.name != ".." {
                    names.push(e.name);
                }
            }
            match page.next_cookie {
                Some(next) if next != cookie => cookie = next,
                _ => break,
            }
        }
        for name in names {
            let Ok(st) = vfs
                .statat(INIT, StartAnchor::DirFd(dir_fd), &name, false)
                .await
            else {
                continue;
            };
            if st.dev != oldroot_dev {
                continue;
            }
            if st.kind() == S_IFDIR {
                if let Ok(child_fd) = vfs
                    .openat(
                        INIT,
                        StartAnchor::DirFd(dir_fd),
                        &name,
                        abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                {
                    if vfs
                        .fstat(INIT, child_fd)
                        .await
                        .is_ok_and(|fst| fst.dev == oldroot_dev)
                    {
                        unlink_oldroot_bounded(vfs, child_fd, oldroot_dev, reclaimed).await;
                    }
                    let _ = vfs.close(INIT, child_fd).await;
                }
                if vfs
                    .unlinkat(INIT, StartAnchor::DirFd(dir_fd), &name, true)
                    .await
                    .is_ok()
                {
                    *reclaimed += 1;
                }
            } else if vfs
                .unlinkat(INIT, StartAnchor::DirFd(dir_fd), &name, false)
                .await
                .is_ok()
            {
                *reclaimed += 1;
            }
        }
    })
}

fn extract_service_digests_from_image(img: &Image) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for entry in &img.entries {
        if let Some((canonical_path, _)) = crate::canonical_verified_service_path(&entry.path)
            && let Node::File { sha384, .. } = &entry.node
        {
            out.insert(canonical_path.to_string(), sha384.clone());
        }
    }
    out
}

fn extract_service_digests_from_composition(json_text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return out;
    };
    let entries_val = val.get("entries").unwrap_or(&val);
    let record = |out: &mut HashMap<String, String>, entry: &Value| {
        let Some(path) = entry.get("path").and_then(|v| v.as_str()) else {
            return;
        };
        let Some((canonical_path, _)) = crate::canonical_verified_service_path(path) else {
            return;
        };
        let sha = entry.get("sha384").and_then(|v| v.as_str()).or_else(|| {
            entry
                .get("node")
                .and_then(|n| n.get("sha384"))
                .and_then(|v| v.as_str())
        });
        if let Some(s) = sha {
            out.insert(canonical_path.to_string(), s.to_string());
        }
    };
    if let Some(map) = entries_val.as_object() {
        for entry in map.values() {
            record(&mut out, entry);
        }
    } else if let Some(arr) = entries_val.as_array() {
        for entry in arr {
            record(&mut out, entry);
        }
    }
    out
}

fn default_asset_sizes() -> BuildAssetSizes {
    BuildAssetSizes {
        coreutils: 64 * 1024,
        utilities: 64 * 1024,
        dash: 64 * 1024,
        supervise: 64 * 1024,
        init: 64 * 1024,
        mountd: 64 * 1024,
        exportd: 64 * 1024,
        kubelet: 64 * 1024,
        netd: 64 * 1024,
    }
}

fn safe_cloud_home(home: &str, uid: u32) -> bool {
    (uid == 0 && home == "/root")
        || home.strip_prefix("/home/").is_some_and(|tail| {
            tail.split('/').all(|s| {
                !matches!(s, "" | "." | "..")
                    && !s.contains('\\')
                    && !s.chars().any(char::is_control)
            })
        })
}

async fn validate_cloud_home(vfs: &Vfs, home: &str, uid: u32) -> Result<(), Error> {
    if !safe_cloud_home(home, uid) {
        return Err(Errno::EACCES.into());
    }
    let mut path = String::from("/sysroot");
    for component in home.split('/').skip(1) {
        path.push('/');
        path.push_str(component);
        match vfs.statat(INIT, StartAnchor::Root, &path, false).await {
            Ok(st) if st.kind() == S_IFDIR => {}
            Ok(_) => return Err(Errno::ENOTDIR.into()),
            Err(Errno::ENOENT) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

async fn cloud_api(
    inst_id: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<abi::sysroot::CloudApiIoctlResp, Error> {
    let (global, fetch_fn) = crate::cloudfs::installed("cloudApiFetch")
        .map_err(|_| Error::because(Errno::ENOSYS, "cloudApiFetch host bridge unavailable"))?;
    let headers = js_sys::Object::new();
    js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &token.into())
        .map_err(|_| Error::from(Errno::EIO))?;
    if !inst_id.is_empty() {
        js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &inst_id.into())
            .map_err(|_| Error::from(Errno::EIO))?;
    }
    let body_js = match body {
        Some(v) => {
            js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into())
                .map_err(|_| Error::from(Errno::EIO))?;
            JsValue::from_str(&v.to_string())
        }
        None => JsValue::NULL,
    };
    let args_arr = js_sys::Array::of4(
        &JsValue::from_str(method),
        &JsValue::from_str(path),
        &headers.into(),
        &body_js,
    );
    let promise = fetch_fn
        .apply(&global, &args_arr)
        .map_err(|_| Error::from(Errno::EIO))?;
    let reply = crate::cloudfs::promised(promise)
        .await
        .map_err(|_| Error::from(Errno::EIO))?;
    let status = js_sys::Reflect::get(&reply, &"status".into())
        .ok()
        .and_then(|v| v.as_f64())
        .ok_or_else(|| Error::from(Errno::EIO))? as u16;
    let text = js_sys::Reflect::get(&reply, &"text".into())
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok(abi::sysroot::CloudApiIoctlResp { status, body })
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SysrootCatalogMeta {
    catalog_id: Option<String>,
    expected_root_sha384: Option<String>,
    storage_class: Option<String>,
    zk_encrypted: Option<bool>,
}

async fn verified_cloud_context_with_meta(
    instance: &str,
    token: &str,
    uid: u32,
) -> Result<(abi::sysroot::CloudContextResponse, HashMap<String, SysrootCatalogMeta>), Error> {
    let reply = cloud_api(instance, token, "GET", "/api/cloud/context", None).await?;
    if reply.status != 200 {
        return Err(Error::because(
            Errno::EACCES,
            format!("cloud context HTTP {}", reply.status),
        ));
    }
    let mut meta_map = HashMap::new();
    if let Some(arr) = reply.body.get("sysroots").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            meta_map.insert(
                id.to_string(),
                SysrootCatalogMeta {
                    catalog_id: item
                        .get("catalog_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    expected_root_sha384: item
                        .get("expected_root_sha384")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    storage_class: item
                        .get("storage_class")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    zk_encrypted: item.get("zk_encrypted").and_then(|v| v.as_bool()),
                },
            );
        }
    }
    let ctx: abi::sysroot::CloudContextResponse =
        serde_json::from_value(reply.body).map_err(|_| Errno::EIO)?;
    if !ctx.signed_in || ctx.uid != uid {
        return Err(Errno::EACCES.into());
    }
    Ok((ctx, meta_map))
}

async fn verified_cloud_context(
    instance: &str,
    token: &str,
    uid: u32,
) -> Result<abi::sysroot::CloudContextResponse, Error> {
    verified_cloud_context_with_meta(instance, token, uid)
        .await
        .map(|(ctx, _)| ctx)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CloudCtlExpectedAccount {
    uid: Option<String>,
    user: Option<String>,
}

impl CloudCtlExpectedAccount {
    fn is_constrained(&self) -> bool {
        self.uid.is_some() || self.user.is_some()
    }
}

fn cloud_account_changed_resp() -> abi::sysroot::CloudApiIoctlResp {
    abi::sysroot::CloudApiIoctlResp {
        status: 409,
        body: json!({
            "error": "cloud account changed during request",
            "code": "cloud_account_changed",
        }),
    }
}

/// Parse `/dev/cloud-ctl` (`CLOUD_CTL_IOCTL`) JSON argument, extracting and stripping optional
/// `X-Cloud-Expected-Uid` / `X-Cloud-Expected-User` headers (case-insensitively) before upstream
/// dispatch while keeping `abi::sysroot::CloudApiIoctlReq` strict (`deny_unknown_fields`).
fn parse_cloud_ctl_ioctl_arg(
    mut arg: Value,
) -> std::result::Result<
    (
        abi::sysroot::CloudApiIoctlReq,
        BTreeMap<String, String>,
        CloudCtlExpectedAccount,
    ),
    Error,
> {
    let mut forwarded_headers = BTreeMap::new();
    let mut expected = CloudCtlExpectedAccount::default();
    if let Some(obj) = arg.as_object_mut()
        && let Some(raw_headers) = obj.remove("headers")
    {
        match raw_headers {
            Value::Null => {}
            Value::Object(map) => {
                for (k, v) in map {
                    let Some(val) = v.as_str() else {
                        return Err(Error::because(
                            Errno::EINVAL,
                            "cloud-ctl headers must be string values",
                        ));
                    };
                    if k.eq_ignore_ascii_case("X-Cloud-Expected-Uid") {
                        if let Some(prev) = &expected.uid
                            && prev != val
                        {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "conflicting X-Cloud-Expected-Uid headers",
                            ));
                        }
                        expected.uid = Some(val.to_owned());
                    } else if k.eq_ignore_ascii_case("X-Cloud-Expected-User") {
                        if let Some(prev) = &expected.user
                            && prev != val
                        {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "conflicting X-Cloud-Expected-User headers",
                            ));
                        }
                        expected.user = Some(val.to_owned());
                    } else {
                        forwarded_headers.insert(k, val.to_owned());
                    }
                }
            }
            _ => {
                return Err(Error::because(
                    Errno::EINVAL,
                    "cloud-ctl headers must be a JSON object",
                ));
            }
        }
    }
    let req: abi::sysroot::CloudApiIoctlReq =
        serde_json::from_value(arg).map_err(|_| Error::from(Errno::EINVAL))?;
    Ok((req, forwarded_headers, expected))
}

/// Atomically verify active `CloudSession` binding against optional `X-Cloud-Expected-Uid` and
/// `X-Cloud-Expected-User` constraints inside the caller's `State` borrow critical section (H1).
fn verify_cloud_ctl_account_binding(
    st: &crate::State,
    expected: &CloudCtlExpectedAccount,
    expected_gen: Option<u64>,
    resolved_uid: Option<u32>,
) -> std::result::Result<u64, abi::sysroot::CloudApiIoctlResp> {
    if !expected.is_constrained() {
        return Ok(st.cloud_session_gen);
    }
    if expected_gen.is_some_and(|g| st.cloud_session_gen != g) {
        return Err(cloud_account_changed_resp());
    }
    let Some(cs) = st.cloud_session.as_ref() else {
        return Err(cloud_account_changed_resp());
    };
    if cs.revoked || cs.local_uid != st.account.uid || cs.login_generation != st.account_epoch {
        return Err(cloud_account_changed_resp());
    }
    if let Some(ref exp_uid) = expected.uid {
        let parsed = exp_uid.parse::<u32>().ok();
        if parsed != Some(cs.cloud_uid) || cs.cloud_uid.to_string() != *exp_uid {
            return Err(cloud_account_changed_resp());
        }
    }
    if let Some(ref exp_user) = expected.user
        && cs.cloud_user != *exp_user
    {
        return Err(cloud_account_changed_resp());
    }
    if let Some(rem_uid) = resolved_uid
        && rem_uid != cs.cloud_uid
    {
        return Err(cloud_account_changed_resp());
    }
    Ok(st.cloud_session_gen)
}

fn is_safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || matches!(seg, "." | "..") {
        return false;
    }
    let lower = seg.to_ascii_lowercase();
    !(lower == "%2e"
        || lower == "%2e%2e"
        || lower == ".%2e"
        || lower == "%2e."
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00"))
}

pub(crate) fn is_allowed_cloud_ctl_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 512
        || path.contains('\0')
        || path.contains("..")
        || path.contains('\\')
        || path.contains('#')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%5c") {
        return false;
    }
    let (route, _query) = match path.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (path, None),
    };
    if !route.starts_with('/') || route.contains("//") {
        return false;
    }
    if route == "/api/cloud" {
        return true;
    }
    if let Some(rest) = route.strip_prefix("/api/cloud/") {
        let rest_trimmed = rest.trim_end_matches('/');
        if rest_trimmed.is_empty() {
            return true;
        }
        return rest_trimmed.split('/').all(is_safe_path_segment);
    }
    if route == "/api/volumes/members-keys" {
        return true;
    }
    if let Some(rest) = route.strip_prefix("/api/volumes/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if !parts.iter().all(|s| is_safe_path_segment(s)) {
            return false;
        }
        return matches!(
            parts.as_slice(),
            [_, "dek-requests"]
                | [_, "dek-requests", _]
                | [_, "dek-requests", _, "approve" | "deny"]
        );
    }
    false
}

fn parse_claim_generation_from_cmdline(cmdline: &str) -> std::result::Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    let mut record = |raw: &str| -> std::result::Result<(), String> {
        let g = raw
            .parse::<u64>()
            .ok()
            .filter(|&v| v >= 1)
            .ok_or_else(|| format!("invalid claim_generation pin '{raw}' (must be integer >= 1)"))?;
        if let Some(prev) = found
            && prev != g
        {
            return Err(format!(
                "conflicting claim_generation pins in cmdline ({prev} vs {g})"
            ));
        }
        found = Some(g);
        Ok(())
    };
    for token in cmdline.split_whitespace() {
        if let Some(v) = token
            .strip_prefix("os.claim_generation=")
            .or_else(|| token.strip_prefix("claim_generation="))
        {
            record(v)?;
        }
        if let Some(flags) = token.strip_prefix("rootflags=") {
            for item in flags.split(',') {
                if let Some(v) = item
                    .strip_prefix("claim_generation=")
                    .or_else(|| item.strip_prefix("generation="))
                {
                    record(v)?;
                }
            }
        }
    }
    Ok(found)
}

pub(crate) fn cloud_ctl_mint_kind_for_request(
    path: &str,
    body: Option<&Value>,
) -> crate::ServiceMintKind {
    let route = path.split_once('?').map_or(path, |(r, _)| r);
    let has_volume_id = body
        .and_then(|b| b.get("volume_id"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if route.starts_with("/api/volumes/")
        || (route.trim_end_matches('/') == "/api/cloud/catalog/verify-backing" && has_volume_id)
    {
        crate::ServiceMintKind::Volumes
    } else {
        crate::ServiceMintKind::CloudControl
    }
}

#[cfg(test)]
pub(crate) fn cloud_ctl_mint_kind(path: &str) -> crate::ServiceMintKind {
    cloud_ctl_mint_kind_for_request(path, None)
}

pub(crate) fn resolve_oci_registry_mount_crypto(
    id: &str,
    public_unencrypted: bool,
) -> Result<cowtree::VolumeCryptoContext, Error> {
    if public_unencrypted {
        Ok(cowtree::VolumeCryptoContext::public_unencrypted())
    } else {
        Err(Error::because(
            Errno::EOPNOTSUPP,
            format!(
                "encrypted registry-only OCI sysroot '{id}' is unsupported without a materialized backing volume Wave E DEK"
            ),
        ))
    }
}

pub(crate) fn build_direct_vault_volume_scope(
    session_scope: &RemoteScope,
    volume_id: Option<String>,
) -> RemoteScope {
    let req_vol_ro = session_scope.volumes_ro
        || volume_id
            .as_deref()
            .is_some_and(|v| session_scope.is_volume_read_only(v));
    // R4-M17 (#134): When `volume_id` is omitted, preserve a pinned session's `volume_ids`
    // allowlist instead of emitting empty `volume_ids` (which denotes all tenant volumes).
    let volume_ids: Vec<String> = match volume_id {
        Some(id) => vec![id],
        None => session_scope.volume_ids.clone(),
    };
    let mut ro_volume_ids = if req_vol_ro {
        Vec::new()
    } else {
        session_scope.ro_volume_ids.clone()
    };
    if !volume_ids.is_empty() {
        ro_volume_ids.retain(|v| volume_ids.contains(v));
    }
    auth_v2::RemoteScope {
        volumes: true,
        volume_ids,
        volumes_ro: req_vol_ro,
        ro_volume_ids,
        org_id: session_scope.org_id.clone(),
        namespace_id: session_scope.namespace_id.clone(),
        sysroot_id: session_scope.sysroot_id.clone(),
        sysroot_ro: session_scope.sysroot_ro,
        ..Default::default()
    }
}

async fn execute_cloud_ctl_request<F, Fut>(
    state: &Rc<RefCell<crate::State>>,
    pid: u32,
    arg: Value,
    forward: F,
) -> std::result::Result<abi::sysroot::CloudApiIoctlResp, Error>
where
    F: FnOnce(String, String, String, String, Option<Value>) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<abi::sysroot::CloudApiIoctlResp, Error>>,
{
    let (req, _stripped_headers, expected) = parse_cloud_ctl_ioctl_arg(arg)?;
    let method = req.method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "DELETE" | "PUT" | "PATCH") {
        return Err(Error::because(Errno::EINVAL, "invalid HTTP method"));
    }
    if !is_allowed_cloud_ctl_path(&req.path) {
        return Err(Error::because(
            Errno::EINVAL,
            "cloud-ctl path must stay under /api/cloud/, /api/volumes/members-keys, or /api/volumes/<vol>/dek-requests",
        ));
    }
    // Pre-mint atomic check: abort with 409 immediately if the cloud account is already signed out
    // or mismatched before minting any service credential.
    let gen_before = {
        let st = state.borrow();
        match verify_cloud_ctl_account_binding(&st, &expected, None, None) {
            Ok(g) => g,
            Err(conflict) => return Ok(conflict),
        }
    };
    let mint_kind = cloud_ctl_mint_kind_for_request(&req.path, req.body.as_ref());
    let rem = match crate::mint_for_service(state, pid, mint_kind).await {
        Ok(rem) => rem,
        Err(err) => {
            if expected.is_constrained() {
                let st = state.borrow();
                if let Err(conflict) =
                    verify_cloud_ctl_account_binding(&st, &expected, Some(gen_before), None)
                {
                    return Ok(conflict);
                }
            }
            return Err(err);
        }
    };
    // Post-mint / pre-dispatch atomic check inside the SAME `State` borrow that resolves
    // `inst_id` right before forwarding upstream (H1-atomic): zero `.await` gap between checking
    // the active `CloudSession` / `cloud_session_gen` / `rem.uid` and starting upstream fetch!
    let inst_id = {
        let st = state.borrow();
        if let Err(conflict) =
            verify_cloud_ctl_account_binding(&st, &expected, Some(gen_before), Some(rem.uid))
        {
            return Ok(conflict);
        }
        st.instance_id.clone()
    };
    forward(inst_id, rem.token, method, req.path, req.body).await
}

impl Kernel {
    /// Open a remote Cloud `/boot` ESP `os-cowfs` volume strictly read-only (`#134` Phase 3).
    /// Supports both Wave E ZK-encrypted private/org ESPs (`expected_public_root = None`) and
    /// `official_public` pinned-root ESPs (`expected_public_root = Some(96-hex SHA-384)`).
    async fn open_cloud_esp_ro(
        &self,
        tenant: &str,
        volume_id: &str,
        expected_public_root: Option<&str>,
    ) -> Result<(vfs::MountedFs, u64), Error> {
        if !abi::boot::valid_bls_source_segment(tenant) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid Cloud ESP tenant segment '{tenant}'"),
            ));
        }
        if !abi::auth_v2::valid_id(volume_id) || !abi::boot::valid_bls_source_segment(volume_id) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid Cloud ESP volume_id '{volume_id}'"),
            ));
        }
        let expected_root = match expected_public_root.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex_str) => {
                let digest = parse_pinned_root_sha384(hex_str, "expectedPublicRoot")
                    .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                if digest == cowtree::CasDigest::ZERO {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "expectedPublicRoot cannot be all-zero",
                    ));
                }
                Some(digest)
            }
            None => None,
        };
        let (cs, generation) = {
            let st = self.state.borrow();
            let cs = st
                .cloud_session
                .clone()
                .filter(|cs| !cs.revoked)
                .ok_or_else(|| {
                    Error::because(
                        Errno::ENOTCONN,
                        "Sign in to Cloud before loading a Cloud /boot ESP.",
                    )
                })?;
            (cs, st.cloud_session_gen)
        };
        check_cloud_esp_ro_scope(&cs.scope, volume_id)?;
        if cs.page_token.is_empty() {
            return Err(Error::because(
                Errno::EACCES,
                "Cloud session scope does not permit reading remote volumes.",
            ));
        }
        let mut cred = Cred::root();
        cred.token = Some(cs.page_token.clone());
        let mount_opts = vfs::vblk::CowfsMountOptions {
            subvol: "@".into(),
            ro: true,
            excl: false,
            refresh: false,
            remote: true,
            takeover: false,
            tenant: Some(tenant.to_string()),
            public_unencrypted: expected_root.is_some(),
            ..Default::default()
        };
        let (vblk, devfs, cowfs_ctx) = {
            let rt = self.vfs_rt.borrow();
            (
                Rc::clone(&rt.vblk),
                Rc::clone(&rt.dev_fs),
                Rc::clone(&rt.cowfs_ctx),
            )
        };
        let remote_src = format!("remote:volume:{volume_id}");
        let mounted = crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
            (&remote_src, None),
            &mount_opts,
            true,
            expected_root,
            (self.state.clone(), None, cred),
            vblk,
            devfs,
            cowfs_ctx.clone(),
        )
        .await
        .map_err(|errno| {
            Error::because(
                errno,
                format!("cannot open Cloud /boot ESP volume '{volume_id}' read-only ({errno:?})"),
            )
        })?;
        if self.state.borrow().cloud_session_gen != generation {
            drop(mounted);
            let _ = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
            return Err(Error::because(
                Errno::ESTALE,
                "Cloud session changed while opening Cloud /boot ESP.",
            ));
        }
        Ok((mounted, generation))
    }

    #[allow(clippy::too_many_arguments)]
    async fn mount_verified_oci_sysroot(
        &self,
        id: &str,
        subvol: &str,
        read_only: bool,
        cs: &CloudSession,
        pid: Option<u32>,
        expected_uki_cowtree_root_sha384: Option<&str>,
        expected_image_ref: Option<&str>,
        expected_catalog_id: Option<&str>,
        expected_volume_id: Option<&str>,
        expected_tenant: Option<&str>,
    ) -> Result<(vfs::MountedFs, String), Error> {
        if !read_only {
            return Err(Error::because(
                Errno::EROFS,
                "OCI roots require ro until a writable overlay is available",
            ));
        }
        let (instance, generation) = {
            let st = self.state.borrow();
            (st.instance_id.clone(), st.cloud_session_gen)
        };
        let (ctx, meta_map) =
            verified_cloud_context_with_meta(&instance, &cs.page_token, cs.cloud_uid).await?;
        let record = ctx
            .sysroots
            .iter()
            .find(|r| r.id == id && r.backing == abi::sysroot::SysrootBacking::Oci)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("missing OCI sysroot {id}")))?;
        let cat_meta = meta_map.get(id).cloned().unwrap_or_default();
        if let Some(want_cat) = expected_catalog_id.map(str::trim).filter(|s| !s.is_empty())
            && cat_meta.catalog_id.as_deref() != Some(want_cat)
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!("caller cloudCatalogId '{want_cat}' conflicts with authoritative sysroot catalog metadata"),
            ));
        }
        if let Some(want_ref) = expected_image_ref.map(str::trim).filter(|s| !s.is_empty())
            && record.image_ref.as_deref() != Some(want_ref)
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!("caller cloudImageRef '{want_ref}' conflicts with authoritative sysroot image_ref"),
            ));
        }

        // Collect & cross-check authoritative cowtree Merkle head pins (`#134` B2: packaged
        // release `root_template` JSON SHA-384 is validated separately via `ReleaseKernelBinding`
        // and stripped by `resolve_uki_cowtree_root_pin` before reaching here).
        let pinned_root = merge_oci_cowtree_root_pins(
            cat_meta.expected_root_sha384.as_deref(),
            &record.labels,
            expected_uki_cowtree_root_sha384,
        )?;

        if self.state.borrow().cloud_session_gen != generation {
            return Err(Errno::ESTALE.into());
        }

        match select_oci_sysroot_transport(
            record,
            &cat_meta,
            &cs.scope,
            pid.is_none(),
            pinned_root,
            expected_volume_id,
            expected_tenant,
        )? {
            OciSysrootTransport::RemoteCowfs {
                volume_id: vol_id,
                tenant,
                expected_digest,
                public_unencrypted: is_official_public,
            } => {
                let token = if let Some(caller_pid) = pid {
                    let rem = crate::mint_for_service(
                        &self.state,
                        caller_pid,
                        crate::ServiceMintKind::Volumes,
                    )
                    .await?;
                    if !rem.scope.volumes {
                        return Err(Error::because(
                            Errno::EACCES,
                            "service scope does not permit remote volumes",
                        ));
                    }
                    rem.token
                } else {
                    cs.page_token.clone()
                };
                if token.is_empty() {
                    return Err(Error::because(Errno::EACCES, "missing remote volume token"));
                }
                let mut cred = Cred::root();
                cred.token = Some(token);
                let opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.into(),
                    ro: true,
                    excl: false,
                    refresh: false,
                    remote: true,
                    takeover: false,
                    tenant: Some(tenant),
                    public_unencrypted: is_official_public,
                    ..Default::default()
                };
                let (vblk, devfs, cowfs_ctx) = {
                    let rt = self.vfs_rt.borrow();
                    (
                        Rc::clone(&rt.vblk),
                        Rc::clone(&rt.dev_fs),
                        Rc::clone(&rt.cowfs_ctx),
                    )
                };
                let remote_src = format!("remote:volume:{vol_id}");
                let mounted = crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
                    (&remote_src, None),
                    &opts,
                    true,
                    Some(expected_digest),
                    (self.state.clone(), pid, cred),
                    vblk,
                    devfs,
                    cowfs_ctx.clone(),
                )
                .await
                .map_err(Error::from)?;
                if self.state.borrow().cloud_session_gen != generation {
                    drop(mounted);
                    let _ = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
                    return Err(Errno::ESTALE.into());
                }
                Ok((mounted, format!("oci-cowfs:{vol_id}")))
            }
            OciSysrootTransport::OciRegistry {
                repo,
                reference,
                tenant,
                expected_digest,
                public_unencrypted,
            } => {
                let source = format!("oci:{repo}@{reference}");
                let opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.into(),
                    ro: true,
                    tenant: Some(tenant),
                    public_unencrypted,
                    ..vfs::vblk::CowfsMountOptions::parse(None)?
                };
                let crypto = Some(resolve_oci_registry_mount_crypto(id, public_unencrypted)?);
                let mut cred = Cred::root();
                if pid.is_none() {
                    cred.token = Some(cs.page_token.clone());
                }
                let (vblk, devfs) = {
                    let rt = self.vfs_rt.borrow();
                    (rt.vblk.clone(), rt.dev_fs.clone())
                };
                let mounted = crate::oci_bridge::mount_oci_cowfs_with_options(
                    &source,
                    &opts,
                    expected_digest,
                    crypto,
                    (self.state.clone(), pid, cred),
                    vblk,
                    devfs,
                )
                .await
                .map_err(Error::from)?;
                if self.state.borrow().cloud_session_gen != generation {
                    return Err(Errno::ESTALE.into());
                }
                Ok((mounted, source))
            }
        }
    }

    fn boot_cloud_session_is_current(&self, generation: u64) -> bool {
        let st = self.state.borrow();
        st.cloud_session_gen == generation
            && st.cloud_session.as_ref().is_some_and(|cs| {
                !cs.revoked
                    && cs.local_uid == st.account.uid
                    && cs.login_generation == st.account_epoch
            })
    }

    async fn cloud_boot_account(
        &self,
        vfs: &Vfs,
        generation: u64,
        ro: bool,
    ) -> Result<LocalAccount, Error> {
        let (cs, instance) = {
            let st = self.state.borrow();
            if st.cloud_session_gen != generation {
                return Err(Errno::ESTALE.into());
            }
            (
                st.cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                    .ok_or(Errno::ENOTCONN)?,
                st.instance_id.clone(),
            )
        };
        let ctx = verified_cloud_context(&instance, &cs.page_token, cs.cloud_uid).await?;
        if !kernel::accounts::valid_account_name(&ctx.username) {
            return Err(Errno::EINVAL.into());
        }
        if !self.boot_cloud_session_is_current(generation) {
            return Err(Errno::ESTALE.into());
        }
        match crate::local_accounts::resolve_user_at(vfs, "/sysroot", &cs.cloud_uid.to_string())
            .await
        {
            Ok(acct) => {
                if acct.uid != cs.cloud_uid || acct.user != ctx.username {
                    return Err(Errno::EACCES.into());
                }
                validate_cloud_home(vfs, &acct.home, acct.uid).await?;
                Ok(acct)
            }
            Err(Errno::ENOENT) => {
                // The name may already belong to a different UID on this sysroot.
                match crate::local_accounts::resolve_user_at(vfs, "/sysroot", &ctx.username).await {
                    Err(Errno::ENOENT) => {}
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err(Errno::EACCES.into()),
                }
                let home = if cs.cloud_uid == 0 {
                    "/root".into()
                } else {
                    format!("/home/{}", ctx.username)
                };
                validate_cloud_home(vfs, &home, cs.cloud_uid).await?;
                if !self.boot_cloud_session_is_current(generation) {
                    return Err(Errno::ESTALE.into());
                }
                if !ro {
                    let parent = if cs.cloud_uid == 0 {
                        "/sysroot"
                    } else {
                        "/sysroot/home"
                    };
                    ensure_dir_vfs(vfs, parent, 0o755).await?;
                    let flags = abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW;
                    let dir = vfs
                        .openat(INIT, StartAnchor::Root, parent, flags, 0)
                        .await?;
                    let name = home.rsplit('/').next().ok_or(Errno::EINVAL)?;
                    let result: vfs::Result<()> = async {
                        let created = match vfs
                            .mkdirat(INIT, StartAnchor::DirFd(dir), name, 0o750)
                            .await
                        {
                            Ok(entry) => Some(entry.handle),
                            Err(Errno::EEXIST) => None,
                            Err(e) => return Err(e),
                        };
                        let fd = vfs
                            .openat(INIT, StartAnchor::DirFd(dir), name, flags, 0)
                            .await?;
                        let checked = async {
                            if !self.boot_cloud_session_is_current(generation) {
                                return Err(Errno::ESTALE);
                            }
                            if let Some(handle) = created {
                                if vfs.get_file(INIT, fd)?.handle() != &handle {
                                    return Err(Errno::ESTALE);
                                }
                                vfs.fsetattr(
                                    INIT,
                                    fd,
                                    &SetAttr {
                                        uid: Some(cs.cloud_uid),
                                        gid: Some(cs.cloud_gid),
                                        ..Default::default()
                                    },
                                )
                                .await?;
                            } else if vfs.fstat(INIT, fd).await?.uid != cs.cloud_uid {
                                return Err(Errno::EACCES);
                            }
                            Ok(())
                        }
                        .await;
                        checked.and(vfs.close(INIT, fd).await)
                    }
                    .await;
                    result.and(vfs.close(INIT, dir).await)?;
                }
                let mut groups = cs.cloud_groups.clone();
                if !groups.contains(&cs.cloud_gid) {
                    groups.push(cs.cloud_gid);
                }
                Ok(LocalAccount {
                    uid: cs.cloud_uid,
                    gid: cs.cloud_gid,
                    groups,
                    user: ctx.username.clone(),
                    group: ctx.username,
                    home,
                    shell: "/bin/sh".into(),
                    signed_in: true,
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn check_committed_sign_in(&self, generation: u64, epoch: u64) -> Result<(), JsValue> {
        {
            let mut st = self.state.borrow_mut();
            if st.cloud_session_gen != generation {
                // Its replacement already drained this sign-in's token.
                return Err(fail(Errno::ESTALE.into()));
            }
            if st.account_epoch == epoch {
                return Ok(());
            }
            st.cloud_session_gen += 1;
        }
        self.invalidate_cloud_session();
        self.flush_pending_cloud_revocations_internal().await;
        Err(fail(Errno::ESTALE.into()))
    }

    fn boot_status_json(&self) -> Value {
        let rt = self.vfs_rt.borrow();
        let st = self.state.borrow();
        let stage1_failure_val = match &rt.stage1_failure {
            Some(f) => {
                let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
                if let (Some(obj), Some(errno)) =
                    (v.as_object_mut(), rt.stage1_failure_errno.as_deref())
                {
                    obj.insert("errno".to_string(), json!(errno));
                }
                v
            }
            None => Value::Null,
        };
        json!({
            "stage": rt.boot_stage,
            "boot_profile": rt.boot_profile,
            "mounted_root": rt.mounted_root,
            "active_boot_entry": rt.active_boot_entry,
            "locked_boot_policy": rt.boot_policy.get(),
            "stage1_failure": stage1_failure_val,
            "esp_mounted": rt.esp_cowfs.is_some() || rt.boot_policy.get().is_some_and(|p| p.source.is_cloud()),
            "recovery": rt.recovery,
            "banners": rt.banners,
            "last_shutdown": rt.last_shutdown,
            "root_fstype": if let Some(ref info) = rt.mounted_root {
                info.fstype.as_str()
            } else if rt.root_cowfs.is_some() {
                "cowfs"
            } else {
                "tmpfs"
            },
            "stage1_reclaimed_entries": rt.stage1_reclaimed_entries,
            "stage1_tmpfs_dropped": rt.stage1_fs_weak.strong_count() == 0,
            "boot_attempt": rt.boot_ctl.boot_state.active_attempt,
            "security_floor": rt.boot_ctl.security_floor_summary(),
            "soft_reboot_count": rt.boot_ctl.soft_reboot_count,
            "factory_reset_pending": rt.boot_ctl.factory_reset_pending,
            "auto_fallback": rt.boot_ctl.last_auto_fallback,
            "account": st.account.to_creds_json(),
        })
    }

    fn is_optional_cloud_mount(&self, entry: &vfs::MountEntry) -> bool {
        entry.parent.as_ref().is_some_and(|att| {
            self.optional_cloud_mounts
                .borrow()
                .iter()
                .any(|(backing, target)| {
                    att.mountpoint == *target && backing.ptr_eq(&Rc::downgrade(&entry.slot.backing))
                })
        })
    }

    fn track_optional_cloud_mount(&self, ns: &vfs::MountNamespace, id: vfs::MountId) {
        if let Some(entry) = ns.entry(id)
            && let Some(att) = &entry.parent
        {
            let mut mounts = self.optional_cloud_mounts.borrow_mut();
            mounts.retain(|(backing, _)| backing.strong_count() != 0);
            mounts.push((Rc::downgrade(&entry.slot.backing), att.mountpoint.clone()));
        }
    }

    /// Drain every source of local cloud authority before yielding to the host.
    /// Voluntary sign-out / session replacement preserves `cloud_access = true` on unattenuated
    /// processes (e.g. `/usr/bin/settings`) so the user can sign back in without rebooting (`#155`),
    /// while still dropping every remote token and revoking narrowed/mid-refresh holders (`R6-H15`).
    fn invalidate_cloud_session(&self) {
        self.unmount_cloud_fs_internal();
        self.detach_all_remote_devices();
        self.invalidate_cloud_credentials_internal(false);
    }

    fn invalidate_cloud_credentials_only(&self) {
        self.invalidate_cloud_credentials_internal(true);
    }

    fn invalidate_cloud_credentials_internal(&self, revoke_all_holders: bool) {
        {
            let mut st = self.state.borrow_mut();
            let preserve_cloud_access_pids: BTreeSet<u32> = if revoke_all_holders {
                BTreeSet::new()
            } else {
                let old_scope = st.cloud_session.as_ref().map(|cs| cs.scope.clone());
                st.table
                    .all_pids()
                    .into_iter()
                    .filter(|&pid| {
                        !st.explicit_proc_scope_ceilings.contains_key(&pid)
                            && !st.table.is_refresh_pending(pid)
                            && st.table.proc(pid).is_some_and(|p| {
                                p.cred.cloud_access
                                    && p.cred.allowed_remote_scope.is_none()
                                    && p.cred.remote.as_ref().is_none_or(|r| {
                                        st.stripped_control_tokens.contains(&r.token)
                                            || old_scope.as_ref().is_some_and(|s| {
                                                crate::scope_matches_effective(&r.scope, s)
                                            })
                                    })
                            })
                    })
                    .collect()
            };
            let mut tokens = st.table.active_remote_tokens();
            tokens.extend(std::mem::take(&mut st.volume_tokens));
            if let Some(old) = st.cloud_session.take()
                && !old.page_token.is_empty()
            {
                tokens.push(old.page_token);
            }
            st.clear_all_remote_cred_tracking();
            for token in tokens {
                if revoke_all_holders {
                    st.retire_revoked_remote_token(&token);
                } else {
                    st.retire_session_remote_token(&token, &preserve_cloud_access_pids);
                }
                if !st.pending_revocations.contains(&token) {
                    st.pending_revocations.push(token);
                }
            }
        }
        let pids = self.state.borrow().table.all_pids();
        for pid in pids {
            self.sync_vfs_proc_creds(pid);
        }
        self.exports.close_relay();
        self.hangup_all_tuns(Errno::EACCES);
        self.cloud.clear();
        let rt = self.vfs_rt.borrow();
        rt.cloud_mount.clear_cached_state();
        // Mounted namespaces may still reference these drivers. Keep tracking them
        // so subsequent replacements invalidate their caches too.
        for driver in rt.extra_cloud_mounts.values() {
            driver.connector().clear();
            driver.clear_cached_state();
        }
    }

    fn cloud_status_json(&self) -> Value {
        let st = self.state.borrow();
        let rt = self.vfs_rt.borrow();
        let cloud_mounted = rt
            .vfs
            .system_namespace()
            .borrow()
            .mounts()
            .values()
            .any(|m| self.is_optional_cloud_mount(m));
        match &st.cloud_session {
            Some(cs) => json!({
                "signed_in": true,
                "cloud_user": cs.cloud_user,
                "cloud_uid": cs.cloud_uid,
                "local_user": st.account.user,
                "local_uid": st.account.uid,
                "scope": cs.scope,
                "cloud_mounted": cloud_mounted,
                "attached_devices": st.attached_devices.keys().cloned().collect::<Vec<_>>(),
                "pending_revocations": st.pending_revocations.len(),
                "pending_detach": st.pending_detach,
                "remote_revoked": st.pending_revocations.is_empty() && !st.pending_detach,
            }),
            None => json!({
                "signed_in": false,
                "cloud_user": Value::Null,
                "cloud_uid": Value::Null,
                "local_user": st.account.user,
                "local_uid": st.account.uid,
                "scope": Value::Null,
                "cloud_mounted": cloud_mounted,
                "attached_devices": st.attached_devices.keys().cloned().collect::<Vec<_>>(),
                "pending_revocations": st.pending_revocations.len(),
                "pending_detach": st.pending_detach,
                "remote_revoked": st.pending_revocations.is_empty() && !st.pending_detach,
            }),
        }
    }

    /// Ensure `/mnt/cloud` (`FsType::Cloud`) is mounted onto `ns` when an active `CloudSession`
    /// with `scope.cloud_fs == true` is present. Safe against concurrent `session_begin` and
    /// `cloud_sign_out` interleavings.
    pub(crate) async fn ensure_cloud_fs_mounted_on(
        &self,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
    ) -> vfs::Result<()> {
        let _guard = self.cloud_mount_lock.lock().await;
        let generation = self.state.borrow().cloud_session_gen;
        let allowed = || {
            self.state.borrow().cloud_session_gen == generation
                && self
                    .state
                    .borrow()
                    .cloud_session
                    .as_ref()
                    .is_some_and(|cs| cs.scope.cloud_fs && !cs.revoked)
        };
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        let has_cloud = |target: &Rc<RefCell<vfs::MountNamespace>>| {
            target
                .borrow()
                .mounts()
                .values()
                .any(|m| self.is_optional_cloud_mount(m))
        };
        if has_cloud(ns) {
            return Ok(());
        }
        let (vfs, cloud_mount) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount))
        };
        // Phase 2 (#133): implicit default `cloudfs` (`sr:default:default:default` / un-bound
        // `/mnt/cloud`) is retired — require an explicit sysroot claim + generation >= 1.
        if cloud_mount
            .connector()
            .sysroot_id()
            .is_none_or(|s| s == abi::sysroot::DEFAULT_SYSROOT_ID)
            || cloud_mount.connector().claim_generation().is_none_or(|g| g == 0)
        {
            return Err(Errno::EINVAL);
        }
        self.with_page_scope(false, ensure_dir_vfs(&vfs, "/mnt/cloud", 0o755))
            .await?;
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        if has_cloud(ns) {
            return Ok(());
        }
        let backing = Rc::new(MountBacking::new(
            cloud_mount as Rc<dyn Filesystem>,
            FsType::Cloud,
        ));
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let id = self
            .with_page_scope(
                false,
                vfs.mount_on_namespace(
                    ns,
                    &root_cred,
                    backing,
                    None,
                    "cloud",
                    "/mnt/cloud",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                ),
            )
            .await?;
        self.track_optional_cloud_mount(&ns.borrow(), id);
        if !allowed() {
            ns.borrow_mut().detach_subtree(id)?;
            return Err(Errno::ESTALE);
        }
        Ok(())
    }

    /// Mount optional `FsType::Cloud` at `/mnt/cloud` in `system_mnt_ns` and every active session
    /// namespace. Requires an active `CloudSession` with `scope.cloud_fs == true`.
    pub(crate) async fn mount_cloud_fs_internal(&self) -> vfs::Result<()> {
        let allowed = || {
            self.state
                .borrow()
                .cloud_session
                .as_ref()
                .is_some_and(|cs| cs.scope.cloud_fs)
        };
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        let sys_ns = self.vfs_rt.borrow().vfs.system_namespace();
        let mut mounted_any = self.ensure_cloud_fs_mounted_on(&sys_ns).await.is_ok();
        // Re-scan session namespaces after awaiting so any `session_begin` that completed
        // concurrently while `sys_ns` was being mounted also receives `/mnt/cloud`.
        for _ in 0..4 {
            if !allowed() {
                break;
            }
            let pending: Vec<Rc<RefCell<vfs::MountNamespace>>> = {
                let rt = self.vfs_rt.borrow();
                let mut list = Vec::new();
                for sess in rt.sessions.values() {
                    let already = sess
                        .mnt_ns
                        .borrow()
                        .mounts()
                        .values()
                        .any(|m| self.is_optional_cloud_mount(m));
                    if !already {
                        list.push(Rc::clone(&sess.mnt_ns));
                    }
                }
                if let Some(guest) = &rt.guest_page {
                    let already = guest
                        .mnt_ns
                        .borrow()
                        .mounts()
                        .values()
                        .any(|m| self.is_optional_cloud_mount(m));
                    if !already {
                        list.push(Rc::clone(&guest.mnt_ns));
                    }
                }
                list
            };
            if pending.is_empty() {
                break;
            }
            let mut progressed = false;
            for ns in pending {
                if !allowed() {
                    break;
                }
                if self.ensure_cloud_fs_mounted_on(&ns).await.is_ok() {
                    mounted_any = true;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        if mounted_any {
            Ok(())
        } else {
            Err(Errno::ENOTCONN)
        }
    }

    /// Lazily unmount `/mnt/cloud` (`MNT_DETACH`) from `system_mnt_ns` and every session namespace.
    pub(crate) fn unmount_cloud_fs_internal(&self) {
        let rt = self.vfs_rt.borrow();
        let mut nss = vec![rt.vfs.system_namespace()];
        for sess in rt.sessions.values() {
            nss.push(Rc::clone(&sess.mnt_ns));
        }
        if let Some(guest) = &rt.guest_page {
            nss.push(Rc::clone(&guest.mnt_ns));
        }
        for ns in nss {
            let ids: Vec<vfs::MountId> = ns
                .borrow()
                .mounts()
                .iter()
                .filter_map(|(&id, m)| (self.is_optional_cloud_mount(m)).then_some(id))
                .collect();
            for id in ids {
                let _ = ns.borrow_mut().detach_subtree(id);
            }
        }
    }

    /// Attach a named cloud sysroot (`cloudfs`, `cowfs`, or `oci`) at `/mnt/sysroots/<org>/<ns>/<slug>`
    /// (or `/mnt/cloud` for the default sysroot, or a validated explicit `/mnt/...` target).
    pub(crate) async fn attach_cloud_sysroot_internal(
        &self,
        caller_pid: Option<u32>,
        req: abi::sysroot::CloudAttachSysrootReq,
    ) -> std::result::Result<abi::sysroot::CloudAttachSysrootResp, Error> {
        use abi::sysroot::{
            CloudAttachSysrootResp, DEFAULT_SYSROOT_ID, SysrootBacking, valid_slug,
        };
        if !abi::auth_v2::valid_cluster_record_id(&req.sysroot_id)
            || !valid_slug(&req.org_slug)
            || !valid_slug(&req.namespace_slug)
            || !valid_slug(&req.slug)
        {
            return Err(Error::because(Errno::EINVAL, "invalid sysroot coordinates"));
        }
        let cs = self
            .state
            .borrow()
            .cloud_session
            .clone()
            .filter(|cs| !cs.revoked)
            .ok_or_else(|| Error::because(Errno::ENOTCONN, "sign in to Cloud first"))?;

        if req.sysroot_id == DEFAULT_SYSROOT_ID {
            return Err(Error::because(
                Errno::EINVAL,
                "implicit default sysroot sr:default:default:default is retired; attach an explicit storage claim",
            ));
        }

        let target = if let Some(mp) = req.mountpoint.as_deref() {
            let trimmed = mp.trim();
            if !trimmed.starts_with("/mnt/")
                || trimmed.len() > 240
                || trimmed.ends_with('/')
                || trimmed.contains("..")
                || trimmed.contains("//")
                || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(Error::because(
                    Errno::EINVAL,
                    "mountpoint must be a normalized path under /mnt/",
                ));
            }
            trimmed.to_owned()
        } else {
            format!(
                "/mnt/sysroots/{}/{}/{}",
                req.org_slug, req.namespace_slug, req.slug
            )
        };

        let vfs = self.vfs_rt.borrow().vfs.clone();
        let base_ro = req.read_only || cs.scope.sysroot_ro;
        let (backing, fstype, source_label, mounted_ro) = match req.backing {
            SysrootBacking::Cloudfs => {
                if !cs.scope.cloud_fs {
                    return Err(Error::because(
                        Errno::EACCES,
                        "cloud session scope does not include cloud_fs",
                    ));
                }
                if req.claim_generation == 0 {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "cloudfs attach requires explicit claim_generation >= 1",
                    ));
                }
                // H20: Keep and enforce the caller's minted `CloudControl` credential (its
                // intersected scope, boundary pins, and `sysroot_ro`), and probe under the
                // caller's own process scope instead of discarding it and probing as root/page!
                let mut effective_ro = base_ro;
                if let Some(pid) = caller_pid {
                    let rem = crate::mint_for_service(
                        &self.state,
                        pid,
                        crate::ServiceMintKind::CloudControl,
                    )
                    .await?;
                    if !rem.scope.cloud_fs || !rem.cloud_access {
                        return Err(Error::because(
                            Errno::EACCES,
                            "caller credential scope does not include cloud_fs",
                        ));
                    }
                    let want_org = format!("org:{}", req.org_slug);
                    if rem
                        .scope
                        .org_id
                        .as_deref()
                        .is_some_and(|o| o != want_org)
                    {
                        return Err(Error::because(
                            Errno::EACCES,
                            "caller credential org scope does not match target sysroot",
                        ));
                    }
                    let want_ns = format!("ns:{}:{}", req.org_slug, req.namespace_slug);
                    if rem
                        .scope
                        .namespace_id
                        .as_deref()
                        .is_some_and(|n| n != want_ns)
                    {
                        return Err(Error::because(
                            Errno::EACCES,
                            "caller credential namespace scope does not match target sysroot",
                        ));
                    }
                    if rem
                        .scope
                        .sysroot_id
                        .as_deref()
                        .is_some_and(|sr| sr != req.sysroot_id)
                    {
                        return Err(Error::because(
                            Errno::EACCES,
                            "caller credential sysroot pin does not match target sysroot",
                        ));
                    }
                    effective_ro |= rem.scope.sysroot_ro;
                    self.sync_vfs_proc_creds(pid);
                } else {
                    let want_org = format!("org:{}", req.org_slug);
                    let want_ns = format!("ns:{}:{}", req.org_slug, req.namespace_slug);
                    if cs.scope.org_id.as_deref().is_some_and(|o| o != want_org)
                        || cs
                            .scope
                            .namespace_id
                            .as_deref()
                            .is_some_and(|n| n != want_ns)
                        || cs
                            .scope
                            .sysroot_id
                            .as_deref()
                            .is_some_and(|sr| sr != req.sysroot_id)
                    {
                        return Err(Error::because(
                            Errno::EACCES,
                            "cloud session scope does not permit attaching target sysroot",
                        ));
                    }
                }
                let mount_key = format!("{}@{}", req.sysroot_id, req.claim_generation);
                let (driver, was_cached) = {
                    let rt = self.vfs_rt.borrow();
                    if let Some(existing) = rt.extra_cloud_mounts.get(&mount_key) {
                        (Rc::clone(existing), true)
                    } else {
                        (
                            rt.cloud_mount
                                .spawn_sysroot_driver(req.sysroot_id.clone(), req.claim_generation),
                            false,
                        )
                    }
                };
                // Verify authorization and generation binding against the remote sysroot DO using
                // the caller's own scoped credential before caching or mounting. Never evict an
                // already-cached driver on a transient probe error so lease renewal continues for
                // existing open descriptors.
                let probe_res = if let Some(pid) = caller_pid {
                    let caller_cred = vfs.process_cred(pid).map_err(Error::from)?;
                    self.with_proc_scope(pid, driver.statfs(&caller_cred)).await
                } else {
                    self.with_page_scope(false, driver.statfs(&Cred::root()))
                        .await
                };
                if let Err(errno) = probe_res {
                    return Err(Error::because(
                        errno,
                        format!("cannot attach cloud sysroot '{}'", req.sysroot_id),
                    ));
                }
                let driver = if was_cached {
                    driver
                } else {
                    self.vfs_rt
                        .borrow_mut()
                        .extra_cloud_mounts
                        .entry(mount_key.clone())
                        .or_insert(driver)
                        .clone()
                };
                let backing = Rc::new(MountBacking::new(
                    driver as Rc<dyn Filesystem>,
                    FsType::Cloud,
                ));
                (
                    backing,
                    FsType::Cloud,
                    format!("cloud:{}", req.sysroot_id),
                    effective_ro,
                )
            }
            SysrootBacking::Oci => {
                let (mounted, source) = self
                    .mount_verified_oci_sysroot(
                        &req.sysroot_id,
                        "@",
                        true,
                        &cs,
                        caller_pid,
                        None,
                        None,
                        None,
                        req.volume_id.as_deref(),
                        req.tenant.as_deref(),
                    )
                    .await?;
                (mounted.backing, FsType::Cowfs, source, true)
            }
            SysrootBacking::Cowfs => {
                if !cs.scope.volumes {
                    return Err(Error::because(
                        Errno::EACCES,
                        "cloud session scope does not include Volumes (enable Volumes when signing into Cloud)",
                    ));
                }
                let (vol_id, tenant) = resolve_canonical_remote_cowfs_coords(
                    &req.org_slug,
                    &req.namespace_slug,
                    &req.slug,
                    req.volume_id.as_deref(),
                    req.tenant.as_deref(),
                )
                .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                let token = if let Some(pid) = caller_pid {
                    let rem = crate::mint_for_service(
                        &self.state,
                        pid,
                        crate::ServiceMintKind::Volumes,
                    )
                    .await?;
                    if !rem.scope.volumes {
                        return Err(Error::because(
                            Errno::EACCES,
                            "service scope does not permit remote volumes",
                        ));
                    }
                    rem.token
                } else {
                    cs.page_token.clone()
                };
                if token.is_empty() {
                    return Err(Error::because(Errno::EACCES, "missing remote volume token"));
                }
                let mut cred = Cred::root();
                cred.token = Some(token);
                let opts = vfs::vblk::CowfsMountOptions {
                    subvol: "@".into(),
                    ro: base_ro || cs.scope.is_volume_read_only(&vol_id),
                    excl: false,
                    refresh: false,
                    remote: true,
                    takeover: false,
                    tenant: Some(tenant.clone()),
                    public_unencrypted: false,
                    ..Default::default()
                };
                let (vblk, devfs, cowfs_ctx) = {
                    let rt = self.vfs_rt.borrow();
                    (
                        Rc::clone(&rt.vblk),
                        Rc::clone(&rt.dev_fs),
                        Rc::clone(&rt.cowfs_ctx),
                    )
                };
                let remote_src = format!("remote:volume:{vol_id}");
                let mount_ro = opts.ro;
                // Reuse an already-mounted live `os-cowfs` backing at `target` when the requested
                // read-only mode matches, avoiding a self-inflicted `EBUSY` against our own
                // exclusive writer lease (e.g. clicking Attach then Make Bootable, or re-attaching).
                let primary_ns = if let Some(pid) = caller_pid {
                    vfs.process_namespace(pid).ok()
                } else {
                    Some(self.vfs_rt.borrow().vfs.system_namespace())
                };
                let existing_cowfs = if let Some(ref ns) = primary_ns {
                    let mut lookup_cred = Cred::root();
                    lookup_cred.umask = 0;
                    resolve_mountpoint_in_ns(ns, &lookup_cred, &target)
                        .await
                        .and_then(|(parent_mid, tgt)| {
                            ns.borrow().mounts().values().find_map(|m| {
                                let same_mp = m.parent.as_ref().is_some_and(|att| {
                                    att.parent_pin.id() == parent_mid && att.mountpoint == tgt
                                });
                                if same_mp
                                    && m.source == remote_src
                                    && m.slot.effective_flags().rdonly == mount_ro
                                    && (!m.slot.backing.ceiling_rdonly || mount_ro)
                                {
                                    Some((
                                        Rc::clone(&m.slot.backing),
                                        mount_ro || m.slot.backing.ceiling_rdonly,
                                    ))
                                } else {
                                    None
                                }
                            })
                        })
                } else {
                    None
                };
                if let Some((existing_backing, actual_ro)) = existing_cowfs {
                    (
                        existing_backing,
                        FsType::Cowfs,
                        remote_src,
                        actual_ro,
                    )
                } else {
                let opened = match crate::remote_volume_bridge::mount_remote_cowfs(
                    (&remote_src, None),
                    &opts,
                    mount_ro,
                    (self.state.clone(), caller_pid, cred.clone()),
                    Rc::clone(&vblk),
                    Rc::clone(&devfs),
                    Rc::clone(&cowfs_ctx),
                )
                .await
                {
                    Ok(m) => m,
                    Err(Errno::ENOENT) if !mount_ro => {
                        crate::remote_volume_bridge::format_remote_cowfs_in_tenant(
                            self.state.clone(),
                            caller_pid,
                            &cred,
                            &vol_id,
                            Some(tenant.clone()),
                            abi::volume::CowfsMkfsReq::default(),
                        )
                        .await?;
                        let mounted = crate::remote_volume_bridge::mount_remote_cowfs(
                            (&remote_src, None),
                            &opts,
                            mount_ro,
                            (self.state.clone(), caller_pid, cred),
                            vblk,
                            devfs,
                            cowfs_ctx,
                        )
                        .await?;
                        let (local_uid, local_gid) = {
                            let st = self.state.borrow();
                            (st.account.uid, st.account.gid)
                        };
                        let _ = mounted
                            .backing
                            .fs
                            .setattr(
                                &Cred::root(),
                                &mounted.root,
                                &SetAttr {
                                    uid: Some(local_uid),
                                    gid: Some(local_gid),
                                    mode: Some(0o755),
                                    ..SetAttr::default()
                                },
                            )
                            .await;
                        mounted
                    }
                    Err(e) => return Err(Error::from(e)),
                };
                let actual_ro = mount_ro || opened.backing.ceiling_rdonly;
                (
                    opened.backing,
                    FsType::Cowfs,
                    format!("remote:volume:{vol_id}"),
                    actual_ro,
                )
                }
            }
        };

        let _ = fstype;
        let mflags = MountFlags {
            rdonly: mounted_ro,
            nosuid: true,
            nodev: true,
            ..MountFlags::default()
        };
        let raw_flags = mount_flags::MS_NOSUID
            | mount_flags::MS_NODEV
            | if mounted_ro {
                mount_flags::MS_RDONLY
            } else {
                0
            };
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // H21: Always include the caller's own mount namespace (even when unshared/private),
        // deduplicated by `NamespaceId`.
        let nss: Vec<Rc<RefCell<vfs::MountNamespace>>> = {
            let mut seen = std::collections::HashSet::new();
            let mut list = Vec::new();
            let mut push_ns = |ns: Rc<RefCell<vfs::MountNamespace>>| {
                if seen.insert(ns.borrow().id()) {
                    list.push(ns);
                }
            };
            if let Some(pid) = caller_pid {
                push_ns(vfs.process_namespace(pid).map_err(Error::from)?);
            }
            let rt = self.vfs_rt.borrow();
            push_ns(rt.vfs.system_namespace());
            for sess in rt.sessions.values() {
                push_ns(Rc::clone(&sess.mnt_ns));
            }
            if let Some(guest) = &rt.guest_page {
                push_ns(Rc::clone(&guest.mnt_ns));
            }
            list
        };
        // Pre-validate that the replacement root inode is a reachable directory BEFORE mutating
        // any mount namespace (prevents detaching an existing mount only to fail on the new root).
        let new_root_meta = if let Some(pid) = caller_pid {
            let caller_cred = vfs.process_cred(pid).map_err(Error::from)?;
            self.with_proc_scope(pid, backing.fs.metadata(&caller_cred, &backing.fs.root()))
                .await
        } else {
            self.with_page_scope(false, backing.fs.metadata(&root_cred, &backing.fs.root()))
                .await
        }
        .map_err(Error::from)?;
        if !new_root_meta.is_dir() {
            return Err(Error::from(Errno::ENOTDIR));
        }

        // Create the `/mnt/sysroots/...` mountpoint chain ONLY after scope authorization,
        // backing open/format, and root-directory validation succeed so a failed attach
        // never leaves behind an empty ghost directory under `/mnt/sysroots/` (NEVER swallow
        // EROFS, `#1338` #2).
        let mut prefix = String::new();
        for seg in target.split('/').filter(|s| !s.is_empty()) {
            prefix.push('/');
            prefix.push_str(seg);
            ensure_dir_vfs(&vfs, &prefix, 0o755)
                .await
                .map_err(|e| Error::because(e, format!("mkdir {prefix}")))?;
        }

        let target_fs_id = backing.fs.id().clone();
        struct NsUndo {
            ns: Rc<RefCell<vfs::MountNamespace>>,
            installed_id: Option<vfs::MountId>,
            restored_ordinary: Vec<(vfs::MountEntry, Option<vfs::mount::MountAttachment>)>,
            prev_flags: Option<(vfs::MountId, MountFlags)>,
        }
        let clone_att = |a: &vfs::mount::MountAttachment| vfs::mount::MountAttachment {
            parent_pin: a.parent_pin.clone(),
            mountpoint: a.mountpoint.clone(),
            mountpoint_open: a.mountpoint_open.clone(),
            mp_parent_node: a.mp_parent_node,
            mp_parent_handle: a.mp_parent_handle.clone(),
            mp_name: a.mp_name.clone(),
        };
        let mut undos: Vec<NsUndo> = Vec::new();
        let mut deferred_busy_elsewhere: Vec<(Rc<RefCell<vfs::MountNamespace>>, vfs::MountId)> =
            Vec::new();
        let mut first_err: Option<Errno> = None;

        for ns in &nss {
            let ns_id = ns.borrow().id();
            // Resolve the underlying target directory handle on its parent mount (crossing
            // intermediate mounts such as `/mnt` tmpfs under `#1338` #2) so deduplication checks
            // exact `(parent_mount, mountpoint)`, driver generation (`fs.id()`), AND `rdonly`.
            let underlying_target = resolve_mountpoint_in_ns(ns, &root_cred, &target).await;

            // Check for an existing mount of the exact same `(source, fs_id, mountpoint)`.
            // NEVER fall back to matching a different mountpoint when `underlying_target` is `None`.
            let exact_match: Option<(vfs::MountId, bool, MountFlags)> =
                underlying_target.as_ref().and_then(|(parent_mid, tgt)| {
                    ns.borrow().mounts().iter().find_map(|(&id, m)| {
                        let same_mp = m.parent.as_ref().is_some_and(|att| {
                            att.parent_pin.id() == *parent_mid && att.mountpoint == *tgt
                        });
                        let same_fs =
                            fstype != FsType::Cloud || m.slot.backing.fs.id() == &target_fs_id;
                        if m.source == source_label && same_fs && same_mp {
                            Some((id, m.slot.effective_flags().rdonly, m.slot.flags()))
                        } else {
                            None
                        }
                    })
                });
            let mut ns_undo = NsUndo {
                ns: Rc::clone(ns),
                installed_id: None,
                restored_ordinary: Vec::new(),
                prev_flags: None,
            };
            let mut need_mount = true;
            if let Some((mid, existing_ro, old_flags)) = exact_match {
                if existing_ro == mounted_ro {
                    need_mount = false;
                } else {
                    let mut updated = old_flags;
                    updated.rdonly = mounted_ro;
                    let actual_ro = {
                        let guard = ns.borrow();
                        let Some(entry) = guard.entry(mid) else {
                            first_err = Some(Errno::ENOENT);
                            break;
                        };
                        entry.slot.set_flags(updated);
                        entry.slot.effective_flags().rdonly
                    };
                    if actual_ro != mounted_ro {
                        if let Some(entry) = ns.borrow().entry(mid) {
                            entry.slot.set_flags(old_flags);
                        }
                        first_err = Some(Errno::EROFS);
                        break;
                    }
                    ns_undo.prev_flags = Some((mid, old_flags));
                    self.notify_ns_changed(ns_id);
                    need_mount = false;
                }
            }

            // Collect stale-generation mounts for the same `cloud:<id>` claim:
            // - Those at `target` must be cleared before `mount_on_namespace` (preferring
            //   reversible `unmount_ordinary`, and refusing `EBUSY` if child mounts exist so
            //   descendant mounts are NEVER silently dropped).
            // - Those at OTHER paths are detached only AFTER the replacement at `target` succeeds.
            let mut stale_at_target: Vec<vfs::MountId> = Vec::new();
            let mut stale_elsewhere: Vec<vfs::MountId> = Vec::new();
            if fstype == FsType::Cloud {
                let guard = ns.borrow();
                let root_id = guard.root_mount_id();
                for (&id, m) in guard.mounts() {
                    if m.source == source_label && m.slot.backing.fs.id() != &target_fs_id {
                        if id == root_id {
                            first_err = Some(Errno::EBUSY);
                            break;
                        }
                        if !guard.direct_children_of(id).is_empty() {
                            first_err = Some(Errno::EBUSY);
                            break;
                        }
                        let at_tgt = underlying_target.as_ref().is_some_and(|(parent_mid, tgt)| {
                            m.parent.as_ref().is_some_and(|a| {
                                a.parent_pin.id() == *parent_mid && a.mountpoint == *tgt
                            })
                        });
                        if at_tgt {
                            stale_at_target.push(id);
                        } else {
                            stale_elsewhere.push(id);
                        }
                    }
                }
                if first_err.is_some() {
                    undos.push(ns_undo);
                    break;
                }
            }

            if need_mount {
                if !stale_at_target.is_empty() && underlying_target.is_none() {
                    first_err = Some(Errno::ENOENT);
                    undos.push(ns_undo);
                    break;
                }
                // H14: Never call irreversible lazy `detach_subtree` on a busy working mount
                // before the replacement mount succeeds across all visited namespaces. Only
                // reversible `unmount_ordinary` runs pre-mount; busy mounts fail with `EBUSY`.
                for id in stale_at_target {
                    let (still_stale, has_children, saved_att) = {
                        let guard = ns.borrow();
                        let root_id = guard.root_mount_id();
                        match guard.entry(id) {
                            Some(e)
                                if e.source == source_label
                                    && e.slot.backing.fs.id() != &target_fs_id =>
                            {
                                let blocked =
                                    id == root_id || !guard.direct_children_of(id).is_empty();
                                (true, blocked, e.parent.as_ref().map(&clone_att))
                            }
                            _ => (false, false, None),
                        }
                    };
                    if !still_stale {
                        continue;
                    }
                    if has_children {
                        first_err = Some(Errno::EBUSY);
                        break;
                    }
                    let ord = ns.borrow_mut().unmount_ordinary(id);
                    match ord {
                        Ok(old_entry) => {
                            ns_undo.restored_ordinary.push((old_entry, saved_att));
                        }
                        Err(e) => {
                            first_err = Some(e);
                            break;
                        }
                    }
                }
                if first_err.is_some() {
                    undos.push(ns_undo);
                    break;
                }
                let mount_fut = vfs.mount_on_namespace(
                    ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    &source_label,
                    &target,
                    mflags,
                    raw_flags,
                    None,
                );
                let mount_res = if let Some(pid) = caller_pid {
                    self.with_proc_scope(pid, mount_fut).await
                } else {
                    self.with_page_scope(false, mount_fut).await
                };
                match mount_res {
                    Ok(id) => {
                        if target == "/mnt/cloud" && fstype == FsType::Cloud {
                            self.track_optional_cloud_mount(&ns.borrow(), id);
                        }
                        ns_undo.installed_id = Some(id);
                        self.notify_ns_changed(ns_id);
                    }
                    Err(e) => {
                        first_err = Some(e);
                        undos.push(ns_undo);
                        break;
                    }
                }
            }

            // Remove any remaining stale-generation mounts at OTHER mountpoints using reversible
            // `unmount_ordinary` here; defer any busy lazy detach until ALL namespaces succeed
            // so rollback can restore every prior mount cleanly (H13 + H14).
            for id in stale_elsewhere {
                let (still_stale, has_children, saved_att) = {
                    let guard = ns.borrow();
                    let root_id = guard.root_mount_id();
                    match guard.entry(id) {
                        Some(e)
                            if e.source == source_label
                                && e.slot.backing.fs.id() != &target_fs_id =>
                        {
                            let blocked =
                                id == root_id || !guard.direct_children_of(id).is_empty();
                            (true, blocked, e.parent.as_ref().map(&clone_att))
                        }
                        _ => (false, false, None),
                    }
                };
                if !still_stale {
                    continue;
                }
                if has_children {
                    first_err = Some(Errno::EBUSY);
                    break;
                }
                // H13: Bind `unmount_ordinary` result to drop `RefMut` before matching or notifying.
                let ord = ns.borrow_mut().unmount_ordinary(id);
                match ord {
                    Ok(old_entry) => {
                        ns_undo.restored_ordinary.push((old_entry, saved_att));
                        self.notify_ns_changed(ns_id);
                    }
                    Err(Errno::EBUSY) => {
                        deferred_busy_elsewhere.push((Rc::clone(ns), id));
                    }
                    Err(e) => {
                        first_err = Some(e);
                        break;
                    }
                }
            }
            undos.push(ns_undo);
            if first_err.is_some() {
                break;
            }
        }

        // H14: Synchronous zero-await commit check for busy stale-elsewhere mounts AFTER every
        // namespace's replacement mount succeeded. Re-verify mount identity & zero children first
        // so any newly mounted descendant aborts cleanly into full rollback before detaching anything.
        if first_err.is_none() && !deferred_busy_elsewhere.is_empty() {
            for (ns, id) in &deferred_busy_elsewhere {
                let guard = ns.borrow();
                let root_id = guard.root_mount_id();
                if let Some(e) = guard.entry(*id)
                    && e.source == source_label
                    && e.slot.backing.fs.id() != &target_fs_id
                    && (*id == root_id || !guard.direct_children_of(*id).is_empty())
                {
                    first_err = Some(Errno::EBUSY);
                    break;
                }
            }
            if first_err.is_none() {
                for (ns, id) in deferred_busy_elsewhere {
                    let (ns_id, still_stale) = {
                        let guard = ns.borrow();
                        let stale = guard.entry(id).is_some_and(|e| {
                            e.source == source_label && e.slot.backing.fs.id() != &target_fs_id
                        });
                        (guard.id(), stale)
                    };
                    if !still_stale {
                        continue;
                    }
                    let ord = ns.borrow_mut().unmount_ordinary(id);
                    let detached_ok = match ord {
                        Ok(_) => true,
                        Err(Errno::EBUSY) => ns.borrow_mut().detach_subtree(id).is_ok(),
                        Err(_) => false,
                    };
                    if detached_ok {
                        self.notify_ns_changed(ns_id);
                    }
                }
            }
        }

        // H21 / H14: Fail the operation if ANY visited namespace failed, restoring saved prior mounts
        // and removing newly installed replacement mounts only after re-checking identity & children.
        if let Some(err) = first_err {
            for undo in undos.into_iter().rev() {
                let ns_id = undo.ns.borrow().id();
                let mut changed = false;
                if let Some(new_id) = undo.installed_id {
                    let same_mount = undo
                        .ns
                        .borrow()
                        .entry(new_id)
                        .is_some_and(|e| e.slot.backing.fs.id() == &target_fs_id);
                    if same_mount {
                        let ord = undo.ns.borrow_mut().unmount_ordinary(new_id);
                        match ord {
                            Ok(_) => changed = true,
                            Err(Errno::EBUSY) => {
                                let no_children =
                                    undo.ns.borrow().direct_children_of(new_id).is_empty();
                                if no_children
                                    && undo.ns.borrow_mut().detach_subtree(new_id).is_ok()
                                {
                                    changed = true;
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
                if let Some((mid, old_flags)) = undo.prev_flags {
                    let guard = undo.ns.borrow();
                    if let Some(entry) = guard.entry(mid)
                        && (fstype != FsType::Cloud || entry.slot.backing.fs.id() == &target_fs_id)
                    {
                        entry.slot.set_flags(old_flags);
                        changed = true;
                    }
                }
                for (mut old_entry, saved_att) in undo.restored_ordinary.into_iter().rev() {
                    old_entry.slot.detached.set(false);
                    old_entry.parent = saved_att;
                    let _ = undo.ns.borrow_mut().try_attach(old_entry);
                    changed = true;
                }
                if changed {
                    self.notify_ns_changed(ns_id);
                }
            }
            return Err(Error::from(err));
        }

        if fstype == FsType::Cloud {
            let prefix = format!("{}@", req.sysroot_id);
            let active_key = format!("{}@{}", req.sysroot_id, req.claim_generation);
            let mut rt = self.vfs_rt.borrow_mut();
            rt.extra_cloud_mounts.retain(|k, drv| {
                if !k.starts_with(&prefix) || k == &active_key {
                    return true;
                }
                let stale_fs_id = drv.id();
                nss.iter().any(|ns| {
                    ns.borrow()
                        .mounts()
                        .values()
                        .any(|m| m.slot.backing.fs.id() == stale_fs_id)
                })
            });
        }
        Ok(CloudAttachSysrootResp {
            sysroot_id: req.sysroot_id,
            mountpoint: target,
            backing: req.backing,
            read_only: mounted_ro,
        })
    }

    /// Kernel `/dev/cloud-ctl` ioctl handler for `sysrootctl` (and future `iamctl`).
    pub(crate) async fn cloud_ctl_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> std::result::Result<Value, Error> {
        let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
        if file.access() == vfs::Access::Path {
            return Err(Error::from(Errno::EBADF));
        }
        let meta = vfs.fstat(pid, raw_fd).await?;
        if (meta.mode & abi::S_IFMT) != abi::S_IFCHR || meta.rdev.as_deref() != Some("cloud-ctl") {
            return Err(Error::from(Errno::ENOTTY));
        }
        if request == abi::sysroot::CLOUD_ATTACH_IOCTL {
            let req: abi::sysroot::CloudAttachSysrootReq =
                serde_json::from_value(arg).map_err(|_| Error::from(Errno::EINVAL))?;
            let resp = self.attach_cloud_sysroot_internal(Some(pid), req).await?;
            return serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO));
        }
        if request != abi::sysroot::CLOUD_CTL_IOCTL {
            return Err(Error::from(Errno::ENOTTY));
        }
        let reply = execute_cloud_ctl_request(
            &self.state,
            pid,
            arg,
            |inst_id, token, method, path, body| async move {
                cloud_api(&inst_id, &token, &method, &path, body).await
            },
        )
        .await?;
        serde_json::to_value(reply).map_err(|_| Errno::EIO.into())
    }

    /// Stage 1 Phase 4 (#135) Amutable helper: mount verified RO `/.extra` into `/sysroot/.extra`,
    /// capture immutable base `os-release`, base `/etc/os-trust/publisher-pins.json`, base
    /// `/etc/os/homed-keys/*.json`, and base `OverlayLayer`s (`"/etc"`, `"/opt"`), dual-verify
    /// early `confext`s under `ExtensionScope::Initrd`, and mount `/sysroot/etc` `OverlayFs`
    /// (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper strictly when `volatile_mode`)
    /// **BEFORE** `crypttab` unlock or `/etc/fstab` evaluation!
    #[allow(clippy::too_many_arguments)]
    async fn mount_amutable_sysroot_etc_and_extra_for_attempt(
        &self,
        vfs: &Vfs,
        root_fs: Rc<dyn Filesystem>,
        root_handle: abi::fs::Handle,
        extra_fs: &Rc<MemFs>,
        locked_policy: &abi::boot::LockedBootPolicy,
        boot_trust: Option<image::Trust>,
        esp_publisher_pins: &[image::PublisherPin],
        esp_publisher_pins_state: crate::ext_bridge::EspPinBootState,
        esp_homed_keys: &[(abi::boot::ExtraSidecarEntry, Vec<u8>)],
        attempt: &mut Stage1BootAttempt,
    ) -> Result<(), Error> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 1. Carry verified RO `/.extra` into Stage 1 `/.extra` AND `/sysroot/.extra` (fail closed
        //    if pinned sidecars exist and `/sysroot/.extra` is absent or not a real directory, `L5`).
        //    Mounting `extra_fs` at Stage 1 `/.extra` ensures packaged `/init` (`early_init`'s
        //    `MS_BIND /.extra -> /sysroot/.extra`) never bind-mounts `stage1_root` into
        //    `/sysroot/.extra` (which would pin `stage1_fs_weak` forever after `switch_root`).
        if vfs
            .statat(INIT, StartAnchor::Root, "/.extra", false)
            .await
            .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            let stage1_extra_already = {
                let ns_ref = sys_ns.borrow();
                let root_id = ns_ref.root_mount_id();
                ns_ref.mounts().values().any(|m| {
                    m.slot.backing.fs.id().0 == "tmpfs:extra"
                        && m.parent.as_ref().is_some_and(|p| {
                            p.parent_pin.id() == root_id && p.mp_name.as_deref() == Some(".extra")
                        })
                })
            };
            if !stage1_extra_already {
                let stage1_extra_id =
                    crate::linux_boot::mount_extra_ro_tmpfs(vfs, Rc::clone(extra_fs), "/.extra")
                        .await
                        .map_err(|e| Error::because(e, "mount /.extra"))?;
                attempt.record_mount(stage1_extra_id);
            }
        }
        match vfs
            .statat(INIT, StartAnchor::Root, "/sysroot/.extra", false)
            .await
        {
            Ok(st) if st.kind() == S_IFDIR => {
                let extra_id = crate::linux_boot::mount_extra_ro_tmpfs(
                    vfs,
                    Rc::clone(extra_fs),
                    "/sysroot/.extra",
                )
                .await
                .map_err(|e| Error::because(e, "mount /sysroot/.extra"))?;
                attempt.record_mount(extra_id);
            }
            Ok(_) => {
                if !locked_policy.extra_sidecars.is_empty() {
                    return Err(Error::because(
                        Errno::ENOTDIR,
                        "/sysroot/.extra is not a directory while pinned ESP sidecars exist",
                    ));
                }
            }
            Err(Errno::ENOENT) => {
                if !locked_policy.extra_sidecars.is_empty() {
                    return Err(Error::because(
                        Errno::ENOENT,
                        "/sysroot/.extra missing while pinned ESP sidecars exist",
                    ));
                }
            }
            Err(e) => return Err(Error::because(e, "stat /sysroot/.extra")),
        }

        // 2. Capture immutable base `os-release`, publisher pins, and `/etc/os/homed-keys` directly
        //    from the underlying `root_fs` BEFORE mounting any overlay on `/sysroot/etc` (`H5`)!
        //    NEVER swallow non-`ENOENT` I/O, symlink, or parse errors (protects key revocations!).
        let host_os_release =
            crate::ext_bridge::read_immutable_os_release_opt_at(&*root_fs, &root_handle).await?;
        if host_os_release.is_none()
            && (!locked_policy.confext_selectors.is_empty()
                || !locked_policy.sysext_selectors.is_empty()
                || !locked_policy.extra_sidecars.is_empty())
        {
            return Err(Error::because(
                Errno::ENOENT,
                "immutable host /etc/os-release missing; cannot verify early confexts or mandatory selectors",
            ));
        }
        let base_etc_layer = crate::ext_bridge::lookup_base_dir_layer_at(
            Rc::clone(&root_fs),
            &root_handle,
            "etc",
        )
        .await
        .map_err(|e| Error::because(e, "lookup base /etc layer"))?;
        let base_opt_layer = crate::ext_bridge::lookup_base_dir_layer_at(
            Rc::clone(&root_fs),
            &root_handle,
            "opt",
        )
        .await
        .map_err(|e| Error::because(e, "lookup base /opt layer"))?;
        let base_publisher_pins = match &base_etc_layer {
            Some(etc_layer) => crate::ext_bridge::read_base_publisher_pins(
                &*etc_layer.fs,
                &etc_layer.root,
            )
            .await
            .map_err(|e| Error::because(e, "read /etc/os-trust/publisher-pins.json"))?,
            None => Vec::new(),
        };
        let etc_homed_keys = match &base_etc_layer {
            Some(etc_layer) => crate::homed_bridge::read_base_etc_homed_signers(
                &*etc_layer.fs,
                &etc_layer.root,
            )
            .await
            .map_err(|e| Error::because(e, "read /etc/os/homed-keys"))?,
            None => Vec::new(),
        };
        let effective_trust = boot_trust.or_else(crate::current_boot_trust);
        {
            let homed_state = Rc::clone(&self.vfs_rt.borrow().homed_state);
            if let Err(e) = homed_state.borrow_mut().load_pinned_signers(
                effective_trust.as_ref(),
                &etc_homed_keys,
                esp_homed_keys,
            ) {
                return Err(Error::because(e.errno(), e.to_string()));
            }
        }

        // 3. Dual-verify early `confext`s from `extra_fs` (`/.extra/confext/`) with `Initrd` scope.
        let mut combined_pins = base_publisher_pins.clone();
        combined_pins.extend(esp_publisher_pins.iter().cloned());
        let trust_ref = effective_trust
            .clone()
            .unwrap_or_else(crate::ext_bridge::empty_v4_trust);
        let early_confexts = if let Some(ref os_rel) = host_os_release {
            let (verified, _rejected) = crate::ext_bridge::verify_early_extra_confexts(
                extra_fs,
                os_rel,
                &trust_ref,
                &combined_pins,
                &locked_policy.confext_selectors,
                now_secs(),
            )
            .await?;
            verified
        } else {
            Vec::new()
        };

        // 4. Configure `ExtManagerState` and mount `/sysroot/etc` `OverlayFs`.
        let volatile = locked_policy.volatile_mode;
        vfs.set_volatile_overlay_allowed(volatile);
        let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
        {
            let mut ext = ext_state.borrow_mut();
            ext.configure_boot(
                host_os_release,
                volatile,
                locked_policy.sysext_selectors.clone(),
                locked_policy.confext_selectors.clone(),
                effective_trust,
                base_publisher_pins,
            );
            ext.set_esp_publisher_pins_state(esp_publisher_pins_state);
            if let Some(ref etc_l) = base_etc_layer {
                ext.set_base_layer("/etc", etc_l.clone());
            }
            if let Some(ref opt_l) = base_opt_layer {
                ext.set_base_layer("/opt", opt_l.clone());
            }
        }

        if let Some(base_etc) = base_etc_layer {
            let mut ext_lowers: Vec<vfs::overlayfs::OverlayLayer> = Vec::new();
            for layer in &early_confexts {
                if let Ok(e) = layer.fs.lookup(&root_cred, &layer.fs.root(), "etc").await
                    && e.metadata.file_type == abi::fs::FileType::Dir
                {
                    ext_lowers.push(vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&layer.fs),
                        root: e.handle,
                        label: format!("confext:{}", layer.info.name),
                    });
                }
            }
            if !ext_lowers.is_empty() {
                crate::ext_bridge::audit_composed_extension_symlinks(
                    abi::ext_ctl::ExtensionClass::Confext,
                    &[("/etc", &ext_lowers, Some(&base_etc))],
                )
                .await?;
            }
            let mut lowers = ext_lowers;
            lowers.push(base_etc);
            let volatile_upper = if volatile {
                let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                    "etc",
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                )
                .await
                .map_err(|e| Error::because(e, "volatile /etc upper"))?;
                ext_state
                    .borrow_mut()
                    .volatile_uppers
                    .insert("/etc".to_string(), u.clone());
                Some(u)
            } else {
                None
            };
            let (ov_backing, ov_flags, ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/etc", lowers, volatile_upper)
                    .map_err(|e| Error::because(e, "build /sysroot/etc overlay"))?;
            let etc_mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    ov_flags,
                    ov_locked,
                    None,
                )
                .await
                .map_err(|e| Error::because(e, "mount /sysroot/etc overlay"))?;
            attempt.record_mount(etc_mnt_id);
            let mut ext = ext_state.borrow_mut();
            ext.record_overlay_mount("/etc", etc_mnt_id, ov_backing);
            ext.confext_merged = !early_confexts.is_empty();
            ext.active_confext = early_confexts;
        }

        if volatile && let Some(base_opt) = base_opt_layer {
            let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                "opt",
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await
            .map_err(|e| Error::because(e, "volatile /opt upper"))?;
            ext_state
                .borrow_mut()
                .volatile_uppers
                .insert("/opt".to_string(), u.clone());
            let (opt_backing, opt_flags, opt_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/opt", vec![base_opt], Some(u))
                    .map_err(|e| Error::because(e, "build volatile /sysroot/opt"))?;
            if let Ok(opt_id) = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&opt_backing),
                    None,
                    "overlay",
                    "/sysroot/opt",
                    opt_flags,
                    opt_locked,
                    None,
                )
                .await
            {
                attempt.record_mount(opt_id);
                ext_state
                    .borrow_mut()
                    .record_overlay_mount("/opt", opt_id, opt_backing);
                let _ = ensure_dir_vfs(vfs, "/sysroot/opt/private", 0o755).await;
            }
        }
        Ok(())
    }

    async fn mount_ephemeral_tmpfs_on_sysroot(
        &self,
        vfs: &Vfs,
        label: &str,
        target: &str,
        mode: u16,
        seed_var_dirs: bool,
        attempt: &mut Stage1BootAttempt,
    ) -> vfs::Result<()> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mem = Rc::new(MemFs::new(
            FsId(format!("tmpfs:{label}")),
            0,
            0,
            0,
            mode,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let root_h = mem.root();
        let _ = mem
            .setattr(
                &root_cred,
                &root_h,
                &SetAttr {
                    mode: Some(mode),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
        if seed_var_dirs {
            for parts in [
                &["lib"][..],
                &["lib", "extensions"][..],
                &["lib", "confexts"][..],
                &["lib", "os"][..],
                &["lib", "os", "services"][..],
                &["log"][..],
                &["tmp"][..],
                &["cache"][..],
                &["run"][..],
            ] {
                let mut cur = root_h.clone();
                for seg in parts {
                    match mem.lookup(&root_cred, &cur, seg).await {
                        Ok(e) => cur = e.handle,
                        Err(Errno::ENOENT) => {
                            let m = if *seg == "tmp" { 0o1777u16 } else { 0o755u16 };
                            let e = mem.mkdir(&root_cred, &cur, seg, m).await?;
                            cur = e.handle;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
        let id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                &format!("tmpfs:{label}"),
                target,
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        attempt.record_mount(id);
        Ok(())
    }

    /// Mount `/sysroot/var`, `/sysroot/home`, `/sysroot/root` and discover optional DPS `usr`
    /// volume for local roots (`CowFs`, `Snapshot`, `Ephemeral`). Explicit `/etc/fstab` &
    /// `/etc/crypttab` entries ALWAYS override DPS auto-discovery; duplicate DPS roles fail closed!
    #[allow(clippy::too_many_arguments)]
    async fn mount_amutable_local_state_and_dps(
        &self,
        vfs: &Vfs,
        js_store: &Rc<JsCowfsStore>,
        root_cowfs: Option<&Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
        is_snapshot: bool,
        root_source: &str,
        root_uuid: &str,
        writer_mode: BootWriterMode,
        volatile_mode: bool,
        allow_ddi_usr: bool,
        attempt: &mut Stage1BootAttempt,
    ) -> Result<Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>, Error> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);

        let overridden_roles =
            crate::linux_boot::collect_fstab_and_crypttab_overridden_roles(vfs, "/sysroot").await;

        let mut dps_usr_fs: Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>> = None;
        let dps = if !is_snapshot && root_cowfs.is_some() {
            match crate::cowfs_bridge::discover_dps_role_volumes(
                Rc::clone(js_store),
                Rc::clone(js_store),
                Some(root_uuid),
                &overridden_roles,
                Rc::clone(&clock),
            )
            .await
            {
                Ok(d) => d,
                Err(crate::cowfs_bridge::DpsDiscoveryError::DuplicateRole { role, volumes }) => {
                    return Err(Error::because(
                        Errno::EINVAL,
                        format!(
                            "ambiguous duplicate DPS volume role '{role}' across volumes [{}]",
                            volumes.join(", ")
                        ),
                    ));
                }
                Err(crate::cowfs_bridge::DpsDiscoveryError::Errno(e)) => {
                    return Err(Error::because(e, format!("DPS role discovery failed: {e:?}")));
                }
            }
        } else {
            crate::cowfs_bridge::DpsDiscoveryResult::default()
        };

        if !allow_ddi_usr
            && !overridden_roles.contains("usr")
            && let Some(ref usr_vol) = dps.usr
        {
            let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                .with_arena(ArenaConfig::fixed_32mib());
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(js_store),
                    Rc::clone(js_store),
                    VolumeId(usr_vol.clone()),
                    cowfs::CowFsOpenMode::ReadOnly,
                    cfg,
                )
                .await
                .map_err(|e| Error::because(e, format!("open DPS usr volume {usr_vol}: {e:?}")))?,
            );
            attempt.dps.push(Rc::clone(&fs));
            dps_usr_fs = Some(fs);
        }

        if volatile_mode || root_cowfs.is_none() {
            if !overridden_roles.contains("var")
                && vfs
                    .statat(INIT, StartAnchor::Root, "/sysroot/var", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_on_sysroot(
                    vfs,
                    "volatile-var",
                    "/sysroot/var",
                    0o755,
                    true,
                    attempt,
                )
                .await
                .map_err(|e| Error::because(e, "mount volatile /sysroot/var"))?;
            }
            if !overridden_roles.contains("home")
                && vfs
                    .statat(INIT, StartAnchor::Root, "/sysroot/home", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_on_sysroot(
                    vfs,
                    "volatile-home",
                    "/sysroot/home",
                    0o755,
                    false,
                    attempt,
                )
                .await
                .map_err(|e| Error::because(e, "mount volatile /sysroot/home"))?;
            }
            if vfs
                .statat(INIT, StartAnchor::Root, "/sysroot/root", false)
                .await
                .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_on_sysroot(
                    vfs,
                    "volatile-root",
                    "/sysroot/root",
                    0o700,
                    false,
                    attempt,
                )
                .await
                .map_err(|e| Error::because(e, "mount volatile /sysroot/root"))?;
            }
            return Ok(dps_usr_fs);
        }

        let cowfs = root_cowfs.expect("checked Some above");
        if is_snapshot {
            if cowfs.has_subvol("@home")
                && vfs
                    .statat(INIT, StartAnchor::Root, "/sysroot/home", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                let home_view = cowfs
                    .open_subvol_view("@home")
                    .map_err(|e| Error::because(e, "open snapshot @home"))?;
                let home_backing = Rc::new(
                    MountBacking::new(home_view, FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(Rc::new(
                            crate::boot_stage::cowfs_volume_device_for_subvol(
                                Rc::clone(cowfs),
                                "@home",
                            ),
                        )),
                );
                let id = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        home_backing,
                        None,
                        &format!("{root_source}:@home"),
                        "/sysroot/home",
                        MountFlags {
                            rdonly: true,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(|e| Error::because(e, "mount snapshot @home"))?;
                attempt.record_mount(id);
            }
            return Ok(dps_usr_fs);
        }

        // `/sysroot/var` (fstab > DPS role=var > @var subvol, RW nosuid,nodev)
        if !overridden_roles.contains("var")
            && vfs
                .statat(INIT, StartAnchor::Root, "/sysroot/var", false)
                .await
                .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            if let Some(ref var_vol) = dps.var {
                let (cfg, binder) = bind_dirty_flush_timer::<JsCowfsStore, JsCowfsStore>(
                    CowFsConfig::local_browser(Rc::clone(&clock))
                        .with_arena(ArenaConfig::fixed_32mib()),
                );
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(js_store),
                        Rc::clone(js_store),
                        VolumeId(var_vol.clone()),
                        cowfs::CowFsOpenMode::ReadWrite(writer_mode.to_cowtree_mode()),
                        cfg,
                    )
                    .await
                    .map_err(|e| {
                        Error::because(e, format!("open DPS var volume {var_vol}: {e:?}"))
                    })?,
                );
                attempt.dps_dirty.push(binder.attach(&fs));
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                            &fs,
                        )))),
                );
                let id = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("cowfs:{var_vol}"),
                        "/sysroot/var",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(|e| Error::because(e, "mount DPS /sysroot/var"))?;
                attempt.record_mount(id);
                attempt.dps.push(fs);
            } else if cowfs.has_subvol("@var") {
                let view = cowfs
                    .open_subvol_view("@var")
                    .map_err(|e| Error::because(e, "open @var subvol"))?;
                let backing = Rc::new(
                    MountBacking::new(view, FsType::Cowfs).with_volume_device(Rc::new(
                        crate::boot_stage::cowfs_volume_device_for_subvol(Rc::clone(cowfs), "@var"),
                    )),
                );
                let id = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("{root_source}:@var"),
                        "/sysroot/var",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(|e| Error::because(e, "mount @var /sysroot/var"))?;
                attempt.record_mount(id);
            }
        }

        // `/sysroot/home` (fstab > DPS role=home > @home subvol, RW nosuid,nodev)
        if !overridden_roles.contains("home")
            && vfs
                .statat(INIT, StartAnchor::Root, "/sysroot/home", false)
                .await
                .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            if let Some(ref home_vol) = dps.home {
                let (cfg, binder) = bind_dirty_flush_timer::<JsCowfsStore, JsCowfsStore>(
                    CowFsConfig::local_browser(Rc::clone(&clock))
                        .with_arena(ArenaConfig::fixed_32mib()),
                );
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(js_store),
                        Rc::clone(js_store),
                        VolumeId(home_vol.clone()),
                        cowfs::CowFsOpenMode::ReadWrite(writer_mode.to_cowtree_mode()),
                        cfg,
                    )
                    .await
                    .map_err(|e| {
                        Error::because(e, format!("open DPS home volume {home_vol}: {e:?}"))
                    })?,
                );
                attempt.dps_dirty.push(binder.attach(&fs));
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                            &fs,
                        )))),
                );
                let id = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("cowfs:{home_vol}"),
                        "/sysroot/home",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(|e| Error::because(e, "mount DPS /sysroot/home"))?;
                attempt.record_mount(id);
                attempt.dps.push(fs);
            } else if cowfs.has_subvol("@home") {
                let view = cowfs
                    .open_subvol_view("@home")
                    .map_err(|e| Error::because(e, "open @home subvol"))?;
                let backing = Rc::new(
                    MountBacking::new(view, FsType::Cowfs).with_volume_device(Rc::new(
                        crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(cowfs),
                            "@home",
                        ),
                    )),
                );
                let id = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("{root_source}:@home"),
                        "/sysroot/home",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(|e| Error::because(e, "mount @home /sysroot/home"))?;
                attempt.record_mount(id);
            }
        }

        // `/sysroot/root` (`@root` subvol RW nosuid,nodev so root bootstrap config persists)
        if cowfs.has_subvol("@root")
            && vfs
                .statat(INIT, StartAnchor::Root, "/sysroot/root", false)
                .await
                .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            let view = cowfs
                .open_subvol_view("@root")
                .map_err(|e| Error::because(e, "open @root subvol"))?;
            let backing = Rc::new(
                MountBacking::new(view, FsType::Cowfs).with_volume_device(Rc::new(
                    crate::boot_stage::cowfs_volume_device_for_subvol(Rc::clone(cowfs), "@root"),
                )),
            );
            let id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("{root_source}:@root"),
                    "/sysroot/root",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await
                .map_err(|e| Error::because(e, "mount @root /sysroot/root"))?;
            attempt.record_mount(id);
        }

        Ok(dps_usr_fs)
    }

    /// Register `/usr` base `OverlayLayer` in `ExtManagerState` and mount `/sysroot/usr` strictly
    /// RO (`MS_RDONLY | MS_NODEV`) or with an ephemeral volatile `tmpfs` upper strictly when
    /// `volatile_mode == true`.
    #[allow(clippy::too_many_arguments)]
    async fn mount_stage2_usr_with_ext_base(
        &self,
        vfs: &Vfs,
        usr_fs: Rc<dyn Filesystem>,
        usr_subroot: Option<(abi::fs::Handle, String)>,
        source_label: &str,
        fstype: FsType,
        volatile_mode: bool,
        attempt: &mut Stage1BootAttempt,
    ) -> vfs::Result<()> {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let base_root = usr_subroot
            .as_ref()
            .map(|(h, _)| h.clone())
            .unwrap_or_else(|| usr_fs.root());
        let base_layer = vfs::overlayfs::OverlayLayer {
            fs: Rc::clone(&usr_fs),
            root: base_root,
            label: format!("base:{source_label}"),
        };
        let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
        ext_state
            .borrow_mut()
            .set_base_layer("/usr", base_layer.clone());

        if volatile_mode {
            let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                "usr",
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await?;
            ext_state
                .borrow_mut()
                .volatile_uppers
                .insert("/usr".to_string(), u.clone());
            let (ov_backing, ov_flags, ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/usr", vec![base_layer], Some(u))?;
            let id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/sysroot/usr",
                    ov_flags,
                    ov_locked,
                    None,
                )
                .await?;
            attempt.record_mount(id);
            ext_state
                .borrow_mut()
                .record_overlay_mount("/usr", id, ov_backing);
        } else {
            let usr_backing =
                Rc::new(MountBacking::new(usr_fs, fstype).with_ceilings(true, false));
            let id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    usr_backing,
                    usr_subroot,
                    source_label,
                    "/sysroot/usr",
                    MountFlags {
                        rdonly: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                    None,
                )
                .await?;
            attempt.record_mount(id);
        }
        Ok(())
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Return the current standalone boot status (`BootStage`, `BootProfile`, `MountedRootInfo`,
    /// `RecoveryState`, `banners`, `root_fstype`, local `account`). ZERO network RPCs.
    pub fn boot_status(&self) -> String {
        self.boot_status_json().to_string()
    }

    /// Inspect live Linux `/boot` BLS loader/entries, `/proc/cmdline`, `/etc/fstab`, and
    /// `/etc/crypttab` state for Stage 0 boot menu and Settings. ZERO network RPCs.
    pub async fn boot_menu_inspect(&self) -> String {
        let (vfs, dm_reg) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), rt.dm_reg.clone())
        };
        let snap = crate::linux_boot::inspect_boot_menu(&vfs, &dm_reg).await;
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }

    /// Stage 0 pre-root inspection of the independent local `/boot` ESP (`os-esp-boot-v1`).
    /// Reads `/loader/loader.conf`, `/loader/entries/*.conf`, and `/loader/oneshot` WITHOUT
    /// mounting any root `/` volume, and releases the ESP lock immediately after reading so
    /// Stage 1 (`boot_cowfs_root`) can mount it cleanly.
    pub async fn stage0_inspect(
        &self,
        store: JsValue,
        boot_profile_json: Option<String>,
        opts_json: Option<String>,
    ) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let profile: BootProfile = match boot_profile_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ => BootProfile::default(),
        };
        profile.validate().map_err(|e| fail(Error::from(e)))?;
        let security =
            ParsedKernelBootSecurity::from_opts_json(opts_json.as_deref()).map_err(fail)?;
        if security.trust.is_some() {
            security
                .verify_before_esp()
                .map_err(|e| fail(Error::from(e)))?;
        }
        let default_local_uuid = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };
        let version = abi::boot::boot_version_for_generation(profile.generation.as_deref())
            .map_err(|e| fail(Error::because(Errno::EINVAL, e)))?;
        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);

        let opened = crate::linux_boot::open_or_create_esp_with_seed(
            Rc::clone(&js_store),
            Rc::clone(&js_store),
            default_local_uuid,
            &version,
            CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
            security.esp_seed_artifacts(),
        )
        .await
        .map_err(|e| fail(Error::from(e)))?;

        let state = crate::linux_boot::read_esp_boot_state(&opened.fs, None, false).await;
        {
            let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
            crate::boot_ctl::hydrate_boot_ctl_from_esp(
                &*opened.fs,
                &mut boot_ctl,
                security
                    .trust
                    .as_ref()
                    .map(|t| (t, security.trust_raw.as_deref())),
                now_secs(),
            )
            .await;
            self.vfs_rt.borrow_mut().boot_ctl = boot_ctl;
        }
        opened
            .fs
            .close_clean()
            .await
            .map_err(crate::vfs_engine::map_errno)?;
        let state = state.map_err(fail)?;

        let should_show_menu = match state.loader.timeout {
            abi::boot::LoaderTimeout::MenuForce => true,
            abi::boot::LoaderTimeout::Seconds(s) if s > 0 => true,
            _ => false,
        };
        let (boot_attempts, security_floor, auto_fallback) = {
            let rt = self.vfs_rt.borrow();
            crate::boot_ctl::stage0_boot_ctl_json_fields(
                &rt.boot_ctl,
                &state.selected,
                &state.entries,
                security.binding.as_ref().and_then(|b| b.release_seq),
            )
        };
        Ok(json!({
            "source": state.source,
            "esp_volume": state.esp_volume,
            "esp_read_only": state.esp_read_only,
            "loader": state.loader,
            "entries": state.entries,
            "oneshot": state.oneshot,
            "oneshot_used": state.oneshot_used,
            "selected": state.selected,
            "should_show_menu": should_show_menu,
            "boot_attempts": boot_attempts,
            "security_floor": security_floor,
            "auto_fallback": auto_fallback,
        })
        .to_string())
    }

    /// Stage 0 explicit read-only inspection of a remote Cloud `/boot` ESP volume (`#134` Phase 3).
    ///
    /// Never called automatically offline (0 network RPCs until explicitly triggered after sign-in).
    /// Supports both Wave E ZK-encrypted private/org ESPs (`expected_public_root = None`) and
    /// pinned-root `official_public` ESPs (`expected_public_root = Some(96-hex SHA-384)`).
    /// Emits source-qualified `cloud:<tenant>/<volume_id>/<entry_id>` entries and lex-ordered
    /// per-entry `.extra.d/` sidecar SHA-384 manifests, closing the remote handle cleanly before returning.
    pub async fn stage0_inspect_cloud_esp(
        &self,
        tenant: String,
        volume_id: String,
        expected_public_root: Option<String>,
    ) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let tenant = tenant.trim().to_string();
        let volume_id = volume_id.trim().to_string();
        let (mounted, generation) = self
            .open_cloud_esp_ro(&tenant, &volume_id, expected_public_root.as_deref())
            .await
            .map_err(fail)?;
        let source = abi::boot::BlsEntrySource::Cloud {
            tenant: tenant.clone(),
            volume_id: volume_id.clone(),
        };
        let inspect_res: Result<
            (
                crate::linux_boot::EspBootState,
                BTreeMap<String, Vec<abi::boot::ExtraSidecarEntry>>,
            ),
            Error,
        > = async {
            let state = crate::linux_boot::read_esp_boot_state_for_source(
                &*mounted.backing.fs,
                source.clone(),
                &volume_id,
                true,
                None,
                false,
            )
            .await?;
            let mut extra_sidecars = BTreeMap::new();
            for entry in &state.entries {
                let qid = entry
                    .effective_qualified_id()
                    .map_err(|e| Error::because(Errno::EINVAL, e))?;
                let sidecars = crate::linux_boot::discover_esp_entry_sidecars_fs(
                    &*mounted.backing.fs,
                    &entry.id,
                )
                .await
                .map_err(|errno| {
                    Error::because(
                        errno,
                        format!("invalid sidecar directory for {qid} ({errno:?})"),
                    )
                })?;
                if !sidecars.is_empty() {
                    extra_sidecars.insert(qid, sidecars);
                }
            }
            Ok((state, extra_sidecars))
        }
        .await;
        drop(mounted);
        let cowfs_ctx = self.vfs_rt.borrow().cowfs_ctx.clone();
        let close_res = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
        if self.state.borrow().cloud_session_gen != generation {
            return Err(fail(Error::because(
                Errno::ESTALE,
                "Cloud session changed while inspecting Cloud /boot ESP.",
            )));
        }
        let (state, extra_sidecars) = inspect_res.map_err(fail)?;
        close_res.map_err(|e| fail(Error::from(e)))?;
        Ok(json!({
            "ok": true,
            "source": state.source,
            "esp_volume": state.esp_volume,
            "esp_read_only": true,
            "loader": state.loader,
            "entries": state.entries,
            "oneshot": Value::Null,
            "oneshot_used": false,
            "selected": state.selected,
            "extra_sidecars": extra_sidecars,
        })
        .to_string())
    }

    /// Stage 0 helper: durably update `default <entry_id>` inside the independent `/boot` ESP.
    pub async fn esp_set_default(
        &self,
        store: JsValue,
        entry_id: String,
    ) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let esp = self.vfs_rt.borrow().esp_cowfs.clone();
        if self.vfs_rt.borrow().esp_mount_read_only {
            return Err(fail(Errno::EROFS.into()));
        }
        if let Some(esp) = esp {
            crate::linux_boot::write_esp_default(&esp, &entry_id)
                .await
                .map_err(|e| fail(Error::from(e)))?;
            return Ok(json!({ "ok": true, "default": entry_id }).to_string());
        }
        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        let opened = crate::linux_boot::open_or_create_esp(
            Rc::clone(&js_store),
            Rc::clone(&js_store),
            None,
            "2.0.0-os",
            CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
        )
        .await
        .map_err(|e| fail(Error::from(e)))?;
        if opened.read_only {
            opened
                .fs
                .close_clean()
                .await
                .map_err(crate::vfs_engine::map_errno)?;
            return Err(fail(Error::because(
                Errno::EROFS,
                "ESP is mounted read-only (another tab holds the writer lock)",
            )));
        }
        let res = crate::linux_boot::write_esp_default(&opened.fs, &entry_id).await;
        opened
            .fs
            .close_clean()
            .await
            .map_err(crate::vfs_engine::map_errno)?;
        res.map_err(|e| fail(Error::from(e)))?;
        Ok(json!({ "ok": true, "default": entry_id }).to_string())
    }

    /// Stage 0 helper: durably save a BLS entry (e.g., an online Cloud Boot Preset) into the
    /// independent local `/boot` ESP, optionally setting it as the default boot entry.
    pub async fn esp_save_entry(
        &self,
        store: JsValue,
        entry_json: String,
        set_default: bool,
    ) -> Result<String, JsValue> {
        let entry: abi::boot::BlsEntry = serde_json::from_str(&entry_json)
            .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?;
        let _guard = self.esp_lock.lock().await;
        let esp = self.vfs_rt.borrow().esp_cowfs.clone();
        if self.vfs_rt.borrow().esp_mount_read_only {
            return Err(fail(Errno::EROFS.into()));
        }
        if let Some(esp) = esp {
            crate::linux_boot::save_esp_entry(&esp, &entry, set_default)
                .await
                .map_err(|e| fail(Error::from(e)))?;
            return Ok(json!({ "ok": true, "id": entry.id, "default": set_default }).to_string());
        }
        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        let opened = crate::linux_boot::open_or_create_esp(
            Rc::clone(&js_store),
            Rc::clone(&js_store),
            None,
            "2.0.0-os",
            CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
        )
        .await
        .map_err(|e| fail(Error::from(e)))?;
        if opened.read_only {
            opened
                .fs
                .close_clean()
                .await
                .map_err(crate::vfs_engine::map_errno)?;
            return Err(fail(Error::because(
                Errno::EROFS,
                "ESP is mounted read-only (another tab holds the writer lock)",
            )));
        }
        let res = crate::linux_boot::save_esp_entry(&opened.fs, &entry, set_default).await;
        opened
            .fs
            .close_clean()
            .await
            .map_err(crate::vfs_engine::map_errno)?;
        res.map_err(|e| fail(Error::from(e)))?;
        Ok(json!({ "ok": true, "id": entry.id, "default": set_default }).to_string())
    }

    /// Phase 4 (#135) greenfield recovery RPC (`B9` + `H9`): delete the unmounted legacy mutable
    /// `/etc` local root volume matching `recovery.volume_uuid` and reset `boot_profile`
    /// (`volume_uuid: None`, `default_user: "root"`) for clean `"amutable-v1"` re-provisioning.
    /// Strictly requires `BootStage::Stage1Recovery`, `AmutableLegacyEtcResetRequired`, and exact
    /// `volume_uuid == recovery.volume_uuid` (rejecting arbitrary volume deletion!).
    pub async fn boot_reset_root_volume(
        &self,
        volume_uuid: String,
        store: Option<JsValue>,
    ) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let (target_uuid, js_store, generation_opt) = {
            let rt = self.vfs_rt.borrow();
            if rt.boot_stage != BootStage::Stage1Recovery {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "boot_reset_root_volume strictly requires Stage 1 Recovery",
                )));
            }
            let Some(rec) = rt.recovery.as_ref() else {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "boot_reset_root_volume requires active Stage 1 recovery state",
                )));
            };
            if !matches!(
                rec.reason,
                RecoveryReason::AmutableLegacyEtcResetRequired { .. }
            ) {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "boot_reset_root_volume is only permitted for AmutableLegacyEtcResetRequired recovery",
                )));
            }
            if rt.root_cowfs.is_some() {
                return Err(fail(Error::because(
                    Errno::EBUSY,
                    "root volume is currently mounted",
                )));
            }
            let Some(expected_vol) = rec.volume_uuid.as_deref() else {
                return Err(fail(Error::because(
                    Errno::EINVAL,
                    "recovery state has no target volume_uuid to reset",
                )));
            };
            let trimmed = volume_uuid.trim();
            let vol = if !trimmed.is_empty() {
                trimmed
            } else {
                expected_vol
            };
            if !abi::auth_v2::valid_id(vol) || vol == abi::boot::ESP_VOLUME_ID {
                return Err(fail(Error::because(
                    Errno::EINVAL,
                    format!("refusing to reset invalid or protected volume '{vol}'"),
                )));
            }
            if vol != expected_vol {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    format!(
                        "refusing to reset volume '{vol}': does not match recovery volume '{expected_vol}'"
                    ),
                )));
            }
            if rt.cowfs_ctx.borrow().active_volumes.contains_key(vol) {
                return Err(fail(Error::because(
                    Errno::EBUSY,
                    format!("volume '{vol}' is still active"),
                )));
            }
            let store_rc = match store.filter(|v| !v.is_null() && !v.is_undefined()) {
                Some(s) => Rc::new(JsCowfsStore { obj: s }),
                None => rt.cowfs_ctx.borrow().store.clone().ok_or_else(|| {
                    fail(Error::because(
                        Errno::ENODEV,
                        "local cowfs store unavailable; pass store handle or inspect Stage 0 first",
                    ))
                })?,
            };
            (
                vol.to_string(),
                store_rc,
                rt.boot_profile.generation.clone(),
            )
        };
        // R2-M12: Repair default ESP BLS entry BEFORE deleting the legacy root volume, propagating
        // ESP errors cleanly and rewriting ONLY exact `root=` option tokens targeting `target_uuid`.
        let esp_exists = match js_store
            .read_head(&VolumeId(abi::boot::ESP_VOLUME_ID.to_string()))
            .await
        {
            Ok(_) => true,
            Err(Errno::ENOENT) => false,
            Err(e) => return Err(fail(Error::from(e))),
        };
        if esp_exists {
            let version = abi::boot::boot_version_for_generation(generation_opt.as_deref())
                .map_err(|msg| fail(Error::because(Errno::EINVAL, msg)))?;
            let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
            let esp = crate::linux_boot::open_or_create_esp_with_seed(
                Rc::clone(&js_store),
                Rc::clone(&js_store),
                None,
                &version,
                CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
                crate::linux_boot::EspSeedArtifacts::default(),
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
            let repair_res: vfs::Result<()> = async {
                let esp_state = crate::linux_boot::read_esp_boot_state(&esp.fs, None, false)
                    .await
                    .map_err(|e| e.errno)?;
                if let Some(def) = esp_state
                    .entries
                    .iter()
                    .find(|e| e.id == abi::boot::BOOT_DEFAULT_ENTRY_ID)
                    && let Some(repaired_options) =
                        crate::cowfs_bridge::rewrite_bls_root_options_for_deleted_uuid(
                            &def.options,
                            &target_uuid,
                        )
                {
                    if esp.read_only {
                        return Err(Errno::EROFS);
                    }
                    let mut repaired = def.clone();
                    repaired.options = repaired_options;
                    crate::linux_boot::save_esp_entry(&esp.fs, &repaired, true).await?;
                }
                Ok(())
            }
            .await;
            let close_res = esp.fs.close_clean().await;
            repair_res.map_err(|e| fail(Error::from(e)))?;
            close_res.map_err(|e| fail(Error::from(e)))?;
        }
        match js_store.delete_volume(&VolumeId(target_uuid.clone())).await {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => return Err(fail(Error::from(e))),
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let writer_mode = match rt.boot_profile.root {
                RootSpec::CowFs { writer_mode, .. } => writer_mode,
                _ => BootWriterMode::ForkOnBusy,
            };
            rt.boot_profile.root = RootSpec::CowFs {
                volume_uuid: None,
                writer_mode,
            };
            rt.boot_profile.default_user = "root".to_string();
            rt.boot_profile.pending_provision = true;
            rt.boot_profile.recovery = false;
            rt.recovery = None;
            rt.stage1_failure = None;
            rt.stage1_failure_errno = None;
            rt.boot_stage = BootStage::Stage0Menu;
        }
        Ok(self.boot_status_json().to_string())
    }

    /// Boot the root selected by the BLS entry on the independent local ESP.
    pub async fn boot_cowfs_root(
        &self,
        store: JsValue,
        boot_profile_json: Option<String>,
        opts_json: Option<String>,
    ) -> Result<String, JsValue> {
        let _esp_guard = self.esp_lock.lock().await;
        let mut attempt = Stage1BootAttempt::default();
        let result = self
            .with_page_scope(
                false,
                Box::pin(self.boot_selected_root(store, boot_profile_json, opts_json, &mut attempt)),
            )
            .await;
        if let Err(e) = attempt.cleanup(self).await {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(failure) = &mut rt.stage1_failure {
                let detail = failure.detail.get_or_insert_with(String::new);
                detail.push_str(&format!(" (boot cleanup: {e:?})"));
            } else if let Some(recovery) = &mut rt.recovery {
                recovery
                    .message
                    .push_str(&format!(" (boot cleanup: {e:?})"));
            } else {
                return Err(fail(Error::from(e)));
            }
            drop(rt);
            return Ok(self.boot_status_json().to_string());
        }
        result
    }

    async fn boot_selected_root(
        &self,
        store: JsValue,
        boot_profile_json: Option<String>,
        opts_json: Option<String>,
        attempt: &mut Stage1BootAttempt,
    ) -> Result<String, JsValue> {
        let mut profile: BootProfile = match boot_profile_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ => BootProfile::default(),
        };
        profile.validate().map_err(|e| fail(Error::from(e)))?;

        let opts: Option<BootVfsOptions> = opts_json
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "null")
            .map(|s| {
                serde_json::from_str(s)
                    .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))
            })
            .transpose()?;
        let security =
            ParsedKernelBootSecurity::from_opts_json(opts_json.as_deref()).map_err(fail)?;

        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let vfs = self.vfs_rt.borrow().vfs.clone();

        // Record profile in `/run/os/boot-profile.json` (`0444`).
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;

        let initial_profile = profile.clone();
        let enter_recovery =
            |reason: RecoveryReason, vol: Option<String>, snaps: Vec<String>, msg: String| {
                let mut rt = self.vfs_rt.borrow_mut();
                rt.boot_profile = initial_profile.clone();
                rt.boot_stage = BootStage::Stage1Recovery;
                rt.recovery = Some(RecoveryState {
                    reason,
                    volume_uuid: vol,
                    available_snapshots: snaps,
                    message: msg,
                });
                drop(rt);
                self.boot_status_json().to_string()
            };

        let parsed_root_template: Option<Image> = match opts
            .as_ref()
            .and_then(|o| o.root_template.as_deref())
            .filter(|s| !s.is_empty() && *s != "null")
        {
            Some(raw) => {
                let img = Image::parse(raw.as_bytes()).map_err(|e| {
                    fail(Error::because(
                        Errno::EINVAL,
                        format!("invalid root_template: {e}"),
                    ))
                })?;
                if img.kind != Kind::RootTemplate {
                    return Err(fail(Error::because(
                        Errno::EINVAL,
                        "root_template image kind mismatch",
                    )));
                }
                Some(img)
            }
            None => None,
        };
        let stage1_initramfs: Option<Image> = if opts.as_ref().is_some_and(|o| o.execute_stage1_init)
        {
            match opts
                .as_ref()
                .and_then(|o| o.initramfs.as_deref())
                .filter(|s| !s.is_empty() && *s != "null")
            {
                Some(raw) => {
                    security
                        .verify_mounted_initramfs_bytes(raw.as_bytes())
                        .map_err(|_| {
                            fail(Error::because(
                                Errno::EACCES,
                                "initramfs image SHA-384 does not match authenticated release.initramfs",
                            ))
                        })?;
                    let img = Image::parse(raw.as_bytes()).map_err(|e| {
                        fail(Error::because(
                            Errno::EINVAL,
                            format!("invalid initramfs: {e}"),
                        ))
                    })?;
                    if img.kind != Kind::Initramfs {
                        return Err(fail(Error::because(
                            Errno::EINVAL,
                            "initramfs image kind mismatch",
                        )));
                    }
                    Some(img)
                }
                None => None,
            }
        } else {
            None
        };

        let mut mounted_remote = None;
        let mut mounted_root_fs: Option<Rc<dyn Filesystem>> = None;
        let mut mounted_root_fstype = FsType::Cowfs;
        let mut mounted_root_rdonly = false;
        let mut mounted_root_is_cloud = false;
        let mut mounted_root_source = String::new();
        let mut info_opt: Option<MountedRootInfo> = None;
        let mut banners: Vec<String> = Vec::new();

        // Clear any prior Stage 1 failure before starting a fresh boot attempt.
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.stage1_failure = None;
            rt.recovery = None;
        }

        let version = abi::boot::boot_version_for_generation(profile.generation.as_deref())
            .map_err(|e| fail(Error::because(Errno::EINVAL, e)))?;

        let default_local_uuid_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };

        // 0. Open the independent local `/boot` ESP volume (`os-esp-boot-v1`) FIRST before
        //    touching any root `/` volume (#128).
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        // Helper to fail Stage 1 cleanly back into Stage 0 Boot Menu without silently falling back.
        let fail_to_stage0_with_errno = |kind: abi::boot::Stage1FailureKind,
                                         errno: Option<&str>,
                                         message: String,
                                         detail: Option<String>,
                                         root_spec: Option<String>,
                                         entry_id: String| {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.boot_profile = initial_profile.clone();
            rt.boot_stage = BootStage::Stage0Menu;
            rt.stage1_failure = Some(abi::boot::Stage1Failure {
                kind,
                entry_id,
                message,
                root_spec,
                detail,
            });
            rt.stage1_failure_errno = errno.map(str::to_owned);
            drop(rt);
            self.boot_status_json().to_string()
        };
        let fail_to_stage0 = |kind: abi::boot::Stage1FailureKind,
                              message: String,
                              detail: Option<String>,
                              root_spec: Option<String>,
                              entry_id: String| {
            fail_to_stage0_with_errno(kind, None, message, detail, root_spec, entry_id)
        };

        let boot_opts = opts.as_ref();
        let preset = boot_opts.and_then(|o| o.boot_entry_override.as_ref());
        let explicit_entry_id = boot_opts
            .and_then(|o| o.boot_entry.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_label = preset.map(|p| p.id.as_str()).or(explicit_entry_id);
        let custom_cmdline = boot_opts.and_then(|o| o.cmdline_override.as_deref());
        if let Some(p) = preset
            && !abi::boot::valid_bls_entry_id(&p.id)
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                "Invalid Stage 0 boot entry preset identifier.".into(),
                Some(p.id.clone()),
                None,
                p.id.clone(),
            ));
        }
        if let Err(e) = security.verify_before_esp() {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                format!("Kernel signature verification failed ({e:?})."),
                Some(format!("{e:?}")),
                None,
                requested_label.unwrap_or_default().into(),
            ));
        }
        // Determine authoritative ESP origin (`Local` vs explicit `Cloud { tenant, volume_id }`).
        // Local ESP (`os-esp-boot-v1`) remains primary with ZERO network RPCs offline!
        // Legacy bare `<name>.conf` resolves strictly to `Local`.
        let opt_cloud_esp_tenant = boot_opts
            .and_then(|o| o.cloud_esp_tenant.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let opt_cloud_esp_vol = boot_opts
            .and_then(|o| o.cloud_esp_volume_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let opt_cloud_esp_pin = boot_opts
            .and_then(|o| o.cloud_esp_expected_public_root.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_esp_source = if let Some(p) = preset {
            if let Err(e) = p.effective_qualified_id() {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    "Invalid Stage 0 boot entry preset source/qualified_id.".into(),
                    Some(e),
                    None,
                    p.id.clone(),
                ));
            }
            p.source.clone()
        } else if let Some(raw_id) = explicit_entry_id {
            match abi::boot::parse_local_or_qualified_bls_id(raw_id) {
                Ok((src, _)) => src,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Invalid Stage 0 boot entry identifier.".into(),
                        Some(e),
                        None,
                        raw_id.to_string(),
                    ));
                }
            }
        } else {
            abi::boot::BlsEntrySource::Local
        };
        match (opt_cloud_esp_tenant, opt_cloud_esp_vol) {
            (Some(t), Some(v)) => match &requested_esp_source {
                abi::boot::BlsEntrySource::Cloud { tenant, volume_id }
                    if tenant == t && volume_id == v => {}
                _ => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Conflicting Cloud /boot ESP coordinates in boot options.".into(),
                        Some(format!("opts={t}/{v}, entry={requested_esp_source:?}")),
                        None,
                        requested_label.unwrap_or_default().into(),
                    ));
                }
            },
            (Some(_), None) | (None, Some(_)) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    "Incomplete Cloud /boot ESP coordinates in boot options.".into(),
                    Some("both cloudEspTenant and cloudEspVolumeId are required together".into()),
                    None,
                    requested_label.unwrap_or_default().into(),
                ));
            }
            (None, None) => {}
        }

        let (
            state,
            selected_entry,
            kernel_desc,
            attempt_selection,
            discovered_sidecars,
            esp_homed_keys_full,
            esp_publisher_pins,
            esp_publisher_pins_state,
            esp_read_only_flag,
        ) = match &requested_esp_source {
            abi::boot::BlsEntrySource::Local => {
                let (esp_cfg, binder) = bind_dirty_flush_timer(
                    CowFsConfig::local_browser(clock.clone()).with_arena(ArenaConfig::fixed_32mib()),
                );
                let esp = match crate::linux_boot::open_or_create_esp_with_seed(
                    js_store.clone(),
                    js_store.clone(),
                    default_local_uuid_hint,
                    &version,
                    esp_cfg,
                    security.esp_seed_artifacts(),
                )
                .await
                {
                    Ok(esp) => esp,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!("Cannot open /boot ESP ({e:?})."),
                            Some(format!("{}: {e:?}", abi::boot::ESP_VOLUME_ID)),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                if !esp.read_only {
                    attempt.esp_dirty = Some(binder.attach(&esp.fs));
                }
                let esp_ro = esp.read_only;
                let esp = attempt.esp.insert(esp);
                let state = match crate::linux_boot::read_esp_boot_state(
                    &esp.fs,
                    if preset.is_some() {
                        None
                    } else {
                        explicit_entry_id
                    },
                    preset.is_some() || custom_cmdline.is_some(),
                )
                .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            "Cannot select a boot entry from the ESP.".into(),
                            Some(e.to_string()),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let primary_entry = match preset {
                    Some(p) => match p.clone().with_source(requested_esp_source.clone()) {
                        Ok(e) => e,
                        Err(msg) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                "Invalid Stage 0 boot entry source qualification.".into(),
                                Some(msg),
                                None,
                                p.id.clone(),
                            ));
                        }
                    },
                    None => state.selected.clone(),
                };
                if !primary_entry.source.is_local() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Refusing non-local BLS entry against local ESP.".into(),
                        Some(format!("source={:?}", primary_entry.source)),
                        None,
                        primary_entry.id.clone(),
                    ));
                }
                let explicit_selection =
                    preset.is_some() || explicit_entry_id.is_some() || state.oneshot_used;
                let (boot_ctl_after, sel_res) = {
                    let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
                    crate::boot_ctl::hydrate_boot_ctl_from_esp(
                        &*esp.fs,
                        &mut boot_ctl,
                        security
                            .trust
                            .as_ref()
                            .map(|t| (t, security.trust_raw.as_deref())),
                        now_secs(),
                    )
                    .await;
                    let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                        &*esp.fs,
                        &mut boot_ctl,
                        &primary_entry,
                        &state.entries,
                        &security.policy(),
                        explicit_selection,
                        now_secs(),
                    )
                    .await;
                    (boot_ctl, res)
                };
                let (boot_state_mirror, sec_state_mirror) = (
                    boot_ctl_after.boot_state.clone(),
                    boot_ctl_after.security_state.clone(),
                );
                self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
                crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
                    &esp.fs,
                    esp_ro,
                    &boot_state_mirror,
                )
                .await;
                crate::boot_ctl::write_esp_security_state_mirror_best_effort(
                    &esp.fs,
                    esp_ro,
                    &sec_state_mirror,
                )
                .await;
                let (chosen, kernel_desc, attempt_selection) = match sel_res {
                    Ok(triple) => triple,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            primary_entry.id.clone(),
                        ));
                    }
                };
                let discovered_sidecars = match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
                    &*esp.fs,
                    &chosen.id,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            format!(
                                "Invalid ESP sidecar directory for {} ({e:?}).",
                                chosen.id
                            ),
                            Some(format!("{e:?}")),
                            None,
                            chosen.id.clone(),
                        ));
                    }
                };
                let esp_homed_keys_full =
                    match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(&*esp.fs)
                        .await
                    {
                        Ok(k) => k,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid ESP /boot/homed-keys ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.id.clone(),
                            ));
                        }
                    };
                let (esp_publisher_pins, esp_publisher_pins_state) =
                    match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(&*esp.fs).await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid ESP /boot/publisher-pins.json ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.id.clone(),
                            ));
                        }
                    };
                (
                    state,
                    chosen,
                    kernel_desc,
                    attempt_selection,
                    discovered_sidecars,
                    esp_homed_keys_full,
                    esp_publisher_pins,
                    esp_publisher_pins_state,
                    esp_ro,
                )
            }
            abi::boot::BlsEntrySource::Cloud { tenant, volume_id } => {
                // Strictly verify UKI + `<entry>.extra.d/` from THIS exact Cloud ESP volume
                // (never falling back to the local ESP!).
                let (mounted_cloud_esp, _esp_gen) = match self
                    .open_cloud_esp_ro(tenant, volume_id, opt_cloud_esp_pin)
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        let kind = match e.errno {
                            Errno::ENOTCONN => abi::boot::Stage1FailureKind::CloudAuthRequired,
                            Errno::EACCES | Errno::EPERM => {
                                abi::boot::Stage1FailureKind::CloudAccessDenied
                            }
                            Errno::ENOENT => abi::boot::Stage1FailureKind::VolumeMissing,
                            _ => abi::boot::Stage1FailureKind::CloudOffline,
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            e.to_string(),
                            Some(format!("cloud:{tenant}/{volume_id}: {:?}", e.errno)),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let cloud_esp = attempt.cloud_esp.insert(mounted_cloud_esp);
                let state = match crate::linux_boot::read_esp_boot_state_for_source(
                    &*cloud_esp.backing.fs,
                    requested_esp_source.clone(),
                    volume_id,
                    true,
                    if preset.is_some() {
                        None
                    } else {
                        explicit_entry_id
                    },
                    preset.is_some() || custom_cmdline.is_some(),
                )
                .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            format!(
                                "Cannot select a boot entry from Cloud /boot ESP {tenant}/{volume_id}."
                            ),
                            Some(e.to_string()),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let primary_entry = match preset {
                    Some(p) => match p.clone().with_source(requested_esp_source.clone()) {
                        Ok(e) => e,
                        Err(msg) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                "Invalid Stage 0 boot entry source qualification.".into(),
                                Some(msg),
                                None,
                                p.id.clone(),
                            ));
                        }
                    },
                    None => state.selected.clone(),
                };
                if primary_entry.source != requested_esp_source {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Selected BLS entry source does not match opened Cloud /boot ESP.".into(),
                        Some(format!(
                            "entry={:?}, esp={requested_esp_source:?}",
                            primary_entry.source
                        )),
                        None,
                        primary_entry.qualified_id.clone(),
                    ));
                }
                let explicit_selection =
                    preset.is_some() || explicit_entry_id.is_some() || state.oneshot_used;
                let (boot_ctl_after, sel_res) = {
                    let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
                    crate::boot_ctl::hydrate_boot_ctl_from_esp(
                        &*cloud_esp.backing.fs,
                        &mut boot_ctl,
                        security
                            .trust
                            .as_ref()
                            .map(|t| (t, security.trust_raw.as_deref())),
                        now_secs(),
                    )
                    .await;
                    let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                        &*cloud_esp.backing.fs,
                        &mut boot_ctl,
                        &primary_entry,
                        &state.entries,
                        &security.policy(),
                        explicit_selection,
                        now_secs(),
                    )
                    .await;
                    (boot_ctl, res)
                };
                self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
                let (chosen, kernel_desc, attempt_selection) = match sel_res {
                    Ok(triple) => triple,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            primary_entry.qualified_id.clone(),
                        ));
                    }
                };
                let discovered_sidecars = match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
                    &*cloud_esp.backing.fs,
                    &chosen.id,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            format!(
                                "Invalid Cloud ESP sidecar directory for {} ({e:?}).",
                                chosen.qualified_id
                            ),
                            Some(format!("{e:?}")),
                            None,
                            chosen.qualified_id.clone(),
                        ));
                    }
                };
                let esp_homed_keys_full = match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(
                    &*cloud_esp.backing.fs,
                )
                .await
                {
                    Ok(k) => k,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            format!("Invalid Cloud ESP /boot/homed-keys ({e:?})."),
                            Some(format!("{e:?}")),
                            None,
                            chosen.qualified_id.clone(),
                        ));
                    }
                };
                let (esp_publisher_pins, esp_publisher_pins_state) =
                    match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(
                        &*cloud_esp.backing.fs,
                    )
                    .await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid Cloud ESP /boot/publisher-pins.json ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.qualified_id.clone(),
                            ));
                        }
                    };
                (
                    state,
                    chosen,
                    kernel_desc,
                    attempt_selection,
                    discovered_sidecars,
                    esp_homed_keys_full,
                    esp_publisher_pins,
                    esp_publisher_pins_state,
                    true,
                )
            }
        };
        let chosen_bls_entry = &selected_entry;
        let chosen_oneshot_used = requested_esp_source.is_local()
            && preset.is_none()
            && !attempt_selection.fallback_used
            && state.oneshot_used;
        let has_cloud_root_hints = boot_opts.is_some_and(|o| {
            o.cloud_image_ref
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
                || o.cloud_catalog_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || o.cloud_volume_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || o.cloud_tenant
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
        });
        let uki_locked = crate::linux_boot::kernel_locks_uki_cmdline(&kernel_desc);
        let mut effective_cmdline = match crate::linux_boot::resolve_boot_cmdline_strict(
            chosen_bls_entry,
            Some(&kernel_desc),
            custom_cmdline,
            has_cloud_root_hints,
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Boot entry conflicts with signed UKI command line policy: {e}"),
                    Some(format!("{:?}", e.errno)),
                    None,
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let mut parsed_bls_target =
            match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                Ok(target) => target,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Invalid boot entry command line.".into(),
                        Some(e),
                        Some(effective_cmdline),
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
        // R2-H7 (#134): Reflect `profile.root` (`Ephemeral`/`Snapshot`) into `effective_cmdline`
        // strictly BEFORE locking `LockedBootPolicy`, and ONLY when booting a generic non-UKI
        // default local entry (never bypassing a locked `os.wasm.uki` `CowfsLocal` root!).
        let mut explicit_snapshot: Option<(String, String)> = None;
        if !uki_locked
            && preset.is_none()
            && explicit_entry_id.is_none()
            && custom_cmdline.is_none()
            && !chosen_oneshot_used
            && chosen_bls_entry.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(
                parsed_bls_target,
                abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: None,
                    ..
                }
            )
        {
            match &profile.root {
                RootSpec::Ephemeral => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral rw os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target = abi::boot::RootTarget::Ephemeral;
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=cowfs:UUID={volume_uuid} ro os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target =
                        match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                            Ok(t) => t,
                            Err(e) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    "Invalid snapshot boot profile volume identifier.".into(),
                                    Some(e),
                                    Some(effective_cmdline),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                        };
                    explicit_snapshot = Some((volume_uuid.clone(), snapshot.clone()));
                }
                _ => {}
            }
        }
        let init_path = abi::boot::parse_init_from_cmdline(&effective_cmdline);
        // Phase 3 (#134) + Phase 4 (#135): Lock immutable `LockedBootPolicy` (incl. `sysext` /
        // `confext` selectors and `/boot/homed-keys` SHA-384 pins) + `/run/os/boot-policy.json`
        // (`0444`), and stage verified `.extra.d/` bytes into an in-memory RO `tmpfs` (zero TOCTOU!)
        // strictly BEFORE consuming oneshot, mounting `/sysroot`, any `crypttab` prompt, or `/var` unlock!
        let extra_sidecar_entries: Vec<abi::boot::ExtraSidecarEntry> = discovered_sidecars
            .iter()
            .map(|s| s.entry.clone())
            .collect();
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = esp_homed_keys_full
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let locked_policy = match crate::linux_boot::build_locked_boot_policy_with_pins(
            chosen_bls_entry,
            &kernel_desc,
            extra_sidecar_entries,
            homed_signer_pins,
            &effective_cmdline,
        )
        .and_then(|p| {
            p.with_attempt_id(attempt_selection.attempt.attempt_id)
                .map_err(|msg| Error::because(Errno::EINVAL, msg))
        }) {
            Ok(p) => p,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Invalid Stage 1 boot policy: {e}"),
                    Some(format!("{:?}", e.errno)),
                    Some(effective_cmdline),
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let extra_fs = match crate::linux_boot::verify_and_stage_extra_sidecars(
            &locked_policy,
            &discovered_sidecars,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        )
        .await
        {
            Ok(fs) => fs,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Failed to stage verified ESP .extra.d sidecars: {e}"),
                    Some(format!("{:?}", e.errno)),
                    None,
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let lock_res = self
            .vfs_rt
            .borrow_mut()
            .boot_policy
            .lock(locked_policy.clone())
            .map(|_| ());
        if let Err(e) = lock_res {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                format!("Cannot lock Stage 1 boot policy: {e}"),
                Some(format!("{:?}", e.errno)),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        attempt.policy_locked = true;
        if let Err(e) = self
            .with_page_scope(
                false,
                crate::linux_boot::publish_locked_boot_policy_file(&vfs, &locked_policy),
            )
            .await
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                format!("Cannot publish {}: {e}", abi::boot::BOOT_POLICY_PATH),
                Some(format!("{:?}", e.errno)),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        {
            let boot_ctl_snap = {
                let rt = self.vfs_rt.borrow();
                crate::boot_ctl::BootCtlState {
                    boot_state: rt.boot_ctl.boot_state.clone(),
                    security_state: rt.boot_ctl.security_state.clone(),
                    boot_state_dirty: false,
                    security_state_dirty: false,
                    soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                    factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                    soft_reboot_plan: None,
                    pending_soft_reboot_event: None,
                    last_auto_fallback: None,
                    committed_trust_raw: None,
                    #[cfg(test)]
                    test_remote_reset_transport: None,
                }
            };
            let _ = self
                .with_page_scope(
                    false,
                    crate::boot_ctl::publish_boot_ctl_runtime_files(&vfs, &boot_ctl_snap),
                )
                .await;
        }
        if profile.recovery {
            let vol = match &profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            };
            let snaps = match &vol {
                Some(v) => js_store
                    .list_snapshots(&VolumeId(v.clone()))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect(),
                None => Vec::new(),
            };
            return Ok(enter_recovery(
                RecoveryReason::Requested,
                vol,
                snaps,
                "Boot profile requested Stage 1 recovery chooser.".into(),
            ));
        }

        if let Some(ref local_esp) = attempt.esp
            && let Err(e) = crate::linux_boot::consume_esp_oneshot(&local_esp.fs, &state).await
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                format!("Cannot commit {} ({e:?}).", abi::boot::BOOT_ONESHOT_PATH),
                Some(format!("{e:?}")),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        let boot_uki_cowtree_pin = match parse_uki_cowtree_root_pin_digest(
            kernel_desc.expected_root_sha384.as_deref(),
            kernel_desc.expected_root_kind.as_deref(),
            security
                .binding
                .as_ref()
                .and_then(|b| b.root_template_sha384.as_deref()),
        ) {
            Ok(pin) => pin,
            Err(msg) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    msg,
                    Some("EACCES".into()),
                    None,
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }
        };
        let mut target_local_subvol = "@".to_string();
        let mut target_local_ro = false;
        let mut local_spec = RootSpec::CowFs {
            volume_uuid: None,
            writer_mode: BootWriterMode::Exclusive,
        };
        let mut may_provision = false;
        let mut explicit_alt_uuid = false;
        let boot_cloud_gen = self.state.borrow().cloud_session_gen;
        match &parsed_bls_target {
            abi::boot::RootTarget::CowfsLocal {
                volume_uuid,
                subvol,
                read_only,
            } => {
                target_local_subvol = subvol.clone();
                let resolved = match resolve_desktop_cowfs_local_spec(
                    volume_uuid.as_deref(),
                    *read_only,
                    &profile,
                    explicit_snapshot.as_ref(),
                    uki_locked,
                ) {
                    Ok(r) => r,
                    Err(bad_id) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            "Invalid local volume identifier.".into(),
                            Some(bad_id),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                local_spec = resolved.spec;
                target_local_ro = resolved.read_only;
                may_provision = resolved.may_provision;
                explicit_alt_uuid = resolved.explicit_alt_uuid;
            }
            abi::boot::RootTarget::CloudFs {
                org_slug,
                namespace_slug,
                slug,
                read_only,
            } => {
                let sr_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root_spec_str = format!("cloudfs:{sr_id}");
                if boot_uki_cowtree_pin.is_some() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Signed UKI os.cowfs.root.sha384 head pin cannot be satisfied by a cloudfs root.".into(),
                        Some("EACCES".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.qualified_id.clone(),
                    ));
                }
                let cs = match self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                {
                    Some(cs) => cs,
                    None => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAuthRequired,
                            format!(
                                "Sign in to Cloud to boot sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("no active Cloud session".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                if !cs.scope.cloud_fs {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope does not permit CloudFS access for {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("scope.cloud_fs=false".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                if sr_id == abi::sysroot::DEFAULT_SYSROOT_ID {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        "Implicit default CloudFS sysroot sr:default:default:default has been retired; select an explicit storage claim.".into(),
                        Some("default_sysroot_retired".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let claim_gen = match parse_claim_generation_from_cmdline(&effective_cmdline) {
                    Ok(Some(g)) => g,
                    Err(reason) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!(
                                "Invalid claim_generation pin for CloudFS sysroot {org_slug}/{namespace_slug}/{slug}: {reason}."
                            ),
                            Some(reason),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                    Ok(None) => {
                        let inst_id = self.state.borrow().instance_id.clone();
                        match cloud_api(&inst_id, &cs.page_token, "GET", "/api/cloud/context", None).await {
                            Ok(reply) if (200..300).contains(&reply.status) => reply.body["sysroots"]
                                .as_array()
                                .and_then(|arr| {
                                    arr.iter().find(|item| item["id"].as_str() == Some(sr_id.as_str()))
                                })
                                .and_then(|item| item["claim_generation"].as_u64())
                                .filter(|&g| g >= 1)
                                .unwrap_or(0),
                            _ => 0,
                        }
                    }
                };
                if claim_gen == 0 {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudOffline,
                        format!(
                            "Cannot resolve active claim_generation for CloudFS sysroot {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("missing claim_generation >= 1".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let mount_key = format!("{sr_id}@{claim_gen}");
                let (driver, was_cached) = {
                    let rt = self.vfs_rt.borrow();
                    if let Some(existing) = rt.extra_cloud_mounts.get(&mount_key) {
                        (Rc::clone(existing), true)
                    } else {
                        (
                            rt.cloud_mount
                                .spawn_sysroot_driver(sr_id.clone(), claim_gen),
                            false,
                        )
                    }
                };
                match self
                    .with_page_scope(false, driver.statfs(&Cred::root()))
                    .await
                {
                    Ok(_) => {}
                    Err(errno) => {
                        let kind = match errno {
                            Errno::EACCES | Errno::EPERM => {
                                abi::boot::Stage1FailureKind::CloudAccessDenied
                            }
                            _ => abi::boot::Stage1FailureKind::CloudOffline,
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            format!(
                                "Cannot reach CloudFS sysroot {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                            ),
                            Some(format!("statfs failed: {errno:?}")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
                let driver = if was_cached {
                    driver
                } else {
                    self.vfs_rt
                        .borrow_mut()
                        .extra_cloud_mounts
                        .entry(mount_key.clone())
                        .or_insert(driver)
                        .clone()
                };
                mounted_root_fs = Some(driver as Rc<dyn Filesystem>);
                mounted_root_fstype = FsType::Cloud;
                mounted_root_rdonly = *read_only || cs.scope.sysroot_ro;
                mounted_root_is_cloud = true;
                mounted_root_source = format!("cloudfs:{sr_id}");
                info_opt = Some(MountedRootInfo {
                    fstype: "cloudfs".into(),
                    volume_uuid: sr_id,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                });
            }
            abi::boot::RootTarget::Oci {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                read_only,
            } => {
                let id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root = format!("oci:{id}");
                let cs = self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked);
                let Some(cs) = cs else {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAuthRequired,
                        "Sign in to boot an OCI sysroot.".into(),
                        None,
                        Some(root),
                        chosen_bls_entry.id.clone(),
                    ));
                };
                let uki_cowtree_pin = match resolve_uki_cowtree_root_pin(
                    kernel_desc.expected_root_sha384.as_deref(),
                    kernel_desc.expected_root_kind.as_deref(),
                    security
                        .binding
                        .as_ref()
                        .and_then(|b| b.root_template_sha384.as_deref()),
                ) {
                    Ok(pin) => pin,
                    Err(msg) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            msg.into(),
                            Some("EACCES".into()),
                            Some(root),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                };
                match self
                    .mount_verified_oci_sysroot(
                        &id,
                        subvol,
                        *read_only,
                        &cs,
                        None,
                        uki_cowtree_pin,
                        boot_opts.and_then(|o| o.cloud_image_ref.as_deref()),
                        boot_opts.and_then(|o| o.cloud_catalog_id.as_deref()),
                        boot_opts.and_then(|o| o.cloud_volume_id.as_deref()),
                        boot_opts.and_then(|o| o.cloud_tenant.as_deref()),
                    )
                    .await
                {
                    Ok((mounted, source)) => {
                        mounted_remote = Some(mounted);
                        mounted_root_source = source;
                    }
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            match e.errno {
                                Errno::EACCES | Errno::EPERM => {
                                    abi::boot::Stage1FailureKind::CloudAccessDenied
                                }
                                Errno::ENOENT => abi::boot::Stage1FailureKind::VolumeMissing,
                                _ => abi::boot::Stage1FailureKind::MountFailed,
                            },
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            Some(root),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
                mounted_root_rdonly = true;
                mounted_root_is_cloud = true;
                info_opt = Some(MountedRootInfo {
                    fstype: "oci-cowfs".into(),
                    volume_uuid: id,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                });
            }
            abi::boot::RootTarget::RemoteCowfs {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                read_only,
                public_unencrypted,
            } => {
                let sr_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root_spec_str = format!("cowfs:{sr_id}");
                let cs = match self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                {
                    Some(cs) => cs,
                    None => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAuthRequired,
                            format!(
                                "Sign in to Cloud to boot remote volume sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("no active Cloud session".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                if !cs.scope.volumes || cs.page_token.is_empty() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope does not permit remote volume boot for {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("scope.volumes=false".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let (vol_id, tenant) = match resolve_canonical_remote_cowfs_coords(
                    org_slug,
                    namespace_slug,
                    slug,
                    opts.as_ref().and_then(|o| o.cloud_volume_id.as_deref()),
                    opts.as_ref().and_then(|o| o.cloud_tenant.as_deref()),
                ) {
                    Ok(pair) => pair,
                    Err(detail) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!(
                                "Conflicting caller metadata for remote volume sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some(detail),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                let mount_ro =
                    *read_only || cs.scope.sysroot_ro || cs.scope.is_volume_read_only(&vol_id);
                if *public_unencrypted && !mount_ro {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Remote sysroot {org_slug}/{namespace_slug}/{slug} cannot mount public_unencrypted read-write."
                        ),
                        Some("rootflags=public_unencrypted requires read-only (ro)".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                if cs.scope.volume_ids.is_empty() || !cs.scope.allows_volume(&vol_id, !mount_ro) {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope must explicitly authorize remote volume '{vol_id}' without wildcards."
                        ),
                        Some(format!(
                            "volume_ids={:?}, mount_ro={mount_ro}",
                            cs.scope.volume_ids
                        )),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let mut cred = Cred::root();
                cred.token = Some(cs.page_token.clone());
                let mount_opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.clone(),
                    ro: mount_ro,
                    excl: false,
                    refresh: false,
                    remote: true,
                    takeover: false,
                    tenant: Some(tenant.clone()),
                    public_unencrypted: *public_unencrypted,
                    ..Default::default()
                };
                let (vblk, devfs, cowfs_ctx) = {
                    let rt = self.vfs_rt.borrow();
                    (
                        Rc::clone(&rt.vblk),
                        Rc::clone(&rt.dev_fs),
                        Rc::clone(&rt.cowfs_ctx),
                    )
                };
                let expected_public_root = if *public_unencrypted {
                    let (instance, generation) = {
                        let st = self.state.borrow();
                        (st.instance_id.clone(), st.cloud_session_gen)
                    };
                    let ctx = match verified_cloud_context(&instance, &cs.page_token, cs.cloud_uid)
                        .await
                    {
                        Ok(ctx) => ctx,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Cannot verify catalog metadata for public_unencrypted sysroot {org_slug}/{namespace_slug}/{slug}."
                                ),
                                Some(e.to_string()),
                                Some(root_spec_str),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                    };
                    if self.state.borrow().cloud_session_gen != generation {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAccessDenied,
                            format!(
                                "Cloud session changed while verifying public_unencrypted sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("cloud_session_gen mismatch".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                    let Some(record) = ctx
                        .sysroots
                        .iter()
                        .find(|r| r.id == sr_id && r.backing == abi::sysroot::SysrootBacking::Cowfs)
                    else {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAccessDenied,
                            format!(
                                "Unregistered public_unencrypted remote sysroot {org_slug}/{namespace_slug}/{slug} rejected."
                            ),
                            Some(format!("missing registered cowfs sysroot '{sr_id}'")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    };
                    match resolve_public_unencrypted_sysroot_pinned_root(
                        &effective_cmdline,
                        record,
                        &vol_id,
                        &tenant,
                    ) {
                        Ok(digest) => Some(digest),
                        Err(detail) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Public unencrypted remote sysroot {org_slug}/{namespace_slug}/{slug} requires a verified pinned root digest."
                                ),
                                Some(detail),
                                Some(root_spec_str),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                    }
                } else {
                    None
                };
                let expected_remote_root =
                    match merge_remote_cowfs_root_pin(expected_public_root, boot_uki_cowtree_pin) {
                        Ok(pin) => pin,
                        Err(detail) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Remote sysroot {org_slug}/{namespace_slug}/{slug} pinned root conflicts with signed UKI os.cowfs.root.sha384."
                                ),
                                Some(detail),
                                Some(root_spec_str),
                                chosen_bls_entry.qualified_id.clone(),
                            ));
                        }
                    };
                let remote_src = format!("remote:volume:{vol_id}");
                match crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
                    (&remote_src, None),
                    &mount_opts,
                    mount_ro,
                    expected_remote_root,
                    (self.state.clone(), None, cred),
                    vblk,
                    devfs,
                    cowfs_ctx,
                )
                .await
                {
                    Ok(mounted) => {
                        mounted_remote = Some(mounted);
                        mounted_root_fstype = FsType::Cowfs;
                        mounted_root_rdonly = mount_ro;
                        mounted_root_is_cloud = true;
                        mounted_root_source = format!("remote-cowfs:{sr_id}");
                        info_opt = Some(MountedRootInfo {
                            fstype: "remote-cowfs".into(),
                            volume_uuid: sr_id,
                            forked_from: None,
                            base_epoch: 0,
                            ephemeral_if_unmodified: false,
                            first_boot_seeded: false,
                            writer_mode: BootWriterMode::Exclusive,
                            mounted_at: now_secs(),
                        });
                    }
                    Err(errno) => {
                        let (kind, msg) = match errno {
                            Errno::ENOENT => (
                                abi::boot::Stage1FailureKind::VolumeMissing,
                                format!(
                                    "Remote sysroot volume {org_slug}/{namespace_slug}/{slug} has not been formatted yet (ENOENT). Boot locally, sign in with Volumes enabled, and run Make Bootable (sysrootctl bootstrap) first."
                                ),
                            ),
                            Errno::EBUSY => (
                                abi::boot::Stage1FailureKind::MountFailed,
                                format!(
                                    "Remote sysroot volume {org_slug}/{namespace_slug}/{slug} is locked by an active writer lease (EBUSY). If you refreshed without unmounting, wait up to 60s for the previous lease to expire and retry, or boot Read-only (ro)."
                                ),
                            ),
                            Errno::EACCES | Errno::EPERM => (
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Access denied mounting remote sysroot volume {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                                ),
                            ),
                            _ => (
                                abi::boot::Stage1FailureKind::CloudOffline,
                                format!(
                                    "Cannot mount remote sysroot volume {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                                ),
                            ),
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            msg,
                            Some(format!("mount_remote_cowfs failed: {errno:?}")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
            }
            abi::boot::RootTarget::Ephemeral => {
                if let Err(err) = check_ephemeral_root_against_uki_pin(boot_uki_cowtree_pin) {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        err.to_string(),
                        Some("EACCES".into()),
                        Some("tmpfs:ephemeral".into()),
                        chosen_bls_entry.qualified_id.clone(),
                    ));
                }
                let eph_fs = Rc::new(MemFs::new(
                    FsId("tmpfs:ephemeral-root".to_string()),
                    4,
                    0,
                    0,
                    0o755,
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                ));
                if let Err(e) =
                    populate_ephemeral_memfs(&eph_fs, parsed_root_template.as_ref()).await
                {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::MountFailed,
                        format!("Failed to populate ephemeral root ({e:?})."),
                        None,
                        Some("tmpfs:ephemeral".into()),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                mounted_root_fs = Some(eph_fs as Rc<dyn Filesystem>);
                mounted_root_fstype = FsType::TmpFs;
                mounted_root_rdonly = true;
                mounted_root_source = "tmpfs:ephemeral".into();
                info_opt = Some(MountedRootInfo {
                    fstype: "tmpfs".into(),
                    volume_uuid: "ephemeral".into(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    first_boot_seeded: true,
                    writer_mode: BootWriterMode::ForkOnBusy,
                    mounted_at: now_secs(),
                });
            }
        }

        if mounted_root_fs.is_none() && mounted_remote.is_none() {
            match local_spec {
                RootSpec::CloudOptIn { .. } => {
                    return Ok(enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EOPNOTSUPP".into(),
                        detail: "Standalone boot requires a local CowFs, Snapshot, or Ephemeral root".into(),
                    },
                    None,
                    Vec::new(),
                    "Standalone offline boot requires a local os-cowfs, snapshot, or ephemeral root.".into(),
                ));
                }
                RootSpec::Ephemeral => {
                    if let Err(err) = check_ephemeral_root_against_uki_pin(boot_uki_cowtree_pin) {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            err.to_string(),
                            Some("EACCES".into()),
                            Some("tmpfs:ephemeral".into()),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                    let eph_fs = Rc::new(MemFs::new(
                        FsId("tmpfs:ephemeral-root".to_string()),
                        4,
                        0,
                        0,
                        0o755,
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    ));
                    if let Err(e) =
                        populate_ephemeral_memfs(&eph_fs, parsed_root_template.as_ref()).await
                    {
                        return Ok(enter_recovery(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("failed to populate ephemeral root: {e:?}"),
                            },
                            None,
                            Vec::new(),
                            format!("Failed to populate ephemeral root ({e:?})."),
                        ));
                    }
                    mounted_root_fs = Some(eph_fs as Rc<dyn Filesystem>);
                    mounted_root_fstype = FsType::TmpFs;
                    mounted_root_rdonly = true;
                    mounted_root_source = "tmpfs:ephemeral".into();
                    info_opt = Some(MountedRootInfo {
                        fstype: "tmpfs".into(),
                        volume_uuid: "ephemeral".into(),
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: true,
                        first_boot_seeded: true,
                        writer_mode: BootWriterMode::ForkOnBusy,
                        mounted_at: now_secs(),
                    });
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    match js_store.format_version().await {
                        Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: Some(ver),
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!(
                                    "Refusing to mount incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Ok(_) => {}
                        Err(Errno::EPROTONOSUPPORT) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: None,
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!(
                                    "Refusing to mount incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("format version probe failed: {e:?}"),
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!("Failed to probe os-cowfs format version ({e:?})."),
                            ));
                        }
                    }
                    let vol_id = VolumeId(volume_uuid.clone());
                    let snap_rec = match js_store.get_snapshot(&vol_id, &snapshot).await {
                        Ok(s) => s,
                        Err(e) => {
                            let snaps = js_store
                                .list_snapshots(&vol_id)
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("snapshot {snapshot:?} unavailable: {e:?}"),
                                },
                                Some(volume_uuid),
                                snaps,
                                format!("Snapshot {snapshot:?} could not be opened ({e:?})."),
                            ));
                        }
                    };
                    let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                    let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                        .with_arena(ArenaConfig::fixed_32mib());
                    let snap_fs = match CowFs::open(
                        Rc::clone(&js_store),
                        Rc::clone(&js_store),
                        vol_id.clone(),
                        cowfs::CowFsOpenMode::Snapshot(snapshot.clone()),
                        cfg,
                    )
                    .await
                    {
                        Ok(fs) => Rc::new(fs),
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::CorruptVolume {
                                    detail: format!("snapshot {snapshot:?} failed open: {e:?}"),
                                    snapshots: vec![snapshot.clone()],
                                },
                                Some(volume_uuid),
                                vec![snapshot],
                                format!("Snapshot failed open/verification ({e:?})."),
                            ));
                        }
                    };
                    if let Err(e) = verify_opened_cowfs_head_pin(
                        &snap_fs.current_head().root,
                        boot_uki_cowtree_pin,
                    ) {
                        let _ = snap_fs.close_clean().await;
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some("EACCES".into()),
                            Some(format!("snapshot:{volume_uuid}@{snapshot}")),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                    // R2-B4: NEVER authorize `AmutableLegacyEtcResetRequired` when booting a
                    // snapshot — resetting `volume_uuid` would delete the healthy live parent root!
                    if let Err(layout_err) =
                        crate::cowfs_bridge::verify_amutable_root_layout(&snap_fs).await
                    {
                        let _ = snap_fs.close_clean().await;
                        return match layout_err {
                            crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(
                                found_layout,
                            ) => Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!(
                                    "Snapshot '{snapshot}' of volume '{volume_uuid}' is incompatible with strict read-only layout ('{}'; found {:?}); select another snapshot or live root.",
                                    abi::volume::AMUTABLE_LAYOUT_V1,
                                    found_layout
                                ),
                                Some("EINVAL".into()),
                                Some(format!("snapshot:{volume_uuid}@{snapshot}")),
                                chosen_bls_entry.qualified_id.clone(),
                            )),
                            crate::cowfs_bridge::AmutableRootLayoutError::IoError {
                                errno,
                                detail,
                            } => Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{errno:?}"),
                                    detail: detail.clone(),
                                },
                                Some(volume_uuid),
                                vec![snapshot],
                                format!("Failed to verify snapshot layout: {detail}"),
                            )),
                        };
                    }
                    {
                        let (vblk, dev_fs, cowfs_ctx) = {
                            let rt = self.vfs_rt.borrow();
                            (
                                Rc::clone(&rt.vblk),
                                Rc::clone(&rt.dev_fs),
                                Rc::clone(&rt.cowfs_ctx),
                            )
                        };
                        cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
                        let _ = vblk.detach("vd0");
                        let _ = vblk.attach_named(
                            "vd0",
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&snap_fs))),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                        if vblk.get("vd1").is_none() {
                            let _ = vblk.attach_named(
                                "vd1",
                                Rc::new(CowFsVolumeDevice::unmounted(
                                    VolumeId("scratch-vd1".to_string()),
                                    Rc::clone(&js_store),
                                    Rc::clone(&js_store),
                                    abi::contract::WriterModel::Local,
                                    abi::contract::Durability::TreeCommit,
                                    Rc::new(now_timespec),
                                )),
                            );
                            let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                        }
                    }
                    mounted_root_fs = Some(Rc::clone(&snap_fs) as Rc<dyn Filesystem>);
                    attempt.root = Some(snap_fs);
                    mounted_root_fstype = FsType::Cowfs;
                    mounted_root_rdonly = true;
                    mounted_root_source = format!("snapshot:{volume_uuid}@{snapshot}");
                    info_opt = Some(MountedRootInfo {
                        fstype: "cowfs-snapshot".into(),
                        volume_uuid: format!("{volume_uuid}@{snapshot}"),
                        forked_from: None,
                        base_epoch: snap_rec.epoch,
                        ephemeral_if_unmodified: false,
                        first_boot_seeded: false,
                        writer_mode: BootWriterMode::Exclusive,
                        mounted_at: now_secs(),
                    });
                }
                RootSpec::CowFs {
                    volume_uuid,
                    writer_mode,
                } => {
                    // 1. Format version check FIRST — NEVER silently wipe or reformat user data!
                    match js_store.format_version().await {
                        Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: Some(ver),
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                volume_uuid,
                                Vec::new(),
                                format!(
                                    "Refusing to mount or reformat incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Ok(_) => {}
                        Err(Errno::EPROTONOSUPPORT) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: None,
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                volume_uuid,
                                Vec::new(),
                                format!(
                                    "Refusing to mount or reformat incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("format version probe failed: {e:?}"),
                                },
                                volume_uuid,
                                Vec::new(),
                                format!("Failed to probe os-cowfs format version ({e:?})."),
                            ));
                        }
                    }

                    // 2. Provision or open `os-cowfs` root volume (`ForkOnBusy` default):
                    //    - Codex #13: acquires writer/fork FIRST and verifies THAT EXACT live head!
                    //    - Codex #14: binds the 5-second dirty commit deadline timer via `on_dirty`.
                    //    - Codex #7: when a verified Release v2 `RootTemplate` is supplied, seeds
                    //      strictly from it; otherwise on fresh dev boot only, seeds built-in defaults.
                    let _ = target_local_ro;
                    let open_backing_ro = locked_policy.volatile_mode;
                    let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                    let config = CowFsConfig::local_browser(clock.clone())
                        .with_arena(ArenaConfig::fixed_32mib())
                        .with_subvol(&target_local_subvol);
                    let (config, dirty_binder) = if open_backing_ro {
                        (config, None)
                    } else {
                        let (cfg, binder) = bind_dirty_flush_timer(config);
                        (cfg, Some(binder))
                    };
                    let mut opened = if let Some(ref existing_uuid) = volume_uuid {
                        match open_for_boot_stores_detailed_pinned(
                            Rc::clone(&js_store),
                            Rc::clone(&js_store),
                            Some(existing_uuid.clone()),
                            writer_mode.to_cowtree_mode(),
                            open_backing_ro,
                            may_provision,
                            parsed_root_template.as_ref(),
                            parsed_root_template
                                .as_ref()
                                .map(|_| &VerifiedAssetBlobStore),
                            config.clone(),
                            boot_uki_cowtree_pin,
                            || Ok(existing_uuid.clone()),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(BootOpenError::HeadPinMismatch {
                                volume,
                                expected,
                                actual,
                            }) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    format!(
                                        "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                                        expected.to_hex(),
                                        actual.to_hex(),
                                    ),
                                    Some("EACCES".into()),
                                    Some(format!("cowfs:{volume}")),
                                    chosen_bls_entry.qualified_id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT))
                                if target_local_subvol != "@"
                                    && js_store
                                        .read_head(&VolumeId(existing_uuid.clone()))
                                        .await
                                        .is_ok() =>
                            {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::SubvolMissing,
                                    format!(
                                        "Subvolume '{target_local_subvol}' does not exist on volume {existing_uuid}."
                                    ),
                                    Some("rootflags=subvol target missing".into()),
                                    Some(format!("cowfs:UUID={existing_uuid}")),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT)) if explicit_alt_uuid => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::VolumeMissing,
                                    format!(
                                        "Local os-cowfs volume '{existing_uuid}' was not found."
                                    ),
                                    Some("explicit root=UUID not present in OPFS/IDB".into()),
                                    Some(format!("cowfs:UUID={existing_uuid}")),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: "ENOENT".into(),
                                        detail: format!(
                                            "established local os-cowfs volume '{existing_uuid}' head is missing (ENOENT)"
                                        ),
                                    },
                                    Some(existing_uuid.clone()),
                                    Vec::new(),
                                    format!(
                                        "Established local root volume '{existing_uuid}' was not found; refusing to reprovision under the same UUID."
                                    ),
                                ));
                            }
                            Err(BootOpenError::Corrupt { volume, report }) => {
                                let report_bytes = serde_json::to_vec_pretty(&report)
                                    .unwrap_or_else(|_| b"{}".to_vec());
                                let _ =
                                    write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444)
                                        .await;
                                let detail = if report.errors.is_empty() {
                                    "cowfsck reported volume corruption".into()
                                } else {
                                    report.errors.join("; ")
                                };
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&VolumeId(existing_uuid.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                return Ok(enter_recovery(
                                    RecoveryReason::CorruptVolume {
                                        detail: detail.clone(),
                                        snapshots: snaps.clone(),
                                    },
                                    Some(existing_uuid.clone()),
                                    snaps,
                                    format!(
                                        "Stage 1 cowfsck detected corruption on volume {volume}: {detail}"
                                    ),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IncompatibleFormat {
                                        found_version: None,
                                        expected_version: COWFS_FORMAT_VERSION,
                                    },
                                    volume_uuid,
                                    Vec::new(),
                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                        .into(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EBUSY)) => {
                                let busy = existing_uuid.clone();
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&VolumeId(busy.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                return Ok(enter_recovery(
                                    RecoveryReason::VolumeBusy {
                                        volume_uuid: busy.clone(),
                                    },
                                    volume_uuid,
                                    snaps,
                                    format!(
                                        "Volume {busy} is locked exclusively by another tab (EBUSY). Choose Fork & Boot or close the other tab."
                                    ),
                                ));
                            }
                            Err(BootOpenError::Errno(e)) => {
                                let vol_id = VolumeId(existing_uuid.clone());
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&vol_id)
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                match cowfsck_volume_stores(&*js_store, &*js_store, &vol_id).await {
                                    Ok(report) => {
                                        let report_bytes = serde_json::to_vec_pretty(&report)
                                            .unwrap_or_else(|_| b"{}".to_vec());
                                        let _ = write_file_vfs(
                                            &vfs,
                                            COWFSCK_REPORT_PATH,
                                            &report_bytes,
                                            0o444,
                                        )
                                        .await;
                                        let detail = if report.errors.is_empty() {
                                            format!("os-cowfs open failed: {e:?}")
                                        } else {
                                            report.errors.join("; ")
                                        };
                                        return Ok(enter_recovery(
                                            RecoveryReason::CorruptVolume {
                                                detail: detail.clone(),
                                                snapshots: snaps.clone(),
                                            },
                                            Some(existing_uuid.clone()),
                                            snaps,
                                            format!(
                                                "Stage 1 cowfsck detected corruption on volume {existing_uuid}: {detail}"
                                            ),
                                        ));
                                    }
                                    Err(Errno::EPROTONOSUPPORT) => {
                                        return Ok(enter_recovery(
                                        RecoveryReason::IncompatibleFormat {
                                            found_version: None,
                                            expected_version: COWFS_FORMAT_VERSION,
                                        },
                                        Some(existing_uuid.clone()),
                                        Vec::new(),
                                        "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                            .into(),
                                    ));
                                    }
                                    Err(_) => {
                                        return Ok(enter_recovery(
                                            RecoveryReason::CorruptVolume {
                                                detail: format!("os-cowfs open failed: {e:?}"),
                                                snapshots: snaps.clone(),
                                            },
                                            Some(existing_uuid.clone()),
                                            snaps,
                                            format!(
                                                "Stage 1 cowfsck failed on volume {existing_uuid} ({e:?})."
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        match open_for_boot_stores_detailed_pinned(
                            Rc::clone(&js_store),
                            Rc::clone(&js_store),
                            None,
                            writer_mode.to_cowtree_mode(),
                            open_backing_ro,
                            may_provision,
                            parsed_root_template.as_ref(),
                            parsed_root_template
                                .as_ref()
                                .map(|_| &VerifiedAssetBlobStore),
                            config,
                            boot_uki_cowtree_pin,
                            || Ok(format!("vol-{}", crate::random_hex(8)?)),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(BootOpenError::HeadPinMismatch {
                                volume,
                                expected,
                                actual,
                            }) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    format!(
                                        "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                                        expected.to_hex(),
                                        actual.to_hex(),
                                    ),
                                    Some("EACCES".into()),
                                    Some(format!("cowfs:{volume}")),
                                    chosen_bls_entry.qualified_id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IncompatibleFormat {
                                        found_version: None,
                                        expected_version: COWFS_FORMAT_VERSION,
                                    },
                                    None,
                                    Vec::new(),
                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                        .into(),
                                ));
                            }
                            Err(e) => {
                                let errno = e.errno();
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: format!("{errno:?}"),
                                        detail: format!("os-cowfs open failed: {errno:?}"),
                                    },
                                    None,
                                    Vec::new(),
                                    format!("Failed to open os-cowfs root volume ({errno:?})."),
                                ));
                            }
                        }
                    };
                    if let Some(ref rep) = opened.fsck_report {
                        let report_bytes =
                            serde_json::to_vec_pretty(rep).unwrap_or_else(|_| b"{}".to_vec());
                        let _ =
                            write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                    }
                    attempt.root = Some(opened.fs.clone());
                    attempt.root_dirty = dirty_binder.map(|binder| binder.attach(&opened.fs));

                    // Only seed built-in dev defaults on a freshly formatted volume with NO verified
                    // `RootTemplate` (Codex #7 & #24: never overwrite existing volumes or templates!).
                    if opened.newly_created && parsed_root_template.is_none() {
                        if let Err(e) = seed_fresh_cowfs_root(&*opened.fs).await {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to seed fresh os-cowfs root: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to seed fresh os-cowfs root ({e:?})."),
                            ));
                        }
                        if let Err(e) =
                            crate::cowfs_bridge::stamp_amutable_root_layout(&opened.fs).await
                        {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to stamp amutable-v1 root layout: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to stamp amutable-v1 root layout ({e:?})."),
                            ));
                        }
                        if let Err(e) =
                            crate::cowfs_bridge::ensure_amutable_subvols(&opened.fs).await
                        {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to create @var/@home/@root subvols: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to create persistent root subvolumes ({e:?})."),
                            ));
                        }
                        if let Err(e) = opened.fs.commit_tx_group().await {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to commit fresh os-cowfs seed: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to commit initial os-cowfs root ({e:?})."),
                            ));
                        }
                        opened.first_boot_seeded = true;
                        opened.base_epoch = opened.fs.current_head().epoch;
                    }

                    // Phase 4 (#135) Greenfield cutover: reject any existing local root lacking
                    // `"amutable-v1"` + matching canonical `/etc` SHA-384 without mutating it,
                    // while distinguishing transient I/O failures (`RecoveryReason::IoError`, `R2-B4`).
                    if !opened.newly_created
                        && let Err(layout_err) =
                            crate::cowfs_bridge::verify_amutable_root_layout(&opened.fs).await
                    {
                        let found_layout = match layout_err {
                            crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(l) => l,
                            crate::cowfs_bridge::AmutableRootLayoutError::IoError {
                                errno,
                                detail,
                            } => {
                                let vol_id = opened.volume_uuid.clone();
                                attempt.root_dirty = None;
                                attempt.root = None;
                                let _ = opened.fs.close_clean().await;
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: format!("{errno:?}"),
                                        detail: detail.clone(),
                                    },
                                    Some(vol_id),
                                    Vec::new(),
                                    format!("Failed to verify os-cowfs root layout: {detail}"),
                                ));
                            }
                        };
                        let has_etc = opened
                            .fs
                            .lookup(&Cred::root(), &opened.fs.root(), "etc")
                            .await
                            .is_ok();
                        let has_role_root = opened.fs.volume_role().await.unwrap_or(None).as_deref()
                            == Some(abi::volume::VolumeRole::Root.as_str());
                        let vol_id = opened.volume_uuid.clone();
                        attempt.root_dirty = None;
                        attempt.root = None;
                        let _ = opened.fs.close_clean().await;
                        if !has_etc && !has_role_root && found_layout.is_none() {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!(
                                    "Root filesystem '{vol_id}' is not bootable (missing OS layout and /etc)."
                                ),
                                Some("plain data volume lacking amutable-v1 OS root".into()),
                                Some(format!("cowfs:{vol_id}")),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(vol_id.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        let msg = crate::cowfs_bridge::format_legacy_etc_message(
                            &vol_id,
                            found_layout.as_deref(),
                        );
                        return Ok(enter_recovery(
                            RecoveryReason::AmutableLegacyEtcResetRequired {
                                found_layout,
                                expected_layout: abi::volume::AMUTABLE_LAYOUT_V1.to_string(),
                            },
                            Some(vol_id),
                            snaps,
                            msg,
                        ));
                    }

                    // R3-H11 / R4-H18 (#134): Existing volumes are verified inside
                    // `open_for_boot_stores_detailed_pinned` BEFORE `reap_orphans()` (so a valid
                    // crash-recovery head whose orphan reap advances the root stays accepted, and
                    // a mismatching volume is never mutated); freshly provisioned volumes (incl.
                    // un-templated dev seed above) are verified against their post-seed head here.
                    let head_to_verify = if opened.newly_created {
                        opened.fs.current_head().root
                    } else {
                        opened.initial_head_root
                    };
                    if let Err(e) =
                        verify_opened_cowfs_head_pin(&head_to_verify, boot_uki_cowtree_pin)
                    {
                        attempt.root_dirty = None;
                        attempt.root = None;
                        let _ = opened.fs.close_clean().await;
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some("EACCES".into()),
                            Some(format!("cowfs:{}", opened.volume_uuid)),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }

                    // Persist first-boot minted volume UUID into profile & `/run/os/boot-profile.json`
                    // (including when a locked writable `UUID=auto` UKI overrides a non-`CowFs` profile,
                    // R3-H12 `#134`).
                    persist_provisioned_cowfs_profile_root(
                        &mut profile,
                        &opened.volume_uuid,
                        writer_mode,
                        may_provision,
                        explicit_alt_uuid,
                    );

                    if may_provision {
                        profile.pending_provision = false;
                    }

                    if let Some(ref parent) = opened.forked_from {
                        banners.push(format!(
                        "ForkOnBusy: booted on O(1) copy-on-write fork {} (parent {}); unmodified forks are pruned automatically on clean exit.",
                        opened.volume_uuid, parent
                    ));
                    }

                    // Attach `/dev/vd0` (`CowFsVolumeDevice`) and scratch `/dev/vd1` to local `/dev`.
                    {
                        let (vblk, dev_fs, cowfs_ctx) = {
                            let rt = self.vfs_rt.borrow();
                            (
                                Rc::clone(&rt.vblk),
                                Rc::clone(&rt.dev_fs),
                                Rc::clone(&rt.cowfs_ctx),
                            )
                        };
                        {
                            let mut ctx = cowfs_ctx.borrow_mut();
                            ctx.store = Some(Rc::clone(&js_store));
                            ctx.active_volumes
                                .insert(opened.volume_uuid.clone(), Rc::clone(&opened.fs));
                        }
                        let _ = vblk.detach("vd0");
                        let _ = vblk.attach_named(
                            "vd0",
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&opened.fs))),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                        if vblk.get("vd1").is_none() {
                            let _ = vblk.attach_named(
                                "vd1",
                                Rc::new(CowFsVolumeDevice::unmounted(
                                    VolumeId("scratch-vd1".to_string()),
                                    Rc::clone(&js_store),
                                    Rc::clone(&js_store),
                                    abi::contract::WriterModel::Local,
                                    abi::contract::Durability::TreeCommit,
                                    Rc::new(now_timespec),
                                )),
                            );
                            let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                        }
                    }

                    // Phase 4 (#135): Local CowFS root (`/`) is ALWAYS mounted strictly RO!
                    mounted_root_rdonly = true;
                    mounted_root_source = if target_local_subvol == "@" {
                        format!("cowfs:{}", opened.volume_uuid)
                    } else {
                        format!("cowfs:{}:{}", opened.volume_uuid, target_local_subvol)
                    };
                    mounted_root_fs = Some(Rc::clone(&opened.fs) as Rc<dyn Filesystem>);
                    info_opt = Some(MountedRootInfo {
                        fstype: "cowfs".into(),
                        volume_uuid: opened.volume_uuid.clone(),
                        forked_from: opened.forked_from.clone(),
                        base_epoch: opened.base_epoch,
                        ephemeral_if_unmodified: opened.ephemeral_if_unmodified,
                        first_boot_seeded: opened.first_boot_seeded,
                        writer_mode,
                        mounted_at: now_secs(),
                    });
                }
            }
        }

        let info = info_opt.expect("mounted root info prepared");
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        let info_bytes =
            serde_json::to_vec_pretty(&info).map_err(|_| fail(Error::from(Errno::EIO)))?;
        let _ = write_file_vfs(&vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await;

        // 4. Mount prepared root at `/sysroot`, optional `@home`, Stage 2 `/usr`, fresh `/tmp`,
        //    preflight EVERY move destination + `/sysroot/usr/bin/init` + local `default_user`
        //    BEFORE detaching or moving any mounts, and roll back cleanly into Stage 1 Recovery
        //    on any pre-pivot failure (Codex Findings #7, #8, #24, #32)!
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root_statfs = vfs
            .statfs(INIT, StartAnchor::Root, "/")
            .await
            .map_err(|e| fail(Error::from(e)))?;

        let account;
        let oldroot: Option<(u32, u64)>;
        let esp_mount_ro_final: bool;
        let mut stage1_entries_seeded = 0usize;
        if root_statfs.f_type != fs_magic::TMPFS_MAGIC {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                "Stage 1 requires an initramfs root.".into(),
                Some("EINVAL".into()),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        {
            let abort_before_pivot = |reason: RecoveryReason, msg: String| {
                let mut rt = self.vfs_rt.borrow_mut();
                rt.boot_profile = profile.clone();
                rt.boot_stage = BootStage::Stage1Recovery;
                rt.recovery = Some(RecoveryState {
                    reason,
                    volume_uuid: Some(info.volume_uuid.clone()),
                    available_snapshots: Vec::new(),
                    message: msg,
                });
                drop(rt);
                self.boot_status_json().to_string()
            };

            if let Err(e) = ensure_dir_vfs(&vfs, "/sysroot", 0o755).await {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("failed to prepare /sysroot: {e:?}"),
                    },
                    format!("Failed to prepare /sysroot mountpoint ({e:?})."),
                ));
            }
            // R2-H7 (#134): Defense-in-depth — verify the mounted root backend matches the
            // immutable `LockedBootPolicy::root_target` before exposing `/sysroot`.
            let actual_root_fstype = mounted_remote
                .as_ref()
                .map_or(mounted_root_fstype, |m| m.backing.fstype);
            let backend_matches_policy = match &locked_policy.root_target {
                abi::boot::RootTarget::CowfsLocal { .. }
                | abi::boot::RootTarget::RemoteCowfs { .. }
                | abi::boot::RootTarget::Oci { .. } => actual_root_fstype == FsType::Cowfs,
                abi::boot::RootTarget::CloudFs { .. } => actual_root_fstype == FsType::Cloud,
                abi::boot::RootTarget::Ephemeral => actual_root_fstype == FsType::TmpFs,
            };
            if !backend_matches_policy {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: "EPERM".into(),
                        detail: format!(
                            "mounted root backend {:?} disagrees with locked boot policy {:?}",
                            actual_root_fstype, locked_policy.root_target
                        ),
                    },
                    "Mounted root backend disagrees with LockedBootPolicy (EPERM).".into(),
                ));
            }
            let (root_backing, subroot, root_fs_for_ext, root_handle_for_ext) =
                if let Some(mounted) = mounted_remote {
                    let fs_rc = Rc::clone(&mounted.backing.fs);
                    let root_h = mounted.root.clone();
                    (
                        mounted.backing,
                        Some((mounted.root, mounted.root_in_fs)),
                        fs_rc,
                        root_h,
                    )
                } else {
                    let prepared_fs = mounted_root_fs.expect("prepared filesystem");
                    let root_h = prepared_fs.root();
                    let mut backing = MountBacking::new(
                        Rc::clone(&prepared_fs),
                        mounted_root_fstype,
                    );
                    if let Some(ref fs) = attempt.root {
                        backing = backing.with_volume_device(Rc::new(
                            CowFsVolumeDevice::from_mounted(fs.clone()),
                        ));
                    }
                    (
                        Rc::new(backing.with_ceilings(mounted_root_rdonly, false)),
                        None,
                        prepared_fs,
                        root_h,
                    )
                };
            let sysroot_id = match self
                .with_page_scope(
                    false,
                    vfs.mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        root_backing,
                        subroot,
                        &mounted_root_source,
                        "/sysroot",
                        MountFlags {
                            rdonly: mounted_root_rdonly,
                            nodev: mounted_root_rdonly,
                            ..MountFlags::default()
                        },
                        if mounted_root_rdonly {
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV
                        } else {
                            0
                        },
                        None,
                    ),
                )
                .await
            {
                Ok(id) => id,
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot failed: {e:?}"),
                        },
                        format!("Failed to mount root filesystem at /sysroot ({e:?})."),
                    ));
                }
            };
            attempt.record_sysroot(sysroot_id);

            // Never mutate read-only roots OR unmodified `ForkOnBusy` forks during Stage 1 scaffolding:
            // creating a missing mountpoint directory on a `ForkOnBusy` fork marks it modified and
            // defeats clean-shutdown pruning (`BOOT-R2-P1-08`).
            let preserve_unmodified = mounted_root_rdonly || info.ephemeral_if_unmodified;

            // Phase 4 (#135): Mount RO `/sysroot/.extra` and dual-verified early `confext`
            // `/sysroot/etc` `OverlayFs` (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper
            // strictly when `volatile_mode == true`) BEFORE `/etc/fstab` reading, DPS discovery,
            // and `crypttab` unlock!
            if let Err(e) = self
                .with_page_scope(
                    false,
                    self.mount_amutable_sysroot_etc_and_extra_for_attempt(
                        &vfs,
                        Rc::clone(&root_fs_for_ext),
                        root_handle_for_ext.clone(),
                        &extra_fs,
                        &locked_policy,
                        security.trust.clone(),
                        &esp_publisher_pins,
                        esp_publisher_pins_state,
                        &esp_homed_keys_full,
                        attempt,
                    ),
                )
                .await
            {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    format!("Failed to stage Phase 4 /sysroot/etc & /.extra: {e}"),
                ));
            }

            // Strict Linux/DDI bootability verification BEFORE touching `/sysroot` (#128):
            // 1. Check whether `/sysroot<init_path>` ALREADY exists directly on `/sysroot` (self-contained OS).
            // 2. Otherwise read `/sysroot/etc/fstab` and inspect `/etc/os-release` / `/etc/passwd`.
            //    An immutable `/usr` DDI is mounted ONLY when `/sysroot/etc/fstab` explicitly declares
            //    `/usr` (`image`), OR an existing OS root (`/etc/os-release` or `/etc/passwd`) pairs
            //    with `os.usr=<spec>` on the kernel cmdline, OR explicit Snapshot/Ephemeral recovery.
            // 3. Plain data volumes fail cleanly (`Stage1FailureKind::NotBootable`) back to Stage 0
            //    Boot Menu WITHOUT creating any directories or mutating the volume!
            let (native_init_check, sysroot_fstab_text, has_os_root_files) = self
                .with_page_scope(false, async {
                    let native = validate_stage2_init_in_sysroot_detailed(&vfs, &init_path).await;
                    let fstab_text =
                        crate::linux_boot::read_optional_text(&vfs, "/sysroot/etc/fstab").await;
                    let os_files = vfs
                        .statat(INIT, StartAnchor::Root, "/sysroot/etc/os-release", false)
                        .await
                        .is_ok()
                        || vfs
                            .statat(INIT, StartAnchor::Root, "/sysroot/etc/passwd", false)
                            .await
                            .is_ok();
                    (native, fstab_text, os_files)
                })
                .await;
            // Never swallow an explicit ELF / non-Wasm `/sysroot<init>` `ENOEXEC` behind `os.usr`!
            if let Err(ref init_err) = native_init_check
                && init_err.errno == Errno::ENOEXEC
            {
                return Ok(fail_to_stage0_with_errno(
                    abi::boot::Stage1FailureKind::NotBootable,
                    Some("ENOEXEC"),
                    format!(
                        "Root filesystem '{}' is not bootable (ENOEXEC): {}.",
                        info.volume_uuid, init_err.message
                    ),
                    Some(format!(
                        "errno=ENOEXEC, init={init_path}, reason={}",
                        init_err.message
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }
            let has_native_init = native_init_check.is_ok();
            let sysroot_fstab_text = match sysroot_fstab_text {
                Ok(text) => text,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::MountFailed,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
            let active_release_id = opts
                .as_ref()
                .and_then(|o| o.base_image.as_deref())
                .and_then(|raw| Image::parse(raw.as_bytes()).ok())
                .map(|img| img.revision);
            let resolved_usr_ddi = match resolve_stage1_usr_ddi(
                &effective_cmdline,
                sysroot_fstab_text.as_deref(),
                has_native_init,
                has_os_root_files,
                info.fstype.as_str(),
                active_release_id.as_deref(),
            ) {
                Ok(spec) => spec,
                Err(reason) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        format!(
                            "Root filesystem '{}' cannot satisfy requested /usr image: {reason}",
                            info.volume_uuid
                        ),
                        Some(reason),
                        Some(mounted_root_source.clone()),
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
            let allow_ddi_usr = resolved_usr_ddi.is_some();

            // Phase 4 (#135): DPS volume-role auto-discovery + persistent RW `/var`, `/home`,
            // `/root` (or volatile `tmpfs` under `systemd.volatile=yes`) for local roots.
            let is_snapshot_root = info.fstype == "cowfs-snapshot";
            let dps_usr_fs = if !mounted_root_is_cloud {
                let root_cowfs_opt = attempt.root.clone();
                match self
                    .mount_amutable_local_state_and_dps(
                        &vfs,
                        &js_store,
                        root_cowfs_opt.as_ref(),
                        is_snapshot_root,
                        &mounted_root_source,
                        &info.volume_uuid,
                        info.writer_mode,
                        locked_policy.volatile_mode,
                        allow_ddi_usr,
                        attempt,
                    )
                    .await
                {
                    Ok(u) => u,
                    Err(e) => {
                        let detail = e.to_string();
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{:?}", e.errno),
                                detail: detail.clone(),
                            },
                            format!("Refusing to boot: {detail}"),
                        ));
                    }
                }
            } else {
                None
            };

            if !has_native_init && !allow_ddi_usr && dps_usr_fs.is_none() {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!(
                        "Root filesystem '{}' is not bootable: {init_path} not found or invalid and no bootstrapped OS /usr DDI permitted (initialize it with sysrootctl bootstrap first).",
                        info.volume_uuid
                    ),
                    Some(format!(
                        "init={init_path}, cmdline_usr={:?}, os_files={has_os_root_files}",
                        abi::boot::cmdline_param(&effective_cmdline, "os.usr")
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.id.clone(),
                ));
            }

            // Ensure required `/sysroot` mountpoint directories exist (FAIL on non-dir like file/symlink!).
            // When `mounted_root_is_cloud`, wrap `/sysroot` VFS probes in `with_page_scope` so
            // `CloudMountDriver` authenticates with the active Cloud session token.
            let move_candidates = [
                "/proc",
                "/sys",
                "/dev",
                "/run",
                "/mnt/local",
                "/mnt/shared",
                "/opt/private",
            ];
            let mut active_moves = Vec::new();
            for sub in move_candidates {
                match crate::boot_stage::original_mount_attachment(&vfs, sub).await {
                    Ok(Some((id, attachment))) => active_moves.push((sub, id, attachment)),
                    Ok(None) => {}
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("cannot resolve {sub}: {e:?}"),
                            },
                            format!("Cannot prepare Stage 1 mount {sub} ({e:?})."),
                        ));
                    }
                }
            }
            // Mount writable `tmpfs` (`0755 root:root`, `nosuid,nodev`) at `/sysroot/mnt`
            // pre-seeding `local`, `shared`, `public`, `sysroots` BEFORE preflighting/moving
            // `/mnt/{local,shared,public}` submounts so `sysrootctl attach` succeeds cleanly on
            // strictly RO `/` (`#1338` #2).
            let mnt_carrier_res: Result<vfs::MountId, Errno> = self
                .with_page_scope(false, async {
                    if !preserve_unmodified {
                        ensure_dir_vfs(&vfs, "/sysroot/mnt", 0o755).await?;
                    } else if vfs
                        .statat(INIT, StartAnchor::Root, "/sysroot/mnt", false)
                        .await?
                        .kind()
                        != S_IFDIR
                    {
                        return Err(Errno::ENOTDIR);
                    }
                    crate::linux_boot::mount_writable_mnt_tmpfs(
                        &vfs,
                        "/sysroot/mnt",
                        "stage2-mnt",
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    )
                    .await
                })
                .await;
            match mnt_carrier_res {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/mnt tmpfs failed: {e:?}"),
                        },
                        format!("Failed to mount writable /sysroot/mnt tmpfs ({e:?})."),
                    ));
                }
            }
            let preflight_dirs: Result<(), Errno> = self
                .with_page_scope(false, async {
                    if !preserve_unmodified {
                        for (path, mode) in [
                            ("/sysroot/usr", 0o755u16),
                            ("/sysroot/tmp", 0o1777u16),
                            ("/sysroot/proc", 0o555u16),
                            ("/sysroot/sys", 0o555u16),
                            ("/sysroot/dev", 0o755u16),
                            ("/sysroot/run", 0o755u16),
                        ] {
                            ensure_dir_vfs(&vfs, path, mode).await?;
                        }
                        for (sub, _, _) in &active_moves {
                            let dst = format!("/sysroot{sub}");
                            ensure_dir_vfs(&vfs, &dst, 0o755).await?;
                            let st = vfs.statat(INIT, StartAnchor::Root, &dst, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                    } else {
                        for path in [
                            "/sysroot/usr",
                            "/sysroot/tmp",
                            "/sysroot/proc",
                            "/sysroot/dev",
                            "/sysroot/run",
                        ] {
                            let st = vfs.statat(INIT, StartAnchor::Root, path, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                        for (sub, _, _) in &active_moves {
                            let dst = format!("/sysroot{sub}");
                            let st = vfs.statat(INIT, StartAnchor::Root, &dst, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            if let Err(e) = preflight_dirs {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("switch_root preflight destination check failed: {e:?}"),
                    },
                    format!("Refusing to switch_root: destination mountpoint invalid ({e:?})."),
                ));
            }

            {
                let (esp_backing_rc, esp_ro, esp_mount_src) =
                    if let Some(ref cloud_esp) = attempt.cloud_esp {
                        let vol_label = match &requested_esp_source {
                            abi::boot::BlsEntrySource::Cloud { volume_id, .. } => {
                                format!("remote-cowfs:{volume_id}")
                            }
                            abi::boot::BlsEntrySource::Local => {
                                format!("cowfs:{}", abi::boot::ESP_VOLUME_ID)
                            }
                        };
                        (Rc::clone(&cloud_esp.backing), true, vol_label)
                    } else if let Some(ref local_esp) = attempt.esp {
                        // Phase 4 (#135, H4): keep `/boot` ESP writable on normal non-snapshot,
                        // non-volatile boots (so `homectl enroll-signer` and `bootctl` work on RO `/`)
                        // while strictly enforcing RO under `systemd.volatile=yes`!
                        let ro =
                            esp_read_only_flag || is_snapshot_root || locked_policy.volatile_mode;
                        let mut b = MountBacking::new(
                            Rc::clone(&local_esp.fs) as Rc<dyn Filesystem>,
                            FsType::Cowfs,
                        )
                        .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                            &local_esp.fs,
                        ))));
                        if ro {
                            b = b.with_ceilings(true, false);
                        }
                        (
                            Rc::new(b),
                            ro,
                            format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                        )
                    } else {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            "No /boot ESP handle available for Stage 1 mount.".into(),
                            None,
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    };
                esp_mount_ro_final = esp_ro;
                match self
                    .with_page_scope(false, async {
                        if !preserve_unmodified {
                            ensure_dir_vfs(&vfs, "/sysroot/boot", 0o755).await?;
                        } else if vfs
                            .statat(INIT, StartAnchor::Root, "/sysroot/boot", false)
                            .await?
                            .kind()
                            != S_IFDIR
                        {
                            return Err(Errno::ENOTDIR);
                        }
                        vfs.mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            esp_backing_rc,
                            None,
                            &esp_mount_src,
                            "/sysroot/boot",
                            MountFlags {
                                rdonly: esp_ro,
                                ..MountFlags::default()
                            },
                            if esp_ro { mount_flags::MS_RDONLY } else { 0 },
                            None,
                        )
                        .await
                    })
                    .await
                {
                    Ok(id) => attempt.record_mount(id),
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!("Cannot mount /sysroot/boot ({e:?})."),
                            Some(format!("{e:?}")),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
            }

            let mut usr_fs_id = match resolved_usr_ddi.as_deref() {
                Some(spec) => FsId(format!("image:usr:{spec}")),
                None => FsId("image:usr".to_string()),
            };
            let mut usr_blob_paths = HashMap::new();
            let mut trusted_service_digests = HashMap::new();

            if allow_ddi_usr {
                // Mount Stage 2 `/usr` (`ImageFs`, `ro,nodev`) at `/sysroot/usr`.
                let mounted_at = now_timespec();
                let sizes = opts
                    .as_ref()
                    .and_then(|o| o.build_asset_sizes)
                    .unwrap_or_else(default_asset_sizes);
                let blob_store = VerifiedAssetBlobStore;
                let has_composition = opts
                    .as_ref()
                    .is_some_and(|o| o.system_composition.is_some() || o.base_image.is_some());
                let usr_image = if let Some(base_json) =
                    opts.as_ref().and_then(|o| o.base_image.as_ref())
                {
                    let build_res: vfs::Result<(
                        ImageFs<VerifiedAssetBlobStore>,
                        HashMap<String, String>,
                    )> = (|| {
                        let base_img =
                            Image::parse(base_json.as_bytes()).map_err(|_| Errno::EINVAL)?;
                        let sup_digests = extract_service_digests_from_image(&base_img);
                        let mut ext_imgs = Vec::new();
                        if let Some(o) = opts.as_ref() {
                            for ext_json in &o.extension_images {
                                ext_imgs.push(
                                    Image::parse(ext_json.as_bytes()).map_err(|_| Errno::EINVAL)?,
                                );
                            }
                        }
                        let entries =
                            crate::release_v2::compose_system_image_entries(&base_img, &ext_imgs)
                                .map_err(|_| Errno::EINVAL)?;
                        Ok((
                            ImageFs::new(usr_fs_id.clone(), true, mounted_at, entries, blob_store)?,
                            sup_digests,
                        ))
                    })();
                    match build_res {
                        Ok((img, sup)) => {
                            trusted_service_digests = sup;
                            img
                        }
                        Err(e) => {
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!(
                                        "invalid Release v2 base/extension composition: {e:?}"
                                    ),
                                },
                                format!("Failed to compose Release v2 /usr ({e:?})."),
                            ));
                        }
                    }
                } else if let Some(comp_json) =
                    opts.as_ref().and_then(|o| o.system_composition.as_ref())
                {
                    match ImageFs::from_composition_json(
                        usr_fs_id.clone(),
                        true,
                        mounted_at,
                        comp_json,
                        blob_store,
                    ) {
                        Ok(img) => {
                            trusted_service_digests =
                                extract_service_digests_from_composition(comp_json);
                            img
                        }
                        Err(e) => {
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("invalid system composition: {e:?}"),
                                },
                                format!("Failed to compose Release v2 /usr ({e:?})."),
                            ));
                        }
                    }
                } else {
                    ImageFs::from_build_assets_with_gui(
                        usr_fs_id.clone(),
                        sizes,
                        mounted_at,
                        blob_store,
                        opts.as_ref().map(|o| &o.gui_asset_sizes),
                    )
                };
                if !has_composition {
                    for (bin_path, asset_url) in [
                        ("/usr/bin/init", "/usr/bin/init.wasm"),
                        ("/usr/bin/mountd", "/usr/bin/mountd.wasm"),
                        ("/usr/bin/exportd", "/usr/bin/exportd.wasm"),
                        ("/usr/bin/kubelet", "/usr/bin/kubelet.wasm"),
                        ("/usr/bin/netd", "/usr/bin/netd.wasm"),
                        ("/usr/bin/compositor", "/usr/bin/compositor.wasm"),
                        ("/usr/bin/desktop-shell", "/usr/bin/desktop-shell.wasm"),
                        ("/usr/bin/greeter", "/usr/bin/greeter.wasm"),
                        ("/usr/bin/gui-sample-doc", "/usr/bin/gui-sample-doc.wasm"),
                        (
                            "/usr/bin/gui-sample-pixel",
                            "/usr/bin/gui-sample-pixel.wasm",
                        ),
                        ("/usr/bin/osh", "/usr/bin/osh.wasm"),
                        ("/usr/bin/terminal", "/usr/bin/terminal.wasm"),
                        ("/usr/bin/files", "/usr/bin/files.wasm"),
                        ("/usr/bin/mounts", "/usr/bin/mounts.wasm"),
                        ("/usr/bin/settings", "/usr/bin/settings.wasm"),
                        ("/usr/bin/editor", "/usr/bin/editor.wasm"),
                        ("/usr/bin/preview", "/usr/bin/preview.wasm"),
                        ("/usr/bin/present-app", "/usr/bin/present-app.wasm"),
                        ("/usr/bin/sysmon", "/usr/bin/sysmon.wasm"),
                        ("/usr/bin/supervise", "/usr/bin/supervise.wasm"),
                        ("/usr/bin/dash", "/usr/bin/dash.wasm"),
                        ("/usr/bin/coreutils", "/usr/bin/coreutils.wasm"),
                        ("/usr/bin/utilities", "/usr/bin/utilities.wasm"),
                    ] {
                        if let Some(h) = usr_image.handle_at(bin_path) {
                            usr_blob_paths.insert(h.node.ino, asset_url.to_string());
                        }
                    }
                }
                let usr_subroot = usr_image.handle_at("/usr").map(|h| (h, "/usr".to_string()));
                if let Err(e) = self
                    .mount_stage2_usr_with_ext_base(
                        &vfs,
                        Rc::new(usr_image) as Rc<dyn Filesystem>,
                        usr_subroot,
                        "usr",
                        FsType::Image,
                        locked_policy.volatile_mode,
                        attempt,
                    )
                    .await
                {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/usr failed: {e:?}"),
                        },
                        format!("Failed to mount Stage 2 /usr ({e:?})."),
                    ));
                }
            } else if let Some(dps_usr) = dps_usr_fs {
                usr_fs_id = FsId(format!("dps-usr:{}", dps_usr.current_head().volume.0));
                if let Err(e) = self
                    .mount_stage2_usr_with_ext_base(
                        &vfs,
                        dps_usr as Rc<dyn Filesystem>,
                        None,
                        "dps-usr",
                        FsType::Cowfs,
                        locked_policy.volatile_mode,
                        attempt,
                    )
                    .await
                {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount DPS /sysroot/usr failed: {e:?}"),
                        },
                        format!("Failed to mount DPS /usr ({e:?})."),
                    ));
                }
            } else if has_native_init {
                usr_fs_id = FsId(format!("native-usr:{}", info.volume_uuid));
                let base_usr_opt = match crate::ext_bridge::lookup_base_dir_layer_at(
                    Rc::clone(&root_fs_for_ext),
                    &root_handle_for_ext,
                    "usr",
                )
                .await
                {
                    Ok(opt) => opt,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("lookup base /usr layer failed: {e:?}"),
                            },
                            format!("Failed to inspect base /usr layer ({e:?})."),
                        ));
                    }
                };
                if let Some(base_usr) = base_usr_opt {
                    let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
                    ext_state
                        .borrow_mut()
                        .set_base_layer("/usr", base_usr.clone());
                    if locked_policy.volatile_mode
                        && let Ok(u) = crate::ext_bridge::make_ephemeral_volatile_upper(
                            "usr",
                            Box::new(|| {
                                let ts = now_timespec();
                                (ts.sec, ts.nsec)
                            }),
                        )
                        .await
                    {
                        ext_state
                            .borrow_mut()
                            .volatile_uppers
                            .insert("/usr".to_string(), u.clone());
                        if let Ok((ov_backing, ov_flags, ov_locked)) =
                            crate::ext_bridge::build_hierarchy_overlay("/usr", vec![base_usr], Some(u))
                            && let Ok(id) = vfs
                                .mount_on_namespace(
                                    &sys_ns,
                                    &root_cred,
                                    Rc::clone(&ov_backing),
                                    None,
                                    "overlay",
                                    "/sysroot/usr",
                                    ov_flags,
                                    ov_locked,
                                    None,
                                )
                                .await
                        {
                            attempt.record_mount(id);
                            ext_state
                                .borrow_mut()
                                .record_overlay_mount("/usr", id, ov_backing);
                        }
                    }
                }
            }

            // Preflight `/sysroot<init_path>` executable header (`\0asm` or valid `#!` interpreter)
            // BEFORE moving mounts or committing Stage 2!
            // If missing or unexecutable, fail cleanly back to Stage 0 Boot Menu with `NotBootable` (#128).
            let init_validation = self
                .with_page_scope(false, validate_stage2_init_in_sysroot_detailed(&vfs, &init_path))
                .await;
            if let Err(init_err) = init_validation {
                let errno_str = (init_err.errno == Errno::ENOEXEC).then_some("ENOEXEC");
                return Ok(fail_to_stage0_with_errno(
                    abi::boot::Stage1FailureKind::NotBootable,
                    errno_str,
                    format!(
                        "Root filesystem '{}' is not bootable: invalid init {init_path} ({}).",
                        info.volume_uuid, init_err.message
                    ),
                    Some(format!(
                        "errno={:?}, init={init_path}, usr_ddi={resolved_usr_ddi:?}, reason={}",
                        init_err.errno, init_err.message
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }

            // Fresh `tmpfs` (`01777`, `nosuid,nodev`) at `/sysroot/tmp`.
            let tmp_fs = Rc::new(MemFs::new(
                FsId("tmpfs:stage2-tmp".to_string()),
                3,
                0,
                0,
                0o1777,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            ));
            let tmp_root = tmp_fs.root();
            let _ = tmp_fs
                .setattr(
                    &root_cred,
                    &tmp_root,
                    &SetAttr {
                        mode: Some(0o1777),
                        ..SetAttr::default()
                    },
                )
                .await;
            let tmp_backing = Rc::new(MountBacking::new(tmp_fs, FsType::TmpFs));
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    tmp_backing,
                    None,
                    "tmpfs",
                    "/sysroot/tmp",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await
            {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/tmp failed: {e:?}"),
                        },
                        format!("Failed to mount /sysroot/tmp ({e:?})."),
                    ));
                }
            }

            // Lazy, strictly read-only `/sysroot/mnt/public` view of server `/srv` (0 RPCs at boot).
            // Never create `/sysroot/mnt/public` on RO roots or unmodified `ForkOnBusy` forks.
            let has_mnt_public = if preserve_unmodified {
                vfs.statat(INIT, StartAnchor::Root, "/sysroot/mnt/public", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            } else {
                ensure_dir_vfs(&vfs, "/sysroot/mnt/public", 0o755)
                    .await
                    .is_ok()
            };
            if has_mnt_public {
                let pub_fs = Rc::new(crate::public_srv::PublicSrvFs::new());
                let pub_backing = Rc::new(MountBacking::new(pub_fs, FsType::ShareFs));
                if let Ok(id) = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        pub_backing,
                        None,
                        "cloud-public",
                        "/sysroot/mnt/public",
                        MountFlags {
                            rdonly: true,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                {
                    attempt.record_mount(id);
                }
            }

            // Phase 4 (#135): NEVER run legacy runtime `/etc` mutations (`seed_local_tables`)
            // against a sealed read-only `/sysroot/etc`! `/sysroot/etc` (including any verified
            // early `confext` supplying `/etc/crypttab` + `/etc/fstab`) is already mounted above.
            // Publish the active BLS entry (`fallback_used: false`) and `/proc/cmdline`, and
            // auto-unlock keyfile-backed `/etc/crypttab` containers into `/dev/mapper/<name>` (#128).
            let active_boot_entry_opt: Option<abi::boot::ActiveBootEntry>;
            {
                let dm_reg = self.vfs_rt.borrow().dm_reg.clone();
                let published = self
                    .with_page_scope(
                        false,
                        crate::linux_boot::publish_active_boot_entry_tracked_with_policy(
                            &vfs,
                            &dm_reg,
                            "/sysroot",
                            chosen_bls_entry,
                            &effective_cmdline,
                            chosen_oneshot_used,
                            &version,
                            kernel_desc,
                            &locked_policy,
                        ),
                    )
                    .await;
                active_boot_entry_opt = Some(match published {
                    Ok((mut active, unlocked_mappers)) => {
                        if attempt_selection.fallback_used {
                            active.fallback_used = true;
                            if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
                                let _ = crate::boot_ctl::write_vfs_file_ro(
                                    &vfs,
                                    abi::boot::ACTIVE_BOOT_ENTRY_PATH,
                                    &bytes,
                                    0o444,
                                )
                                .await;
                            }
                        }
                        attempt.crypt_mappers = unlocked_mappers;
                        active
                    }
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                });
            }

            account = match self
                .with_page_scope(false, async {
                    if mounted_root_is_cloud {
                        self.cloud_boot_account(&vfs, boot_cloud_gen, mounted_root_rdonly)
                            .await
                    } else {
                        crate::local_accounts::resolve_user_at(
                            &vfs,
                            "/sysroot",
                            &profile.default_user,
                        )
                        .await
                        .map_err(Error::from)
                    }
                })
                .await
            {
                Ok(account) => account,
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::AccountResolutionFailed {
                            default_user: profile.default_user.clone(),
                            detail: e.to_string(),
                        },
                        format!("Cannot resolve boot account: {e}"),
                    ));
                }
            };

            let active_crypt_set: std::collections::BTreeSet<String> =
                attempt.crypt_mappers.iter().cloned().collect();
            if let Some(initramfs_img) = stage1_initramfs {
                // H8 (#134): Preflight-validate `/sysroot/etc/fstab` against the kernel-held
                // immutable `LockedBootPolicy` and active `crypttab` mappers before pivoting to
                // the packaged initramfs / Stage 2 PID 1 (which also enforces `/run/os/boot-policy.json`).
                if let Err(e) = self
                    .with_page_scope(
                        false,
                        crate::linux_boot::validate_sysroot_fstab_against_policy(
                            &vfs,
                            "/sysroot",
                            &locked_policy,
                            &active_crypt_set,
                        ),
                    )
                    .await
                {
                    let detail = e.to_string();
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: detail.clone(),
                        },
                        format!("Refusing /etc/fstab mount outside locked boot policy: {detail}"),
                    ));
                }
                if mounted_root_is_cloud && !self.boot_cloud_session_is_current(boot_cloud_gen) {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: "ESTALE".into(),
                            detail: "cloud session changed during Stage 1 preparation".into(),
                        },
                        "Cloud session changed during Stage 1 preparation (ESTALE).".into(),
                    ));
                }
                let count = match populate_stage1_initramfs_on_vfs(
                    &vfs,
                    &initramfs_img,
                    now_timespec(),
                    false,
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{:?}", e.errno),
                                detail: e.to_string(),
                            },
                            format!("Failed to populate Stage 1 initramfs: {e}"),
                        ));
                    }
                };
                // R3-H14 (#134): Validate ALL desktop `bind_mounts` upfront BEFORE moving carrier
                // mounts (`/mnt/local`, `/mnt/shared`, `/opt/private`) under `/sysroot`, and
                // restore any moved carriers in reverse order if applying a bind mount later fails.
                let mut validated_bind_targets: Vec<String> = Vec::new();
                if let Some(o) = opts.as_ref() {
                    for bm in &o.bind_mounts {
                        match self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_boot_bind_mount(
                                    &vfs,
                                    "/sysroot",
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            Ok(norm) => validated_bind_targets.push(norm),
                            Err(e) => {
                                let detail = e.to_string();
                                return Ok(abort_before_pivot(
                                    RecoveryReason::IoError {
                                        errno: format!("{:?}", e.errno),
                                        detail: detail.clone(),
                                    },
                                    format!("Refusing desktop bind mount outside locked boot policy: {detail}"),
                                ));
                            }
                        }
                    }
                }
                // Move desktop tmpfs carriers (`/mnt/local`, `/mnt/shared`, `/opt/private`) onto
                // `/sysroot` while leaving `/proc`, `/sys`, `/dev`, and `/run` on Stage 1 `/` for
                // the real packaged `/init` -> `/bin/switch_root` -> `/usr/bin/init` pivot
                // (`WEB-R3-P1-02`).
                let mut moved_carriers = Vec::new();
                let mut carrier_err: Option<Error> = None;
                for (sub, id, attachment) in active_moves {
                    if !matches!(sub, "/mnt/local" | "/mnt/shared" | "/opt/private") {
                        continue;
                    }
                    let dst = format!("/sysroot{sub}");
                    match self
                        .with_page_scope(
                            false,
                            crate::boot_stage::move_mount_expected_source_seam(
                                &vfs,
                                INIT,
                                sub,
                                &dst,
                                mount_flags::MS_MOVE,
                                id,
                            ),
                        )
                        .await
                    {
                        Ok(moved_id) => moved_carriers.push((sub, moved_id, attachment)),
                        Err(e) => {
                            carrier_err = Some(Error::because(
                                e,
                                format!("moving {sub} to {dst}: {e:?}"),
                            ));
                            break;
                        }
                    }
                }
                if let Some(mut err) = carrier_err {
                    if crate::boot_stage::restore_moved_carriers_checked(
                        &sys_ns,
                        moved_carriers,
                        &[],
                        &mut err,
                    )
                    .await
                    {
                        attempt.preserve_sysroot_on_cleanup = true;
                    }
                    let detail = err.to_string();
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", err.errno),
                            detail: detail.clone(),
                        },
                        detail,
                    ));
                }
                if let Some(o) = opts.as_ref() {
                    let mut applied_binds = crate::boot_stage::TrackedBootMounts::default();
                    for (bm, _norm) in o.bind_mounts.iter().zip(validated_bind_targets.iter()) {
                        // R2-H8 / R2-H9 / R3-H14 / R4-H21 / R5-H13 / R6-H10 (#134): Validate
                        // desktop `bind_mounts` against the locked boot policy, apply
                        // `MS_BIND | MS_RDONLY` atomically, and fail closed on ANY error —
                        // unwinding ONLY exact boot-created owned subtrees (`UMOUNT_NOFOLLOW`) in
                        // reverse, surfacing every cleanup error, refusing to restore contaminated
                        // carriers, and preserving `/sysroot` on outer cleanup (`R6-H11`).
                        match self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_and_apply_boot_bind_mount_tracked(
                                    &vfs,
                                    "/sysroot",
                                    &bm.source,
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            Ok((dst, ids)) => applied_binds.record(dst, ids),
                            Err(mut e) => {
                                let (cleanup_errors, remaining_ids) = self
                                    .with_page_scope(
                                        false,
                                        crate::boot_stage::rollback_boot_mounts(
                                            &vfs,
                                            &sys_ns,
                                            applied_binds,
                                        ),
                                    )
                                    .await;
                                if !cleanup_errors.is_empty() {
                                    let primary_errno = e.errno;
                                    e = Error::because(
                                        primary_errno,
                                        format!(
                                            "{e}; rollback cleanup failed: {}",
                                            cleanup_errors.join("; ")
                                        ),
                                    );
                                }
                                let carrier_preserved =
                                    crate::boot_stage::restore_moved_carriers_checked(
                                        &sys_ns,
                                        moved_carriers,
                                        &remaining_ids,
                                        &mut e,
                                    )
                                    .await;
                                if !cleanup_errors.is_empty()
                                    || !remaining_ids.is_empty()
                                    || carrier_preserved
                                {
                                    attempt.preserve_sysroot_on_cleanup = true;
                                }
                                let detail = e.to_string();
                                return Ok(abort_before_pivot(
                                    RecoveryReason::IoError {
                                        errno: format!("{:?}", e.errno),
                                        detail: detail.clone(),
                                    },
                                    format!("Desktop bind mount failed: {detail}"),
                                ));
                            }
                        }
                    }
                }
                attempt.clear_sysroot_handoff();
                oldroot = None;
                stage1_entries_seeded = count;
                let mut rt = self.vfs_rt.borrow_mut();
                rt.usr_fs_id = usr_fs_id;
                rt.usr_blob_paths = Rc::new(usr_blob_paths);
                rt.trusted_service_digests = trusted_service_digests;
                if let Some(active) = active_boot_entry_opt
                    && let Err(e) = rt.try_set_active_boot_entry(active)
                {
                    drop(rt);
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            } else {
                let oldroot_fd = match vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        "/",
                        abi::O_RDONLY | abi::O_DIRECTORY,
                        0,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("open Stage 1 root fd failed: {e:?}"),
                            },
                            format!("Failed to open Stage 1 root ({e:?})."),
                        ));
                    }
                };
                let oldroot_dev = match vfs.fstat(INIT, oldroot_fd).await {
                    Ok(st) => st.dev,
                    Err(e) => {
                        let _ = vfs.close(INIT, oldroot_fd).await;

                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("fstat Stage 1 root failed: {e:?}"),
                            },
                            format!("Failed to fstat Stage 1 root ({e:?})."),
                        ));
                    }
                };

                // R4-H21 (#134): Pre-validate ALL desktop `bind_mounts` upfront BEFORE moving
                // carriers in the alternate `pivot_stage1_mounts` path too, and unwind every
                // applied bind by exact `MountId` (`UMOUNT_NOFOLLOW`) on ANY failure before
                // restoring moved carriers in reverse order.
                if let Some(o) = opts.as_ref() {
                    for bm in &o.bind_mounts {
                        if let Err(e) = self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_boot_bind_mount(
                                    &vfs,
                                    "/sysroot",
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            let detail = e.to_string();
                            let _ = vfs.close(INIT, oldroot_fd).await;
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{:?}", e.errno),
                                    detail: detail.clone(),
                                },
                                format!(
                                    "Refusing desktop bind mount outside locked boot policy: {detail}"
                                ),
                            ));
                        }
                    }
                }

                let tracked_mounts =
                    std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
                let pivot = self
                    .with_page_scope(
                        false,
                        crate::boot_stage::pivot_stage1_mounts(
                            &vfs,
                            "/sysroot",
                            attempt.sysroot,
                            active_moves,
                            Some(&tracked_mounts),
                            async {
                                if let Some(o) = opts.as_ref() {
                                    for bm in &o.bind_mounts {
                                        let (dst, ids) =
                                            crate::linux_boot::validate_and_apply_boot_bind_mount_tracked(
                                                &vfs,
                                                "",
                                                &bm.source,
                                                &bm.target,
                                                bm.read_only,
                                                &locked_policy,
                                            )
                                            .await?;
                                        tracked_mounts.borrow_mut().record(dst, ids);
                                    }
                                }
                                banners.extend(
                                    crate::linux_boot::mount_local_fstab_entries_with_policy_tracked(
                                        &vfs,
                                        !mounted_root_rdonly && !info.ephemeral_if_unmodified,
                                        Some(&locked_policy),
                                        &active_crypt_set,
                                        Some(&tracked_mounts),
                                    )
                                    .await?,
                                );
                                if mounted_root_is_cloud
                                    && !self.boot_cloud_session_is_current(boot_cloud_gen)
                                {
                                    return Err(Errno::ESTALE.into());
                                }
                                // Phase 4 (#135): Auto-merge Stage 2 `confext` & `sysext` once
                                // `/var` and `/etc/fstab` mounts are live! Track any newly created
                                // overlay `MountId`s in `tracked_mounts` so pre-promotion rollback
                                // unwinds them cleanly on failure.
                                let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
                                let pre_overlay_ids = ext_state.borrow().overlay_mount_ids.clone();
                                let ext_res = crate::ext_bridge::auto_merge_stage2_extensions(
                                    &vfs,
                                    &ext_state,
                                    security.trust.clone(),
                                    now_secs(),
                                )
                                .await;
                                {
                                    let st = ext_state.borrow();
                                    let mut tm = tracked_mounts.borrow_mut();
                                    for (hier, &id) in &st.overlay_mount_ids {
                                        if pre_overlay_ids.get(hier) != Some(&id) {
                                            tm.record(hier.clone(), vec![id]);
                                        }
                                    }
                                }
                                let ext_warnings = ext_res?;
                                banners.extend(ext_warnings);
                                if mounted_root_is_cloud
                                    && !self.boot_cloud_session_is_current(boot_cloud_gen)
                                {
                                    return Err(Errno::ESTALE.into());
                                }
                                Ok(())
                            },
                        ),
                    )
                    .await;
                if let Err(e) = pivot {
                    if tracked_mounts.borrow().blocked_rollback {
                        attempt.preserve_sysroot_on_cleanup = true;
                    }
                    let detail = e.to_string();
                    let _ = vfs.close(INIT, oldroot_fd).await;
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: detail.clone(),
                        },
                        detail,
                    ));
                }
                attempt.clear_sysroot_handoff();
                oldroot = Some((oldroot_fd, oldroot_dev));
                let set_active_res = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.usr_fs_id = usr_fs_id;
                    rt.usr_blob_paths = Rc::new(usr_blob_paths);
                    rt.trusted_service_digests = trusted_service_digests;
                    if let Some(active) = active_boot_entry_opt {
                        rt.try_set_active_boot_entry(active)
                    } else {
                        Ok(())
                    }
                };
                if let Err(e) = set_active_res {
                    let _ = vfs.close(INIT, oldroot_fd).await;
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            }
        }

        let acct_uid = account.uid;
        let acct_gid = account.gid;
        if mounted_root_is_cloud {
            profile.default_user = account.user.clone();
        }
        let handoff_stage1 = oldroot.is_none();
        {
            let mut rt = self.vfs_rt.borrow_mut();
            attempt.crypt_mappers.clear();
            attempt.policy_locked = false;
            attempt.cloud_esp.take();
            rt.root_cowfs = attempt.root.take();
            rt.root_dirty_guard = attempt.root_dirty.take();
            rt.dps_cowfs = std::mem::take(&mut attempt.dps);
            rt.dps_dirty_guards = std::mem::take(&mut attempt.dps_dirty);
            rt.esp_mount_read_only = esp_mount_ro_final;
            rt.esp_cowfs = attempt.esp.take().map(|e| e.fs);
            rt.esp_dirty_guard = attempt.esp_dirty.take();
            rt.mounted_root = Some(info);
            rt.boot_profile = profile.clone();
            rt.boot_stage = if handoff_stage1 {
                BootStage::Stage1
            } else {
                BootStage::Stage2
            };
            rt.stage1_failure = None;
            rt.stage1_failure_errno = None;
            rt.recovery = None;
            rt.banners = banners;
        }
        self.apply_account_update(account);
        let is_cloudfs_root = mounted_root_fstype == FsType::Cloud;
        {
            let mut st = self.state.borrow_mut();
            st.cloud_root_active = is_cloudfs_root;
            st.table.set_init_cloud_access(is_cloudfs_root);
            let ep = st.account_epoch;
            st.proc_account_epoch.insert(INIT, ep);
        }
        let _ = self.proc_set_creds(INIT, 0, 0, vec![0], None, is_cloudfs_root);
        let cloud_meta = {
            let mut st = self.state.borrow_mut();
            let acct_gen = st.account_epoch;
            if mounted_root_is_cloud
                && st.cloud_session_gen == boot_cloud_gen
                && let Some(ref mut cs) = st.cloud_session
            {
                cs.cloud_user = profile.default_user.clone();
                cs.local_uid = acct_uid;
                cs.login_generation = acct_gen;
                Some((
                    cs.cloud_user.clone(),
                    cs.cloud_uid,
                    cs.scope.clone(),
                    cs.signed_in_at,
                ))
            } else {
                None
            }
        };
        if let Some((oldroot_fd, oldroot_dev)) = oldroot {
            let mut reclaimed = 0;
            unlink_oldroot_bounded(&vfs, oldroot_fd, oldroot_dev, &mut reclaimed).await;
            let _ = vfs.close(INIT, oldroot_fd).await;
            self.vfs_rt.borrow_mut().stage1_reclaimed_entries = reclaimed;
        } else {
            self.vfs_rt.borrow_mut().stage1_reclaimed_entries = stage1_entries_seeded;
        }
        if mounted_root_is_cloud {
            let profile_bytes =
                serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
            if let Some((cloud_user, cloud_uid, scope, signed_in_at)) = cloud_meta {
                let user_run_dir = format!("/run/user/{acct_uid}");
                let _ = ensure_dir_vfs(&vfs, "/run/user", 0o755).await;
                let _ = ensure_dir_vfs(&vfs, &user_run_dir, 0o700).await;
                let _ = vfs
                    .setattrat(
                        INIT,
                        StartAnchor::Root,
                        &user_run_dir,
                        &SetAttr {
                            uid: Some(acct_uid),
                            gid: Some(acct_gid),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
                let creds_path = format!("{user_run_dir}/cloud-creds.json");
                let creds_bytes = serde_json::to_vec_pretty(&json!({
                    "signed_in": true,
                    "cloud_user": cloud_user,
                    "cloud_uid": cloud_uid,
                    "scope": scope,
                    "signed_in_at": signed_in_at,
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                let _ = write_file_vfs(&vfs, &creds_path, &creds_bytes, 0o600).await;
                let _ = vfs
                    .setattrat(
                        INIT,
                        StartAnchor::Root,
                        &creds_path,
                        &SetAttr {
                            uid: Some(acct_uid),
                            gid: Some(acct_gid),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
            }
            if !handoff_stage1 {
                self.vfs_rt.borrow_mut().clear_negative_account_caches();
                self.with_page_scope(false, self.refresh_local_account_caches(&vfs))
                    .await;
            }
        } else if !handoff_stage1 {
            self.vfs_rt.borrow_mut().clear_negative_account_caches();
            self.refresh_local_account_caches(&vfs).await;
        }
        if handoff_stage1 {
            let profile_bytes =
                serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        }
        Ok(self.boot_status_json().to_string())
    }

    /// Cleanly commit, prune unmodified `ForkOnBusy` fork if applicable, and release the `os-cowfs`
    /// root volume Web Lock (called on clean shutdown / non-persisted `pagehide`).
    ///
    /// Codex Finding #15: retains `rt.root_cowfs` in a retryable state until durable close succeeds
    /// and preserves honest `shutdown_marker.clean` status.
    pub async fn close_clean_root(&self) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let reboot_menu = vfs
            .statat(INIT, StartAnchor::Root, "/run/os/reboot-menu", false)
            .await
            .is_ok();
        let factory_reset = self.vfs_rt.borrow().boot_ctl.factory_reset_pending
            || vfs
                .statat(
                    INIT,
                    StartAnchor::Root,
                    crate::boot_ctl::REBOOT_FACTORY_RESET_PATH,
                    false,
                )
                .await
                .is_ok();
        let mut shutdown_marker: Option<Value> = None;
        if let Ok(fd) = vfs
            .openat(INIT, StartAnchor::Root, "/run/os/shutdown", 0, 0)
            .await
        {
            let mut buf = [0u8; 4096];
            if let Ok(n) = vfs.read(INIT, fd, &mut buf).await
                && let Ok(val) = serde_json::from_slice::<Value>(&buf[..n])
            {
                shutdown_marker = Some(val);
            }
            let _ = vfs.close(INIT, fd).await;
        }
        let (cowfs, esp_cowfs, dps_cowfs, homed_state, base_epoch) = {
            let rt = self.vfs_rt.borrow();
            let base = rt.mounted_root.as_ref().map_or(0, |m| m.base_epoch);
            (
                rt.root_cowfs.clone(),
                rt.esp_cowfs.clone(),
                rt.dps_cowfs.clone(),
                Rc::clone(&rt.homed_state),
                base,
            )
        };
        let _ = crate::homed_bridge::commit_all_active_homed(&homed_state).await;
        if let Some(esp) = esp_cowfs {
            esp.close_clean().await.map_err(|e| {
                self.vfs_rt.borrow_mut().last_shutdown = Some(json!({"clean":false,"errno":e}));
                fail(Error::from(e))
            })?;
            let mut rt = self.vfs_rt.borrow_mut();
            rt.esp_dirty_guard = None;
            rt.esp_cowfs = None;
        }
        if !dps_cowfs.is_empty() {
            let mut remaining = Vec::new();
            for dps in dps_cowfs {
                if let Err(e) = dps.close_clean().await {
                    remaining.push(dps);
                    self.vfs_rt.borrow_mut().dps_cowfs = remaining;
                    self.vfs_rt.borrow_mut().last_shutdown = Some(json!({"clean":false,"errno":e}));
                    return Err(fail(Error::from(e)));
                }
            }
            let mut rt = self.vfs_rt.borrow_mut();
            rt.dps_dirty_guards.clear();
            rt.dps_cowfs.clear();
        }
        let ctx = Rc::clone(&self.vfs_rt.borrow().cowfs_ctx);
        let dm_reg = self.vfs_rt.borrow().dm_reg.clone();
        let outcome = crate::remote_volume_bridge::close_for_shutdown(&ctx, async |finish| {
            if finish {
                let root_cred = Cred::root();
                for dev in dm_reg.list_devices().into_iter().rev() {
                    match dm_reg.remove_mapping(&root_cred, &dev.name).await {
                        Ok(()) | Err(Errno::ENOENT | Errno::EBUSY) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            let Some(fs) = cowfs else {
                return Ok(Some(crate::cowfs_bridge::CloseCleanPruneOutcome {
                    volume_uuid: String::new(),
                    forked_from: None,
                    base_epoch: 0,
                    final_epoch: 0,
                    pruned: false,
                    retained: true,
                }));
            };
            if finish {
                close_clean_with_prune_fs(&fs, base_epoch).await.map(Some)
            } else {
                // Persist local writes and keep the root available for a shutdown retry.
                fs.flush_for_suspend().await?;
                Ok(None)
            }
        })
        .await
        .map_err(|e| {
            self.vfs_rt.borrow_mut().last_shutdown = Some(json!({"clean":false, "errno":e}));
            fail(Error::from(e))
        })?;
        let Some(outcome) = outcome else {
            if let Some(marker) = shutdown_marker {
                self.vfs_rt.borrow_mut().last_shutdown = Some(marker);
            }
            return Ok(json!({ "closed": false, "pruned": false }).to_string());
        };
        let recorded = shutdown_marker.unwrap_or_else(|| json!({ "clean": true }));
        let clean = recorded
            .get("clean")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mut rt = self.vfs_rt.borrow_mut();
        rt.root_dirty_guard = None;
        rt.root_cowfs = None;
        rt.last_shutdown = Some(recorded.clone());
        Ok(json!({
            "closed": true,
            "clean": clean,
            "pruned": outcome.pruned,
            "retained": outcome.retained,
            "volume_uuid": outcome.volume_uuid,
            "shutdown": recorded,
            "reboot_menu": reboot_menu,
            "factory_reset": factory_reset,
        })
        .to_string())
    }

    /// Flush dirty writes on the mounted `os-cowfs` root WITHOUT closing the volume or releasing
    /// its writer lock, for resumable bfcache suspension (`pagehide` with `event.persisted === true`,
    /// Codex Finding #16). Does not mutate unmodified ephemeral forks.
    pub async fn flush_root(&self) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let (cowfs, esp_cowfs, dps_cowfs, homed_state) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.root_cowfs.clone(),
                rt.esp_cowfs.clone(),
                rt.dps_cowfs.clone(),
                Rc::clone(&rt.homed_state),
            )
        };
        crate::homed_bridge::commit_all_active_homed(&homed_state)
            .await
            .map_err(crate::vfs_engine::map_errno)?;
        if let Some(esp) = esp_cowfs {
            esp.flush_for_suspend()
                .await
                .map_err(crate::vfs_engine::map_errno)?;
        }
        for dps in dps_cowfs {
            dps.flush_for_suspend()
                .await
                .map_err(crate::vfs_engine::map_errno)?;
        }
        let Some(fs) = cowfs else {
            return Ok(json!({ "flushed": false }).to_string());
        };
        let before_epoch = fs.current_head().epoch;
        let head = fs
            .flush_for_suspend()
            .await
            .map_err(|e| fail(Error::from(e)))?;
        Ok(json!({
            "flushed": head.epoch != before_epoch,
            "epoch": head.epoch,
            "volume_uuid": head.volume.0,
        })
        .to_string())
    }

    /// Return current Cloud / Cluster Sign-In status (ZERO network RPCs).
    pub fn cloud_status(&self) -> String {
        self.cloud_status_json().to_string()
    }

    /// Worker-private credential for the authenticated local login's relay calls.
    pub fn relay_credential(&self, uid: u32) -> Result<String, JsValue> {
        let st = self.state.borrow();
        let cs = st
            .cloud_session
            .as_ref()
            .filter(|cs| {
                st.account.signed_in
                    && st.account.uid == uid
                    && cs.local_uid == uid
                    && cs.login_generation == st.account_epoch
                    && cs.scope.relay
                    && !cs.revoked
            })
            .ok_or_else(|| crate::vfs_engine::map_errno(abi::Errno::EACCES))?;
        Ok(json!({"X-Process-Token": cs.page_token, "X-OS-Instance": st.instance_id}).to_string())
    }

    /// Explicitly attach a Cloud / Cluster service session AFTER `/api/cloud-auth/login` has set
    /// the browser's cloud session cookie.
    /// - NEVER alters local `/etc/passwd`, local `state.account`, or local process UIDs!
    /// - Writes `/run/user/<local_uid>/cloud-creds.json` (`0600`) owned by local UID.
    /// - Mounts optional `FsType::Cloud` at `/mnt/cloud` (if `scope.cloud_fs`).
    /// - Attaches explicitly scoped remote devices (`scope.devices`).
    pub async fn cloud_sign_in(
        &self,
        cloud_user: &str,
        cloud_uid: u32,
        cloud_gid: u32,
        cloud_groups_json: Option<String>,
        scope_json: Option<String>,
    ) -> Result<String, JsValue> {
        let (start_local_uid, local_gid, expected_epoch, expected_gen) = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.pending_detach = false;
            (
                st.account.uid,
                st.account.gid,
                st.account_epoch,
                st.cloud_session_gen,
            )
        };
        self.invalidate_cloud_session();
        let _transition = self.cloud_transition.lock().await;
        let check_generation = |generation| {
            let st = self.state.borrow();
            st.cloud_session_gen == generation && st.account_epoch == expected_epoch
        };
        self.flush_pending_cloud_revocations_internal().await;
        if !check_generation(expected_gen) {
            return Err(fail(Errno::ESTALE.into()));
        }
        if cloud_user.is_empty() {
            return Err(fail(Error::because(
                Errno::EINVAL,
                "cloud_user is required",
            )));
        }
        let mut cloud_groups: Vec<u32> = match cloud_groups_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ => vec![cloud_gid],
        };
        if !cloud_groups.contains(&cloud_gid) {
            cloud_groups.push(cloud_gid);
        }
        let boot_stage = self.vfs_rt.borrow().boot_stage;
        let scope: RemoteScope = match scope_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ if boot_stage != BootStage::Stage2 => {
                return Err(fail(Error::because(
                    Errno::EINVAL,
                    "Stage 0/1 cloud sign-in requires an explicit non-wildcard boot scope",
                )));
            }
            _ => RemoteScope::full(),
        };
        validate_boot_cloud_scope(boot_stage, &scope).map_err(fail)?;

        self.state.borrow_mut().remote_attached = false;
        let (instance_id, host_proof) = ensure_remote_attached_state(&self.state)
            .await
            .map_err(fail)?;
        if !check_generation(expected_gen) {
            return Err(fail(Errno::ESTALE.into()));
        }
        let resp = service_auth_request(&auth_v2::Request::MintServiceCred(MintServiceCred {
            instance_id,
            host_proof,
            scope: scope.clone(),
            cloud_access: scope.cloud_fs,
            umask: 0o022,
            cgroup: None,
            generation: None,
            sudo: false,
            rbps: None,
            wbps: None,
        }))
        .await
        .map_err(fail)?;
        let issued = match resp {
            auth_v2::Response::Cred(c) => c,
            _ => {
                return Err(fail(Error::because(
                    Errno::EIO,
                    "unexpected service cred reply",
                )));
            }
        };

        let validation = if !check_generation(expected_gen) {
            Err(Errno::ESTALE.into())
        } else if issued.uid != cloud_uid {
            Err(Error::because(Errno::EACCES, "cloud subject mismatch"))
        } else if kernel::proc_table::intersect_remote_scope(&scope, &issued.scope) != issued.scope
            || validate_boot_cloud_scope(boot_stage, &issued.scope).is_err()
        {
            Err(Error::because(
                Errno::EACCES,
                "issued cloud session scope exceeds requested or boot-allowed bounds",
            ))
        } else {
            Ok(())
        };
        if let Err(e) = validation {
            revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
            return Err(fail(e));
        }
        let local_uid = start_local_uid;
        let committed_gen = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.cloud_session = Some(CloudSession {
                // Display hint only. Root login resolves a POSIX account by the issued UID.
                cloud_user: cloud_user.to_owned(),
                cloud_uid: issued.uid,
                cloud_gid: issued.gid,
                cloud_groups: issued.groups.clone(),
                local_uid,
                login_generation: expected_epoch,
                scope: issued.scope.clone(),
                page_token: issued.token.clone(),
                signed_in_at: now_secs(),
                revoked: false,
            });
            st.cloud_session_gen
        };

        // Write `/run/user/<local_uid>/cloud-creds.json` with mode `0600` (owned by local UID).
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let user_run_dir = format!("/run/user/{local_uid}");
        let _ = ensure_dir_vfs(&vfs, "/run/user", 0o755).await;
        let _ = ensure_dir_vfs(&vfs, &user_run_dir, 0o700).await;
        let _ = vfs
            .setattrat(
                INIT,
                StartAnchor::Root,
                &user_run_dir,
                &SetAttr {
                    uid: Some(local_uid),
                    gid: Some(local_gid),
                    ..SetAttr::default()
                },
                false,
            )
            .await;
        let creds_path = format!("{user_run_dir}/cloud-creds.json");
        let creds_bytes = serde_json::to_vec_pretty(&json!({
            "signed_in": true,
            "cloud_user": cloud_user,
            "cloud_uid": issued.uid,
            "scope": issued.scope,
            "signed_in_at": now_secs(),
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, &creds_path, &creds_bytes, 0o600).await;
        let _ = vfs
            .setattrat(
                INIT,
                StartAnchor::Root,
                &creds_path,
                &SetAttr {
                    uid: Some(local_uid),
                    gid: Some(local_gid),
                    ..SetAttr::default()
                },
                false,
            )
            .await;

        // Mount optional `/mnt/cloud` only once Stage 2 `/` is booted (during Stage 0/1 sign-in,
        // Stage 1 may be about to mount a Cloud sysroot directly as `/`!).
        let in_stage2 = self.vfs_rt.borrow().boot_stage == BootStage::Stage2;
        self.check_committed_sign_in(committed_gen, expected_epoch)
            .await?;
        if in_stage2 && issued.scope.cloud_fs {
            let _ = self.mount_cloud_fs_internal().await;
        }
        // Attach requested remote devices (`archive`, `media`, `snd`).
        for dev in &issued.scope.devices {
            self.check_committed_sign_in(committed_gen, expected_epoch)
                .await?;
            if vfs::devfs::REMOTE_DEVICE_DRIVERS.contains(&dev.as_str()) {
                let _ = self.attach_remote_device(dev, None, "browser").await;
            }
        }

        self.check_committed_sign_in(committed_gen, expected_epoch)
            .await?;
        Ok(self.cloud_status_json().to_string())
    }

    /// Explicitly sign out of Cloud / Cluster:
    /// - Clears local authority IMMEDIATELY (unmounts `/mnt/cloud`, detaches all remote devices,
    ///   drops active tokens from `LocalProcessTable`, removes `/run/user/<uid>/cloud-creds.json`).
    /// - Retains pending remote token revocations and instance detach until acknowledged by the
    ///   server (Codex Finding #27 — never drops pending revocations before network ack!).
    /// - NEVER kills, signals, or logs out any local process or local account!
    pub async fn cloud_sign_out(&self) -> Result<String, JsValue> {
        let is_cloud_root = self
            .vfs_rt
            .borrow()
            .vfs
            .system_namespace()
            .borrow()
            .root_entry()
            .slot
            .backing
            .fstype
            == FsType::Cloud;
        let (local_uid, generation) = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.pending_detach |= st.remote_attached || st.attachment_lock.try_lock().is_none();
            (st.account.uid, st.cloud_session_gen)
        };
        // Codex M4: Even when root is `FsType::Cloud`, ALWAYS invalidate local cloud session
        // authority, drop active remote tokens, unlink `/run/user/<uid>/cloud-creds.json`, and
        // flush pending revocations BEFORE returning `EBUSY` so a CloudFS root tab can never
        // retain stale/revoked credentials after rotation or logout!
        self.invalidate_cloud_session();
        let _transition = self.cloud_transition.lock().await;
        if self.state.borrow().cloud_session_gen != generation {
            return Err(fail(Errno::ESTALE.into()));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let _ = vfs
            .unlinkat(
                INIT,
                StartAnchor::Root,
                &format!("/run/user/{local_uid}/cloud-creds.json"),
                false,
            )
            .await;

        let _ = self.flush_pending_cloud_revocations_internal().await;
        if is_cloud_root {
            return Err(fail(Error::because(
                Errno::EBUSY,
                "Switch root or reboot before signing out of a CloudFS root.",
            )));
        }
        Ok(self.cloud_status_json().to_string())
    }

    async fn flush_pending_cloud_revocations_internal(&self) -> bool {
        if crate::cloudfs::installed("serviceAuthPost").is_err() {
            let st = self.state.borrow();
            return st.pending_revocations.is_empty() && !st.pending_detach;
        }
        let (instance_id, host_proof, pending_tokens, want_detach, generation, lock) = {
            let st = self.state.borrow();
            (
                st.instance_id.clone(),
                st.host_proof.clone(),
                st.pending_revocations.clone(),
                st.pending_detach,
                st.cloud_session_gen,
                st.attachment_lock.clone(),
            )
        };
        // Let any in-flight `/api/overlay/detach` complete before revoking tokens or detaching instance.
        self.flush_overlay_detaches().await;
        for chunk in pending_tokens.chunks(auth_v2::TOKENS_MAX.max(1)) {
            let ok = service_auth_request(&auth_v2::Request::RevokeTokens(auth_v2::RevokeTokens {
                instance_id: instance_id.clone(),
                host_proof: host_proof.clone(),
                tokens: chunk.to_vec(),
            }))
            .await
            .is_ok();
            if ok {
                let mut st = self.state.borrow_mut();
                for tok in chunk {
                    st.stripped_control_tokens.remove(tok);
                }
                st.pending_revocations.retain(|t| !chunk.contains(t));
            }
        }
        let _guard = lock.lock().await;
        if want_detach
            && self.state.borrow().cloud_session_gen == generation
            && self.state.borrow().pending_detach
        {
            let detach_ok =
                service_auth_request(&auth_v2::Request::DetachInstance(DetachInstance {
                    instance_id,
                    host_proof,
                }))
                .await
                .is_ok();
            if detach_ok && self.state.borrow().cloud_session_gen == generation {
                let mut st = self.state.borrow_mut();
                st.pending_detach = false;
                st.remote_attached = false;
            }
        }
        let st = self.state.borrow();
        st.pending_revocations.is_empty() && !st.pending_detach
    }

    /// Retry any queued remote token revocations and instance detach left over from an offline
    /// or transiently failed `cloud_sign_out` (Codex Finding #27).
    pub async fn flush_pending_cloud_revocations(&self) -> Result<String, JsValue> {
        let _ = self.flush_pending_cloud_revocations_internal().await;
        Ok(self.cloud_status_json().to_string())
    }

    /// Worker-internal credential bridge for `AccountPortal` (`B2`/`B3`) and `vault_rotate_volume_dek`
    /// (`H13`). Raw tokens MUST remain strictly inside the dedicated kernel Worker (`client.js` /
    /// `vault-host.js`) and MUST NEVER be returned to page JS.
    pub async fn cloud_mint_portal_auth(
        &self,
        kind: String,
        pid: Option<u32>,
        expected_uid: Option<u32>,
        volume_id: Option<String>,
        force_refresh: bool,
    ) -> Result<String, JsValue> {
        let is_volumes = match kind.as_str() {
            "cloud_control" => false,
            "volumes" => true,
            _ => {
                return Ok(json!({
                    "ok": false,
                    "status": 400,
                    "errno": "EINVAL",
                    "error": "invalid portal auth kind",
                })
                .to_string());
            }
        };
        let (gen_before, account_epoch, cs) = {
            let st = self.state.borrow();
            let Some(cs) = st.cloud_session.clone() else {
                let status = if expected_uid.is_some() { 409 } else { 401 };
                let err = if expected_uid.is_some() {
                    "cloud_session_changed"
                } else {
                    "not signed into Cloud"
                };
                return Ok(json!({ "ok": false, "status": status, "error": err }).to_string());
            };
            if cs.revoked || st.pending_detach {
                return Ok(json!({
                    "ok": false,
                    "status": if expected_uid.is_some() { 409 } else { 401 },
                    "error": if expected_uid.is_some() { "cloud_session_changed" } else { "cloud session revoked" },
                })
                .to_string());
            }
            if expected_uid.is_some_and(|want| want != cs.cloud_uid) {
                return Ok(json!({
                    "ok": false,
                    "status": 409,
                    "error": "cloud_session_changed",
                })
                .to_string());
            }
            (st.cloud_session_gen, st.account_epoch, cs)
        };

        if let Some(pid) = pid {
            if force_refresh {
                {
                    let mut st = self.state.borrow_mut();
                    let prev_tok = st
                        .table
                        .proc(pid)
                        .and_then(|p| p.cred.remote.as_ref().map(|r| r.token.clone()));
                    if let Some(tok) = prev_tok {
                        st.clear_remote_for_refresh_preserving_ceiling(pid, &tok);
                    }
                }
                self.sync_vfs_proc_creds(pid);
            }
            let mint_kind = if is_volumes {
                crate::ServiceMintKind::Volumes
            } else {
                crate::ServiceMintKind::CloudControl
            };
            let rem = match crate::mint_for_service(&self.state, pid, mint_kind).await {
                Ok(r) => r,
                Err(err) => {
                    let st = self.state.borrow();
                    let changed = st.cloud_session_gen != gen_before
                        || st.cloud_session.as_ref().is_none_or(|c| {
                            c.revoked || expected_uid.is_some_and(|want| want != c.cloud_uid)
                        });
                    if changed && expected_uid.is_some() {
                        return Ok(json!({
                            "ok": false,
                            "status": 409,
                            "error": "cloud_session_changed",
                        })
                        .to_string());
                    }
                    let status = match err.errno {
                        Errno::ENOTCONN => 401,
                        Errno::EACCES | Errno::EPERM => 403,
                        Errno::ESTALE => 409,
                        _ => 502,
                    };
                    return Ok(json!({
                        "ok": false,
                        "status": status,
                        "errno": format!("{:?}", err.errno),
                        "error": err.detail.unwrap_or_else(|| "Permission denied.".into()),
                    })
                    .to_string());
                }
            };
            self.sync_vfs_proc_creds(pid);
            if is_volumes {
                if !rem.scope.volumes {
                    return Ok(json!({
                        "ok": false,
                        "status": 403,
                        "errno": "EACCES",
                        "error": "process scope does not include volumes",
                    })
                    .to_string());
                }
                if let Some(ref vol) = volume_id
                    && !rem.scope.volume_ids.is_empty()
                    && !rem.scope.volume_ids.iter().any(|v| v == vol)
                {
                    return Ok(json!({
                        "ok": false,
                        "status": 403,
                        "errno": "EACCES",
                        "error": "process scope does not include target volume",
                    })
                    .to_string());
                }
            }
            let (valid, inst_id) = {
                let st = self.state.borrow();
                let ok = st.cloud_session_gen == gen_before
                    && st.account_epoch == account_epoch
                    && !st.pending_detach
                    && st.cloud_session.as_ref().is_some_and(|cur| {
                        !cur.revoked
                            && cur.cloud_uid == cs.cloud_uid
                            && cur.cloud_uid == rem.uid
                            && expected_uid.is_none_or(|want| want == rem.uid)
                    });
                (ok, st.instance_id.clone())
            };
            if !valid || inst_id.is_empty() {
                return Ok(json!({
                    "ok": false,
                    "status": 409,
                    "error": "cloud_session_changed",
                })
                .to_string());
            }
            return Ok(json!({
                "ok": true,
                "token": rem.token,
                "instance_id": inst_id,
                "uid": rem.uid,
                "cloud_session_gen": gen_before,
                "ephemeral": false,
            })
            .to_string());
        }

        // Unscoped page call (no initiating surface PID): allowed ONLY for direct vault volume
        // rotation calls (`kind == "volumes"`), deriving a narrowly scoped volume credential bound
        // to the active CloudSession instance.
        if !is_volumes {
            return Ok(json!({
                "ok": false,
                "status": 403,
                "errno": "EACCES",
                "error": "cloud_control portal auth requires an initiating process PID",
            })
            .to_string());
        }
        if !cs.scope.volumes {
            return Ok(json!({
                "ok": false,
                "status": 403,
                "errno": "EACCES",
                "error": "cloud session scope does not include volumes",
            })
            .to_string());
        }
        if let Some(ref vol) = volume_id
            && !cs.scope.volume_ids.is_empty()
            && !cs.scope.volume_ids.iter().any(|v| v == vol)
        {
            return Ok(json!({
                "ok": false,
                "status": 403,
                "errno": "EACCES",
                "error": "cloud session scope does not include target volume",
            })
            .to_string());
        }
        let (instance_id, host_proof) = match crate::ensure_remote_attached_state(&self.state).await
        {
            Ok(pair) => pair,
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "status": if err.errno == Errno::ENOTCONN { 401 } else { 403 },
                    "errno": format!("{:?}", err.errno),
                    "error": err.detail.unwrap_or_else(|| "cannot attach remote instance".into()),
                })
                .to_string());
            }
        };
        let requested_scope = build_direct_vault_volume_scope(&cs.scope, volume_id);
        let mint_req = auth_v2::Request::MintServiceCred(auth_v2::MintServiceCred {
            instance_id: instance_id.clone(),
            host_proof,
            scope: requested_scope,
            cloud_access: false,
            umask: 0o022,
            cgroup: None,
            generation: None,
            sudo: false,
            rbps: None,
            wbps: None,
        });
        let issued = match service_auth_request(&mint_req).await {
            Ok(auth_v2::Response::Cred(c)) => c,
            Ok(_) => {
                return Ok(json!({
                    "ok": false,
                    "status": 502,
                    "errno": "EIO",
                    "error": "unexpected service-auth response",
                })
                .to_string());
            }
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "status": if err.errno == Errno::ENOTCONN { 401 } else { 403 },
                    "errno": format!("{:?}", err.errno),
                    "error": err.detail.unwrap_or_else(|| "failed minting volume credential".into()),
                })
                .to_string());
            }
        };
        let valid = {
            let mut st = self.state.borrow_mut();
            let ok = st.remote_attached
                && st.cloud_session_gen == gen_before
                && st.account_epoch == account_epoch
                && !st.pending_detach
                && st.cloud_session.as_ref().is_some_and(|cur| {
                    !cur.revoked
                        && cur.cloud_uid == cs.cloud_uid
                        && cur.cloud_uid == issued.uid
                        && expected_uid.is_none_or(|want| want == issued.uid)
                });
            if ok {
                st.volume_tokens.insert(issued.token.clone());
            }
            ok
        };
        if !valid {
            crate::revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
            return Ok(json!({
                "ok": false,
                "status": 409,
                "error": "cloud_session_changed",
            })
            .to_string());
        }
        Ok(json!({
            "ok": true,
            "token": issued.token,
            "instance_id": instance_id,
            "uid": issued.uid,
            "cloud_session_gen": gen_before,
            "ephemeral": true,
        })
        .to_string())
    }

    /// Release and revoke an ephemeral volume credential created by `cloud_mint_portal_auth`.
    pub async fn cloud_release_portal_token(&self, token: String) -> Result<(), JsValue> {
        if token.is_empty() {
            return Ok(());
        }
        let removed = self.state.borrow_mut().volume_tokens.remove(&token);
        if removed {
            crate::revoke_remote_tokens_state(&self.state, vec![token]).await;
        }
        Ok(())
    }

    /// Explicitly attach a multi-sysroot Cloud target (`cloudfs`, `cowfs`, or `oci`) into the
    /// live mount namespaces (at `/mnt/sysroots/<org>/<ns>/<slug>` or `/mnt/cloud` for default).
    pub async fn attach_cloud_sysroot(&self, args_json: String) -> Result<String, JsValue> {
        let req: abi::sysroot::CloudAttachSysrootReq = serde_json::from_str(&args_json)
            .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?;
        let resp = self
            .attach_cloud_sysroot_internal(None, req)
            .await
            .map_err(fail)?;
        serde_json::to_string(&resp)
            .map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    /// Revoke active `ServiceAuth v2` remote tokens on the server while keeping `/mnt/cloud`
    /// mounted and all local processes alive (verifies non-fatal remote revocation -> `EACCES`).
    pub async fn revoke_cloud_tokens_only(&self) -> Result<String, JsValue> {
        let revoked_session = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.cloud_session.clone().map(|mut cs| {
                cs.revoked = true;
                cs.page_token.clear();
                cs
            })
        };
        // Retain the optional mount for the revoke-only API.
        self.invalidate_cloud_credentials_only();
        self.state.borrow_mut().cloud_session = revoked_session;
        let count = self.state.borrow().pending_revocations.len();
        self.flush_pending_cloud_revocations_internal().await;
        Ok(json!({ "revoked": count }).to_string())
    }

    // -------------------------------------------------------------------------
    // Standalone Two-Stage Offline Boot (`console-window.js`, Codex Findings #2 & #10):
    // Drives real Stage 1 `/init` (`early_init.wasm`) -> `switch_root` -> Stage 2 `/usr/bin/init`
    // (`init.wasm`) through the executor as PID 1, then attaches console operations to a separate
    // non-PID-1 login process & local `/dev/pts/0` PTY.
    // -------------------------------------------------------------------------

    /// Stage 0 -> Stage 1 setup for standalone offline boot on `Kernel`:
    /// replaces Stage 1 `tmpfs` with verified `Kind::Initramfs`, mounts Stage 1 `/usr`, prepares
    /// `/sysroot` (`os-cowfs` / `snapshot` / `ephemeral`), `/sysroot/usr`, `/sysroot/tmp`, `/dev/vd0`,
    /// `/run/os/boot-profile.json`, and `/run/os/root` — leaving `/` as Stage 1 `tmpfs` so the
    /// executor runs the real packaged `/init` -> `switch_root` -> `/usr/bin/init` chain as PID 1!
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1_standalone(
        &self,
        store: JsValue,
        boot_profile_json: String,
        initramfs_json: String,
        root_template_json: String,
        base_json: String,
        extensions_json: JsValue,
        boot_opts_json: Option<String>,
    ) -> Result<String, JsValue> {
        let _esp_guard = self.esp_lock.lock().await;
        let mut attempt = Stage1BootAttempt::default();
        let res = self
            .boot_stage1_standalone_inner(
                store,
                boot_profile_json,
                initramfs_json,
                root_template_json,
                base_json,
                extensions_json,
                boot_opts_json,
                &mut attempt,
            )
            .await;
        if let Err(e) = attempt.cleanup(self).await {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(recovery) = &mut rt.recovery {
                recovery
                    .message
                    .push_str(&format!(" (boot cleanup: {e:?})"));
                drop(rt);
                return Ok(self.standalone_status_json().to_string());
            }
            return Err(fail(Error::from(e)));
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn boot_stage1_standalone_inner(
        &self,
        store: JsValue,
        boot_profile_json: String,
        initramfs_json: String,
        root_template_json: String,
        base_json: String,
        extensions_json: JsValue,
        boot_opts_json: Option<String>,
        attempt: &mut Stage1BootAttempt,
    ) -> Result<String, JsValue> {
        let boot_opts: Option<BootVfsOptions> = boot_opts_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| {
                fail(Error::because(
                    Errno::EINVAL,
                    format!("invalid boot_opts_json: {e}"),
                ))
            })?;
        let security =
            ParsedKernelBootSecurity::from_opts_json(boot_opts_json.as_deref()).map_err(fail)?;
        let mut profile: BootProfile = serde_json::from_str(&boot_profile_json).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid boot profile: {e}"),
            ))
        })?;
        profile.validate().map_err(|e| fail(Error::from(e)))?;

        security
            .verify_mounted_initramfs_bytes(initramfs_json.as_bytes())
            .map_err(|_| {
                fail(Error::because(
                    Errno::EACCES,
                    "initramfs image SHA-384 does not match authenticated release.initramfs",
                ))
            })?;
        let initramfs = Image::parse(initramfs_json.as_bytes()).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid initramfs: {e}"),
            ))
        })?;
        let root_template = Image::parse(root_template_json.as_bytes()).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid root_template: {e}"),
            ))
        })?;
        let base = Image::parse(base_json.as_bytes())
            .map_err(|e| fail(Error::because(Errno::EINVAL, format!("invalid base: {e}"))))?;
        if initramfs.kind != Kind::Initramfs
            || root_template.kind != Kind::RootTemplate
            || base.kind != Kind::Base
        {
            return Err(fail(Error::from(Errno::EINVAL)));
        }
        let mut extensions = Vec::new();
        if !extensions_json.is_undefined() && !extensions_json.is_null() {
            let arr = js_sys::Array::from(&extensions_json);
            for i in 0..arr.length() {
                let text = arr.get(i).as_string().ok_or_else(|| {
                    fail(Error::because(
                        Errno::EINVAL,
                        "extensions_json must be string array",
                    ))
                })?;
                extensions.push(Image::parse(text.as_bytes()).map_err(|e| {
                    fail(Error::because(
                        Errno::EINVAL,
                        format!("invalid extension: {e}"),
                    ))
                })?);
            }
        }

        // Populate Stage 1 tmpfs `/` cleanly from verified `Kind::Initramfs` and mount Stage 1 `/usr`.
        let now = now_timespec();
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let stage1_entry_count = populate_stage1_initramfs_on_vfs(&vfs, &initramfs, now, true)
            .await
            .map_err(fail)?;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.usr_blob_paths = Rc::new(HashMap::new());
            rt.stage1_reclaimed_entries = stage1_entry_count;
            rt.boot_stage = BootStage::Stage1;
            rt.recovery = None;
            rt.banners.clear();
            rt.fsck_report = None;
        }

        // Write `/run/os/boot-profile.json` (`0444`).
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;

        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let enter_recovery = |prof: &BootProfile,
                              reason: RecoveryReason,
                              vol: Option<String>,
                              snaps: Vec<String>,
                              msg: String,
                              fsck_rep: Option<cowfs::FsckReport>| {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.boot_profile = prof.clone();
            rt.boot_stage = BootStage::Stage1Recovery;
            rt.fsck_report = fsck_rep;
            rt.recovery = Some(RecoveryState {
                reason,
                volume_uuid: vol,
                available_snapshots: snaps,
                message: msg,
            });
            drop(rt);
            self.standalone_status_json().to_string()
        };

        if profile.recovery {
            let vol = match &profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            };
            let snaps = match &vol {
                Some(v) => js_store
                    .list_snapshots(&VolumeId(v.clone()))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect(),
                None => Vec::new(),
            };
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::Requested,
                vol,
                snaps,
                "Boot profile requested Stage 1 recovery chooser.".into(),
                None,
            ));
        }

        if matches!(profile.root, RootSpec::CloudOptIn { .. }) {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EOPNOTSUPP".into(),
                    detail: "Standalone boot requires local root".into(),
                },
                None,
                Vec::new(),
                "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                    .into(),
                None,
            ));
        }

        let profile_vol_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
            RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
            RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
        };
        match js_store.format_version().await {
            Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IncompatibleFormat {
                        found_version: Some(ver),
                        expected_version: COWFS_FORMAT_VERSION,
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!(
                        "Refusing to mount or reformat incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                    ),
                    None,
                ));
            }
            Ok(_) => {}
            Err(Errno::EPROTONOSUPPORT) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IncompatibleFormat {
                        found_version: None,
                        expected_version: COWFS_FORMAT_VERSION,
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!(
                        "Refusing to mount or reformat incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                    ),
                    None,
                ));
            }
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("format version probe failed: {e:?}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to probe os-cowfs format version ({e:?})."),
                    None,
                ));
            }
        }

        // Open the independent local `/boot` ESP (`os-esp-boot-v1`) FIRST before selecting
        // or mounting `/sysroot`, resolve the single BLS entry + cmdline (`root=`, `os.usr=`,
        // `init=`), verify its kernel descriptor (`os.kernel.v3` + C2 release binding), and fail
        // closed on RO oneshot consumption (`BOOT-R3-P1-03`).
        let version = abi::boot::boot_version_for_generation(profile.generation.as_deref())
            .map_err(|e| fail(Error::because(Errno::EINVAL, e)))?;
        if let Err(e) = security.verify_before_esp() {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{e:?}"),
                    detail: format!("kernel signature verification failed: {e:?}"),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot verify kernel signature ({e:?})."),
                None,
            ));
        }
        let default_local_uuid_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };
        let explicit_entry_id = boot_opts
            .as_ref()
            .and_then(|o| o.boot_entry.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let custom_cmdline = boot_opts
            .as_ref()
            .and_then(|o| o.cmdline_override.as_deref());
        let preset = boot_opts
            .as_ref()
            .and_then(|o| o.boot_entry_override.as_ref());
        // H11 (#134): Standalone boot exclusively mounts the local ESP (`os-esp-boot-v1`).
        // Reject any `cloud:` entry ID, `cloud:` preset, or Cloud ESP coordinate option before
        // touching the local ESP filesystem.
        if let Err(detail) = validate_standalone_local_esp_request(
            explicit_entry_id,
            preset,
            boot_opts.as_ref().and_then(|o| o.cloud_esp_tenant.as_deref()),
            boot_opts
                .as_ref()
                .and_then(|o| o.cloud_esp_volume_id.as_deref()),
        ) {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: detail.clone(),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Standalone boot cannot load a Cloud ESP entry against the local ESP: {detail}"),
                None,
            ));
        }
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        let (esp_cfg, esp_binder) = bind_dirty_flush_timer(
            CowFsConfig::local_browser(clock.clone()).with_arena(ArenaConfig::fixed_32mib()),
        );
        let esp = match crate::linux_boot::open_or_create_esp_with_seed(
            js_store.clone(),
            js_store.clone(),
            default_local_uuid_hint,
            &version,
            esp_cfg,
            security.esp_seed_artifacts(),
        )
        .await
        {
            Ok(esp) => esp,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("open independent ESP {} failed: {e:?}", abi::boot::ESP_VOLUME_ID),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Cannot open independent /boot ESP ({e:?})."),
                    None,
                ));
            }
        };
        if !esp.read_only {
            attempt.esp_dirty = Some(esp_binder.attach(&esp.fs));
        }
        let esp = attempt.esp.insert(esp);
        let esp_state = match crate::linux_boot::read_esp_boot_state(
            &esp.fs,
            if preset.is_some() {
                None
            } else {
                explicit_entry_id
            },
            preset.is_some() || custom_cmdline.is_some(),
        )
        .await
        {
            Ok(state) => state,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Cannot select a BLS boot entry from the ESP: {e}"),
                    None,
                ));
            }
        };
        let primary_bls_entry = preset.unwrap_or(&esp_state.selected).clone();
        if !primary_bls_entry.source.is_local() {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: format!(
                        "selected BLS entry source {:?} does not match local ESP",
                        primary_bls_entry.source
                    ),
                },
                profile_vol_hint,
                Vec::new(),
                "Standalone boot refuses non-local BLS entries against the local ESP.".into(),
                None,
            ));
        }
        let explicit_selection =
            preset.is_some() || explicit_entry_id.is_some() || esp_state.oneshot_used;
        let esp_ro = esp.read_only;
        let (boot_ctl_after, sel_res) = {
            let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
            crate::boot_ctl::hydrate_boot_ctl_from_esp(
                &*esp.fs,
                &mut boot_ctl,
                security
                    .trust
                    .as_ref()
                    .map(|t| (t, security.trust_raw.as_deref())),
                now_secs(),
            )
            .await;
            let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                &*esp.fs,
                &mut boot_ctl,
                &primary_bls_entry,
                &esp_state.entries,
                &security.policy(),
                explicit_selection,
                now_secs(),
            )
            .await;
            (boot_ctl, res)
        };
        let (boot_state_mirror, sec_state_mirror) = (
            boot_ctl_after.boot_state.clone(),
            boot_ctl_after.security_state.clone(),
        );
        self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
        crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
            &esp.fs,
            esp_ro,
            &boot_state_mirror,
        )
        .await;
        crate::boot_ctl::write_esp_security_state_mirror_best_effort(
            &esp.fs,
            esp_ro,
            &sec_state_mirror,
        )
        .await;
        let (chosen_bls_entry, kernel_desc, attempt_selection) = match sel_res {
            Ok(triple) => triple,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    e.to_string(),
                    None,
                ));
            }
        };
        let chosen_oneshot_used =
            preset.is_none() && !attempt_selection.fallback_used && esp_state.oneshot_used;
        let standalone_uki_cowtree_pin = match parse_uki_cowtree_root_pin_digest(
            kernel_desc.expected_root_sha384.as_deref(),
            kernel_desc.expected_root_kind.as_deref(),
            security
                .binding
                .as_ref()
                .and_then(|b| b.root_template_sha384.as_deref()),
        ) {
            Ok(pin) => pin,
            Err(msg) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: "EACCES".into(),
                        detail: msg.clone(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    msg,
                    None,
                ));
            }
        };
        let mut effective_cmdline = match crate::linux_boot::resolve_boot_cmdline_strict(
            &chosen_bls_entry,
            Some(&kernel_desc),
            custom_cmdline,
            false,
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Refused invalid or conflicting UKI command line: {e}"),
                    None,
                ));
            }
        };
        let mut parsed_bls_target =
            match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                Ok(t) => t,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EINVAL".into(),
                            detail: e.clone(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Invalid BLS boot entry command line: {e}"),
                        None,
                    ));
                }
            };
        let mut explicit_snapshot: Option<(String, String)> = None;
        if !crate::linux_boot::kernel_locks_uki_cmdline(&kernel_desc)
            && preset.is_none()
            && explicit_entry_id.is_none()
            && custom_cmdline.is_none()
            && !chosen_oneshot_used
            && chosen_bls_entry.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(parsed_bls_target, abi::boot::RootTarget::CowfsLocal { .. })
        {
            match &profile.root {
                RootSpec::Ephemeral => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral rw os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target = abi::boot::RootTarget::Ephemeral;
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=cowfs:UUID={volume_uuid} ro os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    explicit_snapshot = Some((volume_uuid.clone(), snapshot.clone()));
                }
                _ => {}
            }
        }
        let mount_ddi_usr = match abi::boot::cmdline_param(&effective_cmdline, "os.usr") {
            Some(spec) => spec.trim() != "none" && !spec.trim().is_empty(),
            None => true,
        };
        if let Some(raw_init) = abi::boot::cmdline_param(&effective_cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: format!("invalid init= parameter: {raw_init}"),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Invalid init= parameter on boot cmdline: {raw_init}"),
                None,
            ));
        }
        // Phase 3 (#134) + Phase 4 (#135): Discover lex-ordered `<entry>.extra.d/` sidecars,
        // `/boot/homed-keys/*.json` pins, and `/boot/publisher-pins.json` from the same ESP, lock
        // immutable `LockedBootPolicy` + `/run/os/boot-policy.json` (`0444`), and stage verified
        // sidecars into RO `tmpfs` (zero TOCTOU!) strictly BEFORE oneshot consumption, `/sysroot`
        // mount, or any `crypttab` prompt!
        let discovered_sidecars = match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
            &*esp.fs,
            &chosen_bls_entry.id,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("invalid ESP sidecar directory: {e:?}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Refusing to boot: invalid ESP .extra.d sidecar ({e:?})."),
                    None,
                ));
            }
        };
        let esp_homed_keys_full =
            match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(&*esp.fs).await {
                Ok(k) => k,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("invalid ESP /boot/homed-keys: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP /boot/homed-keys ({e:?})."),
                        None,
                    ));
                }
            };
        let (esp_publisher_pins, esp_publisher_pins_state) =
            match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(&*esp.fs).await {
                Ok(p) => p,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("invalid ESP /boot/publisher-pins.json: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP /boot/publisher-pins.json ({e:?})."),
                        None,
                    ));
                }
            };
        let extra_sidecars: Vec<abi::boot::ExtraSidecarEntry> = discovered_sidecars
            .iter()
            .map(|s| s.entry.clone())
            .collect();
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = esp_homed_keys_full
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let locked_policy = match crate::linux_boot::build_locked_boot_policy_with_pins(
            &chosen_bls_entry,
            &kernel_desc,
            extra_sidecars,
            homed_signer_pins,
            &effective_cmdline,
        )
        .and_then(|p| {
            p.with_attempt_id(attempt_selection.attempt.attempt_id)
                .map_err(|msg| Error::because(Errno::EINVAL, msg))
        }) {
            Ok(p) => p,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Invalid Stage 1 boot policy: {e}"),
                    None,
                ));
            }
        };
        let extra_fs = match crate::linux_boot::verify_and_stage_extra_sidecars(
            &locked_policy,
            &discovered_sidecars,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        )
        .await
        {
            Ok(fs) => fs,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to stage verified ESP .extra.d sidecars: {e}"),
                    None,
                ));
            }
        };
        let lock_res = self
            .vfs_rt
            .borrow_mut()
            .boot_policy
            .lock(locked_policy.clone())
            .map(|_| ());
        if let Err(e) = lock_res {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot lock Stage 1 boot policy: {e}"),
                None,
            ));
        }
        attempt.policy_locked = true;
        if let Err(e) =
            crate::linux_boot::publish_locked_boot_policy_file(&vfs, &locked_policy).await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot publish {}: {e}", abi::boot::BOOT_POLICY_PATH),
                None,
            ));
        }
        {
            let boot_ctl_snap = {
                let rt = self.vfs_rt.borrow();
                crate::boot_ctl::BootCtlState {
                    boot_state: rt.boot_ctl.boot_state.clone(),
                    security_state: rt.boot_ctl.security_state.clone(),
                    boot_state_dirty: false,
                    security_state_dirty: false,
                    soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                    factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                    soft_reboot_plan: None,
                    pending_soft_reboot_event: None,
                    last_auto_fallback: None,
                    committed_trust_raw: None,
                    #[cfg(test)]
                    test_remote_reset_transport: None,
                }
            };
            let _ = crate::boot_ctl::publish_boot_ctl_runtime_files(&vfs, &boot_ctl_snap).await;
        }
        // Fail closed on read-only ESP oneshot consumption (`BOOT-R3-P1-03`).
        if chosen_oneshot_used
            && let Err(e) = crate::linux_boot::consume_esp_oneshot(&esp.fs, &esp_state).await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{e:?}"),
                    detail: format!("cannot consume {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH),
                },
                profile_vol_hint,
                Vec::new(),
                format!(
                    "Refusing to boot: cannot consume {} on read-only ESP ({e:?}).",
                    abi::boot::BOOT_ONESHOT_PATH
                ),
                None,
            ));
        }

        let (target_subvol, target_ro, resolved_root) = if let Some((volume_uuid, snapshot)) =
            explicit_snapshot
        {
            (
                "@".to_string(),
                true,
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                },
            )
        } else {
            match parsed_bls_target {
                abi::boot::RootTarget::Ephemeral => ("@".to_string(), false, RootSpec::Ephemeral),
                abi::boot::RootTarget::CowfsLocal {
                    volume_uuid,
                    subvol,
                    read_only,
                } => {
                    let (profile_vol, profile_writer_mode) = match &profile.root {
                        RootSpec::CowFs {
                            volume_uuid,
                            writer_mode,
                        } => (volume_uuid.clone(), *writer_mode),
                        _ => (None, BootWriterMode::ForkOnBusy),
                    };
                    let cmdline_excl = abi::boot::cmdline_param(&effective_cmdline, "rootflags")
                        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"));
                    let writer_mode = if cmdline_excl {
                        BootWriterMode::Exclusive
                    } else {
                        profile_writer_mode
                    };
                    (
                        subvol,
                        read_only,
                        RootSpec::CowFs {
                            volume_uuid: volume_uuid.or(profile_vol),
                            writer_mode,
                        },
                    )
                }
                abi::boot::RootTarget::CloudFs { .. }
                | abi::boot::RootTarget::Oci { .. }
                | abi::boot::RootTarget::RemoteCowfs { .. } => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EOPNOTSUPP".into(),
                            detail: "Standalone boot requires local root".into(),
                        },
                        None,
                        Vec::new(),
                        "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                            .into(),
                        None,
                    ));
                }
            }
        };

        let root_fs: Rc<dyn Filesystem>;
        let mut root_fstype = FsType::Cowfs;
        let root_rdonly;
        let root_source: String;
        let info: MountedRootInfo;
        let mut banners: Vec<String> = Vec::new();
        let mut fsck_report: Option<cowfs::FsckReport> = None;

        match resolved_root {
            RootSpec::CloudOptIn { .. } => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: "EOPNOTSUPP".into(),
                        detail: "Standalone boot requires local root".into(),
                    },
                    None,
                    Vec::new(),
                    "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                        .into(),
                    None,
                ));
            }
            RootSpec::Ephemeral => {
                // R4-H16 (#134): Match desktop boot fail-closed check when a signed UKI pins
                // `os.cowfs.root.sha384`.
                if let Err(err) = check_ephemeral_root_against_uki_pin(standalone_uki_cowtree_pin) {
                    let msg = err.to_string();
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: msg.clone(),
                        },
                        None,
                        Vec::new(),
                        msg,
                        fsck_report,
                    ));
                }
                let eph = Rc::new(MemFs::new(
                    FsId("tmpfs:ephemeral-root".to_string()),
                    4,
                    0,
                    0,
                    0o755,
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                ));
                if let Err(e) = populate_ephemeral_memfs(&eph, Some(&root_template)).await {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("failed to populate ephemeral root: {e:?}"),
                        },
                        None,
                        Vec::new(),
                        format!("Failed to populate ephemeral root ({e:?})."),
                        None,
                    ));
                }
                root_fs = eph as Rc<dyn Filesystem>;
                root_fstype = FsType::TmpFs;
                root_rdonly = true;
                root_source = "tmpfs:ephemeral".into();
                info = MountedRootInfo {
                    fstype: "tmpfs".into(),
                    volume_uuid: "ephemeral".into(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    first_boot_seeded: true,
                    writer_mode: BootWriterMode::ForkOnBusy,
                    mounted_at: now_secs(),
                };
            }
            RootSpec::Snapshot {
                volume_uuid,
                snapshot,
            } => {
                match js_store.format_version().await {
                    Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: Some(ver),
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!(
                                "Refusing to mount incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                            ),
                            None,
                        ));
                    }
                    Ok(_) => {}
                    Err(Errno::EPROTONOSUPPORT) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: None,
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            "Incompatible os-cowfs format version (EPROTONOSUPPORT).".into(),
                            None,
                        ));
                    }
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("format version probe failed: {e:?}"),
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!("Failed to probe format version ({e:?})."),
                            None,
                        ));
                    }
                }
                let vol_id = VolumeId(volume_uuid.clone());
                let snap_rec = match js_store.get_snapshot(&vol_id, &snapshot).await {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("snapshot {snapshot:?} unavailable: {e:?}"),
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!("Snapshot {snapshot:?} unavailable ({e:?})."),
                            None,
                        ));
                    }
                };
                let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib());
                let snap_fs = match CowFs::open(
                    Rc::clone(&js_store),
                    Rc::clone(&js_store),
                    vol_id.clone(),
                    cowfs::CowFsOpenMode::Snapshot(snapshot.clone()),
                    cfg,
                )
                .await
                {
                    Ok(fs) => Rc::new(fs),
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::CorruptVolume {
                                detail: format!("snapshot open failed: {e:?}"),
                                snapshots: vec![snapshot.clone()],
                            },
                            Some(volume_uuid),
                            vec![snapshot],
                            format!("Snapshot failed verification/open ({e:?})."),
                            None,
                        ));
                    }
                };
                if let Err(e) = verify_opened_cowfs_head_pin(
                    &snap_fs.current_head().root,
                    standalone_uki_cowtree_pin,
                ) {
                    let _ = snap_fs.close_clean().await;
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: e.to_string(),
                        },
                        Some(volume_uuid),
                        vec![snapshot],
                        e.to_string(),
                        None,
                    ));
                }
                // R2-B4: NEVER authorize `AmutableLegacyEtcResetRequired` when booting a snapshot!
                if let Err(layout_err) =
                    crate::cowfs_bridge::verify_amutable_root_layout(&snap_fs).await
                {
                    let _ = snap_fs.close_clean().await;
                    let (errno_str, detail, msg) = match layout_err {
                        crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(found_layout) => {
                            let detail = format!(
                                "Snapshot '{snapshot}' of volume '{volume_uuid}' is incompatible with '{}' layout (found {:?}); live parent root volume preserved.",
                                abi::volume::AMUTABLE_LAYOUT_V1,
                                found_layout
                            );
                            ("EINVAL".into(), detail.clone(), detail)
                        }
                        crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                            let msg = format!("Failed to verify snapshot layout: {detail}");
                            (format!("{errno:?}"), detail, msg)
                        }
                    };
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: errno_str,
                            detail,
                        },
                        Some(volume_uuid),
                        vec![snapshot],
                        msg,
                        None,
                    ));
                }
                {
                    let (vblk, dev_fs, cowfs_ctx) = {
                        let rt = self.vfs_rt.borrow();
                        (
                            Rc::clone(&rt.vblk),
                            Rc::clone(&rt.dev_fs),
                            Rc::clone(&rt.cowfs_ctx),
                        )
                    };
                    cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
                    let _ = vblk.detach("vd0");
                    let _ = vblk.attach_named(
                        "vd0",
                        Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&snap_fs))),
                    );
                    let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                    if vblk.get("vd1").is_none() {
                        let _ = vblk.attach_named(
                            "vd1",
                            Rc::new(CowFsVolumeDevice::unmounted(
                                VolumeId("scratch-vd1".to_string()),
                                Rc::clone(&js_store),
                                Rc::clone(&js_store),
                                abi::contract::WriterModel::Local,
                                abi::contract::Durability::TreeCommit,
                                Rc::new(now_timespec),
                            )),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                    }
                }
                root_fs = Rc::clone(&snap_fs) as Rc<dyn Filesystem>;
                attempt.root = Some(snap_fs);
                root_fstype = FsType::Cowfs;
                root_rdonly = true;
                root_source = format!("snapshot:{volume_uuid}@{snapshot}");
                info = MountedRootInfo {
                    fstype: "cowfs-snapshot".into(),
                    volume_uuid: format!("{volume_uuid}@{snapshot}"),
                    forked_from: None,
                    base_epoch: snap_rec.epoch,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                };
            }
            RootSpec::CowFs {
                volume_uuid,
                writer_mode,
            } => {
                let _ = target_ro;
                let open_backing_ro = locked_policy.volatile_mode;
                let base_cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib())
                    .with_subvol(&target_subvol);
                let (cfg, dirty_binder) = if open_backing_ro {
                    (base_cfg, None)
                } else {
                    let (c, b) = bind_dirty_flush_timer::<JsCowfsStore, JsCowfsStore>(base_cfg);
                    (c, Some(b))
                };
                let opened = match open_for_boot_stores_detailed_pinned(
                    Rc::clone(&js_store),
                    Rc::clone(&js_store),
                    volume_uuid.clone(),
                    writer_mode.to_cowtree_mode(),
                    open_backing_ro,
                    profile.pending_provision,
                    Some(&root_template),
                    Some(&VerifiedAssetBlobStore),
                    cfg,
                    standalone_uki_cowtree_pin,
                    crate::boot_stage::make_uuid,
                )
                .await
                {
                    Ok(res) => res,
                    Err(BootOpenError::HeadPinMismatch {
                        volume,
                        expected,
                        actual,
                    }) => {
                        let msg = format!(
                            "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                            expected.to_hex(),
                            actual.to_hex(),
                        );
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: "EACCES".into(),
                                detail: msg.clone(),
                            },
                            Some(volume),
                            Vec::new(),
                            msg,
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Corrupt { volume, report }) => {
                        let report_bytes =
                            serde_json::to_vec_pretty(&report).unwrap_or_else(|_| b"{}".to_vec());
                        let _ =
                            write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                        let detail = if report.errors.is_empty() {
                            "cowfsck reported volume corruption".into()
                        } else {
                            report.errors.join("; ")
                        };
                        let snap_vol = volume_uuid.clone().unwrap_or_else(|| volume.clone());
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(snap_vol.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::CorruptVolume {
                                detail: detail.clone(),
                                snapshots: snaps.clone(),
                            },
                            Some(snap_vol),
                            snaps,
                            format!(
                                "Stage 1 cowfsck detected corruption on volume {volume}: {detail}"
                            ),
                            Some(*report),
                        ));
                    }
                    Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: None,
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            volume_uuid,
                            Vec::new(),
                            "Incompatible os-cowfs format version (EPROTONOSUPPORT).".into(),
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Errno(Errno::EBUSY)) => {
                        let busy = volume_uuid.clone().unwrap_or_default();
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(busy.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::VolumeBusy {
                                volume_uuid: busy.clone(),
                            },
                            volume_uuid,
                            snaps,
                            format!(
                                "Volume {busy} is locked exclusively by another tab (EBUSY). Choose 'Fork & Boot' to open on an isolated copy-on-write fork."
                            ),
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Errno(e)) => {
                        if let Some(ref existing_uuid) = volume_uuid {
                            let vol_id = VolumeId(existing_uuid.clone());
                            let snaps: Vec<String> = js_store
                                .list_snapshots(&vol_id)
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            match cowfsck_volume_stores(&*js_store, &*js_store, &vol_id).await {
                                Ok(report) => {
                                    let report_bytes = serde_json::to_vec_pretty(&report)
                                        .unwrap_or_else(|_| b"{}".to_vec());
                                    let _ = write_file_vfs(
                                        &vfs,
                                        COWFSCK_REPORT_PATH,
                                        &report_bytes,
                                        0o444,
                                    )
                                    .await;
                                    let detail = if report.errors.is_empty() {
                                        format!("os-cowfs open failed: {e:?}")
                                    } else {
                                        report.errors.join("; ")
                                    };
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::CorruptVolume {
                                            detail: detail.clone(),
                                            snapshots: snaps.clone(),
                                        },
                                        Some(existing_uuid.clone()),
                                        snaps,
                                        format!(
                                            "Stage 1 cowfsck detected corruption on volume {existing_uuid}: {detail}"
                                        ),
                                        Some(report),
                                    ));
                                }
                                Err(Errno::EPROTONOSUPPORT) => {
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::IncompatibleFormat {
                                            found_version: None,
                                            expected_version: COWFS_FORMAT_VERSION,
                                        },
                                        Some(existing_uuid.clone()),
                                        Vec::new(),
                                        "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                            .into(),
                                        None,
                                    ));
                                }
                                Err(_) => {
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::CorruptVolume {
                                            detail: format!("os-cowfs open failed: {e:?}"),
                                            snapshots: snaps.clone(),
                                        },
                                        Some(existing_uuid.clone()),
                                        snaps,
                                        format!(
                                            "Stage 1 cowfsck failed on volume {existing_uuid} ({e:?})."
                                        ),
                                        None,
                                    ));
                                }
                            }
                        }
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("os-cowfs open failed: {e:?}"),
                            },
                            volume_uuid,
                            Vec::new(),
                            format!("Failed to open os-cowfs root volume ({e:?})."),
                            fsck_report,
                        ));
                    }
                };
                if let Some(ref rep) = opened.fsck_report {
                    let report_bytes =
                        serde_json::to_vec_pretty(rep).unwrap_or_else(|_| b"{}".to_vec());
                    let _ = write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                }
                if opened.fsck_report.is_some() {
                    fsck_report = opened.fsck_report;
                }
                let head_to_verify = if opened.newly_created {
                    opened.fs.current_head().root
                } else {
                    opened.initial_head_root
                };
                if let Err(e) =
                    verify_opened_cowfs_head_pin(&head_to_verify, standalone_uki_cowtree_pin)
                {
                    let _ = opened.fs.close_clean().await;
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: e.to_string(),
                        },
                        Some(opened.volume_uuid),
                        Vec::new(),
                        e.to_string(),
                        fsck_report,
                    ));
                }
                // Phase 4 (#135) Greenfield cutover: reject existing legacy mutable `/etc` roots,
                // while keeping transient I/O errors strictly as `RecoveryReason::IoError` (`R2-B4`).
                if !opened.newly_created
                    && let Err(layout_err) =
                        crate::cowfs_bridge::verify_amutable_root_layout(&opened.fs).await
                {
                    let vol_id = opened.volume_uuid.clone();
                    let _ = opened.fs.close_clean().await;
                    return match layout_err {
                        crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(found_layout) => {
                            let snaps: Vec<String> = js_store
                                .list_snapshots(&VolumeId(vol_id.clone()))
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            let msg = crate::cowfs_bridge::format_legacy_etc_message(
                                &vol_id,
                                found_layout.as_deref(),
                            );
                            Ok(enter_recovery(
                                &profile,
                                RecoveryReason::AmutableLegacyEtcResetRequired {
                                    found_layout,
                                    expected_layout: abi::volume::AMUTABLE_LAYOUT_V1.to_string(),
                                },
                                Some(vol_id),
                                snaps,
                                msg,
                                fsck_report,
                            ))
                        }
                        crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                            Ok(enter_recovery(
                                &profile,
                                RecoveryReason::IoError {
                                    errno: format!("{errno:?}"),
                                    detail: detail.clone(),
                                },
                                Some(vol_id),
                                Vec::new(),
                                format!("Failed to verify os-cowfs root layout: {detail}"),
                                fsck_report,
                            ))
                        }
                    };
                }
                if !open_backing_ro {
                    attempt.root_dirty = dirty_binder.map(|b| b.attach(&opened.fs));
                }
                root_rdonly = true;
                profile.pending_provision = false;
                persist_provisioned_cowfs_profile_root(
                    &mut profile,
                    &opened.volume_uuid,
                    writer_mode,
                    opened.first_boot_seeded,
                    false,
                );
                if let Some(ref parent) = opened.forked_from {
                    banners.push(format!(
                        "ForkOnBusy: booted on O(1) copy-on-write fork {} (parent {}); unmodified forks are pruned automatically on clean exit.",
                        opened.volume_uuid, parent
                    ));
                }
                {
                    let (vblk, dev_fs, cowfs_ctx) = {
                        let rt = self.vfs_rt.borrow();
                        (
                            Rc::clone(&rt.vblk),
                            Rc::clone(&rt.dev_fs),
                            Rc::clone(&rt.cowfs_ctx),
                        )
                    };
                    {
                        let mut ctx = cowfs_ctx.borrow_mut();
                        ctx.store = Some(Rc::clone(&js_store));
                        ctx.active_volumes
                            .insert(opened.volume_uuid.clone(), Rc::clone(&opened.fs));
                    }
                    let _ = vblk.detach("vd0");
                    let _ = vblk.attach_named(
                        "vd0",
                        Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&opened.fs))),
                    );
                    let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                    if vblk.get("vd1").is_none() {
                        let _ = vblk.attach_named(
                            "vd1",
                            Rc::new(CowFsVolumeDevice::unmounted(
                                VolumeId("scratch-vd1".to_string()),
                                Rc::clone(&js_store),
                                Rc::clone(&js_store),
                                abi::contract::WriterModel::Local,
                                abi::contract::Durability::TreeCommit,
                                Rc::new(now_timespec),
                            )),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                    }
                }
                root_source = format!("cowfs:{}", opened.volume_uuid);
                root_fs = Rc::clone(&opened.fs) as Rc<dyn Filesystem>;
                info = MountedRootInfo {
                    fstype: "cowfs".into(),
                    volume_uuid: opened.volume_uuid.clone(),
                    forked_from: opened.forked_from.clone(),
                    base_epoch: opened.base_epoch,
                    ephemeral_if_unmodified: opened.ephemeral_if_unmodified,
                    first_boot_seeded: opened.first_boot_seeded,
                    writer_mode,
                    mounted_at: now_secs(),
                };
                attempt.root = Some(opened.fs);
            }
        }

        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        let info_bytes = serde_json::to_vec_pretty(&info).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await;

        // Mount prepared root strictly RO (`MS_RDONLY | MS_NODEV`) at `/sysroot`, stage RO
        // `/.extra` & dual-verified early `confext` `/sysroot/etc` BEFORE DPS & `crypttab`,
        // mount DPS / persistent RW `/var`, `/home`, `/root` (or volatile `tmpfs`), independent
        // ESP `/sysroot/boot`, Stage 2 `/usr`, fresh `/tmp`.
        ensure_dir_vfs(&vfs, "/sysroot", 0o755)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let root_handle_for_ext = root_fs.root();
        let mut root_backing = MountBacking::new(Rc::clone(&root_fs), root_fstype);
        if let Some(ref cowfs) = attempt.root {
            root_backing = root_backing
                .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(cowfs))));
        }
        if root_rdonly {
            root_backing = root_backing.with_ceilings(true, false);
        }
        let standalone_sysroot_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(root_backing),
                None,
                &root_source,
                "/sysroot",
                MountFlags {
                    rdonly: root_rdonly,
                    nodev: root_rdonly,
                    ..MountFlags::default()
                },
                if root_rdonly {
                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV
                } else {
                    0
                },
                None,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        attempt.record_sysroot(standalone_sysroot_id);

        let preserve_unmodified = root_rdonly || info.ephemeral_if_unmodified;

        // Phase 4 (#135): Mount RO `/sysroot/.extra` and dual-verified early `confext`
        // `/sysroot/etc` `OverlayFs` (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper
        // strictly when `volatile_mode == true`) BEFORE DPS discovery, `passwd_check`, & `crypttab`!
        if let Err(e) = self
            .mount_amutable_sysroot_etc_and_extra_for_attempt(
                &vfs,
                Rc::clone(&root_fs),
                root_handle_for_ext.clone(),
                &extra_fs,
                &locked_policy,
                security.trust.clone(),
                &esp_publisher_pins,
                esp_publisher_pins_state,
                &esp_homed_keys_full,
                attempt,
            )
            .await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!("Failed to stage Phase 4 /sysroot/etc & /.extra: {e}"),
                fsck_report,
            ));
        }

        let is_snapshot_root = info.fstype == "cowfs-snapshot";
        let root_cowfs_opt = attempt.root.clone();
        let dps_usr_fs = match self
            .mount_amutable_local_state_and_dps(
                &vfs,
                &js_store,
                root_cowfs_opt.as_ref(),
                is_snapshot_root,
                &root_source,
                &info.volume_uuid,
                info.writer_mode,
                locked_policy.volatile_mode,
                mount_ddi_usr,
                attempt,
            )
            .await
        {
            Ok(u) => u,
            Err(e) => {
                let detail = e.to_string();
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: detail.clone(),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Refusing to boot: {detail}"),
                    fsck_report,
                ));
            }
        };

        for (sub, mode) in [
            ("/sysroot/proc", 0o555),
            ("/sysroot/dev", 0o755),
            ("/sysroot/run", 0o755),
            ("/sysroot/usr", 0o755),
            ("/sysroot/tmp", 0o1777),
        ] {
            let check_res = if preserve_unmodified {
                vfs.statat(INIT, StartAnchor::Root, sub, false)
                    .await
                    .and_then(|st| {
                        if st.kind() == S_IFDIR {
                            Ok(())
                        } else {
                            Err(Errno::ENOTDIR)
                        }
                    })
            } else {
                ensure_dir_vfs(&vfs, sub, mode).await
            };
            if let Err(e) = check_res {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("invalid sysroot mountpoint {sub}: {e:?}"),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Refusing to boot: {sub} is not a directory ({e:?})."),
                    fsck_report,
                ));
            }
        }

        // Mount independent ESP (`os-esp-boot-v1`) onto `/sysroot/boot` (`BOOT-R3-P1-03`, `H4`).
        // Keep `/boot` writable on non-snapshot, non-volatile boots when ESP lock is RW; enforce
        // strictly RO under `systemd.volatile=yes`!
        let esp_mount_ro = is_snapshot_root
            || locked_policy.volatile_mode
            || attempt.esp.as_ref().is_some_and(|e| e.read_only);
        {
            let esp_ref = attempt.esp.as_ref().expect("opened independent ESP");
            let boot_dir_res = if !preserve_unmodified {
                ensure_dir_vfs(&vfs, "/sysroot/boot", 0o755).await
            } else {
                vfs.statat(INIT, StartAnchor::Root, "/sysroot/boot", false)
                    .await
                    .and_then(|st| {
                        if st.kind() == S_IFDIR {
                            Ok(())
                        } else {
                            Err(Errno::ENOTDIR)
                        }
                    })
            };
            if let Err(e) = boot_dir_res {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("invalid /sysroot/boot mountpoint: {e:?}"),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Cannot mount independent ESP at /sysroot/boot ({e:?})."),
                    fsck_report,
                ));
            }
            let mut esp_backing = MountBacking::new(
                Rc::clone(&esp_ref.fs) as Rc<dyn Filesystem>,
                FsType::Cowfs,
            )
            .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                &esp_ref.fs,
            ))));
            if esp_mount_ro {
                esp_backing = esp_backing.with_ceilings(true, false);
            }
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(esp_backing),
                    None,
                    &format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                    "/sysroot/boot",
                    MountFlags {
                        rdonly: esp_mount_ro,
                        ..MountFlags::default()
                    },
                    if esp_mount_ro { mount_flags::MS_RDONLY } else { 0 },
                    None,
                )
                .await
            {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/boot failed: {e:?}"),
                        },
                        Some(info.volume_uuid),
                        Vec::new(),
                        format!("Cannot mount independent ESP at /sysroot/boot ({e:?})."),
                        fsck_report,
                    ));
                }
            }
        }

        // H10 (#134): Check `/sysroot<init_path>` strictly BEFORE composing/overlaying the
        // packaged `/usr` DDI so default `os.usr` never masks an imported native ELF (`\x7fELF`)
        // or non-Wasm `/usr/bin/init` (`ENOEXEC`), matching desktop Stage 1 boot.
        let standalone_init_path = abi::boot::parse_init_from_cmdline(&effective_cmdline);
        if let Err(init_err) =
            validate_stage2_init_in_sysroot_detailed(&vfs, &standalone_init_path).await
            && init_err.errno == Errno::ENOEXEC
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "ENOEXEC".into(),
                    detail: format!(
                        "errno=ENOEXEC, init={standalone_init_path}, reason={}",
                        init_err.message
                    ),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!(
                    "Root filesystem is not bootable (ENOEXEC): {}.",
                    init_err.message
                ),
                fsck_report,
            ));
        }

        // Compose Stage 2 `/usr` strictly from verified Release v2 `base` + `extensions`
        // unless the BLS cmdline specified `os.usr=none` (in which case mount DPS `usr` or native `/usr`).
        if mount_ddi_usr {
            let stage2_usr_entries =
                crate::release_v2::compose_system_image_entries(&base, &extensions)
                    .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?;
            let stage2_usr_fs = ImageFs::new(
                FsId("image:stage2-usr".to_string()),
                true,
                now,
                stage2_usr_entries,
                VerifiedAssetBlobStore,
            )
            .map_err(|e| fail(Error::from(e)))?;
            let usr_subroot = stage2_usr_fs
                .handle_at("/usr")
                .map(|h| (h, "/usr".to_string()))
                .ok_or_else(|| fail(Error::from(Errno::ENOENT)))?;
            self.mount_stage2_usr_with_ext_base(
                &vfs,
                Rc::new(stage2_usr_fs) as Rc<dyn Filesystem>,
                Some(usr_subroot),
                "usr",
                FsType::Image,
                locked_policy.volatile_mode,
                attempt,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        } else if let Some(dps_usr) = dps_usr_fs {
            self.mount_stage2_usr_with_ext_base(
                &vfs,
                dps_usr as Rc<dyn Filesystem>,
                None,
                "dps-usr",
                FsType::Cowfs,
                locked_policy.volatile_mode,
                attempt,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        } else if let Some(base_usr) = crate::ext_bridge::lookup_base_dir_layer_at(
            Rc::clone(&root_fs),
            &root_handle_for_ext,
            "usr",
        )
        .await
        .map_err(|e| fail(Error::from(e)))?
        {
            let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
            ext_state
                .borrow_mut()
                .set_base_layer("/usr", base_usr.clone());
            if locked_policy.volatile_mode
                && let Ok(u) = crate::ext_bridge::make_ephemeral_volatile_upper(
                    "usr",
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                )
                .await
            {
                ext_state
                    .borrow_mut()
                    .volatile_uppers
                    .insert("/usr".to_string(), u.clone());
                if let Ok((ov_backing, ov_flags, ov_locked)) =
                    crate::ext_bridge::build_hierarchy_overlay("/usr", vec![base_usr], Some(u))
                    && let Ok(id) = vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&ov_backing),
                            None,
                            "overlay",
                            "/sysroot/usr",
                            ov_flags,
                            ov_locked,
                            None,
                        )
                        .await
                {
                    attempt.record_mount(id);
                    ext_state
                        .borrow_mut()
                        .record_overlay_mount("/usr", id, ov_backing);
                }
            }
        }

        // Fresh `tmpfs` (`01777`, `nosuid,nodev`) at `/sysroot/tmp`.
        let tmp_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage2-tmp".to_string()),
            3,
            0,
            0,
            0o1777,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let tmp_root = tmp_fs.root();
        let _ = tmp_fs
            .setattr(
                &root_cred,
                &tmp_root,
                &SetAttr {
                    mode: Some(0o1777),
                    ..SetAttr::default()
                },
            )
            .await;
        let tmp_backing = Rc::new(MountBacking::new(tmp_fs, FsType::TmpFs));
        let tmp_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                tmp_backing,
                None,
                "tmpfs",
                "/sysroot/tmp",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        attempt.record_mount(tmp_id);

        // Mount writable `tmpfs` (`0755 root:root`, `nosuid,nodev`) at `/sysroot/mnt` (`#1338` #2).
        if vfs
            .statat(INIT, StartAnchor::Root, "/sysroot/mnt", false)
            .await
            .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            let mnt_id = crate::linux_boot::mount_writable_mnt_tmpfs(
                &vfs,
                "/sysroot/mnt",
                "stage2-mnt",
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
            attempt.record_mount(mnt_id);
        }

        // Validate `/sysroot/etc/passwd` + `default_user` BEFORE launching `/init` -> `switch_root`
        // (Codex Finding #24: never synthesize hardcoded UID 1000 `wheel`!).
        let passwd_check: Result<(), String> = async {
            let p_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/sysroot/etc/passwd",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .map_err(|e| format!("failed to open /sysroot/etc/passwd: {}", e.text()))?;
            let mut p_buf = Vec::new();
            let mut off = 0u64;
            let mut chunk = vec![0u8; 16384];
            loop {
                let n = vfs
                    .pread(INIT, p_fd, &mut chunk, off)
                    .await
                    .map_err(|e| format!("failed to read /sysroot/etc/passwd: {}", e.text()))?;
                if n == 0 {
                    break;
                }
                p_buf.extend_from_slice(&chunk[..n]);
                off += n as u64;
            }
            let _ = vfs.close(INIT, p_fd).await;
            let text = std::str::from_utf8(&p_buf)
                .map_err(|_| "/etc/passwd is not valid UTF-8".to_string())?;
            let entries = kernel::accounts::parse_passwd(text)
                .map_err(|e| format!("invalid /etc/passwd: {e}"))?;
            if !entries.iter().any(|e| e.name == profile.default_user) {
                return Err(format!(
                    "configured default_user {:?} not found in /etc/passwd",
                    profile.default_user
                ));
            }
            Ok(())
        }
        .await;
        if let Err(detail) = passwd_check {
            self.apply_account_update(LocalAccount::signed_out_nobody());
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::AccountResolutionFailed {
                    default_user: profile.default_user.clone(),
                    detail: detail.clone(),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!("Refusing to auto-login synthetic user: {detail}"),
                fsck_report,
            ));
        }

        // Phase 4 (#135): NEVER run `seed_local_tables` against sealed RO `/sysroot/etc`!
        // Publish the resolved ESP BLS entry to `/run/os/boot-entry.json` and `/proc/cmdline`,
        // and auto-unlock keyfile-backed `/etc/crypttab` volumes BEFORE launching `/init` -> `switch_root`.
        let dm_reg = self.vfs_rt.borrow().dm_reg.clone();
        let active_boot_entry = match crate::linux_boot::publish_active_boot_entry_tracked_with_policy(
            &vfs,
            &dm_reg,
            "/sysroot",
            &chosen_bls_entry,
            &effective_cmdline,
            chosen_oneshot_used,
            &version,
            kernel_desc,
            &locked_policy,
        )
        .await
        {
            Ok((mut active, unlocked_mappers)) => {
                if attempt_selection.fallback_used {
                    active.fallback_used = true;
                    if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
                        let _ = crate::boot_ctl::write_vfs_file_ro(
                            &vfs,
                            abi::boot::ACTIVE_BOOT_ENTRY_PATH,
                            &bytes,
                            0o444,
                        )
                        .await;
                    }
                }
                attempt.crypt_mappers = unlocked_mappers;
                active
            }
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    e.to_string(),
                    fsck_report,
                ));
            }
        };

        // Commit Stage 1 attempt handles cleanly into live kernel state (disarming cleanup).
        attempt.clear_sysroot_handoff();
        attempt.crypt_mappers.clear();
        attempt.policy_locked = false;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.root_cowfs = attempt.root.take();
            rt.root_dirty_guard = attempt.root_dirty.take();
            rt.dps_cowfs = std::mem::take(&mut attempt.dps);
            rt.dps_dirty_guards = std::mem::take(&mut attempt.dps_dirty);
            rt.esp_mount_read_only = esp_mount_ro;
            rt.esp_cowfs = attempt.esp.take().map(|e| e.fs);
            rt.esp_dirty_guard = attempt.esp_dirty.take();
            rt.try_set_active_boot_entry(active_boot_entry).map_err(fail)?;
            rt.mounted_root = Some(info);
            rt.boot_profile = profile;
            rt.boot_stage = BootStage::Stage1;
            rt.recovery = None;
            rt.banners = banners;
            rt.fsck_report = fsck_report;
            rt.usr_fs_id = if mount_ddi_usr {
                FsId("image:stage2-usr".to_string())
            } else {
                FsId(format!(
                    "native-usr:{}",
                    rt.mounted_root
                        .as_ref()
                        .map(|m| m.volume_uuid.as_str())
                        .unwrap_or("root")
                ))
            };
            rt.usr_blob_paths = Rc::new(HashMap::new());
            rt.trusted_service_digests = extract_service_digests_from_image(&base);
        }
        Ok(self.standalone_status_json().to_string())
    }

    /// Resolve the actual Stage 2 login before PID 1 launches its user manager.
    pub async fn standalone_prepare_login(&self) -> Result<(), JsValue> {
        let (vfs, user) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), rt.boot_profile.default_user.clone())
        };
        let account = self
            .resolve_local_user_account(&vfs, &user)
            .await
            .map_err(crate::vfs_engine::map_errno)?;
        self.apply_account_update(account);
        Ok(())
    }

    /// Finalize standalone Stage 2 AFTER PID 1 (`/init` -> `switch_root` -> `/usr/bin/init`) has
    /// pivoted `/` and reached `/run/os/boot-healthy`: resolves `default_user` from `/etc/passwd`,
    /// allocates a local PTY `/dev/pts/0`, and spawns a separate non-PID-1 console login process
    /// (`console_pid != 1`) in `LocalProcessTable` + `Vfs` (Codex Findings #2 & #24).
    pub async fn standalone_finalize_stage2(&self, host: &str) -> Result<String, JsValue> {
        let (vfs, default_user, ext_state) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                rt.boot_profile.default_user.clone(),
                Rc::clone(&rt.ext_state),
            )
        };
        if !ext_state.borrow().stage2_auto_merge_complete() {
            let boot_trust = ext_state
                .borrow()
                .boot_trust
                .clone()
                .or_else(crate::current_boot_trust);
            // Phase 4 R2 (`H3`): Propagate mandatory `os.sysext=` / `os.confext=` selector errors fail-closed!
            let ext_warnings = crate::ext_bridge::auto_merge_stage2_extensions(
                &vfs,
                &ext_state,
                boot_trust,
                now_secs(),
            )
            .await
            .map_err(fail)?;
            if !ext_warnings.is_empty() {
                self.vfs_rt.borrow_mut().banners.extend(ext_warnings);
            }
        }
        let account = match self.resolve_local_user_account(&vfs, &default_user).await {
            Ok(acc) => acc,
            Err(err) => {
                let detail = err.text().to_string();
                {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.boot_stage = BootStage::Stage1Recovery;
                    rt.recovery = Some(RecoveryState {
                        reason: RecoveryReason::AccountResolutionFailed {
                            default_user: default_user.clone(),
                            detail: detail.clone(),
                        },
                        volume_uuid: rt.mounted_root.as_ref().map(|r| r.volume_uuid.clone()),
                        available_snapshots: Vec::new(),
                        message: format!(
                            "Failed to resolve configured default_user {default_user:?}: {detail}"
                        ),
                    });
                }
                self.apply_account_update(LocalAccount::signed_out_nobody());
                return Ok(self.standalone_status_json().to_string());
            }
        };
        self.apply_account_update(account.clone());
        self.vfs_rt.borrow_mut().clear_negative_account_caches();
        self.refresh_local_account_caches(&vfs).await;

        // Allocate a real local PTY `/dev/pts/0` and spawn a separate non-PID-1 login process!
        let pty_index = 0u32;
        self.vfs_rt
            .borrow()
            .dev_pts
            .register_pty(pty_index, account.uid, account.gid, 0o620);
        let identity = account.identity();
        let mut spec = kernel::proc_table::SpawnSpec::new(
            account.shell.clone(),
            kernel::proc_table::LocalCred {
                identity: identity.clone(),
                umask: 0o022,
                cloud_access: false,
                allowed_remote_scope: None,
                remote: None,
            },
            if host.is_empty() { "standalone" } else { host },
        );
        spec.argv = vec![account.shell.clone()];
        spec.cwd = account.home.clone();
        spec.ppid = Some(INIT);
        spec.initial_state = abi::ProcState::Running;
        let login_pid = {
            let mut st = self.state.borrow_mut();
            let pid = st.table.spawn(spec, now_secs()).map_err(fail)?.pid;
            st.bump_proc_cred_gen(pid);
            let _ = st.table.set_tty(
                if host.is_empty() { "standalone" } else { host },
                pid,
                pty_index + 1,
                vec![0, 1, 2],
            );
            pid
        };
        let login_cred = Cred {
            identity,
            umask: 0o022,
            token: None,
        };
        vfs.spawn_process(login_pid, INIT, login_cred, None, None, None)
            .map_err(|e| fail(Error::from(e)))?;
        if vfs.chdir(login_pid, &account.home).await.is_err() {
            let _ = vfs.chdir(login_pid, "/").await;
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.console_pid = Some(login_pid);
            rt.console_pty = Some(pty_index);
            rt.console_user = Some(account.user);
            rt.console_home = Some(account.home);
            rt.console_shell = Some(account.shell);
            rt.boot_stage = BootStage::Stage2;
            rt.recovery = None;
        }
        if let Err(err) = vfs.releases().flush().await {
            let msg = format!("deferred VFS release flush failed on standalone finalize: {err:?}");
            crate::log_kernel_warn(&msg);
            self.vfs_rt.borrow_mut().banners.push(msg);
        }
        Ok(self.standalone_status_json().to_string())
    }

    fn standalone_status_json(&self) -> Value {
        let rt = self.vfs_rt.borrow();
        let st = self.state.borrow();
        let p1 = st.table.proc(INIT);
        let pid1 = p1.map(|p| {
            json!({
                "pid": p.pid,
                "ppid": p.ppid,
                "uid": p.cred.identity.id,
                "gid": p.cred.identity.group,
                "path": p.path,
                "argv": p.argv,
                "started": p.started,
                "started_ticks": p.started_ticks,
                "cwd": p.cwd,
            })
        });
        let console_proc = rt.console_pid.and_then(|cpid| {
            let p = st.table.proc(cpid)?;
            let mut groups: Vec<u32> = p.cred.identity.groups.iter().copied().collect();
            groups.sort_unstable();
            Some(json!({
                "pid": p.pid,
                "ppid": p.ppid,
                "uid": p.cred.identity.id,
                "gid": p.cred.identity.group,
                "groups": groups,
                "user": rt.console_user.clone().unwrap_or_else(|| st.account.user.clone()),
                "home": rt.console_home.clone().unwrap_or_else(|| st.account.home.clone()),
                "shell": rt.console_shell.clone().unwrap_or_else(|| st.account.shell.clone()),
                "cwd": p.cwd,
                "tty": rt.console_pty.map(|n| format!("/dev/pts/{n}")),
            }))
        });
        json!({
            "stage": rt.boot_stage,
            "instance_id": st.instance_id,
            "pid1": pid1,
            "console_proc": console_proc,
            "boot_profile": rt.boot_profile,
            "mounted_root": rt.mounted_root,
            "recovery": rt.recovery,
            "banners": rt.banners,
            "fsck_report": rt.fsck_report,
            "stage1_reclaimed_entries": rt.stage1_reclaimed_entries,
            "stage1_tmpfs_dropped": rt.stage1_fs_weak.strong_count() == 0,
        })
    }

    pub fn standalone_status(&self) -> String {
        self.standalone_status_json().to_string()
    }

    async fn standalone_effective_pid(&self, sudo: bool) -> Result<u32, Errno> {
        let (stage, console_pid, vfs) = {
            let rt = self.vfs_rt.borrow();
            (rt.boot_stage, rt.console_pid, rt.vfs.clone())
        };
        if stage != BootStage::Stage2 {
            return Ok(INIT);
        }
        let cpid = console_pid.ok_or(Errno::ESRCH)?;
        if !sudo {
            return Ok(cpid);
        }
        // Check real `/etc/sudoers` before elevating standalone console API calls!
        let (uid, sid) = {
            let st = self.state.borrow();
            let p = st.table.proc(cpid).ok_or(Errno::ESRCH)?;
            (p.cred.identity.id, p.sid)
        };
        if uid == 0 {
            return Ok(INIT);
        }
        let creds_val = self
            .eval_local_account_call(&vfs, cpid, None, false, abi::Call::Getcreds)
            .await
            .map_err(|e| e.errno)?;
        let can_sudo = creds_val
            .get("can_sudo")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let sudo_active = creds_val
            .get("sudo_active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let _ = sid;
        if can_sudo && sudo_active {
            return Ok(INIT);
        }
        // Try NOPASSWD sudo evaluation via `Call::Sudo { password: "" }`.
        self.eval_local_account_call(
            &vfs,
            cpid,
            None,
            false,
            abi::Call::Sudo {
                password: String::new(),
                revoke: false,
            },
        )
        .await
        .map_err(|e| e.errno)?;
        Ok(INIT)
    }

    pub async fn standalone_read_file(
        &self,
        path: String,
        sudo: Option<bool>,
    ) -> Result<Vec<u8>, JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fd = vfs
            .openat(pid, StartAnchor::Root, &path, abi::O_RDONLY, 0)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let mut out = Vec::new();
        let mut off = 0u64;
        let mut chunk = vec![0u8; 65_536];
        loop {
            let n = match vfs.pread(pid, fd, &mut chunk, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = vfs.close(pid, fd).await;
                    return Err(fail(Error::from(e)));
                }
            };
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
            off += n as u64;
        }
        vfs.close(pid, fd).await.map_err(|e| fail(Error::from(e)))?;
        Ok(out)
    }

    pub async fn standalone_write_file(
        &self,
        path: String,
        bytes: &[u8],
        mode: Option<u16>,
        sudo: Option<bool>,
    ) -> Result<usize, JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fd = vfs
            .openat(
                pid,
                StartAnchor::Root,
                &path,
                abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                mode.unwrap_or(0o644),
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let n = match vfs.pwrite(pid, fd, &bytes[off as usize..], off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = vfs.close(pid, fd).await;
                    return Err(fail(Error::from(e)));
                }
            };
            if n == 0 {
                let _ = vfs.close(pid, fd).await;
                return Err(fail(Error::from(Errno::EIO)));
            }
            off += n as u64;
        }
        vfs.close(pid, fd).await.map_err(|e| fail(Error::from(e)))?;
        Ok(bytes.len())
    }

    pub async fn standalone_mkdir(
        &self,
        path: String,
        mode: Option<u16>,
        sudo: Option<bool>,
    ) -> Result<(), JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.mkdirat(pid, StartAnchor::Root, &path, mode.unwrap_or(0o755))
            .await
            .map(|_| ())
            .map_err(|e| fail(Error::from(e)))
    }

    pub async fn standalone_unlink(&self, path: String, sudo: Option<bool>) -> Result<(), JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.unlinkat(pid, StartAnchor::Root, &path, false)
            .await
            .map_err(|e| fail(Error::from(e)))
    }

    pub async fn standalone_stat(
        &self,
        path: String,
        follow: Option<bool>,
        sudo: Option<bool>,
    ) -> Result<String, JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let st = vfs
            .statat(pid, StartAnchor::Root, &path, follow.unwrap_or(true))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        serde_json::to_string(&st).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_statfs(&self, path: String) -> Result<String, JsValue> {
        let pid = self
            .standalone_effective_pid(false)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sf = vfs
            .statfs(pid, StartAnchor::Root, &path)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        serde_json::to_string(&sf).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_readdir(
        &self,
        path: String,
        sudo: Option<bool>,
    ) -> Result<String, JsValue> {
        let pid = self
            .standalone_effective_pid(sudo.unwrap_or(false))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let mut names = Vec::new();
        let mut cookie = 0u64;
        loop {
            let page = vfs
                .read_dir_page(pid, StartAnchor::Root, &path, cookie, 256)
                .await
                .map_err(|e| fail(Error::from(e)))?;
            for e in page.entries {
                names.push(e.name);
            }
            match page.next_cookie {
                Some(next) if next != cookie => cookie = next,
                _ => break,
            }
        }
        serde_json::to_string(&names).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_sync_fs(&self) -> Result<String, JsValue> {
        let (cowfs, dps_cowfs, homed_state) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.root_cowfs.clone(),
                rt.dps_cowfs.clone(),
                Rc::clone(&rt.homed_state),
            )
        };
        crate::homed_bridge::commit_all_active_homed(&homed_state)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        for dps in dps_cowfs {
            let _ = dps
                .commit_tx_group()
                .await
                .map_err(|e| fail(Error::from(e)))?;
        }
        let cowfs = cowfs.ok_or_else(|| fail(Error::from(Errno::ENODEV)))?;
        let head = cowfs
            .commit_tx_group()
            .await
            .map_err(|e| fail(Error::from(e)))?;
        serde_json::to_string(&head).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_snapshot(&self, name: String) -> Result<String, JsValue> {
        let cowfs = self
            .vfs_rt
            .borrow()
            .root_cowfs
            .clone()
            .ok_or_else(|| fail(Error::from(Errno::ENODEV)))?;
        let snap = cowfs
            .create_snapshot(&name)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        serde_json::to_string(&snap).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_run_cowfsck(
        &self,
        store: JsValue,
        volume_uuid: Option<String>,
    ) -> Result<String, JsValue> {
        let uuid = volume_uuid
            .or_else(|| {
                self.vfs_rt
                    .borrow()
                    .mounted_root
                    .as_ref()
                    .map(|r| r.volume_uuid.clone())
            })
            .ok_or_else(|| fail(Error::from(Errno::ENOENT)))?;
        let js_store = JsCowfsStore { obj: store };
        let rep = cowfsck_volume_stores(&js_store, &js_store, &VolumeId(uuid))
            .await
            .map_err(|e| fail(Error::from(e)))?;
        serde_json::to_string(&rep).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
    }

    pub async fn standalone_switch_root_attempt(
        &self,
        caller_pid: u32,
        newroot: String,
        init_path: String,
    ) -> Result<(), JsValue> {
        if caller_pid != INIT {
            return Err(fail(Error::from(Errno::EPERM)));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sf = vfs
            .statfs(INIT, StartAnchor::Root, "/")
            .await
            .map_err(|e| fail(Error::from(e)))?;
        if sf.f_type != fs_magic::TMPFS_MAGIC {
            return Err(fail(Error::from(Errno::EINVAL)));
        }
        let _ = (newroot, init_path);
        Err(fail(Error::from(Errno::EINVAL)))
    }

    pub async fn standalone_rollback_fork(
        &self,
        store: JsValue,
        snapshot_name: String,
    ) -> Result<String, JsValue> {
        let source_uuid = {
            let rt = self.vfs_rt.borrow();
            if rt.boot_stage != BootStage::Stage1Recovery {
                return Err(fail(Error::from(Errno::EINVAL)));
            }
            rt.recovery
                .as_ref()
                .and_then(|r| r.volume_uuid.clone())
                .or_else(|| match &rt.boot_profile.root {
                    RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                    RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                    RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
                })
                .ok_or_else(|| fail(Error::from(Errno::ENOENT)))?
        };
        let js_store = JsCowfsStore { obj: store };
        let source_vol = VolumeId(source_uuid);
        let snap = js_store
            .get_snapshot(&source_vol, &snapshot_name)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let rolled_uuid = crate::boot_stage::make_uuid().map_err(crate::vfs_engine::map_errno)?;
        js_store
            .fork_volume(&cowtree::ForkRequest {
                source_volume: source_vol,
                source_snapshot: Some(snapshot_name),
                source_root: snap.root,
                new_volume: VolumeId(rolled_uuid.clone()),
                ephemeral_if_unmodified: false,
                created_at: now_timespec(),
            })
            .await
            .map_err(|e| fail(Error::from(e)))?;
        Ok(rolled_uuid)
    }
}

/// Derive canonical remote CowFS `(volume_id, tenant)` solely from parsed `sr:<org>:<ns>:<slug>`
/// coordinates and reject any conflicting caller-supplied hint (`BOOT-R2-P1-07`).
/// Resolved desktop Stage 1 local `RootSpec` strictly derived from `RootTarget::CowfsLocal`
/// (`#134` R2-H7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedDesktopLocalSpec {
    pub spec: RootSpec,
    pub read_only: bool,
    pub may_provision: bool,
    pub explicit_alt_uuid: bool,
}

/// Derive a desktop Stage 1 `RootSpec` strictly from a locked `RootTarget::CowfsLocal`.
/// Never allows `profile.root` (`Ephemeral`, `Snapshot`, or `CloudOptIn`) to bypass a locked
/// `os.wasm.uki` `CowfsLocal` `UUID=auto` root (`#134` R2-H7).
pub(crate) fn resolve_desktop_cowfs_local_spec(
    volume_uuid: Option<&str>,
    read_only: bool,
    profile: &BootProfile,
    explicit_snapshot: Option<&(String, String)>,
    uki_locked: bool,
) -> std::result::Result<ResolvedDesktopLocalSpec, String> {
    if !uki_locked && let Some((snap_vol, snap_name)) = explicit_snapshot {
        if !abi::auth_v2::valid_id(snap_vol) {
            return Err(snap_vol.clone());
        }
        return Ok(ResolvedDesktopLocalSpec {
            spec: RootSpec::Snapshot {
                volume_uuid: snap_vol.clone(),
                snapshot: snap_name.clone(),
            },
            read_only: true,
            may_provision: false,
            explicit_alt_uuid: false,
        });
    }
    if let Some(id) = volume_uuid {
        if !abi::auth_v2::valid_id(id) {
            return Err(id.to_owned());
        }
        let writer_mode = match profile.root {
            RootSpec::CowFs { writer_mode, .. } => writer_mode,
            _ => BootWriterMode::Exclusive,
        };
        let explicit_alt_uuid = !matches!(
            &profile.root,
            RootSpec::CowFs { volume_uuid: Some(cur), .. } if cur == id
        );
        let may_provision = profile.pending_provision
            && matches!(
                &profile.root,
                RootSpec::CowFs { volume_uuid: Some(pending), .. } if pending == id
            );
        return Ok(ResolvedDesktopLocalSpec {
            spec: RootSpec::CowFs {
                volume_uuid: Some(id.to_owned()),
                writer_mode,
            },
            read_only,
            may_provision,
            explicit_alt_uuid,
        });
    }
    match &profile.root {
        RootSpec::CowFs {
            volume_uuid: prof_vol,
            writer_mode,
        } => Ok(ResolvedDesktopLocalSpec {
            spec: RootSpec::CowFs {
                volume_uuid: prof_vol.clone(),
                writer_mode: *writer_mode,
            },
            read_only,
            may_provision: profile.pending_provision || prof_vol.is_none(),
            explicit_alt_uuid: false,
        }),
        RootSpec::Ephemeral | RootSpec::Snapshot { .. } | RootSpec::CloudOptIn { .. } => {
            Ok(ResolvedDesktopLocalSpec {
                spec: RootSpec::CowFs {
                    volume_uuid: None,
                    writer_mode: BootWriterMode::Exclusive,
                },
                read_only,
                may_provision: !read_only,
                explicit_alt_uuid: false,
            })
        }
    }
}

/// Verify that `scope` explicitly authorizes **strictly read-only** access to Cloud `/boot` ESP
/// `volume_id` without wildcards (`#134` H11 / R2-H13).
///
/// Accepts both single-ESP globally-RO scopes (`volumes_ro == true`) and unioned Stage 0 scopes
/// pairing a writable Cloud root with a distinct Cloud ESP (`volumes_ro == false`,
/// `ro_volume_ids` containing `volume_id`). Rejects any scope that grants write authority to
/// `volume_id` (`Errno::EACCES`).
pub(crate) fn check_cloud_esp_ro_scope(scope: &RemoteScope, volume_id: &str) -> Result<(), Error> {
    if !scope.volumes {
        return Err(Error::because(
            Errno::EACCES,
            "Cloud session scope does not permit reading remote volumes.",
        ));
    }
    if scope.volume_ids.is_empty()
        || !scope
            .volume_ids
            .iter()
            .all(|v| abi::auth_v2::valid_id(v))
        || !scope
            .ro_volume_ids
            .iter()
            .all(|v| abi::auth_v2::valid_id(v))
        || !scope.allows_volume(volume_id, false)
        || !scope.is_volume_read_only(volume_id)
    {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "Cloud session scope must explicitly authorize strictly read-only access (volumes_ro or ro_volume_ids) to boot volume '{volume_id}'."
            ),
        ));
    }
    Ok(())
}

/// Reject any `cloud:` entry identifier, `cloud:` preset, or Cloud ESP coordinate option in
/// standalone boot (`boot_stage1_standalone`), which exclusively opens the local ESP (`#134` H11).
pub(crate) fn validate_standalone_local_esp_request(
    explicit_entry_id: Option<&str>,
    preset: Option<&abi::boot::BlsEntry>,
    cloud_esp_tenant: Option<&str>,
    cloud_esp_volume_id: Option<&str>,
) -> std::result::Result<(), String> {
    if cloud_esp_tenant.map(str::trim).is_some_and(|s| !s.is_empty())
        || cloud_esp_volume_id
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    {
        return Err("Cloud ESP coordinates are not permitted in standalone local-ESP boot".into());
    }
    if let Some(p) = preset {
        let qid = p.effective_qualified_id()?;
        if !p.source.is_local() || !qid.starts_with("local:") {
            return Err(format!(
                "boot entry preset '{qid}' targets a Cloud ESP (expected local:)"
            ));
        }
    }
    if let Some(raw_id) = explicit_entry_id.map(str::trim).filter(|s| !s.is_empty()) {
        let (src, _) = abi::boot::parse_local_or_qualified_bls_id(raw_id)?;
        if !src.is_local() {
            return Err(format!(
                "boot entry '{raw_id}' targets a Cloud ESP (expected local:)"
            ));
        }
    }
    Ok(())
}

/// Resolve the `os-cowfs` cowtree Merkle-head pin carried by a verified Stage 1 kernel/UKI
/// descriptor when mounting an OCI catalog DDI sysroot (`#134` B2 / R2-H5).
///
/// Uses `expected_root_kind` when present so a packaged release UKI can independently pin an
/// `os-cowfs` cowtree Merkle root head (`"os.cowfs.root.sha384"`) vs a release root-template JSON
/// manifest (`"os.image.root_template.json.sha384"`):
/// - `Some("os.cowfs.root.sha384")`: always returns `Ok(Some(uki))` (even alongside a release
///   `root_template`).
/// - `Some("os.image.root_template.json.sha384")`: verifies equality against
///   `release_root_template_sha384` (if present) and returns `Ok(None)`.
/// - `None` (legacy/standalone default): strips when matching `release_root_template_sha384`,
///   fails closed on unlabelled mismatch with `release_root_template_sha384`, and defaults to a
///   cowtree head pin (`Ok(Some(uki))`) for standalone UKIs (`release_root_template_sha384 == None`).
pub(crate) fn resolve_uki_cowtree_root_pin<'a>(
    uki_expected_root: Option<&'a str>,
    uki_expected_root_kind: Option<&str>,
    release_root_template_sha384: Option<&str>,
) -> std::result::Result<Option<&'a str>, &'static str> {
    match (uki_expected_root, uki_expected_root_kind) {
        (None, Some(_)) => Err("UKI expected_root_kind set without expected_root_sha384"),
        (None, None) => Ok(None),
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT)) => Ok(Some(uki)),
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE)) => {
            if let Some(tpl) = release_root_template_sha384
                && uki != tpl
            {
                return Err(
                    "UKI expected_root_sha384 conflicts with authenticated release.root_template",
                );
            }
            Ok(None)
        }
        (Some(_), Some(_)) => Err("unsupported UKI expected_root_kind"),
        (Some(uki), None) => match release_root_template_sha384 {
            Some(tpl) if uki == tpl => Ok(None),
            Some(_) => {
                Err("UKI expected_root_sha384 conflicts with authenticated release.root_template")
            }
            None => Ok(Some(uki)),
        },
    }
}

/// Persist newly provisioned `os-cowfs` `volume_uuid` into `profile.root`, including when a
/// locked writable `UUID=auto` UKI overrides a non-`CowFs` profile (`#134` R3-H12).
pub(crate) fn persist_provisioned_cowfs_profile_root(
    profile: &mut BootProfile,
    opened_volume_uuid: &str,
    writer_mode: BootWriterMode,
    may_provision: bool,
    explicit_alt_uuid: bool,
) {
    if !may_provision || opened_volume_uuid.is_empty() {
        return;
    }
    match profile.root {
        RootSpec::CowFs {
            volume_uuid: ref mut vu,
            ..
        } if vu.is_none() => {
            *vu = Some(opened_volume_uuid.to_string());
        }
        RootSpec::Ephemeral | RootSpec::Snapshot { .. } | RootSpec::CloudOptIn { .. }
            if !explicit_alt_uuid =>
        {
            profile.root = RootSpec::CowFs {
                volume_uuid: Some(opened_volume_uuid.to_string()),
                writer_mode,
            };
        }
        _ => {}
    }
}

/// Fail closed when a signed UKI `os.cowfs.root.sha384` head pin is paired with an ephemeral
/// `tmpfs` root (`#134` R3-H11 / R4-H16).
pub(crate) fn check_ephemeral_root_against_uki_pin(
    uki_cowtree_pin: Option<cowtree::CasDigest>,
) -> std::result::Result<(), Error> {
    if uki_cowtree_pin.is_some() {
        return Err(Error::because(
            Errno::EACCES,
            "Signed UKI os.cowfs.root.sha384 head pin cannot be satisfied by an ephemeral tmpfs root.",
        ));
    }
    Ok(())
}

/// Resolve and parse a signed UKI's `os.cowfs.root.sha384` head pin as a non-zero `CasDigest`
/// (`#134` R3-H11).
pub(crate) fn parse_uki_cowtree_root_pin_digest(
    uki_expected_root: Option<&str>,
    uki_expected_root_kind: Option<&str>,
    release_root_template_sha384: Option<&str>,
) -> std::result::Result<Option<cowtree::CasDigest>, String> {
    let Some(hex) = resolve_uki_cowtree_root_pin(
        uki_expected_root,
        uki_expected_root_kind,
        release_root_template_sha384,
    )
    .map_err(str::to_owned)?
    else {
        return Ok(None);
    };
    let digest = parse_pinned_root_sha384(hex, "uki.expected_root_sha384")?;
    if digest == cowtree::CasDigest::ZERO {
        return Err("uki.expected_root_sha384 cannot be all-zero".into());
    }
    Ok(Some(digest))
}

/// Combine an optional `public_unencrypted` pinned root with a signed UKI `os.cowfs.root.sha384`
/// pin for `RemoteCowfs` mounts (including encrypted volumes where `public_pin` is `None`, `#134`
/// R3-H11).
pub(crate) fn merge_remote_cowfs_root_pin(
    public_pin: Option<cowtree::CasDigest>,
    uki_pin: Option<cowtree::CasDigest>,
) -> std::result::Result<Option<cowtree::CasDigest>, String> {
    match (public_pin, uki_pin) {
        (Some(p), Some(u)) if p != u => Err(format!(
            "UKI expected_root_sha384 ({}) conflicts with public_unencrypted pinned root ({})",
            u.to_hex(),
            p.to_hex()
        )),
        (Some(p), _) => Ok(Some(p)),
        (None, Some(u)) => Ok(Some(u)),
        (None, None) => Ok(None),
    }
}

/// Enforce that an opened local `os-cowfs` root/snapshot head matches `uki_pin` (`EACCES` on
/// mismatch, `#134` R3-H11).
pub(crate) fn verify_opened_cowfs_head_pin(
    actual_root: &cowtree::CasDigest,
    uki_pin: Option<cowtree::CasDigest>,
) -> Result<(), Error> {
    if let Some(expected) = uki_pin
        && *actual_root != expected
    {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "opened os-cowfs root head ({}) does not match signed UKI os.cowfs.root.sha384 pin ({})",
                actual_root.to_hex(),
                expected.to_hex()
            ),
        ));
    }
    Ok(())
}

/// Merge and cross-check all authoritative `os-cowfs` cowtree Merkle-head SHA-384 pins for an
/// OCI catalog sysroot (`#134` B2). Rejects malformed, all-zero, or conflicting digests (`EACCES`).
pub(crate) fn merge_oci_cowtree_root_pins(
    catalog_expected_root_sha384: Option<&str>,
    labels: &std::collections::BTreeMap<String, String>,
    uki_cowtree_root_sha384: Option<&str>,
) -> Result<Option<cowtree::CasDigest>, Error> {
    let mut pinned_root: Option<cowtree::CasDigest> = None;
    let mut merge_pin = |raw: &str, label: &str| -> Result<(), Error> {
        let parsed = parse_pinned_root_sha384(raw, label)
            .map_err(|msg| Error::because(Errno::EACCES, msg))?;
        if parsed == cowtree::CasDigest::ZERO {
            return Err(Error::because(
                Errno::EACCES,
                format!("{label} cannot be all-zero"),
            ));
        }
        if let Some(prev) = pinned_root
            && prev != parsed
        {
            return Err(Error::because(
                Errno::EACCES,
                format!("conflicting pinned root SHA-384 in {label}"),
            ));
        }
        pinned_root = Some(parsed);
        Ok(())
    };
    if let Some(exp) = catalog_expected_root_sha384 {
        merge_pin(exp, "catalog.expected_root_sha384")?;
    }
    for key in ["os.root.sha384", "os.cowfs.root_sha384", "os.cowfs.pinned_root"] {
        if let Some(raw) = labels.get(key) {
            merge_pin(raw, key)?;
        }
    }
    if let Some(uki_root) = uki_cowtree_root_sha384 {
        merge_pin(uki_root, "uki.expected_root_sha384")?;
    }
    Ok(pinned_root)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OciSysrootTransport {
    RemoteCowfs {
        volume_id: String,
        tenant: String,
        expected_digest: cowtree::CasDigest,
        public_unencrypted: bool,
    },
    OciRegistry {
        repo: String,
        reference: String,
        tenant: String,
        expected_digest: Option<cowtree::CasDigest>,
        public_unencrypted: bool,
    },
}

/// Select the authoritative Stage 1 / attach transport and verify exact Cloud scope for an OCI
/// sysroot (`#134` B1), aligned with Worker's canonical materialized-volume vs digest-pinned
/// registry claim contract and Stage 0 `bootCloudScope()`.
pub(crate) fn select_oci_sysroot_transport(
    record: &abi::sysroot::SysrootRecord,
    cat_meta: &SysrootCatalogMeta,
    scope: &RemoteScope,
    enforce_stage_scope: bool,
    pinned_root: Option<cowtree::CasDigest>,
    expected_volume_id: Option<&str>,
    expected_tenant: Option<&str>,
) -> Result<OciSysrootTransport, Error> {
    let raw_vol = record
        .volume_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_tenant = record
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(vol) = raw_vol
        && (cat_meta.catalog_id.is_some() || record.image_ref.is_none())
    {
        let Some(rec_tenant) = raw_tenant else {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "OCI catalog sysroot '{}' has volume_id '{vol}' without required tenant",
                    record.id
                ),
            ));
        };
        if !scope.volumes {
            return Err(Error::because(
                Errno::EACCES,
                "OCI os-cowfs DDI attach requires Volumes scope",
            ));
        }
        let Some(expected_digest) = pinned_root else {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "OCI catalog sysroot '{}' requires a verified expected_root_sha384 pin",
                    record.id
                ),
            ));
        };
        let (vol_id, tenant) = resolve_canonical_remote_cowfs_coords(
            &record.org_slug,
            &record.namespace_slug,
            &record.slug,
            Some(vol),
            Some(rec_tenant),
        )
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
        if let Some(want_vol) = expected_volume_id.map(str::trim).filter(|s| !s.is_empty())
            && want_vol != vol_id
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "caller volume_id '{want_vol}' conflicts with authoritative sysroot volume_id '{vol_id}'"
                ),
            ));
        }
        if let Some(want_ten) = expected_tenant.map(str::trim).filter(|s| !s.is_empty())
            && want_ten != tenant
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "caller tenant '{want_ten}' conflicts with authoritative sysroot tenant '{tenant}'"
                ),
            ));
        }
        if enforce_stage_scope
            && (scope.volume_ids.is_empty()
                || !scope.volume_ids.iter().all(|v| abi::auth_v2::valid_id(v))
                || !scope.allows_volume(&vol_id, false))
        {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "Cloud session scope must explicitly authorize read-only volume '{vol_id}'"
                ),
            ));
        }
        if cat_meta.storage_class.as_deref() == Some("os-cowfs-ddi-public")
            && cat_meta.zk_encrypted == Some(true)
        {
            return Err(Error::because(
                Errno::EINVAL,
                "contradictory catalog encryption metadata (public storage_class with zk_encrypted=true)",
            ));
        }
        let public_unencrypted = cat_meta.storage_class.as_deref() == Some("os-cowfs-ddi-public")
            || cat_meta.zk_encrypted == Some(false);
        return Ok(OciSysrootTransport::RemoteCowfs {
            volume_id: vol_id,
            tenant,
            expected_digest,
            public_unencrypted,
        });
    }

    // Path B: Digest-pinned OCI registry snapshot claim (`<repo>@sha256:<64hex>`).
    let image = record
        .image_ref
        .as_deref()
        .and_then(os_oci::OciReference::parse)
        .filter(|r| r.is_digest && os_oci::parse_sha256_digest(&r.reference).is_some())
        .ok_or_else(|| {
            Error::because(
                Errno::EINVAL,
                format!(
                    "{} requires a materialized (tenant, volume_id) or digest-pinned image_ref",
                    record.id
                ),
            )
        })?;
    if !scope.registry_pull {
        return Err(Error::because(
            Errno::EACCES,
            "OCI boot/attach requires registry_pull",
        ));
    }
    if enforce_stage_scope
        && (scope.registry_repos.is_empty()
            || !scope
                .registry_repos
                .iter()
                .all(|repo| os_oci::valid_repo_name(repo) && !repo.contains('*')))
    {
        return Err(Error::because(
            Errno::EACCES,
            "Stage 1 OCI boot requires explicit non-wildcard registry_repos scope",
        ));
    }
    if enforce_stage_scope && !scope.allows_registry(&image.repo, false) {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "Stage 1 OCI session scope does not authorize repository '{}'",
                image.repo
            ),
        ));
    }
    if cat_meta.catalog_id.is_some() && pinned_root.is_none() {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "OCI catalog sysroot '{}' requires a verified expected_root_sha384 pin",
                record.id
            ),
        ));
    }
    if cat_meta.storage_class.as_deref() == Some("os-cowfs-ddi-public")
        && cat_meta.zk_encrypted == Some(true)
    {
        return Err(Error::because(
            Errno::EINVAL,
            "contradictory catalog encryption metadata (public storage_class with zk_encrypted=true)",
        ));
    }
    let canonical_tenant = {
        let slug = record.org_slug.trim();
        (!slug.is_empty()).then(|| format!("org-{slug}"))
    };
    let tenant = match (raw_tenant, canonical_tenant) {
        (Some(t), Some(c)) if t != c => {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "OCI sysroot '{}' tenant '{t}' conflicts with canonical org tenant '{c}'",
                    record.id
                ),
            ));
        }
        (Some(t), _) => t.to_string(),
        (None, Some(c)) => c,
        (None, None) => {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "OCI sysroot '{}' missing required workspace org_slug/tenant",
                    record.id
                ),
            ));
        }
    };
    if !abi::boot::valid_bls_source_segment(&tenant) {
        return Err(Error::because(
            Errno::EINVAL,
            format!("invalid OCI sysroot tenant '{tenant}'"),
        ));
    }
    if let Some(want_ten) = expected_tenant.map(str::trim).filter(|s| !s.is_empty())
        && want_ten != tenant
    {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "caller tenant '{want_ten}' conflicts with authoritative sysroot tenant '{tenant}'"
            ),
        ));
    }
    if let Some(pinned_org) = scope.org_id.as_deref()
        && !record.org_id.is_empty()
        && pinned_org != record.org_id
    {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "Stage 1 OCI session org_id '{pinned_org}' does not match sysroot org '{}'",
                record.org_id
            ),
        ));
    }
    if let Some(pinned_sr) = scope.sysroot_id.as_deref()
        && pinned_sr != record.id
    {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "Stage 1 OCI session sysroot_id '{pinned_sr}' does not match sysroot '{}'",
                record.id
            ),
        ));
    }
    let public_unencrypted = cat_meta.storage_class.as_deref() == Some("os-cowfs-ddi-public")
        || cat_meta.zk_encrypted == Some(false);
    Ok(OciSysrootTransport::OciRegistry {
        repo: image.repo,
        reference: image.reference,
        tenant,
        expected_digest: pinned_root,
        public_unencrypted,
    })
}

pub(crate) fn resolve_canonical_remote_cowfs_coords(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    supplied_volume_id: Option<&str>,
    supplied_tenant: Option<&str>,
) -> std::result::Result<(String, String), String> {
    let canonical_vol_id = format!("sr_{org_slug}_{namespace_slug}_{slug}");
    let canonical_tenant = format!("org-{org_slug}");
    if let Some(supplied) = supplied_volume_id
        && !supplied.is_empty()
        && supplied != canonical_vol_id
    {
        return Err(format!(
            "caller volume_id '{supplied}' conflicts with canonical target '{canonical_vol_id}'"
        ));
    }
    if let Some(supplied) = supplied_tenant
        && !supplied.is_empty()
        && supplied != canonical_tenant
    {
        return Err(format!(
            "caller tenant '{supplied}' conflicts with canonical target '{canonical_tenant}'"
        ));
    }
    Ok((canonical_vol_id, canonical_tenant))
}

fn parse_pinned_root_sha384(raw: &str, label: &str) -> std::result::Result<cowtree::CasDigest, String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha384:").unwrap_or(trimmed);
    let digest = cowtree::CasDigest::from_hex(hex)
        .map_err(|_| format!("invalid SHA-384 root digest in {label}"))?;
    if digest == cowtree::CasDigest::ZERO {
        return Err(format!("all-zero SHA-384 root digest rejected in {label}"));
    }
    Ok(digest)
}

/// Extract and cross-check the mandatory pinned immutable SHA-384 root digest for a
/// `RootTarget::RemoteCowfs { public_unencrypted: true, .. }` boot (Wave E B3).
///
/// Fails closed if the sysroot catalog record does not match the canonical `(volume_id, tenant)`,
/// if any supplied digest is malformed or all-zero, if catalog metadata and cmdline disagree, or
/// if the verified catalog sysroot record lacks a pinned immutable SHA-384 root digest label
/// (`os.root.sha384`, `os.cowfs.root_sha384`, or `os.cowfs.pinned_root`). Unsigned BLS boot entries
/// and caller cmdline/preset overrides may NEVER serve as the sole pin source (signature
/// verification on ESP covers kernel and initrd, not arbitrary BLS `options` lines).
pub(crate) fn resolve_public_unencrypted_sysroot_pinned_root(
    cmdline: &str,
    record: &abi::sysroot::SysrootRecord,
    canonical_vol_id: &str,
    canonical_tenant: &str,
) -> std::result::Result<cowtree::CasDigest, String> {
    if record.backing != abi::sysroot::SysrootBacking::Cowfs {
        return Err(format!(
            "sysroot '{}' backing {:?} is not cowfs",
            record.id, record.backing
        ));
    }
    if let Some(ref vid) = record.volume_id
        && !vid.is_empty()
        && vid != canonical_vol_id
    {
        return Err(format!(
            "catalog volume_id '{vid}' conflicts with canonical '{canonical_vol_id}'"
        ));
    }
    if let Some(ref ten) = record.tenant
        && !ten.is_empty()
        && ten != canonical_tenant
    {
        return Err(format!(
            "catalog tenant '{ten}' conflicts with canonical '{canonical_tenant}'"
        ));
    }

    let mut catalog_pin: Option<cowtree::CasDigest> = None;
    for key in ["os.root.sha384", "os.cowfs.root_sha384", "os.cowfs.pinned_root"] {
        if let Some(raw) = record.labels.get(key) {
            let parsed = parse_pinned_root_sha384(raw, key)?;
            if let Some(prev) = catalog_pin
                && prev != parsed
            {
                return Err(format!("conflicting pinned root digest in label '{key}'"));
            }
            catalog_pin = Some(parsed);
        }
    }

    let mut cmdline_pin: Option<cowtree::CasDigest> = None;
    for key in ["os.root.sha384", "rootdigest", "pinned_root"] {
        if let Some(raw) = abi::boot::cmdline_param(cmdline, key) {
            let parsed = parse_pinned_root_sha384(&raw, key)?;
            if let Some(prev) = cmdline_pin
                && prev != parsed
            {
                return Err(format!(
                    "conflicting pinned root digest in cmdline parameter '{key}'"
                ));
            }
            cmdline_pin = Some(parsed);
        }
    }
    if let Some(rootflags) = abi::boot::cmdline_param(cmdline, "rootflags") {
        for opt in rootflags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(raw) = opt.strip_prefix("pinned_root=") {
                let parsed = parse_pinned_root_sha384(raw, "rootflags.pinned_root")?;
                if let Some(prev) = cmdline_pin
                    && prev != parsed
                {
                    return Err(
                        "conflicting pinned root digest in rootflags pinned_root".to_string()
                    );
                }
                cmdline_pin = Some(parsed);
            }
        }
    }

    match (catalog_pin, cmdline_pin) {
        (Some(cat), Some(cmd)) if cat != cmd => Err(
            "cmdline pinned root digest does not match verified catalog sysroot digest".to_string(),
        ),
        (Some(cat), _) => Ok(cat),
        (None, Some(_)) => Err(
            "unsigned BLS entry or cmdline override cannot supply sole pinned root for public_unencrypted sysroot; verified catalog root digest label is required"
                .to_string(),
        ),
        (None, None) => Err(
            "missing verified catalog pinned immutable SHA-384 root digest (os.root.sha384 / os.cowfs.root_sha384 / os.cowfs.pinned_root) for public_unencrypted sysroot"
                .to_string(),
        ),
    }
}

/// Resolve Stage 1 `/usr` DDI policy once (`BOOT-R2-P1-06`).
///
/// Honors explicit `os.usr=none` unconditionally (never overridden by `/etc/fstab`), preserves
/// `declared_usr_ddi`, and rejects unrecognized explicit `/usr` specs instead of silently
/// mounting an unrelated image.
pub(crate) fn resolve_stage1_usr_ddi(
    cmdline: &str,
    fstab_text: Option<&str>,
    has_native_init: bool,
    has_os_root_files: bool,
    root_fstype: &str,
    active_release_id: Option<&str>,
) -> std::result::Result<Option<String>, String> {
    let explicit_cmdline = abi::boot::cmdline_param(cmdline, "os.usr").map(|s| s.trim().to_string());
    if explicit_cmdline.as_deref() == Some("none") {
        return Ok(None);
    }
    if has_native_init {
        return Ok(None);
    }
    let fstab_usr_ddi = abi::boot::parse_usr_image_spec("", fstab_text);
    let declared_usr_ddi = abi::boot::parse_usr_image_spec(cmdline, fstab_text);
    let Some(spec) = declared_usr_ddi else {
        return if matches!(root_fstype, "cowfs-snapshot" | "tmpfs") {
            Ok(Some(abi::boot::OS_USR_IMAGE_CURRENT.to_string()))
        } else {
            Ok(None)
        };
    };
    let supported = spec == abi::boot::OS_USR_IMAGE_CURRENT
        || spec == "release-v2"
        || spec == "os-usr"
        || active_release_id.is_some_and(|rev| {
            !rev.is_empty() && (spec == rev || spec == format!("release:{rev}"))
        });
    if !supported {
        return Err(format!("requested os.usr image '{spec}' is not installed"));
    }
    if fstab_usr_ddi.is_some()
        || has_os_root_files
        || matches!(root_fstype, "cowfs-snapshot" | "tmpfs")
    {
        Ok(Some(spec))
    } else {
        Ok(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InitValidationError {
    pub(crate) errno: Errno,
    pub(crate) message: String,
}

async fn read_exec_header_in_sysroot(
    vfs: &Vfs,
    sysroot_rel_path: &str,
) -> std::result::Result<Vec<u8>, InitValidationError> {
    if !sysroot_rel_path.starts_with('/')
        || sysroot_rel_path.contains('\0')
        || sysroot_rel_path.split('/').any(|seg| seg == "..")
    {
        return Err(InitValidationError {
            errno: Errno::EINVAL,
            message: format!("invalid executable path '{sysroot_rel_path}'"),
        });
    }
    let full = format!("/sysroot{sysroot_rel_path}");
    let st = vfs
        .statat(INIT, StartAnchor::Root, &full, true)
        .await
        .map_err(|e| InitValidationError {
            errno: e,
            message: format!("{sysroot_rel_path}: {e:?}"),
        })?;
    if st.kind() != S_IFREG {
        return Err(InitValidationError {
            errno: Errno::EACCES,
            message: format!("{sysroot_rel_path} is not a regular file"),
        });
    }
    if (st.mode & 0o111) == 0 {
        return Err(InitValidationError {
            errno: Errno::EACCES,
            message: format!("{sysroot_rel_path} is not executable"),
        });
    }
    let fd = vfs
        .openat(INIT, StartAnchor::Root, &full, abi::O_RDONLY, 0)
        .await
        .map_err(|e| InitValidationError {
            errno: e,
            message: format!("open {sysroot_rel_path}: {e:?}"),
        })?;
    let mut buf = [0u8; 256];
    let n = vfs.pread(INIT, fd, &mut buf, 0).await;
    let _ = vfs.close(INIT, fd).await;
    let n = n.map_err(|e| InitValidationError {
        errno: e,
        message: format!("read {sysroot_rel_path}: {e:?}"),
    })?;
    Ok(buf[..n].to_vec())
}

/// Validate that `/sysroot<init_path>` is an executable WASM module (`\0asm`) or a `#!` script
/// whose target interpreter under `/sysroot` is an executable WASM module, explicitly returning
/// `Errno::ENOEXEC` when given a native ELF binary (`\x7fELF`) or non-Wasm executable (`#134` Phase 3).
pub(crate) async fn validate_stage2_init_in_sysroot_detailed(
    vfs: &Vfs,
    init_path: &str,
) -> std::result::Result<(), InitValidationError> {
    const WASM_MAGIC: [u8; 4] = [0x00, b'a', b's', b'm'];
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    let header = read_exec_header_in_sysroot(vfs, init_path).await?;
    if header.len() >= 8 && header[..4] == WASM_MAGIC {
        return Ok(());
    }
    if header.starts_with(&ELF_MAGIC) {
        return Err(InitValidationError {
            errno: Errno::ENOEXEC,
            message: format!(
                "{init_path} is a native ELF binary (\\x7fELF); ENOEXEC: Stage 2 init must be a WebAssembly (\\0asm) module or #! script"
            ),
        });
    }
    if let Some(rest) = header.strip_prefix(b"#!") {
        let line_end = rest
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .unwrap_or(rest.len());
        let line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| InitValidationError {
                errno: Errno::ENOEXEC,
                message: format!("{init_path} has non-UTF8 #! shebang (ENOEXEC)"),
            })?
            .trim();
        let Some(interp) = line.split_whitespace().next() else {
            return Err(InitValidationError {
                errno: Errno::ENOEXEC,
                message: format!("{init_path} has empty #! interpreter (ENOEXEC)"),
            });
        };
        if !interp.starts_with('/') || interp == init_path {
            return Err(InitValidationError {
                errno: Errno::ENOEXEC,
                message: format!("{init_path} has invalid #! interpreter '{interp}' (ENOEXEC)"),
            });
        }
        let interp_header = read_exec_header_in_sysroot(vfs, interp).await?;
        if interp_header.len() >= 8 && interp_header[..4] == WASM_MAGIC {
            return Ok(());
        }
        if interp_header.starts_with(&ELF_MAGIC) {
            return Err(InitValidationError {
                errno: Errno::ENOEXEC,
                message: format!(
                    "{init_path} interpreter '{interp}' is a native ELF binary (\\x7fELF); ENOEXEC"
                ),
            });
        }
        return Err(InitValidationError {
            errno: Errno::ENOEXEC,
            message: format!(
                "{init_path} interpreter '{interp}' is not a valid WASM binary (ENOEXEC)"
            ),
        });
    }
    Err(InitValidationError {
        errno: Errno::ENOEXEC,
        message: format!(
            "{init_path} is neither a WASM binary (\\0asm) nor a valid #! script (ENOEXEC)"
        ),
    })
}

/// Validate that `/sysroot<init_path>` is an executable WASM module (`\0asm`) or a `#!` script
/// whose target interpreter under `/sysroot` is an executable WASM module (`BOOT-R2-P1-06`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn validate_stage2_init_in_sysroot(
    vfs: &Vfs,
    init_path: &str,
) -> std::result::Result<(), String> {
    validate_stage2_init_in_sysroot_detailed(vfs, init_path)
        .await
        .map_err(|e| e.message)
}

#[cfg(test)]
mod stage1_validation_tests {
    use super::*;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: no-op waker for synchronous in-memory test futures.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn canonical_remote_cowfs_coords_rejects_conflicting_caller_metadata() {
        assert_eq!(
            resolve_canonical_remote_cowfs_coords("acme", "prod", "app", None, None).unwrap(),
            ("sr_acme_prod_app".to_string(), "org-acme".to_string())
        );
        assert_eq!(
            resolve_canonical_remote_cowfs_coords(
                "acme",
                "prod",
                "app",
                Some("sr_acme_prod_app"),
                Some("org-acme")
            )
            .unwrap(),
            ("sr_acme_prod_app".to_string(), "org-acme".to_string())
        );
        assert!(
            resolve_canonical_remote_cowfs_coords(
                "acme",
                "prod",
                "app",
                Some("sr_other_prod_evil"),
                Some("org-acme")
            )
            .is_err()
        );
        assert!(
            resolve_canonical_remote_cowfs_coords(
                "acme",
                "prod",
                "app",
                Some("sr_acme_prod_app"),
                Some("org-evil")
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_stage1_usr_ddi_honors_os_usr_none_over_fstab_and_rejects_unknown_spec() {
        let fstab = "os-usr /usr image ro,os.usr=current 0 0\n";
        // Explicit `os.usr=none` MUST NOT be overridden by `/etc/fstab` or tmpfs/snapshot!
        assert_eq!(
            resolve_stage1_usr_ddi(
                "root=cowfs:UUID=vol-1 rw os.usr=none init=/usr/bin/init",
                Some(fstab),
                false,
                true,
                "cowfs",
                Some("rev-123"),
            )
            .unwrap(),
            None
        );
        assert_eq!(
            resolve_stage1_usr_ddi(
                "root=tmpfs:ephemeral os.usr=none",
                Some(fstab),
                false,
                true,
                "tmpfs",
                None,
            )
            .unwrap(),
            None
        );
        // Valid fstab `/usr` spec is preserved when `os.usr=none` is not set.
        assert_eq!(
            resolve_stage1_usr_ddi(
                "root=cowfs:UUID=vol-1 rw init=/usr/bin/init",
                Some(fstab),
                false,
                true,
                "cowfs",
                None,
            )
            .unwrap()
            .as_deref(),
            Some("current")
        );
        // Unknown explicit `os.usr=` fails closed rather than silently mounting current release!
        assert!(
            resolve_stage1_usr_ddi(
                "root=cowfs:UUID=vol-1 rw os.usr=release:wrong-rev",
                Some(fstab),
                false,
                true,
                "cowfs",
                Some("rev-123"),
            )
            .is_err()
        );
        // Matching explicit `os.usr=release:<active>` succeeds and preserves spec.
        assert_eq!(
            resolve_stage1_usr_ddi(
                "root=cowfs:UUID=vol-1 rw os.usr=release:rev-123",
                None,
                false,
                true,
                "cowfs",
                Some("rev-123"),
            )
            .unwrap()
            .as_deref(),
            Some("release:rev-123")
        );
    }

    #[test]
    fn validate_stage2_init_checks_wasm_magic_and_shebang_interpreter() {
        block_on(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let mem = Rc::new(MemFs::new(
                FsId("tmpfs:test".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
            let vfs = Vfs::boot(
                "test-stage2-init",
                Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                "memfs",
                factory,
            )
            .await
            .unwrap();
            for d in ["/sysroot", "/sysroot/usr", "/sysroot/usr/bin", "/sysroot/sbin"] {
                vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await.unwrap();
            }
            let write_bin = |path: &'static str, bytes: &'static [u8], mode: u16| {
                let vfs = vfs.clone();
                async move {
                    let fd = vfs
                        .openat(
                            INIT,
                            StartAnchor::Root,
                            path,
                            abi::O_CREAT | abi::O_TRUNC | abi::O_WRONLY,
                            mode,
                        )
                        .await
                        .unwrap();
                    vfs.pwrite(INIT, fd, bytes, 0).await.unwrap();
                    vfs.close(INIT, fd).await.unwrap();
                }
            };

            // 1. Garbage executable text fails!
            write_bin("/sysroot/sbin/garbage", b"not wasm or shebang", 0o755).await;
            assert!(validate_stage2_init_in_sysroot(&vfs, "/sbin/garbage").await.is_err());

            // 2. Non-executable valid WASM fails!
            write_bin(
                "/sysroot/sbin/noexec",
                b"\0asm\x01\x00\x00\x00",
                0o644,
            )
            .await;
            assert!(validate_stage2_init_in_sysroot(&vfs, "/sbin/noexec").await.is_err());

            // 3. Valid executable WASM passes!
            write_bin(
                "/sysroot/usr/bin/init",
                b"\0asm\x01\x00\x00\x00",
                0o755,
            )
            .await;
            validate_stage2_init_in_sysroot(&vfs, "/usr/bin/init")
                .await
                .unwrap();

            // 4. Valid `#!` script pointing to executable WASM interpreter passes!
            write_bin(
                "/sysroot/usr/bin/sh",
                b"\0asm\x01\x00\x00\x00",
                0o755,
            )
            .await;
            write_bin("/sysroot/sbin/script-init", b"#!/usr/bin/sh -e\necho hi\n", 0o755).await;
            validate_stage2_init_in_sysroot(&vfs, "/sbin/script-init")
                .await
                .unwrap();

            // 5. `#!` script pointing to missing or non-WASM interpreter fails!
            write_bin("/sysroot/sbin/bad-shebang", b"#!/sbin/garbage\n", 0o755).await;
            assert!(
                validate_stage2_init_in_sysroot(&vfs, "/sbin/bad-shebang")
                    .await
                    .is_err()
            );

            // Phase 3 (#134): ELF `/usr/bin/init` and ELF `#!` interpreter explicitly return ENOEXEC!
            let elf_bytes = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
            let efd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/sysroot/sbin/elf-init",
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o755,
                )
                .await
                .unwrap();
            vfs.pwrite(INIT, efd, elf_bytes, 0).await.unwrap();
            vfs.close(INIT, efd).await.unwrap();
            let elf_err = validate_stage2_init_in_sysroot_detailed(&vfs, "/sbin/elf-init")
                .await
                .unwrap_err();
            assert_eq!(elf_err.errno, Errno::ENOEXEC);
            assert!(
                elf_err.message.contains("ELF") && elf_err.message.contains("ENOEXEC"),
                "got: {}",
                elf_err.message
            );

            let sfd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/sysroot/sbin/elf-shebang",
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o755,
                )
                .await
                .unwrap();
            vfs.pwrite(INIT, sfd, b"#!/sbin/elf-init\necho hi\n", 0)
                .await
                .unwrap();
            vfs.close(INIT, sfd).await.unwrap();
            let shebang_elf_err =
                validate_stage2_init_in_sysroot_detailed(&vfs, "/sbin/elf-shebang")
                    .await
                    .unwrap_err();
            assert_eq!(shebang_elf_err.errno, Errno::ENOEXEC);
            assert!(shebang_elf_err.message.contains("ELF"));
        });
    }

    #[test]
    fn ephemeral_cmdline_preserves_ro_and_boot_scope_rejects_wildcards() {
        assert!(parse_cmdline_root_read_only("root=tmpfs:ephemeral ro"));
        assert!(parse_cmdline_root_read_only(
            "root=ephemeral rw rootflags=subvol=@,ro"
        ));
        assert!(!parse_cmdline_root_read_only(
            "root=tmpfs:ephemeral ro rootflags=rw"
        ));
        assert!(!parse_cmdline_root_read_only("root=tmpfs:ephemeral"));

        // Stage 0/1 MUST reject wildcard OCI and remote-volume scopes.
        let wildcard_oci = RemoteScope {
            registry_pull: true,
            registry_repos: Vec::new(),
            ..Default::default()
        };
        assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &wildcard_oci).is_err());
        assert!(validate_boot_cloud_scope(BootStage::Stage1, &wildcard_oci).is_err());

        let glob_oci = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["acme/*".into()],
            ..Default::default()
        };
        assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &glob_oci).is_err());

        let exact_oci = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["acme/prod/app".into()],
            ..Default::default()
        };
        assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &exact_oci).is_ok());

        let wildcard_vol = RemoteScope {
            volumes: true,
            volume_ids: Vec::new(),
            ..Default::default()
        };
        assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &wildcard_vol).is_err());

        let exact_vol = RemoteScope {
            volumes: true,
            volume_ids: vec!["sr_acme_prod_web".into()],
            ..Default::default()
        };
        assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &exact_vol).is_ok());

        // Interactive Stage 2 cloud sign-in may still request full/wildcard session scopes.
        assert!(validate_boot_cloud_scope(BootStage::Stage2, &RemoteScope::full()).is_ok());
    }

    #[test]
    fn kernel_boot_security_opts_fail_closed_and_enforce_c2_binding() {
        // 1. Default / omitted opts -> fails closed EACCES.
        let empty = ParsedKernelBootSecurity::from_opts_json(None).unwrap();
        assert_eq!(empty.verify_before_esp().unwrap_err(), Errno::EACCES);

        // 2. Explicit allowUnsignedKernel:true without trust or releaseJson succeeds.
        let dev = ParsedKernelBootSecurity::from_opts_json(Some(
            r#"{"allowUnsignedKernel":true}"#,
        ))
        .unwrap();
        assert!(dev.verify_before_esp().is_ok());

        // 3. Valid trust + authenticated releaseJson/releaseSig + signed kernel/initramfs descriptors
        //    passes; unauthenticated/tampered/mismatched/below-floor fails closed!
        let release_seed = [0x66u8; 32];
        let (trust, slh_sk) = crate::linux_boot::test_dual_trust(&release_seed, 0, 1);
        let trust_str = serde_json::to_string(&trust).unwrap();
        let k_sha = image::digest(b"wasm-kernel-bytes");
        let init_img_raw = b"{\"format\":\"os.image\",\"kind\":\"initramfs\"}";
        let i_sha = image::digest(init_img_raw);
        let desc = abi::boot::default_kernel_descriptor_with_digests("3.0.0", &k_sha, &i_sha);
        let kernel_str = serde_json::to_string(&desc).unwrap();
        let kernel_sha = image::digest(kernel_str.as_bytes());
        let sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
            image::SIGNING_DOMAIN_KERNEL_V4,
            kernel_str.as_bytes(),
            &release_seed,
            &slh_sk,
        ))
        .unwrap();
        let init_desc = abi::boot::default_initramfs_descriptor_with_digest("3.0.0", &i_sha);
        let init_desc_str = serde_json::to_string(&init_desc).unwrap();
        let init_desc_sha = image::digest(init_desc_str.as_bytes());
        let init_sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
            image::SIGNING_DOMAIN_KERNEL_V4,
            init_desc_str.as_bytes(),
            &release_seed,
            &slh_sk,
        ))
        .unwrap();
        let release_str = json!({
            "format": "os.release",
            "version": image::RELEASE_VERSION,
            "release_seq": 1,
            "initramfs": i_sha,
            "kernel_descriptor_sha384": kernel_sha,
            "initramfs_descriptor_sha384": init_desc_sha,
            "loader": { "client_kernel_sha384": k_sha },
        })
        .to_string();
        let release_sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
            image::SIGNING_DOMAIN_RELEASE_V4,
            release_str.as_bytes(),
            &release_seed,
            &slh_sk,
        ))
        .unwrap();

        let good_opts = json!({
            "trustJson": trust_str,
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
            "initramfsDescJson": init_desc_str,
            "initramfsSig": init_sig_str,
            "releaseJson": release_str,
            "releaseSig": release_sig_str,
        })
        .to_string();
        let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&good_opts)).unwrap();
        assert!(parsed.verify_before_esp().is_ok());
        assert!(parsed.verify_mounted_initramfs_bytes(init_img_raw).is_ok());
        assert_eq!(
            parsed
                .verify_mounted_initramfs_bytes(b"{\"format\":\"os.image\",\"kind\":\"evil\"}")
                .unwrap_err(),
            Errno::EACCES
        );

        // releaseJson without releaseSig under trust MUST fail closed EACCES!
        let missing_rel_sig = json!({
            "trustJson": trust_str,
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
            "initramfsDescJson": init_desc_str,
            "initramfsSig": init_sig_str,
            "releaseJson": release_str,
        })
        .to_string();
        assert_eq!(
            ParsedKernelBootSecurity::from_opts_json(Some(&missing_rel_sig))
                .err()
                .unwrap()
                .errno,
            Errno::EACCES
        );

        // Tampered releaseJson with valid sig of original MUST fail closed EACCES!
        let bad_rel_opts = json!({
            "trustJson": trust_str,
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
            "initramfsDescJson": init_desc_str,
            "initramfsSig": init_sig_str,
            "releaseJson": format!("{release_str} "),
            "releaseSig": release_sig_str,
        })
        .to_string();
        assert_eq!(
            ParsedKernelBootSecurity::from_opts_json(Some(&bad_rel_opts))
                .err()
                .unwrap()
                .errno,
            Errno::EACCES
        );

        // Trust floor > release_seq MUST fail closed EACCES!
        let mut high_floor_trust = trust.clone();
        high_floor_trust.epoch = 2;
        high_floor_trust.min_release_seq = 2;
        let floor_opts = json!({
            "trustJson": serde_json::to_string(&high_floor_trust).unwrap(),
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
            "initramfsDescJson": init_desc_str,
            "initramfsSig": init_sig_str,
            "releaseJson": release_str,
            "releaseSig": release_sig_str,
        })
        .to_string();
        assert_eq!(
            ParsedKernelBootSecurity::from_opts_json(Some(&floor_opts))
                .err()
                .unwrap()
                .errno,
            Errno::EACCES
        );

        // releaseJson without trustJson MUST fail closed even if allowUnsignedKernel:true!
        let no_trust_with_rel = json!({
            "releaseJson": release_str,
            "allowUnsignedKernel": true,
        })
        .to_string();
        assert_eq!(
            ParsedKernelBootSecurity::from_opts_json(Some(&no_trust_with_rel))
                .err()
                .unwrap()
                .errno,
            Errno::EACCES
        );

        // kernelJson without initramfsDescJson/initramfsSig under trust MUST fail closed EACCES.
        let missing_sig = json!({
            "trustJson": trust_str,
            "releaseJson": release_str,
            "releaseSig": release_sig_str,
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
        })
        .to_string();
        let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&missing_sig)).unwrap();
        assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

        // Tampered kernelJson under trust fails closed EACCES.
        let tampered_kernel = format!("{kernel_str} ");
        let bad_sig_opts = json!({
            "trustJson": trust_str,
            "kernelJson": tampered_kernel,
            "kernelSig": sig_str,
            "initramfsDescJson": init_desc_str,
            "initramfsSig": init_sig_str,
            "releaseJson": release_str,
            "releaseSig": release_sig_str,
        })
        .to_string();
        let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&bad_sig_opts)).unwrap();
        assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

        // Tampered initramfsDescJson under trust fails closed EACCES.
        let bad_init_opts = json!({
            "trustJson": trust_str,
            "kernelJson": kernel_str,
            "kernelSig": sig_str,
            "initramfsDescJson": format!("{init_desc_str} "),
            "initramfsSig": init_sig_str,
            "releaseJson": release_str,
            "releaseSig": release_sig_str,
        })
        .to_string();
        let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&bad_init_opts)).unwrap();
        assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

        // Malformed / non-ASCII BootProfile generation fails validation without panicking.
        for bad_gen in [
            "éééééééééééé",
            &"A".repeat(96),
            &"a".repeat(64),
            "",
        ] {
            let prof = BootProfile {
                generation: Some(bad_gen.to_string()),
                ..BootProfile::default()
            };
            assert_eq!(prof.validate().unwrap_err(), Errno::EINVAL);
            assert!(abi::boot::boot_version_for_generation(prof.generation.as_deref()).is_err());
        }
    }

    #[test]
    fn h1_cloud_ctl_atomic_account_binding_strips_headers_and_returns_409_on_mismatch() {
        use abi::contract::InstanceIdentity;
        use kernel::init::Init;
        use kernel::login::Session as LoginSession;
        use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
        use std::cell::Cell;

        // 1. Header parsing strips `X-Cloud-Expected-*` (case-insensitively) and keeps strict validation.
        let (req, stripped, expected) = parse_cloud_ctl_ioctl_arg(json!({
            "method": "POST",
            "path": "/api/cloud/orgs/acme/service-accounts/bot/keys",
            "body": { "label": "ci" },
            "headers": {
                "x-cloud-expected-uid": "2001",
                "X-Cloud-Expected-User": "alice",
                "X-Trace": "t1"
            }
        }))
        .unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
        assert_eq!(expected.uid.as_deref(), Some("2001"));
        assert_eq!(expected.user.as_deref(), Some("alice"));
        assert!(!stripped.contains_key("x-cloud-expected-uid"));
        assert!(!stripped.contains_key("X-Cloud-Expected-Uid"));
        assert!(!stripped.contains_key("X-Cloud-Expected-User"));
        assert_eq!(stripped.get("X-Trace").map(String::as_str), Some("t1"));
        assert!(parse_cloud_ctl_ioctl_arg(json!({
            "method": "POST",
            "path": "/api/cloud/context",
            "headers": { "X-Cloud-Expected-Uid": 2001 }
        }))
        .is_err());

        // Build an in-memory kernel State with a live Settings process holding a cached CloudControl cred.
        let now = 1_700_000_000u64;
        let account = LocalAccount::default();
        let mut table = LocalProcessTable::new(
            InstanceIdentity {
                instance: "test-inst".into(),
                host: "browser".into(),
            },
            now,
        );
        let _ = table.boot_init("boot-1", now);
        let proc_identity = account.identity();
        let mut cred = LocalCred::local_only(proc_identity.clone(), 0o022);
        cred.cloud_access = true;
        let pid = table
            .spawn(SpawnSpec::new("/usr/bin/settings", cred, "browser"), now)
            .expect("spawn settings proc")
            .pid;
        let owner_host = table.proc(pid).unwrap().owner_host.clone();
        let make_remote = |uid: u32, tok: &str| RemoteCredRef {
            token: tok.into(),
            uid,
            gid: uid,
            groups: vec![uid],
            instance_id: "test-inst".into(),
            lineage: "lin-1".into(),
            cloud_access: true,
            scope: RemoteScope::full(),
        };
        let state = Rc::new(RefCell::new(crate::State {
            instance_id: "test-inst".into(),
            host_proof: "proof".into(),
            boot: "boot-1".into(),
            namespace: "test-inst".into(),
            table,
            account: account.clone(),
            account_epoch: 1,
            proc_account_epoch: HashMap::new(),
            cloud_session: None,
            cloud_session_gen: 1,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: false,
            host_epoch: 0,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            pending_detach: false,
            attached_devices: BTreeMap::new(),
            init_state: Init::new("boot-1".into(), now),
            login_session: LoginSession::new("test-inst:s1".into(), account.uid, now + 86_400, now),
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        }));
        state
            .borrow_mut()
            .table
            .set_cred(
                &owner_host,
                pid,
                proc_identity.clone(),
                Some(make_remote(2001, "tok-alice")),
            )
            .unwrap();

        let req_for_alice = || {
            json!({
                "method": "POST",
                "path": "/api/cloud/orgs/acme/service-accounts/bot/keys",
                "body": { "label": "ci" },
                "headers": {
                    "X-Cloud-Expected-Uid": "2001",
                    "X-Cloud-Expected-User": "alice"
                }
            })
        };

        // 2. Signed-out cloud session -> immediate 409 Conflict BEFORE forwarding upstream!
        let calls = Rc::new(Cell::new(0usize));
        let calls_c = Rc::clone(&calls);
        let resp_signed_out = block_on(execute_cloud_ctl_request(
            &state,
            pid,
            req_for_alice(),
            move |_, _, _, _, _| async move {
                calls_c.set(calls_c.get() + 1);
                Ok(abi::sysroot::CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "ok": true }),
                })
            },
        ))
        .unwrap();
        assert_eq!(calls.get(), 0, "signed-out mismatch must NEVER forward upstream");
        assert_eq!(resp_signed_out.status, 409);
        assert_eq!(
            resp_signed_out.body,
            json!({
                "error": "cloud account changed during request",
                "code": "cloud_account_changed",
            })
        );

        // 3. Mismatched cloud_uid or cloud_user -> immediate 409 Conflict BEFORE forwarding!
        let make_cs = |cloud_uid: u32, cloud_user: &str, revoked: bool| CloudSession {
            cloud_user: cloud_user.into(),
            cloud_uid,
            cloud_gid: cloud_uid,
            cloud_groups: vec![cloud_uid],
            local_uid: account.uid,
            login_generation: 1,
            scope: RemoteScope::full(),
            page_token: "page-tok".into(),
            signed_in_at: now,
            revoked,
        };
        for (uid, uname, revoked, label) in [
            (2002, "alice", false, "uid mismatch"),
            (2001, "bob", false, "user mismatch"),
            (2001, "alice", true, "revoked session"),
        ] {
            state.borrow_mut().cloud_session = Some(make_cs(uid, uname, revoked));
            let calls_c = Rc::clone(&calls);
            let resp = block_on(execute_cloud_ctl_request(
                &state,
                pid,
                req_for_alice(),
                move |_, _, _, _, _| async move {
                    calls_c.set(calls_c.get() + 1);
                    Ok(abi::sysroot::CloudApiIoctlResp {
                        status: 201,
                        body: json!({ "ok": true }),
                    })
                },
            ))
            .unwrap();
            assert_eq!(calls.get(), 0, "{label} must NEVER forward upstream");
            assert_eq!(resp.status, 409, "{label} must return 409");
            assert_eq!(resp.body["code"], json!("cloud_account_changed"));
        }

        // 4. Stale cached RemoteCredRef belonging to a different cloud UID -> immediate 409!
        state.borrow_mut().cloud_session = Some(make_cs(2001, "alice", false));
        let _ = state.borrow_mut().table.set_cred(
            &owner_host,
            pid,
            proc_identity.clone(),
            Some(make_remote(2002, "tok-bob")),
        );
        let calls_c = Rc::clone(&calls);
        let resp_rem_mismatch = block_on(execute_cloud_ctl_request(
            &state,
            pid,
            req_for_alice(),
            move |_, _, _, _, _| async move {
                calls_c.set(calls_c.get() + 1);
                Ok(abi::sysroot::CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "ok": true }),
                })
            },
        ))
        .unwrap();
        assert_eq!(calls.get(), 0);
        assert_eq!(resp_rem_mismatch.status, 409);
        assert_eq!(resp_rem_mismatch.body["code"], json!("cloud_account_changed"));

        // 5. Generation change between pre-mint and post-mint check -> 409!
        {
            let st = state.borrow();
            let err = verify_cloud_ctl_account_binding(
                &st,
                &expected,
                Some(st.cloud_session_gen + 1),
                Some(2001),
            )
            .unwrap_err();
            assert_eq!(err.status, 409);
            assert_eq!(err.body["code"], json!("cloud_account_changed"));
        }

        // 6. Matching active CloudSession + matching cached cred -> forwards upstream cleanly!
        let _ = state.borrow_mut().table.set_cred(
            &owner_host,
            pid,
            proc_identity,
            Some(make_remote(2001, "tok-alice")),
        );
        let calls_c = Rc::clone(&calls);
        let resp_ok = block_on(execute_cloud_ctl_request(
            &state,
            pid,
            req_for_alice(),
            move |inst, tok, method, path, body| async move {
                calls_c.set(calls_c.get() + 1);
                assert_eq!(inst, "test-inst");
                assert_eq!(tok, "tok-alice");
                assert_eq!(method, "POST");
                assert_eq!(path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
                assert_eq!(body, Some(json!({ "label": "ci" })));
                Ok(abi::sysroot::CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "key": { "kid": "k1" } }),
                })
            },
        ))
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(resp_ok.status, 201);
        assert_eq!(resp_ok.body["key"]["kid"], json!("k1"));
    }

    #[test]
    fn cloud_ctl_path_gate_allows_cloud_and_volume_dek_routes_only() {
        assert!(is_allowed_cloud_ctl_path("/api/cloud"));
        assert!(is_allowed_cloud_ctl_path("/api/cloud/context"));
        assert!(is_allowed_cloud_ctl_path("/api/cloud/orgs/acme/invites?status=pending"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/members-keys"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/members-keys?volume=vol-1&tenant=org-acme"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests?tenant=org-acme&status=pending"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests/req-1/approve"));
        assert!(is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests/req-1/deny"));

        assert!(!is_allowed_cloud_ctl_path("/api/cloud-auth/sudo"));
        assert!(!is_allowed_cloud_ctl_path("/api/cloud/../volumes/vol-1/head"));
        assert!(!is_allowed_cloud_ctl_path("/api/cloud/%2e%2e/fs"));
        assert!(!is_allowed_cloud_ctl_path("/api/cloud/foo\0bar"));
        assert!(!is_allowed_cloud_ctl_path("/api/cloud/foo%00bar"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes/vol-1/head"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes/members-keys-evil"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes/members-keys/extra"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes//dek-requests"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes/a%2Fb/dek-requests"));
        assert!(!is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests/req-1/other"));
        assert!(!is_allowed_cloud_ctl_path("/api/fs"));
    }

    #[test]
    fn b3_public_unencrypted_sysroot_requires_verified_pinned_root_digest() {
        let digest_a = cowtree::CasDigest([0x1au8; 48]);
        let digest_b = cowtree::CasDigest([0x2bu8; 48]);
        let hex_a = digest_a.to_hex();
        let hex_b = digest_b.to_hex();
        let make_record = |labels: BTreeMap<String, String>| abi::sysroot::SysrootRecord {
            id: "sr:acme:sys:base".into(),
            org_id: "org:acme".into(),
            org_slug: "acme".into(),
            namespace_id: "ns:acme:sys".into(),
            namespace_slug: "sys".into(),
            slug: "base".into(),
            display_name: "Base".into(),
            backing: abi::sysroot::SysrootBacking::Cowfs,
            tenant: Some("org-acme".into()),
            volume_id: Some("sr_acme_sys_base".into()),
            image_ref: None,
            do_name: None,
            labels,
            created_by: 1,
            created_at: 100,
        };
        let base_cmd = "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted";

        // 1. No pinned digest anywhere -> fail closed!
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                base_cmd,
                &make_record(BTreeMap::new()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );

        // 2. Verified catalog label pins root digest cleanly.
        let mut labels_a = BTreeMap::new();
        labels_a.insert("os.root.sha384".into(), format!("sha384:{hex_a}"));
        assert_eq!(
            resolve_public_unencrypted_sysroot_pinned_root(
                base_cmd,
                &make_record(labels_a.clone()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .unwrap(),
            digest_a
        );

        // 3. Matching catalog label + cmdline pin succeeds; mismatch fails closed!
        let cmd_a = format!("{base_cmd} os.root.sha384={hex_a}");
        let cmd_b = format!("{base_cmd} os.root.sha384={hex_b}");
        assert_eq!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &cmd_a,
                &make_record(labels_a.clone()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .unwrap(),
            digest_a
        );
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &cmd_b,
                &make_record(labels_a),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );

        // 4. B3-boot: Unsigned BLS entry cmdline pin MUST NEVER serve as the sole root digest!
        let rf_cmd = format!(
            "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted,pinned_root={hex_a}"
        );
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &rf_cmd,
                &make_record(BTreeMap::new()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &cmd_a,
                &make_record(BTreeMap::new()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );
        // Secondary catalog label key (`os.cowfs.root_sha384`) matches `rootflags=pinned_root=...`
        // and rejects any mismatching `pinned_root`.
        let mut labels_cowfs = BTreeMap::new();
        labels_cowfs.insert("os.cowfs.root_sha384".into(), hex_a.clone());
        assert_eq!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &rf_cmd,
                &make_record(labels_cowfs.clone()),
                "sr_acme_sys_base",
                "org-acme",
            )
            .unwrap(),
            digest_a
        );
        let rf_cmd_b = format!(
            "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted,pinned_root={hex_b}"
        );
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                &rf_cmd_b,
                &make_record(labels_cowfs),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );

        // 5. All-zero digest, malformed digest, and conflicting volume_id all rejected!
        let mut zero_lbl = BTreeMap::new();
        zero_lbl.insert("os.root.sha384".into(), "00".repeat(48));
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                base_cmd,
                &make_record(zero_lbl),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );
        let mut bad_lbl = BTreeMap::new();
        bad_lbl.insert("os.root.sha384".into(), "not-a-digest".into());
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                base_cmd,
                &make_record(bad_lbl),
                "sr_acme_sys_base",
                "org-acme",
            )
            .is_err()
        );
        let mut ok_lbl = BTreeMap::new();
        ok_lbl.insert("os.cowfs.pinned_root".into(), hex_a);
        assert!(
            resolve_public_unencrypted_sysroot_pinned_root(
                base_cmd,
                &make_record(ok_lbl),
                "sr_acme_sys_other",
                "org-acme",
            )
            .is_err()
        );
    }

    #[test]
    fn h13_h14_mount_namespace_busy_stale_unmount_never_double_borrows_or_drops_working_mount() {
        use vfs::{Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, Vfs};
        use vfs::fs::memfs::MemFs;
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mk_mem = |id: &str| {
            Rc::new(MemFs::new(
                FsId(id.to_string()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ))
        };
        let root_fs = mk_mem("tmpfs:h13-root");
        let root_handle = root_fs.root();
        let cred = Cred::root();
        block_on(root_fs.mkdir(&cred, &root_handle, "mnt_a", 0o755)).unwrap();
        block_on(root_fs.mkdir(&cred, &root_handle, "mnt_b", 0o755)).unwrap();
        let root_backing = Rc::new(MountBacking::new(root_fs as Rc<dyn Filesystem>, FsType::TmpFs));
        let factory = Rc::new(DefaultFilesystemFactory::new(clock));
        let vfs = block_on(Vfs::boot("test-h13-h14", root_backing, "tmpfs", factory)).unwrap();
        let ns = vfs.system_namespace();

        let stale_fs = mk_mem("cloud:sr1@1");
        let stale_backing = Rc::new(MountBacking::new(stale_fs as Rc<dyn Filesystem>, FsType::Cloud));
        let stale_id = block_on(vfs.mount_on_namespace(
            &ns,
            &cred,
            stale_backing,
            None,
            "cloud:sr1",
            "/mnt_a",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        // Hold an active pin so `stale_id` is busy (`EBUSY` on `unmount_ordinary`).
        let busy_pin = ns.borrow().entry(stale_id).unwrap().slot.pin();

        // H14: Pre-mount `stale_at_target` MUST refuse `EBUSY` without calling `detach_subtree`,
        // leaving the working busy mount intact and attached!
        let ord_target = ns.borrow_mut().unmount_ordinary(stale_id);
        assert_eq!(ord_target.err(), Some(Errno::EBUSY));
        assert!(
            ns.borrow().entry(stale_id).is_some(),
            "busy working mount must stay attached on EBUSY"
        );

        // Install replacement mount at `/mnt_b` and attach a child mount under `/mnt_b/sub`.
        let new_fs = mk_mem("cloud:sr1@2");
        let new_root = new_fs.root();
        block_on(new_fs.mkdir(&cred, &new_root, "sub", 0o755)).unwrap();
        let new_backing = Rc::new(MountBacking::new(new_fs as Rc<dyn Filesystem>, FsType::Cloud));
        let new_id = block_on(vfs.mount_on_namespace(
            &ns,
            &cred,
            new_backing,
            None,
            "cloud:sr1",
            "/mnt_b",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        let child_fs = mk_mem("tmpfs:child");
        let child_backing = Rc::new(MountBacking::new(child_fs as Rc<dyn Filesystem>, FsType::TmpFs));
        let child_id = block_on(vfs.mount_on_namespace(
            &ns,
            &cred,
            child_backing,
            None,
            "child",
            "/mnt_b/sub",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        assert!(!ns.borrow().direct_children_of(new_id).is_empty());

        // H13: Binding `let ord = ns.borrow_mut().unmount_ordinary(id);` drops `RefMut` before
        // matching `Err(Errno::EBUSY)` and calling `ns.borrow_mut().detach_subtree(id)` (no panic!).
        let ord_elsewhere = ns.borrow_mut().unmount_ordinary(stale_id);
        match ord_elsewhere {
            Err(Errno::EBUSY) => {
                assert!(ns.borrow().direct_children_of(stale_id).is_empty());
                assert!(ns.borrow_mut().detach_subtree(stale_id).is_ok());
            }
            Err(e) => panic!("expected EBUSY, got Err({e:?})"),
            Ok(_) => panic!("expected EBUSY, got Ok"),
        }
        assert!(ns.borrow().entry(stale_id).is_none());
        assert!(ns.borrow().entry(child_id).is_some());
        drop(busy_pin);
    }

    #[test]
    fn b2_uki_root_template_digest_does_not_collide_with_catalog_cowtree_head() {
        let root_template_sha = "11".repeat(48);
        let cowtree_head_sha = "22".repeat(48);
        let other_sha = "33".repeat(48);

        // Packaged release UKI binds `expected_root_sha384 == release.root_template`: stripped
        // before merging cowtree Merkle head pins so catalog DDI boot does not spuriously EACCES!
        let uki_pin = resolve_uki_cowtree_root_pin(
            Some(&root_template_sha),
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
            Some(&root_template_sha),
        )
        .unwrap();
        assert_eq!(uki_pin, None);
        // Legacy unlabelled release UKI matching root_template also strips cleanly.
        assert_eq!(
            resolve_uki_cowtree_root_pin(Some(&root_template_sha), None, Some(&root_template_sha))
                .unwrap(),
            None
        );
        // R2-H5: Packaged UKI explicitly declaring `expected_root_kind = "os.cowfs.root.sha384"`
        // preserves its independent cowtree Merkle head pin even alongside `release.root_template`!
        assert_eq!(
            resolve_uki_cowtree_root_pin(
                Some(&cowtree_head_sha),
                Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
                Some(&root_template_sha),
            )
            .unwrap(),
            Some(cowtree_head_sha.as_str())
        );
        assert_eq!(
            resolve_uki_cowtree_root_pin(
                Some(&root_template_sha),
                Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
                Some(&root_template_sha),
            )
            .unwrap(),
            Some(root_template_sha.as_str())
        );
        // Unsupported or dangling `expected_root_kind` fails closed!
        assert!(
            resolve_uki_cowtree_root_pin(
                Some(&cowtree_head_sha),
                Some("os.unknown.kind"),
                Some(&root_template_sha),
            )
            .is_err()
        );
        assert!(
            resolve_uki_cowtree_root_pin(
                None,
                Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
                None,
            )
            .is_err()
        );
        let merged = merge_oci_cowtree_root_pins(
            Some(&cowtree_head_sha),
            &std::collections::BTreeMap::new(),
            uki_pin,
        )
        .unwrap()
        .expect("catalog pin preserved");
        assert_eq!(
            merged,
            parse_pinned_root_sha384(&cowtree_head_sha, "test").unwrap()
        );

        // Tampered UKI whose `expected_root_sha384` disagrees with `release.root_template` fails closed!
        assert!(
            resolve_uki_cowtree_root_pin(Some(&other_sha), None, Some(&root_template_sha)).is_err()
        );
        assert!(
            resolve_uki_cowtree_root_pin(
                Some(&other_sha),
                Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
                Some(&root_template_sha),
            )
            .is_err()
        );

        // Dedicated root-pinned UKI (no release `root_template` binding) defaults to cowtree head!
        let dedicated_pin =
            resolve_uki_cowtree_root_pin(Some(&cowtree_head_sha), None, None).unwrap();
        assert_eq!(dedicated_pin, Some(cowtree_head_sha.as_str()));
        assert!(
            merge_oci_cowtree_root_pins(
                Some(&cowtree_head_sha),
                &std::collections::BTreeMap::new(),
                dedicated_pin,
            )
            .is_ok()
        );
        let conflict = merge_oci_cowtree_root_pins(
            Some(&cowtree_head_sha),
            &std::collections::BTreeMap::new(),
            Some(&other_sha),
        )
        .unwrap_err();
        assert_eq!(conflict.errno, Errno::EACCES);
    }

    #[test]
    fn b1_oci_transport_selection_matches_materialized_volume_and_registry_scopes() {
        let head_sha = "aa".repeat(48);
        let digest = parse_pinned_root_sha384(&head_sha, "test").unwrap();
        let make_rec = |tenant: Option<&str>, volume_id: Option<&str>, image_ref: Option<&str>| {
            abi::sysroot::SysrootRecord {
                id: "sr:acme:default:app".into(),
                org_id: "org:acme".into(),
                org_slug: "acme".into(),
                namespace_id: "ns:acme:default".into(),
                namespace_slug: "default".into(),
                slug: "app".into(),
                display_name: "App".into(),
                backing: abi::sysroot::SysrootBacking::Oci,
                tenant: tenant.map(str::to_owned),
                volume_id: volume_id.map(str::to_owned),
                image_ref: image_ref.map(str::to_owned),
                do_name: None,
                labels: std::collections::BTreeMap::new(),
                created_by: 1,
                created_at: 1,
            }
        };
        let cat_meta = SysrootCatalogMeta {
            catalog_id: Some("ddi:acme:app:1.0.0".into()),
            expected_root_sha384: Some(head_sha.clone()),
            storage_class: Some("os-cowfs-ddi-zk".into()),
            zk_encrypted: Some(true),
        };
        let mat_rec = make_rec(
            Some("org-acme"),
            Some("sr_acme_default_app"),
            Some("ddi:acme:app:1.0.0"),
        );
        let vol_scope = RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_acme_default_app".into()],
            ..RemoteScope::default()
        };

        // Materialized canonical (tenant, volume_id) + matching Volumes scope selects RemoteCowfs.
        assert_eq!(
            select_oci_sysroot_transport(
                &mat_rec,
                &cat_meta,
                &vol_scope,
                true,
                Some(digest),
                Some("sr_acme_default_app"),
                Some("org-acme"),
            )
            .unwrap(),
            OciSysrootTransport::RemoteCowfs {
                volume_id: "sr_acme_default_app".into(),
                tenant: "org-acme".into(),
                expected_digest: digest,
                public_unencrypted: false,
            }
        );
        // Missing Volumes scope fails closed with EACCES.
        let reg_only = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            ..RemoteScope::default()
        };
        assert_eq!(
            select_oci_sysroot_transport(&mat_rec, &cat_meta, &reg_only, true, Some(digest), None, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Missing tenant on volume-backed OCI claim fails closed with EINVAL.
        let no_tenant = make_rec(None, Some("sr_acme_default_app"), Some("ddi:acme:app:1.0.0"));
        assert_eq!(
            select_oci_sysroot_transport(&no_tenant, &cat_meta, &vol_scope, true, Some(digest), None, None)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        // Unmaterialized catalog claim (no volume_id, bare ddi: ref) fails closed with EINVAL.
        let unmat = make_rec(None, None, Some("ddi:acme:app:1.0.0"));
        assert_eq!(
            select_oci_sysroot_transport(&unmat, &cat_meta, &reg_only, true, Some(digest), None, None)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        // Digest-pinned registry-only catalog claim preserves workspace tenant, expected_digest,
        // and public_unencrypted (`R2-B3` / `R2-H5` / `R4-B1`).
        let digest_ref = format!("acme/app@sha256:{}", "cd".repeat(32));
        let reg_rec = make_rec(None, None, Some(&digest_ref));
        assert_eq!(
            select_oci_sysroot_transport(&reg_rec, &cat_meta, &reg_only, true, Some(digest), None, None)
                .unwrap(),
            OciSysrootTransport::OciRegistry {
                repo: "acme/app".into(),
                reference: format!("sha256:{}", "cd".repeat(32)),
                tenant: "org-acme".into(),
                expected_digest: Some(digest),
                public_unencrypted: false,
            }
        );
        // Official public plaintext registry claim sets `public_unencrypted: true` + org tenant.
        let pub_meta = SysrootCatalogMeta {
            catalog_id: Some("ddi:official_public:base:1.0.0".into()),
            expected_root_sha384: Some(head_sha.clone()),
            storage_class: Some("os-cowfs-ddi-public".into()),
            zk_encrypted: Some(false),
        };
        assert_eq!(
            select_oci_sysroot_transport(&reg_rec, &pub_meta, &reg_only, true, Some(digest), None, None)
                .unwrap(),
            OciSysrootTransport::OciRegistry {
                repo: "acme/app".into(),
                reference: format!("sha256:{}", "cd".repeat(32)),
                tenant: "org-acme".into(),
                expected_digest: Some(digest),
                public_unencrypted: true,
            }
        );
        // R4-H12 + R4-B1: Cloud ESP unioned boot scope (`cloud_fs = false`, `volumes = true`,
        // `volume_ids = [esp]`, `ro_volume_ids = [esp]`) alongside `org_id` + `sysroot_id` +
        // `registry_pull` cleanly admits a `volume_id = None` digest-only OCI claim and preserves
        // its workspace tenant.
        let esp_union_scope = RemoteScope {
            cloud_fs: false,
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_acme_default_esp".into()],
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            org_id: Some("org:acme".into()),
            sysroot_id: Some("sr:acme:default:app".into()),
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            ..Default::default()
        };
        assert_eq!(
            select_oci_sysroot_transport(
                &reg_rec,
                &pub_meta,
                &esp_union_scope,
                true,
                Some(digest),
                None,
                Some("org-acme"),
            )
            .unwrap(),
            OciSysrootTransport::OciRegistry {
                repo: "acme/app".into(),
                reference: format!("sha256:{}", "cd".repeat(32)),
                tenant: "org-acme".into(),
                expected_digest: Some(digest),
                public_unencrypted: true,
            }
        );
        // Mismatched tenant / org_id / sysroot_id on digest-only OCI claim fails closed.
        assert_eq!(
            select_oci_sysroot_transport(
                &reg_rec,
                &pub_meta,
                &esp_union_scope,
                true,
                Some(digest),
                None,
                Some("org-other"),
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        let wrong_sr_scope = RemoteScope {
            sysroot_id: Some("sr:acme:default:other".into()),
            ..esp_union_scope.clone()
        };
        assert_eq!(
            select_oci_sysroot_transport(
                &reg_rec,
                &pub_meta,
                &wrong_sr_scope,
                true,
                Some(digest),
                None,
                None,
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );
        let conflict_tenant_rec = make_rec(Some("org-other"), None, Some(&digest_ref));
        assert_eq!(
            select_oci_sysroot_transport(
                &conflict_tenant_rec,
                &pub_meta,
                &reg_only,
                true,
                Some(digest),
                None,
                None,
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        // Registry catalog claim missing `expected_root_sha384` pin fails closed with EACCES!
        assert_eq!(
            select_oci_sysroot_transport(&reg_rec, &pub_meta, &reg_only, true, None, None, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Contradictory encryption metadata rejected with EINVAL on OciRegistry too!
        let bad_meta = SysrootCatalogMeta {
            zk_encrypted: Some(true),
            ..pub_meta
        };
        assert_eq!(
            select_oci_sysroot_transport(&reg_rec, &bad_meta, &reg_only, true, Some(digest), None, None)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
    }

    #[test]
    fn h10_pre_overlay_standalone_elf_init_returns_enoexec() {
        let root_fs = Rc::new(MemFs::new(
            FsId("mem:h10-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let sysroot_fs = Rc::new(MemFs::new(
            FsId("mem:h10-sysroot".into()),
            2,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let cred = Cred::root();
        let rr = root_fs.root();
        block_on(root_fs.mkdir(&cred, &rr, "sysroot", 0o755)).unwrap();
        let sr = sysroot_fs.root();
        let usr = block_on(sysroot_fs.mkdir(&cred, &sr, "usr", 0o755)).unwrap();
        let bin = block_on(sysroot_fs.mkdir(&cred, &usr.handle, "bin", 0o755)).unwrap();
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(b"native-linux-init");
        let mut wo = OpenOptions::new();
        wo.write(true);
        let (_init_ent, oh) =
            block_on(sysroot_fs.create(&cred, &bin.handle, "init", 0o755, &wo)).unwrap();
        block_on(sysroot_fs.write_at(&oh, &elf, vfs::WriteAt::Offset(0))).unwrap();
        block_on(sysroot_fs.release(&oh)).unwrap();

        let root_backing = Rc::new(MountBacking::new(root_fs as Rc<dyn Filesystem>, FsType::TmpFs));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
        let vfs = block_on(Vfs::boot("test-h10", root_backing, "tmpfs", factory)).unwrap();
        let ns = vfs.system_namespace();
        let _ = block_on(vfs.mount_on_namespace(
            &ns,
            &cred,
            Rc::new(MountBacking::new(sysroot_fs as Rc<dyn Filesystem>, FsType::TmpFs)),
            None,
            "sysroot",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        let err = block_on(validate_stage2_init_in_sysroot_detailed(&vfs, "/usr/bin/init"))
            .unwrap_err();
        assert_eq!(err.errno, Errno::ENOEXEC);
        assert!(err.message.contains("ELF"), "unexpected message: {}", err.message);
    }

    #[test]
    fn h11_standalone_rejects_cloud_esp_and_preserves_unioned_ro_esp_scope() {
        let mut cloud_preset = abi::boot::default_local_bls_entry(None, "4.0.0-os");
        cloud_preset = cloud_preset
            .with_source(abi::boot::BlsEntrySource::Cloud {
                tenant: "org-acme".into(),
                volume_id: "sr_acme_default_esp".into(),
            })
            .unwrap();
        // Standalone boot MUST reject `cloud:` entry ID, `cloud:` preset, and Cloud ESP opts.
        assert!(
            validate_standalone_local_esp_request(
                Some("cloud:org-acme/sr_acme_default_esp/os-local.conf"),
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            validate_standalone_local_esp_request(None, Some(&cloud_preset), None, None).is_err()
        );
        assert!(
            validate_standalone_local_esp_request(None, None, Some("org-acme"), None).is_err()
        );
        assert!(
            validate_standalone_local_esp_request(None, None, None, Some("sr_acme_default_esp"))
                .is_err()
        );
        let local_preset = abi::boot::default_local_bls_entry(None, "4.0.0-os");
        assert!(
            validate_standalone_local_esp_request(
                Some("local:os-local.conf"),
                Some(&local_preset),
                None,
                None,
            )
            .is_ok()
        );

        // R2-H13: Unioned Stage 0 scope (distinct RW Cloud root + Cloud ESP) WITHOUT `ro_volume_ids`
        // (and `volumes_ro = false`) MUST be rejected fail-closed with EACCES!
        let unioned_rw_esp = RemoteScope {
            volumes: true,
            volumes_ro: false,
            volume_ids: vec![
                "sr_acme_default_root".into(),
                "sr_acme_default_esp".into(),
            ],
            ..RemoteScope::default()
        };
        assert_eq!(
            check_cloud_esp_ro_scope(&unioned_rw_esp, "sr_acme_default_esp")
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Pinning the ESP volume in `ro_volume_ids` authorizes ESP RO reopen while keeping root RW!
        let mut unioned = unioned_rw_esp.clone();
        unioned.ro_volume_ids = vec!["sr_acme_default_esp".into()];
        assert!(check_cloud_esp_ro_scope(&unioned, "sr_acme_default_esp").is_ok());
        assert!(unioned.allows_volume("sr_acme_default_root", true));
        assert!(!unioned.allows_volume("sr_acme_default_esp", true));
        // Globally RO scope (`volumes_ro = true`) also authorizes ESP RO reopen.
        let mut global_ro = unioned_rw_esp;
        global_ro.volumes_ro = true;
        assert!(check_cloud_esp_ro_scope(&global_ro, "sr_acme_default_esp").is_ok());
        // Scope missing the Cloud ESP volume or using empty wildcard fails closed with EACCES.
        let mut root_only = unioned.clone();
        root_only.volume_ids = vec!["sr_acme_default_root".into()];
        assert_eq!(
            check_cloud_esp_ro_scope(&root_only, "sr_acme_default_esp")
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        let mut wildcard = unioned.clone();
        wildcard.volume_ids.clear();
        assert_eq!(
            check_cloud_esp_ro_scope(&wildcard, "sr_acme_default_esp")
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }

    #[test]
    fn r2_h7_locked_uki_cowfs_local_auto_cannot_be_bypassed_by_ephemeral_or_snapshot_profile() {
        let eph_profile = BootProfile {
            root: RootSpec::Ephemeral,
            ..BootProfile::default()
        };
        let resolved_eph =
            resolve_desktop_cowfs_local_spec(None, false, &eph_profile, None, true).unwrap();
        assert!(matches!(
            resolved_eph.spec,
            RootSpec::CowFs {
                volume_uuid: None,
                ..
            }
        ));

        let snap_profile = BootProfile {
            root: RootSpec::Snapshot {
                volume_uuid: "vol-1".into(),
                snapshot: "snap-1".into(),
            },
            ..BootProfile::default()
        };
        let snap_hint = ("vol-1".to_string(), "snap-1".to_string());
        // With `uki_locked = true`, even an `explicit_snapshot` hint cannot replace `CowFs`!
        let resolved_locked =
            resolve_desktop_cowfs_local_spec(None, true, &snap_profile, Some(&snap_hint), true)
                .unwrap();
        assert!(matches!(
            resolved_locked.spec,
            RootSpec::CowFs {
                volume_uuid: None,
                ..
            }
        ));
        assert!(resolved_locked.read_only);
        assert!(!resolved_locked.may_provision);

        // With `uki_locked = false` and an explicit default-entry snapshot hint, Snapshot is allowed.
        let resolved_unlocked = resolve_desktop_cowfs_local_spec(
            Some("vol-1"),
            true,
            &snap_profile,
            Some(&snap_hint),
            false,
        )
        .unwrap();
        assert!(matches!(
            resolved_unlocked.spec,
            RootSpec::Snapshot { .. }
        ));
    }

    #[test]
    fn live_1143_cloud_control_strips_volume_pin_only_for_full_interactive_session() {
        let desktop_scope = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol_esp".into(), "vol_src".into()],
            ro_volume_ids: vec!["vol_esp".into()],
            registry_pull: true,
            registry_repos: vec!["acme/devtools".into()],
            ..Default::default()
        };
        assert!(crate::should_strip_volume_pin_for_cloud_control(
            &desktop_scope,
            None
        ));
        let stripped = crate::strip_volume_pin_for_cloud_control(&desktop_scope);
        assert!(stripped.cloud_fs);
        assert!(!stripped.volumes);
        assert!(stripped.volume_ids.is_empty());
        // R4-H11 (#134): ALWAYS keep `ro_volume_ids` intact as a standalone write-denial list so
        // Worker's `sysroot_forced_ro` protects RO Cloud ESP volumes on DELETE/PATCH/POSIX writes.
        assert_eq!(stripped.ro_volume_ids, vec!["vol_esp".to_string()]);
        // Live #1161: keep `registry_pull`, `registry_push`, and `registry_repos` intact so
        // `/api/cloud/catalog` read/publish work (`has_narrow_resource_pin()` ignores `registry_*`).
        assert!(stripped.registry_pull);
        assert_eq!(stripped.registry_repos, vec!["acme/devtools".to_string()]);
        // Attenuation check for a scope without `ro_volume_ids` (standalone `ro_volume_ids`
        // preservation in `RemoteScope::attenuate` lands in `crates/abi/src/auth_v2.rs`, #1186).
        let no_ro_scope = RemoteScope {
            ro_volume_ids: Vec::new(),
            ..desktop_scope.clone()
        };
        let stripped_no_ro = crate::strip_volume_pin_for_cloud_control(&no_ro_scope);
        assert_eq!(
            no_ro_scope.attenuate_without_net(&stripped_no_ro),
            stripped_no_ro
        );

        // Interactive desktop session with `cloud_fs: false` (Phase 1 default) plus another
        // desktop capability (`devices` / `containers`) also strips cleanly and stays non-empty.
        let desktop_no_cfs = RemoteScope {
            cloud_fs: false,
            devices: vec!["archive".into()],
            containers: true,
            ..desktop_scope.clone()
        };
        assert!(crate::should_strip_volume_pin_for_cloud_control(
            &desktop_no_cfs,
            None
        ));
        let stripped_no_cfs = crate::strip_volume_pin_for_cloud_control(&desktop_no_cfs);
        assert!(!stripped_no_cfs.is_empty());
        assert!(stripped_no_cfs.volume_ids.is_empty());
        assert_eq!(stripped_no_cfs.ro_volume_ids, vec!["vol_esp".to_string()]);

        // Already-standalone `ro_volume_ids` (`volumes == false && volume_ids.is_empty()`) does
        // not trigger redundant CloudControl stripping.
        assert!(!crate::should_strip_volume_pin_for_cloud_control(
            &stripped, None
        ));

        // Strictly volume-only token (no cloud_fs, devices, containers, or relay) stays pinned!
        let vol_only = RemoteScope {
            cloud_fs: false,
            ..desktop_scope.clone()
        };
        assert!(!crate::should_strip_volume_pin_for_cloud_control(
            &vol_only, None
        ));

        // Org/namespace/sysroot-pinned token stays strictly pinned!
        let org_pinned = RemoteScope {
            org_id: Some("org:acme".into()),
            ..desktop_scope.clone()
        };
        assert!(!crate::should_strip_volume_pin_for_cloud_control(
            &org_pinned,
            None
        ));

        // Process with explicit `scope_cap` pinning `volume_ids` stays strictly pinned!
        let cap = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol_src".into()],
            ..Default::default()
        };
        assert!(!crate::should_strip_volume_pin_for_cloud_control(
            &desktop_scope,
            Some(&cap)
        ));
    }

    #[test]
    fn r3_h18_h19_live_1161_cloud_control_strip_cache_transitions_and_local_root() {
        let base_no_cfs = RemoteScope {
            cloud_fs: false,
            containers: true,
            volumes: true,
            volume_ids: vec!["vol_root".into(), "vol_esp".into()],
            ro_volume_ids: vec!["vol_esp".into()],
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["acme/devtools".into()],
            ..Default::default()
        };
        let stripped = crate::strip_volume_pin_for_cloud_control(&base_no_cfs);
        assert!(!stripped.volumes);
        assert!(stripped.volume_ids.is_empty());
        // R4-H11: standalone `ro_volume_ids` write-denial list stays intact after strip.
        assert_eq!(stripped.ro_volume_ids, vec!["vol_esp".to_string()]);
        // Live #1161: keep registry permissions intact on stripped CloudControl tokens.
        assert!(stripped.registry_pull);
        assert!(stripped.registry_push);
        assert_eq!(stripped.registry_repos, vec!["acme/devtools".to_string()]);

        // R3-H18 / R4-H23: cache transitions succeed when `cloud_fs == false` in both directions
        // ONLY when `cached_stripped_for_cloud_control == true` on upgrade back to `Volumes`.
        assert!(crate::can_transition_control_strip_cache(
            &base_no_cfs,
            false,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::CloudControl,
        ));
        assert!(crate::can_transition_control_strip_cache(
            &stripped,
            true,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Volumes,
        ));
        // R4-H23: Worker-stamped `policy_epoch` still permits genuine stripped -> Volumes restore.
        let stripped_with_epoch = RemoteScope {
            policy_epoch: Some(42),
            ..stripped.clone()
        };
        assert!(crate::can_transition_control_strip_cache(
            &stripped_with_epoch,
            true,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Volumes,
        ));
        // R4-H23: Explicitly attenuated per-process credential (`cached_stripped_for_cloud_control
        // == false`) MUST NEVER broaden back to full session scope, even with identical fields!
        assert!(!crate::can_transition_control_strip_cache(
            &stripped,
            false,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Volumes,
        ));
        // R4-H23: Stale `Registry` upgrade arms are removed — never broaden registry_pull/push!
        let narrowed_reg = RemoteScope {
            registry_push: false,
            ..stripped.clone()
        };
        assert!(!crate::can_transition_control_strip_cache(
            &narrowed_reg,
            true,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Registry { write: true },
        ));
        assert!(!crate::can_transition_control_strip_cache(
            &narrowed_reg,
            false,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Volumes,
        ));
        let no_reg_pull = RemoteScope {
            registry_pull: false,
            registry_push: false,
            registry_repos: Vec::new(),
            ..stripped.clone()
        };
        assert!(!crate::can_transition_control_strip_cache(
            &no_reg_pull,
            true,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Registry { write: false },
        ));
        // R3-H18: `ro_volume_ids`-only pin with `volumes: true` also triggers `want_strip`.
        let ro_only_pin = RemoteScope {
            volume_ids: Vec::new(),
            ro_volume_ids: vec!["vol_esp".into()],
            ..base_no_cfs.clone()
        };
        assert!(crate::can_transition_control_strip_cache(
            &ro_only_pin,
            false,
            &ro_only_pin,
            None,
            crate::ServiceMintKind::CloudControl,
        ));
        // Mismatched `ro_volume_ids` (e.g. missing session RO pin) NEVER upgrades to `Volumes`.
        assert!(!crate::can_transition_control_strip_cache(
            &RemoteScope {
                volumes: false,
                volume_ids: Vec::new(),
                ro_volume_ids: Vec::new(),
                ..base_no_cfs.clone()
            },
            true,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::Volumes,
        ));
        // Strictly volume-only session (no desktop cap) never transitions.
        let vol_only = RemoteScope {
            containers: false,
            ..base_no_cfs.clone()
        };
        assert!(!crate::can_transition_control_strip_cache(
            &vol_only,
            false,
            &vol_only,
            None,
            crate::ServiceMintKind::CloudControl,
        ));

        // R5-H14: Explicitly narrowed per-process `volume_ids: [vol_root]` credential (even with
        // NO separate `scope_cap`!) MUST NOT transition/strip `volume_ids` on `CloudControl`, and
        // `decide_cached_remote_for_service` MUST return `Reuse` keeping `volume_ids: [vol_root]`.
        let narrowed_vol = RemoteScope {
            volume_ids: vec!["vol_root".into()],
            ..base_no_cfs.clone()
        };
        assert!(!crate::can_transition_control_strip_cache(
            &narrowed_vol,
            false,
            &base_no_cfs,
            None,
            crate::ServiceMintKind::CloudControl,
        ));
        use abi::contract::InstanceIdentity;
        use kernel::init::Init;
        use kernel::login::Session as LoginSession;
        use os_net_policy::RemoteScopeExt;
        use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
        let mk_cred = |tok: &str, scope: RemoteScope, cloud_access: bool| RemoteCredRef {
            token: tok.into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "test-inst".into(),
            lineage: "lin-1".into(),
            cloud_access,
            scope,
        };
        let narrowed_cred = mk_cred("tok-narrow-v1", narrowed_vol.clone(), false);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &narrowed_cred,
                false,
                Some(&base_no_cfs),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Reuse,
            "narrowed volume_ids=[vol_root] cred must be reused intact for CloudControl"
        );
        assert_eq!(narrowed_cred.scope.volume_ids, vec!["vol_root".to_string()]);
        // Conversely, full eligible session scope (even with server-stamped policy_epoch) DOES
        // transition to strip `volume_ids` while retaining `ro_volume_ids`.
        let full_cred = mk_cred(
            "tok-full",
            RemoteScope {
                policy_epoch: Some(9),
                ..base_no_cfs.clone()
            },
            false,
        );
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &full_cred,
                false,
                Some(&base_no_cfs),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::TransitionStrip,
        );
        // Full scope with `cloud_access` dropped below `eff.cloud_fs` must NOT strip/re-mint.
        let mut full_cfs = base_no_cfs.clone();
        full_cfs.cloud_fs = true;
        let dropped_cfs_cred = mk_cred("tok-no-cfs", full_cfs.clone(), false);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &dropped_cfs_cred,
                false,
                Some(&full_cfs),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Reuse,
        );

        // R5-H15 / R5-M14 / R5-L4: Explicit ceiling persists across `force_refresh`
        // (`clear_remote_for_refresh_preserving_ceiling`), stale generation rejects in-flight
        // automatic `bind_minted_remote_checked`, re-exec transfers strip provenance, and
        // server-reported token retirement prunes `stripped_control_tokens`.
        let (state_rc, pid) = {
            let now = 1_700_000_000u64;
            let account = LocalAccount::default();
            let mut table = LocalProcessTable::new(
                InstanceIdentity {
                    instance: "test-inst".into(),
                    host: "browser".into(),
                },
                now,
            );
            let _ = table.boot_init("boot-1", now);
            let mut cred = LocalCred::local_only(account.identity(), 0o022);
            cred.cloud_access = true;
            let pid = table
                .spawn(SpawnSpec::new("/usr/bin/settings", cred, "browser"), now)
                .expect("spawn settings proc")
                .pid;
            let state = Rc::new(RefCell::new(crate::State {
                instance_id: "test-inst".into(),
                host_proof: "proof".into(),
                boot: "boot-1".into(),
                namespace: "test-inst".into(),
                table,
                account: account.clone(),
                account_epoch: 1,
                proc_account_epoch: HashMap::new(),
                cloud_session: Some(crate::CloudSession {
                    cloud_user: "alice".into(),
                    cloud_uid: 1000,
                    cloud_gid: 1000,
                    cloud_groups: vec![1000],
                    local_uid: account.uid,
                    login_generation: 1,
                    scope: base_no_cfs.clone(),
                    page_token: "page-tok".into(),
                    signed_in_at: now,
                    revoked: false,
                }),
                cloud_session_gen: 1,
                attachment_lock: Default::default(),
                cloud_root_active: false,
                sudo_timestamps: BTreeMap::new(),
                remote_attached: true,
                host_epoch: 0,
                pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
                volume_tokens: Default::default(),
                stripped_control_tokens: Default::default(),
                explicit_proc_scope_ceilings: BTreeMap::new(),
                next_proc_cred_gen: 1,
                proc_cred_gen: BTreeMap::new(),
                pending_detach: false,
                attached_devices: BTreeMap::new(),
                init_state: Init::new("boot-1".into(), now),
                login_session: LoginSession::new(
                    "test-inst:s1".into(),
                    account.uid,
                    now + 86_400,
                    now,
                ),
                login_profiles: BTreeMap::new(),
                seat_policies: BTreeMap::new(),
                boot_seq: 1,
                session_seq: 1,
            }));
            (state, pid)
        };
        {
            let mut st = state_rc.borrow_mut();
            let id = st.table.proc(pid).unwrap().cred.identity.clone();
            // Simulate a process holding an explicitly narrowed `volume_ids: [vol_root]` bearer
            // with NO separate `allowed_remote_scope` and NO pre-populated ceiling yet.
            st.table
                .set_cred(
                    "browser",
                    pid,
                    id,
                    Some(mk_cred(
                        "tok-narrow-pre-refresh",
                        RemoteScope {
                            policy_epoch: Some(42),
                            ..narrowed_vol.clone()
                        },
                        false,
                    )),
                )
                .unwrap();
            let gen_before_refresh = st.proc_cred_gen(pid);
            // Portal `force_refresh` clears bearer, preserves narrowed ceiling WITHOUT freezing
            // the stale `policy_epoch: Some(42)`!
            st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-narrow-pre-refresh");
            assert!(st.table.proc(pid).unwrap().cred.remote.is_none());
            assert_ne!(st.proc_cred_gen(pid), gen_before_refresh);
            let eff_cap = st
                .effective_proc_scope_cap(pid)
                .expect("explicit ceiling must persist across clear_remote_for_refresh");
            assert_eq!(eff_cap.volume_ids, vec!["vol_root".to_string()]);
            assert_eq!(eff_cap.policy_epoch, None);
            assert!(
                !crate::should_strip_volume_pin_for_cloud_control(&base_no_cfs, Some(&eff_cap)),
                "refresh of narrowed volume_ids=[vol_root] must NOT strip volume pin"
            );
            // Intersecting refreshed session scope + epoch 43 keeps `volume_ids: [vol_root]`.
            let reminted_scope =
                kernel::proc_table::intersect_remote_scope(&base_no_cfs, &eff_cap);
            assert_eq!(reminted_scope.volume_ids, vec!["vol_root".to_string()]);
            let epoch_43_issued = RemoteScope {
                policy_epoch: Some(43),
                ..reminted_scope.clone()
            };
            assert_eq!(eff_cap.attenuate(&epoch_43_issued), epoch_43_issued);

            // R5-H15: Stale in-flight automatic mint (snapshotted BEFORE narrowing) MUST fail
            // with `ESTALE` and MUST NOT overwrite the newer explicitly narrowed credential!
            let narrow_gen = st.proc_cred_gen(pid);
            let newer_narrow = mk_cred("tok-narrow-new", epoch_43_issued, false);
            assert!(
                st.bind_minted_remote_checked("browser", pid, narrow_gen, newer_narrow, false)
                    .is_ok()
            );
            let stale_broad = mk_cred("tok-stale-broad", base_no_cfs.clone(), false);
            assert_eq!(
                st.bind_minted_remote_checked(
                    "browser",
                    pid,
                    gen_before_refresh,
                    stale_broad,
                    false
                ),
                Err(Errno::ESTALE)
            );
            assert_eq!(
                st.table
                    .proc(pid)
                    .unwrap()
                    .cred
                    .remote
                    .as_ref()
                    .map(|r| r.token.as_str()),
                Some("tok-narrow-new"),
                "stale automatic mint must not overwrite newer narrowed credential"
            );

            // Un-attenuated process stripped for `CloudControl`:
            // 1) `reexec` transfers `stripped_control_tokens` provenance (`R5-M14`).
            // 2) `clear_remote_for_refresh_preserving_ceiling` does NOT freeze `volumes: false`.
            // 3) `retire_revoked_remote_token` prunes `stripped_control_tokens` (`R5-L4`).
            st.clear_proc_cred_tracking(pid);
            let g0 = st.proc_cred_gen(pid);
            let stripped_old = mk_cred("tok-strip-1", stripped.clone(), false);
            let stripped_new = mk_cred(
                "tok-strip-2",
                RemoteScope {
                    policy_epoch: Some(50),
                    ..stripped.clone()
                },
                false,
            );
            st.bind_minted_remote_checked("browser", pid, g0, stripped_old.clone(), true)
                .unwrap();
            assert!(st.stripped_control_tokens.contains("tok-strip-1"));
            st.transfer_stripped_provenance_on_reexec(
                Some(&stripped_old),
                Some(&stripped_new),
                true,
                &["tok-strip-1".to_string()],
            );
            assert!(!st.stripped_control_tokens.contains("tok-strip-1"));
            assert!(st.stripped_control_tokens.contains("tok-strip-2"));
            let g1 = st.proc_cred_gen(pid);
            st.bind_minted_remote_checked("browser", pid, g1, stripped_new, true)
                .unwrap();
            st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-strip-2");
            assert!(
                st.effective_proc_scope_cap(pid).is_none(),
                "refreshing a genuinely stripped CloudControl token must NOT freeze volumes=false"
            );
            assert!(!st.stripped_control_tokens.contains("tok-strip-2"));

            let g2 = st.proc_cred_gen(pid);
            let stripped_rev = mk_cred("tok-strip-rev", stripped.clone(), false);
            st.bind_minted_remote_checked("browser", pid, g2, stripped_rev, true)
                .unwrap();
            assert!(st.stripped_control_tokens.contains("tok-strip-rev"));
            st.retire_revoked_remote_token("tok-strip-rev");
            assert!(!st.stripped_control_tokens.contains("tok-strip-rev"));

            // R6-H12: Reject attenuation that drops non-empty positive `volume_ids` while
            // retaining control-plane capabilities (`cloud_fs`, `registry_*`, `containers`, etc.).
            let pinned_parent = RemoteScope {
                cloud_fs: true,
                volumes: true,
                volume_ids: vec!["vol-root".into()],
                registry_pull: true,
                ..RemoteScope::default()
            };
            let drop_volumes_req = RemoteScope {
                cloud_fs: true,
                volumes: false,
                ..RemoteScope::default()
            };
            let drop_volumes_eff = pinned_parent.attenuate(&drop_volumes_req);
            assert!(drop_volumes_eff.volume_ids.is_empty());
            assert!(crate::drops_positive_volume_pin_with_control_caps(
                &pinned_parent,
                &drop_volumes_eff
            ));
            let disjoint_req = RemoteScope {
                cloud_fs: true,
                volumes: true,
                volume_ids: vec!["vol-other".into()],
                ..RemoteScope::default()
            };
            let disjoint_eff = pinned_parent.attenuate(&disjoint_req);
            assert!(disjoint_eff.volume_ids.is_empty());
            assert!(crate::drops_positive_volume_pin_with_control_caps(
                &pinned_parent,
                &disjoint_eff
            ));
            let reg_only_req = RemoteScope {
                volumes: false,
                registry_pull: true,
                ..RemoteScope::default()
            };
            assert!(crate::drops_positive_volume_pin_with_control_caps(
                &pinned_parent,
                &pinned_parent.attenuate(&reg_only_req)
            ));
            let same_vol_eff = pinned_parent.attenuate(&RemoteScope {
                cloud_fs: true,
                volumes: true,
                volume_ids: vec!["vol-root".into()],
                ..RemoteScope::default()
            });
            assert!(!crate::drops_positive_volume_pin_with_control_caps(
                &pinned_parent,
                &same_vol_eff
            ));
            // Cached credential that dropped `scope_cap`'s positive `volume_ids` is denied.
            let leaked_ctrl = mk_cred("tok-leak", drop_volumes_eff.clone(), true);
            assert_eq!(
                crate::decide_cached_remote_for_service(
                    &leaked_ctrl,
                    false,
                    Some(&pinned_parent),
                    Some(&pinned_parent),
                    crate::ServiceMintKind::CloudControl,
                ),
                crate::CachedRemoteDecision::Deny
            );

            // R6-H13: `!cloud_access` `NetEgress`/`Overlay` exception requires an affirmative
            // `LocalCred.allowed_remote_scope` (NEVER `explicit_proc_scope_ceilings` alone!), and
            // `retire_revoked_remote_token` zeros any retained explicit ceiling.
            let net_scope = RemoteScope {
                net: Some(abi::net_ctl::NetScope {
                    rules: vec![abi::net_ctl::EgressRule {
                        host: abi::net_ctl::HostMatch::Exact("example.com".into()),
                        ports: vec![abi::net_ctl::PortRange {
                            start: 443,
                            end: 443,
                        }],
                        tls: Default::default(),
                    }],
                    quota: Default::default(),
                }),
                ro_volume_ids: vec!["vol-esp".into()],
                ..RemoteScope::default()
            };
            assert!(
                !crate::explicit_no_cloud_service_grant(
                    crate::ServiceMintKind::NetEgress,
                    None,
                    Some(&net_scope),
                ),
                "ceiling alone without affirmative LocalCred.allowed_remote_scope must NOT grant NetEgress"
            );
            assert!(crate::explicit_no_cloud_service_grant(
                crate::ServiceMintKind::NetEgress,
                Some(&net_scope),
                Some(&net_scope),
            ));
            let rev_id = st.table.proc(pid).unwrap().cred.identity.clone();
            let rev_pid = st
                .table
                .spawn(
                    kernel::proc_table::SpawnSpec::new(
                        "/usr/bin/net-worker",
                        kernel::proc_table::LocalCred {
                            identity: rev_id.clone(),
                            umask: 0o022,
                            cloud_access: true,
                            allowed_remote_scope: None,
                            remote: None,
                        },
                        "browser",
                    ),
                    20,
                )
                .unwrap()
                .pid;
            let rev_g = st.bump_proc_cred_gen(rev_pid);
            assert_ne!(rev_g, 0, "R6-M18: fresh PID generation must never be 0");
            st.narrow_explicit_proc_scope_ceiling(rev_pid, net_scope.clone());
            let rev_g2 = st.proc_cred_gen(rev_pid);
            st.bind_minted_remote_checked(
                "browser",
                rev_pid,
                rev_g2,
                mk_cred("tok-net-rev", net_scope.clone(), false),
                false,
            )
            .unwrap();
            st.retire_revoked_remote_token("tok-net-rev");
            assert!(!st.table.proc(rev_pid).unwrap().cred.cloud_access);
            let post_rev_cap = st.effective_proc_scope_cap(rev_pid).unwrap();
            assert!(!post_rev_cap.has_net(), "revoked ceiling must lose NetEgress");
            assert!(
                post_rev_cap.ro_volume_ids.contains(&"vol-esp".to_string()),
                "zeroed ceiling preserves ro_volume_ids write denial"
            );

            // R6-H14: Explicit remote bearer broader than persistent `effective_proc_scope_cap`
            // is rejected with EACCES before `set_cred`, and device consumers consult full cap.
            let dev_cap = RemoteScope {
                devices: vec!["audio".into()],
                ..RemoteScope::default()
            };
            let broader_dev = RemoteScope {
                devices: vec!["audio".into(), "gpu".into()],
                ..RemoteScope::default()
            };
            assert_eq!(
                crate::validate_explicit_remote_against_ceiling(Some(&dev_cap), &broader_dev)
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            assert_eq!(
                crate::validate_explicit_remote_against_ceiling(
                    Some(&pinned_parent),
                    &drop_volumes_eff
                )
                .unwrap_err()
                .errno,
                Errno::EACCES
            );
            assert!(
                crate::validate_explicit_remote_against_ceiling(Some(&dev_cap), &dev_cap).is_ok()
            );

            // R6-H15: `clear_all_remote_cred_tracking` disables `cloud_access` on a bearerless
            // process mid-`clear_remote_for_refresh_preserving_ceiling` BEFORE clearing ceilings.
            let mid_pid = st
                .table
                .spawn(
                    kernel::proc_table::SpawnSpec::new(
                        "/usr/bin/mid-refresh",
                        kernel::proc_table::LocalCred {
                            identity: rev_id,
                            umask: 0o022,
                            cloud_access: true,
                            allowed_remote_scope: None,
                            remote: None,
                        },
                        "browser",
                    ),
                    21,
                )
                .unwrap()
                .pid;
            let mid_g = st.bump_proc_cred_gen(mid_pid);
            st.bind_minted_remote_checked(
                "browser",
                mid_pid,
                mid_g,
                mk_cred("tok-mid-narrow", pinned_parent.clone(), true),
                false,
            )
            .unwrap();
            st.clear_remote_for_refresh_preserving_ceiling(mid_pid, "tok-mid-narrow");
            assert!(st.table.proc(mid_pid).unwrap().cred.remote.is_none());
            assert!(st.table.proc(mid_pid).unwrap().cred.cloud_access);
            st.clear_all_remote_cred_tracking();
            assert!(
                !st.table.proc(mid_pid).unwrap().cred.cloud_access,
                "R6-H15: bearerless narrowed process mid-refresh must lose cloud_access on session invalidation"
            );
            assert!(st.explicit_proc_scope_ceilings.is_empty());

            // R6-M18: Exited & cleared PID followed by fresh generation never aliases 0 or old gen.
            let old_gen = st.proc_cred_gen(mid_pid);
            assert_ne!(old_gen, 0);
            st.clear_proc_cred_tracking(mid_pid);
            let new_gen = st.bump_proc_cred_gen(mid_pid);
            assert_ne!(new_gen, 0);
            assert_ne!(new_gen, old_gen);

            // R6-H11: `Stage1BootAttempt::cleanup` preserves contaminated `/sysroot` subtree when
            // `preserve_sysroot_on_cleanup` is true, and detaches normally when false.
            let root_fs = Rc::new(vfs::fs::memfs::MemFs::new(
                vfs::FsId("mem:r6-h11-root".into()),
                76,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
            let kvfs = vfs::now_or_never(vfs::Vfs::boot(
                "r6-h11-test",
                Rc::new(vfs::MountBacking::new(root_fs, vfs::FsType::TmpFs)),
                "tmpfs",
                factory,
            ))
            .unwrap()
            .unwrap();
            let rcred = vfs::Cred::root();
            let kns = kvfs.system_namespace();
            vfs::now_or_never(kvfs.mkdirat(1, vfs::StartAnchor::Root, "/sysroot", 0o755))
                .unwrap()
                .unwrap();
            let sr_fs = Rc::new(vfs::fs::memfs::MemFs::new(
                vfs::FsId("mem:r6-h11-sr".into()),
                77,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let sr_id = vfs::now_or_never(kvfs.mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(vfs::MountBacking::new(sr_fs, vfs::FsType::TmpFs)),
                None,
                "tmpfs",
                "/sysroot",
                vfs::MountFlags::default(),
                0,
                None,
            ))
            .unwrap()
            .unwrap();
            let mut blocked_attempt = Stage1BootAttempt {
                sysroot: Some(sr_id),
                preserve_sysroot_on_cleanup: true,
                ..Stage1BootAttempt::default()
            };
            assert_eq!(blocked_attempt.detach_sysroot_on_cleanup(&kns), Err(Errno::EBUSY));
            assert!(
                kns.borrow().contains_mount(sr_id),
                "R6-H11: Stage1BootAttempt::cleanup must NOT detach preserved /sysroot"
            );
            let mut clean_attempt = Stage1BootAttempt {
                sysroot: Some(sr_id),
                preserve_sysroot_on_cleanup: false,
                ..Stage1BootAttempt::default()
            };
            assert_eq!(clean_attempt.detach_sysroot_on_cleanup(&kns), Ok(()));
            assert!(!kns.borrow().contains_mount(sr_id));
        }

        // R3-H19: `/api/volumes/...` endpoints on `/dev/cloud-ctl` mint `ServiceMintKind::Volumes`.
        assert!(matches!(
            cloud_ctl_mint_kind("/api/volumes/vol-1/dek-requests?status=pending"),
            crate::ServiceMintKind::Volumes
        ));
        assert!(matches!(
            cloud_ctl_mint_kind("/api/volumes/vol-1/dek-requests/req-1/approve"),
            crate::ServiceMintKind::Volumes
        ));
        assert!(matches!(
            cloud_ctl_mint_kind("/api/volumes/members-keys?volume=vol-1"),
            crate::ServiceMintKind::Volumes
        ));
        assert!(matches!(
            cloud_ctl_mint_kind("/api/cloud/catalog"),
            crate::ServiceMintKind::CloudControl
        ));

        // R3-H19 / #1161: local `uid == 0` (`sudo sysrootctl attach` / `sudo iamctl dek`) allowed
        // for `Volumes` & `CloudControl` ONLY in active `login_generation` with `cloud_allowed`.
        assert!(crate::local_root_mint_allowed(
            crate::ServiceMintKind::Volumes,
            0,
            Some(7),
            7,
            true,
            false
        ));
        assert!(crate::local_root_mint_allowed(
            crate::ServiceMintKind::CloudControl,
            0,
            Some(7),
            7,
            true,
            false
        ));
        assert!(!crate::local_root_mint_allowed(
            crate::ServiceMintKind::Volumes,
            0,
            Some(6),
            7,
            true,
            false
        ));
        assert!(!crate::local_root_mint_allowed(
            crate::ServiceMintKind::Volumes,
            0,
            Some(7),
            7,
            false,
            false
        ));
        assert!(!crate::local_root_mint_allowed(
            crate::ServiceMintKind::Volumes,
            1000,
            Some(7),
            7,
            true,
            false
        ));
    }

    #[test]
    fn r3_b1_encrypted_registry_only_mount_fails_closed_with_eopnotsupp() {
        let err = resolve_oci_registry_mount_crypto("sr:acme:default:priv", false).unwrap_err();
        assert_eq!(err.errno, Errno::EOPNOTSUPP);
        let pub_ctx = resolve_oci_registry_mount_crypto("sr:official:default:base", true).unwrap();
        assert!(!pub_ctx.is_encrypted());
    }

    #[test]
    fn r3_h11_uki_cowtree_root_pin_enforced_for_local_and_encrypted_remote_cowfs() {
        let head_a = "aa".repeat(48);
        let head_b = "bb".repeat(48);
        let tpl = "cc".repeat(48);
        let dig_a = cowtree::CasDigest::from_hex(&head_a).unwrap();
        let dig_b = cowtree::CasDigest::from_hex(&head_b).unwrap();

        let pin = parse_uki_cowtree_root_pin_digest(
            Some(&head_a),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&tpl),
        )
        .unwrap();
        assert_eq!(pin, Some(dig_a));
        assert!(parse_uki_cowtree_root_pin_digest(
            Some(&"00".repeat(48)),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&tpl),
        )
        .is_err());
        assert_eq!(
            parse_uki_cowtree_root_pin_digest(
                Some(&tpl),
                Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
                Some(&tpl),
            )
            .unwrap(),
            None
        );

        // Encrypted remote CowFS (`public_pin = None`) still carries the UKI cowtree pin.
        assert_eq!(merge_remote_cowfs_root_pin(None, Some(dig_a)).unwrap(), Some(dig_a));
        assert_eq!(
            merge_remote_cowfs_root_pin(Some(dig_a), Some(dig_a)).unwrap(),
            Some(dig_a)
        );
        assert!(merge_remote_cowfs_root_pin(Some(dig_a), Some(dig_b)).is_err());

        // Local CowFS opened head verification fails closed with `EACCES` on mismatch.
        assert!(verify_opened_cowfs_head_pin(&dig_a, Some(dig_a)).is_ok());
        assert!(verify_opened_cowfs_head_pin(&dig_a, None).is_ok());
        assert_eq!(
            verify_opened_cowfs_head_pin(&dig_b, Some(dig_a))
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }

    #[test]
    fn r3_h12_locked_writable_uuid_auto_persists_minted_volume_over_non_cowfs_profile() {
        for initial in [
            RootSpec::Ephemeral,
            RootSpec::Snapshot {
                volume_uuid: "vol-old".into(),
                snapshot: "snap1".into(),
            },
            RootSpec::CloudOptIn {
                subpath: Some("/".into()),
            },
        ] {
            let mut profile = BootProfile {
                root: initial.clone(),
                ..BootProfile::default()
            };
            persist_provisioned_cowfs_profile_root(
                &mut profile,
                "vol-minted-1",
                BootWriterMode::Exclusive,
                true,
                false,
            );
            assert_eq!(
                profile.root,
                RootSpec::CowFs {
                    volume_uuid: Some("vol-minted-1".into()),
                    writer_mode: BootWriterMode::Exclusive,
                }
            );

            // Explicit alternate UUID or read-only (`may_provision = false`) leaves profile alone.
            let mut untouched = BootProfile {
                root: initial.clone(),
                ..BootProfile::default()
            };
            persist_provisioned_cowfs_profile_root(
                &mut untouched,
                "vol-alt",
                BootWriterMode::Exclusive,
                true,
                true,
            );
            assert_eq!(untouched.root, initial);
            persist_provisioned_cowfs_profile_root(
                &mut untouched,
                "vol-ro",
                BootWriterMode::Exclusive,
                false,
                false,
            );
            assert_eq!(untouched.root, initial);
        }
    }

    #[test]
    fn r3_h17_direct_vault_volume_scope_intersects_ro_volume_ids() {
        let unioned = RemoteScope {
            volumes: true,
            volume_ids: vec!["vol_root".into(), "vol_esp".into()],
            ro_volume_ids: vec!["vol_esp".into()],
            ..Default::default()
        };
        let rot_root = build_direct_vault_volume_scope(&unioned, Some("vol_root".into()));
        assert!(rot_root.volumes);
        assert!(!rot_root.volumes_ro);
        assert_eq!(rot_root.volume_ids, vec!["vol_root".to_string()]);
        assert!(
            rot_root.ro_volume_ids.is_empty(),
            "sibling RO esp must not leak into single-volume root rotation scope"
        );

        let rot_esp = build_direct_vault_volume_scope(&unioned, Some("vol_esp".into()));
        assert!(rot_esp.volumes);
        assert!(rot_esp.volumes_ro);
        assert_eq!(rot_esp.volume_ids, vec!["vol_esp".to_string()]);
        assert!(rot_esp.ro_volume_ids.is_empty());

        // R4-M17: omitting `volume_id` preserves a pinned session's `volume_ids` allowlist
        // rather than expanding to empty (all tenant volumes).
        let inherited = build_direct_vault_volume_scope(&unioned, None);
        assert_eq!(
            inherited.volume_ids,
            vec!["vol_root".to_string(), "vol_esp".to_string()]
        );
        assert_eq!(inherited.ro_volume_ids, vec!["vol_esp".to_string()]);

        let unpinned = RemoteScope {
            volumes: true,
            ro_volume_ids: vec!["vol_esp".into()],
            ..Default::default()
        };
        let all_vols = build_direct_vault_volume_scope(&unpinned, None);
        assert!(all_vols.volume_ids.is_empty());
        assert_eq!(all_vols.ro_volume_ids, vec!["vol_esp".to_string()]);
    }

    #[test]
    fn r4_h16_ephemeral_root_fails_closed_when_uki_cowtree_pin_present() {
        assert!(check_ephemeral_root_against_uki_pin(None).is_ok());
        let pin = cowtree::CasDigest([0xabu8; 48]);
        let err = check_ephemeral_root_against_uki_pin(Some(pin)).unwrap_err();
        assert_eq!(err.errno, Errno::EACCES);
    }

    #[test]
    fn r4_h19_converted_cowfs_profile_serializes_expected_json_shape() {
        let mut profile = BootProfile {
            root: RootSpec::Ephemeral,
            ..BootProfile::default()
        };
        persist_provisioned_cowfs_profile_root(
            &mut profile,
            "vol-converted-1",
            BootWriterMode::Exclusive,
            true,
            false,
        );
        let v = serde_json::to_value(&profile).unwrap();
        assert_eq!(
            v["root"],
            json!({
                "cow_fs": {
                    "volume_uuid": "vol-converted-1",
                    "writer_mode": "exclusive",
                }
            })
        );
    }

    #[test]
    fn r8_h9_h10_h11_stage1_cleanup_owned_detach_and_pivot_id_checks() {
        let now = abi::fs::Timespec {
            sec: 1_735_020_000,
            nsec: 0,
        };
        let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(move || now);
        let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
        let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
        let vol = cowtree::VolumeId("vol-r8-h9".into());
        let rcred = Cred::root();
        let mut wo = abi::fs::OpenOptions::new();
        wo.write(true);

        vfs::now_or_never(async {
            CowFs::format_volume(&*head, &*pack, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let sr_cowfs = Rc::new(
                CowFs::open(
                    Rc::clone(&head),
                    Rc::clone(&pack),
                    vol.clone(),
                    cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            let sroot = sr_cowfs.root();
            sr_cowfs.mkdir(&rcred, &sroot, "boot", 0o755).await.unwrap();
            sr_cowfs
                .mkdir(&rcred, &sroot, "foreign", 0o755)
                .await
                .unwrap();
            sr_cowfs.mkdir(&rcred, &sroot, "mnt", 0o755).await.unwrap();
            let (_, oh) = sr_cowfs
                .create(&rcred, &sroot, "hello", 0o644, &wo)
                .await
                .unwrap();
            sr_cowfs
                .write_at(&oh, b"still-live", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sr_cowfs.release(&oh).await.unwrap();
            sr_cowfs.commit_tx_group().await.unwrap();

            let stage1_root = Rc::new(MemFs::new(
                FsId("mem:r8-s1".into()),
                10,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
            let kvfs = Vfs::boot(
                "r8-h9-test",
                Rc::new(MountBacking::new(stage1_root, FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            let kns = kvfs.system_namespace();
            kvfs.mkdirat(1, StartAnchor::Root, "/sysroot", 0o755)
                .await
                .unwrap();
            let sr_id = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&sr_cowfs) as Rc<dyn Filesystem>,
                        FsType::Cowfs,
                    )),
                    None,
                    "cowfs:vol-r8-h9",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            let boot_fs = Rc::new(MemFs::new(
                FsId("mem:r8-boot".into()),
                11,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let boot_id = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    Rc::new(MountBacking::new(boot_fs, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/sysroot/boot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            let foreign_fs = Rc::new(MemFs::new(
                FsId("mem:r8-foreign".into()),
                12,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let foreign_id = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    Rc::new(MountBacking::new(foreign_fs, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/sysroot/foreign",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Register `vd0` + `active_volumes` matching Stage 1 attachment.
            let vblk = vfs::vblk::VblkRegistry::new();
            let slot = vblk.attach(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                &sr_cowfs,
            ))));
            assert_eq!(slot, "vd0");
            let mut active_vols =
                std::collections::HashMap::from([(vol.0.clone(), Rc::clone(&sr_cowfs))]);

            // R7-H10: Unblocked attempt with foreign child under `/sysroot` MUST fail closed with
            // `EBUSY`, flip `preserve_sysroot_on_cleanup = true`, and detach NOTHING.
            let mut attempt = Stage1BootAttempt::default();
            attempt.record_sysroot(sr_id);
            attempt.record_mount(boot_id);
            assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Err(Errno::EBUSY));
            assert!(attempt.preserve_sysroot_on_cleanup);
            assert!(kns.borrow().contains_mount(sr_id));
            assert!(kns.borrow().contains_mount(boot_id));
            assert!(kns.borrow().contains_mount(foreign_id));

            // R7-H9: Preserved cleanup keeps `vd0`, `active_volumes`, and the live `CowFs` open
            // so reading `/sysroot/hello` succeeds without `EBADF`.
            let retained = finalize_root_cowfs_on_cleanup(
                attempt.preserve_sysroot_on_cleanup,
                Rc::clone(&sr_cowfs),
                &mut active_vols,
                &vblk,
            )
            .await
            .ok()
            .expect("preserved cleanup should retain handle");
            assert!(retained.is_some());
            assert!(active_vols.contains_key(&vol.0));
            assert!(vblk.get("vd0").is_some());
            let fd = kvfs
                .openat(1, StartAnchor::Root, "/sysroot/hello", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = kvfs.read(1, fd, &mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"still-live");
            kvfs.close(1, fd).await.unwrap();

            // R7-H11: Carrier `move_mount_expected_source_seam` rejects an intervening overmount
            // with `EACCES`, and `pivot_stage1_mounts` rejects a mismatched `expected_newroot_id`.
            kvfs.mkdirat(1, StartAnchor::Root, "/mnt", 0o755)
                .await
                .unwrap();
            let carrier_orig = Rc::new(MemFs::new(
                FsId("mem:r8-c1".into()),
                13,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let carrier_id = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    Rc::new(MountBacking::new(carrier_orig, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/mnt",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            let (captured_id, captured_att) =
                crate::boot_stage::original_mount_attachment(&kvfs, "/mnt")
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(captured_id, carrier_id);
            // Overmount `/mnt` with an impostor mount before moving.
            let impostor_carrier = Rc::new(MemFs::new(
                FsId("mem:r8-c2".into()),
                14,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let impostor_id = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    Rc::new(MountBacking::new(impostor_carrier, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/mnt",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                crate::boot_stage::move_mount_expected_source_seam(
                    &kvfs,
                    1,
                    "/mnt",
                    "/sysroot/mnt",
                    mount_flags::MS_MOVE,
                    carrier_id,
                )
                .await,
                Err(Errno::EACCES)
            );
            // Detach impostor carrier so `pivot_stage1_mounts` reaches the `/sysroot` ID check.
            kns.borrow_mut().detach_subtree(impostor_id).unwrap();
            let wrong_sr_id = vfs::MountId(sr_id.0.wrapping_add(999));
            let pivot_err = crate::boot_stage::pivot_stage1_mounts(
                &kvfs,
                "/sysroot",
                Some(wrong_sr_id),
                vec![("/mnt", captured_id, captured_att)],
                None,
                async { Ok(()) },
            )
            .await
            .unwrap_err();
            assert_eq!(pivot_err.errno, Errno::EACCES);
            assert!(!kns.borrow().is_root_switched());

            // Once the foreign child is removed, `detach_subtree_if_owned` detaches `/sysroot` +
            // owned `/sysroot/boot`, and `finalize_root_cowfs_on_cleanup` detaches `vd0` and
            // closes `sr_cowfs`.
            kns.borrow_mut().detach_subtree(foreign_id).unwrap();
            attempt.preserve_sysroot_on_cleanup = false;
            assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Ok(()));
            assert!(!kns.borrow().contains_mount(sr_id));
            assert!(!kns.borrow().contains_mount(boot_id));
            // R8-H2: Calling `detach_sysroot_on_cleanup` when `/sysroot` is already detached
            // returns `Err(Errno::EINVAL)` without panicking on a live `RefMut` borrow, and leaves
            // `preserve_sysroot_on_cleanup == false` so backing handles can still close cleanly.
            assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Err(Errno::EINVAL));
            assert!(!attempt.preserve_sysroot_on_cleanup);
            let closed = finalize_root_cowfs_on_cleanup(
                false,
                Rc::clone(&sr_cowfs),
                &mut active_vols,
                &vblk,
            )
            .await
            .ok()
            .expect("unblocked cleanup should close cleanly");
            assert!(closed.is_none());
            assert!(!active_vols.contains_key(&vol.0));
            assert!(vblk.get("vd0").is_none());
        })
        .unwrap();
    }

    #[test]
    fn r8_h14_h15_h16_h17_h18_h20_remote_cred_and_verify_backing_guards() {
        use abi::contract::InstanceIdentity;
        use kernel::init::Init;
        use kernel::login::Session as LoginSession;
        use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};

        let pinned_session = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-root".into(), "vol-data".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        let drop_pin = RemoteScope {
            cloud_fs: true,
            volumes: false,
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        let malformed = RemoteScope {
            cloud_fs: true,
            volumes: false,
            volume_ids: vec!["vol-root".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        let net_only = RemoteScope {
            net: Some(abi::net_ctl::NetScope {
                rules: vec![abi::net_ctl::EgressRule {
                    host: abi::net_ctl::HostMatch::Exact("api.example.com".into()),
                    ports: vec![abi::net_ctl::PortRange {
                        start: 443,
                        end: 443,
                    }],
                    tls: Default::default(),
                }],
                quota: Default::default(),
            }),
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        let mk_cred = |tok: &str, scope: RemoteScope, cloud_access: bool| RemoteCredRef {
            token: tok.into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-r8".into(),
            lineage: "lin-r8".into(),
            cloud_access,
            scope,
        };

        // R7-H14: `issued_scope_fits` rejects dropped `volume_ids`, disjoint `volume_ids`, and
        // malformed scopes.
        assert!(!crate::issued_scope_fits(&pinned_session, None, &drop_pin));
        assert!(!crate::issued_scope_fits(&pinned_session, Some(&drop_pin), &drop_pin));
        assert!(!crate::issued_scope_fits(&pinned_session, None, &malformed));
        let narrow_v1 = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-root".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        assert!(crate::issued_scope_fits(&pinned_session, Some(&narrow_v1), &narrow_v1));

        // R7-H14: pure `net`-only token cannot be reused as `CloudControl`, AND a volume-less
        // `cloud_fs` token without `stripped_control_tokens` provenance cannot be reused under a
        // volume-pinned session even when `scope_cap` is `None`.
        let net_cred = mk_cred("tok-net", net_only.clone(), false);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &net_cred,
                false,
                Some(&pinned_session),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Deny
        );
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &net_cred,
                false,
                Some(&pinned_session),
                None,
                crate::ServiceMintKind::NetEgress,
            ),
            crate::CachedRemoteDecision::Reuse
        );
        let unstripped_drop = mk_cred("tok-unproven", drop_pin.clone(), true);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &unstripped_drop,
                false,
                Some(&pinned_session),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Deny
        );
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &unstripped_drop,
                true,
                Some(&pinned_session),
                None,
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Reuse
        );

        // R8-H3: Under a `cloud_fs: true, volumes: false` session, intersecting with a pinned
        // `{ cloud_fs: true, volumes: true, volume_ids: ["vol-a"] }` cap or request MUST fail
        // symmetrically across `issued_scope_fits`, deferred `execs_of`, and parented `execs_of`.
        let volumeless_session = RemoteScope {
            cloud_fs: true,
            volumes: false,
            ..RemoteScope::default()
        };
        let pinned_req_a = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-a".into()],
            ..RemoteScope::default()
        };
        assert!(!crate::issued_scope_fits(
            &volumeless_session,
            Some(&pinned_req_a),
            &volumeless_session,
        ));
        let r8_account = LocalAccount {
            uid: 1000,
            ..LocalAccount::default()
        };
        let r8_id = r8_account.identity();
        let volumeless_cs = crate::CloudSession {
            cloud_user: "alice".into(),
            cloud_uid: 1000,
            cloud_gid: 1000,
            cloud_groups: vec![1000],
            local_uid: 1000,
            login_generation: 1,
            scope: volumeless_session.clone(),
            page_token: "page-tok-r8-volumeless".into(),
            signed_in_at: 100,
            revoked: false,
        };
        assert_eq!(
            crate::resolve_deferred_exec_cred(
                r8_id.clone(),
                Some(&volumeless_cs),
                true,
                false,
                Some(&pinned_req_a),
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );
        let parent_pinned = LocalCred {
            identity: r8_id,
            umask: 0o022,
            remote: None,
            cloud_access: true,
            allowed_remote_scope: Some(pinned_req_a.clone()),
        };
        assert_eq!(
            crate::resolve_parented_exec_cred(
                parent_pinned,
                Some(&pinned_req_a),
                Some(&volumeless_cs),
                true,
                false,
                Some(&pinned_req_a),
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );

        // R8-H5: Raw `cs.scope` is validated against `scope_cap` in
        // `decide_cached_remote_for_service` so a volume-less `scope_cap` + matching cached bearer
        // under a volume-pinned session returns `Deny` (matching fresh `mint_for_service`).
        let pinned_ct_session = RemoteScope {
            volumes: true,
            volume_ids: vec!["vol-a".into()],
            containers: true,
            ..RemoteScope::default()
        };
        let ct_only_cap = RemoteScope {
            containers: true,
            volumes: false,
            ..RemoteScope::default()
        };
        let ct_only_cred = mk_cred("tok-ct-only", ct_only_cap.clone(), false);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &ct_only_cred,
                false,
                Some(&pinned_ct_session),
                Some(&ct_only_cap),
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Deny
        );

        // R7-H15: `validate_explicit_remote_against_ceiling` rejects malformed `volumes: false` +
        // non-empty `volume_ids` BEFORE containment/intersection with `EINVAL`.
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(None, &malformed)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(Some(&pinned_session), &malformed)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(Some(&pinned_session), &drop_pin)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        let account = LocalAccount {
            uid: 1000,
            ..LocalAccount::default()
        };
        let cs = crate::CloudSession {
            cloud_user: "alice".into(),
            cloud_uid: 1000,
            cloud_gid: 1000,
            cloud_groups: vec![1000],
            local_uid: 1000,
            login_generation: 3,
            scope: pinned_session.clone(),
            page_token: "page-tok-r8".into(),
            signed_in_at: 100,
            revoked: false,
        };
        let parent_id = account.identity();
        let parent_cred = LocalCred {
            identity: parent_id.clone(),
            umask: 0o022,
            remote: Some(mk_cred("tok-parent-broad", pinned_session.clone(), true)),
            cloud_access: true,
            allowed_remote_scope: None,
        };

        // R7-H16: parented `execs_of` applies explicit `stage["remote"]` object, drops parent's
        // broader bearer, installs narrowed cap + ceiling, and rejects pin erasure (`EACCES`).
        let (narrow_child, narrow_ceil) = crate::resolve_parented_exec_cred(
            parent_cred.clone(),
            None,
            Some(&cs),
            true,
            false,
            Some(&narrow_v1),
        )
        .unwrap();
        assert!(narrow_child.remote.is_none(), "broader parent bearer must be dropped");
        assert_eq!(
            narrow_child.allowed_remote_scope.as_ref().unwrap().volume_ids,
            vec!["vol-root".to_string()]
        );
        assert_eq!(
            narrow_ceil.as_ref().unwrap().volume_ids,
            vec!["vol-root".to_string()]
        );
        assert_eq!(
            crate::resolve_parented_exec_cred(
                parent_cred.clone(),
                None,
                Some(&cs),
                true,
                false,
                Some(&drop_pin),
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );

        // R7-H16: deferred unparented `execs_of` persists explicit `stage["remote"]` scope.
        let (def_cred, def_ceil) = crate::resolve_deferred_exec_cred(
            parent_id.clone(),
            Some(&cs),
            true,
            false,
            Some(&narrow_v1),
        )
        .unwrap();
        assert_eq!(
            def_cred.allowed_remote_scope.as_ref().unwrap().volume_ids,
            vec!["vol-root".to_string()]
        );
        assert_eq!(def_ceil.unwrap().volume_ids, vec!["vol-root".to_string()]);
        assert_eq!(
            crate::resolve_deferred_exec_cred(
                parent_id.clone(),
                Some(&cs),
                true,
                false,
                Some(&drop_pin),
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );

        // R7-H17: `remote: false` child whose parent had `allowed_remote_scope: None` receives an
        // explicit deny-all cap (preserving `ro_volume_ids`), blocking later `set_proc_cred`
        // `NetEgress`/`Overlay` caching.
        let (disabled_child, disabled_ceil) = crate::resolve_parented_exec_cred(
            parent_cred,
            Some(&RemoteScope {
                ro_volume_ids: vec!["vol-esp".into()],
                ..RemoteScope::default()
            }),
            Some(&cs),
            false,
            true,
            None,
        )
        .unwrap();
        assert!(disabled_ceil.is_none());
        assert!(!disabled_child.cloud_access);
        let deny_cap = disabled_child
            .allowed_remote_scope
            .as_ref()
            .expect("R7-H17: remote:false child MUST have explicit deny-all cap");
        assert!(deny_cap.is_empty());
        assert_eq!(deny_cap.ro_volume_ids, vec!["vol-esp".to_string()]);
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(Some(deny_cap), &net_only)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // R7-H18 & R7-H20: `retire_revoked_remote_token_with_snapshot` revokes a PID that entered
        // `refresh_pending_pids` mid-`RenewInstance`-await, and `exec_session_matches_snapshot`
        // rejects session/epoch/revocation changes even when `cloud_uid` matches.
        let now = 1_735_020_000u64;
        let mut table = LocalProcessTable::new(
            InstanceIdentity {
                instance: "inst-r8".into(),
                host: "browser".into(),
            },
            now,
        );
        table.boot_init("browser", now).unwrap();
        let pid = table
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/worker",
                    LocalCred {
                        identity: parent_id,
                        umask: 0o022,
                        remote: None,
                        cloud_access: true,
                        allowed_remote_scope: None,
                    },
                    "browser",
                ),
                now,
            )
            .unwrap()
            .pid;
        let birth = table.proc(pid).unwrap().birth();
        let mut st = crate::State {
            instance_id: "inst-r8".into(),
            host_proof: "proof-r8".into(),
            boot: "boot-r8".into(),
            namespace: "ns-r8".into(),
            table,
            account,
            account_epoch: 3,
            proc_account_epoch: HashMap::new(),
            cloud_session: Some(cs.clone()),
            cloud_session_gen: 7,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: true,
            pending_detach: false,
            host_epoch: 1,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            attached_devices: BTreeMap::new(),
            init_state: Init::new("boot-r8".into(), now),
            login_session: LoginSession::new("ls-r8".into(), 1000, now + 3600, now),
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        };
        let g = st.bump_proc_cred_gen(pid);
        st.bind_minted_remote_checked(
            "browser",
            pid,
            g,
            mk_cred("tok-mid-renew", narrow_v1.clone(), true),
            false,
        )
        .unwrap();
        let snap = vec![(pid, birth, "tok-mid-renew".to_string())];
        st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-mid-renew");
        let gen_before_revoke = st.proc_cred_gen(pid);
        let affected = st.retire_revoked_remote_token_with_snapshot("tok-mid-renew", &snap);
        assert_eq!(affected.len(), 1);
        assert_eq!(affected[0].0, pid);
        assert!(!st.table.proc(pid).unwrap().cred.cloud_access);
        assert_ne!(st.proc_cred_gen(pid), gen_before_revoke);

        // R7-H20: same `cloud_uid` after session reset or revocation MUST fail snapshot check.
        assert!(crate::exec_session_matches_snapshot(&st, 7, 3, 1000, 1000, 3));
        st.cloud_session_gen = 8;
        assert!(!crate::exec_session_matches_snapshot(&st, 7, 3, 1000, 1000, 3));
        st.cloud_session_gen = 7;
        st.cloud_session.as_mut().unwrap().login_generation = 4;
        assert!(!crate::exec_session_matches_snapshot(&st, 7, 3, 1000, 1000, 3));
        st.cloud_session.as_mut().unwrap().login_generation = 3;
        st.cloud_session.as_mut().unwrap().revoked = true;
        assert!(!crate::exec_session_matches_snapshot(&st, 7, 3, 1000, 1000, 3));

        // #1250 (`phase3-catalog-and-boot`): `verify-backing` selects `Volumes` strictly when
        // request body specifies a non-empty `volume_id`, preserving `CloudControl` for `oci_ref`.
        assert!(matches!(
            cloud_ctl_mint_kind_for_request(
                "/api/cloud/catalog/verify-backing",
                Some(&json!({ "volume_id": "sr_org_default_src" })),
            ),
            crate::ServiceMintKind::Volumes
        ));
        assert!(matches!(
            cloud_ctl_mint_kind_for_request(
                "/api/cloud/catalog/verify-backing",
                Some(&json!({ "oci_ref": "org/app@sha256:abcd" })),
            ),
            crate::ServiceMintKind::CloudControl
        ));
        assert!(matches!(
            cloud_ctl_mint_kind_for_request(
                "/api/cloud/catalog/verify-backing",
                Some(&json!({ "volume_id": "   " })),
            ),
            crate::ServiceMintKind::CloudControl
        ));
    }

    #[test]
    fn issue_155_voluntary_sign_out_preserves_settings_cloud_access_while_revoking_narrowed() {
        use abi::contract::InstanceIdentity;
        use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
        use kernel::init::Init;
        use kernel::login::Session as LoginSession;
        use os_core::permissions::Identity;
        use std::collections::{BTreeMap, BTreeSet, HashMap};

        let now = 1_700_000_000;
        let root_id = Identity::root();
        let account = LocalAccount {
            user: "root".into(),
            group: "root".into(),
            uid: 0,
            gid: 0,
            groups: vec![0],
            home: "/root".into(),
            shell: "/usr/bin/dash".into(),
            signed_in: true,
        };
        let session_scope = RemoteScope {
            cloud_fs: false,
            devices: vec!["archive".into()],
            ..RemoteScope::default()
        };
        let cs = CloudSession {
            cloud_user: "louis".into(),
            cloud_uid: 1001,
            cloud_gid: 1001,
            cloud_groups: vec![1001],
            local_uid: 0,
            login_generation: 1,
            scope: session_scope.clone(),
            page_token: "tok-page".into(),
            signed_in_at: now,
            revoked: false,
        };
        let mut table = LocalProcessTable::new(
            InstanceIdentity {
                instance: "inst-155".into(),
                host: "browser".into(),
            },
            now,
        );
        table.boot_init("browser", now).unwrap();
        let spawn_proc = |table: &mut LocalProcessTable, path: &str, cloud_access: bool, cap: Option<RemoteScope>| {
            table
                .spawn(
                    SpawnSpec::new(
                        path,
                        LocalCred {
                            identity: root_id.clone(),
                            umask: 0o022,
                            remote: None,
                            cloud_access,
                            allowed_remote_scope: cap,
                        },
                        "browser",
                    ),
                    now,
                )
                .unwrap()
                .pid
        };
        let settings_pid = spawn_proc(&mut table, "/usr/bin/settings", true, None);
        let stripped_pid = spawn_proc(&mut table, "/usr/bin/settings-ctrl", true, None);
        let narrowed_pid = spawn_proc(&mut table, "/usr/bin/narrow", true, None);
        let ceiling_pid = spawn_proc(&mut table, "/usr/bin/ceiling", true, None);
        let nocloud_pid = spawn_proc(&mut table, "/usr/bin/nocloud", false, None);

        let mut st = crate::State {
            instance_id: "inst-155".into(),
            host_proof: "proof-155".into(),
            boot: "boot-155".into(),
            namespace: "ns-155".into(),
            table,
            account,
            account_epoch: 1,
            proc_account_epoch: HashMap::new(),
            cloud_session: Some(cs),
            cloud_session_gen: 1,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: true,
            pending_detach: false,
            host_epoch: 1,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            attached_devices: BTreeMap::new(),
            init_state: Init::new("boot-155".into(), now),
            login_session: LoginSession::new("ls-155".into(), 0, now + 3600, now),
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        };
        let mk_cred = |tok: &str, scope: RemoteScope| RemoteCredRef {
            token: tok.into(),
            uid: 1001,
            gid: 1001,
            groups: vec![1001],
            instance_id: "inst-155".into(),
            lineage: "lin-155".into(),
            cloud_access: false,
            scope,
        };

        // 1. Settings holds a normal full-session portal token.
        let g_settings = st.bump_proc_cred_gen(settings_pid);
        st.bind_minted_remote_checked(
            "browser",
            settings_pid,
            g_settings,
            mk_cred("tok-settings-full", session_scope.clone()),
            false,
        )
        .unwrap();

        // 2. Another unattenuated process holds a stripped CloudControl portal token.
        let g_stripped = st.bump_proc_cred_gen(stripped_pid);
        st.bind_minted_remote_checked(
            "browser",
            stripped_pid,
            g_stripped,
            mk_cred("tok-settings-stripped", RemoteScope::default()),
            true,
        )
        .unwrap();

        // 3. Narrowed process holds an unstripped narrower token.
        let g_narrowed = st.bump_proc_cred_gen(narrowed_pid);
        st.bind_minted_remote_checked(
            "browser",
            narrowed_pid,
            g_narrowed,
            mk_cred("tok-narrow", RemoteScope::default()),
            false,
        )
        .unwrap();

        // 4. Ceilinged process has an explicit scope ceiling.
        st.narrow_explicit_proc_scope_ceiling(ceiling_pid, session_scope.clone());

        // Simulate voluntary sign-out preserve set + credential teardown.
        let old_scope = st.cloud_session.as_ref().map(|cs| cs.scope.clone());
        let preserve: BTreeSet<u32> = st
            .table
            .all_pids()
            .into_iter()
            .filter(|&pid| {
                !st.explicit_proc_scope_ceilings.contains_key(&pid)
                    && !st.table.is_refresh_pending(pid)
                    && st.table.proc(pid).is_some_and(|p| {
                        p.cred.cloud_access
                            && p.cred.allowed_remote_scope.is_none()
                            && p.cred.remote.as_ref().is_none_or(|r| {
                                st.stripped_control_tokens.contains(&r.token)
                                    || old_scope
                                        .as_ref()
                                        .is_some_and(|s| crate::scope_matches_effective(&r.scope, s))
                            })
                    })
            })
            .collect();
        let tokens = st.table.active_remote_tokens();
        st.cloud_session = None;
        st.clear_all_remote_cred_tracking();
        for tok in tokens {
            st.retire_session_remote_token(&tok, &preserve);
        }

        // Unattenuated Settings PIDs drop their remote bearer AND retain `cloud_access == true`.
        assert!(st.table.proc(settings_pid).unwrap().cred.remote.is_none());
        assert!(st.table.proc(settings_pid).unwrap().cred.cloud_access);
        assert!(st.table.proc(stripped_pid).unwrap().cred.remote.is_none());
        assert!(st.table.proc(stripped_pid).unwrap().cred.cloud_access);

        // Narrowed, explicit-ceiling, and `--no-cloud` PIDs MUST have `cloud_access == false`.
        assert!(st.table.proc(narrowed_pid).unwrap().cred.remote.is_none());
        assert!(!st.table.proc(narrowed_pid).unwrap().cred.cloud_access);
        assert!(!st.table.proc(ceiling_pid).unwrap().cred.cloud_access);
        assert!(!st.table.proc(nocloud_pid).unwrap().cred.cloud_access);
    }
}
