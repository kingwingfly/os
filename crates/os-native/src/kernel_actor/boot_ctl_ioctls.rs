use super::amutable_layout::ensure_subvol_dir_tree;
use super::boot_policy::populate_ephemeral_root_tmpfs;
use super::esp::native_fs_read_file;
use super::esp::native_fs_unlink_file;
use super::esp::resolve_native_uki_cowtree_root_pin;
use super::esp::verify_native_cowfs_root_pin;
use super::esp::verify_native_esp_entry_kernel_and_initrds;
use super::esp::verify_native_esp_kernel;
use super::*;
use crate::release::compose_system_image_entries;
use abi::Errno;
use abi::contract::mount_flags;
use cowtree::{HeadStore, VolumeId, WriterMode};
use os_core::permissions::Identity;
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use os_kernel::accounts::LocalAccountStore;
use serde_json::Value;
use std::rc::Rc;
use std::sync::Arc;
use vfs::imagefs::ImageFs;
use vfs::memfs::MemFs;
use vfs::{Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, StartAnchor};

impl KernelActor {
    pub(super) async fn handle_boot_ctl_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, abi::Error> {
        crate::boot_ctl::NativeBootCtlController::check_ioctl_gate(&self.vfs, pid, kfd, request)
            .await?;
        let volatile_mode = self
            .locked_boot_policy()
            .as_ref()
            .map(|p| p.volatile_mode)
            .unwrap_or(self.boot_volatile_mode);
        let now = now_secs();
        match request {
            abi::boot_ctl::BOOT_IOC_STATUS => {
                let resp = self.boot_ctl.handle_status();
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_BLESS => {
                let locked_attempt = self.locked_boot_policy().and_then(|p| p.attempt_id);
                let resp = self
                    .boot_ctl
                    .handle_bless(&self.vfs, &arg, locked_attempt, volatile_mode, now)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_REGISTER_TRIES => {
                let resp = self
                    .boot_ctl
                    .handle_register_tries(&arg, volatile_mode, now)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_GET_SECURITY_STATE => {
                let resp = self.boot_ctl.handle_get_security_state();
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SYNC_SECURITY_STATE => {
                let (verified_trust, merged_sec) = self
                    .boot_ctl
                    .handle_sync_security_state(&self.vfs, &arg, volatile_mode, now)
                    .await?;
                if let Some(ref mut rel) = self.release {
                    rel.trust = Some(verified_trust);
                    rel.trust_raw = self.boot_ctl.trusted_anchor_raw.clone();
                }
                serde_json::to_value(merged_sec).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_ADVANCE_REPO_GENERATION => {
                let merged_sec = self
                    .boot_ctl
                    .handle_advance_repo_generation(&self.vfs, &arg, volatile_mode, now)
                    .await?;
                serde_json::to_value(merged_sec).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_FACTORY_RESET => {
                let resp = self.handle_boot_factory_reset(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_CHECK => {
                let resp = self.handle_soft_reboot_check(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_PREPARE => {
                let resp = self.handle_soft_reboot_prepare(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_EXEC => {
                let resp = self.handle_soft_reboot_exec().await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    pub(super) async fn seed_blank_var_dirs_on_vfs(&self) {
        for (dir, mode) in [
            ("/var/lib", 0o755u16),
            ("/var/lib/extensions", 0o755u16),
            ("/var/lib/confexts", 0o755u16),
            ("/var/lib/apps", 0o755u16),
            ("/var/lib/machines", 0o755u16),
            ("/var/lib/pacman", 0o755u16),
            ("/var/lib/pacman/local", 0o755u16),
            ("/var/lib/pacman/sync", 0o755u16),
            ("/var/lib/pacman/journal", 0o700u16),
            ("/var/cache", 0o755u16),
            ("/var/cache/pacman", 0o755u16),
            ("/var/cache/pacman/pkg", 0o755u16),
            ("/var/lib/os", 0o755u16),
            ("/var/lib/os/services", 0o755u16),
            ("/var/tmp", 0o1777u16),
            ("/var/log", 0o755u16),
        ] {
            let _ = self.vfs.mkdirat(1, StartAnchor::Root, dir, mode).await;
        }
    }

    pub(super) async fn mount_blank_tmpfs_at_var(&self) -> Result<(), abi::Error> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:var-reset".to_string()),
            9190,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
        let _ = self.vfs.mkdirat(1, StartAnchor::Root, "/var", 0o755).await;
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                "tmpfs",
                "/var",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await
            .map_err(abi::Error::from)?;
        self.seed_blank_var_dirs_on_vfs().await;
        Ok(())
    }

    async fn reset_root_var<H: HeadStore + 'static, P: cowtree::PackStore + 'static>(
        &self,
        root_cf: Rc<CowFs<H, P>>,
        mounted_root: &vfs::Handle,
    ) -> vfs::Result<()> {
        if root_cf.is_read_only() || root_cf.is_subvol_read_only("@var") {
            return Err(Errno::EROFS);
        }
        // Verify the exact mounted view before detaching it. A volume UUID alone
        // does not distinguish @var from @home or the immutable root.
        if &root_cf.open_subvol_view("@var")?.root() != mounted_root {
            return Err(Errno::EINVAL);
        }
        let previous_epoch = root_cf.current_head().epoch;
        self.umount2_and_drain_own_detached(1, "/var", 0).await?;
        root_cf.delete_subvol("@var").await?;
        root_cf.create_subvol("@var", 0o755).await?;
        let var_view = root_cf.open_subvol_view("@var")?;
        if !var_view
            .read_dir(&Cred::root(), &var_view.root())
            .await?
            .is_empty()
        {
            return Err(Errno::EIO);
        }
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
            ensure_subvol_dir_tree(&var_view, parts, leaf_mode).await?;
        }
        root_cf.commit_tx_group().await?;
        let head = root_cf
            .head_store_rc()
            .read_head(root_cf.volume_id())
            .await?;
        let current = root_cf.current_head();
        if head.epoch <= previous_epoch || head.root != current.root || head.epoch != current.epoch
        {
            return Err(Errno::EIO);
        }
        let vol_uuid = &root_cf.volume_id().0;
        let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&root_cf), "@var"));
        let backing = Rc::new(
            MountBacking::new(var_view, FsType::Cowfs)
                .with_ceilings(false, false)
                .with_volume_device(dev),
        );
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                &format!("volume:{vol_uuid}"),
                "/var",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        Ok(())
    }

    pub(super) async fn handle_boot_factory_reset(
        &mut self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootFactoryResetResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootFactoryResetReq =
            serde_json::from_slice(&raw).map_err(|e| {
                abi::Error::because(Errno::EINVAL, format!("invalid BootFactoryResetReq: {e}"))
            })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        if req.scope == abi::boot_ctl::BootFactoryResetScope::LocalAndCloudVar {
            return Err(abi::Error::because(
                Errno::EOPNOTSUPP,
                "local-only os-native runtime does not have a connected cloud /var transport",
            ));
        }

        let preserved_min_release_seq = self.boot_ctl.security_state.min_release_seq;
        let preserved_next_attempt_id = self.boot_ctl.boot_state.next_attempt_id;

        // Identify the active mount at `/var` (if distinct from `/`).
        let var_mount_info = async {
            let fd = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/var",
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .ok()?;
            let mid_opt = self
                .vfs
                .get_file(1, fd)
                .ok()
                .and_then(|f| f.mount_pin().map(|p| p.id()));
            let _ = self.vfs.close(1, fd).await;
            let mid = mid_opt?;
            let ns = self.vfs.system_namespace();
            let ns_ref = ns.borrow();
            if mid == ns_ref.root_mount_id() {
                return None;
            }
            let entry = ns_ref.mounts().get(&mid)?;
            let backing = &entry.slot.backing;
            if backing.fstype != FsType::Cowfs {
                return None;
            }
            let volume = backing.cowfs_volume_device()?.volume_id().to_string();
            Some((entry.source.clone(), entry.root.clone(), volume))
        }
        .await;

        let (src, var_root, volume) = var_mount_info.ok_or_else(|| {
            abi::Error::because(Errno::ENODEV, "cannot identify a persistent /var mount")
        })?;
        let root_uuid = self.root_volume_uuid.borrow().clone();
        let mut active_var_vol_id: Option<String> = None;
        if root_uuid.as_deref() == Some(volume.as_str()) {
            // Never shred the LUKS headers of a mapper shared with the root volume.
            let block_root = self.root_block_fs.borrow().clone();
            let sqlite = self
                .root_cowfs
                .borrow()
                .clone()
                .filter(|fs| fs.volume_id().0 == volume);
            let is_root = |fs: Rc<dyn Filesystem>| {
                block_root
                    .as_ref()
                    .is_some_and(|root| Rc::ptr_eq(root, &fs))
            };
            let dm = self
                .dm_cowfs_mounts
                .borrow()
                .iter()
                .find(|fs| {
                    fs.volume_id().0 == volume && is_root(Rc::clone(*fs) as Rc<dyn Filesystem>)
                })
                .cloned();
            let raw = self
                .raw_cowfs_mounts
                .borrow()
                .iter()
                .find(|fs| {
                    fs.volume_id().0 == volume && is_root(Rc::clone(*fs) as Rc<dyn Filesystem>)
                })
                .cloned();
            match (sqlite, dm, raw) {
                (Some(fs), None, None) => self.reset_root_var(fs, &var_root).await?,
                (None, Some(fs), None) => self.reset_root_var(fs, &var_root).await?,
                (None, None, Some(fs)) => self.reset_root_var(fs, &var_root).await?,
                _ => {
                    return Err(abi::Error::because(
                        Errno::ENODEV,
                        "missing or ambiguous root writer",
                    ));
                }
            }
        } else if let Some(dm_name) = vfs::dmcrypt::parse_dm_device_path(&src) {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let dm_status = dm_reg.status(dm_name).map_err(abi::Error::from)?;
            self.umount2_and_drain_own_detached(1, "/var", 0).await?;
            // Tear down `dm-crypt` mapping (drops `XtsCipher`, zeroizing `VolumeKey`).
            let root_cred = Cred::root();
            dm_reg
                .remove_mapping(&root_cred, dm_name)
                .await
                .map_err(abi::Error::from)?;
            // Cryptographically shred LUKS2 primary + secondary headers + keyslot areas with CSPRNG + fsync.
            crate::boot_ctl::crypto_shred_vfs_luks2_backing(
                &self.vfs,
                &dm_status.backing_path,
                dm_status.data_offset,
            )
            .await
            .map_err(abi::Error::from)?;
            // Re-provision blank writable `/var` mount for live operation until reboot.
            self.mount_blank_tmpfs_at_var().await?;
        } else if src.strip_prefix("volume:") == Some(volume.as_str())
            && volume != abi::boot::ESP_VOLUME_ID
            && self
                .cowfs_mounts
                .borrow()
                .iter()
                .any(|fs| fs.volume_id().0 == volume)
        {
            let vol_uuid = volume.as_str();
            self.umount2_and_drain_own_detached(1, "/var", 0).await?;
            // Dedicated local `os-cowfs` `var` volume: close, delete volume + all snapshots,
            // re-format blank volume with DPS `role=var`, and remount at `/var`.
            let mut kept = Vec::new();
            let mut closed = Vec::new();
            for fs in self.cowfs_mounts.borrow_mut().drain(..) {
                if fs.volume_id().0 == vol_uuid {
                    closed.push(fs);
                } else {
                    kept.push(fs);
                }
            }
            *self.cowfs_mounts.borrow_mut() = kept;
            for fs in closed {
                fs.close_clean().await?;
            }
            let vid = VolumeId(vol_uuid.to_string());
            self.head_store
                .delete_volume(&vid)
                .await
                .map_err(abi::Error::from)?;
            CowFs::format_volume_with_role(
                &*self.head_store,
                &*self.pack_store,
                vid.clone(),
                0,
                0,
                0o755,
                (self.clock)(),
                Some("var"),
                Some("var"),
            )
            .await
            .map_err(abi::Error::from)?;
            let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
            let new_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            new_fs.set_repart_type("var").await?;
            new_fs.set_repart_factory_reset(true).await?;
            new_fs.commit_tx_group().await?;
            let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&new_fs)));
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&new_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_ceilings(false, false)
                    .with_volume_device(dev),
            );
            let sys_ns = self.vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            self.vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("volume:{vol_uuid}"),
                    "/var",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await
                .map_err(abi::Error::from)?;
            self.cowfs_mounts.borrow_mut().push(new_fs);
            self.seed_blank_var_dirs_on_vfs().await;
            active_var_vol_id = Some(vol_uuid.to_string());
        } else {
            return Err(abi::Error::because(
                Errno::ENODEV,
                "unverified persistent /var backing",
            ));
        }

        // Best-effort unlink of early-boot PQC host credential keypair on ESP (while strictly
        // preserving `security-state.json` and `boot-state.json`!).
        if let Some(ref esp) = self.boot_ctl.esp_fs
            && !esp.is_read_only()
            && !self.boot_volatile_mode
        {
            let esp_fs = esp.as_fs();
            let _ =
                native_fs_unlink_file(esp_fs.as_ref(), &["os", "credstore"], "host.mlkem1024.key")
                    .await;
            let _ =
                native_fs_unlink_file(esp_fs.as_ref(), &["os", "credstore"], "host.mlkem1024.pub")
                    .await;
            let _ = esp.commit().await;
        }

        // Wipe any other unmounted local `os-cowfs` volumes marked `role=var` or
        // `trusted.repart.factory_reset=yes` (strictly skipping ESP and root!).
        let root_uuid_snap = self.root_volume_uuid.borrow().clone();
        if let Ok(vols) = self.head_store.list_volumes().await {
            for head in vols {
                let vid_str = head.volume.0.as_str();
                if vid_str == abi::boot::ESP_VOLUME_ID
                    || root_uuid_snap.as_deref() == Some(vid_str)
                    || active_var_vol_id.as_deref() == Some(vid_str)
                {
                    continue;
                }
                let is_mounted = self
                    .cowfs_mounts
                    .borrow()
                    .iter()
                    .any(|m| m.volume_id().0 == vid_str);
                if is_mounted {
                    continue;
                }
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let should_reset = match CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    head.volume.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg,
                )
                .await
                {
                    Ok(fs) => {
                        let role = fs.volume_role().await.ok().flatten();
                        let fr = fs
                            .repart_factory_reset()
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or(false);
                        let _ = fs.abort_close().await;
                        (fr || role.as_deref() == Some("var")).then_some(role)
                    }
                    Err(_) => None,
                };
                if let Some(role) = should_reset
                    && self.head_store.delete_volume(&head.volume).await.is_ok()
                {
                    let _ = CowFs::format_volume_with_role(
                        &*self.head_store,
                        &*self.pack_store,
                        head.volume.clone(),
                        0,
                        0,
                        0o755,
                        (self.clock)(),
                        role.as_deref(),
                        role.as_deref(),
                    )
                    .await;
                }
            }
        }

        // Security state and `boot_state.next_attempt_id` MUST remain untouched outside `/var`!
        let _ =
            crate::boot_ctl::project_security_state_json(&self.vfs, &self.boot_ctl.security_state)
                .await;
        if req.reboot {
            self.boot_ctl.factory_reset_pending = true;
            let _ = crate::boot_ctl::write_factory_reset_reboot_marker(&self.vfs).await;
        }

        Ok(abi::boot_ctl::BootFactoryResetResp {
            scope: req.scope,
            local_var_shredded: true,
            cloud_var_purged: false,
            purged_cloud_wraps: 0,
            purged_cloud_snapshots: 0,
            security_state_preserved: true,
            preserved_min_release_seq,
            preserved_next_attempt_id,
            reboot_armed: req.reboot,
        })
    }

    pub(super) fn effective_trust_for_boot_ctl(&self) -> Option<os_image::Trust> {
        let base = self
            .boot_ctl
            .trusted_anchor
            .as_ref()
            .or_else(|| self.release.as_ref().and_then(|r| r.trust.as_ref()))?;
        Some(crate::boot_ctl::apply_security_state_to_trust(
            base,
            &self.boot_ctl.security_state,
        ))
    }

    pub(super) async fn is_nextroot_distinct_mountpoint(
        &self,
        nextroot_path: &str,
    ) -> Result<bool, abi::Error> {
        let nr_st = self
            .vfs
            .statat(1, StartAnchor::Root, nextroot_path, false)
            .await
            .map_err(abi::Error::from)?;
        if !nr_st.is_dir() {
            return Err(abi::Error::new(Errno::ENOTDIR));
        }
        let run_st = self
            .vfs
            .statat(1, StartAnchor::Root, "/run", false)
            .await
            .map_err(abi::Error::from)?;
        Ok(nr_st.dev != run_st.dev)
    }

    pub(super) async fn inspect_bls_soft_reboot_candidate(
        &self,
        qid: &str,
        active_policy: &abi::boot::LockedBootPolicy,
    ) -> Result<
        (
            abi::boot::BlsEntry,
            abi::boot::WasmKernelDescriptor,
            Option<u64>,
            bool,
            bool,
        ),
        abi::Error,
    > {
        let (source, entry_id) = abi::boot::parse_qualified_bls_id(qid)
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        if source != abi::boot::BlsEntrySource::Local {
            return Err(abi::Error::because(
                Errno::ENOENT,
                format!("unsupported non-local BLS source in '{qid}'"),
            ));
        }
        let esp = self
            .boot_ctl
            .esp_fs
            .as_ref()
            .ok_or_else(|| abi::Error::because(Errno::ENOENT, "ESP not mounted"))?;
        let esp_fs = esp.as_fs();
        let raw = native_fs_read_file(esp_fs.as_ref(), &["loader", "entries", &entry_id])
            .await
            .map_err(abi::Error::from)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| abi::Error::because(Errno::EINVAL, "BLS entry is not valid UTF-8"))?;
        let entry = abi::boot::parse_bls_entry_with_source(source, &entry_id, text)
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let eff_trust = self.effective_trust_for_boot_ctl();
        let (kdesc, _exec_mode) = verify_native_esp_entry_kernel_and_initrds(
            esp_fs.as_ref(),
            &entry,
            eff_trust.as_ref(),
            None,
            false,
        )
        .await
        .map_err(|e| abi::Error::because(Errno::EACCES, e))?;
        let release_seq = crate::boot_ctl::resolve_candidate_release_seq_for_descriptor(
            &self.boot_ctl.boot_state,
            qid,
            &entry.cmdline(),
            Some(&kdesc),
            None,
        );
        let (kernel_match, initrd_match) = active_policy.matches_kernel_descriptor(&kdesc);
        Ok((entry, kdesc, release_seq, kernel_match, initrd_match))
    }

    pub(super) async fn handle_soft_reboot_check(
        &self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootSoftRebootCheckResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootSoftRebootCheckReq =
            serde_json::from_slice(&raw).map_err(|e| {
                abi::Error::because(
                    Errno::EINVAL,
                    format!("invalid BootSoftRebootCheckReq: {e}"),
                )
            })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(
                Errno::EINVAL,
                "no active locked boot policy for soft-reboot",
            )
        })?;

        if let Some(ref qid) = req.target_qualified_id {
            let (_entry, _kdesc, release_seq, kernel_match, initrd_match) = match self
                .inspect_bls_soft_reboot_candidate(qid, &active_policy)
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                        eligible: false,
                        kernel_match: false,
                        initrd_match: false,
                        target_qualified_id: Some(qid.clone()),
                        reason: Some(e.to_string()),
                    });
                }
            };
            if !kernel_match || !initrd_match {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(
                        "kernel or initrd SHA-384 digest mismatch; full reboot required (EXDEV)"
                            .into(),
                    ),
                });
            }
            if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(format!(
                        "candidate release_seq {:?} is below min_release_seq {}",
                        release_seq, self.boot_ctl.security_state.min_release_seq
                    )),
                });
            }
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: true,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(qid.clone()),
                reason: None,
            });
        }

        // Check pre-staged `/run/nextroot` (or already prepared plan).
        let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
        if let Some(ref plan) = self.boot_ctl.soft_reboot_plan
            && self
                .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
                .await
                .unwrap_or(false)
        {
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: true,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(plan.target_qualified_id.clone()),
                reason: None,
            });
        }

        match self.is_nextroot_distinct_mountpoint(nextroot).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(format!("{nextroot} is not a distinct mountpoint")),
                });
            }
            Err(e) => {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(format!("{nextroot} unavailable: {e}")),
                });
            }
        }

        if let Some((kdesc, raw_k, sig_k)) =
            crate::boot_ctl::read_staged_nextroot_kernel_descriptor(&self.vfs, nextroot).await?
        {
            if let Some(ref trust) = self.effective_trust_for_boot_ctl() {
                let Some(sig) = sig_k.as_deref() else {
                    return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                        eligible: false,
                        kernel_match: false,
                        initrd_match: false,
                        target_qualified_id: Some(active_policy.qualified_id.clone()),
                        reason: Some("staged kernel descriptor missing dual signature".into()),
                    });
                };
                if verify_native_esp_kernel(&raw_k, sig, trust).is_err() {
                    return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                        eligible: false,
                        kernel_match: false,
                        initrd_match: false,
                        target_qualified_id: Some(active_policy.qualified_id.clone()),
                        reason: Some(
                            "staged kernel descriptor signature verification failed".into(),
                        ),
                    });
                }
            }
            let (kernel_match, initrd_match) = active_policy.matches_kernel_descriptor(&kdesc);
            if !kernel_match || !initrd_match {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(
                        "staged /run/nextroot kernel or initrd digest mismatch; full reboot required (EXDEV)"
                            .into(),
                    ),
                });
            }
        }

        if let Err(e) = crate::boot_ctl::validate_staged_nextroot_init(
            &self.vfs,
            nextroot,
            &active_policy.init_path,
        )
        .await
        {
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: false,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(active_policy.qualified_id.clone()),
                reason: Some(e.to_string()),
            });
        }

        Ok(abi::boot_ctl::BootSoftRebootCheckResp {
            eligible: true,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: Some(active_policy.qualified_id),
            reason: None,
        })
    }

    pub(super) async fn prepare_existing_nextroot_plan(
        &mut self,
    ) -> Result<crate::boot_ctl::NativeSoftRebootPlan, abi::Error> {
        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(
                Errno::EINVAL,
                "no active locked boot policy for soft-reboot",
            )
        })?;
        let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
        if !self.is_nextroot_distinct_mountpoint(nextroot).await? {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!("{nextroot} must be a distinct mounted rootfs"),
            ));
        }
        if let Some((kdesc, raw_k, sig_k)) =
            crate::boot_ctl::read_staged_nextroot_kernel_descriptor(&self.vfs, nextroot).await?
        {
            if let Some(ref trust) = self.effective_trust_for_boot_ctl() {
                let sig = sig_k.as_deref().ok_or_else(|| {
                    abi::Error::because(
                        Errno::EACCES,
                        "staged /run/nextroot kernel descriptor missing dual signature",
                    )
                })?;
                verify_native_esp_kernel(&raw_k, sig, trust).map_err(|e| {
                    abi::Error::because(
                        Errno::EACCES,
                        format!("staged /run/nextroot kernel signature verification failed: {e:?}"),
                    )
                })?;
            }
            active_policy
                .check_soft_reboot_kernel_compat(&kdesc.sha384, kdesc.initramfs_sha384.as_deref())
                .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
        }

        let init_path = active_policy.init_path.clone();
        let init_sha384 =
            crate::boot_ctl::validate_staged_nextroot_init(&self.vfs, nextroot, &init_path).await?;
        let release_seq = self
            .boot_ctl
            .boot_state
            .active_attempt
            .as_ref()
            .and_then(|a| a.release_seq);
        if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
            return Err(abi::Error::because(
                Errno::EACCES,
                format!(
                    "soft-reboot target release_seq {:?} is below min_release_seq {}",
                    release_seq, self.boot_ctl.security_state.min_release_seq
                ),
            ));
        }

        let candidate = crate::boot_ctl::candidate_from_active_policy(
            &active_policy,
            active_policy.qualified_id.clone(),
            active_policy.source.clone(),
            release_seq,
        );
        // Do NOT mutate `$STATE/boot-state.json` during PREPARE; keep the staged plan purely in
        // memory and commit `record_soft_reboot_attempt` strictly at `BOOT_IOC_SOFT_REBOOT_EXEC`.
        let attempt_id = self.boot_ctl.preview_soft_reboot_attempt_id(&candidate)?;

        let mut new_policy = active_policy.clone();
        new_policy.attempt_id = Some(attempt_id);
        new_policy.locked_at_stage = "soft-reboot".to_string();
        new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let new_active_entry =
            self.boot_ctl
                .active_boot_entry
                .clone()
                .unwrap_or_else(|| abi::boot::ActiveBootEntry {
                    entry_id: new_policy.entry_id.clone(),
                    source: new_policy.source.clone(),
                    qualified_id: new_policy.qualified_id.clone(),
                    title: "OS Soft-Reboot".to_string(),
                    version: "3.0.0-os".to_string(),
                    linux: abi::boot::BOOT_DEFAULT_KERNEL_PATH.to_string(),
                    initrd: Vec::new(),
                    cmdline: new_policy.effective_cmdline.clone(),
                    oneshot_used: false,
                    fallback_used: false,
                    release_seq: None,
                    kernel: None,
                });

        Ok(crate::boot_ctl::NativeSoftRebootPlan {
            nextroot_path: nextroot.to_string(),
            target_qualified_id: new_policy.qualified_id.clone(),
            candidate,
            attempt_id,
            init_path,
            init_sha384: Some(init_sha384),
            new_policy,
            new_active_entry,
            staged_cowfs: None,
            staged_volume_uuid: None,
        })
    }

    pub(super) async fn handle_soft_reboot_prepare(
        &mut self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootSoftRebootPrepareResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootSoftRebootPrepareReq =
            serde_json::from_slice(&raw).map_err(|e| {
                abi::Error::because(
                    Errno::EINVAL,
                    format!("invalid BootSoftRebootPrepareReq: {e}"),
                )
            })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(
                Errno::EINVAL,
                "no active locked boot policy for soft-reboot",
            )
        })?;

        if let Some(ref qid) = req.target_qualified_id {
            let (entry, kdesc, release_seq, kernel_match, initrd_match) = self
                .inspect_bls_soft_reboot_candidate(qid, &active_policy)
                .await?;
            if !kernel_match || !initrd_match {
                return Err(abi::Error::because(
                    Errno::EXDEV,
                    "kernel or initrd SHA-384 digest mismatch; full reboot required",
                ));
            }
            if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "candidate '{qid}' release_seq {:?} is below min_release_seq {}",
                        release_seq, self.boot_ctl.security_state.min_release_seq
                    ),
                ));
            }

            abi::boot::check_uki_requested_root_conflict(&entry, &kdesc, None, false)
                .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            let cmdline =
                abi::boot::resolve_effective_cmdline_with_kernel(&entry, Some(&kdesc), None)
                    .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            abi::boot::verify_uki_cmdline_authority(&kdesc, &cmdline)
                .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            let root_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
            let volatile_mode = abi::boot::parse_systemd_volatile(&cmdline)
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
            let init_path = abi::boot::parse_init_from_cmdline(&cmdline);
            let sysext_selectors: Vec<String> =
                abi::boot::parse_ext_selectors(&cmdline, "os.sysext")
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?
                    .into_iter()
                    .map(|s| s.to_token())
                    .collect();
            let confext_selectors: Vec<String> =
                abi::boot::parse_ext_selectors(&cmdline, "os.confext")
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?
                    .into_iter()
                    .map(|s| s.to_token())
                    .collect();

            let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
            let _ = self
                .vfs
                .mkdirat(1, StartAnchor::Root, nextroot, 0o755)
                .await;
            if self
                .is_nextroot_distinct_mountpoint(nextroot)
                .await
                .unwrap_or(false)
            {
                let _ = self.vfs.umount2(1, nextroot, 2).await;
            }

            let sys_ns = self.vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let mut staged_cowfs: Option<NativeCowFs> = None;
            let mut staged_volume_uuid: Option<String> = None;

            match &root_target {
                abi::boot::RootTarget::CowfsLocal { volume_uuid, .. } => {
                    let resolved_uuid = match volume_uuid.as_deref() {
                        None | Some("auto") => self
                            .root_volume_uuid
                            .borrow()
                            .clone()
                            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?,
                        Some(explicit) => explicit.to_string(),
                    };
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let cf = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(resolved_uuid.clone()),
                            CowFsOpenMode::ReadOnly,
                            cfg,
                        )
                        .await
                        .map_err(abi::Error::from)?,
                    );
                    if let Some(pin) = resolve_native_uki_cowtree_root_pin(
                        kdesc.expected_root_sha384.as_deref(),
                        kdesc.expected_root_kind.as_deref(),
                        self.release
                            .as_ref()
                            .map(|r| r.release.root_template.as_str()),
                    )
                    .map_err(|e| abi::Error::because(Errno::EACCES, e))?
                    {
                        verify_native_cowfs_root_pin(&cf.current_head().root, Some(pin))
                            .map_err(abi::Error::from)?;
                    }
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&cf)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&cf) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(true, false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{resolved_uuid}"),
                            nextroot,
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                    staged_cowfs = Some(cf);
                    staged_volume_uuid = Some(resolved_uuid);
                }
                abi::boot::RootTarget::Ephemeral => {
                    let rel = self.release.as_ref().ok_or_else(|| {
                        abi::Error::because(
                            Errno::ENOENT,
                            "release bundle required for ephemeral nextroot",
                        )
                    })?;
                    let mem = Rc::new(MemFs::new(
                        FsId("tmpfs:soft-reboot-nextroot".to_string()),
                        9195,
                        0,
                        0,
                        0o755,
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    ));
                    populate_ephemeral_root_tmpfs(&mem, &rel.root_template, &rel.blobs)
                        .await
                        .map_err(abi::Error::from)?;
                    let backing = Rc::new(
                        MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)
                            .with_ceilings(true, false),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            "ephemeral",
                            nextroot,
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                }
                other => {
                    return Err(abi::Error::because(
                        Errno::EOPNOTSUPP,
                        format!("unsupported soft-reboot root target {other:?} on os-native"),
                    ));
                }
            }

            // Best-effort ensure standard preserve-mount directories exist inside `/run/nextroot`
            // when the staged root is writable (ignored on immutable RO roots).
            for stub in crate::boot_ctl::SOFT_REBOOT_PRESERVE_MOUNTS {
                let target_dir = format!("{nextroot}{stub}");
                let _ = self
                    .vfs
                    .mkdirat(1, StartAnchor::Root, &target_dir, 0o755)
                    .await;
            }
            let _ = self
                .vfs
                .mkdirat(1, StartAnchor::Root, &format!("{nextroot}/usr"), 0o755)
                .await;

            // Stage immutable `/usr` inside `/run/nextroot/usr` if init isn't already present there.
            let next_init_full = format!("{nextroot}{init_path}");
            if self
                .vfs
                .statat(1, StartAnchor::Root, &next_init_full, true)
                .await
                .is_err()
                && let Some(ref rel) = self.release
            {
                let entries = compose_system_image_entries(&rel.base, &rel.extensions)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
                let img_fs = ImageFs::new(
                    FsId("image:soft-reboot-usr".to_string()),
                    true,
                    (self.clock)(),
                    entries,
                    rel.blobs.clone(),
                )
                .map_err(abi::Error::from)?;
                if let Some(usr_root) = img_fs.handle_at("/usr") {
                    let usr_backing = Rc::new(
                        MountBacking::new(Rc::new(img_fs) as Rc<dyn Filesystem>, FsType::Image)
                            .with_ceilings(true, false),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            usr_backing,
                            Some((usr_root, "/usr".to_string())),
                            "release-v2",
                            &format!("{nextroot}/usr"),
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                }
            }

            let init_sha384 = match crate::boot_ctl::validate_staged_nextroot_init(
                &self.vfs, nextroot, &init_path,
            )
            .await
            {
                Ok(sha) => sha,
                Err(e) => {
                    let _ = self.vfs.umount2(1, nextroot, 2).await;
                    if let Some(cf) = staged_cowfs {
                        let _ = cf.close_clean().await;
                    }
                    return Err(e);
                }
            };

            let candidate = abi::boot_ctl::BootCandidate {
                qualified_id: qid.clone(),
                source: entry.source.clone(),
                release_seq,
                uki_sha384: kdesc.sha384.clone(),
                initrd_sha384: kdesc.initramfs_sha384.clone(),
                signature_valid: true,
            };
            // Do NOT mutate `$STATE/boot-state.json` during PREPARE; keep the staged plan purely
            // in memory and commit `record_soft_reboot_attempt` strictly at cutover (`EXEC`).
            let attempt_id = self.boot_ctl.preview_soft_reboot_attempt_id(&candidate)?;

            let new_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: qid.clone(),
                source: entry.source.clone(),
                entry_id: entry.id.clone(),
                uki_sha384: kdesc.sha384.clone(),
                initrd_sha384: kdesc.initramfs_sha384.clone(),
                default_cmdline: kdesc.default_cmdline.clone(),
                expected_root_sha384: kdesc.expected_root_sha384.clone(),
                extra_sidecars: active_policy.extra_sidecars.clone(),
                effective_cmdline: cmdline.clone(),
                root_target,
                volatile_mode,
                init_path: init_path.clone(),
                locked_at_stage: "soft-reboot".to_string(),
                attempt_id: Some(attempt_id),
                sysext_selectors,
                confext_selectors,
                homed_signer_pins: active_policy.homed_signer_pins.clone(),
            };
            new_policy
                .validate()
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

            let new_active_entry = abi::boot::ActiveBootEntry {
                entry_id: entry.id.clone(),
                source: entry.source.clone(),
                qualified_id: qid.clone(),
                title: entry.title.clone(),
                version: entry
                    .version
                    .clone()
                    .unwrap_or_else(|| "3.0.0-os".to_string()),
                linux: entry.kernel_path(),
                initrd: entry.initrd.clone(),
                cmdline,
                oneshot_used: false,
                fallback_used: false,
                release_seq: kdesc.effective_release_seq(),
                kernel: Some(kdesc),
            };

            let resp = abi::boot_ctl::BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: nextroot.to_string(),
                target_qualified_id: qid.clone(),
                attempt_id,
                init_path: init_path.clone(),
            };
            self.boot_ctl.soft_reboot_plan = Some(crate::boot_ctl::NativeSoftRebootPlan {
                nextroot_path: nextroot.to_string(),
                target_qualified_id: qid.clone(),
                candidate,
                attempt_id,
                init_path,
                init_sha384: Some(init_sha384),
                new_policy,
                new_active_entry,
                staged_cowfs,
                staged_volume_uuid,
            });
            return Ok(resp);
        }

        // `use_existing_nextroot == true` with `target_qualified_id == None`:
        // Idempotently reuse an already-prepared plan if `/run/nextroot` is still mounted.
        if let Some(ref plan) = self.boot_ctl.soft_reboot_plan
            && self
                .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
                .await
                .unwrap_or(false)
        {
            return Ok(abi::boot_ctl::BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: plan.nextroot_path.clone(),
                target_qualified_id: plan.target_qualified_id.clone(),
                attempt_id: plan.attempt_id,
                init_path: plan.init_path.clone(),
            });
        }

        let plan = self.prepare_existing_nextroot_plan().await?;
        let resp = abi::boot_ctl::BootSoftRebootPrepareResp {
            prepared: true,
            nextroot_path: plan.nextroot_path.clone(),
            target_qualified_id: plan.target_qualified_id.clone(),
            attempt_id: plan.attempt_id,
            init_path: plan.init_path.clone(),
        };
        self.boot_ctl.soft_reboot_plan = Some(plan);
        Ok(resp)
    }

    pub(super) async fn handle_soft_reboot_exec(
        &mut self,
    ) -> Result<abi::boot_ctl::BootSoftRebootExecResp, abi::Error> {
        let mut plan = match self.boot_ctl.soft_reboot_plan.take() {
            Some(p) => p,
            None => self.prepare_existing_nextroot_plan().await?,
        };

        // Defense-in-depth: re-verify kernel/initrd compatibility and mounted `/run/nextroot`
        // before terminating stray processes or mutating `$STATE/boot-state.json`.
        if let Some(prev) = self.locked_boot_policy() {
            prev.check_soft_reboot_kernel_compat(
                plan.new_policy.uki_sha384(),
                plan.new_policy.initrd_sha384(),
            )
            .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
        }
        if !self
            .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
            .await?
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!(
                    "{} must remain a distinct mounted rootfs",
                    plan.nextroot_path
                ),
            ));
        }

        // 1. Kill and reap ALL stray processes (`pid != 1`).
        let mut other_pids: Vec<u32> = self
            .proc_table
            .borrow()
            .all_pids()
            .into_iter()
            .filter(|&p| p != 1)
            .collect();
        other_pids.sort_unstable_by(|a, b| b.cmp(a));
        for &p in &other_pids {
            if let Some(ctrl) = self.sig_ctrls.borrow_mut().remove(&p) {
                ctrl.deliver(abi::SIGKILL);
            }
            self.cgroup_rt.remove_pid(p);
            let _ = self.vfs.exit_process(p).await;
            self.socks.release_process(p);
            self.exportd_pids.remove(&p);
            self.init_pids.remove(&p);
            self.kubelet_pids.remove(&p);
            self.netd_pids.remove(&p);
            self.verified_gui_images.remove(&p);
            self.gui_unit_images.remove(&p);
            self.gui_state.on_process_exit(p);
            self.gui_reg.process_exit(p);
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                p,
                128 + i32::from(abi::SIGKILL),
                Some(abi::SIGKILL),
                now_secs(),
            );
        }
        {
            let mut tbl = self.proc_table.borrow_mut();
            for &p in &other_pids {
                let _ = tbl.waitpid(HOST_LABEL, 1, p as i32, 1);
                let _ = tbl.reap_init_child(HOST_LABEL, &Identity::root(), p);
            }
        }
        self.wake.notify();

        // 2. Retire all non-system mount namespaces.
        let _ = self.vfs.retire_non_system_namespaces();

        // 3. Close all non-stdio FDs on PID 1 (`kfd > 2`) and flush ReleaseQueue.
        self.vfs
            .close_non_stdio_fds(1)
            .await
            .map_err(abi::Error::from)?;
        self.rights_side_table.clear();
        self.socks.release_process(1);

        // 4. Revoke all runtime credentials, sudo caches, homed active bindings, and
        //    `/run/credentials/*` mounts, and reset `/run/os/boot-healthy`.
        self.homed_sudo_timestamps.clear();
        self.accounts = LocalAccountStore::new();
        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
        self.homed
            .deactivate_all_for_soft_reboot(&self.vfs, &dm_reg)
            .await;

        if let Ok(entries) = self
            .vfs
            .readdir(1, StartAnchor::Root, "/run/credentials")
            .await
        {
            for de in entries {
                if de.name == "." || de.name == ".." {
                    continue;
                }
                let unit_dir = format!("/run/credentials/{}", de.name);
                let _ = self.vfs.umount2(1, &unit_dir, 2 /* MNT_DETACH */).await;
                if self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &unit_dir, true)
                    .await
                    .is_err()
                {
                    let _ = self
                        .vfs
                        .unlinkat(1, StartAnchor::Root, &unit_dir, false)
                        .await;
                }
            }
        }
        let _ = self
            .vfs
            .unlinkat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
            .await;

        // 5. Clear old root/overlay bookkeeping and execute cycle-free atomic VFS root pivot!
        self.ext.overlay_mounts.clear();
        self.ext.base_usr = None;
        self.ext.base_opt = None;
        self.ext.base_etc = None;
        self.ext.host_os_release = None;
        self.ext.active_sysext.clear();
        self.ext.active_confext.clear();
        self.ext.sysext_merged = false;
        self.ext.confext_merged = false;
        self.ext.stage2_auto_merge_done = false;
        self.stage2_amutable_applied = false;

        self.vfs
            .soft_reboot_move(
                &plan.nextroot_path,
                crate::boot_ctl::SOFT_REBOOT_PRESERVE_MOUNTS,
            )
            .await
            .map_err(abi::Error::from)?;

        if let Some(cf) = plan.staged_cowfs {
            *self.root_cowfs.borrow_mut() = Some(Rc::clone(&cf));
            self.cowfs_mounts.borrow_mut().push(cf);
            if plan.staged_volume_uuid.is_some() {
                *self.root_volume_uuid.borrow_mut() = plan.staged_volume_uuid.clone();
            }
        }
        let _ = self.ext.ensure_base_layers_captured(&self.vfs).await;
        let _ = self.ext.load_immutable_host_os_release().await;
        if let Some(ref base_etc) = self.ext.base_etc {
            let _ = self.homed.load_base_etc_homed_keys(base_etc).await;
        }

        // 6. Commit the new soft-reboot attempt into `$STATE/boot-state.json` strictly at cutover,
        //    replace LockedBootPolicy, increment soft-reboot counter, rewrite `/run/os/*` and
        //    `/proc/cmdline`, and return re-exec plan for in-place PID 1 respawn!
        let committed_attempt = self
            .boot_ctl
            .record_soft_reboot_attempt(&plan.candidate, plan.new_policy.volatile_mode, now_secs())
            .await?;
        plan.attempt_id = committed_attempt.attempt_id;
        plan.new_policy.attempt_id = Some(committed_attempt.attempt_id);
        plan.new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        self.replace_boot_policy_for_soft_reboot(plan.new_policy.clone())?;
        self.vfs
            .set_cmdline(plan.new_policy.effective_cmdline.clone());
        self.boot_volatile_mode = plan.new_policy.volatile_mode;
        self.vfs
            .set_volatile_overlay_allowed(plan.new_policy.volatile_mode);
        self.boot_ctl.soft_reboot_count = self.boot_ctl.soft_reboot_count.saturating_add(1);
        self.boot_ctl.active_boot_entry = Some(plan.new_active_entry.clone());
        if let Some(sha) = plan.init_sha384 {
            self.init_sha384 = Some(sha);
        }

        let _ =
            crate::boot_ctl::project_soft_reboot_count(&self.vfs, self.boot_ctl.soft_reboot_count)
                .await;
        let _ = crate::boot_ctl::project_boot_policy_and_entry(
            &self.vfs,
            &plan.new_policy,
            &plan.new_active_entry,
        )
        .await;
        if let Some(ref attempt) = self.boot_ctl.boot_state.active_attempt {
            let _ = crate::boot_ctl::project_boot_attempt_json(&self.vfs, attempt).await;
        }
        let _ =
            crate::boot_ctl::project_security_state_json(&self.vfs, &self.boot_ctl.security_state)
                .await;
        self.gui_state
            .emit_system(crate::gui_host::NativeSystemLifecycleEvent::SoftReboot {
                soft_reboot_count: self.boot_ctl.soft_reboot_count,
                attempt_id: plan.attempt_id,
            });
        self.wake.notify();

        Ok(abi::boot_ctl::BootSoftRebootExecResp {
            reexec_path: plan.init_path,
            soft_reboot_count: self.boot_ctl.soft_reboot_count,
            attempt_id: plan.attempt_id,
        })
    }
}
