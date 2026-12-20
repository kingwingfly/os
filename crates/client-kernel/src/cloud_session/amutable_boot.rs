use super::*;
use crate::boot_stage::{BootProfile, BootStage, BootWriterMode, RecoveryReason, RootSpec};
use crate::cowfs_bridge::{
    JsCowfsStore, bind_dirty_flush_timer, close_clean_with_prune_fs, now_timespec,
};
use crate::{INIT, Kernel, fail, now_secs};
use abi::contract::mount_flags;
use abi::{Errno, Error, S_IFDIR};
use cowfs::{CowFs, CowFsConfig, CowFsVolumeDevice};
use cowtree::{ArenaConfig, HeadStore, VolumeId};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::rc::Rc;
use vfs::memfs::MemFs;
use vfs::{Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, SetAttr, StartAnchor, Vfs};

impl Kernel {
    /// Stage 1 Phase 4 (#135) Amutable helper: mount verified RO `/.extra` into `/sysroot/.extra`,
    /// capture immutable base `os-release`, base `/etc/os-trust/publisher-pins.json`, base
    /// `/etc/os/homed-keys/*.json`, and base `OverlayLayer`s (`"/etc"`, `"/opt"`), dual-verify
    /// early `confext`s under `ExtensionScope::Initrd`, and mount `/sysroot/etc` `OverlayFs`
    /// (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper strictly when `volatile_mode`)
    /// **BEFORE** `crypttab` unlock or `/etc/fstab` evaluation!
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mount_amutable_sysroot_etc_and_extra_for_attempt(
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
        let base_etc_layer =
            crate::ext_bridge::lookup_base_dir_layer_at(Rc::clone(&root_fs), &root_handle, "etc")
                .await
                .map_err(|e| Error::because(e, "lookup base /etc layer"))?;
        let base_opt_layer =
            crate::ext_bridge::lookup_base_dir_layer_at(Rc::clone(&root_fs), &root_handle, "opt")
                .await
                .map_err(|e| Error::because(e, "lookup base /opt layer"))?;
        let base_publisher_pins = match &base_etc_layer {
            Some(etc_layer) => {
                crate::ext_bridge::read_base_publisher_pins(&*etc_layer.fs, &etc_layer.root)
                    .await
                    .map_err(|e| Error::because(e, "read /etc/os-trust/publisher-pins.json"))?
            }
            None => Vec::new(),
        };
        let etc_homed_keys = match &base_etc_layer {
            Some(etc_layer) => {
                crate::homed_bridge::read_base_etc_homed_signers(&*etc_layer.fs, &etc_layer.root)
                    .await
                    .map_err(|e| Error::because(e, "read /etc/os/homed-keys"))?
            }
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

    pub(super) async fn mount_ephemeral_tmpfs_on_sysroot(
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
    pub(super) async fn mount_amutable_local_state_and_dps(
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
        if let Some(root) = attempt.dm_root.clone() {
            return self
                .mount_local_state_for_root(
                    vfs,
                    js_store,
                    Some(&root.fs),
                    false,
                    root_source,
                    root_uuid,
                    writer_mode,
                    volatile_mode,
                    allow_ddi_usr,
                    attempt,
                )
                .await;
        }
        self.mount_local_state_for_root(
            vfs,
            js_store,
            root_cowfs,
            is_snapshot,
            root_source,
            root_uuid,
            writer_mode,
            volatile_mode,
            allow_ddi_usr,
            attempt,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mount_local_state_for_root<H: HeadStore + 'static, P: cowtree::PackStore + 'static>(
        &self,
        vfs: &Vfs,
        js_store: &Rc<JsCowfsStore>,
        root_cowfs: Option<&Rc<CowFs<H, P>>>,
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
                    return Err(Error::because(
                        e,
                        format!("DPS role discovery failed: {e:?}"),
                    ));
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
                let backing = Rc::new(MountBacking::new(view, FsType::Cowfs).with_volume_device(
                    Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(cowfs),
                        "@var",
                    )),
                ));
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
                let backing = Rc::new(MountBacking::new(view, FsType::Cowfs).with_volume_device(
                    Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(cowfs),
                        "@home",
                    )),
                ));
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
            let backing = Rc::new(MountBacking::new(view, FsType::Cowfs).with_volume_device(
                Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                    Rc::clone(cowfs),
                    "@root",
                )),
            ));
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
    pub(super) async fn mount_stage2_usr_with_ext_base(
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
            let usr_backing = Rc::new(MountBacking::new(usr_fs, fstype).with_ceilings(true, false));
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

        let seed_artifacts = security.esp_seed_artifacts();
        let opened = crate::linux_boot::open_or_create_esp_with_seed(
            Rc::clone(&js_store),
            Rc::clone(&js_store),
            default_local_uuid,
            &version,
            CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
            seed_artifacts,
        )
        .await
        .map_err(|e| fail(Error::from(e)))?;

        let state = crate::linux_boot::read_esp_boot_state(&opened.fs, None, false).await;
        let mut kernel_meta = BTreeMap::new();
        if let Ok(ref st) = state {
            for entry in &st.entries {
                if let Ok(qid) = entry.effective_qualified_id() {
                    let meta =
                        crate::linux_boot::inspect_esp_entry_kernel_meta_fs(&*opened.fs, entry)
                            .await;
                    kernel_meta.insert(qid, meta);
                }
            }
        }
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
            if let (Some(trust), Some(binding)) =
                (security.trust.as_ref(), security.binding.as_ref())
                && seed_artifacts.authenticated_upgrade.is_some()
                && let Ok(ref st) = state
                && let Some(default_entry) = st.entries.iter().find(|e| {
                    e.source.is_local()
                        && e.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
                        && e.kernel_path() == abi::boot::BOOT_DEFAULT_KERNEL_PATH
                })
                && let Ok(qid) = default_entry.effective_qualified_id()
            {
                // Re-verify the ACTUAL installed on-disk ESP descriptors against the hydrated
                // effective trust (including persisted out-of-/var revocations & floors) and
                // release binding before refreshing tries so read-only lock contention or a
                // revoked publisher can never advance or consume tries for an uninstalled release.
                let effective_trust =
                    crate::boot_ctl::apply_security_state_to_trust(trust, &boot_ctl.security_state);
                let effective_policy = crate::linux_boot::KernelVerificationPolicy {
                    trust: Some(&effective_trust),
                    binding: Some(binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                };
                if let Ok(installed_kdesc) = crate::linux_boot::verify_esp_boot_kernel_fs(
                    &*opened.fs,
                    default_entry,
                    &effective_policy,
                )
                .await
                {
                    let verified_seq = installed_kdesc
                        .effective_release_seq()
                        .or(binding.release_seq);
                    let effective_min_seq = boot_ctl
                        .security_state
                        .min_release_seq
                        .max(effective_trust.min_release_seq);
                    if let Some(new_seq) = verified_seq
                        && crate::boot_ctl::refresh_exhausted_tries_for_signed_upgrade(
                            &mut boot_ctl.boot_state,
                            &qid,
                            new_seq,
                            effective_min_seq,
                            now_secs(),
                        )
                    {
                        boot_ctl.mark_boot_state_dirty();
                        crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
                            &opened.fs,
                            opened.read_only,
                            &boot_ctl.boot_state,
                        )
                        .await;
                    }
                }
            }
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
            "kernel_meta": kernel_meta,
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
                BTreeMap<String, crate::linux_boot::Stage0KernelMeta>,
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
            let mut kernel_meta = BTreeMap::new();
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
                    extra_sidecars.insert(qid.clone(), sidecars);
                }
                let meta = crate::linux_boot::inspect_esp_entry_kernel_meta_fs(
                    &*mounted.backing.fs,
                    entry,
                )
                .await;
                kernel_meta.insert(qid, meta);
            }
            Ok((state, extra_sidecars, kernel_meta))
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
        let (state, extra_sidecars, kernel_meta) = inspect_res.map_err(fail)?;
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
            "kernel_meta": kernel_meta,
        })
        .to_string())
    }

    /// Stage 0 helper for Dynamic Multi-Kernel Dispatch: read raw kernel descriptor bytes,
    /// optional detached `.sig`, and (when `wasm_path` / `js_glue_path` reside on the ESP) their
    /// bounded raw bytes directly from the local or Cloud `/boot` ESP WITHOUT verifying or
    /// executing them. Browser Stage 0 cryptographically verifies everything BEFORE
    /// `WebAssembly.compile` / dynamic instantiation.
    pub async fn stage0_read_esp_kernel_bundle(
        &self,
        store: JsValue,
        linux_path: String,
        cloud_esp_opts_json: Option<String>,
    ) -> Result<JsValue, JsValue> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct CloudEspOpts {
            tenant: String,
            volume_id: String,
            #[serde(default)]
            expected_public_root: Option<String>,
        }

        let _guard = self.esp_lock.lock().await;
        let cloud_opts: Option<CloudEspOpts> = match cloud_esp_opts_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "null")
        {
            Some(raw) => Some(serde_json::from_str(raw).map_err(|e| {
                fail(Error::because(
                    Errno::EINVAL,
                    format!("invalid cloud_esp_opts_json: {e}"),
                ))
            })?),
            None => None,
        };

        let bundle = if let Some(cloud) = cloud_opts {
            let (mounted, generation) = self
                .open_cloud_esp_ro(
                    cloud.tenant.trim(),
                    cloud.volume_id.trim(),
                    cloud.expected_public_root.as_deref(),
                )
                .await
                .map_err(fail)?;
            let read_res =
                crate::linux_boot::read_esp_kernel_bundle_fs(&*mounted.backing.fs, &linux_path)
                    .await;
            drop(mounted);
            let cowfs_ctx = self.vfs_rt.borrow().cowfs_ctx.clone();
            let close_res = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
            if self.state.borrow().cloud_session_gen != generation {
                return Err(fail(Error::because(
                    Errno::ESTALE,
                    "Cloud session changed while reading Cloud /boot ESP kernel bundle.",
                )));
            }
            close_res.map_err(|e| fail(Error::from(e)))?;
            read_res.map_err(|e| fail(Error::from(e)))?
        } else {
            let mounted_esp = self.vfs_rt.borrow().esp_cowfs.clone();
            if let Some(esp) = mounted_esp {
                crate::linux_boot::read_esp_kernel_bundle_fs(&*esp, &linux_path)
                    .await
                    .map_err(|e| fail(Error::from(e)))?
            } else {
                let js_store = Rc::new(JsCowfsStore { obj: store });
                self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
                let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                let esp = CowFs::open(
                    Rc::clone(&js_store),
                    Rc::clone(&js_store),
                    VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                    cowfs::CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_browser(clock).with_arena(ArenaConfig::fixed_32mib()),
                )
                .await
                .map_err(|e| fail(Error::from(e)))?;
                let read_res =
                    crate::linux_boot::read_esp_kernel_bundle_fs(&esp, &linux_path).await;
                let close_res = esp.close_clean().await;
                close_res.map_err(crate::vfs_engine::map_errno)?;
                read_res.map_err(|e| fail(Error::from(e)))?
            }
        };

        let obj = js_sys::Object::new();
        let set_prop = |k: &str, v: JsValue| -> Result<(), JsValue> {
            js_sys::Reflect::set(&obj, &JsValue::from_str(k), &v).map(|_| ())
        };
        set_prop("linuxPath", JsValue::from_str(&bundle.linux_path))?;
        set_prop(
            "descriptorBytes",
            js_sys::Uint8Array::from(bundle.descriptor_bytes.as_slice()).into(),
        )?;
        set_prop(
            "sigBytes",
            match bundle.sig_bytes {
                Some(ref b) => js_sys::Uint8Array::from(b.as_slice()).into(),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "wasmLocationKind",
            match bundle.wasm_location_kind {
                Some(ref s) => JsValue::from_str(s),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "wasmPath",
            match bundle.wasm_path {
                Some(ref s) => JsValue::from_str(s),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "wasmBytes",
            match bundle.wasm_bytes {
                Some(ref b) => js_sys::Uint8Array::from(b.as_slice()).into(),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "wasmError",
            match bundle.wasm_error {
                Some(ref s) => JsValue::from_str(s),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "jsGluePath",
            match bundle.js_glue_path {
                Some(ref s) => JsValue::from_str(s),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "jsGlueBytes",
            match bundle.js_glue_bytes {
                Some(ref b) => js_sys::Uint8Array::from(b.as_slice()).into(),
                None => JsValue::NULL,
            },
        )?;
        set_prop(
            "jsGlueError",
            match bundle.js_glue_error {
                Some(ref s) => JsValue::from_str(s),
                None => JsValue::NULL,
            },
        )?;
        Ok(obj.into())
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
            if rt.root_cowfs.is_some() || rt.cowfs_ctx.borrow().dm_root.is_some() {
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
                Box::pin(self.boot_selected_root(
                    store,
                    boot_profile_json,
                    opts_json,
                    &mut attempt,
                )),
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
            let dm_root = ctx.borrow().dm_root.clone();
            let mut dm_outcome = None;
            if let Some(root) = dm_root {
                if !finish {
                    root.fs.flush_for_suspend().await?;
                    return Ok(None);
                }
                dm_outcome = Some(close_clean_with_prune_fs(&root.fs, base_epoch).await?);
                ctx.borrow_mut().dm_root = None;
            }
            if finish {
                let root_cred = Cred::root();
                for dev in dm_reg.list_devices().into_iter().rev() {
                    match dm_reg.remove_mapping(&root_cred, &dev.name).await {
                        Ok(()) | Err(Errno::ENOENT | Errno::EBUSY) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            if dm_outcome.is_some() {
                return Ok(dm_outcome);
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
        let dm_root = self.vfs_rt.borrow().cowfs_ctx.borrow().dm_root.clone();
        let (before_epoch, head) = if let Some(root) = dm_root {
            (
                root.fs.current_head().epoch,
                root.fs.flush_for_suspend().await,
            )
        } else if let Some(fs) = cowfs {
            (fs.current_head().epoch, fs.flush_for_suspend().await)
        } else {
            return Ok(json!({ "flushed": false }).to_string());
        };
        let head = head.map_err(|e| fail(Error::from(e)))?;
        Ok(json!({
            "flushed": head.epoch != before_epoch,
            "epoch": head.epoch,
            "volume_uuid": head.volume.0,
        })
        .to_string())
    }
}
