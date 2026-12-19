use super::esp::write_file_on_vfs;
use super::*;
use crate::accounts::read_vfs_file_as_root;
use abi::Errno;
use abi::contract::{fs_magic, mount_flags};
use cowtree::{VolumeId, WriterMode};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use vfs::memfs::MemFs;
use vfs::{Cred, FileType, Filesystem, FsId, FsType, MountBacking, MountFlags, StartAnchor};

impl KernelActor {
    /// Open a subvolume view (`@var`, `@home`, `@root`) from the active root CowFS — whether
    /// backed by SQLite `root_cowfs`, an unlocked LUKS2 `dm-crypt` root (`dm_cowfs_mounts`), or
    /// a raw GPT partition root (`raw_cowfs_mounts`).
    fn open_root_subvol_backing(&self, subvol: &str) -> Option<(Rc<MountBacking>, String, bool)> {
        if let Some(ref root_cf) = *self.root_cowfs.borrow()
            && root_cf.has_subvol(subvol)
            && let Ok(view) = root_cf.open_subvol_view(subvol)
        {
            let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(root_cf), subvol));
            let ro_sub = root_cf.is_read_only();
            let backing = Rc::new(
                MountBacking::new(view, FsType::Cowfs)
                    .with_ceilings(ro_sub, false)
                    .with_volume_device(dev),
            );
            return Some((backing, format!("volume:{}", root_cf.volume_id().0), ro_sub));
        }
        let target_uuid = self.root_volume_uuid.borrow().clone()?;
        if let Some(dm_cf) = self
            .dm_cowfs_mounts
            .borrow()
            .iter()
            .find(|cf| cf.volume_id().0 == target_uuid)
            .cloned()
            && dm_cf.has_subvol(subvol)
            && let Ok(view) = dm_cf.open_subvol_view(subvol)
        {
            let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&dm_cf), subvol));
            let ro_sub = dm_cf.is_read_only();
            let backing = Rc::new(
                MountBacking::new(view, FsType::Cowfs)
                    .with_ceilings(ro_sub, false)
                    .with_volume_device(dev),
            );
            return Some((backing, format!("volume:{}", dm_cf.volume_id().0), ro_sub));
        }
        if let Some(raw_cf) = self
            .raw_cowfs_mounts
            .borrow()
            .iter()
            .find(|cf| cf.volume_id().0 == target_uuid)
            .cloned()
            && raw_cf.has_subvol(subvol)
            && let Ok(view) = raw_cf.open_subvol_view(subvol)
        {
            let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&raw_cf), subvol));
            let ro_sub = raw_cf.is_read_only();
            let backing = Rc::new(
                MountBacking::new(view, FsType::Cowfs)
                    .with_ceilings(ro_sub, false)
                    .with_volume_device(dev),
            );
            return Some((backing, format!("volume:{}", raw_cf.volume_id().0), ro_sub));
        }
        None
    }

    pub(super) async fn apply_stage2_amutable_layout(&mut self) -> vfs::Result<()> {
        // Synthetic unit tests (e.g. `r6-b1-test`) construct bare `KernelActor` with no release,
        // no root `CowFs`, and no captured base `/etc`; skip Amutable Stage 2 layout mounts there.
        if self.release.is_none()
            && self.root_cowfs.borrow().is_none()
            && self.root_block_fs.borrow().is_none()
            && self.ext.base_etc.is_none()
        {
            return Ok(());
        }

        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root_cf_opt = self.root_cowfs.borrow().clone();
        let root_block_opt = self.root_block_fs.borrow().clone();
        let root_uuid_opt = self.root_volume_uuid.borrow().clone();

        // 1. Capture raw immutable base `/etc`, `/opt`, and `/usr` layers BEFORE any Stage 2
        //    overlay or extension mounts. Prefer raw root handles (`root_cowfs` or `root_block_fs`)
        //    for `/etc` and `/opt` so even if Stage 1 `early_init` already mounted an `/etc`
        //    `OverlayFs` (e.g. volatile mode), `base_etc` stays the genuine unlayered RO base layer!
        let base_root_fs: Option<Rc<dyn Filesystem>> = root_cf_opt
            .as_ref()
            .map(|cf| Rc::clone(cf) as Rc<dyn Filesystem>)
            .or(root_block_opt);
        if let Some(ref root_fs) = base_root_fs {
            if self.ext.base_etc.is_none()
                && let Ok(ent) = root_fs.lookup(&root_cred, &root_fs.root(), "etc").await
            {
                self.ext.base_etc = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_fs),
                    root: ent.handle,
                    label: "base:/etc".into(),
                });
            }
            if self.ext.base_opt.is_none()
                && let Ok(ent) = root_fs.lookup(&root_cred, &root_fs.root(), "opt").await
            {
                self.ext.base_opt = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_fs),
                    root: ent.handle,
                    label: "base:/opt".into(),
                });
            }
        }
        let _ = self.ext.ensure_base_layers_captured(&self.vfs).await;
        let _ = self.ext.load_immutable_host_os_release().await;
        self.vfs
            .set_volatile_overlay_allowed(self.boot_volatile_mode);

        // 2. Discover DPS volume roles (`var`, `home`, `usr`) not overridden by `/etc/fstab`
        //    (fail closed on ambiguous duplicate roles OR non-`ENOENT` `/etc/fstab` read/UTF-8
        //    errors, and NEVER infer roles from `/etc/crypttab` mapper names, `R2-M17`!).
        //    Also record whether `/etc/fstab` explicitly defines an active `/mnt` mount so we
        //    do NOT preempt it with an auto-mounted `tmpfs` (`R3-M19`).
        let mut overridden_roles = BTreeSet::new();
        let mut fstab_overrides_mnt = false;
        match read_vfs_file_as_root(&self.vfs, "/etc/fstab").await {
            Ok(fstab_raw) => {
                let fstab_str = std::str::from_utf8(&fstab_raw).map_err(|_| {
                    eprintln!("os-native: /etc/fstab is not valid UTF-8");
                    Errno::EINVAL
                })?;
                for entry in abi::boot::parse_fstab(fstab_str) {
                    if entry.is_swap_or_ignore() {
                        continue;
                    }
                    let Some(norm) = normalize_fstab_mount_path(&entry.file) else {
                        continue;
                    };
                    match norm.as_str() {
                        "/var" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Var);
                        }
                        "/home" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Home);
                        }
                        "/usr" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Usr);
                        }
                        "/mnt" if !entry.parsed_options().noauto => {
                            fstab_overrides_mnt = true;
                        }
                        _ => {}
                    }
                }
            }
            Err(Errno::ENOENT) => {}
            Err(e) => {
                eprintln!("os-native: failed to read /etc/fstab: {e:?}");
                return Err(e);
            }
        }
        let dps_roles = if !self.boot_volatile_mode {
            discover_native_dps_roles(
                &self.head_store,
                &self.pack_store,
                &self.clock,
                root_uuid_opt.as_deref(),
                &overridden_roles,
            )
            .await
            .map_err(|msg| {
                eprintln!("os-native: {msg}");
                Errno::EEXIST
            })?
        } else {
            BTreeMap::new()
        };

        let root_dev = self
            .vfs
            .statat(1, StartAnchor::Root, "/", false)
            .await
            .map(|s| s.dev)
            .unwrap_or(0);

        // 3. Ensure `/.extra` is mounted strictly RO (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`)
        //    if Stage 1 `early_init` did not already bind-mount it into `/sysroot/.extra`.
        if let Some(ref extra_fs) = self.stage1_extra_fs {
            let extra_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/.extra", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !extra_mounted
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/.extra", false)
                    .await
                    .is_ok()
            {
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(extra_fs) as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, false),
                );
                let _ = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        "stage1-extra",
                        "/.extra",
                        MountFlags {
                            rdonly: true,
                            nosuid: true,
                            nodev: true,
                            noexec: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY
                            | mount_flags::MS_NOSUID
                            | mount_flags::MS_NODEV
                            | mount_flags::MS_NOEXEC,
                        None,
                    )
                    .await;
            }
        }

        // 4. Mount DPS `role=usr` strictly RO if discovered and `/usr` is not already mounted.
        if let Some(usr_vol) = dps_roles.get(&abi::volume::VolumeRole::Usr) {
            let usr_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/usr", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !usr_mounted {
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        VolumeId(usr_vol.clone()),
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await?,
                );
                let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev),
                );
                self.vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("volume:{usr_vol}"),
                        "/usr",
                        MountFlags {
                            rdonly: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                        None,
                    )
                    .await?;
                self.ext.base_usr = Some(vfs::OverlayLayer {
                    fs: Rc::clone(&fs) as Rc<dyn Filesystem>,
                    root: fs.root(),
                    label: "base:/usr".into(),
                });
                self.cowfs_mounts.borrow_mut().push(fs);
            }
        }

        // 5. Mount writable `/var`, `/home`, and `/root` (`0700`):
        //    - `volatile_mode == true`: fresh ephemeral `tmpfs` (never mutates persistent disk!)
        //    - Non-volatile: DPS role (`var`/`home`) > root `@var`/`@home`/`@root` subvolume
        let make_tmpfs = |label: &str, dev_id: u64, mode: u16| {
            Rc::new(MemFs::new(
                FsId(label.to_string()),
                dev_id,
                0,
                0,
                mode,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            ))
        };

        if self.boot_volatile_mode {
            for (target, label, dev_id, mode) in [
                ("/var", "tmpfs:volatile-var", 9101u64, 0o755u16),
                ("/home", "tmpfs:volatile-home", 9102u64, 0o755u16),
                ("/root", "tmpfs:volatile-root", 9103u64, 0o700u16),
            ] {
                if self
                    .vfs
                    .statat(1, StartAnchor::Root, target, false)
                    .await
                    .is_ok()
                {
                    let mem = make_tmpfs(label, dev_id, mode);
                    let backing =
                        Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
                    let _ = self
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            "tmpfs",
                            target,
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await;
                }
            }
        } else {
            // `/var`: DPS `role=var` > `@var` subvol view (ONLY when NOT overridden in `/etc/fstab`, `H18`).
            let var_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/var", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !var_mounted
                && !overridden_roles.contains(&abi::volume::VolumeRole::Var)
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/var", false)
                    .await
                    .is_ok()
            {
                if let Some(var_vol) = dps_roles.get(&abi::volume::VolumeRole::Var) {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(var_vol.clone()),
                            CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                            cfg,
                        )
                        .await?,
                    );
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(fs.is_read_only(), false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{var_vol}"),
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
                    self.cowfs_mounts.borrow_mut().push(fs);
                } else if let Some((backing, source, ro_sub)) =
                    self.open_root_subvol_backing("@var")
                {
                    let _ = self
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &source,
                            "/var",
                            MountFlags {
                                rdonly: ro_sub,
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID
                                | mount_flags::MS_NODEV
                                | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                            None,
                        )
                        .await;
                }
            }

            // `/home`: DPS `role=home` > `@home` subvol view (ONLY when NOT overridden in `/etc/fstab`, `H18`).
            if !overridden_roles.contains(&abi::volume::VolumeRole::Home)
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/home", false)
                    .await
                    .is_ok()
            {
                if let Some(home_vol) = dps_roles.get(&abi::volume::VolumeRole::Home) {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(home_vol.clone()),
                            CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                            cfg,
                        )
                        .await?,
                    );
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(fs.is_read_only(), false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{home_vol}"),
                            "/home",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    self.cowfs_mounts.borrow_mut().push(fs);
                } else {
                    let home_mounted = self
                        .vfs
                        .statat(1, StartAnchor::Root, "/home", false)
                        .await
                        .is_ok_and(|s| s.dev != root_dev);
                    if !home_mounted
                        && let Some((backing, source, ro_sub)) =
                            self.open_root_subvol_backing("@home")
                    {
                        let _ = self
                            .vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                backing,
                                None,
                                &source,
                                "/home",
                                MountFlags {
                                    rdonly: ro_sub,
                                    nosuid: true,
                                    nodev: true,
                                    ..MountFlags::default()
                                },
                                mount_flags::MS_NOSUID
                                    | mount_flags::MS_NODEV
                                    | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                                None,
                            )
                            .await;
                    }
                }
            }

            // `/root` (`0700`): `@root` subvol view if not yet mounted.
            let root_home_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/root", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !root_home_mounted
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/root", false)
                    .await
                    .is_ok()
                && let Some((backing, source, ro_sub)) = self.open_root_subvol_backing("@root")
            {
                let _ = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &source,
                        "/root",
                        MountFlags {
                            rdonly: ro_sub,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID
                            | mount_flags::MS_NODEV
                            | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                        None,
                    )
                    .await;
            }
        }

        // Ensure Phase 4 persistent state directories exist on writable `/var`.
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

        // Mount writable `/mnt` `tmpfs` (`0755 root:root`, `MS_NOSUID | MS_NODEV`) pre-creating
        // `local`, `shared`, `public`, and `sysroots` so submounts succeed on strictly RO `/`
        // (`R2-B3`), EXCEPT when `/etc/fstab` explicitly defines an active `/mnt` mount (`R3-M19`).
        if !fstab_overrides_mnt
            && let Ok(mnt_st) = self.vfs.statat(1, StartAnchor::Root, "/mnt", false).await
            && mnt_st.dev == root_dev
        {
            let mnt_mem = make_tmpfs("tmpfs:stage2-mnt", 9106, 0o755);
            let mnt_root = mnt_mem.root();
            for sub in ["local", "shared", "public", "sysroots"] {
                let _ = mnt_mem.mkdir(&root_cred, &mnt_root, sub, 0o755).await;
            }
            let backing = Rc::new(MountBacking::new(
                mnt_mem as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            let _ = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    "tmpfs",
                    "/mnt",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await;
        }

        // 6. Mount `/opt` strictly RO (`MS_RDONLY | MS_NOSUID | MS_NODEV`, `ceiling_rdonly = true`)
        //    and track it in `self.ext` (`H8`/`H21`), and `/opt/private` RW `tmpfs` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`).
        if let Some(base_opt) = self.ext.base_opt.clone() {
            let opt_is_overlay = self
                .vfs
                .statfs(1, StartAnchor::Root, "/opt")
                .await
                .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC);
            if !opt_is_overlay {
                let cfg = vfs::OverlayConfig {
                    locked_base_paths: vfs::default_locked_base_paths_for_target("/opt"),
                    ..Default::default()
                };
                if let Ok(opt_ov) = vfs::OverlayFs::new_ro(vec![base_opt], cfg) {
                    let opt_ov = opt_ov.with_id(FsId("overlay:stage2-opt".into()));
                    let backing = Rc::new(
                        MountBacking::new(Rc::new(opt_ov) as Rc<dyn Filesystem>, FsType::Overlay)
                            .with_ceilings(true, false),
                    );
                    let mflags = MountFlags {
                        rdonly: true,
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    };
                    let locked_flags =
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV;
                    if let Ok(opt_mid) = self
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&backing),
                            None,
                            "overlay",
                            "/opt",
                            mflags,
                            locked_flags,
                            None,
                        )
                        .await
                    {
                        self.ext.record_overlay_mount(
                            "/opt",
                            opt_mid,
                            backing,
                            mflags,
                            locked_flags,
                        );
                    }
                }
            }
        }
        let opt_dev = self
            .vfs
            .statat(1, StartAnchor::Root, "/opt", false)
            .await
            .map(|s| s.dev)
            .unwrap_or(0);
        if let Ok(priv_st) = self
            .vfs
            .statat(1, StartAnchor::Root, "/opt/private", false)
            .await
            && priv_st.dev == opt_dev
        {
            let mem = make_tmpfs("tmpfs:opt-private", 9104, 0o755);
            let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
            let _ = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    "tmpfs",
                    "/opt/private",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await;
        }

        // 7. Enforce `/etc`: strictly RO by default, or ephemeral `tmpfs` `OverlayFs` upper
        //    EXCLUSIVELY when `boot_volatile_mode == true`, ALWAYS binding locked base paths
        //    `["/os-release", "/initrd-release", "/os-trust", "/os/homed-keys"]` and tracking the
        //    mount in `self.ext` (`B6` / `H20` / `H21`).
        let etc_is_overlay = self
            .vfs
            .statfs(1, StartAnchor::Root, "/etc")
            .await
            .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC);
        let etc_tracked = self.ext.overlay_mounts.contains_key("/etc");
        if self.boot_volatile_mode {
            if etc_is_overlay && etc_tracked {
                // Capture `early_init`'s volatile upper/work pair from unified `VOLATILE_ETC_DIR`
                // (`0700 root:root`) if not already captured (`H20`).
                if self
                    .ext
                    .try_capture_volatile_etc_upper(&self.vfs)
                    .await
                    .is_none()
                {
                    return Err(Errno::EROFS);
                }
            } else if let Some(base_etc) = self.ext.base_etc.clone() {
                // Either `/etc` wasn't overlaid yet OR it was overlaid outside `mount_checked`
                // (without verified `locked_base_paths`); rebuild with explicit locked paths (`B6`).
                let upper =
                    if let Some(u) = self.ext.try_capture_volatile_etc_upper(&self.vfs).await {
                        u
                    } else {
                        let upper_mem = make_tmpfs("tmpfs:volatile-etc-upper", 9105, 0o700);
                        let up_ent = upper_mem
                            .mkdir(&root_cred, &upper_mem.root(), "upper", 0o700)
                            .await?;
                        let wk_ent = upper_mem
                            .mkdir(&root_cred, &upper_mem.root(), "work", 0o700)
                            .await?;
                        let u = vfs::OverlayUpper {
                            fs: upper_mem as Rc<dyn Filesystem>,
                            upper_root: up_ent.handle,
                            work_root: wk_ent.handle,
                        };
                        self.ext.volatile_etc_upper = Some(u.clone());
                        u
                    };
                if etc_is_overlay {
                    let _ = self.vfs.umount2(1, "/etc", 2).await;
                }
                let cfg = vfs::OverlayConfig {
                    allow_volatile_upper: true,
                    locked_base_paths: vfs::default_locked_base_paths_for_target("/etc"),
                    ..Default::default()
                };
                let etc_ov = vfs::OverlayFs::new_rw(vec![base_etc], upper, cfg)?
                    .with_id(FsId("overlay:stage2-etc-volatile".into()));
                let backing = Rc::new(MountBacking::new(
                    Rc::new(etc_ov) as Rc<dyn Filesystem>,
                    FsType::Overlay,
                ));
                let mflags = MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked_flags =
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC;
                let etc_mid = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(&backing),
                        None,
                        "overlay",
                        "/etc",
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await?;
                self.ext
                    .record_overlay_mount("/etc", etc_mid, backing, mflags, locked_flags);
            }
        } else if (!etc_is_overlay || !etc_tracked)
            && let Some(base_etc) = self.ext.base_etc.clone()
        {
            if etc_is_overlay {
                let _ = self.vfs.umount2(1, "/etc", 2).await;
            }
            let cfg = vfs::OverlayConfig {
                locked_base_paths: vfs::default_locked_base_paths_for_target("/etc"),
                ..Default::default()
            };
            let etc_ov = vfs::OverlayFs::new_ro(vec![base_etc], cfg)?
                .with_id(FsId("overlay:stage2-etc-ro".into()));
            let backing = Rc::new(
                MountBacking::new(Rc::new(etc_ov) as Rc<dyn Filesystem>, FsType::Overlay)
                    .with_ceilings(true, false),
            );
            let mflags = MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            };
            let locked_flags = mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC;
            let etc_mid = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    "overlay",
                    "/etc",
                    mflags,
                    locked_flags,
                    None,
                )
                .await?;
            self.ext
                .record_overlay_mount("/etc", etc_mid, backing, mflags, locked_flags);
        }

        // 8. Load baked RO `/etc/os/homed-keys/*.json` signers strictly from immutable `base_etc`
        //    (NEVER merged `/etc`), failing closed on non-`ENOENT` errors (`H5`).
        if let Some(ref base_etc) = self.ext.base_etc {
            self.homed
                .load_base_etc_homed_keys(base_etc)
                .await
                .map_err(|msg| {
                    eprintln!("os-native: immutable /etc/os/homed-keys load failed: {msg}");
                    Errno::EACCES
                })?;
        }

        // `R2-B3`: Do NOT run `self.ext.auto_merge_stage2(...)` here during `chroot`! Any active
        // Stage 1 early confext overlay on `/etc` stays visible so PID 1 reads early confext
        // `/etc/fstab` and mounts `/var` first; PID 1 then triggers `EXT_IOC_STAGE2_AUTO_MERGE`
        // (`0x5457_0406`) after `mount_system_fstab(false)` completes!
        Ok(())
    }

    /// Roll back ALL Stage 1 early confext `/run` mounts, mountpoint directories, lowers file,
    /// and cached `/sysroot` base handles (`base_etc`, `base_opt`, `host_os_release`) so failed
    /// Stage 1 `/sysroot` acquisition never leaks stale mounts or handles onto a retry (`R3-M18`).
    /// Any mount ID whose detach fails or remains attached is retained in
    /// `self.ext.early_confext_mount_ids` so subsequent rollback retries never lose tracking (`R4-M11`).
    pub(super) async fn rollback_stage1_early_confexts(&mut self, extra_dirs: &[String]) {
        let mounted = std::mem::take(&mut self.ext.early_confext_mount_ids);
        let sys_ns = self.vfs.system_namespace();
        let mut retained: Vec<(String, vfs::MountId)> = Vec::new();
        for (mnt_path, mid) in mounted.into_iter().rev() {
            if !sys_ns.borrow().contains_mount(mid) {
                let _ = self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &mnt_path, true)
                    .await;
                continue;
            }
            let detach_res = self.vfs.umount2_expected(1, &mnt_path, 2, Some(mid)).await;
            let still_attached = sys_ns.borrow().contains_mount(mid);
            if !still_attached {
                let _ = self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &mnt_path, true)
                    .await;
            } else {
                eprintln!(
                    "os-native: Stage 1 early confext rollback failed to detach {mnt_path} (mid {mid:?}, res={detach_res:?}, still_attached={still_attached}); retaining tracking"
                );
                retained.push((mnt_path, mid));
            }
        }
        retained.reverse();
        for dir in extra_dirs.iter().rev() {
            if !retained.iter().any(|(p, _)| p == dir) {
                let _ = self.vfs.unlinkat(1, StartAnchor::Root, dir, true).await;
            }
        }
        self.ext.early_confext_mount_ids = retained;
        let _ = self
            .vfs
            .unlinkat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH,
                false,
            )
            .await;
        let _ = self
            .vfs
            .unlinkat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                true,
            )
            .await;
        self.ext.base_etc = None;
        self.ext.base_opt = None;
        self.ext.host_os_release = None;
        self.ext.active_confext.clear();
        self.ext.confext_merged = false;
        self.ext.stage1_satisfied_initrd_confexts.clear();
    }

    /// Capture raw immutable `/sysroot/etc` & `/sysroot/opt` base layers BEFORE `early_init`
    /// overlays `/sysroot/etc`, dual-verify Stage 1 `/.extra/confext/*` under `ExtensionScope::Initrd`,
    /// mount verified early confexts strictly RO under `/run/os/early-confexts/<name>`, and write
    /// `/run/os/early-confext-lowers` so `early_init` merges them onto `/sysroot/etc` BEFORE
    /// `/sysroot/etc/crypttab` + encrypted `/var` bring-up (`B8` / `M23`).
    pub(crate) async fn prepare_stage1_sysroot_early_confexts(&mut self) -> vfs::Result<()> {
        let mut created_dirs: Vec<String> = Vec::new();
        let res = self
            .prepare_stage1_sysroot_early_confexts_inner(&mut created_dirs)
            .await;
        if let Err(e) = res {
            self.rollback_stage1_early_confexts(&created_dirs).await;
            return Err(e);
        }
        Ok(())
    }

    pub(super) async fn prepare_stage1_sysroot_early_confexts_inner(
        &mut self,
        created_dirs: &mut Vec<String>,
    ) -> vfs::Result<()> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 1. Capture unlayered base `/sysroot/etc` & `/sysroot/opt` directly before any overlay!
        let root_cf_opt = self.root_cowfs.borrow().clone();
        let base_root_fs: Option<Rc<dyn Filesystem>> = root_cf_opt
            .as_ref()
            .map(|cf| Rc::clone(cf) as Rc<dyn Filesystem>)
            .or_else(|| self.root_block_fs.borrow().clone());
        if let Some(ref root_fs) = base_root_fs {
            if self.ext.base_etc.is_none()
                && let Ok(ent) = root_fs.lookup(&root_cred, &root_fs.root(), "etc").await
            {
                self.ext.base_etc = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_fs),
                    root: ent.handle,
                    label: "base:/etc".into(),
                });
            }
            if self.ext.base_opt.is_none()
                && let Ok(ent) = root_fs.lookup(&root_cred, &root_fs.root(), "opt").await
            {
                self.ext.base_opt = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_fs),
                    root: ent.handle,
                    label: "base:/opt".into(),
                });
            }
        }
        for (slot, path, label) in [
            ("etc", "/sysroot/etc", "base:/etc"),
            ("opt", "/sysroot/opt", "base:/opt"),
        ] {
            let already = if slot == "etc" {
                self.ext.base_etc.is_some()
            } else {
                self.ext.base_opt.is_some()
            };
            if already {
                continue;
            }
            if self
                .vfs
                .statfs(1, StartAnchor::Root, path)
                .await
                .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC)
            {
                continue;
            }
            if let Ok(fd) = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    path,
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await
            {
                if let Ok(file) = self.vfs.get_file(1, fd) {
                    let layer = vfs::OverlayLayer {
                        fs: Rc::clone(file.fs()),
                        root: file.handle().clone(),
                        label: label.into(),
                    };
                    if slot == "etc" {
                        self.ext.base_etc = Some(layer);
                    } else {
                        self.ext.base_opt = Some(layer);
                    }
                }
                let _ = self.vfs.close(1, fd).await;
            }
        }

        // 2. Verify & mount Stage 1 `/.extra/confext/` early confexts into `/run/os/early-confexts/`
        //    and write `/run/os/early-confext-lowers` (`B8`).
        let Some(extra_fs) = self.stage1_extra_fs.clone() else {
            return Ok(());
        };
        let confext_sel: Vec<String> = self
            .locked_boot_policy()
            .as_ref()
            .map(|p| p.confext_selectors.clone())
            .unwrap_or_default();
        let has_extra_confexts = match extra_fs
            .lookup(&root_cred, &extra_fs.root(), "confext")
            .await
        {
            Ok(e) if e.metadata.file_type == FileType::Dir => extra_fs
                .read_dir(&root_cred, &e.handle)
                .await
                .map(|entries| {
                    entries
                        .iter()
                        .any(|d| d.name != "." && d.name != ".." && d.name.ends_with(".raw"))
                })
                .unwrap_or(false),
            _ => false,
        };
        // `R2-H4`: When `/.extra/confext/` contains no early confext archives, do NOT fail Stage 1
        // boot for `/var`-only or `System`-scoped `os.confext=` selectors (those are enforced in
        // Stage 2 `EXT_IOC_STAGE2_AUTO_MERGE` once `/var` is mounted).
        if !has_extra_confexts {
            return Ok(());
        }
        let host_os = match self.ext.load_immutable_host_os_release().await {
            Ok(os) => os,
            Err(msg) => {
                eprintln!(
                    "os-native: Stage 1 early confext requires immutable base os-release: {msg}"
                );
                return Err(Errno::EACCES);
            }
        };
        let pins = match self.ext.load_trusted_publisher_pins().await {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("os-native: Stage 1 publisher pins load failed: {msg}");
                return Err(Errno::EACCES);
            }
        };
        let trust = self.release.as_ref().and_then(|r| r.trust.clone());
        let (verified, rejected) = self
            .ext
            .verify_early_extra_confexts(
                &extra_fs,
                &host_os,
                trust.as_ref(),
                &pins,
                &confext_sel,
                Rc::clone(&self.clock),
                now_secs(),
            )
            .await
            .map_err(|e| {
                eprintln!("os-native: Stage 1 early confext verification failed: {e}");
                e.errno
            })?;
        for rej in rejected {
            if let Some(reason) = rej.rejection_reason {
                eprintln!(
                    "os-native: rejected Stage 1 early confext '{}' ({}): {reason}",
                    rej.name, rej.path
                );
            }
        }
        if verified.is_empty() {
            return Ok(());
        }
        // `R3-H10` / `R4-H9`: Validate the composed symlink graph across ALL selected Stage 1 early
        // confexts, any existing volatile `/etc` upper, AND immutable base `/etc` before mounting
        // them into `/run/os/early-confexts`.
        let volatile_etc_upper = if self.boot_volatile_mode {
            self.ext.try_capture_volatile_etc_upper(&self.vfs).await
        } else {
            None
        };
        let early_ext_layers: Vec<Rc<dyn Filesystem>> =
            verified.iter().map(|l| Rc::clone(&l.archive_fs)).collect();
        self.ext
            .audit_composed_symlinks_with_upper(
                abi::ext_ctl::ExtensionClass::Confext,
                &early_ext_layers,
                volatile_etc_upper.as_ref(),
            )
            .await
            .map_err(|e| {
                eprintln!("os-native: Stage 1 composed confext symlink audit failed: {e}");
                e.errno
            })?;

        let sys_ns = self.vfs.system_namespace();
        let _ = self
            .vfs
            .mkdirat(1, StartAnchor::Root, "/run/os", 0o755)
            .await;
        match self
            .vfs
            .mkdirat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                0o700,
            )
            .await
        {
            Ok(_) | Err(Errno::EEXIST) => {}
            Err(e) => return Err(e),
        }

        let mut lower_lines: Vec<String> = Vec::new();
        let mut active_infos = Vec::new();
        for layer in verified {
            let mnt_path = format!(
                "{}/{}",
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                layer.info.name
            );
            match self
                .vfs
                .mkdirat(1, StartAnchor::Root, &mnt_path, 0o700)
                .await
            {
                Ok(_) => created_dirs.push(mnt_path.clone()),
                Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&layer.archive_fs), FsType::Cowfs)
                    .with_ceilings(true, false),
            );
            let mid = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("early-confext:{}", layer.info.name),
                    &mnt_path,
                    MountFlags {
                        rdonly: true,
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC,
                    None,
                )
                .await?;
            self.ext
                .early_confext_mount_ids
                .push((mnt_path.clone(), mid));
            lower_lines.push(format!("{mnt_path}/etc"));
            active_infos.push(layer.info);
        }

        let lowers_text = format!("{}\n", lower_lines.join("\n"));
        write_file_on_vfs(
            &self.vfs,
            crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH,
            lowers_text.as_bytes(),
            0o444,
        )
        .await?;
        let measured_early = active_infos.clone();
        self.ext.record_stage1_early_confexts(active_infos);
        if self.tpm_ctl.has_tpm2() && !measured_early.is_empty() {
            self.tpm_ctl
                .measure_stage1_early_confexts(&measured_early)?;
            crate::tpm_ctl::project_tpm2_measure_log(
                &self.vfs,
                &self.tpm_ctl.render_event_log_ndjson(),
            )
            .await?;
        }
        Ok(())
    }

    /// Mount Stage 1 `/sysroot/etc` `OverlayFs` directly with `default_locked_base_paths_for_target("/etc")`
    /// (`["/os-release", "/initrd-release", "/os-trust", "/os/homed-keys"]`), enforce `boot_volatile_mode`
    /// on any `upperdir=`, and register the live overlay in `self.ext` (`B6` / `H20` / `H21`).
    pub(super) async fn mount_stage1_sysroot_etc_overlay_locked(
        &mut self,
        flags: u64,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        let raw_data = data.ok_or(Errno::EINVAL)?;
        let mut lowerdir_opt: Option<String> = None;
        let mut upperdir_opt: Option<String> = None;
        let mut workdir_opt: Option<String> = None;
        for part in raw_data.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(v) = trimmed.strip_prefix("lowerdir=") {
                lowerdir_opt = Some(v.to_string());
            } else if let Some(v) = trimmed.strip_prefix("upperdir=") {
                upperdir_opt = Some(v.to_string());
            } else if let Some(v) = trimmed.strip_prefix("workdir=") {
                workdir_opt = Some(v.to_string());
            }
        }
        let lowerdir_raw = lowerdir_opt.ok_or(Errno::EINVAL)?;
        let lower_paths: Vec<&str> = lowerdir_raw.split(':').filter(|s| !s.is_empty()).collect();
        if lower_paths.is_empty() || lower_paths.len() > vfs::fs::overlayfs::MAX_OVERLAY_LOWERS {
            return Err(Errno::EINVAL);
        }

        let bottom_lower_path = *lower_paths.last().ok_or(Errno::EINVAL)?;
        // `R3-B1`: Enforce bottom-most lowerdir identity for Stage 1 `/sysroot/etc` overlay mounts
        // so `locked_base_paths` always resolve from the genuine underlying `/sysroot/etc` dir.
        let bottom_canon = self
            .vfs
            .resolve_canonical_mount_target(1, bottom_lower_path)
            .await?;
        if bottom_canon != "/sysroot/etc" {
            return Err(Errno::EPERM);
        }

        let mut layers: Vec<vfs::OverlayLayer> = Vec::with_capacity(lower_paths.len());
        for lp in lower_paths {
            if lp == "/sysroot/etc"
                && let Some(ref base_etc) = self.ext.base_etc
            {
                layers.push(base_etc.clone());
                continue;
            }
            let fd = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    lp,
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await?;
            let layer_res = self.vfs.get_file(1, fd).map(|f| vfs::OverlayLayer {
                fs: Rc::clone(f.fs()),
                root: f.handle().clone(),
                label: lp.to_string(),
            });
            let _ = self.vfs.close(1, fd).await;
            layers.push(layer_res?);
        }
        if let Some(bottom_layer) = layers.last() {
            if let Some(ref base_etc) = self.ext.base_etc {
                if bottom_layer.fs.id() != base_etc.fs.id()
                    || bottom_layer.root.node != base_etc.root.node
                {
                    return Err(Errno::EPERM);
                }
            } else {
                let target_fd = self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc",
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await?;
                let matches = self.vfs.get_file(1, target_fd).map(|tf| {
                    bottom_layer.fs.id() == tf.fs().id()
                        && bottom_layer.root.node == tf.handle().node
                });
                let _ = self.vfs.close(1, target_fd).await;
                if !matches? {
                    return Err(Errno::EPERM);
                }
            }
        }

        let locked_base_paths = vfs::default_locked_base_paths_for_target("/etc");
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let (backing, mflags, locked_flags) = match (upperdir_opt, workdir_opt) {
            (Some(up), Some(wk)) => {
                if !self.boot_volatile_mode || (flags & mount_flags::MS_RDONLY) != 0 {
                    return Err(Errno::EROFS);
                }
                let up_sf = self.vfs.statfs(1, StartAnchor::Root, &up).await?;
                let wk_sf = self.vfs.statfs(1, StartAnchor::Root, &wk).await?;
                if up_sf.f_type != fs_magic::TMPFS_MAGIC || wk_sf.f_type != fs_magic::TMPFS_MAGIC {
                    return Err(Errno::EPERM);
                }
                let up_fd = self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        &up,
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await?;
                let wk_fd = match self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        &wk,
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = self.vfs.close(1, up_fd).await;
                        return Err(e);
                    }
                };
                let upper_res = match (self.vfs.get_file(1, up_fd), self.vfs.get_file(1, wk_fd)) {
                    (Ok(uf), Ok(wf)) => Ok(vfs::OverlayUpper {
                        fs: Rc::clone(uf.fs()),
                        upper_root: uf.handle().clone(),
                        work_root: wf.handle().clone(),
                    }),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                let _ = self.vfs.close(1, up_fd).await;
                let _ = self.vfs.close(1, wk_fd).await;
                let upper = upper_res?;
                // `R4-H9`: Audit composed symlinks across existing volatile upper, early confext
                // lowers, and immutable base `/etc` BEFORE attaching the volatile `/sysroot/etc`
                // overlay!
                if layers.len() > 1 {
                    self.ext
                        .audit_composed_etc_overlay_layers(
                            &layers[..layers.len() - 1],
                            layers.last(),
                            Some(&upper),
                        )
                        .await
                        .map_err(|e| {
                            eprintln!(
                                "os-native: Stage 1 volatile /sysroot/etc composed symlink audit failed: {e}"
                            );
                            e.errno
                        })?;
                }
                self.ext.volatile_etc_upper = Some(upper.clone());
                let cfg = vfs::OverlayConfig {
                    locked_base_paths,
                    max_lowers: vfs::fs::overlayfs::MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: true,
                };
                let ov = vfs::OverlayFs::new_rw(layers, upper, cfg)?
                    .with_id(FsId("overlay:stage1-sysroot-etc-volatile".into()));
                let backing = Rc::new(
                    MountBacking::new(Rc::new(ov) as Rc<dyn Filesystem>, FsType::Overlay)
                        .with_ceilings(false, false),
                );
                let mflags = MountFlags {
                    rdonly: false,
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked =
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC;
                (backing, mflags, locked)
            }
            (None, None) => {
                let cfg = vfs::OverlayConfig {
                    locked_base_paths,
                    max_lowers: vfs::fs::overlayfs::MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: false,
                };
                let ov = vfs::OverlayFs::new_ro(layers, cfg)?
                    .with_id(FsId("overlay:stage1-sysroot-etc-ro".into()));
                let backing = Rc::new(
                    MountBacking::new(Rc::new(ov) as Rc<dyn Filesystem>, FsType::Overlay)
                        .with_ceilings(true, false),
                );
                let mflags = MountFlags {
                    rdonly: true,
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked = mount_flags::MS_RDONLY
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOEXEC;
                (backing, mflags, locked)
            }
            _ => return Err(Errno::EINVAL),
        };

        let mid = self
            .vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::clone(&backing),
                None,
                "overlay",
                "/sysroot/etc",
                mflags,
                locked_flags,
                None,
            )
            .await?;
        self.ext
            .record_overlay_mount("/etc", mid, backing, mflags, locked_flags);
        Ok(())
    }

    /// Enforce protected-ancestor bottom-lower identity policy (`R3-B1`) on fresh `-t overlay`
    /// mounts whenever `target_shadows_locked_base_path(canon)` is true: the bottom-most `lowerdir`
    /// MUST match the canonical underlying target directory both by canonical path and by
    /// `(fs.id(), node)` so `OverlayFs` `locked_base_paths` cannot be forged from a caller layer.
    pub(super) async fn verify_overlay_bottom_lower_matches_target(
        &self,
        pid: u32,
        target: &str,
        canon: &str,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        let raw_data = data.ok_or(Errno::EINVAL)?;
        let opts = vfs::fs::overlayfs::parse_overlay_mount_options(raw_data)?;
        let bottom_lower = opts.lowerdirs.last().ok_or(Errno::EINVAL)?;
        let bottom_canon = self
            .vfs
            .resolve_canonical_mount_target(pid, bottom_lower)
            .await?;
        if bottom_canon != canon {
            return Err(Errno::EPERM);
        }
        let target_fd = self
            .vfs
            .openat(
                pid,
                StartAnchor::AtFdCwd,
                target,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await?;
        let bottom_fd = match self
            .vfs
            .openat(
                pid,
                StartAnchor::Root,
                bottom_lower,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.vfs.close(pid, target_fd).await;
                return Err(e);
            }
        };
        let same_dir = match (
            self.vfs.get_file(pid, target_fd),
            self.vfs.get_file(pid, bottom_fd),
        ) {
            (Ok(tf), Ok(bf)) => {
                Ok(tf.fs().id() == bf.fs().id() && tf.handle().node == bf.handle().node)
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        let _ = self.vfs.close(pid, target_fd).await;
        let _ = self.vfs.close(pid, bottom_fd).await;
        if !same_dir? {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Shared checked mount implementation invoked by BOTH `KernelCmd::Mount` (Wasm `host_mount`
    /// used by packaged `early_init.wasm` and `switch_root`) AND RPC `Call::Mount` (`#134` R4-H17
    /// / R5-H12 / R6-B1). Binds `os.cowfs.root.sha384` head-pin verification strictly to Stage 1
    /// PID 1 `/sysroot` acquisition, commits the exact attached `MountId`, and verifies the exact
    /// source `MountId` strictly BEFORE mutating `/` on `switch_root` (`MS_MOVE`).
    pub(crate) async fn mount_checked(
        &mut self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        // Keep `Vfs` volatile-overlay flag synchronized with `boot_volatile_mode` (`R2-B5`).
        self.vfs
            .set_volatile_overlay_allowed(self.boot_volatile_mode);

        let proc_ns = self
            .vfs
            .process_namespace(pid)
            .unwrap_or_else(|_| self.vfs.system_namespace());
        let is_stage1_unswitched = pid == 1 && !proc_ns.borrow().is_root_switched();
        let is_stage1_move = is_stage1_unswitched
            && (flags & mount_flags::MS_MOVE) != 0
            && (flags & (mount_flags::MS_BIND | mount_flags::MS_REMOUNT)) == 0;
        let is_propagation_only = (flags
            & (mount_flags::MS_SHARED
                | mount_flags::MS_PRIVATE
                | mount_flags::MS_SLAVE
                | mount_flags::MS_UNBINDABLE))
            != 0
            && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && fstype.is_none();
        let is_remount = (flags & mount_flags::MS_REMOUNT) != 0;

        // `R2-B5`: Resolve the canonical mountpoint target relative to the caller's mount
        // namespace root BEFORE checking locked paths, shadowed protected paths, non-volatile
        // writable-overlay guards, or Stage 1 `/sysroot/etc` / `/sysroot` intercepts — defeating
        // `"/"`, relative `.`, `//etc`, `/etc/.`, `/etc/./os-release`, and symlink aliases!
        let canonical_target = if !is_propagation_only && !is_remount {
            Some(self.vfs.resolve_canonical_mount_target(pid, target).await?)
        } else {
            None
        };

        if let Some(ref canon) = canonical_target {
            if vfs::is_locked_base_mount_target(canon) {
                return Err(Errno::EPERM);
            }
            let is_fresh_overlay = fstype == Some("overlay")
                && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE)) == 0;
            let has_upperdir =
                data.is_some_and(|d| d.split(',').any(|p| p.trim().starts_with("upperdir=")));

            if !is_stage1_unswitched {
                if is_fresh_overlay {
                    if canon == "/" {
                        return Err(Errno::EPERM);
                    }
                    if has_upperdir && !self.boot_volatile_mode {
                        return Err(Errno::EROFS);
                    }
                    if vfs::target_shadows_locked_base_path(canon) {
                        self.verify_overlay_bottom_lower_matches_target(pid, target, canon, data)
                            .await?;
                    }
                } else if vfs::target_shadows_locked_base_path(canon) {
                    return Err(Errno::EPERM);
                }
            } else {
                // In Stage 1, intercept canonical `/sysroot/etc` `overlay` mounts so
                // `locked_base_paths` is ALWAYS bound and tracked across `switch_root` (`B6`/`R2-B5`).
                if is_fresh_overlay {
                    if canon == "/sysroot/etc" {
                        return self
                            .mount_stage1_sysroot_etc_overlay_locked(flags, data)
                            .await;
                    }
                    if has_upperdir && !self.boot_volatile_mode {
                        return Err(Errno::EROFS);
                    }
                    if vfs::target_shadows_locked_base_path(canon) {
                        self.verify_overlay_bottom_lower_matches_target(pid, target, canon, data)
                            .await?;
                    }
                } else if !is_stage1_move
                    && !matches!(canon.as_str(), "/sysroot" | "/sysroot/usr" | "/usr")
                    && vfs::target_shadows_locked_base_path(canon)
                {
                    return Err(Errno::EPERM);
                }
            }
        }

        if is_stage1_move && self.sysroot_pin_ctx.has_expected_pin() {
            let expected_root_source = self.sysroot_pin_ctx.expected_switch_root_mount_id();
            let moved_id = move_mount_root_expected_seam(
                &self.vfs,
                pid,
                source,
                target,
                flags,
                expected_root_source,
            )
            .await?;
            if proc_ns.borrow().is_root_switched() {
                self.sysroot_pin_ctx.verify_switch_root_mount_id(moved_id)?;
                self.sysroot_pin_ctx
                    .verify_switch_root_mount_id(proc_ns.borrow().root_mount_id())?;
                self.sysroot_pin_ctx.clear_verified_snapshot_fs();
            }
            return Ok(());
        }

        let is_sysroot_target = is_stage1_unswitched
            && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && canonical_target.as_deref() == Some("/sysroot");
        let is_sysroot_acquire = is_sysroot_target && fstype == Some("cowfs");
        let _acquire_guard = self.sysroot_pin_ctx.begin_acquire(is_sysroot_acquire);
        if is_sysroot_acquire {
            let mount_id =
                mount_returning_id_seam(&self.vfs, pid, source, target, fstype, flags, data)
                    .await?;
            // `R2-H5`: Prepare Stage 1 early confexts FIRST and commit `/sysroot` acquisition
            // ONLY AFTER `prepare_stage1_sysroot_early_confexts()` succeeds; detach `/sysroot`
            // on ANY error so failed Stage 1 prep never leaves a half-committed `/sysroot`!
            let stage1_res = match self.prepare_stage1_sysroot_early_confexts().await {
                Ok(()) => self.sysroot_pin_ctx.commit_acquire(mount_id),
                Err(e) => Err(e),
            };
            if let Err(e) = stage1_res {
                // `R3-M18`: Clean up any Stage 1 `/run` early-confext mounts and cached base
                // handles (e.g. if `commit_acquire` failed after early confexts mounted).
                self.rollback_stage1_early_confexts(&[]).await;
                let detached = {
                    let mut ns_mut = proc_ns.borrow_mut();
                    if ns_mut.contains_mount(mount_id) {
                        ns_mut.detach_subtree(mount_id).ok()
                    } else {
                        None
                    }
                };
                if let Some(entries) = detached {
                    for entry in entries {
                        let _ = entry.root_open.close().await;
                        if let Some(att) = entry.parent {
                            let _ = att.mountpoint_open.close().await;
                        }
                    }
                }
                return Err(e);
            }
            Ok(())
        } else {
            self.vfs
                .mount(pid, source, target, fstype, flags, data)
                .await?;
            if is_sysroot_target && let Err(e) = self.prepare_stage1_sysroot_early_confexts().await
            {
                let _ = self.vfs.umount2(1, "/sysroot", 0).await;
                return Err(e);
            }
            if is_stage1_move && proc_ns.borrow().is_root_switched() {
                self.sysroot_pin_ctx
                    .verify_switch_root_mount_id(proc_ns.borrow().root_mount_id())?;
                self.sysroot_pin_ctx.clear_verified_snapshot_fs();
            }
            Ok(())
        }
    }
}
