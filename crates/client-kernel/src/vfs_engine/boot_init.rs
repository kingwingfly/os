use super::ns_guards::{
    BrowserCgroupBridge, BrowserVfsIoHook, ConstructedVfs, default_asset_sizes, default_gid_names,
    default_uid_names, homed_account_fingerprint, insert_negative_account_id,
    install_vfs_proc_hooks, read_etc_account_stamps, register_cowfs_mounter,
};
use super::*;
use crate::cloudfs::{Actor, CloudMountDriver, Connector};
use crate::local_accounts::seed_local_stage1_memfs;
use crate::{INIT, Kernel};
use abi::Errno;
use abi::contract::mount_flags;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use vfs::cgroupfs::{CgroupBridge, CgroupFs};
use vfs::debugfs::new_debugfs;
use vfs::devfs::{DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry};
use vfs::guidev::{GuiDeviceBackend, GuiDeviceRegistry};
use vfs::imagefs::ImageFs;
use vfs::loopdev::{LoopDeviceBackend, LoopRegistry};
use vfs::memfs::MemFs;
use vfs::mqueue::MqueueFs;
use vfs::procfs::ProcFs;
use vfs::securityfs::new_securityfs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::tundev::{TunDeviceBackend, TunPolicy, TunRegistry};
use vfs::vblk::{VblkDeviceBackend, VblkRegistry};
use vfs::{
    Cred, Filesystem, FsId, MountBacking, MountFlags, MountId, SetAttr, StartAnchor, Timespec, Vfs,
    XattrFlags, now_or_never,
};

pub(super) async fn construct_vfs(
    instance_id: &str,
    cloud_mount: Rc<CloudMountDriver>,
    state: Rc<RefCell<crate::State>>,
    gui_pinned_fds: Rc<RefCell<HashMap<u64, crate::gui_bridge::PinnedGuiFd>>>,
    opts: Option<BootVfsOptions>,
) -> vfs::Result<ConstructedVfs> {
    let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(js_now_timespec)));
    let vblk = Rc::new(VblkRegistry::new());
    let loop_reg = Rc::new(LoopRegistry::new());
    #[allow(clippy::arc_with_non_send_sync)]
    let dm_reg = Arc::new(DmCryptRegistry::new());
    let cowfs_ctx = Rc::new(RefCell::new(CowfsMountContext::default()));
    // Stage 1 local `tmpfs` `/` seeded with FHS mountpoints, merged-`/usr` symlinks, and
    // local `/etc/{passwd,group,shadow,sudoers}` (ZERO RootCloudDriver, ZERO network RPCs!).
    // `boot_cowfs_root` upgrades `/` to persistent browser-local `os-cowfs` via `switch_root`.
    let stage1_root = Rc::new(MemFs::new(
        FsId("tmpfs:stage1-root".to_string()),
        1,
        0,
        0,
        0o755,
        Box::new(js_now_timespec),
    ));
    let stage1_fs_weak = Rc::downgrade(&stage1_root);
    seed_local_stage1_memfs(&stage1_root).await?;
    let root_backing = Rc::new(MountBacking::new(
        stage1_root as Rc<dyn Filesystem>,
        vfs::FsType::TmpFs,
    ));
    let vfs = Vfs::boot(instance_id, root_backing.clone(), "tmpfs", factory.clone()).await?;
    install_vfs_proc_hooks(&vfs, &state);
    {
        let vfs_hook = vfs.clone();
        let state_hook = Rc::clone(&state);
        cloud_mount.set_on_lazy_mint(Rc::new(move |pid| {
            let info = state_hook.try_borrow().ok().and_then(|st| {
                st.table.proc(pid).map(|p| {
                    (
                        p.cred.identity.clone(),
                        p.cred.remote.as_ref().map(|r| r.token.clone()),
                    )
                })
            });
            if let Some((identity, token)) = info {
                let umask = vfs_hook
                    .process_fs_context(pid)
                    .map(|c| c.borrow().umask)
                    .unwrap_or(0o022);
                let _ = vfs_hook.set_cred(
                    pid,
                    Cred {
                        identity,
                        umask,
                        token,
                    },
                );
            }
        }));
    }
    let sys_ns = vfs.system_namespace();
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    // 1. `/usr` (`ImageFs`)
    let mounted_at = Timespec::from(js_now_timespec());
    let usr_fs_id = FsId("image:usr".to_string());
    let sizes = opts
        .as_ref()
        .and_then(|o| o.build_asset_sizes)
        .unwrap_or_else(default_asset_sizes);
    let blob_store = crate::release_v2::VerifiedAssetBlobStore;
    let has_composition = opts
        .as_ref()
        .is_some_and(|o| o.system_composition.is_some() || o.base_image.is_some());
    let usr_image = if let Some(base_json) = opts.as_ref().and_then(|o| o.base_image.as_ref()) {
        let base_img = image::Image::parse(base_json.as_bytes()).map_err(|_| Errno::EINVAL)?;
        let mut ext_imgs = Vec::new();
        if let Some(o) = opts.as_ref() {
            for ext_json in &o.extension_images {
                ext_imgs.push(image::Image::parse(ext_json.as_bytes()).map_err(|_| Errno::EINVAL)?);
            }
        }
        let entries = crate::release_v2::compose_system_image_entries(&base_img, &ext_imgs)
            .map_err(|_| Errno::EINVAL)?;
        ImageFs::new(usr_fs_id.clone(), true, mounted_at, entries, blob_store)?
    } else if let Some(comp_json) = opts.as_ref().and_then(|o| o.system_composition.as_ref()) {
        ImageFs::from_composition_json(usr_fs_id.clone(), true, mounted_at, comp_json, blob_store)?
    } else {
        ImageFs::from_build_assets_with_gui(
            usr_fs_id.clone(),
            sizes,
            mounted_at,
            blob_store,
            opts.as_ref().map(|o| &o.gui_asset_sizes),
        )
    };
    let mut usr_blob_paths = HashMap::new();
    // Only shortcut to unsigned `/usr/bin/*.wasm` HTTP build assets when NO verified Release v2
    // system composition is provided (Codex Finding #7). Verified releases read strictly through
    // `ImageFs` -> `VerifiedAssetBlobStore` -> OPFS with per-chunk SHA-256 verification.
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
    let usr_backing = Rc::new(
        MountBacking::new(Rc::new(usr_image), vfs::FsType::Image).with_ceilings(true, false),
    );
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        usr_backing,
        usr_subroot,
        "usr",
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

    // 2. `/proc` (`ProcFs` bound to `vfs.proc_bridge()` — 100% local rendering for all numeric
    // PIDs, `self`, `mounts`, and `uptime`; `BrowserProcFs` handles remote container job ids only
    // when a remote credential is attached).
    let proc_provider = BrowserProcProvider::new(Rc::clone(&state), Rc::clone(&cloud_mount));
    let proc_fs = Rc::new(ProcFs::new(
        FsId("proc".to_string()),
        mounted_at,
        proc_provider.clone(),
    ));
    proc_fs.bind_bridge(vfs.proc_bridge());
    let proc_wrapper = Rc::new(BrowserProcFs::new(
        FsId("proc".to_string()),
        proc_fs,
        proc_provider,
    ));
    let proc_backing = Rc::new(
        MountBacking::new(proc_wrapper as Rc<dyn Filesystem>, vfs::FsType::Proc)
            .with_ceilings(true, true),
    );
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        proc_backing,
        None,
        "proc",
        "/proc",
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

    // 3. `/dev` (`DevTmpFs` + `LoopDeviceBackend<VblkDeviceBackend<JsDeviceBackend>>` with
    // instance-local devices only, including `/dev/loop-control` and `/dev/loop0..7`; remote
    // devices `archive`, `media`, `present`, `snd` require explicit credentialed `attach_remote`
    // per Contract §2.7) and `/dev/pts` (`DevPtsFs`).
    let tun_reg = Rc::new(TunRegistry::with_policy(
        Rc::new(crate::tun_bridge::BrowserTunSink),
        Rc::clone(&cloud_mount.active_pid),
        TunPolicy {
            allow_root_open: true,
        },
    ));
    let dev_fs = Rc::new(DevTmpFs::new(
        FsId("devtmpfs".to_string()),
        1,
        Box::new(js_now_timespec),
        TunDeviceBackend::new(
            GuiDeviceBackend::new(
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    LoopDeviceBackend::new(
                        (*loop_reg).clone(),
                        VblkDeviceBackend::with_registry(JsDeviceBackend, Rc::clone(&vblk)),
                    ),
                ),
                GuiDeviceRegistry::new(
                    Rc::new(crate::gui_bridge::BrowserGuiSink::new(gui_pinned_fds)),
                    Rc::clone(&cloud_mount.active_pid),
                ),
            ),
            tun_reg.clone(),
        ),
    ));
    dev_fs.register_gui_devices()?;
    dev_fs.register_loop_devices()?;
    loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::loopdev::LoopNodeManager>);
    dev_fs.register_dm_devices()?;
    dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::dmcrypt::DmNodeManager>);
    vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::vblk::VblkNodeSync>);
    dev_fs.register_tun_device()?;

    // 2b. `/sys` (`SysFs` backed by live `vblk`/`loop`/`dm`/`tun` registries) and `/sys/fs/cgroup`
    // (`CgroupFs` backed by live `LocalProcessTable` cgroup v2 hierarchy).
    {
        let sys_provider = RegistrySysFsProvider::new()
            .with_vblk(Rc::clone(&vblk))
            .with_loop((*loop_reg).clone())
            .with_dm(Arc::clone(&dm_reg))
            .with_tun(Rc::clone(&tun_reg));
        let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(BrowserCgroupBridge::new(Rc::clone(&state)));
        vfs.set_io_hook(Rc::new(BrowserVfsIoHook {
            state: Rc::clone(&state),
        }));
        let proc_threads_state = Rc::clone(&state);
        vfs.set_proc_threads_hook(Rc::new(move |pid: u32| {
            proc_threads_state.borrow().table.live_tids(pid)
        }));

        let sys_provider_mounter = sys_provider.clone();
        factory.register_system_mounter(vfs::FsType::SysFs, move |_cred, _src, _flags, _data| {
            let fs = Rc::new(new_sysfs(
                FsId("sysfs".to_string()),
                Timespec::from(js_now_timespec()),
                sys_provider_mounter.clone(),
            ));
            let root = fs.root();
            Ok(vfs::MountedFs {
                backing: Rc::new(MountBacking::new(fs, vfs::FsType::SysFs)),
                root,
                root_in_fs: "/".to_string(),
            })
        });
        let cg_bridge_mounter = Rc::clone(&cg_bridge);
        factory.register_system_mounter(vfs::FsType::Cgroup2, move |_cred, _src, _flags, _data| {
            let fs = Rc::new(CgroupFs::new(
                FsId("cgroup2".to_string()),
                Timespec::from(js_now_timespec()),
                Rc::clone(&cg_bridge_mounter),
            ));
            let root = fs.root();
            Ok(vfs::MountedFs {
                backing: Rc::new(MountBacking::new(fs, vfs::FsType::Cgroup2)),
                root,
                root_in_fs: "/".to_string(),
            })
        });
        let km_mounter = vfs.kern_mounts().clone();
        factory.register_system_mounter(vfs::FsType::DebugFs, move |_cred, _src, _flags, _data| {
            let fs = Rc::new(new_debugfs(
                FsId("debugfs".to_string()),
                Timespec::from(js_now_timespec()),
                Some(km_mounter.clone()),
            ));
            let root = fs.root();
            Ok(vfs::MountedFs {
                backing: Rc::new(MountBacking::new(fs, vfs::FsType::DebugFs)),
                root,
                root_in_fs: "/".to_string(),
            })
        });

        let sys_fs = Rc::new(new_sysfs(
            FsId("sysfs".to_string()),
            mounted_at,
            sys_provider,
        ));
        let sys_backing = Rc::new(MountBacking::new(
            sys_fs as Rc<dyn Filesystem>,
            vfs::FsType::SysFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            sys_backing,
            None,
            "sysfs",
            "/sys",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        let cg_fs = Rc::new(CgroupFs::new(
            FsId("cgroup2".to_string()),
            mounted_at,
            cg_bridge,
        ));
        let cg_backing = Rc::new(MountBacking::new(
            cg_fs as Rc<dyn Filesystem>,
            vfs::FsType::Cgroup2,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            cg_backing,
            None,
            "cgroup2",
            "/sys/fs/cgroup",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        let sec_fs = Rc::new(new_securityfs(FsId("securityfs".to_string()), mounted_at));
        let sec_backing = Rc::new(MountBacking::new(
            sec_fs as Rc<dyn Filesystem>,
            vfs::FsType::SecurityFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            sec_backing,
            None,
            "securityfs",
            "/sys/kernel/security",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        let dbg_fs = Rc::new(new_debugfs(
            FsId("debugfs".to_string()),
            mounted_at,
            Some(vfs.kern_mounts().clone()),
        ));
        let dbg_backing = Rc::new(MountBacking::new(
            dbg_fs as Rc<dyn Filesystem>,
            vfs::FsType::DebugFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            dbg_backing,
            None,
            "debugfs",
            "/sys/kernel/debug",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;
    }
    register_cowfs_mounter(
        &factory,
        Rc::clone(&vblk),
        Rc::clone(&loop_reg),
        Arc::clone(&dm_reg),
        Rc::clone(&cowfs_ctx),
        Rc::clone(&dev_fs),
        Rc::clone(&state),
        Rc::clone(&cloud_mount.active_pid),
    );
    {
        let active_pid = Rc::clone(&cloud_mount.active_pid);
        let st_hook = Rc::clone(&state);
        dev_fs.set_remote_open_hook(Rc::new(move |_cred, driver| {
            let Some(pid) = active_pid.get() else {
                // Page-scoped operation (e.g. built-in app / page API): permitted once attached.
                return Ok(());
            };
            if pid >= SCOPED_PAGE_PID_BASE {
                return Ok(());
            }
            let st = st_hook.try_borrow().map_err(|_| Errno::EACCES)?;
            let proc = st.table.proc(pid).ok_or(Errno::EACCES)?;
            if let Some(rem) = &proc.cred.remote {
                if !rem.scope.allows_device(driver) {
                    return Err(Errno::EACCES);
                }
                return Ok(());
            }
            if !proc.cred.cloud_access {
                return Err(Errno::EACCES);
            }
            Ok(())
        }));
    }
    let dev_backing = Rc::new(MountBacking::new(
        Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
        vfs::FsType::DevTmpFs,
    ));
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        dev_backing,
        None,
        "devtmpfs",
        "/dev",
        MountFlags {
            nosuid: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
        None,
    )
    .await?;

    let dev_pts = Rc::new(DevPtsFs::new(
        FsId("devpts".to_string()),
        1,
        Box::new(js_now_timespec),
        JsDeviceBackend,
    ));
    let pts_backing = Rc::new(MountBacking::new(
        Rc::clone(&dev_pts) as Rc<dyn Filesystem>,
        vfs::FsType::DevPts,
    ));
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        pts_backing,
        None,
        "devpts",
        "/dev/pts",
        MountFlags {
            nosuid: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
        None,
    )
    .await?;

    // `/dev/shm` (`tmpfs` `01777`) & `/dev/mqueue` (`mqueue` `01777`).
    {
        let shm_fs = Rc::new(MemFs::new(
            FsId("tmpfs:shm".to_string()),
            90,
            0,
            0,
            0o1777,
            Box::new(js_now_timespec),
        ));
        let shm_root = shm_fs.root();
        let _ = shm_fs
            .setattr(
                &root_cred,
                &shm_root,
                &SetAttr {
                    mode: Some(0o1777),
                    ..SetAttr::default()
                },
            )
            .await;
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(shm_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/dev/shm",
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;

        let mq_fs = Rc::new(MqueueFs::new(FsId("mqueue".to_string()), mounted_at));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                mq_fs as Rc<dyn Filesystem>,
                vfs::FsType::Mqueue,
            )),
            None,
            "mqueue",
            "/dev/mqueue",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;
    }

    // 4. Instance-local `/run`, `/tmp` (`01777` sticky tmpfs, Contract §2.1), writable `/mnt`
    // (`0755 root:root`, `nosuid,nodev` carrier for `/mnt/{local,shared,public,sysroots}` on RO `/`,
    // `#1338` #2), `/mnt/local`, `/mnt/shared`, `/opt/private` (`MemFs` tmpfs carriers).
    crate::linux_boot::mount_writable_mnt_tmpfs(
        &vfs,
        "/mnt",
        "boot:mnt",
        Box::new(js_now_timespec),
    )
    .await?;
    for (idx, target, mode) in [
        (1u64, "/run", 0o755u16),
        (2u64, "/tmp", 0o1777u16),
        (3u64, "/mnt/local", 0o755u16),
        (4u64, "/mnt/shared", 0o755u16),
        (5u64, "/opt/private", 0o755u16),
    ] {
        let fs = Rc::new(MemFs::new(
            FsId(format!("tmpfs:boot:{idx}")),
            idx,
            0,
            0,
            mode,
            Box::new(js_now_timespec),
        ));
        if mode & 0o7000 != 0 {
            let root = fs.root();
            let _ = fs
                .setattr(
                    &root_cred,
                    &root,
                    &SetAttr {
                        mode: Some(mode),
                        ..SetAttr::default()
                    },
                )
                .await;
        }
        let backing = Rc::new(MountBacking::new(fs, vfs::FsType::TmpFs));
        vfs.mount_on_namespace(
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
        .await?;
    }

    // 4b. Lazy, strictly read-only `/mnt/public` view of server `/srv` (0 network RPCs at boot).
    {
        let _ = crate::cloud_session::ensure_dir_vfs(&vfs, "/mnt/public", 0o755).await;
        let pub_fs = Rc::new(crate::public_srv::PublicSrvFs::new());
        let pub_backing = Rc::new(MountBacking::new(pub_fs, vfs::FsType::ShareFs));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            pub_backing,
            None,
            "cloud-public",
            "/mnt/public",
            MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;
    }

    // Optional sysext / confext bind mounts from `boot_vfs`
    if let Some(o) = opts {
        for bm in o.bind_mounts {
            let mut mflags = mount_flags::MS_BIND;
            if bm.read_only {
                mflags |= mount_flags::MS_RDONLY;
            }
            let _ = vfs
                .mount(INIT, &bm.source, &bm.target, None, mflags, None)
                .await;
        }
    }

    Ok((
        vfs,
        dev_fs,
        dev_pts,
        vblk,
        loop_reg,
        dm_reg,
        cowfs_ctx,
        stage1_fs_weak,
        usr_fs_id,
        Rc::new(usr_blob_paths),
    ))
}

impl VfsRuntime {
    pub(crate) fn page_mount_pins(&self, sid: &str) -> BTreeSet<MountId> {
        let Some(session) = self.sessions.get(sid) else {
            return BTreeSet::new();
        };
        session
            .page_fds
            .values()
            .map(|fd| &fd.file)
            .chain(
                self.read_streams
                    .values()
                    .filter(|r| r.session_id == sid)
                    .map(|r| &r.file),
            )
            .filter_map(|file| file.mount_pin().map(|pin| pin.id()))
            .chain(session.delegated_uploads.values().map(|(_, pin)| pin.id()))
            .collect()
    }
    pub(crate) fn new_sync(
        instance_id: &str,
        state: Rc<RefCell<crate::State>>,
        current: Rc<RefCell<Actor>>,
        connector: Connector,
    ) -> Self {
        let id = if instance_id.is_empty() {
            "local-instance"
        } else {
            instance_id
        };
        let active_pid = Rc::new(Cell::new(None));
        let page_sudo = Rc::new(Cell::new(false));
        let cloud_mount = Rc::new(CloudMountDriver::new(
            Rc::clone(&state),
            current,
            connector,
            active_pid,
            page_sudo,
        ));
        let gui_pinned_fds = Rc::new(RefCell::new(HashMap::new()));
        let booted = now_or_never(construct_vfs(
            id,
            Rc::clone(&cloud_mount),
            state,
            Rc::clone(&gui_pinned_fds),
            None,
        ));
        let (
            vfs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            usr_fs_id,
            usr_blob_paths,
        ) = booted
            .expect("initial boot_vfs must resolve synchronously")
            .expect("initial boot_vfs must succeed");
        let mut proc_meta = HashMap::new();
        let mut init_meta = ProcessVfsMeta::with_cred(None, false, Cred::root());
        init_meta.supervisor = true;
        proc_meta.insert(INIT, init_meta);
        let homed_state = Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
        let account_cache_homed_fp = homed_account_fingerprint(&homed_state.borrow());
        Self {
            vfs,
            cloud_mount,
            extra_cloud_mounts: HashMap::new(),
            staged_publish_locks: HashMap::new(),
            root_cowfs: None,
            root_dirty_guard: None,
            dps_cowfs: Vec::new(),
            dps_dirty_guards: Vec::new(),
            ext_state: Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new())),
            homed_state,
            esp_cowfs: None,
            esp_mount_read_only: false,
            esp_dirty_guard: None,
            active_boot_entry: None,
            boot_policy: crate::linux_boot::BootPolicyCell::new(),
            boot_ctl: crate::boot_ctl::BootCtlState::new(),
            tpm_ctl: crate::tpm_ctl::BrowserTpmCtl::new(),
            stage1_failure: None,
            stage1_failure_errno: None,
            mounted_root: None,
            boot_profile: crate::boot_stage::BootProfile::default(),
            boot_stage: crate::boot_stage::BootStage::Stage1,
            recovery: None,
            banners: Vec::new(),
            last_shutdown: None,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            stage1_reclaimed_entries: 0,
            fsck_report: None,
            console_pid: None,
            console_pty: None,
            console_user: None,
            console_home: None,
            console_shell: None,
            usr_fs_id,
            usr_blob_paths,
            trusted_service_digests: HashMap::new(),
            sessions: HashMap::new(),
            session_begin_locks: HashMap::new(),
            pending_session_nss: BTreeMap::new(),
            next_pending_session_ns_id: 0,
            shared_user_mounts: BTreeMap::new(),
            guest_page: None,
            active_session_id: None,
            proc_meta,
            gui_pinned_fds,
            next_gui_pin_id: 1,
            cloud_exec_by_fs: HashMap::new(),
            exec_tickets: HashMap::new(),
            next_exec_ticket: 1,
            read_streams: HashMap::new(),
            next_read_stream: 1,
            lock_waits: HashMap::new(),
            unix_sock: Rc::new(RefCell::new(vfs::unix_sock::UnixSocketTable::new())),
            io_urings: Rc::new(RefCell::new(kernel::io_uring::IoUringTable::new())),
            io_uring_fds: Rc::new(RefCell::new(HashMap::new())),
            io_uring_accepted: Rc::new(RefCell::new(HashMap::new())),
            pending_sock_cleanup: crate::unix_sock_bridge::PendingSockCleanup::default(),
            uid_names: default_uid_names(),
            gid_names: default_gid_names(),
            negative_uid_names: HashSet::new(),
            negative_uid_order: VecDeque::new(),
            negative_gid_names: HashSet::new(),
            negative_gid_order: VecDeque::new(),
            account_cache_homed_fp,
            account_cache_etc_stamps: None,
            #[cfg(test)]
            account_cache_refresh_count: 0,
            next_tmp_id: 100,
            next_scoped_pid: SCOPED_PAGE_PID_BASE,
        }
    }

    pub(crate) fn clear_negative_account_caches(&mut self) {
        self.negative_uid_names.clear();
        self.negative_uid_order.clear();
        self.negative_gid_names.clear();
        self.negative_gid_order.clear();
        self.account_cache_etc_stamps = None;
    }

    pub(crate) fn remove_negative_uid(&mut self, uid: u32) {
        if self.negative_uid_names.remove(&uid) {
            self.negative_uid_order.retain(|&x| x != uid);
        }
    }

    pub(crate) fn remove_negative_gid(&mut self, gid: u32) {
        if self.negative_gid_names.remove(&gid) {
            self.negative_gid_order.retain(|&x| x != gid);
        }
    }

    pub(super) fn alloc_exec_ticket(&mut self, entry: CachedExecTicket) -> vfs::Result<String> {
        // Tickets belong to pending launches, including every stage of one admission batch.
        if self.exec_tickets.len() >= abi::BATCH_MAX {
            return Err(Errno::EAGAIN);
        }
        let seq = self.next_exec_ticket;
        self.next_exec_ticket = self.next_exec_ticket.wrapping_add(1).max(1);
        let ticket = format!("xt:{seq}:{}", crate::random_hex(16)?);
        self.exec_tickets.insert(ticket.clone(), entry);
        Ok(ticket)
    }

    pub(super) fn evict_mount_execs(&mut self, mount_id: MountId) {
        self.exec_tickets.retain(|_, v| v.mount_id != mount_id);
    }

    pub(crate) fn clear_exec_tickets(&mut self) {
        self.exec_tickets.clear();
    }

    pub(super) fn alloc_tmp_id(&mut self) -> u64 {
        let id = self.next_tmp_id;
        self.next_tmp_id += 1;
        id
    }

    pub(super) fn page_session(&self, sid: &str) -> Option<&SessionVfs> {
        if sid.is_empty() {
            self.guest_page.as_ref()
        } else {
            self.sessions.get(sid)
        }
    }

    pub(super) fn page_session_mut(&mut self, sid: &str) -> Option<&mut SessionVfs> {
        if sid.is_empty() {
            self.guest_page.as_mut()
        } else {
            self.sessions.get_mut(sid)
        }
    }

    pub(super) fn alloc_scoped_pid(&mut self) -> u32 {
        let pid = self.next_scoped_pid;
        self.next_scoped_pid = if pid >= 0x7fff_fff0 {
            SCOPED_PAGE_PID_BASE
        } else {
            pid + 1
        };
        pid
    }
}

pub(super) fn clean_mount_name(raw: &str) -> vfs::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 64
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(Errno::EINVAL);
    }
    Ok(trimmed.to_string())
}

pub(super) fn parse_bounded_ioctl_payload(arg: &Value) -> std::result::Result<Vec<u8>, abi::Error> {
    let raw = if arg.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if raw.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    Ok(raw)
}

pub(super) fn parse_fsck_req_for_archive_or_loop(
    raw_payload: &[u8],
    is_loop: bool,
) -> std::result::Result<abi::volume::CowfsFsckReq, abi::Error> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    let req: abi::volume::CowfsFsckReq = if raw_payload.is_empty() {
        abi::volume::CowfsFsckReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if (is_loop || req.archive) && (req.snapshot.is_some() || req.volume.is_some()) {
        return Err(Errno::EINVAL.into());
    }
    Ok(req)
}

pub(super) fn parse_mkfs_req_for_dm(
    raw_payload: &[u8],
) -> std::result::Result<abi::volume::CowfsMkfsReq, abi::Error> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    let req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
        abi::volume::CowfsMkfsReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if let Some(ref lbl) = req.label
        && (lbl.contains('\0') || lbl.len() > 64)
    {
        return Err(Errno::EINVAL.into());
    }
    if let Some(ref vol) = req.volume
        && (vol.is_empty() || vol.len() > 255 || vol.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL.into());
    }
    Ok(req)
}

pub(super) async fn mkfs_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::CowfsMkfsReq,
    now: Timespec,
) -> std::result::Result<abi::volume::CowfsInfoResp, abi::Error> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY.into());
    }
    let format_res: std::result::Result<abi::volume::CowfsInfoResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let mut sb0_magic = [0u8; 8];
        let mut sb1_magic = [0u8; 8];
        let has_magic = dm_dev.data_size() >= cowfs::block_store::BLOCK_STORE_MIN_BYTES
            && (dm_dev
                .read_at(cowfs::block_store::SUPERBLOCK_SLOT_0_OFFSET, &mut sb0_magic)
                .await
                .is_ok_and(|n| n == 8 && sb0_magic == cowfs::block_store::BLOCK_STORE_MAGIC)
                || dm_dev
                    .read_at(cowfs::block_store::SUPERBLOCK_SLOT_1_OFFSET, &mut sb1_magic)
                    .await
                    .is_ok_and(|n| n == 8 && sb1_magic == cowfs::block_store::BLOCK_STORE_MAGIC));

        let existing = cowfs::block_store::open_block_store(Rc::clone(&block_backing)).await;
        if !req.force {
            match &existing {
                Ok(_) | Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EEXIST),
                Err(Errno::ENOSPC) => return Err(Errno::ENOSPC),
                Err(Errno::EINVAL) => return Err(Errno::EINVAL),
                Err(_) if has_magic => return Err(Errno::EEXIST),
                Err(_) => {}
            }
        }

        let target_vol = match (&req.volume, &existing) {
            (Some(explicit), _) => cowtree::VolumeId(explicit.clone()),
            (None, Ok(store)) => store.volume_id(),
            (None, Err(_)) => cowtree::VolumeId(format!("dm:{dm_name}")),
        };
        let (store_rc, mut head) = match existing {
            Ok(store)
                if store.volume_id() == target_vol
                    && cowtree::HeadStore::read_head(&store, &target_vol)
                        .await
                        .is_ok() =>
            {
                let store_rc = Rc::new(store);
                let lease = cowtree::HeadStore::acquire_writer(
                    &*store_rc,
                    &target_vol,
                    cowtree::WriterMode::Exclusive,
                )
                .await?;
                let (new_head, initial_nodes) = cowfs::CowFs::<
                    cowfs::block_store::BlockStore<cowfs::block_store::DmCryptBlockBacking>,
                    cowfs::block_store::BlockStore<cowfs::block_store::DmCryptBlockBacking>,
                >::build_initial_volume_nodes_with_role(
                    target_vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )?;
                let head = cowtree::HeadStore::reformat_volume_with_lease(
                    &*store_rc,
                    lease,
                    &new_head,
                    &initial_nodes,
                )
                .await?;
                (store_rc, head)
            }
            _ => {
                let store_rc = Rc::new(
                    cowfs::block_store::format_block_store(
                        Rc::clone(&block_backing),
                        target_vol.clone(),
                    )
                    .await?,
                );
                let head = cowfs::CowFs::format_volume_with_role(
                    &*store_rc,
                    &*store_rc,
                    target_vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )
                .await?;
                (store_rc, head)
            }
        };
        if let Some(factory_reset) = req.repart_factory_reset {
            let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
            let fs = cowfs::CowFs::open(
                Rc::clone(&store_rc),
                Rc::clone(&store_rc),
                target_vol,
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                cowfs::CowFsConfig::local_browser(clock),
            )
            .await?;
            let stamp_res = async {
                fs.set_repart_factory_reset(factory_reset).await?;
                fs.commit_tx_group().await?;
                Ok::<_, Errno>(fs.current_head())
            }
            .await;
            let close_res = fs.close_clean().await;
            head = stamp_res?;
            close_res?;
        }
        dm_dev.sync_all().await?;
        Ok(abi::volume::CowfsInfoResp {
            snapshot: None,
            format_version: cowtree::COWFS_FORMAT_VERSION,
            volume: head.volume.0,
            root: cowtree::digest_to_hex(&head.root),
            incarnation: head.incarnation,
            fence: head.fence,
            epoch: head.epoch,
            writer_model: abi::contract::WriterModel::Local,
            durability: abi::contract::Durability::TreeCommit,
            read_only: false,
            parent_volume: None,
        })
    }
    .await;
    drop(dm_guard);
    format_res.map_err(abi::Error::from)
}

pub(super) async fn repart_list_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
) -> std::result::Result<abi::volume::RepartListResp, abi::Error> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, false)?;
    let mounted = dm_dev.mount_count() > 1;
    let res: std::result::Result<abi::volume::RepartListResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let store = Rc::new(cowfs::block_store::open_block_store(block_backing).await?);
        let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
        let fs = cowfs::CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            store.volume_id(),
            cowfs::CowFsOpenMode::ReadOnly,
            cowfs::CowFsConfig::local_browser(clock).with_defer_orphan_reap(true),
        )
        .await?;
        let info_res = cowfs::ioctl::read_repart_volume_info_from_fs(&fs, mounted).await;
        let _ = fs.close_clean().await;
        let mut info = info_res?;
        if info.size_bytes == 0 {
            info.size_bytes = store.total_bytes();
        }
        info.read_only = dm_dev.read_only();
        Ok(abi::volume::RepartListResp {
            volumes: vec![info],
        })
    }
    .await;
    drop(dm_guard);
    res.map_err(abi::Error::from)
}

pub(super) async fn repart_grow_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::RepartGrowReq,
) -> std::result::Result<abi::volume::RepartGrowResp, abi::Error> {
    req.validate()
        .map_err(|msg| abi::Error::because(Errno::EINVAL, msg))?;
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY.into());
    }
    let res: std::result::Result<abi::volume::RepartGrowResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let store = Rc::new(cowfs::block_store::open_block_store(block_backing).await?);
        let old_total = store.total_bytes();
        let new_total = store.grow_to(req.new_size_bytes).await?;
        let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
        let fs = cowfs::CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            store.volume_id(),
            cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(clock),
        )
        .await?;
        let grow_res = async {
            fs.set_repart_size_bytes(new_total).await?;
            if let Some(rt) = req.repart_type {
                fs.set_repart_type(rt.as_str()).await?;
                if let Some(role) = rt.volume_role()
                    && fs.volume_role().await?.is_none()
                {
                    fs.setxattr(
                        &Cred::root(),
                        &fs.root(),
                        abi::volume::XATTR_COWFS_ROLE,
                        role.as_str().as_bytes(),
                        XattrFlags::empty(),
                    )
                    .await?;
                }
            }
            if let Some(ref uuid) = req.repart_uuid {
                fs.set_repart_uuid(uuid).await?;
            }
            if let Some(fr) = req.factory_reset {
                fs.set_repart_factory_reset(fr).await?;
            }
            fs.commit_tx_group().await?;
            let factory_reset = fs.repart_factory_reset().await?.unwrap_or(false);
            Ok::<_, Errno>(abi::volume::RepartGrowResp {
                volume: store.volume_id().0,
                old_size_bytes: old_total,
                new_size_bytes: new_total,
                grew: new_total > old_total,
                factory_reset,
            })
        }
        .await;
        let close_res = fs.close_clean().await;
        let resp = grow_res?;
        close_res?;
        dm_dev.sync_all().await?;
        Ok(resp)
    }
    .await;
    drop(dm_guard);
    res.map_err(abi::Error::from)
}

impl Kernel {
    /// Resolve PID 1's executable image (`/usr/bin/init` or Stage 1 `/init`) strictly from the
    /// mounted VFS. Returns `"asset": "/usr/bin/init.wasm"` only when running unsigned dev build
    /// assets (`usr_blob_paths` populated); when booted from a verified Release v2 composition or
    /// Stage 1 initramfs, reads chunk-verified bytes straight from VFS and issues a local exec
    /// ticket with ZERO HTTP fetches (Codex Findings #2 & #7).
    pub(crate) async fn resolve_init_exec(&self, init_path: &str) -> vfs::Result<Value> {
        let (vfs, usr_fs_id, usr_blob_paths) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                rt.usr_fs_id.clone(),
                Rc::clone(&rt.usr_blob_paths),
            )
        };
        // Fast path for unsigned dev build assets (`!usr_blob_paths.is_empty()`): avoid probing
        // the binary's 256-byte Wasm magic header over HTTP via `imageBlobRead` before `loader.js`
        // fetches the asset URL, which would double-fetch and hide HTTP error JSON bodies.
        // Verified Release v2 compositions leave `usr_blob_paths` empty and always take the
        // chunk-verified `resolve_exec` + OPFS path below.
        // LIVE E2E #1: unwrap unmodified lower-layer origin via `underlying_lower_origin` so
        // unmodified `/usr/bin/*` binaries under `systemd.volatile=yes` or `sysext` `OverlayFs`
        // keep their verified dev asset URL while volatile-modified or sysext-overridden binaries
        // NEVER do!
        if !usr_blob_paths.is_empty()
            && let Ok(vfs::walk::WalkResult::Found { pin, entry, .. }) = self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(INIT, StartAnchor::Root, init_path, abi::O_PATH),
                )
                .await
            && entry.metadata.file_type == abi::fs::FileType::File
            && (entry.metadata.mode & 0o111) != 0
            && !pin.effective_flags().noexec
        {
            let (origin_fs, origin_ino) = pin
                .fs()
                .underlying_lower_origin(entry.handle.node)
                .unwrap_or((entry.handle.fs.clone(), entry.handle.node));
            if origin_fs == usr_fs_id
                && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
            {
                return Ok(json!({
                    "asset": asset_url,
                    "path": init_path,
                }));
            }
        }
        let resolved = self
            .with_proc_scope(
                INIT,
                vfs.resolve_exec(INIT, init_path, vec![init_path.to_string()], None, false),
            )
            .await?;
        let (origin_fs, origin_ino) = resolved
            .pin
            .fs()
            .underlying_lower_origin(resolved.entry.handle.node)
            .unwrap_or((resolved.entry.handle.fs.clone(), resolved.entry.handle.node));
        if origin_fs == usr_fs_id
            && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
        {
            let _ = resolved.file.close().await;
            drain_releases(&vfs);
            return Ok(json!({
                "asset": asset_url,
                "path": resolved.resolved_path,
            }));
        }
        let size = resolved.entry.metadata.size;
        if size > abi::EXEC_MAX {
            let _ = resolved.file.close().await;
            drain_releases(&vfs);
            return Err(Errno::E2BIG);
        }
        let cap = usize::try_from(size).map_err(|_| Errno::E2BIG)?;
        let mut bytes = vec![0u8; cap];
        let mut off = 0usize;
        while off < bytes.len() {
            let chunk = (bytes.len() - off).min(256 * 1024);
            match resolved
                .file
                .read_at(&mut bytes[off..off + chunk], off as u64)
                .await
            {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(err) => {
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    return Err(err);
                }
            }
        }
        bytes.truncate(off);
        let provider = Rc::clone(resolved.pin.provider());
        let mount_id = resolved.pin.id();
        let resolved_path = resolved.resolved_path;
        let _ = resolved.file.close().await;
        drain_releases(&vfs);
        let digest = image::digest(&bytes);
        let actual_size = bytes.len() as u64;
        let ticket = self
            .vfs_rt
            .borrow_mut()
            .alloc_exec_ticket(CachedExecTicket {
                session_id: None,
                bytes: Some(bytes),
                mount_id,
                provider,
            })?;
        let local = json!({
            "digest": digest,
            "size": actual_size,
            "cloud": false,
        });
        Ok(json!({
            "path": resolved_path,
            "size": actual_size,
            "local": local,
            "localExec": local,
            "execTicket": ticket,
        }))
    }

    pub(super) async fn fill_stat_names(&self, vfs: &Vfs, pid: u32, st: &mut abi::Stat) {
        self.fill_stat_names_inner(vfs, pid, st, None).await;
    }

    pub(super) async fn fill_stat_names_inner(
        &self,
        vfs: &Vfs,
        _pid: u32,
        st: &mut abi::Stat,
        mut batch_checked_etc: Option<&mut bool>,
    ) {
        st.writing = None;
        let (missing_uid, missing_gid, homed_changed, cached_stamps) = {
            let rt = self.vfs_rt.borrow();
            let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
            let homed_changed = homed_fp != rt.account_cache_homed_fp;
            let missing_uid = st.user.is_empty() && !rt.uid_names.contains_key(&st.uid);
            let missing_gid = st.group.is_empty() && !rt.gid_names.contains_key(&st.gid);
            (
                missing_uid,
                missing_gid,
                homed_changed,
                rt.account_cache_etc_stamps,
            )
        };

        if homed_changed || missing_uid || missing_gid {
            let already_checked_etc = batch_checked_etc.as_deref().copied().unwrap_or(false);
            let (needs_refresh, stamps_for_refresh) = if homed_changed || cached_stamps.is_none() {
                (true, None)
            } else if already_checked_etc {
                (false, cached_stamps)
            } else {
                let current = read_etc_account_stamps(vfs).await;
                if let Some(checked) = batch_checked_etc.as_deref_mut() {
                    *checked = true;
                }
                (Some(current) != cached_stamps, Some(current))
            };

            if needs_refresh {
                let stamps_before = match stamps_for_refresh {
                    Some(s) => s,
                    None => read_etc_account_stamps(vfs).await,
                };
                self.refresh_local_account_caches(vfs).await;
                let mut rt = self.vfs_rt.borrow_mut();
                rt.clear_negative_account_caches();
                rt.account_cache_etc_stamps = Some(stamps_before);
                let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
                rt.account_cache_homed_fp = homed_fp;
                #[cfg(test)]
                {
                    rt.account_cache_refresh_count += 1;
                }
                if let Some(checked) = batch_checked_etc {
                    *checked = true;
                }
            }
        }

        let mut rt = self.vfs_rt.borrow_mut();
        if st.user.is_empty() {
            if let Some(name) = rt.uid_names.get(&st.uid).cloned() {
                rt.remove_negative_uid(st.uid);
                st.user = name;
            } else {
                if rt.account_cache_etc_stamps.is_some() {
                    let uid = st.uid;
                    let VfsRuntime {
                        negative_uid_names,
                        negative_uid_order,
                        ..
                    } = &mut *rt;
                    insert_negative_account_id(negative_uid_names, negative_uid_order, uid);
                }
                st.user = st.uid.to_string();
            }
        }
        if st.group.is_empty() {
            if let Some(name) = rt.gid_names.get(&st.gid).cloned() {
                rt.remove_negative_gid(st.gid);
                st.group = name;
            } else {
                if rt.account_cache_etc_stamps.is_some() {
                    let gid = st.gid;
                    let VfsRuntime {
                        negative_gid_names,
                        negative_gid_order,
                        ..
                    } = &mut *rt;
                    insert_negative_account_id(negative_gid_names, negative_gid_order, gid);
                }
                st.group = st.gid.to_string();
            }
        }
    }

    pub(super) async fn fill_symlink_target(
        &self,
        vfs: &Vfs,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        st: &mut abi::Stat,
    ) {
        if st.link.is_none()
            && (st.mode & abi::S_IFMT) == abi::S_IFLNK
            && let Ok(target) = vfs.readlinkat(pid, anchor, path).await
        {
            st.link = Some(target);
        }
    }

    pub(crate) fn vfs_instance(&self) -> Option<Vfs> {
        Some(self.vfs_rt.borrow().vfs.clone())
    }
}

#[wasm_bindgen]
impl Kernel {
    // =========================================================================
    // 1. Boot, Login Session Lifecycle & User Mount Service
    // =========================================================================

    /// Re-initialize `system_mnt_ns` with optional composition / build asset options (ZERO RPCs).
    pub async fn boot_vfs(&self, opts_json: Option<String>) -> Result<(), JsValue> {
        let opts: Option<BootVfsOptions> = opts_json
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| serde_json::from_str(s).map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string())))
            .transpose()?;
        let (inst_id, cloud_mount) = {
            let state = self.state.borrow();
            let id = if state.namespace.is_empty() {
                if state.instance_id.is_empty() {
                    "local-instance".to_string()
                } else {
                    state.instance_id.clone()
                }
            } else {
                state.namespace.clone()
            };
            (id, Rc::clone(&self.vfs_rt.borrow().cloud_mount))
        };
        let gui_pinned_fds = Rc::new(RefCell::new(HashMap::new()));
        let (
            vfs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            usr_fs_id,
            usr_blob_paths,
        ) = construct_vfs(
            &inst_id,
            cloud_mount,
            Rc::clone(&self.state),
            Rc::clone(&gui_pinned_fds),
            opts,
        )
        .await
        .map_err(map_errno)?;
        let (old_vfs, old_sessions, old_streams) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let old_vfs = std::mem::replace(&mut rt.vfs, vfs);
            rt.gui_pinned_fds.borrow_mut().clear();
            rt.gui_pinned_fds = gui_pinned_fds;
            rt.dev_fs = dev_fs;
            rt.dev_pts = dev_pts;
            rt.vblk = vblk;
            rt.loop_reg = loop_reg;
            rt.dm_reg = dm_reg;
            rt.cowfs_ctx = cowfs_ctx;
            rt.stage1_fs_weak = stage1_fs_weak;
            rt.stage1_reclaimed_entries = 0;
            rt.usr_fs_id = usr_fs_id;
            rt.usr_blob_paths = usr_blob_paths;
            rt.trusted_service_digests.clear();
            // LIVE E2E #2 + `R6-H9`: Reset boot-scoped policy, entry, extension, and homed state
            // across warm reboot (`remountRootForReboot` -> `boot_vfs` -> `boot_cowfs_root`) by
            // replacing the `Rc` handles themselves so any in-flight prior-boot async ioctl stays
            // strictly isolated to its orphaned `Rc` and cannot bypass the new boot's `op_lock`!
            rt.boot_policy.reset_for_reboot();
            rt.active_boot_entry = None;
            rt.boot_ctl.soft_reboot_plan = None;
            rt.boot_ctl.pending_soft_reboot_event = None;
            rt.boot_ctl.factory_reset_pending = false;
            rt.boot_ctl.soft_reboot_count = 0;
            rt.ext_state = Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new()));
            rt.homed_state = Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
            rt.clear_negative_account_caches();
            let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
            rt.account_cache_homed_fp = homed_fp;
            rt.active_session_id = None;
            rt.exec_tickets.clear();
            rt.proc_meta.clear();
            let mut init_meta = ProcessVfsMeta::with_cred(None, false, Cred::root());
            init_meta.supervisor = true;
            rt.proc_meta.insert(INIT, init_meta);
            let mut old_sessions: Vec<_> = rt.sessions.drain().collect();
            rt.session_begin_locks.clear();
            rt.pending_session_nss.clear();
            if let Some(guest) = rt.guest_page.take() {
                old_sessions.push((String::new(), guest));
            }
            let old_streams: Vec<(u32, ReadStreamEntry)> = rt.read_streams.drain().collect();
            (old_vfs, old_sessions, old_streams)
        };
        for (_, stream) in old_streams {
            let _ = stream.file.close().await;
        }
        for (sid, mut sess) in old_sessions {
            if let Some(pid) = sess.page_proxy {
                let _ = self.exit(pid, 0, None, "mount-page").await;
                let _ = self.state.borrow_mut().table.reap_init_child(
                    "mount-page",
                    &sess.identity(),
                    pid,
                );
            }
            if let Some(pid) = sess.gui_session_helper {
                let _ = self.exit(pid, 0, None, "gui-session-helper").await;
                let _ = self.state.borrow_mut().table.reap_init_child(
                    "gui-session-helper",
                    &sess.identity(),
                    pid,
                );
            }
            for (_, (remote, _pin)) in sess.delegated_uploads.drain() {
                let _ = remote.close(false).await;
            }
            for (_, fd_entry) in sess.page_fds.drain() {
                let _ = fd_entry.file.close().await;
            }
            for (_, um) in sess.user_mounts {
                let _ = sess.mnt_ns.borrow_mut().detach_subtree(um.mount_id);
            }
            emit_mounts_changed(&sid, 0);
        }
        drain_releases(&old_vfs);
        Ok(())
    }
}
