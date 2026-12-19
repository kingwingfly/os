use super::*;
use crate::{INIT, Kernel};
use abi::Errno;
use abi::contract::{mount_flags, umount_flags};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use vfs::{Cred, Filesystem, MountBacking, MountFlags, MountId, MountNamespace, StartAnchor, Vfs};

impl Kernel {
    pub(crate) async fn sys_chroot_core(&self, pid: u32, path: String) -> Result<(), Errno> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let path = path.clone();
            async move { vfs.chroot(pid, &path).await }
        })
        .await?;
        let should_flush_stage1_releases = pid == INIT
            && vfs.system_namespace().borrow().is_root_switched()
            && self.vfs_rt.borrow().stage1_fs_weak.strong_count() > 0;
        if should_flush_stage1_releases && let Err(err) = vfs.releases().flush().await {
            let msg = format!("deferred VFS release flush failed on PID 1 chroot: {err:?}");
            crate::log_kernel_warn(&msg);
            self.vfs_rt.borrow_mut().banners.push(msg);
        }
        Ok(())
    }

    pub(crate) async fn sys_mount_core(
        &self,
        pid: u32,
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        raw_flags: u64,
        data: Option<String>,
    ) -> Result<(), Errno> {
        let src = source.unwrap_or_default();
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let ns = vfs.process_namespace(pid)?;
        let ns_id = ns.borrow().id();
        // Stage 1 `early_init` (PID 1, uid 0): when Stage 0/1 already pre-mounted `/sysroot`
        // (`cowfs`/`tmpfs`), `/sysroot/home` (`cowfs`), `/sysroot/usr` (`image`), or `/sysroot/tmp`
        // (`tmpfs`) with verified OPFS/IndexedDB handles, treat matching PID 1 mount calls as
        // idempotent so the real packaged `/init` -> `switch_root` -> `/usr/bin/init` chain runs
        // end-to-end (Codex Finding #2).
        if pid == INIT
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
        {
            let expected_fs = match (target.as_str(), fstype.as_deref()) {
                ("/sysroot", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot", Some("tmpfs")) => Some(vfs::FsType::TmpFs),
                ("/sysroot", Some("cloud")) => Some(vfs::FsType::Cloud),
                ("/sysroot/boot", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot/boot", Some("vfat")) => Some(vfs::FsType::Vfat),
                ("/sysroot/home", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot/usr", Some("image")) => Some(vfs::FsType::Image),
                ("/sysroot/tmp", Some("tmpfs")) => Some(vfs::FsType::TmpFs),
                _ => None,
            };
            if let Some(want_type) = expected_fs {
                let mut cloud_claim_matches = true;
                if want_type == vfs::FsType::Cloud {
                    let mut req_sr: Option<String> = None;
                    let mut req_gen: Option<u64> = None;
                    if let Some(opts_raw) = data.as_deref() {
                        for item in opts_raw.split(',').filter(|s| !s.is_empty()) {
                            if let Some((k, v)) = item.split_once('=') {
                                if k == "sysroot" {
                                    if !abi::auth_v2::valid_cluster_record_id(v)
                                        || v == abi::sysroot::DEFAULT_SYSROOT_ID
                                    {
                                        return Err(Errno::EINVAL);
                                    }
                                    req_sr = Some(v.to_owned());
                                } else if k == "generation" || k == "claim_generation" {
                                    let parsed = v.parse::<u64>().map_err(|_| Errno::EINVAL)?;
                                    if parsed == 0 {
                                        return Err(Errno::EINVAL);
                                    }
                                    req_gen = Some(parsed);
                                }
                            }
                        }
                    }
                    if req_sr.is_some() || req_gen.is_some() {
                        let root_id = ns.borrow().root_mount_id();
                        let mounted_fs_id = ns
                            .borrow()
                            .mounts()
                            .values()
                            .rfind(|m| {
                                m.slot.backing.fstype == vfs::FsType::Cloud
                                    && m.parent.as_ref().is_some_and(|p| {
                                        p.parent_pin.id() == root_id
                                            && p.mp_name.as_deref() == Some("sysroot")
                                    })
                            })
                            .map(|m| m.slot.backing.fs.id().0.clone());
                        cloud_claim_matches = match mounted_fs_id {
                            Some(fid) => {
                                let rest = fid.strip_prefix("cloud:");
                                let (cur_sr, cur_gen) = rest
                                    .and_then(|r| r.rsplit_once('@'))
                                    .and_then(|(s, g)| g.parse::<u64>().ok().map(|gv| (s, gv)))
                                    .map_or((None, None), |(s, g)| (Some(s), Some(g)));
                                req_sr.as_deref().is_none_or(|want| cur_sr == Some(want))
                                    && req_gen.is_none_or(|want| cur_gen == Some(want))
                            }
                            None => false,
                        };
                    }
                }
                let already = cloud_claim_matches
                    && self
                        .with_proc_scope(INIT, vfs.statfs(INIT, StartAnchor::Root, &target))
                        .await
                        .ok()
                        .map(|sf| match want_type {
                            vfs::FsType::Cowfs => {
                                sf.f_type == abi::contract::fs_magic::OS_COWFS_MAGIC
                                    || (target == "/sysroot/home"
                                        && sf.f_type == abi::contract::fs_magic::TMPFS_MAGIC)
                            }
                            vfs::FsType::Image => {
                                sf.f_type == abi::contract::fs_magic::SQUASHFS_MAGIC
                                    || sf.f_type == abi::contract::fs_magic::OVERLAYFS_SUPER_MAGIC
                                    || sf.f_type == abi::contract::fs_magic::OS_COWFS_MAGIC
                            }
                            vfs::FsType::TmpFs => sf.f_type == abi::contract::fs_magic::TMPFS_MAGIC,
                            vfs::FsType::Cloud => {
                                sf.f_type == abi::contract::fs_magic::OS_CLOUD_MAGIC
                            }
                            vfs::FsType::Vfat => {
                                sf.f_type == abi::contract::fs_magic::MSDOS_SUPER_MAGIC
                            }
                            _ => false,
                        })
                        .unwrap_or(false);
                if already {
                    return Ok(());
                }
            }
        }
        // Stage 1 PID 1 `early_init` (`stage_extra_into_sysroot`) bind-mounts `/.extra` onto
        // `/sysroot/.extra`. Treat that as idempotent when Stage 1 already mounted verified RO
        // `tmpfs:extra` onto `/sysroot/.extra` so `early_init` never stacks a duplicate mount or
        // bind-mounts `stage1_root` into `/sysroot/.extra` (LIVE E2E #11).
        if pid == INIT
            && (raw_flags & mount_flags::MS_BIND) != 0
            && (raw_flags & (mount_flags::MS_MOVE | mount_flags::MS_REMOUNT)) == 0
            && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
            && src == "/.extra"
            && target == "/sysroot/.extra"
        {
            let already_extra = {
                let ns_ref = ns.borrow();
                let root_id = ns_ref.root_mount_id();
                let sysroot_id = ns_ref
                    .mounts()
                    .values()
                    .rfind(|m| {
                        m.parent.as_ref().is_some_and(|p| {
                            p.parent_pin.id() == root_id && p.mp_name.as_deref() == Some("sysroot")
                        })
                    })
                    .map(|m| m.slot.id);
                sysroot_id.is_some_and(|sr_id| {
                    ns_ref.mounts().values().any(|m| {
                        m.slot.backing.fs.id().0 == "tmpfs:extra"
                            && m.parent.as_ref().is_some_and(|p| {
                                p.parent_pin.id() == sr_id && p.mp_name.as_deref() == Some(".extra")
                            })
                    })
                })
            };
            if already_extra {
                return Ok(());
            }
        }
        // Optional `mount -t cloud` mounts feature-frozen `CloudMountDriver` (`FsType::Cloud`)
        // strictly when signed into Cloud with `scope.cloud_fs == true`; fails `ENOTCONN` offline!
        if fstype.as_deref() == Some("cloud")
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let allowed = self
                .state
                .borrow()
                .cloud_session
                .as_ref()
                .is_some_and(|cs| cs.scope.cloud_fs);
            if !allowed {
                return Err(Errno::ENOTCONN);
            }
            let mut requested_sysroot: Option<String> = None;
            let mut requested_generation: Option<u64> = None;
            if let Some(opts_raw) = data.as_deref() {
                for item in opts_raw.split(',').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = item.split_once('=') {
                        if k == "sysroot" {
                            if !abi::auth_v2::valid_cluster_record_id(v)
                                || v == abi::sysroot::DEFAULT_SYSROOT_ID
                            {
                                return Err(Errno::EINVAL);
                            }
                            requested_sysroot = Some(v.to_owned());
                        } else if k == "generation" || k == "claim_generation" {
                            let parsed = v.parse::<u64>().map_err(|_| Errno::EINVAL)?;
                            if parsed == 0 {
                                return Err(Errno::EINVAL);
                            }
                            requested_generation = Some(parsed);
                        } else {
                            return Err(Errno::EINVAL);
                        }
                    } else if !matches!(item, "ro" | "rw" | "nosuid" | "nodev" | "noexec") {
                        return Err(Errno::EINVAL);
                    }
                }
            }
            // Phase 2 (#133): implicit default `cloudfs` auto-fallback is retired.
            // Require explicit non-default `sysroot=<id>` and positive `generation=<N>`.
            let sr_id = requested_sysroot.ok_or(Errno::EINVAL)?;
            let claim_gen = requested_generation.ok_or(Errno::EINVAL)?;
            // `R3-H3` + `R4-M12`: resolve `target` without following symlinks relative to the
            // caller's namespace root AND enforce BOTH canonical path policy and handle-level
            // `is_locked_base_handle` / `locked_base_paths_under` BEFORE creating a driver or
            // calling `vfs.mount_on_namespace`, preventing overmounts of `/etc/os-release` or
            // non-canonical mounts carrying inherited overlay locks!
            let effective_target = self
                .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
                .await?;
            let (dst_pin, dst_entry) = match self
                .with_proc_scope(
                    pid,
                    vfs.resolve_open(
                        pid,
                        StartAnchor::AtFdCwd,
                        &target,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    ),
                )
                .await?
            {
                vfs::walk::WalkResult::Found { pin, entry, .. } => (pin, entry),
                _ => return Err(Errno::ENOENT),
            };
            if vfs::overlayfs::is_locked_base_mount_target(&effective_target)
                || dst_pin.fs().is_locked_base_handle(&dst_entry.handle)
            {
                return Err(Errno::EPERM);
            }
            let ns_switched = ns.borrow().is_root_switched();
            if !(!ns_switched
                && matches!(
                    effective_target.as_str(),
                    "/sysroot" | "/sysroot/usr" | "/usr"
                ))
                && (vfs::overlayfs::target_shadows_locked_base_path(&effective_target)
                    || !dst_pin
                        .fs()
                        .locked_base_paths_under(&dst_entry.handle)
                        .is_empty())
            {
                return Err(Errno::EPERM);
            }
            let mount_key = format!("{sr_id}@{claim_gen}");
            let cloud_mount = {
                let mut rt = self.vfs_rt.borrow_mut();
                let base = Rc::clone(&rt.cloud_mount);
                rt.extra_cloud_mounts
                    .entry(mount_key)
                    .or_insert_with(|| base.spawn_sysroot_driver(sr_id.clone(), claim_gen))
                    .clone()
            };
            let backing = Rc::new(MountBacking::new(
                cloud_mount as Rc<dyn Filesystem>,
                vfs::FsType::Cloud,
            ));
            let mflags = MountFlags {
                rdonly: raw_flags & mount_flags::MS_RDONLY != 0,
                nosuid: raw_flags & mount_flags::MS_NOSUID != 0,
                nodev: raw_flags & mount_flags::MS_NODEV != 0,
                noexec: raw_flags & mount_flags::MS_NOEXEC != 0,
                ..MountFlags::default()
            };
            let source_label = if !src.is_empty() {
                src.clone()
            } else {
                format!("cloud:{sr_id}")
            };
            let sys_ns = vfs.system_namespace();
            let sys_ns_id = sys_ns.borrow().id();
            let boot_stage = self.vfs_rt.borrow().boot_stage;
            if boot_stage == crate::boot_stage::BootStage::Stage2
                && ns_id != sys_ns_id
                && is_nextroot_bridge_path(&effective_target)
            {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let sys_mid = self
                    .with_page_scope(
                        false,
                        vfs.mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&backing),
                            None,
                            &source_label,
                            &effective_target,
                            mflags,
                            raw_flags,
                            None,
                        ),
                    )
                    .await?;
                if let Err(err) = self
                    .with_page_scope(
                        false,
                        vfs.mount_on_namespace(
                            &ns,
                            &proc_cred,
                            backing,
                            None,
                            &source_label,
                            &effective_target,
                            mflags,
                            raw_flags,
                            None,
                        ),
                    )
                    .await
                {
                    if let Err(um_err) = self
                        .with_proc_scope(
                            INIT,
                            vfs.umount2_expected(
                                INIT,
                                &effective_target,
                                umount_flags::UMOUNT_NOFOLLOW,
                                Some(sys_mid),
                            ),
                        )
                        .await
                        && um_err != Errno::ENOENT
                        && um_err != Errno::EINVAL
                    {
                        let _ = self
                            .with_proc_scope(
                                INIT,
                                vfs.umount2_expected(
                                    INIT,
                                    &effective_target,
                                    umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                    Some(sys_mid),
                                ),
                            )
                            .await;
                    }
                    self.notify_ns_changed(sys_ns_id);
                    return Err(err);
                }
                self.notify_ns_changed(sys_ns_id);
                self.notify_ns_changed(ns_id);
                return Ok(());
            }
            self.with_page_scope(
                false,
                vfs.mount_on_namespace(
                    &ns,
                    &proc_cred,
                    backing,
                    None,
                    &source_label,
                    &effective_target,
                    mflags,
                    raw_flags,
                    None,
                ),
            )
            .await?;
            self.notify_ns_changed(ns_id);
            return Ok(());
        }
        // Phase 5 (#136 R4): Root `/run/nextroot` (and `/run/nextroot/...`) Stage 2 system
        // namespace bridge. Interactive shells and `window.os.exec(..., { sudo: true })` execute
        // inside a private cloned session mount namespace (`sess_ns`), whereas
        // `BOOT_IOC_SOFT_REBOOT_CHECK`/`PREPARE`/`EXEC` inspect `/run/nextroot` via `INIT`
        // (`sys_ns`). Reject non-root callers with `EPERM`, and for Stage 2 root callers in a
        // non-system namespace perform the mount on `sys_ns` AND mirror the exact same
        // `MountBacking`, `MountFlags`, and `source` label onto the caller's namespace (rolling
        // back `sys_ns` if attaching to the caller namespace fails).
        let sys_ns = vfs.system_namespace();
        let sys_ns_id = sys_ns.borrow().id();
        let boot_stage = self.vfs_rt.borrow().boot_stage;
        if let Ok(canonical_target) = self
            .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
            .await
            && is_nextroot_bridge_path(&canonical_target)
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            if boot_stage == crate::boot_stage::BootStage::Stage2 && ns_id != sys_ns_id {
                return self
                    .sys_mount_nextroot_bridge(
                        &vfs,
                        pid,
                        &ns,
                        ns_id,
                        &sys_ns,
                        sys_ns_id,
                        &src,
                        &target,
                        &canonical_target,
                        fstype.as_deref(),
                        raw_flags,
                        data.as_deref(),
                    )
                    .await;
            }
        }
        let remount_target = (raw_flags & mount_flags::MS_REMOUNT != 0).then(|| target.clone());
        let is_move = (raw_flags & mount_flags::MS_MOVE) != 0;
        let in_stage1 = self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
            && !vfs.system_namespace().borrow().is_root_switched();
        // `R6-H1`: Resolve `MS_MOVE` target SEMANTICALLY (via `resolve_canonical_mount_target`
        // AND `(dst_pin.id() == ns_root_id && dst_entry.handle.node == dst_pin.root_node())`) so
        // non-literal paths like `"/."` or `"//"` NEVER bypass candidate pinning or Stage 2 merge!
        let move_onto_root = if pid == INIT && is_move {
            if target == "/" {
                true
            } else {
                let canonical_is_root = self
                    .with_proc_scope(INIT, vfs.resolve_canonical_mount_target(INIT, &target))
                    .await
                    .is_ok_and(|p| p == "/");
                if canonical_is_root {
                    true
                } else {
                    let ns_root_id = vfs.system_namespace().borrow().root_mount_id();
                    matches!(
                        self.with_proc_scope(
                            INIT,
                            vfs.resolve_open(
                                INIT,
                                StartAnchor::AtFdCwd,
                                &target,
                                abi::O_PATH | abi::O_NOFOLLOW,
                            ),
                        )
                        .await,
                        Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                            if pin.id() == ns_root_id && entry.handle.node == pin.root_node()
                    )
                }
            }
        } else {
            false
        };
        let target_is_var = target == "/var";

        // `R3-H6` + `R4-H1` + `R5-H1` + `R6-H1`: Whenever PID 1 invokes `switch_root`'s `MS_MOVE`
        // onto the namespace root while still in `Stage1`, ALWAYS resolve and pin
        // `expected_root_move_id = Some(cand_id)` AND ALWAYS dispatch through
        // `vfs.move_mount_root_expected(..., expected_root_move_id)` (NEVER falling through to
        // generic `vfs.mount` when preflight `resolve_open(&src)` failed or `expected_root_move_id`
        // is `None`!). If `/var` is mounted on the candidate root and Stage 2 extension auto-merge
        // hasn't completed yet, run it transactionally via `Stage2AutoMergeTx` BEFORE pivoting
        // `sys_ns`, and unwind candidate overlays + Stage 2 completion flags if either merge OR
        // `move_mount_root_expected` fails!
        type PrePivotExtTx = (
            MountId,
            Vfs,
            Rc<RefCell<crate::ext_bridge::ExtManagerState>>,
            crate::ext_bridge::Stage2AutoMergeTx,
            Vec<String>,
        );
        let mut expected_root_move_id: Option<MountId> = None;
        let mut pre_pivot_tx: Option<PrePivotExtTx> = None;
        let is_stage1_root_pivot = move_onto_root && in_stage1;
        // Dispatch ALL Stage 1 PID 1 `MS_MOVE` calls (including when `move_onto_root` is true and
        // preflight `resolve_open(&src)` failed, or when `target` mutates concurrently toward `/`)
        // through `move_mount_root_expected`, where `None` fails closed with `EACCES` on root `/`
        // and runs non-root `MS_MOVE` normally!
        let enforce_root_expected_move = pid == INIT && is_move && in_stage1;
        if is_stage1_root_pivot
            && let Ok(vfs::walk::WalkResult::Found { pin, entry, .. }) = self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(
                        INIT,
                        StartAnchor::AtFdCwd,
                        &src,
                        abi::O_PATH | abi::O_DIRECTORY,
                    ),
                )
                .await
        {
            let cand_id = pin.id();
            let (root_id, var_mounted_on_cand) = {
                let sys_ns = vfs.system_namespace();
                let ns_ref = sys_ns.borrow();
                let root_id = ns_ref.root_mount_id();
                let var_mounted = ns_ref.mounts().values().any(|m| {
                    m.parent.as_ref().is_some_and(|p| {
                        p.parent_pin.id() == cand_id && p.mp_name.as_deref() == Some("var")
                    })
                });
                (root_id, var_mounted)
            };
            if cand_id != root_id && entry.handle.node == pin.root_node() {
                expected_root_move_id = Some(cand_id);
                let needs_stage2_merge = !self
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow()
                    .stage2_auto_merge_complete();
                if var_mounted_on_cand && needs_stage2_merge {
                    let (open_ref, open_entry) = self
                        .with_proc_scope(
                            INIT,
                            vfs.open_file(
                                INIT,
                                StartAnchor::AtFdCwd,
                                &src,
                                abi::O_PATH | abi::O_DIRECTORY,
                                0,
                            ),
                        )
                        .await?;
                    if open_entry.handle.fs != *pin.fs().id()
                        || open_entry.handle.node != pin.root_node()
                    {
                        let _ = open_ref.close().await;
                        return Err(Errno::EACCES);
                    }
                    struct RestoreInitRootGuard {
                        ctx: vfs::context::SharedFsContext,
                        prev_root: Option<vfs::context::PathAnchor>,
                    }
                    impl Drop for RestoreInitRootGuard {
                        fn drop(&mut self) {
                            if let Some(prev) = self.prev_root.take() {
                                self.ctx.borrow_mut().root = prev;
                            }
                        }
                    }

                    let init_ctx = vfs.process_fs_context(INIT)?;
                    let cand_anchor = vfs::context::PathAnchor {
                        pin: pin.clone(),
                        handle: open_entry.handle,
                        open: open_ref,
                    };
                    let prev_root = std::mem::replace(&mut init_ctx.borrow_mut().root, cand_anchor);
                    let mut root_guard = RestoreInitRootGuard {
                        ctx: init_ctx,
                        prev_root: Some(prev_root),
                    };

                    let (vfs_ref, ext_state, op_lock) = {
                        let rt = self.vfs_rt.borrow();
                        let op_lock = Rc::clone(&rt.ext_state.borrow().op_lock);
                        (rt.vfs.clone(), Rc::clone(&rt.ext_state), op_lock)
                    };
                    let _ext_guard = op_lock.lock().await;
                    let boot_trust = ext_state
                        .borrow()
                        .boot_trust
                        .clone()
                        .or_else(crate::current_boot_trust);
                    let mut ext_tx = crate::ext_bridge::Stage2AutoMergeTx::begin(&ext_state);
                    let merge_res = Box::pin(ext_tx.run_auto_merge(
                        &vfs_ref,
                        &ext_state,
                        &|| self.collect_extra_namespaces(&vfs_ref),
                        boot_trust,
                        crate::now_secs(),
                    ))
                    .await;
                    if let Err(e) = merge_res {
                        ext_tx
                            .rollback_in_current_root(&vfs_ref, &ext_state, &|| {
                                self.collect_extra_namespaces(&vfs_ref)
                            })
                            .await;
                        let tmp_anchor = {
                            let prev = root_guard
                                .prev_root
                                .take()
                                .expect("prev_root present before explicit restore");
                            std::mem::replace(&mut root_guard.ctx.borrow_mut().root, prev)
                        };
                        let _ = tmp_anchor.open.close().await;
                        drop(tmp_anchor.pin);
                        return Err(e.errno);
                    }
                    let ext_warnings = merge_res.expect("checked ok");

                    // Restore PID 1's root anchor and close the temporary candidate `PathAnchor`
                    // explicitly before `move_mount_root_expected` runs.
                    let tmp_anchor = {
                        let prev = root_guard
                            .prev_root
                            .take()
                            .expect("prev_root present before explicit restore");
                        std::mem::replace(&mut root_guard.ctx.borrow_mut().root, prev)
                    };
                    let _ = tmp_anchor.open.close().await;
                    drop(tmp_anchor.pin);

                    pre_pivot_tx = Some((cand_id, vfs_ref, ext_state, ext_tx, ext_warnings));
                }
            }
        }

        let vfs_for_mount = vfs.clone();
        // `R5-H3` + `R6-H2`: Exclude BOTH `MS_MOVE` and propagation-only calls (`MS_PRIVATE` /
        // `MS_SHARED` / `MS_SLAVE` / `MS_UNBINDABLE` without `MS_BIND | MS_MOVE` and with empty
        // `fstype`) from destructive `/var` rollback tracking — AND exclude propagation-only calls
        // from `triggers_var_stage2` so `--make-private /var` NEVER tracks or unmounts live `/var`!
        let is_propagation = (raw_flags
            & (mount_flags::MS_PRIVATE
                | mount_flags::MS_SHARED
                | mount_flags::MS_SLAVE
                | mount_flags::MS_UNBINDABLE))
            != 0
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE)) == 0
            && fstype.as_deref().is_none_or(str::is_empty);
        let triggers_var_stage2 =
            pid == INIT && remount_target.is_none() && target_is_var && !is_propagation;
        let track_var_ids = triggers_var_stage2 && !is_move;
        let mount_res: vfs::Result<Vec<MountId>> = self
            .with_proc_scope(pid, async move {
                if enforce_root_expected_move || expected_root_move_id.is_some() {
                    vfs_for_mount
                        .move_mount_root_expected(
                            pid,
                            &src,
                            &target,
                            raw_flags,
                            expected_root_move_id,
                        )
                        .await
                        .map(|_| Vec::new())
                } else if track_var_ids {
                    vfs_for_mount
                        .mount_returning_ids(
                            pid,
                            &src,
                            &target,
                            fstype.as_deref(),
                            raw_flags,
                            data.as_deref(),
                        )
                        .await
                } else {
                    vfs_for_mount
                        .mount(
                            pid,
                            &src,
                            &target,
                            fstype.as_deref(),
                            raw_flags,
                            data.as_deref(),
                        )
                        .await
                        .map(|_| Vec::new())
                }
            })
            .await;
        let mounted_var_ids: Vec<MountId> = match mount_res {
            Ok(ids) => {
                if let Some((_, vfs_ref, _ext_state, ext_tx, ext_warnings)) = pre_pivot_tx.take() {
                    ext_tx.commit().await;
                    if !ext_warnings.is_empty() {
                        self.vfs_rt.borrow_mut().banners.extend(ext_warnings);
                    }
                    let live_nss = self.collect_extra_namespaces(&vfs_ref);
                    self.notify_namespaces_changed(&vfs_ref, &live_nss);
                }
                ids
            }
            Err(err) => {
                if let Some((cand_id, vfs_ref, ext_state, ext_tx, _)) = pre_pivot_tx.take() {
                    let op_lock = Rc::clone(&ext_state.borrow().op_lock);
                    let _ext_guard = op_lock.lock().await;
                    ext_tx
                        .rollback_after_move_failure(&vfs_ref, &ext_state, cand_id, &|| {
                            self.collect_extra_namespaces(&vfs_ref)
                        })
                        .await;
                    let live_nss = self.collect_extra_namespaces(&vfs_ref);
                    self.notify_namespaces_changed(&vfs_ref, &live_nss);
                }
                return Err(err);
            }
        };
        // `WEB-R3-P1-02` + `R2-H4` + `R3-H6` + `R4-M15`: transition `boot_stage` from `Stage1` ->
        // `Stage2` strictly AFTER PID 1 completes the real `switch_root` root pivot (`MS_MOVE` onto
        // `"/"`) AND NEVER while mandatory Stage 2 extension merges remain unexecuted (e.g. when
        // `/var` is not yet mounted). When `/var` mounts after `switch_root` (`is_root_switched()`),
        // run Stage 2 auto-merge and undo ONLY newly created owned `/var` mounts on failure (`R5-H3`).
        if move_onto_root {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                let ext = rt.ext_state.borrow();
                let ready =
                    ext.stage2_auto_merge_complete() || !ext.has_mandatory_stage2_selectors();
                drop(ext);
                if ready {
                    rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                }
            }
        } else if triggers_var_stage2
            && vfs.system_namespace().borrow().is_root_switched()
            && !self
                .vfs_rt
                .borrow()
                .ext_state
                .borrow()
                .stage2_auto_merge_complete()
        {
            let (vfs_ref, ext_state, op_lock) = {
                let rt = self.vfs_rt.borrow();
                let op_lock = Rc::clone(&rt.ext_state.borrow().op_lock);
                (rt.vfs.clone(), Rc::clone(&rt.ext_state), op_lock)
            };
            let _ext_guard = op_lock.lock().await;
            let boot_trust = ext_state
                .borrow()
                .boot_trust
                .clone()
                .or_else(crate::current_boot_trust);
            let merge_res = Box::pin(crate::ext_bridge::auto_merge_stage2_extensions_dynamic(
                &vfs_ref,
                &ext_state,
                &|| self.collect_extra_namespaces(&vfs_ref),
                boot_trust,
                crate::now_secs(),
            ))
            .await;
            let ext_warnings = match merge_res {
                Ok(warnings) => warnings,
                Err(e) => {
                    // `R4-M15` + `R5-H3`: Undo ONLY newly mounted `/var` IDs (never `MS_MOVE`),
                    // using `umount2_expected_owned` with the exact owned ID set so foreign child
                    // mounts created under `/var` during the async merge are NEVER detached!
                    let owned_var_ids: std::collections::BTreeSet<MountId> =
                        mounted_var_ids.iter().copied().collect();
                    for mid in mounted_var_ids.into_iter().rev() {
                        if let Err(um_e) = vfs_ref
                            .umount2_expected_owned(
                                INIT,
                                "/var",
                                abi::umount_flags::UMOUNT_NOFOLLOW,
                                mid,
                                &owned_var_ids,
                            )
                            .await
                            && um_e != Errno::ENOENT
                            && um_e != Errno::EINVAL
                        {
                            let _ = vfs_ref
                                .umount2_expected_owned(
                                    INIT,
                                    "/var",
                                    abi::umount_flags::MNT_DETACH
                                        | abi::umount_flags::UMOUNT_NOFOLLOW,
                                    mid,
                                    &owned_var_ids,
                                )
                                .await;
                        }
                    }
                    self.notify_ns_changed(ns_id);
                    return Err(e.errno);
                }
            };
            if !ext_warnings.is_empty() {
                self.vfs_rt.borrow_mut().banners.extend(ext_warnings);
            }
            if ext_state.borrow().stage2_auto_merge_complete() {
                let mut rt = self.vfs_rt.borrow_mut();
                if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                    rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                }
            }
            let live_nss = self.collect_extra_namespaces(&vfs_ref);
            self.notify_namespaces_changed(&vfs_ref, &live_nss);
        }
        if let Some(ref target) = remount_target {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(shared) = rt.shared_user_mounts.get_mut(target) {
                let updated = MountFlags::from_accepted(raw_flags);
                shared.mflags.rdonly = updated.rdonly;
                shared.mflags.noexec = updated.noexec;
                let new_flags = shared.mflags;
                let backing = Rc::clone(&shared.backing);
                let vfs_ref = rt.vfs.clone();
                let mut nss = vec![vfs_ref.system_namespace()];
                for sess in rt.sessions.values() {
                    nss.push(Rc::clone(&sess.mnt_ns));
                }
                drop(rt);
                for other_ns in nss {
                    if Rc::ptr_eq(&other_ns, &ns) {
                        continue;
                    }
                    let ns_ref = other_ns.borrow();
                    for entry in ns_ref.mounts().values() {
                        if entry.slot.allow_other() && Rc::ptr_eq(&entry.slot.backing, &backing) {
                            entry.slot.set_flags(new_flags);
                        }
                    }
                }
            }
        }
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sys_mount_nextroot_bridge(
        &self,
        vfs: &Vfs,
        pid: u32,
        ns: &Rc<RefCell<MountNamespace>>,
        ns_id: vfs::NamespaceId,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        src: &str,
        target: &str,
        canonical_target: &str,
        fstype: Option<&str>,
        raw_flags: u64,
        data: Option<&str>,
    ) -> Result<(), Errno> {
        let clean_with_priv = mount_flags::accepted(raw_flags)?;
        let clean = clean_with_priv & !mount_flags::MS_PRIVATE;

        // 1. Propagation-only (`MS_PRIVATE [| MS_REC]` with no other action and empty `fstype`).
        if (clean_with_priv & mount_flags::MS_PRIVATE) != 0
            && (clean == 0 || clean == mount_flags::MS_REC)
            && fstype.is_none_or(str::is_empty)
        {
            self.with_proc_scope(
                INIT,
                vfs.mount(INIT, src, canonical_target, None, raw_flags, None),
            )
            .await?;
            self.with_proc_scope(pid, vfs.mount(pid, src, target, None, raw_flags, None))
                .await?;
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 2. Symmetric `MS_REMOUNT` on both `sys_ns` and caller's `ns` with atomic rollback on
        //    `sys_ns` if remounting caller's `ns` fails (e.g. `EBUSY` from open writable FDs).
        if (clean & mount_flags::MS_REMOUNT) != 0 {
            if (clean & mount_flags::MS_MOVE) != 0 {
                return Err(Errno::EINVAL);
            }
            let is_rec_bind_remount =
                (clean & mount_flags::MS_BIND) != 0 && (clean & mount_flags::MS_REC) != 0;
            let saved_flags: Vec<(MountId, MountFlags)> = match self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(
                        INIT,
                        StartAnchor::Root,
                        canonical_target,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    ),
                )
                .await
            {
                Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                    if entry.handle.node == pin.root_node() =>
                {
                    let root_id = pin.id();
                    drop(pin);
                    let sys_ref = sys_ns.borrow();
                    let ids = if is_rec_bind_remount {
                        sys_ref.collect_subtree_postorder(root_id)
                    } else {
                        vec![root_id]
                    };
                    ids.into_iter()
                        .filter_map(|id| sys_ref.entry(id).map(|e| (id, e.slot.flags())))
                        .collect()
                }
                _ => Vec::new(),
            };

            self.with_proc_scope(
                INIT,
                vfs.mount(INIT, src, canonical_target, fstype, raw_flags, data),
            )
            .await?;

            // Avoid running `CowFs::refresh_ro` twice when `data` contains `refresh`.
            let mirror_data_owned = data.map(|d| {
                d.split(',')
                    .filter(|opt| !opt.is_empty() && *opt != "refresh")
                    .collect::<Vec<_>>()
                    .join(",")
            });
            let mirror_data = mirror_data_owned.as_deref().filter(|s| !s.is_empty());
            if let Err(err) = self
                .with_proc_scope(
                    pid,
                    vfs.mount(pid, src, target, fstype, raw_flags, mirror_data),
                )
                .await
            {
                if !saved_flags.is_empty() {
                    let mut sys_mut = sys_ns.borrow_mut();
                    for (mid, old_flags) in saved_flags {
                        if let Some(entry) = sys_mut.entry(mid) {
                            entry.slot.set_flags(old_flags);
                        }
                    }
                    sys_mut.bump_generation();
                }
                return Err(err);
            }
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 3. `MS_MOVE` onto `/run/nextroot` (or `/run/nextroot/...`).
        if (clean & mount_flags::MS_MOVE) != 0 {
            if (clean & (mount_flags::MS_BIND | mount_flags::MS_REMOUNT)) != 0 {
                return Err(Errno::EINVAL);
            }
            let src_abs = if src.starts_with('/') {
                src.to_string()
            } else {
                let cwd = self.with_proc_scope(pid, vfs.getcwd(pid)).await?;
                if cwd == "/" {
                    format!("/{src}")
                } else {
                    format!("{cwd}/{src}")
                }
            };
            let sess_src_backing = match self
                .with_proc_scope(
                    pid,
                    vfs.resolve_open(pid, StartAnchor::AtFdCwd, src, abi::O_PATH),
                )
                .await
            {
                Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                    if entry.handle.node == pin.root_node() =>
                {
                    let b = Rc::clone(pin.backing());
                    drop(pin);
                    Some(b)
                }
                _ => None,
            };
            let shared_in_sys = if let Some(ref sb) = sess_src_backing {
                match self
                    .with_proc_scope(
                        INIT,
                        vfs.resolve_open(INIT, StartAnchor::Root, &src_abs, abi::O_PATH),
                    )
                    .await
                {
                    Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                        if entry.handle.node == pin.root_node() =>
                    {
                        let same = Rc::ptr_eq(pin.backing(), sb);
                        drop(pin);
                        same
                    }
                    _ => false,
                }
            } else {
                false
            };

            if shared_in_sys {
                self.with_proc_scope(
                    INIT,
                    vfs.mount(INIT, &src_abs, canonical_target, None, raw_flags, None),
                )
                .await?;
                if let Err(err) = self
                    .with_proc_scope(pid, vfs.mount(pid, src, target, None, raw_flags, None))
                    .await
                {
                    let _ = self
                        .with_proc_scope(
                            INIT,
                            vfs.mount(
                                INIT,
                                canonical_target,
                                &src_abs,
                                None,
                                mount_flags::MS_MOVE,
                                None,
                            ),
                        )
                        .await;
                    return Err(err);
                }
            } else {
                let moved_ids = self
                    .with_proc_scope(
                        pid,
                        vfs.mount_returning_ids(pid, src, target, None, raw_flags, None),
                    )
                    .await?;
                let moved_root = *moved_ids.first().ok_or(Errno::EIO)?;
                let topdown_ids: Vec<MountId> = ns
                    .borrow()
                    .collect_subtree_postorder(moved_root)
                    .into_iter()
                    .rev()
                    .collect();
                let mirrors = extract_nextroot_mirrors(ns, &topdown_ids, canonical_target).await?;
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let mut attached_sys: Vec<(MountId, String)> = Vec::with_capacity(mirrors.len());
                let mut attach_err: Option<Errno> = None;
                for m in mirrors {
                    match self
                        .with_proc_scope(
                            INIT,
                            vfs.mount_on_namespace(
                                sys_ns,
                                &root_cred,
                                m.backing,
                                Some((m.root, m.root_in_fs)),
                                &m.source,
                                &m.target_path,
                                m.flags,
                                m.locked_flags,
                                m.owner_uid,
                            ),
                        )
                        .await
                    {
                        Ok(mid) => {
                            if m.allow_other
                                && let Some(e) = sys_ns.borrow().entry(mid)
                            {
                                e.slot.set_allow_other(true);
                            }
                            attached_sys.push((mid, m.target_path));
                        }
                        Err(e) => {
                            attach_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(err) = attach_err {
                    for (mid, path) in attached_sys.into_iter().rev() {
                        if let Err(um_err) = self
                            .with_proc_scope(
                                INIT,
                                vfs.umount2_expected(
                                    INIT,
                                    &path,
                                    umount_flags::UMOUNT_NOFOLLOW,
                                    Some(mid),
                                ),
                            )
                            .await
                            && um_err != Errno::ENOENT
                            && um_err != Errno::EINVAL
                        {
                            let _ = self
                                .with_proc_scope(
                                    INIT,
                                    vfs.umount2_expected(
                                        INIT,
                                        &path,
                                        umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                        Some(mid),
                                    ),
                                )
                                .await;
                        }
                    }
                    let _ = self
                        .with_proc_scope(
                            pid,
                            vfs.mount(pid, target, src, None, mount_flags::MS_MOVE, None),
                        )
                        .await;
                    return Err(err);
                }
            }
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 4. New filesystem mount (`tmpfs`, `cowfs`, `overlay`, etc.) or `MS_BIND` (`| MS_REC`):
        //    mount onto `sys_ns` via `INIT` and mirror the exact same `MountBacking`, `MountFlags`,
        //    and `source` label onto caller's `ns`, rolling back `sys_ns` if attaching to `ns` fails.
        let mount_src = if (clean & mount_flags::MS_BIND) != 0 && !src.starts_with('/') {
            let cwd = self.with_proc_scope(pid, vfs.getcwd(pid)).await?;
            if cwd == "/" {
                format!("/{src}")
            } else {
                format!("{cwd}/{src}")
            }
        } else {
            src.to_string()
        };
        let sys_before_ids = Self::collect_mount_ids(sys_ns);
        let sys_ids = self
            .with_proc_scope(
                INIT,
                vfs.mount_returning_ids(
                    INIT,
                    &mount_src,
                    canonical_target,
                    fstype,
                    raw_flags,
                    data,
                ),
            )
            .await?;
        let owned_sys_ids: BTreeSet<MountId> = sys_ids.iter().copied().collect();
        let sys_root_id = *sys_ids.first().ok_or(Errno::EIO)?;
        let mirrors = match extract_nextroot_mirrors(sys_ns, &sys_ids, canonical_target).await {
            Ok(m) => m,
            Err(err) => {
                self.rollback_sys_nextroot_mount(
                    vfs,
                    sys_ns,
                    sys_ns_id,
                    canonical_target,
                    sys_root_id,
                    &owned_sys_ids,
                    sys_before_ids,
                )
                .await;
                return Err(err);
            }
        };

        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mut attached_in_caller: Vec<(MountId, String)> = Vec::with_capacity(mirrors.len());
        let mut mirror_err: Option<Errno> = None;
        for m in mirrors {
            match self
                .with_proc_scope(
                    pid,
                    vfs.mount_on_namespace(
                        ns,
                        &root_cred,
                        m.backing,
                        Some((m.root, m.root_in_fs)),
                        &m.source,
                        &m.target_path,
                        m.flags,
                        m.locked_flags,
                        m.owner_uid,
                    ),
                )
                .await
            {
                Ok(attached_id) => {
                    if m.allow_other
                        && let Some(e) = ns.borrow().entry(attached_id)
                    {
                        e.slot.set_allow_other(true);
                    }
                    attached_in_caller.push((attached_id, m.target_path));
                }
                Err(e) => {
                    mirror_err = Some(e);
                    break;
                }
            }
        }

        if let Some(err) = mirror_err {
            for (mid, path) in attached_in_caller.into_iter().rev() {
                if let Err(um_err) = self
                    .with_proc_scope(
                        pid,
                        vfs.umount2_expected(pid, &path, umount_flags::UMOUNT_NOFOLLOW, Some(mid)),
                    )
                    .await
                    && um_err != Errno::ENOENT
                    && um_err != Errno::EINVAL
                {
                    let _ = self
                        .with_proc_scope(
                            pid,
                            vfs.umount2_expected(
                                pid,
                                &path,
                                umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                Some(mid),
                            ),
                        )
                        .await;
                }
            }
            self.rollback_sys_nextroot_mount(
                vfs,
                sys_ns,
                sys_ns_id,
                canonical_target,
                sys_root_id,
                &owned_sys_ids,
                sys_before_ids,
            )
            .await;
            return Err(err);
        }

        self.notify_ns_changed(sys_ns_id);
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn rollback_sys_nextroot_mount(
        &self,
        vfs: &Vfs,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        canonical_target: &str,
        sys_root_id: MountId,
        owned_sys_ids: &BTreeSet<MountId>,
        sys_before_ids: Vec<MountId>,
    ) {
        if let Err(um_err) = self
            .with_proc_scope(
                INIT,
                vfs.umount2_expected_owned(
                    INIT,
                    canonical_target,
                    umount_flags::UMOUNT_NOFOLLOW,
                    sys_root_id,
                    owned_sys_ids,
                ),
            )
            .await
            && um_err != Errno::ENOENT
            && um_err != Errno::EINVAL
        {
            let _ = self
                .with_proc_scope(
                    INIT,
                    vfs.umount2_expected_owned(
                        INIT,
                        canonical_target,
                        umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                        sys_root_id,
                        owned_sys_ids,
                    ),
                )
                .await;
        }
        self.evict_detached_mount_ids(sys_ns, sys_before_ids);
        let _ = self.cleanup_unmounted_cowfs().await;
        self.notify_ns_changed(sys_ns_id);
    }

    pub(crate) async fn sys_umount_core(
        &self,
        pid: u32,
        target: String,
        flags: u32,
    ) -> Result<(), Errno> {
        let clean = umount_flags::accepted(flags)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let ns = vfs.process_namespace(pid)?;
        let ns_id = ns.borrow().id();
        let sys_ns = vfs.system_namespace();
        let sys_ns_id = sys_ns.borrow().id();
        let boot_stage = self.vfs_rt.borrow().boot_stage;

        if let Ok(canonical_target) = self
            .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
            .await
            && is_nextroot_bridge_path(&canonical_target)
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            if boot_stage == crate::boot_stage::BootStage::Stage2 && ns_id != sys_ns_id {
                return self
                    .sys_umount_nextroot_bridge(
                        &vfs,
                        pid,
                        &ns,
                        ns_id,
                        &sys_ns,
                        sys_ns_id,
                        &target,
                        &canonical_target,
                        clean,
                    )
                    .await;
            }
        }

        let before_ids = Self::collect_mount_ids(&ns);
        self.with_proc_scope(pid, async move { vfs.umount2(pid, &target, flags).await })
            .await?;
        self.evict_detached_mount_ids(&ns, before_ids);
        if clean & umount_flags::MNT_DETACH == 0 {
            self.cleanup_unmounted_cowfs().await?;
        }
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sys_umount_nextroot_bridge(
        &self,
        vfs: &Vfs,
        pid: u32,
        ns: &Rc<RefCell<MountNamespace>>,
        ns_id: vfs::NamespaceId,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        target: &str,
        canonical_target: &str,
        clean: u32,
    ) -> Result<(), Errno> {
        let caller_mirror: Option<NextrootMirrorEntry> = match self
            .with_proc_scope(
                pid,
                vfs.resolve_open(
                    pid,
                    StartAnchor::AtFdCwd,
                    target,
                    abi::O_PATH | abi::O_NOFOLLOW,
                ),
            )
            .await
        {
            Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                if entry.handle.node == pin.root_node()
                    && pin.id() != ns.borrow().root_mount_id() =>
            {
                let mid = pin.id();
                drop(pin);
                ns.borrow()
                    .entry(mid)
                    .map(|e| mirror_entry_from_mount(e, canonical_target.to_string()))
            }
            _ => None,
        };
        let sys_mid: Option<MountId> = match self
            .with_proc_scope(
                INIT,
                vfs.resolve_open(
                    INIT,
                    StartAnchor::Root,
                    canonical_target,
                    abi::O_PATH | abi::O_NOFOLLOW,
                ),
            )
            .await
        {
            Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                if entry.handle.node == pin.root_node()
                    && pin.id() != sys_ns.borrow().root_mount_id() =>
            {
                let mid = pin.id();
                drop(pin);
                Some(mid)
            }
            _ => None,
        };

        if caller_mirror.is_none() && sys_mid.is_none() {
            return self
                .with_proc_scope(pid, vfs.umount2(pid, target, clean))
                .await;
        }

        // Preflight `sys_ns` busy check before detaching from caller's `ns` on ordinary umount.
        if (clean & umount_flags::MNT_DETACH) == 0
            && let Some(mid) = sys_mid
            && sys_ns.borrow().entry(mid).is_some_and(|e| e.slot.is_busy())
        {
            return Err(Errno::EBUSY);
        }

        let before_caller_ids = Self::collect_mount_ids(ns);
        let before_sys_ids = Self::collect_mount_ids(sys_ns);

        if caller_mirror.is_some() {
            self.with_proc_scope(pid, vfs.umount2(pid, target, clean))
                .await?;
        }

        if let Some(mid) = sys_mid
            && let Err(err) = self
                .with_proc_scope(
                    INIT,
                    vfs.umount2_expected(
                        INIT,
                        canonical_target,
                        clean | umount_flags::UMOUNT_NOFOLLOW,
                        Some(mid),
                    ),
                )
                .await
        {
            // Restore caller's namespace mount if `sys_ns` failed after caller unmounted (non-force).
            if (clean & umount_flags::MNT_FORCE) == 0
                && let Some(m) = caller_mirror
            {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                if let Ok(restored_id) = self
                    .with_proc_scope(
                        pid,
                        vfs.mount_on_namespace(
                            ns,
                            &root_cred,
                            m.backing,
                            Some((m.root, m.root_in_fs)),
                            &m.source,
                            &m.target_path,
                            m.flags,
                            m.locked_flags,
                            m.owner_uid,
                        ),
                    )
                    .await
                    && m.allow_other
                    && let Some(e) = ns.borrow().entry(restored_id)
                {
                    e.slot.set_allow_other(true);
                }
            }
            self.evict_detached_mount_ids(ns, before_caller_ids);
            self.notify_ns_changed(ns_id);
            return Err(err);
        }

        self.evict_detached_mount_ids(ns, before_caller_ids);
        self.evict_detached_mount_ids(sys_ns, before_sys_ids);
        if (clean & umount_flags::MNT_DETACH) == 0 {
            self.cleanup_unmounted_cowfs().await?;
        }
        self.notify_ns_changed(ns_id);
        self.notify_ns_changed(sys_ns_id);
        Ok(())
    }
}
