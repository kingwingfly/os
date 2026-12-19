use super::cloud_auth::{cloud_api, execute_cloud_ctl_request};
use super::*;
use crate::{Kernel, fail, service_auth_request};
use abi::auth_v2::{self};
use abi::contract::mount_flags;
use abi::{Errno, Error};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::rc::Rc;
use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, SetAttr, Vfs};

impl Kernel {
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
                    if rem.scope.org_id.as_deref().is_some_and(|o| o != want_org) {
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
                    let rem =
                        crate::mint_for_service(&self.state, pid, crate::ServiceMintKind::Volumes)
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
                    (existing_backing, FsType::Cowfs, remote_src, actual_ro)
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
                            let blocked = id == root_id || !guard.direct_children_of(id).is_empty();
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
}

#[wasm_bindgen]
impl Kernel {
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
        serde_json::to_string(&resp).map_err(|e| fail(Error::because(Errno::EIO, e.to_string())))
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
}
