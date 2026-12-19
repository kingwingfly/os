use super::batch_dispatch::unescape_mountinfo;
use super::boot_init::clean_mount_name;
use super::*;
use crate::mounts::Grant;
use crate::{INIT, Kernel};
use abi::Errno;
use abi::contract::{mount_flags, umount_flags};
use serde_json::json;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use vfs::imagefs::{BlobStore, ImageEntry, ImageFs, ImageNodeKind, MemoryBlobStore};
use vfs::{
    Cred, Filesystem, FsId, Handle, MountBacking, MountFlags, MountId, MountNamespace,
    ProviderHealth, ProviderState, StartAnchor, Timespec, Vfs, format_mountinfo, now_or_never,
};

impl Kernel {
    /// Bind-mount optional `CloudMountDriver`'s `/dev/{driver}` (`snd`) onto
    /// `/dev/{driver}` in `system_mnt_ns` and every active session namespace ONLY after Cloud Sign-In.
    pub(crate) async fn mount_remote_cloud_dev(&self, driver: &str) {
        if driver != "snd" {
            return;
        }
        let target = format!("/dev/{driver}");
        let (vfs, cloud_mount, namespaces) = {
            let rt = self.vfs_rt.borrow();
            let mut nss = vec![rt.vfs.system_namespace()];
            for sess in rt.sessions.values() {
                nss.push(Rc::clone(&sess.mnt_ns));
            }
            if let Some(guest) = &rt.guest_page {
                nss.push(Rc::clone(&guest.mnt_ns));
            }
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), nss)
        };
        let entry = match self
            .with_page_scope(false, cloud_mount.lookup_remote_dir_handle(&target))
            .await
        {
            Ok(e) => e,
            Err(_) => return,
        };
        let backing = Rc::new(MountBacking::new(
            Rc::clone(&cloud_mount) as Rc<dyn Filesystem>,
            vfs::FsType::Cloud,
        ));
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        for ns in namespaces {
            let already = ns
                .borrow()
                .mounts()
                .values()
                .any(|m| m.slot.backing.fstype == vfs::FsType::Cloud && m.root_in_fs == target);
            if already {
                continue;
            }
            if let Ok(mount_id) = self
                .with_page_scope(
                    false,
                    vfs.mount_on_namespace(
                        &ns,
                        &root_cred,
                        Rc::clone(&backing),
                        Some((entry.handle.clone(), target.clone())),
                        "cloud",
                        &target,
                        MountFlags {
                            nosuid: true,
                            noexec: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
                        None,
                    ),
                )
                .await
            {
                let mut rt = self.vfs_rt.borrow_mut();
                for sess in rt.sessions.values_mut() {
                    if Rc::ptr_eq(&sess.mnt_ns, &ns) {
                        sess.baseline_mounts.insert(mount_id);
                    }
                }
                if let Some(guest) = &mut rt.guest_page
                    && Rc::ptr_eq(&guest.mnt_ns, &ns)
                {
                    guest.baseline_mounts.insert(mount_id);
                }
            }
        }
    }

    /// Unmount any cloud bind-mount for `/dev/{driver}` from `system_mnt_ns` and all active
    /// session namespaces before detaching the `DevTmpFs` node.
    pub(crate) fn unmount_remote_cloud_dev(&self, driver: &str) {
        if driver != "snd" {
            return;
        }
        let target = format!("/dev/{driver}");
        let namespaces = {
            let rt = self.vfs_rt.borrow();
            let mut nss = vec![rt.vfs.system_namespace()];
            for sess in rt.sessions.values() {
                nss.push(Rc::clone(&sess.mnt_ns));
            }
            if let Some(guest) = &rt.guest_page {
                nss.push(Rc::clone(&guest.mnt_ns));
            }
            nss
        };
        for ns in namespaces {
            let ids: Vec<MountId> = ns
                .borrow()
                .mounts()
                .iter()
                .filter(|(_, m)| {
                    m.slot.backing.fstype == vfs::FsType::Cloud && m.root_in_fs == target
                })
                .map(|(&id, _)| id)
                .collect();
            for id in ids {
                let _ = ns.borrow_mut().detach_subtree(id);
            }
        }
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Check Linux FUSE-style `/etc/fuse.conf` for an uncommented `user_allow_other` directive.
    /// Security invariant: `/etc/fuse.conf` MUST be a regular file owned by `uid 0` and NOT
    /// group- or world-writable (`mode & 0o022 == 0`).
    pub(crate) async fn fuse_user_allow_other_enabled(vfs: &Vfs) -> bool {
        let Ok(st) = vfs
            .statat(INIT, StartAnchor::Root, "/etc/fuse.conf", false)
            .await
        else {
            return false;
        };
        if (st.mode & abi::S_IFMT) != abi::S_IFREG || st.uid != 0 || (st.mode & 0o022) != 0 {
            return false;
        }
        let Ok((file, _)) = vfs
            .open_file(INIT, StartAnchor::Root, "/etc/fuse.conf", abi::O_RDONLY, 0)
            .await
        else {
            return false;
        };
        let mut buf = vec![0u8; 4096];
        let n = file.read_at(&mut buf, 0).await.unwrap_or(0);
        let _ = file.close().await;
        let Ok(text) = std::str::from_utf8(&buf[..n]) else {
            return false;
        };
        text.lines().any(|line| {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            trimmed == "user_allow_other"
        })
    }

    pub(super) async fn attach_shared_mount_on_ns(
        &self,
        vfs: &Vfs,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
        entry: &SharedUserMount,
    ) {
        let spid = self.vfs_rt.borrow_mut().alloc_scoped_pid();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        if vfs
            .spawn_process(
                spid,
                INIT,
                root_cred.clone(),
                Some(Rc::clone(ns)),
                None,
                None,
            )
            .is_err()
        {
            return;
        }
        if entry.target.starts_with("/mnt/local/") {
            let attr = vfs::SetAttr {
                mode: Some(0o755),
                ..Default::default()
            };
            let _ = vfs
                .setattrat(spid, StartAnchor::Root, "/mnt/local", &attr, false)
                .await;
        }
        let _ = vfs
            .mkdirat(spid, StartAnchor::Root, &entry.target, 0o755)
            .await;
        let owner_attr = vfs::SetAttr {
            uid: Some(entry.owner_uid),
            mode: Some(0o755),
            ..Default::default()
        };
        let _ = vfs
            .setattrat(spid, StartAnchor::Root, &entry.target, &owner_attr, false)
            .await;
        if let Ok(mid) = vfs
            .mount_on_namespace(
                ns,
                &root_cred,
                Rc::clone(&entry.backing),
                entry.subroot.clone(),
                &entry.source_str,
                &entry.target,
                entry.mflags,
                entry.locked,
                Some(entry.owner_uid),
            )
            .await
            && let Some(me) = ns.borrow().entry(mid)
        {
            me.slot.set_allow_other(true);
        }
        let _ = vfs.exit_process(spid).await;
    }

    pub(crate) async fn ensure_shared_allow_other_mounts_on(
        &self,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
    ) {
        let (vfs, entries) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                rt.shared_user_mounts.values().cloned().collect::<Vec<_>>(),
            )
        };
        for entry in entries {
            self.attach_shared_mount_on_ns(&vfs, ns, &entry).await;
        }
    }

    pub(crate) async fn remove_shared_user_mount(
        &self,
        target: &str,
        skip_ns: Option<&Rc<RefCell<vfs::MountNamespace>>>,
    ) {
        let (vfs, namespaces) = {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.shared_user_mounts.remove(target).is_none() {
                return;
            }
            let vfs = rt.vfs.clone();
            let mut nss = vec![vfs.system_namespace()];
            for sess in rt.sessions.values() {
                nss.push(Rc::clone(&sess.mnt_ns));
            }
            (vfs, nss)
        };
        let root_cred = Cred::root();
        for ns in namespaces {
            if skip_ns.is_some_and(|s| Rc::ptr_eq(s, &ns)) {
                continue;
            }
            let _ = vfs.unmount_on_namespace(&ns, &root_cred, target).await;
        }
    }

    /// Attach a user mount (`opfs`, `hostfs`, `snapshot`, `helperfs`, `sharefs`, or `image`)
    /// inside `session_id`'s private `MountNamespace` with `owner_uid = Some(session.uid)` and
    /// locked `MS_NOSUID | MS_NODEV`.
    pub async fn mount_user(
        &self,
        session_id: String,
        spec_json: String,
        host_obj: JsValue,
    ) -> Result<JsValue, JsValue> {
        let spec: MountUserSpec = serde_json::from_str(&spec_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let clean_name = if let Some(target) = spec.target.as_deref().filter(|t| !t.is_empty()) {
            target.rsplit('/').next().unwrap_or_default().to_owned()
        } else {
            clean_mount_name(&spec.name).map_err(map_errno)?
        };

        let normalized_kind = match spec.kind.as_str() {
            "browser-storage" | "opfs" => "opfs",
            "directory" | "hostfs" => "hostfs",
            "snapshot" => "snapshot",
            "native-directory" | "helperfs" => "helperfs",
            "shared" | "sharefs" => "sharefs",
            "private-extension" | "image" => "image",
            _ => return Err(vfs_js_err(Errno::ENODEV, "unsupported user mount kind")),
        };

        let default_base = match normalized_kind {
            "sharefs" => "/mnt/shared",
            "image" => "/opt/private",
            _ => "/mnt/local",
        };
        let target_path = match &spec.target {
            Some(t) if !t.is_empty() => {
                let relative = t
                    .strip_prefix('/')
                    .ok_or_else(|| map_errno(Errno::EINVAL))?;
                if relative.is_empty() {
                    return Err(map_errno(Errno::EPERM));
                }
                for component in relative.split('/') {
                    abi::fs::check_component(component).map_err(map_errno)?;
                }
                t.clone()
            }
            _ => format!("{default_base}/{clean_name}"),
        };

        struct PendingMountGuard<'a> {
            rt: &'a RefCell<VfsRuntime>,
            sid: String,
            target: String,
            ns: Rc<RefCell<MountNamespace>>,
        }
        impl Drop for PendingMountGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut rt) = self.rt.try_borrow_mut()
                    && let Some(sess) = rt.sessions.get_mut(&self.sid)
                    && Rc::ptr_eq(&sess.mnt_ns, &self.ns)
                {
                    sess.pending_mounts.remove(&self.target);
                }
            }
        }

        let (vfs, sess_ns, uid, gid, sess_cred, tmp_seq) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let seq = rt.alloc_tmp_id();
            let vfs = rt.vfs.clone();
            let sess = rt
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
            if sess.user_mounts.len() + sess.pending_mounts.len() >= MAX_USER_MOUNTS {
                return Err(vfs_js_err(
                    Errno::ENOSPC,
                    "maximum of 16 user mounts reached",
                ));
            }
            if sess.user_mounts.contains_key(&target_path)
                || sess.pending_mounts.contains(&target_path)
            {
                return Err(vfs_js_err(Errno::EBUSY, "mount point is already in use"));
            }
            sess.pending_mounts.insert(target_path.clone());
            (
                vfs,
                Rc::clone(&sess.mnt_ns),
                sess.uid,
                sess.gid,
                sess.cred(0o022),
                seq,
            )
        };
        let _pending_guard = PendingMountGuard {
            rt: &self.vfs_rt,
            sid: session_id.clone(),
            target: target_path.clone(),
            ns: sess_ns.clone(),
        };

        let grant = Grant {
            kind: match normalized_kind {
                "opfs" => "browser-storage".to_string(),
                "hostfs" => "directory".to_string(),
                "snapshot" => "snapshot".to_string(),
                "helperfs" => "native-directory".to_string(),
                "sharefs" => "shared".to_string(),
                _ => "private-extension".to_string(),
            },
            name: clean_name.clone(),
            read_only: !spec.writable || matches!(normalized_kind, "snapshot" | "image"),
            execute: spec.execute.unwrap_or(normalized_kind == "image"),
            owner: sess_cred.identity.clone(),
        };
        let grant_json =
            serde_json::to_string(&grant).map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;

        type PreparedMount = (
            Rc<MountBacking>,
            Option<(Handle, String)>,
            String,
            bool,
            bool,
            bool,
            Rc<ProviderState>,
        );
        let (
            backing,
            subroot,
            source_str,
            read_only,
            execute,
            nosymfollow,
            provider,

        ): PreparedMount = match normalized_kind {
            "opfs" => {
                let lm = crate::hostfs::mount_opfs(host_obj, &grant_json).await?;
                let ro = lm.grant_info().read_only;
                let ex = lm.grant_info().execute;
                let b = lm.mount_backing(vfs::FsType::Opfs);
                let p = lm.provider_state();
                (b, None, format!("opfs:{clean_name}"), ro, ex, false, p)
            }
            "hostfs" => {
                let lm = crate::hostfs::mount_directory(host_obj, &grant_json).await?;
                let ro = lm.grant_info().read_only;
                let ex = lm.grant_info().execute;
                let b = lm.mount_backing(vfs::FsType::HostFs);
                let p = lm.provider_state();
                (
                    b,
                    None,
                    format!("hostfs:{clean_name}"),
                    ro,
                    ex,
                    false,
                    p,
                )
            }
            "snapshot" => {
                let lm = crate::hostfs::mount_snapshot(host_obj, &grant_json).await?;
                let ex = lm.grant_info().execute;
                let b = lm.mount_backing(vfs::FsType::HostFs);
                let p = lm.provider_state();
                (
                    b,
                    None,
                    format!("snapshot:{clean_name}"),
                    true,
                    ex,
                    false,
                    p,
                )
            }
            "helperfs" => {
                let lm = crate::helper::connect_helper_mount(host_obj, &grant_json).await?;
                let ro = lm.grant_info().read_only;
                let ex = lm.grant_info().execute;
                let b = lm.mount_backing(vfs::FsType::HelperFs);
                let p = lm.provider_state();
                (
                    b,
                    None,
                    format!("helperfs:{clean_name}"),
                    ro,
                    ex,
                    true,
                    p,
                )
            }
            "sharefs" => {
                let (backing, root, mode) = self.share_backing(host_obj).await?;
                let provider = backing.provider.clone();
                let (ro, ex) = (backing.ceiling_rdonly, !backing.ceiling_noexec);
                (backing, Some((root, "/".into())), format!("sharefs:{mode}:{clean_name}"), ro, ex, false, provider)
            }
            "image" => {
                let (b, label, p) = self
                    .build_private_extension_backing(
                        &vfs,
                        &sess_ns,
                        &sess_cred,
                        uid,
                        gid,
                        tmp_seq,
                        &target_path,
                        &spec,
                        &host_obj,
                    )
                    .await?;
                (
                    b,
                    None,
                    format!("image:{label}"),
                    true,
                    grant.execute,
                    false,
                    p,
                )
            }
            _ => unreachable!(),
        };

        // Re-check session existence & target slot after async provider setup (`MountBacking`
        // handles teardown automatically on drop if aborted).
        let scoped_pid = {
            let mut rt = self.vfs_rt.borrow_mut();
            let spid = rt.alloc_scoped_pid();
            let sess = rt
                .sessions
                .get(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "login session ended during mount"))?;
            if sess.user_mounts.len() >= MAX_USER_MOUNTS {
                return Err(vfs_js_err(
                    Errno::ENOSPC,
                    "maximum of 16 user mounts reached",
                ));
            }
            if sess.user_mounts.contains_key(&target_path) {
                return Err(vfs_js_err(Errno::EBUSY, "mount point is already in use"));
            }
            spid
        };

        // Ensure target directory `/mnt/local/<name>` / `/mnt/shared/<name>` / `/opt/private/<name>`
        // exists in `sess_ns` and is an actual directory (never follow a pre-existing symlink).
        vfs.spawn_process(
            scoped_pid,
            INIT,
            sess_cred.clone(),
            Some(Rc::clone(&sess_ns)),
            None,
            None,
        )
        .map_err(map_errno)?;
        let mkdir_res = if target_path == format!("{default_base}/{clean_name}") {
            vfs.mkdirat(scoped_pid, StartAnchor::Root, &target_path, 0o700)
                .await
        } else {
            // Only create conventional mountpoints. Explicit targets must already exist.
            Err(Errno::EEXIST)
        };
        let created_dir = mkdir_res.as_ref().ok().map(|e| e.handle.node);
        if let Err(err) = mkdir_res {
            if err != Errno::EEXIST {
                let _ = vfs.exit_process(scoped_pid).await;
                return Err(map_errno(err));
            }
            let st_res = vfs
                .statat(scoped_pid, StartAnchor::Root, &target_path, false)
                .await;
            match st_res {
                Ok(st) if (st.mode & abi::S_IFMT) == abi::S_IFDIR => {}
                Ok(_) => {
                    let _ = vfs.exit_process(scoped_pid).await;
                    return Err(map_errno(Errno::ENOTDIR));
                }
                Err(se) => {
                    let _ = vfs.exit_process(scoped_pid).await;
                    return Err(map_errno(se));
                }
            }
        }

        let is_snapshot = normalized_kind == "snapshot";
        let mflags = MountFlags {
            rdonly: (read_only && !is_snapshot) || spec.flags & mount_flags::MS_RDONLY != 0,
            nosuid: true,
            nodev: true,
            noexec: !execute,
            nosymfollow: nosymfollow || spec.flags & mount_flags::MS_NOSYMFOLLOW != 0,
            ..MountFlags::from_accepted(spec.flags)
        };
        let mut locked = mount_flags::MS_NOSUID | mount_flags::MS_NODEV;
        if mflags.rdonly {
            locked |= mount_flags::MS_RDONLY;
        }
        if !execute {
            locked |= mount_flags::MS_NOEXEC;
        }
        if mflags.nosymfollow {
            locked |= mount_flags::MS_NOSYMFOLLOW;
        }

        let fs_id = backing.fs.id().clone();
        if spec.allow_other && uid != 0 && !Self::fuse_user_allow_other_enabled(&vfs).await {
            if created_dir.is_some() {
                let _ = vfs
                    .unlinkat(scoped_pid, StartAnchor::Root, &target_path, true)
                    .await;
            }
            let _ = vfs.exit_process(scoped_pid).await;
            return Err(vfs_js_err(
                Errno::EPERM,
                "allow_other requires 'user_allow_other' in /etc/fuse.conf (root-owned, mode <= 0644)",
            ));
        }
        let shared_mount_entry = if spec.allow_other {
            Some(SharedUserMount {
                target: target_path.clone(),
                backing: Rc::clone(&backing),
                subroot: subroot.clone(),
                source_str: source_str.clone(),
                mflags,
                locked,
                owner_uid: uid,
            })
        } else {
            None
        };
        let mount_id = match vfs
            .mount_on_namespace(
                &sess_ns,
                &sess_cred,
                backing,
                subroot,
                &source_str,
                &target_path,
                mflags,
                locked,
                Some(uid),
            )
            .await
        {
            Ok(id) => {
                if spec.allow_other {
                    if let Some(me) = sess_ns.borrow().entry(id) {
                        me.slot.set_allow_other(true);
                    }
                    if target_path.starts_with("/mnt/local/") {
                        let attr = vfs::SetAttr {
                            mode: Some(0o755),
                            ..Default::default()
                        };
                        let _ = vfs
                            .setattrat(scoped_pid, StartAnchor::Root, "/mnt/local", &attr, false)
                            .await;
                    }
                }
                let _ = vfs.exit_process(scoped_pid).await;
                id
            }
            Err(err) => {
                if created_dir.is_some() {
                    let _ = vfs
                        .unlinkat(scoped_pid, StartAnchor::Root, &target_path, true)
                        .await;
                }
                let _ = vfs.exit_process(scoped_pid).await;
                return Err(map_errno(err));
            }
        };

        let (generation, summary) = {
            let mut rt = self.vfs_rt.borrow_mut();
            if !rt.sessions.get(&session_id).is_some_and(|s| {
                Rc::ptr_eq(&s.mnt_ns, &sess_ns) && s.pending_mounts.contains(&target_path)
            }) || !sess_ns.borrow().contains_mount(mount_id)
            {
                let _ = sess_ns.borrow_mut().detach_subtree(mount_id);
                return Err(map_errno(Errno::ESTALE));
            }
            rt.cloud_exec_by_fs.insert(fs_id.clone(), spec.cloud);
            let sess = rt
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "login session ended"))?;
            sess.generation = sess.generation.wrapping_add(1);
            let gen_num = sess.generation;
            let kind_out = grant.kind.clone();
            sess.user_mounts.insert(
                target_path.clone(),
                AttachedUserMount {
                    mount_id,
                    created_dir,
                    kind: kind_out.clone(),
                    name: clean_name.clone(),
                    cloud: spec.cloud,
                    provider,
                },
            );
            if let Some(shared) = shared_mount_entry.as_ref() {
                rt.shared_user_mounts
                    .insert(target_path.clone(), shared.clone());
            }
            (
                gen_num,
                json!({
                    "mountId": mount_id.0,
                    "path": target_path,
                    "target": target_path,
                    "name": clean_name,
                    "kind": kind_out,
                    "fstype": normalized_kind,
                    "readOnly": read_only,
                    "execute": execute,
                    "cloud": spec.cloud,
                    "allowOther": spec.allow_other,
                    "dev": fs_id.dev(),
                    "fsId": fs_id.0,
                }),
            )
        };
        if let Some(shared) = shared_mount_entry {
            let other_nss: Vec<Rc<RefCell<vfs::MountNamespace>>> = {
                let rt = self.vfs_rt.borrow();
                let mut list = vec![vfs.system_namespace()];
                for (sid, s) in &rt.sessions {
                    if sid != &session_id {
                        list.push(Rc::clone(&s.mnt_ns));
                    }
                }
                list
            };
            for ns in other_nss {
                self.attach_shared_mount_on_ns(&vfs, &ns, &shared).await;
            }
        }
        emit_mounts_changed(&session_id, generation);
        json_to_js(&summary)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn build_private_extension_backing(
        &self,
        vfs: &Vfs,
        sess_ns: &Rc<RefCell<MountNamespace>>,
        sess_cred: &Cred,
        uid: u32,
        gid: u32,
        seq: u64,
        target_path: &str,
        spec: &MountUserSpec,
        host_obj: &JsValue,
    ) -> Result<(Rc<MountBacking>, String, Rc<ProviderState>), JsValue> {
        let mut sources = spec.sources.clone();
        if let Some(single) = &spec.source
            && !single.is_empty()
            && sources.is_empty()
        {
            sources.push(single.clone());
        }

        let manifest_texts: Vec<String>;
        let mut blob_store = MemoryBlobStore::new();
        let mut total_bytes: u64 = 0;

        if !spec.manifests.is_empty() {
            if spec.manifests.len() > 16 {
                return Err(vfs_js_err(
                    Errno::EINVAL,
                    "select 1 to 16 private extensions",
                ));
            }
            manifest_texts = spec.manifests.clone();
            if host_obj.is_object()
                && !host_obj.is_null()
                && let Ok(blobs_obj) = js_sys::Reflect::get(host_obj, &"blobs".into())
                && blobs_obj.is_object()
                && !blobs_obj.is_null()
            {
                let keys = js_sys::Object::keys(&js_sys::Object::from(blobs_obj.clone()));
                for i in 0..keys.length() {
                    if let Some(sha) = keys.get(i).as_string()
                        && let Ok(val) = js_sys::Reflect::get(&blobs_obj, &JsValue::from_str(&sha))
                    {
                        let bytes = js_sys::Uint8Array::new(&val).to_vec();
                        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                        if total_bytes > PRIVATE_EXT_MAX_BYTES {
                            return Err(vfs_js_err(
                                Errno::EFBIG,
                                "private package exceeds 128 MiB",
                            ));
                        }
                        if image::digest(&bytes) != sha {
                            return Err(vfs_js_err(
                                Errno::EIO,
                                "private package content digest mismatch",
                            ));
                        }
                        blob_store.insert(sha, bytes);
                    }
                }
            }
        } else {
            if sources.is_empty() || sources.len() > 16 {
                return Err(vfs_js_err(
                    Errno::EINVAL,
                    "select 1 to 16 private extension directories",
                ));
            }
            let scoped_pid = self.vfs_rt.borrow_mut().alloc_scoped_pid();
            vfs.spawn_process(
                scoped_pid,
                INIT,
                sess_cred.clone(),
                Some(Rc::clone(sess_ns)),
                None,
                None,
            )
            .map_err(map_errno)?;

            let loaded = async {
                let mut pins = Vec::new();
                for path in &sources {
                    let (mut dir, rest) = {
                        let rt = self.vfs_rt.borrow();
                        let sess = rt
                            .sessions
                            .values()
                            .find(|s| Rc::ptr_eq(&s.mnt_ns, sess_ns))
                            .ok_or(Errno::ESTALE)?;
                        let (prefix, source) = sess
                            .user_mounts
                            .iter()
                            .filter(|(prefix, _)| {
                                path == *prefix
                                    || path
                                        .strip_prefix(prefix.as_str())
                                        .is_some_and(|p| p.starts_with('/'))
                            })
                            .max_by_key(|(prefix, _)| prefix.len())
                            .ok_or(Errno::ENOENT)?;
                        let ns = sess_ns.borrow();
                        let row = ns.entry(source.mount_id).ok_or(Errno::ESTALE)?;
                        if row.slot.owner_uid != Some(uid) {
                            return Err(Errno::EACCES);
                        }
                        if spec.execute.unwrap_or(true)
                            && row.slot.pin().effective_noexec()
                            && source.kind != "snapshot"
                        {
                            return Err(Errno::EACCES);
                        }
                        (
                            vfs::PathAnchor {
                                pin: row.slot.pin(),
                                handle: row.root.clone(),
                                open: row.root_open.clone(),
                            },
                            &path[prefix.len()..],
                        )
                    };
                    if let Some(rest) = rest.strip_prefix('/') {
                        for name in rest.split('/') {
                            dir = crate::mountd_bridge::package_dir(vfs, scoped_pid, &dir, name)
                                .await?;
                        }
                    }
                    pins.push(dir);
                }
                let backing = crate::mountd_bridge::private_image(
                    vfs,
                    scoped_pid,
                    &pins,
                    target_path,
                    spec.execute.unwrap_or(true),
                )
                .await?;
                if pins
                    .iter()
                    .any(|p| !sess_ns.borrow().contains_mount(p.pin.id()))
                {
                    return Err(Errno::ESTALE);
                }
                Ok((
                    backing.clone(),
                    sources.join(", "),
                    backing.provider.clone(),
                ))
            }
            .await;
            let _ = vfs.exit_process(scoped_pid).await;
            return loaded.map_err(map_errno);
        }

        let images: Vec<image::Image> = manifest_texts
            .iter()
            .map(|t| image::Image::parse(t.as_bytes()))
            .collect::<image::Result<Vec<_>>>()
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let composition = image::Composition::private(&images)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;

        // Verify all referenced blobs are present when loaded via `spec.manifests`.
        for entry in composition.entries.values() {
            if let image::Node::File { sha384, size, .. } = &entry.node {
                let mut probe = [0u8; 1];
                if *size > 0
                    && now_or_never(blob_store.read_at(sha384, 0, &mut probe)) != Some(Ok(1))
                {
                    return Err(vfs_js_err(Errno::EIO, "missing private package blob"));
                }
            }
        }

        let label = images
            .iter()
            .map(|img| img.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let img_entries: Vec<ImageEntry> = composition
            .entries
            .into_values()
            .map(|e| ImageEntry {
                path: e.path,
                uid,
                gid,
                mode: e.mode & 0o0777,
                node: match e.node {
                    image::Node::Directory => ImageNodeKind::Directory,
                    image::Node::File {
                        sha384,
                        size,
                        chunk_size,
                        chunks,
                    } => ImageNodeKind::File {
                        blob_id: sha384,
                        size,
                        chunk_size: Some(chunk_size),
                        chunks,
                    },
                    image::Node::Symlink { target } => {
                        let rebased = if target.starts_with('/') {
                            let rel = target.trim_start_matches('/');
                            if rel.is_empty() {
                                target_path.to_string()
                            } else {
                                format!("{target_path}/{rel}")
                            }
                        } else {
                            target
                        };
                        ImageNodeKind::Symlink { target: rebased }
                    }
                },
            })
            .collect();
        let fs_id = FsId(format!("image:priv:{seq}"));
        let mounted_at = Timespec::from(js_now_timespec());
        let img_fs =
            ImageFs::new(fs_id, false, mounted_at, img_entries, blob_store).map_err(map_errno)?;
        let provider = ProviderState::new();
        let backing = Rc::new(
            MountBacking::new(Rc::new(img_fs), vfs::FsType::Image)
                .with_provider(Rc::clone(&provider))
                .with_ceilings(true, !spec.execute.unwrap_or(true)),
        );
        Ok((backing, label, provider))
    }

    /// Unmount or lazily detach (`MNT_DETACH`) a mount inside `session_id`'s `MountNamespace`.
    pub async fn unmount_user(
        &self,
        session_id: String,
        target: String,
        flags: u32,
    ) -> Result<(), JsValue> {
        let clean = umount_flags::accepted(flags).map_err(map_errno)?;
        let (vfs, sess_ns, sess_cred, scoped_pid, expected) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let spid = rt.alloc_scoped_pid();
            let vfs = rt.vfs.clone();
            let sess = rt
                .sessions
                .get(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
            let expected = sess.user_mounts.get(&target).map(|m| m.mount_id);
            if (target.starts_with("/mnt/") || target.starts_with("/opt/private/"))
                && expected.is_none_or(|id| !sess.mnt_ns.borrow().contains_mount(id))
            {
                return Ok(());
            }
            (
                vfs,
                Rc::clone(&sess.mnt_ns),
                sess.cred(0o022),
                spid,
                expected,
            )
        };

        // Identify the topmost mount at `target` in `sess_ns`.
        let before_ids = Self::collect_mount_ids(&sess_ns);
        vfs.spawn_process(
            scoped_pid,
            INIT,
            sess_cred,
            Some(Rc::clone(&sess_ns)),
            None,
            None,
        )
        .map_err(map_errno)?;
        let umount_res = vfs
            .umount2_expected(scoped_pid, &target, clean, expected)
            .await;
        let _ = vfs.exit_process(scoped_pid).await;
        if let Err(e) = umount_res
            && expected.is_none_or(|id| sess_ns.borrow().contains_mount(id))
        {
            return Err(map_errno(e));
        }
        self.evict_detached_mount_ids(&sess_ns, before_ids);

        let (generation, cleanup_dir, removed_mid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let spid2 = rt.alloc_scoped_pid();
            let sess = rt
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
            if !Rc::ptr_eq(&sess_ns, &sess.mnt_ns)
                || sess.user_mounts.get(&target).map(|um| um.mount_id) != expected
            {
                return Ok(());
            }
            if let Some(um) = sess.user_mounts.remove(&target) {
                let scred2 = sess.cred(0o022);
                let sns2 = Rc::clone(&sess.mnt_ns);
                sess.generation = sess.generation.wrapping_add(1);
                (
                    sess.generation,
                    um.created_dir.map(|node| (spid2, scred2, sns2, node)),
                    Some(um.mount_id),
                )
            } else {
                sess.generation = sess.generation.wrapping_add(1);
                (sess.generation, None, None)
            }
        };
        if let Some(mid) = removed_mid {
            self.vfs_rt.borrow_mut().evict_mount_execs(mid);
        }
        if let Some((spid2, scred2, sns2, node)) = cleanup_dir
            && vfs
                .spawn_process(spid2, INIT, scred2, Some(sns2), None, None)
                .is_ok()
        {
            if vfs
                .statat(spid2, StartAnchor::Root, &target, false)
                .await
                .is_ok_and(|s| s.ino == node.ino)
            {
                let _ = vfs.unlinkat(spid2, StartAnchor::Root, &target, true).await;
            }
            let _ = vfs.exit_process(spid2).await;
        }
        self.remove_shared_user_mount(&target, Some(&sess_ns)).await;
        drain_releases(&vfs);
        emit_mounts_changed(&session_id, generation);
        Ok(())
    }

    /// Transition a user mount's `ProviderState` to `Revoked` (`EACCES` on all new & open-fd ops,
    /// while remaining visible in `mountinfo` until `umount2`, contract §4 Ending 3).
    pub fn revoke_mount_provider(&self, session_id: String, target: String) -> Result<(), JsValue> {
        let generation = {
            let mut rt = self.vfs_rt.borrow_mut();
            let sess = rt
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
            let um = sess
                .user_mounts
                .get(&target)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no such user mount"))?;
            um.provider.revoke();
            sess.generation = sess.generation.wrapping_add(1);
            sess.generation
        };
        emit_mounts_changed(&session_id, generation);
        Ok(())
    }

    /// Transition a user mount's `ProviderState` to `Lost` (`ENOTCONN` on ops, `EIO` + uncertain
    /// writes on in-flight mutations, while remaining in `mountinfo` until `umount2`, Ending 4).
    pub fn lose_mount_provider(&self, session_id: String, target: String) -> Result<(), JsValue> {
        let generation = {
            let mut rt = self.vfs_rt.borrow_mut();
            let sess = rt
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
            let um = sess
                .user_mounts
                .get(&target)
                .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no such user mount"))?;
            um.provider.lose();
            sess.generation = sess.generation.wrapping_add(1);
            sess.generation
        };
        emit_mounts_changed(&session_id, generation);
        Ok(())
    }

    /// Return structured mount table entries (both system/CLI mounts and user mounts) for
    /// `session_id` (or `system_mnt_ns` when `session_id` is empty).
    pub async fn list_mounts(&self, session_id: String) -> Result<JsValue, JsValue> {
        #[derive(Clone)]
        struct UserMountMeta {
            mount_id: MountId,
            kind: String,
            name: String,
            cloud: bool,
        }
        let (ns, cred, user_meta, baseline_mounts, generation) = {
            let rt = self.vfs_rt.borrow();
            if session_id.is_empty() {
                let sys_ns = rt.vfs.system_namespace();
                let base = sys_ns
                    .borrow()
                    .mounts()
                    .keys()
                    .copied()
                    .collect::<BTreeSet<_>>();
                (sys_ns, Cred::root(), Vec::new(), base, 0)
            } else {
                let sess = rt
                    .sessions
                    .get(&session_id)
                    .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no active login session"))?;
                let meta = sess
                    .user_mounts
                    .values()
                    .map(|u| UserMountMeta {
                        mount_id: u.mount_id,
                        kind: u.kind.clone(),
                        name: u.name.clone(),
                        cloud: u.cloud,
                    })
                    .collect::<Vec<_>>();
                (
                    Rc::clone(&sess.mnt_ns),
                    sess.cred(0o022),
                    meta,
                    sess.baseline_mounts.clone(),
                    sess.generation,
                )
            }
        };

        let root_anchor = ns.borrow().root_anchor();
        let mountinfo_text = format_mountinfo(&cred, &ns, &root_anchor, true).await;
        let ns_borrow = ns.borrow();
        let mut mounts_json = Vec::new();

        for line in mountinfo_text.lines() {
            // Format: "<id> <parent> <maj:min> <root> <target> <opts> - <fstype> <source> <super_opts>"
            let Some((lhs, rhs)) = line.split_once(" - ") else {
                continue;
            };
            let lparts: Vec<&str> = lhs.split_whitespace().collect();
            let rparts: Vec<&str> = rhs.split_whitespace().collect();
            if lparts.len() < 6 || rparts.len() < 2 {
                continue;
            }
            let Ok(mid) = lparts[0].parse::<u64>() else {
                continue;
            };
            let parent_id = lparts[1].parse::<u64>().unwrap_or(0);
            let target = unescape_mountinfo(lparts[4]);
            let fstype = rparts[0];
            let source = unescape_mountinfo(rparts[1]);
            let entry = ns_borrow.entry(MountId(mid));
            let flags = entry.map(|e| e.slot.effective_flags()).unwrap_or_default();
            let owner_uid = entry.and_then(|e| e.slot.owner_uid);
            let health = entry
                .map(|e| match e.slot.backing.provider.health() {
                    ProviderHealth::Connected => "connected",
                    ProviderHealth::Revoked => "revoked",
                    ProviderHealth::Expired => "expired",
                    ProviderHealth::Lost => "lost",
                })
                .unwrap_or("connected");
            let uncertain = entry
                .map(|e| e.slot.backing.provider.uncertain_writes())
                .unwrap_or(0);
            let um = user_meta.iter().find(|u| u.mount_id == MountId(mid));
            mounts_json.push(json!({
                "mountId": mid,
                "parentId": parent_id,
                "path": target,
                "target": target,
                "fstype": fstype,
                "source": source,
                "readOnly": flags.rdonly,
                "nosuid": flags.nosuid,
                "nodev": flags.nodev,
                "noexec": flags.noexec,
                "ownerUid": owner_uid,
                "baseline": baseline_mounts.contains(&MountId(mid))
                    || (um.is_none()
                        && matches!(target.as_str(), "/dev/snd" | "/mnt/cloud")),
                "userMount": um.is_some() || owner_uid.is_some(),
                "kind": um.map(|u| u.kind.as_str()).unwrap_or(fstype),
                "name": um.map(|u| u.name.as_str()).unwrap_or(""),
                "execute": !flags.noexec,
                "cloud": um.map(|u| u.cloud).unwrap_or(owner_uid.is_none()),
                "health": health,
                "uncertainWrites": uncertain,
            }));
        }

        json_to_js(&json!({
            "nsId": ns_borrow.id().0,
            "generation": generation,
            "mountinfo": mountinfo_text,
            "mounts": mounts_json,
        }))
    }
}
