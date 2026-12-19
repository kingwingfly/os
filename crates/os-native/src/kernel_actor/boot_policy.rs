use super::amutable_layout::AMUTABLE_DEFAULT_SUDOERS;
use super::amutable_layout::AMUTABLE_ROOT_ONLY_GROUP;
use super::amutable_layout::AMUTABLE_ROOT_ONLY_PASSWD;
use super::amutable_layout::AMUTABLE_ROOT_ONLY_SHADOW;
use super::*;
use crate::accounts::VfsAccountFs;
use crate::kernel_rpc::WakeBus;
use crate::release::LocalFileBlobStore;
use crate::signals::{NativeCgroupRuntime, SignalControl};
use abi::{Errno, Error};
use os_image::{Image, Node};
use os_kernel::cgroup_accounting::{CgroupEffectBatch, IoDirection};
use os_kernel::proc_table::LocalProcessTable;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use vfs::cgroupfs::{
    CgroupBridge, CgroupCpuStat, CgroupDirInfo, CgroupIoDeviceStat, CgroupMemoryEvents,
    CgroupPidsEvents,
};
use vfs::memfs::MemFs;
use vfs::{Cred, Filesystem, OpenOptions, SetAttr, VfsIoHook, WriteAt};

impl KernelActor {
    /// Return a clone of this actor's immutable Stage 1 [`abi::boot::LockedBootPolicy`] once locked.
    pub fn locked_boot_policy(&self) -> Option<abi::boot::LockedBootPolicy> {
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| map.borrow().get(&self.instance_id).cloned())
    }

    /// Write-once lock of this actor's [`abi::boot::LockedBootPolicy`]; rejects any second lock
    /// attempt with `Errno::EPERM`.
    pub fn lock_boot_policy(&self, policy: abi::boot::LockedBootPolicy) -> Result<(), abi::Error> {
        policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            let mut m = map.borrow_mut();
            if m.contains_key(&self.instance_id) {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "boot policy is already locked",
                ));
            }
            m.insert(self.instance_id.clone(), policy);
            Ok(())
        })
    }

    /// Guarded `/proc/cmdline` setter: rejects any post-lock mutation with `Errno::EPERM`.
    pub fn try_set_cmdline(&self, cmdline: impl Into<String>) -> Result<(), abi::Error> {
        if self.locked_boot_policy().is_some() {
            return Err(abi::Error::because(
                Errno::EPERM,
                "cannot mutate /proc/cmdline after boot policy lock",
            ));
        }
        self.vfs.set_cmdline(cmdline);
        Ok(())
    }

    /// Clear the write-once boot policy lock strictly on reboot / rollback.
    pub fn reset_boot_policy_for_reboot(&self) {
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            map.borrow_mut().remove(&self.instance_id);
        });
    }

    /// Replace the active [`abi::boot::LockedBootPolicy`] strictly during a Stage 2 PID 1
    /// `systemd-soft-reboot` cutover, enforcing exact kernel (`uki_sha384`) and initrd
    /// (`initrd_sha384`) digest equality (`Errno::EXDEV` on mismatch).
    pub fn replace_boot_policy_for_soft_reboot(
        &self,
        new_policy: abi::boot::LockedBootPolicy,
    ) -> Result<(), abi::Error> {
        new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            let mut m = map.borrow_mut();
            if let Some(prev) = m.get(&self.instance_id) {
                prev.check_soft_reboot_kernel_compat(
                    new_policy.uki_sha384(),
                    new_policy.initrd_sha384(),
                )
                .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
            }
            m.insert(self.instance_id.clone(), new_policy);
            Ok(())
        })
    }
}

pub(super) fn canonical_gui_service_path(path: &str) -> Option<(&'static str, &'static str)> {
    let stripped = path.strip_suffix(".wasm").unwrap_or(path);
    let tail = stripped
        .strip_prefix("/usr/bin/")
        .or_else(|| stripped.strip_prefix("/bin/"))?;
    match tail {
        "compositor" => Some(("/usr/bin/compositor", "compositor")),
        "desktop-shell" => Some(("/usr/bin/desktop-shell", "desktop-shell")),
        "greeter" => Some(("/usr/bin/greeter", "greeter")),
        "gui-sample-doc" => Some(("/usr/bin/gui-sample-doc", "gui-sample-doc")),
        "gui-sample-pixel" => Some(("/usr/bin/gui-sample-pixel", "gui-sample-pixel")),
        "terminal" => Some(("/usr/bin/terminal", "terminal")),
        "files" => Some(("/usr/bin/files", "files")),
        "mounts" => Some(("/usr/bin/mounts", "mounts")),
        "settings" => Some(("/usr/bin/settings", "settings")),
        "editor" => Some(("/usr/bin/editor", "editor")),
        "preview" => Some(("/usr/bin/preview", "preview")),
        "present-app" => Some(("/usr/bin/present-app", "present-app")),
        "sysmon" => Some(("/usr/bin/sysmon", "sysmon")),
        _ => None,
    }
}

pub(super) fn extract_trusted_gui_digests(base: &os_image::Image) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for entry in &base.entries {
        if let Some((canonical, _)) = canonical_gui_service_path(&entry.path)
            && let Node::File { sha384, .. } = &entry.node
        {
            out.insert(canonical.to_string(), sha384.clone());
        }
    }
    out
}

pub(super) fn verified_gui_service(
    resolved_path: &str,
    raw_sha384: &str,
    trusted: &HashMap<String, String>,
) -> Option<&'static str> {
    let (canonical, name) = canonical_gui_service_path(resolved_path)?;
    (trusted.get(canonical).map(String::as_str) == Some(raw_sha384)).then_some(name)
}

pub(super) fn builtin_app_id_for_gui_service(service: &str) -> Option<&'static str> {
    match service {
        "terminal" => Some("terminal"),
        "files" => Some("files"),
        "mounts" => Some("mounts"),
        "settings" => Some("settings"),
        "editor" => Some("editor"),
        "preview" => Some("preview"),
        "present-app" => Some("present"),
        "sysmon" => Some("sysmon"),
        _ => None,
    }
}

pub(super) fn compute_native_peer_grants(
    live: bool,
    unit_image: Option<&str>,
    builtin_app: Option<&str>,
    peer_uid: u32,
) -> os_gui_proto::PeerGrants {
    use os_gui_proto::{PeerGrants, SurfaceRole};
    if !live {
        return PeerGrants::default();
    }
    if unit_image == Some("desktop-shell") {
        return PeerGrants {
            roles: vec![
                SurfaceRole::Panel,
                SurfaceRole::Background,
                SurfaceRole::Launcher,
            ],
            allow_host_kind: true,
            builtin_app: None,
        };
    }
    if unit_image == Some("greeter") && peer_uid == 0 {
        return PeerGrants {
            roles: vec![SurfaceRole::Lock, SurfaceRole::Greeter],
            allow_host_kind: true,
            builtin_app: None,
        };
    }
    if let Some(app_id) = builtin_app {
        return PeerGrants {
            roles: Vec::new(),
            allow_host_kind: false,
            builtin_app: Some(app_id.to_string()),
        };
    }
    PeerGrants::default()
}

pub(super) fn merge_root_spec(
    requested: NativeRootSpec,
    stored: NativeRootSpec,
    writer_override: Option<NativeWriterMode>,
) -> NativeRootSpec {
    match (requested, stored) {
        (
            NativeRootSpec::CowFs {
                volume_uuid,
                writer_mode,
            },
            NativeRootSpec::CowFs {
                volume_uuid: old_volume,
                writer_mode: old_mode,
            },
        ) => NativeRootSpec::CowFs {
            volume_uuid: volume_uuid.or(old_volume),
            writer_mode: writer_override.unwrap_or(if writer_mode != NativeWriterMode::default() {
                writer_mode
            } else {
                old_mode
            }),
        },
        (
            NativeRootSpec::CowFs {
                volume_uuid: None, ..
            },
            stored,
        ) if writer_override.is_none() => stored,
        (requested, _) => requested,
    }
}

pub(super) fn load_boot_profile(
    state_dir: &Path,
    mut requested: NativeBootProfile,
    writer_override: Option<NativeWriterMode>,
) -> Result<NativeBootProfile, String> {
    let path = state_dir.join("boot-profile.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            abi::boot::boot_version_for_generation(requested.generation.as_deref())
                .map_err(|e| format!("invalid boot profile generation: {e}"))?;
            return Ok(requested);
        }
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let stored: NativeBootProfile =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    abi::boot::boot_version_for_generation(stored.generation.as_deref())
        .map_err(|e| format!("invalid generation in {}: {e}", path.display()))?;
    requested.root = merge_root_spec(requested.root, stored.root, writer_override);
    requested.recovery |= stored.recovery;
    requested.generation = stored.generation;
    Ok(requested)
}

pub(super) fn persist_boot_profile(
    state_dir: &Path,
    profile: &NativeBootProfile,
) -> Result<(), Errno> {
    let bytes = serde_json::to_vec_pretty(profile).map_err(|_| Errno::EIO)?;
    crate::dev_backend::atomic_replace(&state_dir.join("boot-profile.json"), &bytes)
}

/// Read-only merged `/etc/{passwd,group,sudoers,hostname}` + dynamic `HomedRegistry` account view
/// used to evaluate `/etc/sudoers` for dynamic `systemd-homed` users (`R2-H9`).
pub(super) struct MergedHomedAccountFs<'a> {
    pub(super) inner: &'a VfsAccountFs,
    pub(super) registry: &'a crate::homed_seam::HomedRegistry,
}

impl os_kernel::accounts::AccountFs for MergedHomedAccountFs<'_> {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, Error> {
        match path {
            os_kernel::accounts::PASSWD_PATH => {
                let static_bytes = match self.inner.read_file(path) {
                    Ok(b) => b,
                    Err(e) if e.errno == Errno::ENOENT => Vec::new(),
                    Err(e) => return Err(e),
                };
                let static_text = std::str::from_utf8(&static_bytes)
                    .map_err(|_| Error::because(Errno::EINVAL, "/etc/passwd is not valid UTF-8"))?;
                let dyn_text = self.registry.render_userdb_passwd();
                Ok(os_core::userdb::merge_passwd(static_text, &dyn_text).into_bytes())
            }
            os_kernel::accounts::GROUP_PATH => {
                let static_bytes = match self.inner.read_file(path) {
                    Ok(b) => b,
                    Err(e) if e.errno == Errno::ENOENT => Vec::new(),
                    Err(e) => return Err(e),
                };
                let static_text = std::str::from_utf8(&static_bytes)
                    .map_err(|_| Error::because(Errno::EINVAL, "/etc/group is not valid UTF-8"))?;
                let dyn_text = self.registry.render_userdb_group();
                Ok(os_core::userdb::merge_group(static_text, &dyn_text).into_bytes())
            }
            _ => self.inner.read_file(path),
        }
    }

    fn write_file(&mut self, _: &str, _: &[u8], _: u16, _: u32, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn rename(&mut self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn remove_file(&mut self, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn exists(&self, path: &str) -> bool {
        matches!(
            path,
            os_kernel::accounts::PASSWD_PATH | os_kernel::accounts::GROUP_PATH
        ) || self.inner.exists(path)
    }

    fn mkdir_p(&mut self, _: &str, _: u16, _: u32, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn remove_dir_all(&mut self, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn validate_removable_home(&self, _: &str, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }
}

pub(crate) fn apply_native_cgroup_effects(
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    sig_ctrls: &Rc<RefCell<HashMap<u32, Arc<SignalControl>>>>,
    cgroup_rt: &Arc<NativeCgroupRuntime>,
    wake: &Arc<WakeBus>,
    batch: CgroupEffectBatch,
) {
    if batch.is_empty() {
        return;
    }
    let mut should_wake = false;
    if batch.scheduler_dirty {
        let tbl = proc_table.borrow();
        cgroup_rt.sync_from_table(&tbl);
        drop(tbl);
    }
    let ctrls_snapshot: Vec<(u32, Arc<SignalControl>)> = {
        let map = sig_ctrls.borrow();
        map.iter().map(|(&p, c)| (p, Arc::clone(c))).collect()
    };
    let lookup_ctrl = |pid: u32| -> Option<Arc<SignalControl>> {
        ctrls_snapshot
            .iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, c)| Arc::clone(c))
    };
    for ft in &batch.freeze_transitions {
        let tids = proc_table.borrow().live_tids(ft.pid);
        let targets: Vec<u32> = if tids.is_empty() { vec![ft.pid] } else { tids };
        for tid in targets {
            if let Some(ctrl) = lookup_ctrl(tid) {
                ctrl.set_freeze(ft.frozen, ft.freeze_gen);
                should_wake = true;
            }
        }
    }
    for d in &batch.signals {
        let tids =
            if d.signal == abi::SIGKILL || d.signal == abi::SIGSTOP || d.signal == abi::SIGCONT {
                let t = proc_table.borrow().live_tids(d.pid);
                if t.is_empty() { vec![d.pid] } else { t }
            } else {
                vec![d.pid]
            };
        for tid in tids {
            if let Some(ctrl) = lookup_ctrl(tid) {
                ctrl.deliver(d.signal);
                should_wake = true;
            }
        }
    }
    if batch.scheduler_dirty {
        for (_, ctrl) in &ctrls_snapshot {
            ctrl.notify_sched_change();
        }
        should_wake = true;
    }
    if !batch.watch_events.is_empty() {
        should_wake = true;
    }
    if should_wake {
        wake.notify();
    }
}

#[derive(Default)]
pub struct NativeIoPaceControl {
    pub skip_once_pid: Cell<Option<u32>>,
    pub defer_sleep: Rc<Cell<bool>>,
    pub deferred_sleep_ms: Cell<u64>,
}

pub(crate) struct NativeVfsIoHook {
    pub(crate) proc_table: Rc<RefCell<LocalProcessTable>>,
    pub(crate) cgroup_rt: Arc<NativeCgroupRuntime>,
    pub(crate) pace: Rc<NativeIoPaceControl>,
}

impl VfsIoHook for NativeVfsIoHook {
    fn pace_io<'a>(
        &'a self,
        pid: u32,
        dev_key: &'a str,
        is_write: bool,
        bytes: u64,
        nonblock: bool,
    ) -> vfs::BoxFuture<'a, ()> {
        if self.pace.skip_once_pid.get() == Some(pid) {
            self.pace.skip_once_pid.set(None);
            return Box::pin(async { Ok(()) });
        }
        if bytes == 0 {
            return Box::pin(async { Ok(()) });
        }
        let dir = if is_write {
            IoDirection::Write
        } else {
            IoDirection::Read
        };
        let now_ms = self.cgroup_rt.now_usec() / 1_000;
        let decision = {
            let mut tbl = self.proc_table.borrow_mut();
            tbl.pace_local_io(pid, dev_key, dir, bytes, 1, now_ms, nonblock)
        };
        let defer = self.pace.defer_sleep.get();
        let pace = Rc::clone(&self.pace);
        Box::pin(async move {
            match decision {
                Ok(dec) => {
                    if dec.sleep_ms > 0 {
                        if defer {
                            // Never stall the single-threaded KernelActor: return deferred pacing
                            // delay to the guest OS thread (capped at the 30 s admission ceiling).
                            let next = pace
                                .deferred_sleep_ms
                                .get()
                                .saturating_add(dec.sleep_ms)
                                .min(30_000);
                            pace.deferred_sleep_ms.set(next);
                        } else {
                            tokio::time::sleep(Duration::from_millis(dec.sleep_ms)).await;
                        }
                    }
                    Ok(())
                }
                Err(e) if e.errno == Errno::EAGAIN => Err(Errno::EAGAIN),
                Err(_) => Ok(()),
            }
        })
    }

    fn record_io(&self, pid: u32, dev_key: &str, is_write: bool, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let dir = if is_write {
            IoDirection::Write
        } else {
            IoDirection::Read
        };
        if let Ok(mut tbl) = self.proc_table.try_borrow_mut() {
            let _ = tbl.record_local_io(pid, dev_key, dir, bytes);
        }
    }
}

pub(crate) struct NativeCgroupBridge {
    pub(crate) proc_table: Rc<RefCell<LocalProcessTable>>,
    pub(crate) sig_ctrls: Rc<RefCell<HashMap<u32, Arc<SignalControl>>>>,
    pub(crate) cgroup_rt: Arc<NativeCgroupRuntime>,
    pub(crate) wake: Arc<WakeBus>,
}

impl CgroupBridge for NativeCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
        if let Ok(mut tbl) = self.proc_table.try_borrow_mut() {
            self.cgroup_rt.sync_stats_into_table(&mut tbl);
        }
        let tbl = self.proc_table.borrow();
        let snap = tbl.cgroup_snapshot(path).map_err(|e| e.errno)?;
        Ok(CgroupDirInfo {
            path: snap.path,
            owner_uid: snap.owner_uid,
            owner_gid: snap.owner_gid,
            controllers: snap.controllers,
            pids_current: snap.pids_current,
            pids_max: snap.pids_max,
            pids_events: CgroupPidsEvents {
                max: snap.pids_events.max,
            },
            memory_current: snap.memory_current,
            memory_max: snap.memory_max,
            memory_peak: snap.memory_peak,
            memory_events: CgroupMemoryEvents {
                max: snap.memory_events.max,
                oom: snap.memory_events.oom,
                oom_kill: snap.memory_events.oom_kill,
            },
            io_max: snap.io_max,
            io_stat: snap
                .io_stat
                .devices
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        CgroupIoDeviceStat {
                            rbytes: v.rbytes,
                            wbytes: v.wbytes,
                            rios: v.rios,
                            wios: v.wios,
                        },
                    )
                })
                .collect(),
            cpu_max: snap.cpu_max,
            cpu_weight: snap.cpu_weight,
            cpu_stat: CgroupCpuStat {
                usage_usec: snap.cpu_stat.usage_usec,
                user_usec: snap.cpu_stat.user_usec,
                system_usec: snap.cpu_stat.system_usec,
                nr_periods: snap.cpu_stat.nr_periods,
                nr_throttled: snap.cpu_stat.nr_throttled,
                throttled_usec: snap.cpu_stat.throttled_usec,
            },
            requested_freeze: snap.requested_freeze,
            frozen: snap.frozen,
            devices_allow: snap.devices_allow,
            devices_deny: snap.devices_deny,
            direct_pids: snap.direct_pids,
            subtree_populated: snap.subtree_populated,
        })
    }

    fn subtree_control(&self, path: &str) -> vfs::Result<String> {
        Ok(self
            .proc_table
            .borrow()
            .cgroup_snapshot(path)
            .map_err(|e| e.errno)?
            .subtree_control)
    }

    fn direct_threads(&self, path: &str) -> vfs::Result<Vec<u32>> {
        self.proc_table
            .borrow()
            .direct_tids_in_cgroup(path)
            .map_err(|e| e.errno)
    }

    fn list_children(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.proc_table
            .borrow()
            .cgroup_children(path)
            .map_err(|e| e.errno)
    }

    fn create_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_create(&cred.identity, None, path, None, None)
            .map_err(|e| e.errno)?;
        let tbl = self.proc_table.borrow();
        self.cgroup_rt.sync_from_table(&tbl);
        Ok(())
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        let batch = {
            let mut tbl = self.proc_table.borrow_mut();
            tbl.cgroup_remove_effects(&cred.identity, path)
                .map_err(|e| e.errno)?
        };
        apply_native_cgroup_effects(
            &self.proc_table,
            &self.sig_ctrls,
            &self.cgroup_rt,
            &self.wake,
            batch,
        );
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> vfs::Result<()> {
        let batch = {
            let mut tbl = self.proc_table.borrow_mut();
            tbl.cgroup_set_effects(&cred.identity, path, key, value, now_secs())
                .map_err(|e| e.errno)?
        };
        apply_native_cgroup_effects(
            &self.proc_table,
            &self.sig_ctrls,
            &self.cgroup_rt,
            &self.wake,
            batch,
        );
        Ok(())
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> vfs::Result<()> {
        let batch = {
            let mut tbl = self.proc_table.borrow_mut();
            tbl.cgroup_attach_effects(&cred.identity, pid, path)
                .map_err(|e| e.errno)?
        };
        apply_native_cgroup_effects(
            &self.proc_table,
            &self.sig_ctrls,
            &self.cgroup_rt,
            &self.wake,
            batch,
        );
        Ok(())
    }

    fn chown_cgroup(
        &self,
        cred: &Cred,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_chown(&cred.identity, path, uid, gid)
            .map_err(|e| e.errno)
    }
}

pub(super) async fn populate_stage1_tmpfs(
    fs: &MemFs,
    initramfs: &Image,
    blobs: &LocalFileBlobStore,
) -> vfs::Result<()> {
    populate_tmpfs_from_image(fs, initramfs, blobs, false).await
}

pub(super) async fn populate_ephemeral_root_tmpfs(
    fs: &MemFs,
    root_tpl: &Image,
    blobs: &LocalFileBlobStore,
) -> vfs::Result<()> {
    populate_tmpfs_from_image(fs, root_tpl, blobs, true).await?;
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let ensure_mem_dir = async |parts: &[&str], mode: u16| -> vfs::Result<abi::fs::Handle> {
        let mut cur = fs.root();
        for (idx, seg) in parts.iter().enumerate() {
            let m = if idx + 1 == parts.len() { mode } else { 0o755 };
            cur = match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => e.handle,
                Err(Errno::ENOENT) => fs.mkdir(&root_cred, &cur, seg, m).await?.handle,
                Err(e) => return Err(e),
            };
        }
        Ok(cur)
    };
    let write_mem_file =
        async |dir_parts: &[&str], name: &str, data: &[u8], mode: u16| -> vfs::Result<()> {
            let dir_h = ensure_mem_dir(dir_parts, 0o755).await?;
            let _ = fs.unlink(&root_cred, &dir_h, name).await;
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let (ent, open) = fs.create(&root_cred, &dir_h, name, mode, &opts).await?;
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
                &ent.handle,
                &SetAttr {
                    mode: Some(mode),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await?;
            Ok(())
        };

    for (parts, mode) in [
        (&[".extra", "sysext"][..], 0o755u16),
        (&[".extra", "confext"][..], 0o755u16),
        (&["etc", "os", "homed-keys"][..], 0o755u16),
        (&["etc", "os-trust"][..], 0o755u16),
        (&["usr", "lib"][..], 0o755u16),
        (&["opt", "private"][..], 0o755u16),
        (&["var", "lib", "extensions"][..], 0o755u16),
        (&["var", "lib", "confexts"][..], 0o755u16),
        (&["var", "lib", "os", "services"][..], 0o755u16),
        (&["var", "tmp"][..], 0o1777u16),
    ] {
        let _ = ensure_mem_dir(parts, mode).await;
    }

    write_mem_file(
        &["etc"],
        "passwd",
        AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(),
        0o644,
    )
    .await?;
    write_mem_file(
        &["etc"],
        "group",
        AMUTABLE_ROOT_ONLY_GROUP.as_bytes(),
        0o644,
    )
    .await?;
    write_mem_file(
        &["etc"],
        "shadow",
        AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(),
        0o600,
    )
    .await?;
    write_mem_file(
        &["etc"],
        "sudoers",
        AMUTABLE_DEFAULT_SUDOERS.as_bytes(),
        0o440,
    )
    .await?;
    let os_rel = crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes();
    write_mem_file(&["etc"], "os-release", os_rel, 0o644).await?;
    write_mem_file(&["usr", "lib"], "os-release", os_rel, 0o644).await?;
    Ok(())
}

pub(super) async fn populate_tmpfs_from_image(
    fs: &MemFs,
    initramfs: &Image,
    blobs: &LocalFileBlobStore,
    skip_legacy_user_home: bool,
) -> vfs::Result<()> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());

    for entry in &initramfs.entries {
        if entry.path == "/"
            || entry.path.starts_with("/usr/")
            || (skip_legacy_user_home
                && (entry.path == "/home/user" || entry.path.starts_with("/home/user/")))
        {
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
                let data = blobs.read_verified_whole(sha384, *size, *chunk_size, chunks)?;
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

    let root_h = fs.root();
    for (name, mode) in [
        ("boot", 0o755),
        (".extra", 0o755),
        ("proc", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
        ("sysroot", 0o755),
        ("usr", 0o755),
        ("opt", 0o755),
        ("var", 0o755),
        ("home", 0o755),
        ("root", 0o700),
        ("tmp", 0o1777),
    ] {
        if fs.lookup(&root_cred, &root_h, name).await.is_err() {
            let created = fs.mkdir(&root_cred, &root_h, name, mode).await?;
            if mode & 0o7000 != 0 {
                let _ = fs
                    .setattr(
                        &root_cred,
                        &created.handle,
                        &SetAttr {
                            mode: Some(mode),
                            ..SetAttr::default()
                        },
                    )
                    .await;
            }
        }
    }
    Ok(())
}
