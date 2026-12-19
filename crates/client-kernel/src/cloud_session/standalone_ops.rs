use super::*;
use crate::boot_stage::{
    BootProfile, BootStage, BootWriterMode, RecoveryReason, RecoveryState, RootSpec,
};
use crate::cowfs_bridge::{JsCowfsStore, cowfsck_volume_stores, now_timespec};
use crate::{INIT, Kernel, LocalAccount, fail, now_secs};
use abi::auth_v2::RemoteScope;
use abi::contract::fs_magic;
use abi::{Errno, Error, S_IFREG};
use cowtree::{HeadStore, VolumeId};
use serde_json::{Value, json};
use std::rc::Rc;
use vfs::{Cred, StartAnchor, Vfs};

#[wasm_bindgen]
impl Kernel {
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

    pub(super) fn standalone_status_json(&self) -> Value {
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

    pub(super) async fn standalone_effective_pid(&self, sudo: bool) -> Result<u32, Errno> {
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
        || !scope.volume_ids.iter().all(|v| abi::auth_v2::valid_id(v))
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
    if cloud_esp_tenant
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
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
    for key in [
        "os.root.sha384",
        "os.cowfs.root_sha384",
        "os.cowfs.pinned_root",
    ] {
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

pub(super) fn parse_pinned_root_sha384(
    raw: &str,
    label: &str,
) -> std::result::Result<cowtree::CasDigest, String> {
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
    for key in [
        "os.root.sha384",
        "os.cowfs.root_sha384",
        "os.cowfs.pinned_root",
    ] {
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
        for opt in rootflags
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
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
    let explicit_cmdline =
        abi::boot::cmdline_param(cmdline, "os.usr").map(|s| s.trim().to_string());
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

pub(super) async fn read_exec_header_in_sysroot(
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
