//! Native OS host boot orchestrator (Stage 0 -> Stage 1 `early_init` -> Stage 2 `init`),
//! console PTY 0 shell management, non-interactive `exec`, and clean `SIGTERM` shutdown.

use crate::dev_backend::try_new_uuid_v4;
use crate::kernel_actor::{KernelActor, NativeBootProfile, NativeRootSpec, NativeWriterMode};
use crate::kernel_rpc::{
    GuestFdEntry, GuestFdKind, HostInspect, KernelClient, KernelCmd, SpawnProcessReq, WakeBus,
};
use crate::netd::NativeNetdConfig;
use crate::overlay::NativeOverlayConfig;
use crate::pipes::PipeHandle;
use crate::proc_runner::{
    WasmRuntime, spawn_and_launch, spawn_and_launch_with_deadline, spawn_process_thread,
};
use crate::pty::{PtyInstance, PtyMasterHandle, PtySlaveHandle, PtyTable};
use crate::release::VerifiedReleaseBundle;
use abi::Errno;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Configuration for booting a headless `os-native` OS instance.
#[derive(Clone, Debug)]
pub struct NativeBootConfig {
    pub bundle_dir: PathBuf,
    pub state_dir: PathBuf,
    pub trust_path: Option<PathBuf>,
    pub allow_unsigned_dev: bool,
    pub root: NativeRootSpec,
    /// Explicit CLI writer mode, including an explicit request for the default.
    pub writer_mode_override: Option<NativeWriterMode>,
    pub default_user: String,
    pub recovery: bool,
    pub volatile: bool,
    pub boot_timeout: Duration,
    pub spawn_console_shell: bool,
    pub netd: NativeNetdConfig,
    pub overlay: NativeOverlayConfig,
    /// TPM 2.0 device specification (`auto`, `/dev/tpmrm0`, `swtpm:...`, `sim`, `sim:<state-file>`).
    pub tpm2_device: String,
    /// Optional raw partitioned GPT disk image file (`--disk-image <PATH>`). When set, Stage 0
    /// attaches this image as `/dev/vd0`, parses GPT partitions, discovers the EFI System
    /// Partition (FAT32 `vfat` or `os-cowfs`), verifies dual-PQC UKI/kernel & initramfs
    /// signatures against pinned trust, and Stage 1 unlocks `rd.luks.name=` / mounts `@` RO +
    /// `@home` RW + `@var` RW + `/boot`.
    pub disk_image: Option<PathBuf>,
    /// Optional non-interactive LUKS2 passphrases/keyfiles (zeroized on drop; never persisted to
    /// `/run` or logs) used strictly during Stage 1 `rd.luks.name=` root unlock.
    pub luks_passphrases: Vec<zeroize::Zeroizing<Vec<u8>>>,
    /// Optional explicit BLS boot entry selector (`--boot-entry <ID|local:ID>`) overriding
    /// `/boot/loader/loader.conf` default for this boot attempt.
    pub boot_entry: Option<String>,
    /// Optional native GUI host event channel receiving verified [`crate::gui_host::NativeGuiEvent`]s
    /// emitted by `/dev/display` and `os.gui_{paint,resize}` (#148 Phase 1).
    pub gui_event_tx: Option<mpsc::UnboundedSender<crate::gui_host::NativeGuiEvent>>,
}

impl NativeBootConfig {
    pub fn new(bundle_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            bundle_dir,
            state_dir,
            trust_path: None,
            allow_unsigned_dev: false,
            root: NativeRootSpec::CowFs {
                volume_uuid: None,
                writer_mode: NativeWriterMode::ForkOnBusy,
            },
            writer_mode_override: None,
            default_user: "root".to_string(),
            recovery: false,
            volatile: false,
            boot_timeout: Duration::from_secs(30),
            spawn_console_shell: true,
            netd: NativeNetdConfig::default(),
            overlay: NativeOverlayConfig::default(),
            tpm2_device: crate::tpm_ctl::DEFAULT_TPM2_DEVICE_SPEC.to_string(),
            disk_image: None,
            luks_passphrases: Vec::new(),
            boot_entry: None,
            gui_event_tx: None,
        }
    }

    /// Boot a specific local ESP BLS entry (`--boot-entry <ID>`).
    pub fn with_boot_entry(mut self, entry: impl Into<String>) -> Self {
        self.boot_entry = Some(entry.into());
        self
    }

    /// Boot directly from a partitioned GPT raw disk image (`--disk-image`).
    pub fn with_disk_image(mut self, path: PathBuf) -> Self {
        self.disk_image = Some(path);
        self
    }

    /// Supply a LUKS2 passphrase/keyfile (zeroized on drop) for Stage 1 `rd.luks.name=` unlock.
    pub fn with_luks_passphrase(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.luks_passphrases
            .push(zeroize::Zeroizing::new(secret.into()));
        self
    }

    /// Attach a native windowing event channel for receiving [`crate::gui_host::NativeGuiEvent`]s.
    pub fn with_gui_events(
        mut self,
        tx: mpsc::UnboundedSender<crate::gui_host::NativeGuiEvent>,
    ) -> Self {
        self.gui_event_tx = Some(tx);
        self
    }
}

/// Accurate summary of the Stage 0 verified & booted kernel image reported by `os-native`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BootedKernelInfo {
    pub entry_id: String,
    pub qualified_id: String,
    pub wasm_path: String,
    pub release_seq: Option<u64>,
    pub wasm_sha384: String,
    pub fallback_used: bool,
}

/// Captured result of running a non-interactive guest command via `NativeOsHost::exec_command`.
#[derive(Clone, Debug)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub signal: Option<u8>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Live headless `os-native` OS instance owning the Kernel Actor OS thread, Wasmtime runtime,
/// and console PTY 0.
pub struct NativeOsHost {
    pub instance_id: String,
    pub release_id: String,
    pub state_dir: PathBuf,
    pub kernel: KernelClient,
    pub runtime: Arc<WasmRuntime>,
    pub console_pty: Arc<PtyInstance>,
    pub console_shell_pid: Option<u32>,
    _console_master: PtyMasterHandle,
    seat_masters: std::sync::Mutex<Vec<PtyMasterHandle>>,
    actor_thread: Option<std::thread::JoinHandle<()>>,
    shutdown: Shutdown,
}

impl NativeOsHost {
    /// Boot an `os-native` instance completely offline:
    /// 1. Stage 0: load & dual-PQC verify Release v4 bundle from `cfg.bundle_dir`, verify the
    ///    selected ESP BLS entry's `WasmKernelDescriptor` + `wasm_path` payload + `min_release_seq`.
    /// 2. Stage 1: bootstrap `initramfs` VFS, `/dev`, `/proc`, `/run`, `NativeSqliteHeadStore`,
    ///    `NativePackStore`, and spawn PID 1 (`/init` -> `early_init.wasm`).
    /// 3. Stage 2: wait for `switch_root` -> `/usr/bin/init` -> `/run/os/boot-healthy`. If an
    ///    unblessed automatic A/B boot fails Stage 1 before reaching `/run/os/boot-healthy`,
    ///    cleanly shut down without wiping user data and fall back once to the blessed entry.
    /// 4. Optionally launch the console shell on PTY 0 (`/dev/pts/0`).
    pub fn boot(cfg: NativeBootConfig) -> Result<Self, String> {
        let allow_stage1_fallback = !cfg.recovery && cfg.boot_entry.is_none();
        let pre_next_attempt_id = crate::boot_ctl::load_host_boot_state(&cfg.state_dir)
            .map(|s| s.next_attempt_id)
            .unwrap_or(1);
        match Self::boot_once(cfg.clone(), None) {
            Ok(host) => Ok(host),
            Err(first_err) if allow_stage1_fallback => {
                if let Ok(Some(failed_qid)) = crate::boot_ctl::detect_stage1_failure_for_attempt(
                    &cfg.state_dir,
                    pre_next_attempt_id,
                ) {
                    let fb_ctx = crate::boot_ctl::NativeStage1FallbackCtx {
                        failed_qualified_id: failed_qid,
                        reason: first_err.clone(),
                    };
                    Self::boot_once(cfg, Some(fb_ctx))
                } else {
                    Err(first_err)
                }
            }
            Err(err) => Err(err),
        }
    }

    fn boot_once(
        cfg: NativeBootConfig,
        stage1_fallback: Option<crate::boot_ctl::NativeStage1FallbackCtx>,
    ) -> Result<Self, String> {
        let host_security = crate::boot_ctl::load_host_security_state(&cfg.state_dir)?;
        let persisted_anchor = crate::boot_ctl::load_host_trust_anchor(&cfg.state_dir)?;
        let trust_with_raw = cfg
            .trust_path
            .as_ref()
            .map(|path| crate::release::load_external_trust_with_raw(&cfg.bundle_dir, path))
            .transpose()?;
        let (effective_trust_override, anchor_raw) = match (trust_with_raw, persisted_anchor) {
            (Some((cli_trust, _cli_raw)), Some((stored_trust, stored_raw)))
                if stored_trust.epoch > cli_trust.epoch
                    && !stored_trust.release_keys.is_empty()
                    && !stored_trust.release_slh_keys.is_empty() =>
            {
                let eff = crate::boot_ctl::apply_security_state_to_trust(
                    &stored_trust,
                    &host_security,
                );
                (Some(eff), Some(stored_raw))
            }
            (Some((cli_trust, cli_raw)), _) => {
                let eff =
                    crate::boot_ctl::apply_security_state_to_trust(&cli_trust, &host_security);
                (Some(eff), Some(cli_raw))
            }
            (None, _) => (None, None),
        };
        let mut release = VerifiedReleaseBundle::load(
            &cfg.bundle_dir,
            effective_trust_override.as_ref(),
            cfg.allow_unsigned_dev,
        )?;
        if let Some(raw) = anchor_raw {
            release.trust_raw = Some(raw);
        }
        let release_id = release.release_id.clone();
        let instance_id = try_new_uuid_v4().map_err(|e| format!("instance entropy: {e:?}"))?;

        let runtime = WasmRuntime::shared()?;
        let wake = WakeBus::new();
        let (tx, rx) = mpsc::unbounded_channel::<KernelCmd>();

        // PTY signal & hangup hooks forward Ctrl-C / Ctrl-\ / Ctrl-Z / SIGWINCH / SIGHUP to Kernel Actor.
        let hook_tx = tx.clone();
        let hangup_tx = tx.clone();
        let ptys = PtyTable::new(
            Arc::new(move |pgrp, signal| {
                let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
            }),
            Arc::new(move |number, pgrp, sid| {
                let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
            }),
        );
        let console_master = ptys.allocate_owned(0, 0, false);
        let console_pty = Arc::clone(&console_master.pty);
        console_pty.use_seat_output();

        let boot_profile = NativeBootProfile {
            version: 1,
            root: cfg.root.clone(),
            default_user: cfg.default_user.clone(),
            generation: None,
            recovery: cfg.recovery,
            volatile: cfg.volatile,
        };

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let actor_instance_id = instance_id.clone();
        let actor_state_dir = cfg.state_dir.clone();
        let actor_wake = Arc::clone(&wake);
        let actor_ptys = Arc::clone(&ptys);
        let actor_netd = cfg.netd.clone();
        let actor_overlay = cfg.overlay.clone();
        let actor_tpm2_device = cfg.tpm2_device.clone();
        let actor_disk_image = cfg.disk_image.clone();
        let actor_luks_passphrases = cfg.luks_passphrases.clone();
        let actor_boot_entry = cfg.boot_entry.clone();
        let actor_gui_event_tx = cfg.gui_event_tx.clone();

        let actor_thread = std::thread::Builder::new()
            .name("os-kernel-actor".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("tokio runtime: {e}")));
                        return;
                    }
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    match KernelActor::boot_stage1_with_disk(
                        actor_instance_id,
                        actor_state_dir,
                        release,
                        boot_profile,
                        cfg.writer_mode_override,
                        actor_wake,
                        actor_ptys,
                        actor_netd,
                        actor_overlay,
                        actor_tpm2_device,
                        actor_disk_image,
                        actor_luks_passphrases,
                        actor_boot_entry,
                        stage1_fallback,
                        actor_gui_event_tx,
                    )
                    .await
                    {
                        Ok((actor, pid1_ctrl, pid1_img)) => {
                            let futexes = Arc::clone(&actor.concurrency.futexes);
                            let _ = ready_tx.send(Ok((pid1_ctrl, pid1_img, futexes)));
                            actor.run_loop(rx).await;
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                        }
                    }
                });
            })
            .map_err(|e| format!("spawn kernel actor thread: {e}"))?;

        let (pid1_ctrl, pid1_img, futexes) = ready_rx
            .recv()
            .map_err(|_| "kernel actor terminated during Stage 1 bootstrap".to_string())??;

        let kernel = KernelClient {
            tx,
            wake: Arc::clone(&wake),
            ptys: Arc::clone(&ptys),
            futexes,
        };

        // Launch PID 1 (`early_init.wasm` -> `switch_root` -> `/usr/bin/init`).
        let mut pid1_fds = BTreeMap::new();
        pid1_fds.insert(
            0,
            GuestFdEntry {
                kind: GuestFdKind::NullIn,
                cloexec: false,
            },
        );
        pid1_fds.insert(
            1,
            GuestFdEntry {
                kind: GuestFdKind::HostLog { fd: 1 },
                cloexec: false,
            },
        );
        pid1_fds.insert(
            2,
            GuestFdEntry {
                kind: GuestFdKind::HostLog { fd: 2 },
                cloexec: false,
            },
        );
        spawn_process_thread(
            1,
            pid1_ctrl,
            pid1_fds,
            pid1_img,
            0o022,
            None,
            kernel.clone(),
            Arc::clone(&runtime),
        );

        let mut host = Self {
            instance_id,
            release_id,
            state_dir: cfg.state_dir.clone(),
            kernel,
            runtime,
            console_pty,
            console_shell_pid: None,
            _console_master: console_master,
            seat_masters: std::sync::Mutex::new(Vec::new()),
            actor_thread: Some(actor_thread),
            shutdown: Shutdown::default(),
        };

        // Wait for Stage 2 `/run/os/boot-healthy` (unless recovery mode was explicitly requested).
        if !cfg.recovery {
            let deadline = Instant::now() + cfg.boot_timeout;
            loop {
                let info = match host
                    .kernel
                    .try_call_sync_deadline(deadline, |reply| KernelCmd::Inspect { reply })
                {
                    Ok(info) => info,
                    Err(Errno::ETIMEDOUT) => {
                        let _ = host.shutdown_blocking();
                        return Err(
                            "timed out waiting for kernel actor while waiting for /run/os/boot-healthy"
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        let _ = host.shutdown_blocking();
                        return Err(format!(
                            "kernel actor exited before /run/os/boot-healthy ({e:?})"
                        ));
                    }
                };
                if info.boot_healthy {
                    break;
                }
                if !info.pids.contains(&1) {
                    let _ = host.shutdown_blocking();
                    return Err(format!(
                        "PID 1 exited before /run/os/boot-healthy (stage={}, pids={:?})",
                        info.stage, info.pids
                    ));
                }
                if Instant::now() >= deadline {
                    let _ = host.shutdown_blocking();
                    return Err(format!(
                        "timed out waiting for /run/os/boot-healthy (stage={}, pids={:?})",
                        info.stage, info.pids
                    ));
                }
                let seq = host.kernel.wake.current();
                host.kernel.wake.wait_since(
                    seq,
                    Duration::from_millis(50)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }

        if !cfg.recovery {
            let (uid, gid) =
                host.resolve_user_uid_gid(&cfg.default_user).map_err(|e| {
                    match host.shutdown_blocking() {
                        Ok(true) => e,
                        result => format!("{e}; shutdown: {result:?}"),
                    }
                })?;
            host.console_pty.set_owner(uid, gid);
            host.kernel.call_sync(|reply| KernelCmd::RegisterPty {
                number: host.console_pty.number,
                uid,
                gid,
                mode: 0o620,
                reply,
            });
            if cfg.spawn_console_shell {
                match host.spawn_shell_on_pty(&host.console_pty, uid, None) {
                    Ok(pid) => host.console_shell_pid = Some(pid),
                    Err(e) => {
                        eprintln!(
                            "os-native: warning: failed to spawn console shell on PTY 0: {e:?}"
                        );
                    }
                }
            }
        }

        Ok(host)
    }

    fn read_file_bytes_as_root(&self, path: &str) -> Result<Vec<u8>, Errno> {
        let open = self.kernel.call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: crate::kernel_rpc::KAnchor::Root,
            path: path.to_string(),
            flags: abi::O_RDONLY,
            mode: 0,
            cloexec: true,
            reply,
        })?;
        let data = self.kernel.call_sync(|reply| KernelCmd::ReadKfd {
            pid: 1,
            kfd: open.kfd,
            offset: Some(0),
            len: 64 * 1024,
            already_paced: false,
            reply,
        });
        let close = self.kernel.call_sync(|reply| KernelCmd::CloseKfd {
            pid: 1,
            kfd: open.kfd,
            reply,
        });
        let bytes = data?;
        close?;
        Ok(bytes)
    }

    fn read_merged_passwd_text(&self) -> Result<String, String> {
        let static_bytes = self
            .read_file_bytes_as_root("/etc/passwd")
            .map_err(|e| format!("read /etc/passwd: {e:?}"))?;
        let static_text =
            std::str::from_utf8(&static_bytes).map_err(|e| format!("invalid /etc/passwd: {e}"))?;
        let dyn_text = match self.read_file_bytes_as_root(abi::homed::HOMED_USERDB_PASSWD) {
            Ok(raw) => String::from_utf8(raw).unwrap_or_default(),
            Err(Errno::ENOENT | Errno::ENOTDIR) => String::new(),
            Err(e) => return Err(format!("read {}: {e:?}", abi::homed::HOMED_USERDB_PASSWD)),
        };
        Ok(os_core::userdb::merge_passwd(static_text, &dyn_text))
    }

    fn lookup_user_label_and_home(&self, uid: u32) -> (String, String) {
        if let Ok(merged) = self.read_merged_passwd_text()
            && let Some(entry) = os_core::userdb::parse_passwd(&merged)
                .into_iter()
                .find(|e| e.uid == uid)
        {
            return (entry.name, entry.home);
        }
        if uid == 0 {
            ("root".to_string(), "/root".to_string())
        } else {
            (uid.to_string(), "/".to_string())
        }
    }

    fn resolve_user_uid_gid(&self, username: &str) -> Result<(u32, u32), String> {
        if username == "root" {
            return Ok((0, 0));
        }
        if let Ok(uid) = username.parse::<u32>() {
            return Ok((uid, uid));
        }
        let merged = self.read_merged_passwd_text()?;
        parse_user(merged.as_bytes(), username)
    }

    /// Read the active booted kernel identity (`entry_id`, `wasm_path`, `release_seq`, `wasm_sha384`).
    pub fn booted_kernel_info(&self) -> Option<BootedKernelInfo> {
        let info = self.inspect_blocking();
        Some(BootedKernelInfo {
            entry_id: info.boot_entry_id?,
            qualified_id: info.boot_qualified_id?,
            wasm_path: info.kernel_wasm_path?,
            release_seq: info.kernel_release_seq,
            wasm_sha384: info.kernel_wasm_sha384?,
            fallback_used: info.boot_fallback_used.unwrap_or(false),
        })
    }

    /// Blocking inspection snapshot of the live OS instance.
    pub fn inspect_blocking(&self) -> HostInspect {
        self.kernel.call_sync(|reply| KernelCmd::Inspect { reply })
    }

    /// Wait up to `timeout` for PID 1 on this live `NativeOsHost` to reach `/run/os/boot-healthy`
    /// (used after Stage 2 in-place `systemd-soft-reboot` cutover without restarting the host).
    pub fn wait_for_boot_healthy(&self, timeout: Duration) -> Result<HostInspect, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let info = self
                .kernel
                .try_call_sync_deadline(deadline, |reply| KernelCmd::Inspect { reply })
                .map_err(|e| format!("inspect while waiting for /run/os/boot-healthy: {e:?}"))?;
            if info.boot_healthy {
                return Ok(info);
            }
            if !info.pids.contains(&1) {
                return Err(format!(
                    "PID 1 exited before /run/os/boot-healthy (stage={}, pids={:?})",
                    info.stage, info.pids
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for /run/os/boot-healthy (stage={}, pids={:?})",
                    info.stage, info.pids
                ));
            }
            let seq = self.kernel.wake.current();
            self.kernel.wake.wait_since(
                seq,
                Duration::from_millis(25)
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    /// Read the completed Stage 2 `systemd-soft-reboot` counter from `/run/os/soft-reboot-count`.
    pub fn soft_reboot_count_blocking(&self) -> Result<u64, Errno> {
        let bytes = self.read_file_bytes_as_root(abi::boot_ctl::SOFT_REBOOT_COUNT_PATH)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Errno::EINVAL)?;
        text.trim().parse::<u64>().map_err(|_| Errno::EINVAL)
    }

    /// Read the active locked BLS entry `qualified_id` from `/run/os/boot-policy.json` (if any).
    pub fn active_boot_qualified_id(&self) -> Option<String> {
        let bytes = self
            .read_file_bytes_as_root(abi::boot::BOOT_POLICY_PATH)
            .ok()?;
        let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        val.get("qualified_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    }

    /// Async inspection snapshot of the live OS instance.
    pub async fn inspect(&self) -> HostInspect {
        self.kernel
            .call_async(|reply| KernelCmd::Inspect { reply })
            .await
    }

    /// Flush all dirty `CowFs` mounts immediately (durable `fsync` + SQLite WAL commit).
    pub fn commit_cowfs_blocking(&self) -> Result<(), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::CommitCowfsNow { reply })
    }

    /// Spawn an interactive shell (or custom command) attached to `pty` as session leader.
    pub fn spawn_shell_on_pty(
        &self,
        pty: &Arc<PtyInstance>,
        uid: u32,
        argv_override: Option<Vec<String>>,
    ) -> Result<u32, Errno> {
        let (user_label, home) = self.lookup_user_label_and_home(uid);
        let cwd = self
            .kernel
            .call_sync(|reply| KernelCmd::StatAt {
                pid: 1,
                anchor: crate::kernel_rpc::KAnchor::Root,
                path: home.clone(),
                follow: true,
                reply,
            })
            .map(|_| home.clone())
            .unwrap_or_else(|_| "/".to_string());

        let argv = argv_override.unwrap_or_else(|| vec!["/bin/sh".to_string()]);
        let env = vec![
            "PATH=/usr/local/bin:/usr/bin:/bin:/sbin".to_string(),
            format!("HOME={home}"),
            format!("USER={user_label}"),
            format!("LOGNAME={user_label}"),
            "TERM=xterm-256color".to_string(),
            "SHELL=/bin/sh".to_string(),
            format!("PS1={user_label}@os-native:\\w\\$ "),
        ];

        let mut fds = BTreeMap::new();
        for fd_num in 0u32..=2 {
            fds.insert(
                fd_num,
                GuestFdEntry {
                    kind: GuestFdKind::PtySlave {
                        pty: PtySlaveHandle::new(Arc::clone(pty)),
                        readable: fd_num == 0,
                        writable: fd_num != 0,
                        nonblock: false,
                    },
                    cloexec: false,
                },
            );
        }

        let pid = spawn_and_launch(
            &self.kernel,
            &self.runtime,
            SpawnProcessReq {
                parent_pid: 1,
                argv,
                env,
                cwd,
                pgroup: None,
                cgroup: None,
                service_grant: None,
                umask: 0o022,
                fds,
                dup_kfds: Vec::new(),
                close_kfds: Vec::new(),
                clear_cloexec_kfds: Vec::new(),
                signals: None,
                ctty: Some(pty.number),
                setsid: true,
                host_owned: true,
                host_uid: Some(uid),
            },
        )?;
        pty.set_session(pid, pid);
        Ok(pid)
    }

    /// Allocate a host-owned seat PTY (optionally at a specific seat number), register `/dev/pts/<N>`,
    /// and spawn an interactive shell on it safely from Tokio async code (`spawn_blocking`).
    pub async fn allocate_and_spawn_seat_shell(
        self: &Arc<Self>,
        specific_seat: Option<u32>,
        uid: u32,
    ) -> Result<Arc<PtyInstance>, Errno> {
        let host = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let master = match specific_seat {
                Some(num) => host.kernel.ptys.allocate_specific(num, uid, uid, false)?,
                None => host.kernel.ptys.allocate_owned(uid, uid, false),
            };
            let num = master.number;
            let pty = Arc::clone(&master.pty);
            pty.use_seat_output();
            host.kernel.call_sync(|reply| KernelCmd::RegisterPty {
                number: num,
                uid,
                gid: uid,
                mode: 0o620,
                reply,
            });
            match host.spawn_shell_on_pty(&pty, uid, None) {
                Ok(_pid) => {
                    host.seat_masters.lock().unwrap().push(master);
                    Ok(pty)
                }
                Err(e) => {
                    drop(master);
                    host.kernel.ptys.remove(num);
                    Err(e)
                }
            }
        })
        .await
        .map_err(|_| Errno::EIO)?
    }

    /// Run a non-interactive guest command capturing stdout, stderr, and exit status.
    pub fn exec_command_blocking(
        &self,
        uid: u32,
        argv: Vec<String>,
        extra_env: Vec<String>,
        cwd: Option<String>,
        stdin_bytes: &[u8],
        timeout: Duration,
    ) -> Result<ExecOutput, Errno> {
        if argv.is_empty() {
            return Err(Errno::EINVAL);
        }
        let (stdin_r, stdin_w) = PipeHandle::pair();
        let (stdout_r, stdout_w) = PipeHandle::pair();
        let (stderr_r, stderr_w) = PipeHandle::pair();

        let deadline = Instant::now().checked_add(timeout).ok_or(Errno::EINVAL)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let pipes = [
            Arc::clone(&stdin_w.buf),
            Arc::clone(&stdout_r.buf),
            Arc::clone(&stderr_r.buf),
        ];

        let (user_label, home) = self.lookup_user_label_and_home(uid);
        let mut env = vec![
            "PATH=/usr/local/bin:/usr/bin:/bin:/sbin".to_string(),
            format!("HOME={home}"),
            format!("USER={user_label}"),
            "TERM=dumb".to_string(),
        ];
        env.extend(extra_env);

        let mut fds = BTreeMap::new();
        fds.insert(
            0,
            GuestFdEntry {
                kind: GuestFdKind::Pipe {
                    handle: stdin_r,
                    nonblock: false,
                },
                cloexec: false,
            },
        );
        fds.insert(
            1,
            GuestFdEntry {
                kind: GuestFdKind::Pipe {
                    handle: stdout_w,
                    nonblock: false,
                },
                cloexec: false,
            },
        );
        fds.insert(
            2,
            GuestFdEntry {
                kind: GuestFdKind::Pipe {
                    handle: stderr_w,
                    nonblock: false,
                },
                cloexec: false,
            },
        );

        let pid = spawn_and_launch_with_deadline(
            &self.kernel,
            &self.runtime,
            SpawnProcessReq {
                parent_pid: 1,
                argv,
                env,
                cwd: cwd.unwrap_or_else(|| "/".to_string()),
                pgroup: None,
                cgroup: None,
                service_grant: None,
                umask: 0o022,
                fds,
                dup_kfds: Vec::new(),
                close_kfds: Vec::new(),
                clear_cloexec_kfds: Vec::new(),
                signals: None,
                ctty: None,
                setsid: true,
                host_owned: true,
                host_uid: Some(uid),
            },
            deadline,
            Some(Arc::clone(&cancel)),
        )?;

        let stdin_owned = stdin_bytes.to_owned();
        let stdin_cancel = Arc::clone(&cancel);
        let stdin_writer = std::thread::spawn(move || {
            let _ = stdin_w.buf.write(&stdin_owned, false, || {
                check_exec_io(&stdin_cancel, deadline)
            });
        });
        let capture = |pipe: PipeHandle| {
            let cancel = Arc::clone(&cancel);
            std::thread::spawn(move || capture_pipe(pipe, &cancel, deadline))
        };
        let stdout_thread = capture(stdout_r);
        let stderr_thread = capture(stderr_r);

        let io_finished = || {
            stdin_writer.is_finished() && stdout_thread.is_finished() && stderr_thread.is_finished()
        };
        let cancel_process = || {
            cancel.store(true, Ordering::Release);
            for pipe in &pipes {
                pipe.notify_all();
            }
            self.kernel.send_fire_and_forget(KernelCmd::KillPgrp {
                pgrp: pid,
                signal: 9,
            });
            let (reply, _) = tokio::sync::oneshot::channel();
            self.kernel.send_fire_and_forget(KernelCmd::Kill {
                pid: 1,
                target: pid.to_string(),
                signal: 9,
                reply,
            });
            // The actor processes SIGKILL before this nonblocking host reap.
            let (reply, _) = tokio::sync::oneshot::channel();
            self.kernel.send_fire_and_forget(KernelCmd::Waitpid {
                pid: 0,
                target: pid as i32,
                options: 1,
                host_reap: true,
                reply,
            });
        };
        let stop = || {
            cancel_process();
            // The pipe threads own the host ends. Give them a bounded interval to drop
            // those ends even when the kernel actor or a guest descendant is unresponsive.
            let drain_deadline = Instant::now() + Duration::from_millis(50);
            while !io_finished() && Instant::now() < drain_deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let wait_res = loop {
            let seq = self.kernel.wake.current();
            if Instant::now() >= deadline {
                stop();
                return Err(Errno::ETIMEDOUT);
            }
            let response = match self.kernel.try_call_sync_deadline(deadline, |reply| {
                KernelCmd::Waitpid {
                    pid: 0,
                    target: pid as i32,
                    options: 1,
                    host_reap: true,
                    reply,
                }
            }) {
                Ok(res) => res,
                Err(e) => Err(e),
            };
            match response {
                Ok(res) if !res.nothing => break res,
                Ok(_) => {}
                Err(e) => {
                    stop();
                    return Err(e);
                }
            }
            self.kernel.wake.wait_since(
                seq,
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        };
        // Descendants can keep either end of a pipe open after the leader exits.
        while !io_finished() {
            if Instant::now() >= deadline {
                stop();
                return Err(Errno::ETIMEDOUT);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        stdin_writer.join().map_err(|_| Errno::EIO)?;
        let output = stdout_thread.join().map_err(|_| Errno::EIO)?;
        let error = stderr_thread.join().map_err(|_| Errno::EIO)?;
        if output.is_err() || error.is_err() {
            cancel_process();
        }
        let stdout = output?;
        let stderr = error?;

        let (exit_code, signal) = if let Some(sig) = wait_res.signal {
            (128 + i32::from(sig), Some(sig))
        } else {
            ((wait_res.status >> 8) & 0xff, None)
        };
        Ok(ExecOutput {
            exit_code,
            signal,
            stdout,
            stderr,
        })
    }

    /// Spawn a detached guest process (reaped by PID 1) without blocking for exit,
    /// returning its allocated PID (used for GUI clients and background tools).
    pub fn spawn_detached_command(
        &self,
        uid: u32,
        argv: Vec<String>,
        extra_env: Vec<String>,
        cwd: Option<String>,
    ) -> Result<u32, Errno> {
        if argv.is_empty() {
            return Err(Errno::EINVAL);
        }
        let (user_label, home) = self.lookup_user_label_and_home(uid);
        let mut env = vec![
            "PATH=/usr/local/bin:/usr/bin:/bin:/sbin".to_string(),
            format!("HOME={home}"),
            format!("USER={user_label}"),
            "TERM=xterm-256color".to_string(),
        ];
        env.extend(extra_env);

        let mut fds = BTreeMap::new();
        fds.insert(
            0,
            GuestFdEntry {
                kind: GuestFdKind::NullIn,
                cloexec: false,
            },
        );
        fds.insert(
            1,
            GuestFdEntry {
                kind: GuestFdKind::HostLog { fd: 1 },
                cloexec: false,
            },
        );
        fds.insert(
            2,
            GuestFdEntry {
                kind: GuestFdKind::HostLog { fd: 2 },
                cloexec: false,
            },
        );

        spawn_and_launch(
            &self.kernel,
            &self.runtime,
            SpawnProcessReq {
                parent_pid: 1,
                argv,
                env,
                cwd: cwd.unwrap_or_else(|| "/".to_string()),
                pgroup: None,
                cgroup: None,
                service_grant: None,
                umask: 0o022,
                fds,
                dup_kfds: Vec::new(),
                close_kfds: Vec::new(),
                clear_cloexec_kfds: Vec::new(),
                signals: None,
                ctty: None,
                setsid: true,
                host_owned: false,
                host_uid: Some(uid),
            },
        )
    }

    /// Inject a host-originated GUI input event into `/dev/input` (`Boundary::Gui` v1).
    pub fn inject_gui_input(&self, event: os_gui_proto::InputEvent) -> Result<(), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiInjectInput { event, reply })
    }

    /// Inject a surface-owner pixel display event (`SurfaceReady` / `SurfaceDeviceLost`) into
    /// `/dev/input`, verified strictly against the surface's live pixel binding & generation.
    pub fn inject_gui_display(
        &self,
        pid: u32,
        event: os_gui_proto::DisplayEvent,
    ) -> Result<(), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiInjectDisplay { pid, event, reply })
    }

    /// Query live kernel-verified ownership metadata for a mapped GUI surface.
    pub fn gui_surface_binding(
        &self,
        surface_id: u64,
    ) -> Result<crate::gui_host::NativeSurfaceBindingInfo, Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiSurfaceBinding { surface_id, reply })
    }

    /// Read a bounded byte range (`<= 1 MiB`) from a kernel-pinned GUI asset FD (`PIN_FD`),
    /// verified against `surface_id` with zero path TOCTOU.
    pub fn read_gui_pinned_asset(
        &self,
        pin_id: u64,
        surface_id: u64,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiReadPinnedAsset {
            pin_id,
            surface_id,
            offset,
            length,
            reply,
        })
    }

    /// Snapshot the active local user and all login-eligible local POSIX + `systemd-homed`
    /// accounts (`60001..=60513`) for the native Desktop Greeter / Lock Screen (100% offline).
    pub fn local_greeter_status(
        &self,
        active_uid: u32,
    ) -> Result<crate::gui_host::NativeGreeterStatus, Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiLocalGreeterStatus { active_uid, reply })
    }

    /// Verify `password` against local `/etc/shadow` or `systemd-homed` before unlocking the
    /// native Desktop seat (`EACCES` on mismatch; passwordless strictly for `uid 0` without hash).
    pub fn local_unlock_verify(&self, uid: u32, password: &str) -> Result<(), Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiLocalUnlockVerify {
            uid,
            password: password.to_string(),
            reply,
        })
    }

    /// Authenticate a target local POSIX or `systemd-homed` account (activating an inactive
    /// LUKS2 `systemd-homed` home on valid passphrase) for in-session Desktop user switching.
    pub fn local_authenticate_switch(
        &self,
        username: &str,
        password: &str,
    ) -> Result<crate::gui_host::NativeLocalAccountSummary, Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiLocalSwitchAuth {
            username: username.to_string(),
            password: password.to_string(),
            reply,
        })
    }

    /// Deliver a POSIX signal (e.g. `SIGTERM` = 15) to a GUI client process during user switch.
    pub fn kill_gui_process(&self, pid: u32, signal: u8) -> Result<(), Errno> {
        if pid <= 1 {
            return Err(Errno::EPERM);
        }
        self.kernel.call_sync(|reply| KernelCmd::Kill {
            pid: 1,
            target: pid.to_string(),
            signal,
            reply,
        })
    }

    /// Release a single kernel-pinned GUI asset FD (`PIN_FD`) after export or preview consumption.
    pub fn unpin_gui_asset(&self, pin_id: u64) {
        let _ = self
            .kernel
            .try_call_sync(|reply| KernelCmd::GuiUnpinAsset { pin_id, reply });
    }

    /// Stage a host-picked file under `/run/gui/pick-<request_id>[-<index>]` (`0600`, uid 0) so
    /// `/usr/bin/compositor` can open, unlink, `ARM_PICK`, and deliver it via `SCM_RIGHTS`.
    pub fn stage_gui_picked_file(
        &self,
        request_id: u64,
        index: u32,
        total: u32,
        data: Vec<u8>,
    ) -> Result<(), Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiStagePickedFile {
            request_id,
            index,
            total,
            data,
            reply,
        })
    }

    /// Clean up any leftover staged `/run/gui/pick-<request_id>*` files on picker cancel/delivery.
    pub fn cleanup_gui_picked_files(&self, request_id: u64) -> Result<(), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiCleanupPickedFiles { request_id, reply })
    }

    /// Register a consented host Linux directory as a `hostfs` mount source on `/run/mount/host.sock`.
    pub fn register_host_folder_source(
        &self,
        host_path: PathBuf,
        writable: bool,
        execute: bool,
        owner_uid: u32,
    ) -> Result<(String, String, bool), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiRegisterHostFolder {
                host_path,
                writable,
                execute,
                owner_uid,
                reply,
            })
    }

    /// Verify and renew a previously registered host Linux directory mount source.
    pub fn renew_host_folder_source(
        &self,
        source_id: &str,
        writable: bool,
        owner_uid: u32,
    ) -> Result<(), Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiRenewHostFolder {
            source_id: source_id.to_string(),
            writable,
            owner_uid,
            reply,
        })
    }

    /// Return the local POSIX + CowFS identity summary for `AccountPortalAction::Status`.
    pub fn local_identity_summary(
        &self,
        active_uid: u32,
    ) -> Result<os_gui_proto::LocalIdentitySummary, Errno> {
        self.kernel.call_sync(|reply| KernelCmd::GuiLocalIdentity {
            active_uid,
            reply,
        })
    }

    /// Read `$HOME/.config/os/settings.json` for `uid` (returns `Ok(None)` if not yet persisted).
    pub fn read_user_gui_settings(&self, uid: u32) -> Result<Option<String>, Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiReadUserSettings { uid, reply })
    }

    /// Atomically persist `$HOME/.config/os/settings.json` (`0700` dirs, `0600` file) for `uid`.
    pub fn write_user_gui_settings(
        &self,
        uid: u32,
        theme: &str,
        dock_autohide: bool,
    ) -> Result<(), Errno> {
        self.kernel
            .call_sync(|reply| KernelCmd::GuiWriteUserSettings {
                uid,
                theme: theme.to_string(),
                dock_autohide,
                reply,
            })
    }

    /// Async wrapper around `exec_command_blocking` for Tokio handlers.
    pub async fn exec_command(
        self: &Arc<Self>,
        uid: u32,
        argv: Vec<String>,
        extra_env: Vec<String>,
        cwd: Option<String>,
        stdin_bytes: Vec<u8>,
        timeout: Duration,
    ) -> Result<ExecOutput, Errno> {
        let host = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            host.exec_command_blocking(uid, argv, extra_env, cwd, &stdin_bytes, timeout)
        })
        .await
        .map_err(|_| Errno::EIO)?
    }

    /// Cleanly shut down the OS instance: send `SIGTERM` to PID 1, allow services to flush,
    /// and cleanly commit/close every mounted `CowFs` volume (`close_clean`).
    pub fn shutdown_blocking(&self) -> Result<bool, String> {
        self.shutdown.run(|| self.close_storage())
    }

    fn close_storage(&self) -> Result<bool, String> {
        close_storage_with_timeouts(&self.kernel, Duration::from_secs(3), Duration::from_secs(10))
    }

    /// Async clean shutdown wrapper.
    pub async fn shutdown(self: &Arc<Self>) -> Result<bool, String> {
        let host = Arc::clone(self);
        tokio::task::spawn_blocking(move || host.shutdown_blocking())
            .await
            .map_err(|e| format!("shutdown join: {e}"))?
    }
}

fn close_storage_with_timeouts(
    kernel: &KernelClient,
    grace_timeout: Duration,
    close_timeout: Duration,
) -> Result<bool, String> {
    let grace_deadline = Instant::now() + grace_timeout;
    // Ask PID 1 (`init`) to run clean shutdown sequence if still running, bounded by grace_deadline.
    match kernel.try_call_sync_deadline(grace_deadline, |reply| KernelCmd::Kill {
        pid: 1,
        target: "1".to_string(),
        signal: 15, // SIGTERM
        reply,
    }) {
        Ok(_) => {
            while Instant::now() < grace_deadline {
                match kernel.try_call_sync_deadline(grace_deadline, |reply| KernelCmd::Inspect {
                    reply,
                }) {
                    Ok(info) => {
                        if !info.pids.contains(&1) {
                            break;
                        }
                    }
                    Err(Errno::ETIMEDOUT) => break,
                    Err(_) => return Err("kernel actor exited before storage closed".into()),
                }
                let seq = kernel.wake.current();
                kernel.wake.wait_since(
                    seq,
                    Duration::from_millis(50)
                        .min(grace_deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        Err(Errno::ETIMEDOUT) => {
            // Grace window elapsed while actor was stalled; still attempt bounded storage close.
        }
        Err(_) => return Err("kernel actor exited before storage closed".into()),
    }

    // Flush and cleanly close all CowFs stores and terminate the Kernel Actor within close_timeout,
    // preserving distinct storage-close timeout vs actor-exit vs CowFs-error outcomes.
    let close_deadline = Instant::now() + close_timeout;
    match kernel.try_call_sync_deadline(close_deadline, |reply| KernelCmd::Shutdown { reply }) {
        Ok(res) => res,
        Err(Errno::ETIMEDOUT) => Err("timed out waiting for kernel actor to close storage".into()),
        Err(_) => Err("kernel actor exited before storage closed".into()),
    }
}

impl Drop for NativeOsHost {
    fn drop(&mut self) {
        let closed = self.shutdown_blocking();
        if let Some(handle) = self.actor_thread.take() {
            if closed.is_ok() {
                let _ = handle.join();
            } else {
                // Storage close failed or timed out (e.g. stalled actor); bound Drop wait so
                // teardown never deadlocks indefinitely.
                let join_deadline = Instant::now() + Duration::from_millis(200);
                while !handle.is_finished() && Instant::now() < join_deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                if handle.is_finished() {
                    let _ = handle.join();
                }
            }
        }
    }
}

fn parse_user(data: &[u8], username: &str) -> Result<(u32, u32), String> {
    let text = std::str::from_utf8(data).map_err(|e| format!("invalid /etc/passwd: {e}"))?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(username) {
            let _pw = parts.next();
            if let (Some(uid_str), Some(gid_str)) = (parts.next(), parts.next())
                && let (Ok(u), Ok(g)) = (uid_str.parse::<u32>(), gid_str.parse::<u32>())
            {
                return Ok((u, g));
            }
        }
    }
    Err(format!(
        "cannot resolve console user {username:?} in /etc/passwd"
    ))
}

#[derive(Default)]
enum ShutdownState {
    #[default]
    Running,
    Closing,
    Closed(Result<bool, String>),
}

#[derive(Default)]
struct Shutdown {
    state: Mutex<ShutdownState>,
    done: Condvar,
}

impl Shutdown {
    fn run(&self, close: impl FnOnce() -> Result<bool, String>) -> Result<bool, String> {
        let mut state = self.state.lock().unwrap();
        loop {
            match &*state {
                ShutdownState::Closed(outcome) => return outcome.clone(),
                ShutdownState::Closing => state = self.done.wait(state).unwrap(),
                ShutdownState::Running => break,
            }
        }
        *state = ShutdownState::Closing;
        drop(state);
        struct ClosingGuard<'a> {
            shutdown: &'a Shutdown,
            finished: bool,
        }
        impl Drop for ClosingGuard<'_> {
            fn drop(&mut self) {
                if !self.finished {
                    *self
                        .shutdown
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        ShutdownState::Closed(Err("shutdown panicked".into()));
                    self.shutdown.done.notify_all();
                }
            }
        }
        let mut guard = ClosingGuard {
            shutdown: self,
            finished: false,
        };
        let result = close();
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
            ShutdownState::Closed(result.clone());
        guard.finished = true;
        self.done.notify_all();
        result
    }
}

fn check_exec_io(cancel: &AtomicBool, deadline: Instant) -> Result<(), Errno> {
    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
        Err(Errno::ETIMEDOUT)
    } else {
        Ok(())
    }
}

fn capture_pipe(
    pipe: PipeHandle,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<Vec<u8>, Errno> {
    const MAX_CAPTURE: usize = 16 * 1024 * 1024;
    let mut output = Vec::new();
    let mut buf = [0; 8192];
    let mut overflow = false;
    loop {
        check_exec_io(cancel, deadline)?;
        let n = pipe
            .buf
            .read(&mut buf, false, || check_exec_io(cancel, deadline))?;
        if n == 0 {
            break;
        }
        let take = n.min(MAX_CAPTURE - output.len());
        output.extend_from_slice(&buf[..take]);
        overflow |= take != n;
    }
    if overflow {
        Err(Errno::EFBIG)
    } else {
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_console_user_fails_closed() {
        let passwd = b"root:x:0:0:root:/root:/bin/sh\nalice:x:60001:60001:Alice:/home/alice:/bin/sh\n";
        assert_eq!(parse_user(passwd, "root").unwrap(), (0, 0));
        assert_eq!(parse_user(passwd, "alice").unwrap(), (60001, 60001));
        assert!(parse_user(passwd, "unknown").is_err());
        assert_eq!(
            NativeBootConfig::new(PathBuf::from("/b"), PathBuf::from("/s")).default_user,
            "root"
        );
    }

    #[test]
    fn exec_capture_drains_excess_and_reports_file_too_large() {
        let (read, write) = PipeHandle::pair();
        let deadline = Instant::now() + Duration::from_secs(10);
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let chunk = [42; 8192];
                for _ in 0..(16 * 1024 * 1024 / chunk.len() + 1) {
                    assert_eq!(write.buf.write(&chunk, false, || Ok(())), Ok(chunk.len()));
                }
            });
            assert_eq!(capture_pipe(read, &cancel, deadline), Err(Errno::EFBIG));
        });
    }

    #[test]
    fn concurrent_shutdown_waits_and_returns_shared_error() {
        let shutdown = Shutdown::default();
        let (entered, closing) = std::sync::mpsc::channel();
        let (release, hold) = std::sync::mpsc::channel();
        let (finished, result) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let shared = &shutdown;
            let first = s.spawn(move || {
                shared.run(|| {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                    Err("disk failure".into())
                })
            });
            closing.recv().unwrap();
            s.spawn(|| {
                finished
                    .send(shutdown.run(|| panic!("duplicate shutdown")))
                    .unwrap()
            });
            assert!(result.recv_timeout(Duration::from_millis(30)).is_err());
            release.send(()).unwrap();
            assert_eq!(result.recv().unwrap(), Err("disk failure".into()));
            assert_eq!(first.join().unwrap(), Err("disk failure".into()));
        });
    }

    #[test]
    fn exec_spawn_deadline_bounds_stalled_actor_and_marks_cancellation() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let kernel = KernelClient {
            tx,
            wake: WakeBus::new(),
            ptys: PtyTable::new(Arc::new(|_, _| {}), Arc::new(|_, _, _| {})),
            futexes: os_kernel::futex::FutexTable::new(),
        };
        let runtime = WasmRuntime::shared().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Instant::now();
        let res = spawn_and_launch_with_deadline(
            &kernel,
            &runtime,
            SpawnProcessReq {
                parent_pid: 1,
                argv: vec!["/bin/true".to_string()],
                env: Vec::new(),
                cwd: "/".to_string(),
                pgroup: None,
                cgroup: None,
                service_grant: None,
                umask: 0o022,
                fds: BTreeMap::new(),
                dup_kfds: Vec::new(),
                close_kfds: Vec::new(),
                clear_cloexec_kfds: Vec::new(),
                signals: None,
                ctty: None,
                setsid: true,
                host_owned: true,
                host_uid: Some(0),
            },
            started + Duration::from_millis(40),
            Some(Arc::clone(&cancel)),
        );
        assert_eq!(res, Err(Errno::ETIMEDOUT));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "PrepareSpawn wait must be bounded by deadline"
        );
        assert!(
            cancel.load(Ordering::Acquire),
            "timed-out PrepareSpawn must mark cancellation flag for actor admission"
        );
        match rx.try_recv().unwrap() {
            KernelCmd::PrepareSpawn {
                deadline,
                cancel: cmd_cancel,
                reply,
                ..
            } => {
                assert!(deadline.is_some());
                assert!(cmd_cancel.unwrap().load(Ordering::Acquire));
                assert!(reply.is_closed());
            }
            _ => panic!("expected PrepareSpawn command"),
        }
    }

    #[test]
    fn close_storage_bounds_stalled_actor_and_preserves_distinct_outcomes() {
        // 1. Live but stalled actor -> distinct storage-close timeout outcome shared across callers.
        let (tx, _rx) = mpsc::unbounded_channel();
        let stalled_kernel = KernelClient {
            tx,
            wake: WakeBus::new(),
            ptys: PtyTable::new(Arc::new(|_, _| {}), Arc::new(|_, _, _| {})),
            futexes: os_kernel::futex::FutexTable::new(),
        };
        let started = Instant::now();
        let err = close_storage_with_timeouts(
            &stalled_kernel,
            Duration::from_millis(30),
            Duration::from_millis(40),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown must not hang on stalled actor"
        );
        assert_eq!(err, "timed out waiting for kernel actor to close storage");

        // 2. Grace loop Inspect stalls, then actor returns an explicit CowFs close error on Shutdown.
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let kernel2 = KernelClient {
            tx: tx2,
            wake: WakeBus::new(),
            ptys: PtyTable::new(Arc::new(|_, _| {}), Arc::new(|_, _, _| {})),
            futexes: os_kernel::futex::FutexTable::new(),
        };
        let worker = std::thread::spawn(move || {
            let mut held_inspect = Vec::new();
            while let Some(cmd) = rx2.blocking_recv() {
                match cmd {
                    KernelCmd::Kill { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    KernelCmd::Inspect { reply } => {
                        // Hold Inspect reply so the grace loop hits its deadline.
                        held_inspect.push(reply);
                    }
                    KernelCmd::Shutdown { reply } => {
                        let _ = reply.send(Err("cowfs close_clean: EIO".into()));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let started2 = Instant::now();
        let err2 = close_storage_with_timeouts(
            &kernel2,
            Duration::from_millis(40),
            Duration::from_millis(500),
        )
        .unwrap_err();
        worker.join().unwrap();
        assert!(started2.elapsed() < Duration::from_secs(1));
        assert_eq!(err2, "cowfs close_clean: EIO");

        // 3. Actor exits (channel closed) -> distinct actor-exited error.
        let (tx3, rx3) = mpsc::unbounded_channel();
        drop(rx3);
        let closed_kernel = KernelClient {
            tx: tx3,
            wake: WakeBus::new(),
            ptys: PtyTable::new(Arc::new(|_, _| {}), Arc::new(|_, _, _| {})),
            futexes: os_kernel::futex::FutexTable::new(),
        };
        let err3 = close_storage_with_timeouts(
            &closed_kernel,
            Duration::from_millis(40),
            Duration::from_millis(40),
        )
        .unwrap_err();
        assert_eq!(err3, "kernel actor exited before storage closed");
    }
}
