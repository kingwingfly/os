//! Ephemeral, isolated `SandboxInstance` execution for `os-native` kubelet pods (#84).
//!
//! Each attempt boots a brand-new `KernelActor` with:
//! - Isolated `LocalProcessTable` (PID 1 only, cgroup `memory.max` & `pids.max` enforced on `/`)
//! - Isolated `Vfs` + `MountNamespace` over an O(1)-forked `cowfs` root (`$STATE/kubelet-store/`)
//! - Minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom` ONLY — ZERO `/dev/vd0`,
//!   ZERO `/dev/loop*`, ZERO `/dev/display`, ZERO `/dev/input`, ZERO host devices!)
//! - Isolated `/proc` (PID 1 only), fresh `tmpfs` `/tmp`, strictly read-only `/input` (lazy
//!   range-verified OCI snapshot and/or remote snapshot with RAII RO pins), writable `cowfs` `/output`
//! - Explicit rejection of ELF (`\x7fELF`) binaries with `Errno::ENOEXEC`
//! - Wasmtime 51 `EpochTickerGuard` preemption (`< 200 ms` on cancel / timeout / self-fence)
//! - Guaranteed cleanup of ephemeral root/output volumes and remote pins on exit or abort.

use crate::cluster_http::{NativeOciTransport, NativeVolumeTransport};
use crate::dev_backend::{build_native_dev_backend, try_new_uuid_v4, try_random_hex};
use crate::export_host::NativeExportBridge;
use crate::kernel_actor::{
    KernelActor, NativeBootProfile, NativeCgroupBridge, NativeIoPaceControl, NativeVfsIoHook,
    now_timespec,
};
use crate::kernel_rpc::{GuestFdEntry, GuestFdKind, KernelClient, KernelCmd, WakeBus};
use crate::mount_host::MountHostServer;
use crate::overlay::{
    NativeCniAttachment, NativeOverlayConfig, NativeOverlayRuntime, NativeOverlaySwitch,
};
use crate::pipes::PipeHandle;
use crate::proc_runner::{EpochTickerGuard, WasmRuntime, spawn_process_thread_with_cancel};
use crate::pty::PtyTable;
use crate::signals::{NativeCgroupRuntime, SignalControl};
use abi::Errno;
use abi::contract::{InstanceIdentity, mount_flags};
use cowtree::{ForkRequest, HeadStore, VolumeId, WriterMode};
use os_core::permissions::Identity;
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::oci_client::OciClient;
use os_cowfs::{
    CowFs, CowFsConfig, CowFsOpenMode, OciTarImportOptions, OciTarLayerInput, RemoteVolumeStore,
    import_oci_tar_layers, open_oci_snapshot_cowfs, pull_cowfs_snapshot,
};
use os_kernel::accounts::LocalAccountStore;
use os_kernel::proc_table::{LocalProcessTable, ReexecSpec};
use os_oci::{
    COWFS_SNAPSHOT_ARTIFACT_TYPE, COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE, OciImageConfig,
    OciImageManifest, OciReference, parse_sha256_digest,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use vfs::cgroupfs::{CgroupBridge, CgroupFs};
use vfs::devfs::{DefaultDeviceBackend, DevPtsFs, DevTmpFs};
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::guidev::GuiDeviceRegistry;
use vfs::loopdev::LoopRegistry;
use vfs::memfs::MemFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::tundev::{TunPolicy, TunRegistry};
use vfs::unix_sock::UnixSocketTable;
use vfs::vblk::VblkRegistry;
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, Timespec,
    Vfs,
};

const SANDBOX_HOST_LABEL: &str = crate::kernel_actor::HOST_LABEL;
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_SUMMARY_BYTES: usize = 4 * 1024;

/// Reserved volume ID prefix for OCI-pulled image cache entries in `$STATE/kubelet-store/`
/// (`img:<sha256_hex>`).
pub const OCI_CACHE_VOLUME_PREFIX: &str = "img:";

/// Returns `true` if `volume` targets an internal OCI cache volume (or reserved sandbox volume
/// prefix) that MUST NOT be selected via `local:snapshot:` without OCI publisher re-authorization
/// against current trust (H3).
pub(crate) fn is_oci_cache_volume(volume: &str) -> bool {
    let lower = volume.to_ascii_lowercase();
    lower.starts_with(OCI_CACHE_VOLUME_PREFIX)
        || lower.starts_with("oci:")
        || lower.starts_with("sb-root-")
        || lower.starts_with("sb-out-")
}

/// Parsed OCI / remote / local snapshot reference accepted by `os-native` sandboxes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxRef {
    Oci { repo: String, reference: String },
    RemoteSnapshot { volume: String, snapshot: String },
    LocalSnapshot { volume: String, snapshot: String },
}

pub fn parse_sandbox_ref(raw: &str) -> Result<SandboxRef, Errno> {
    if raw.starts_with("oci:") {
        let parsed = OciReference::parse(raw).ok_or(Errno::EINVAL)?;
        Ok(SandboxRef::Oci {
            repo: parsed.repo,
            reference: parsed.reference,
        })
    } else if let Some(rest) = raw.strip_prefix("remote:snapshot:") {
        let (vol, snap) = rest.split_once('@').ok_or(Errno::EINVAL)?;
        if vol.is_empty() || snap.is_empty() {
            return Err(Errno::EINVAL);
        }
        Ok(SandboxRef::RemoteSnapshot {
            volume: vol.to_string(),
            snapshot: snap.to_string(),
        })
    } else if let Some(rest) = raw.strip_prefix("local:snapshot:") {
        let (vol, snap) = rest.split_once('@').ok_or(Errno::EINVAL)?;
        if vol.is_empty() || snap.is_empty() {
            return Err(Errno::EINVAL);
        }
        Ok(SandboxRef::LocalSnapshot {
            volume: vol.to_string(),
            snapshot: snap.to_string(),
        })
    } else {
        Err(Errno::EINVAL)
    }
}

/// Optional credentials for lazy OCI / remote-volume pulls and mounts inside a sandbox.
#[derive(Clone, Debug)]
pub struct SandboxRemoteAuth {
    pub base_url: String,
    pub storage_token: String,
    pub instance_id: String,
    pub attempt_deadline: Option<Instant>,
    /// Optional pre-loaded production Trust v3 anchor for OCI ML-DSA-87 referrer verification.
    pub trust: Option<os_image::Trust>,
    /// Optional external Trust v3 anchor file loaded via `crate::release::load_external_trust`
    /// outside `kubelet_store_dir` on every sandbox attempt.
    pub trust_path: Option<PathBuf>,
    /// Explicit dev/test opt-in allowing unsigned OCI artifacts when no trust anchor is configured.
    pub allow_unsigned_dev: bool,
    /// Optional TLS 1.3 client configuration (e.g. `os_strict` with pinned ML-DSA-87 CA).
    /// Defaults to [`crate::tls::default_third_party_tls_config`] when `None`.
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
}

fn resolve_sandbox_oci_trust(
    kubelet_store_dir: &Path,
    auth: &SandboxRemoteAuth,
) -> Result<(Option<os_image::Trust>, bool), Errno> {
    if let Some(path) = auth.trust_path.as_deref() {
        let trust = crate::release::load_external_trust(kubelet_store_dir, path)
            .map_err(|_| Errno::EACCES)?;
        return Ok((Some(trust), false));
    }
    if let Some(trust) = auth.trust.as_ref() {
        let has_release_pair = !trust.release_keys.is_empty() && !trust.release_slh_keys.is_empty();
        if trust.validate().is_err() || !has_release_pair {
            return Err(Errno::EACCES);
        }
        return Ok((Some(trust.clone()), false));
    }
    if auth.allow_unsigned_dev {
        return Ok((None, true));
    }
    Err(Errno::EACCES)
}

/// Complete specification for running a single sandboxed task attempt on `os-native`.
#[derive(Clone, Debug)]
pub struct SandboxRunSpec {
    pub kubelet_store_dir: PathBuf,
    pub workload_id: String,
    pub attempt_generation: u64,
    pub node_generation: u64,
    pub node_id: String,
    pub image_ref: String,
    pub entrypoint: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub input_ref: Option<String>,
    pub extra_inputs: BTreeMap<String, String>,
    pub remote_auth: Option<SandboxRemoteAuth>,
    pub memory_max_bytes: u64,
    pub pids_max: u32,
    pub cpu_max: Option<String>,
    pub cpu_weight: Option<u32>,
    pub io_max: Vec<String>,
    pub timeout: Duration,
    pub cancel_flag: Arc<AtomicBool>,
    pub cni_attachment: Option<NativeCniAttachment>,
    pub overlay_switch: Option<Arc<NativeOverlaySwitch>>,
}

/// Result of executing one ephemeral sandbox attempt.
#[derive(Clone, Debug)]
pub struct SandboxExecOutcome {
    pub exit_code: i32,
    pub signal: Option<u8>,
    pub timed_out: bool,
    pub canceled: bool,
    pub summary: Option<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Preserved `/output` `cowfs` volume ID (ONLY present on clean `exit_code == 0`!).
    /// Caller MUST delete it via `delete_kubelet_volume` after staging/publishing!
    pub output_volume: Option<String>,
}

/// Delete a volume from `$STATE/kubelet-store/` safely on a LocalSet.
pub fn delete_kubelet_volume(kubelet_store_dir: &Path, volume_id: &str) {
    let dir = kubelet_store_dir.to_path_buf();
    let vid = VolumeId(volume_id.to_string());
    let _ = std::thread::Builder::new()
        .name("os-sb-del".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                if let Ok(hs) = NativeSqliteHeadStore::open(&dir) {
                    let _ = hs.delete_volume(&vid).await;
                }
            });
        })
        .and_then(|h| h.join().map_err(|_| std::io::Error::other("join")));
}

/// Pull an OCI image (native `cowfs` snapshot OR standard OCI tar/tar+gzip image) into the
/// isolated `$STATE/kubelet-store/` cache as `img:<digest_hex>@base`, enforcing ML-DSA-87
/// referrer verification on both cache misses and cache hits unless `allow_unsigned_dev` is
/// explicitly enabled without a trust anchor.
#[allow(clippy::too_many_arguments)]
async fn ensure_oci_image_cached<T: os_cowfs::OciTransport>(
    head_store: &Rc<NativeSqliteHeadStore>,
    pack_store: &Rc<NativePackStore>,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    clock: Rc<dyn Fn() -> Timespec>,
) -> Result<(VolumeId, String), Errno> {
    // Verify ML-DSA-87 publisher referrer BEFORE any cache hit check so revoking a
    // publisher key in the active trust anchor immediately refuses previously cached snapshots.
    let (digest, raw_manifest_opt) = if let Some(t) = trust {
        let (verified_digest, _key_id) =
            os_cowfs::verify_pqc_referrers(client, repo, reference, t).await?;
        (verified_digest, None)
    } else if allow_unsigned_dev {
        let (digest, _mt, raw) = client.get_manifest(repo, reference).await?;
        (digest, Some(raw))
    } else {
        return Err(Errno::EACCES);
    };

    let hex = parse_sha256_digest(&digest).ok_or(Errno::EIO)?;
    let cache_vol = VolumeId(format!("img:{hex}"));
    let snap_name = "base".to_string();
    if head_store
        .get_snapshot(&cache_vol, &snap_name)
        .await
        .is_ok()
    {
        return Ok((cache_vol, snap_name));
    }

    let raw_manifest = match raw_manifest_opt {
        Some(raw) => raw,
        None => {
            let (fetched_digest, _mt, raw) = client.get_manifest(repo, &digest).await?;
            if fetched_digest != digest {
                return Err(Errno::EIO);
            }
            raw
        }
    };

    let val: serde_json::Value = os_image::parse(&raw_manifest).map_err(|_| Errno::EIO)?;
    let obj = val.as_object().ok_or(Errno::EIO)?;
    let is_cowfs_snapshot = if obj.contains_key("manifests") {
        obj.get("artifactType").and_then(|v| v.as_str()) == Some(COWFS_SNAPSHOT_ARTIFACT_TYPE)
    } else {
        let art_is_cowfs =
            obj.get("artifactType").and_then(|v| v.as_str()) == Some(COWFS_SNAPSHOT_ARTIFACT_TYPE);
        let cfg_is_cowfs = obj
            .get("config")
            .and_then(|c| c.get("mediaType"))
            .and_then(|v| v.as_str())
            == Some(COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE);
        art_is_cowfs || cfg_is_cowfs
    };

    let now = (clock)();
    if is_cowfs_snapshot {
        pull_cowfs_snapshot(
            client,
            repo,
            &digest,
            &**head_store,
            &**pack_store,
            &cache_vol,
            Some(&snap_name),
            now,
            trust,
            allow_unsigned_dev,
        )
        .await?;
    } else {
        // Standard OCI runnable image (tar / tar+gzip layers) — subject referrer already verified above.
        let manifest: OciImageManifest = serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
        let cfg_bytes = client.get_blob(repo, &manifest.config.digest).await?;
        let cfg: OciImageConfig = os_image::parse(&cfg_bytes).map_err(|_| Errno::EINVAL)?;
        let mut layer_blobs: Vec<Vec<u8>> = Vec::with_capacity(manifest.layers.len());
        for desc in &manifest.layers {
            let b = client.get_blob(repo, &desc.digest).await?;
            layer_blobs.push(b);
        }
        let inputs: Vec<OciTarLayerInput<'_>> = layer_blobs
            .iter()
            .enumerate()
            .map(|(idx, bytes)| OciTarLayerInput {
                bytes: bytes.as_slice(),
                expected_diff_id: cfg.rootfs.diff_ids.get(idx).map(String::as_str),
            })
            .collect();
        let opts = OciTarImportOptions::default(); // StrictConfined + SetuidPolicy::Reject
        import_oci_tar_layers(
            Rc::clone(head_store),
            Rc::clone(pack_store),
            cache_vol.clone(),
            &inputs,
            &opts,
            Some(&snap_name),
            CowFsConfig::local_native(clock),
        )
        .await?;
    }
    Ok((cache_vol, snap_name))
}

/// Pull an OCI image (native `cowfs` snapshot OR standard OCI tar/tar+gzip image) into the
/// isolated `$STATE/kubelet-store/` cache as `img:<digest_hex>@base`.
async fn ensure_image_cached(
    kubelet_store_dir: &Path,
    head_store: &Rc<NativeSqliteHeadStore>,
    pack_store: &Rc<NativePackStore>,
    image_ref: &str,
    remote_auth: Option<&SandboxRemoteAuth>,
    cancel_flag: &Arc<AtomicBool>,
    clock: Rc<dyn Fn() -> Timespec>,
) -> Result<(VolumeId, String), Errno> {
    match parse_sandbox_ref(image_ref)? {
        SandboxRef::LocalSnapshot { volume, snapshot } => {
            if is_oci_cache_volume(&volume) {
                return Err(Errno::EACCES);
            }
            let vid = VolumeId(volume);
            let _ = head_store.get_snapshot(&vid, &snapshot).await?;
            Ok((vid, snapshot))
        }
        SandboxRef::RemoteSnapshot { .. } => Err(Errno::EINVAL),
        SandboxRef::Oci { repo, reference } => {
            let auth = remote_auth.ok_or(Errno::EACCES)?;
            let (trust, allow_unsigned_dev) = resolve_sandbox_oci_trust(kubelet_store_dir, auth)?;
            let mut transport =
                NativeOciTransport::new(&auth.base_url, &auth.storage_token, &auth.instance_id);
            if let Some(cfg) = auth.tls_config.as_ref() {
                transport = transport.with_tls_config(Arc::clone(cfg));
            }
            if let Some(deadline) = auth.attempt_deadline {
                transport = transport.with_attempt_guard(Arc::clone(cancel_flag), deadline);
            }
            let transport = Rc::new(transport);
            let client = OciClient::new(&auth.base_url, transport);
            ensure_oci_image_cached(
                head_store,
                pack_store,
                &client,
                &repo,
                &reference,
                trust.as_ref(),
                allow_unsigned_dev,
                clock,
            )
            .await
        }
    }
}

async fn open_input_backing(
    kubelet_store_dir: &Path,
    raw_ref: &str,
    head_store: &Rc<NativeSqliteHeadStore>,
    pack_store: &Rc<NativePackStore>,
    remote_auth: Option<&SandboxRemoteAuth>,
    cancel_flag: &Arc<AtomicBool>,
    clock: Rc<dyn Fn() -> Timespec>,
) -> Result<Rc<MountBacking>, Errno> {
    match parse_sandbox_ref(raw_ref)? {
        SandboxRef::Oci { repo, reference } => {
            let auth = remote_auth.ok_or(Errno::EACCES)?;
            let (trust, allow_unsigned_dev) = resolve_sandbox_oci_trust(kubelet_store_dir, auth)?;
            let mut transport =
                NativeOciTransport::new(&auth.base_url, &auth.storage_token, &auth.instance_id);
            if let Some(cfg) = auth.tls_config.as_ref() {
                transport = transport.with_tls_config(Arc::clone(cfg));
            }
            if let Some(deadline) = auth.attempt_deadline {
                transport = transport.with_attempt_guard(Arc::clone(cancel_flag), deadline);
            }
            let transport = Rc::new(transport);
            let client = OciClient::new(&auth.base_url, transport);
            let fs = Rc::new(
                open_oci_snapshot_cowfs(
                    client,
                    &repo,
                    &reference,
                    CowFsConfig::local_native(clock),
                    trust.as_ref(),
                    allow_unsigned_dev,
                )
                .await?,
            );
            Ok(Rc::new(
                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_ceilings(true, true),
            ))
        }
        SandboxRef::RemoteSnapshot { volume, snapshot } => {
            let auth = remote_auth.ok_or(Errno::EACCES)?;
            let mut transport =
                NativeVolumeTransport::new(&auth.base_url, &auth.storage_token, &auth.instance_id);
            if let Some(cfg) = auth.tls_config.as_ref() {
                transport = transport.with_tls_config(Arc::clone(cfg));
            }
            if let Some(deadline) = auth.attempt_deadline {
                transport = transport.with_attempt_guard(Arc::clone(cancel_flag), deadline);
            }
            let vid = VolumeId(volume);
            let store = Rc::new(RemoteVolumeStore::new(vid.clone(), transport));
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(&store),
                    store,
                    vid,
                    CowFsOpenMode::Snapshot(snapshot),
                    CowFsConfig::local_native(clock),
                )
                .await?,
            );
            Ok(Rc::new(
                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_ceilings(true, true),
            ))
        }
        SandboxRef::LocalSnapshot { volume, snapshot } => {
            if is_oci_cache_volume(&volume) {
                return Err(Errno::EACCES);
            }
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(head_store),
                    Rc::clone(pack_store),
                    VolumeId(volume),
                    CowFsOpenMode::Snapshot(snapshot),
                    CowFsConfig::local_native(clock),
                )
                .await?,
            );
            Ok(Rc::new(
                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_ceilings(true, true),
            ))
        }
    }
}

/// Execute one completely isolated sandboxed attempt synchronously (blocking caller thread; wrap
/// with `tokio::task::spawn_blocking` from async callers).
pub fn run_sandbox_attempt_blocking(spec: SandboxRunSpec) -> Result<SandboxExecOutcome, Errno> {
    std::fs::create_dir_all(&spec.kubelet_store_dir).map_err(|_| Errno::EIO)?;
    let runtime = WasmRuntime::shared().map_err(|_| Errno::EIO)?;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<
        Result<
            (
                Arc<SignalControl>,
                crate::kernel_rpc::LoadedImage,
                String,
                String,
                Arc<os_kernel::futex::FutexTable>,
            ),
            Errno,
        >,
    >();
    let (done_tx, done_rx) =
        std::sync::mpsc::channel::<Result<(Option<String>, Option<String>), Errno>>();

    let wake = WakeBus::new();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
    let hook_tx = cmd_tx.clone();
    let hangup_tx = cmd_tx.clone();
    let ptys = PtyTable::new(
        Arc::new(move |pgrp, signal| {
            let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
        }),
        Arc::new(move |number, pgrp, sid| {
            let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
        }),
    );

    let actor_spec = spec.clone();
    let actor_wake = Arc::clone(&wake);
    let actor_ptys = Arc::clone(&ptys);

    let actor_thread = std::thread::Builder::new()
        .name(format!("os-sb-actor-{}", spec.workload_id))
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = ready_tx.send(Err(Errno::EIO));
                return;
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                match boot_sandbox_actor(&actor_spec, actor_wake, actor_ptys).await {
                    Ok((mut actor, pid1_sig, pid1_img, root_fork_vol, output_vol, output_fs)) => {
                        let futexes = Arc::clone(&actor.concurrency.futexes);
                        let _ = ready_tx.send(Ok((
                            pid1_sig,
                            pid1_img,
                            root_fork_vol.0.clone(),
                            output_vol.0.clone(),
                            futexes,
                        )));
                        // Run event loop until `Shutdown`.
                        let shutdown_reply = actor.run_sandbox_loop(cmd_rx).await;

                        // Read optional summary directly from `output_fs` (PID 1 has already exited
                        // its VFS process slot) & commit output volume before closing cleanly.
                        let mut summary: Option<String> = None;
                        {
                            let root_cred = Cred::root();
                            let out_root = output_fs.root();
                            let mut open_opts = vfs::OpenOptions::new();
                            open_opts.read(true);
                            if let Ok(ent) = output_fs
                                .lookup(&root_cred, &out_root, ".os-task-summary.txt")
                                .await
                                && let Ok(open_ref) =
                                    output_fs.open(&root_cred, &ent.handle, &open_opts).await
                            {
                                let mut buf = vec![0u8; MAX_SUMMARY_BYTES];
                                if let Ok(n) = output_fs.read_at(&open_ref, &mut buf, 0).await
                                    && n > 0
                                {
                                    buf.truncate(n);
                                    summary =
                                        Some(String::from_utf8_lossy(&buf).trim().to_string());
                                }
                                let _ = output_fs.release(&open_ref).await;
                            }
                        }
                        let commit_res = output_fs.commit_tx_group().await;
                        let hs = Rc::clone(&actor.head_store);
                        let closed = actor.close_all_cowfs_clean_with_retry().await;
                        if let Some(reply) = shutdown_reply {
                            let _ = reply.send(
                                commit_res
                                    .as_ref()
                                    .map_err(|e| format!("commit output: {e:?}"))
                                    .and(closed.clone()),
                            );
                        }
                        let commit_res = commit_res.and(closed.map_err(|_| Errno::EIO));
                        drop(output_fs);
                        drop(actor);
                        // Always delete ephemeral root fork volume!
                        let _ = hs.delete_volume(&root_fork_vol).await;
                        match commit_res {
                            Ok(_) => {
                                let _ = done_tx.send(Ok((summary, Some(output_vol.0))));
                            }
                            Err(e) => {
                                let _ = hs.delete_volume(&output_vol).await;
                                let _ = done_tx.send(Err(e));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            });
        })
        .map_err(|_| Errno::EIO)?;

    let (pid1_sig, pid1_img, _root_vol_id, output_vol_id, futexes) = match ready_rx.recv() {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => {
            let _ = actor_thread.join();
            return Err(e);
        }
        Err(_) => {
            let _ = actor_thread.join();
            return Err(Errno::EIO);
        }
    };

    let kernel = KernelClient {
        tx: cmd_tx,
        wake: Arc::clone(&wake),
        ptys,
        futexes,
    };

    let (stdout_r, stdout_w) = PipeHandle::pair();
    let (stderr_r, stderr_w) = PipeHandle::pair();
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

    let stdout_thread = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stdout_r.buf.read(&mut buf, false, || Ok(())) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let take = n.min(MAX_CAPTURE_BYTES.saturating_sub(out.len()));
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
        out
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stderr_r.buf.read(&mut buf, false, || Ok(())) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let take = n.min(MAX_CAPTURE_BYTES.saturating_sub(out.len()));
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
        out
    });

    let _epoch_ticker = EpochTickerGuard::start(runtime.engine.clone());
    let proc_handle = spawn_process_thread_with_cancel(
        1,
        pid1_sig,
        fds,
        pid1_img,
        0o022,
        None,
        kernel.clone(),
        Arc::clone(&runtime),
        Some(Arc::clone(&spec.cancel_flag)),
    );

    let deadline = Instant::now() + spec.timeout;
    let mut timed_out = false;
    let mut canceled = false;
    let mut exit_code = 0i32;
    let mut exit_sig: Option<u8> = None;

    loop {
        if spec.cancel_flag.load(Ordering::SeqCst) {
            canceled = true;
            let _ = kernel.try_call_sync(|reply| KernelCmd::Kill {
                pid: 1,
                target: "-1".to_string(),
                signal: 9,
                reply,
            });
            runtime.engine.increment_epoch();
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            spec.cancel_flag.store(true, Ordering::SeqCst);
            let _ = kernel.try_call_sync(|reply| KernelCmd::Kill {
                pid: 1,
                target: "-1".to_string(),
                signal: 9,
                reply,
            });
            runtime.engine.increment_epoch();
            break;
        }
        let seq = kernel.wake.current();
        if let Some(Ok(res)) = kernel.try_call_sync(|reply| KernelCmd::Waitpid {
            pid: 0,
            target: 1,
            options: 1, // WNOHANG
            host_reap: true,
            reply,
        }) && !res.nothing
        {
            if let Some(sig) = res.signal {
                exit_code = 128 + i32::from(sig);
                exit_sig = Some(sig);
            } else {
                exit_code = (res.status >> 8) & 0xff;
            }
            break;
        }
        if proc_handle.as_ref().is_some_and(|h| h.is_finished()) {
            // Reap final status if thread already finished.
            if let Some(Ok(res)) = kernel.try_call_sync(|reply| KernelCmd::Waitpid {
                pid: 0,
                target: 1,
                options: 1,
                host_reap: true,
                reply,
            }) && !res.nothing
            {
                if let Some(sig) = res.signal {
                    exit_code = 128 + i32::from(sig);
                    exit_sig = Some(sig);
                } else {
                    exit_code = (res.status >> 8) & 0xff;
                }
            }
            break;
        }
        kernel.wake.wait_since(seq, Duration::from_millis(15));
    }

    if canceled || timed_out {
        exit_code = 128 + 9;
        exit_sig = Some(9);
        // Bump epoch repeatedly until guest thread unwinds.
        for _ in 0..10 {
            runtime.engine.increment_epoch();
            if proc_handle.as_ref().is_none_or(|h| h.is_finished()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    if let Some(h) = proc_handle
        && let Ok((code, sig)) = h.join()
        && !canceled
        && !timed_out
    {
        exit_code = code;
        exit_sig = sig;
    }
    drop(_epoch_ticker);

    let _ = kernel.try_call_sync(|reply| KernelCmd::Shutdown { reply });
    let _ = actor_thread.join();

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();

    let (summary, committed_out_vol) = done_rx.recv().map_err(|_| Errno::EIO)??;

    let keep_output = exit_code == 0 && !canceled && !timed_out;
    let output_volume = if keep_output {
        committed_out_vol
    } else {
        delete_kubelet_volume(&spec.kubelet_store_dir, &output_vol_id);
        None
    };

    Ok(SandboxExecOutcome {
        exit_code,
        signal: exit_sig,
        timed_out,
        canceled,
        summary,
        stdout,
        stderr,
        output_volume,
    })
}

async fn boot_sandbox_actor(
    spec: &SandboxRunSpec,
    wake: Arc<WakeBus>,
    ptys: Arc<PtyTable>,
) -> Result<
    (
        KernelActor,
        Arc<SignalControl>,
        crate::kernel_rpc::LoadedImage,
        VolumeId,
        VolumeId,
        Rc<CowFs<NativeSqliteHeadStore, NativePackStore>>,
    ),
    Errno,
> {
    let head_store = Rc::new(NativeSqliteHeadStore::open(&spec.kubelet_store_dir)?);
    let pack_store = Rc::new(NativePackStore::open(&spec.kubelet_store_dir)?);
    let clock: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
    let clock_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
        let ts = now_timespec();
        (ts.sec, ts.nsec)
    });
    let boot_ts = (clock)();

    // 1. Pull/cache image in isolated `$STATE/kubelet-store/` and O(1) fork ephemeral rootfs.
    let (img_vol, img_snap) = ensure_image_cached(
        &spec.kubelet_store_dir,
        &head_store,
        &pack_store,
        &spec.image_ref,
        spec.remote_auth.as_ref(),
        &spec.cancel_flag,
        Rc::clone(&clock),
    )
    .await?;

    let suffix = try_random_hex(4)?;
    let root_fork_vol = VolumeId(format!(
        "sb-root-{}-{}-{suffix}",
        spec.workload_id, spec.attempt_generation
    ));
    let output_vol = VolumeId(format!(
        "sb-out-{}-{}-{suffix}",
        spec.workload_id, spec.attempt_generation
    ));

    let img_snap_rec = head_store.get_snapshot(&img_vol, &img_snap).await?;
    head_store
        .fork_volume(&ForkRequest {
            source_volume: img_vol,
            source_snapshot: Some(img_snap),
            source_root: img_snap_rec.root,
            new_volume: root_fork_vol.clone(),
            created_at: boot_ts,
            ephemeral_if_unmodified: false,
        })
        .await?;

    let root_fs = match CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        root_fork_vol.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::local_native(Rc::clone(&clock)),
    )
    .await
    {
        Ok(fs) => Rc::new(fs),
        Err(e) => {
            let _ = head_store.delete_volume(&root_fork_vol).await;
            return Err(e);
        }
    };

    // Ensure mountpoints exist on the forked rootfs.
    {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root_h = root_fs.root();
        for dir in ["dev", "proc", "tmp", "input", "output", "sys"] {
            if root_fs.lookup(&root_cred, &root_h, dir).await.is_err() {
                let _ = root_fs.mkdir(&root_cred, &root_h, dir, 0o755).await;
            }
        }
        if let Ok(sys_ent) = root_fs.lookup(&root_cred, &root_h, "sys").await {
            let fs_ent = match root_fs.lookup(&root_cred, &sys_ent.handle, "fs").await {
                Ok(e) => Ok(e),
                Err(_) => root_fs.mkdir(&root_cred, &sys_ent.handle, "fs", 0o755).await,
            };
            if let Ok(fs_ent) = fs_ent
                && root_fs.lookup(&root_cred, &fs_ent.handle, "cgroup").await.is_err()
            {
                let _ = root_fs
                    .mkdir(&root_cred, &fs_ent.handle, "cgroup", 0o755)
                    .await;
            }
        }
    }

    // Format fresh writable `/output` cowfs volume.
    if let Err(e) = CowFs::format_volume(
        &*head_store,
        &*pack_store,
        output_vol.clone(),
        0,
        0,
        0o755,
        boot_ts,
    )
    .await
    {
        let _ = root_fs.close_clean().await;
        let _ = head_store.delete_volume(&root_fork_vol).await;
        return Err(e);
    }

    let output_fs = match CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        output_vol.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::local_native(Rc::clone(&clock)),
    )
    .await
    {
        Ok(fs) => Rc::new(fs),
        Err(e) => {
            let _ = root_fs.close_clean().await;
            let _ = head_store.delete_volume(&root_fork_vol).await;
            let _ = head_store.delete_volume(&output_vol).await;
            return Err(e);
        }
    };

    let setup_res: Result<
        (
            KernelActor,
            Arc<SignalControl>,
            crate::kernel_rpc::LoadedImage,
        ),
        Errno,
    > = async {
        let sandbox_instance_id = try_new_uuid_v4()?;

        // 2. Isolated `LocalProcessTable` with `memory.max` & `pids.max` enforced on `/`.
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: sandbox_instance_id.clone(),
                host: SANDBOX_HOST_LABEL.to_string(),
            },
            boot_ts.sec,
        )));
        let root_ident = Identity {
            id: 0,
            group: 0,
            groups: BTreeSet::from([0]),
        };
        {
            let mut tbl = proc_table.borrow_mut();
            let seg: String = spec
                .workload_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                        c
                    } else {
                        '-'
                    }
                })
                .take(64)
                .collect();
            let workload_cg = format!(
                "/cluster/{}",
                if seg.is_empty() { "workload" } else { &seg }
            );
            let _ = tbl.cgroup_create(&root_ident, None, &workload_cg, None, None);
            for target_cg in ["/", workload_cg.as_str()] {
                if spec.memory_max_bytes > 0 {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "memory.max",
                        &spec.memory_max_bytes.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| e.errno)?;
                }
                if spec.pids_max > 0 {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "pids.max",
                        &spec.pids_max.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| e.errno)?;
                }
                if let Some(cpu_max) = spec.cpu_max.as_deref() {
                    tbl.cgroup_set(&root_ident, target_cg, "cpu.max", cpu_max, boot_ts.sec)
                        .map_err(|e| e.errno)?;
                }
                if let Some(cpu_weight) = spec.cpu_weight {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "cpu.weight",
                        &cpu_weight.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| e.errno)?;
                }
                for io_line in &spec.io_max {
                    tbl.cgroup_set(&root_ident, target_cg, "io.max", io_line, boot_ts.sec)
                        .map_err(|e| e.errno)?;
                }
            }
            tbl.boot_init(SANDBOX_HOST_LABEL, boot_ts.sec)
                .map_err(|e| e.errno)?;
        }

        // Build clean task argv and environment (ZERO host env/tokens!).
        let mut argv = Vec::with_capacity(1 + spec.args.len());
        argv.push(spec.entrypoint.clone());
        argv.extend(spec.args.iter().cloned());

        let mut env_map = BTreeMap::new();
        for (k, v) in &spec.env {
            env_map.insert(k.clone(), v.clone());
        }
        env_map.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env_map.insert("HOME".to_string(), "/tmp".to_string());
        env_map.insert("OS_TASK_SDK_VERSION".to_string(), "1".to_string());
        env_map.insert("OS_TASK_WORKLOAD_ID".to_string(), spec.workload_id.clone());
        env_map.insert(
            "OS_TASK_ATTEMPT_GEN".to_string(),
            spec.attempt_generation.to_string(),
        );
        env_map.insert("OS_TASK_NODE_ID".to_string(), spec.node_id.clone());
        env_map.insert(
            "OS_TASK_NODE_GEN".to_string(),
            spec.node_generation.to_string(),
        );
        env_map.insert("OS_TASK_INPUT_DIR".to_string(), "/input".to_string());
        env_map.insert("OS_TASK_OUTPUT_DIR".to_string(), "/output".to_string());
        let env_vec: Vec<String> = env_map
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();

        {
            let mut tbl = proc_table.borrow_mut();
            let _ = tbl
                .reexec(
                    SANDBOX_HOST_LABEL,
                    1,
                    ReexecSpec {
                        path: spec.entrypoint.clone(),
                        argv: argv.clone(),
                        env: env_vec.clone(),
                        cwd: Some("/".to_string()),
                        runtime: Some("resources-v1".to_string()),
                        cloud_access: false,
                        new_remote: None,
                    },
                    boot_ts.sec,
                )
                .map_err(|e| e.errno)?;
        }

        // 3. Isolated VFS booted directly on the forked root `CowFs`.
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock_pair)));
        let root_backing = Rc::new(MountBacking::new(
            Rc::clone(&root_fs) as Rc<dyn Filesystem>,
            FsType::Cowfs,
        ));
        let vfs = Vfs::boot(&sandbox_instance_id, root_backing, "sandbox-root", factory).await?;

        // Wire sandbox-local `/proc` hooks ONLY (never host processes!).
        {
            let pt1 = Rc::clone(&proc_table);
            vfs.set_proc_snapshot_hook(Rc::new(move |pid| {
                let tbl = pt1.try_borrow().ok()?;
                let snap = tbl.proc_snapshot(pid)?;
                Some(ProcMetaSnapshot {
                    ppid: snap.ppid,
                    pgid: snap.pgid,
                    sid: snap.sid,
                    uid: snap.uid,
                    gid: snap.gid,
                    state: snap.state,
                    cgroup: snap.cgroup,
                    comm: snap.comm,
                    argv: snap.argv,
                    start_ticks: snap.started_ticks,
                    tty: snap.tty,
                    tty_fds: snap.tty_fds,
                })
            }));
            let pt2 = Rc::clone(&proc_table);
            vfs.set_proc_list_hook(Rc::new(move || {
                pt2.try_borrow()
                    .map(|tbl| tbl.all_pids())
                    .unwrap_or_default()
            }));
            let pt_t = Rc::clone(&proc_table);
            vfs.set_proc_threads_hook(Rc::new(move |pid| {
                pt_t.try_borrow()
                    .map(|tbl| tbl.live_tids(pid))
                    .unwrap_or_else(|_| vec![pid])
            }));
            let pt3 = Rc::clone(&proc_table);
            let clk = Rc::clone(&clock);
            vfs.set_uptime_hook(Rc::new(move || {
                pt3.try_borrow()
                    .map(|tbl| tbl.uptime_secs((clk)().sec))
                    .unwrap_or(0)
            }));
        }

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 4. Isolated `/proc` (PID 1 only).
        let proc_fs = Rc::new(ProcFs::new(
            FsId("proc:sandbox".to_string()),
            boot_ts,
            EmptyProcProvider,
        ));
        proc_fs.bind_bridge(vfs.proc_bridge());
        let proc_backing = Rc::new(
            MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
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

        // 5. Minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom` ONLY!).
        let vblk = Rc::new(VblkRegistry::new());
        let loop_reg = LoopRegistry::new();
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let gui_reg = GuiDeviceRegistry::new(
            Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
            Rc::clone(&gui_caller),
        );
        let has_cni = spec.cni_attachment.is_some();
        let overlay_cfg = NativeOverlayConfig {
            cni_attachment: spec.cni_attachment.clone(),
            shared_switch: spec.overlay_switch.clone(),
            ..NativeOverlayConfig::default()
        };
        let (overlay, tun_sink) = NativeOverlayRuntime::new(overlay_cfg, Arc::clone(&wake));
        let tun_reg = Rc::new(TunRegistry::with_policy(
            tun_sink,
            Rc::clone(&gui_caller),
            TunPolicy {
                allow_root_open: has_cni,
            },
        ));
        overlay.bind_tun_registry(&tun_reg);
        let dev_backend = build_native_dev_backend(loop_reg.clone(), gui_reg, Rc::clone(&tun_reg));
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:sandbox".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            dev_backend,
        ));
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let tun_reg = Rc::clone(&dev_fs.backend().registry);
        {
            strip_sandbox_dev_nodes(&dev_fs, &root_cred).await;
            if has_cni {
                let _ = dev_fs.register_tun_device();
            }
        }
        let dev_backing = Rc::new(MountBacking::new(
            Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
            FsType::DevTmpFs,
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
            FsId("devpts:sandbox".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            DefaultDeviceBackend,
        ));

        // 6. Fresh `/tmp` (`tmpfs`, `01777`).
        let tmp_fs = Rc::new(MemFs::new(
            FsId("tmpfs:sandbox-tmp".to_string()),
            2,
            0,
            0,
            0o1777,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let tmp_backing = Rc::new(MountBacking::new(
            tmp_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            tmp_backing,
            None,
            "tmpfs",
            "/tmp",
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;

        // 7. Strictly read-only `/input` (lazy OCI snapshot, remote snapshot, and/or extra_inputs).
        let ro_flags = MountFlags {
            rdonly: true,
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        };
        let ro_raw = mount_flags::MS_RDONLY
            | mount_flags::MS_NOSUID
            | mount_flags::MS_NODEV
            | mount_flags::MS_NOEXEC;
        if spec.extra_inputs.is_empty() {
            let input_backing = if let Some(ref inp) = spec.input_ref {
                open_input_backing(
                    &spec.kubelet_store_dir,
                    inp,
                    &head_store,
                    &pack_store,
                    spec.remote_auth.as_ref(),
                    &spec.cancel_flag,
                    Rc::clone(&clock),
                )
                .await?
            } else {
                let empty = Rc::new(MemFs::new(
                    FsId("tmpfs:sandbox-input-empty".to_string()),
                    3,
                    0,
                    0,
                    0o555,
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                ));
                Rc::new(
                    MountBacking::new(empty as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, true),
                )
            };
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                input_backing,
                None,
                "sandbox-input",
                "/input",
                ro_flags,
                ro_raw,
                None,
            )
            .await?;
        } else {
            let inp_dir = Rc::new(MemFs::new(
                FsId("tmpfs:sandbox-input-dir".to_string()),
                3,
                0,
                0,
                0o555,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            ));
            let inp_root = inp_dir.root();
            if spec.input_ref.is_some() {
                inp_dir
                    .mkdir(&root_cred, &inp_root, "primary", 0o555)
                    .await?;
            }
            for name in spec.extra_inputs.keys() {
                if name.is_empty()
                    || name.len() > 64
                    || name == "."
                    || name == ".."
                    || name == "primary"
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                {
                    return Err(Errno::EINVAL);
                }
                inp_dir.mkdir(&root_cred, &inp_root, name, 0o555).await?;
            }
            let dir_backing = Rc::new(
                MountBacking::new(inp_dir as Rc<dyn Filesystem>, FsType::TmpFs)
                    .with_ceilings(true, true),
            );
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                dir_backing,
                None,
                "sandbox-input",
                "/input",
                ro_flags,
                ro_raw,
                None,
            )
            .await?;
            if let Some(ref inp) = spec.input_ref {
                let b = open_input_backing(
                    &spec.kubelet_store_dir,
                    inp,
                    &head_store,
                    &pack_store,
                    spec.remote_auth.as_ref(),
                    &spec.cancel_flag,
                    Rc::clone(&clock),
                )
                .await?;
                vfs.mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    b,
                    None,
                    "sandbox-input-primary",
                    "/input/primary",
                    ro_flags,
                    ro_raw,
                    None,
                )
                .await?;
            }
            for (name, extra_ref) in &spec.extra_inputs {
                let b = open_input_backing(
                    &spec.kubelet_store_dir,
                    extra_ref,
                    &head_store,
                    &pack_store,
                    spec.remote_auth.as_ref(),
                    &spec.cancel_flag,
                    Rc::clone(&clock),
                )
                .await?;
                vfs.mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    b,
                    None,
                    &format!("sandbox-input-{name}"),
                    &format!("/input/{name}"),
                    ro_flags,
                    ro_raw,
                    None,
                )
                .await?;
            }
        }

        // 8. Writable `/output` (`cowfs`).
        let out_backing = Rc::new(MountBacking::new(
            Rc::clone(&output_fs) as Rc<dyn Filesystem>,
            FsType::Cowfs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            out_backing,
            None,
            "sandbox-output",
            "/output",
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

        let cgroup_rt = NativeCgroupRuntime::new();
        let io_pace = Rc::new(NativeIoPaceControl::default());
        let pid1_sig = SignalControl::new();
        pid1_sig.bind_cgroup_runtime(Arc::clone(&cgroup_rt));
        let sig_ctrls = Rc::new(RefCell::new(HashMap::from([(1, Arc::clone(&pid1_sig))])));
        cgroup_rt.sync_from_table(&proc_table.borrow());

        vfs.set_io_hook(Rc::new(NativeVfsIoHook {
            proc_table: Rc::clone(&proc_table),
            cgroup_rt: Arc::clone(&cgroup_rt),
            pace: Rc::clone(&io_pace),
        }));
        let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(NativeCgroupBridge {
            proc_table: Rc::clone(&proc_table),
            sig_ctrls: Rc::clone(&sig_ctrls),
            cgroup_rt: Arc::clone(&cgroup_rt),
            wake: Arc::clone(&wake),
        });
        let cg_fs = Rc::new(CgroupFs::new(
            FsId("cgroup2".to_string()),
            boot_ts,
            cg_bridge,
        ));
        let cg_backing = Rc::new(
            MountBacking::new(cg_fs as Rc<dyn Filesystem>, FsType::Cgroup2)
                .with_ceilings(true, true),
        );
        let _ = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                cg_backing,
                None,
                "cgroup2",
                "/sys/fs/cgroup",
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

        let cowfs_mounts = Rc::new(RefCell::new(vec![
            Rc::clone(&root_fs),
            Rc::clone(&output_fs),
        ]));
        let root_cowfs = Rc::new(RefCell::new(Some(Rc::clone(&root_fs))));
        let root_volume_uuid = Rc::new(RefCell::new(Some(root_fork_vol.0.clone())));

        let actor = KernelActor {
            instance_id: sandbox_instance_id,
            state_dir: spec.kubelet_store_dir.clone(),
            release: None,
            boot_profile: NativeBootProfile::default(),
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store: Rc::clone(&head_store),
            pack_store: Rc::clone(&pack_store),
            cowfs_mounts,
            raw_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
            #[cfg(test)]
            fail_detached_dm_close_clean: std::cell::Cell::new(None),
            root_cowfs,
            root_block_fs: Rc::new(RefCell::new(None)),
            esp_volume: Rc::new(RefCell::new(None)),
            root_volume_uuid,
            sysroot_pin_ctx: Default::default(),
            ext: crate::ext_ctl::NativeExtController::default(),
            homed: crate::homed_ctl::NativeHomedController::default(),
            boot_ctl: crate::boot_ctl::NativeBootCtlController::new(spec.kubelet_store_dir.clone()),
            tpm_ctl: crate::tpm_ctl::NativeTpmCtlController::software_only(
                spec.kubelet_store_dir.clone(),
            ),
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: true,
            boot_volatile_mode: false,
            stage1_extra_fs: None,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            gui_state: crate::gui_host::NativeGuiState::default(),
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::default(),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384: None,
            init_pids: HashSet::new(),
            init_sha384: None,
            kubelet_pids: HashSet::new(),
            kubelet_sha384: None,
            netd_pids: HashSet::new(),
            netd_sha384: None,
            trusted_gui_digests: HashMap::new(),
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls,
            cgroup_rt,
            io_pace,
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock,
            concurrency: crate::io_uring_actor::NativeConcurrencyRuntime::new(),
            closed: false,
        };

        // 9. Resolve & load entrypoint executable (rejects `\x7fELF` with `Errno::ENOEXEC`!).
        let pid1_img = actor
            .load_executable_pub(1, &spec.entrypoint, argv, env_vec, false)
            .await?;

        Ok((actor, pid1_sig, pid1_img))
    }
    .await;

    match setup_res {
        Ok((actor, sig, img)) => Ok((actor, sig, img, root_fork_vol, output_vol, output_fs)),
        Err(e) => {
            let _ = root_fs.close_clean().await;
            let _ = output_fs.close_clean().await;
            let _ = head_store.delete_volume(&root_fork_vol).await;
            let _ = head_store.delete_volume(&output_vol).await;
            Err(e)
        }
    }
}

/// Strip host/control device nodes and shared memory/mqueue directories from a sandbox `/dev`
/// (`R2-M24`), leaving ONLY safe virtual devices (`null`, `zero`, `full`, `random`, `urandom`).
async fn strip_sandbox_dev_nodes<D: vfs::devfs::DeviceBackend>(
    dev_fs: &DevTmpFs<D>,
    root_cred: &Cred,
) {
    let dev_root = dev_fs.root();
    for drop_name in [
        "tty",
        "console",
        "ptmx",
        "system",
        "cloud-ctl",
        "ext-ctl",
        "homed-ctl",
        "boot-ctl",
        "tpm-ctl",
    ] {
        let _ = dev_fs.unlink(root_cred, &dev_root, drop_name).await;
    }
    for drop_dir in ["pts", "shm", "mqueue"] {
        let _ = dev_fs.rmdir(root_cred, &dev_root, drop_dir).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::{OpenOptions, WriteAt};
    use os_cowfs::{OciHttpReply, OciPushOptions, OciTransport, attach_pqc_signature, oci_sha256, push_cowfs_snapshot};
    use os_oci::{OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OciDescriptor, OciImageIndex};
    use vfs::BoxFuture;

    #[derive(Clone)]
    struct MockManifest {
        media_type: String,
        artifact_type: Option<String>,
        subject_digest: Option<String>,
        annotations: Option<BTreeMap<String, String>>,
        bytes: Vec<u8>,
    }

    #[derive(Default)]
    struct MockOciReg {
        blobs: RefCell<HashMap<String, Vec<u8>>>,
        manifests: RefCell<HashMap<(String, String), MockManifest>>,
        tags: RefCell<HashMap<(String, String), String>>,
        blob_gets: RefCell<Vec<String>>,
    }

    impl OciTransport for MockOciReg {
        fn request<'a>(
            &'a self,
            method: &'a str,
            url: &'a str,
            headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, OciHttpReply> {
            Box::pin(async move {
                let path_and_q = url.strip_prefix("http://mock.invalid").unwrap_or(url);
                let (path, query) = path_and_q.split_once('?').unwrap_or((path_and_q, ""));
                let reply = |status: u16, hdrs: Vec<(&str, String)>, body: Vec<u8>| OciHttpReply {
                    status,
                    headers: hdrs.into_iter().map(|(k, v)| (k.into(), v)).collect(),
                    body,
                };
                if path == "/v2" || path == "/v2/" {
                    return Ok(reply(200, vec![], b"{}".to_vec()));
                }
                let rest = path.strip_prefix("/v2/").ok_or(Errno::ENOENT)?;
                if let Some(repo) = rest
                    .strip_suffix("/blobs/uploads/")
                    .or_else(|| rest.strip_suffix("/blobs/uploads"))
                    && method == "POST"
                {
                    let digest = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("digest="))
                        .ok_or(Errno::EINVAL)?
                        .replace("%3A", ":")
                        .replace("%3a", ":");
                    self.blobs.borrow_mut().insert(digest.clone(), body.to_vec());
                    return Ok(reply(
                        201,
                        vec![
                            ("Location", format!("/v2/{repo}/blobs/{digest}")),
                            ("Docker-Content-Digest", digest),
                        ],
                        Vec::new(),
                    ));
                }
                if let Some((_repo, digest)) = rest.rsplit_once("/blobs/") {
                    let blobs = self.blobs.borrow();
                    let Some(blob) = blobs.get(digest) else {
                        return Ok(reply(404, vec![], b"{}".to_vec()));
                    };
                    if method == "HEAD" {
                        return Ok(reply(
                            200,
                            vec![
                                ("Content-Length", blob.len().to_string()),
                                ("Docker-Content-Digest", digest.into()),
                            ],
                            Vec::new(),
                        ));
                    }
                    if method == "GET" {
                        self.blob_gets.borrow_mut().push(digest.to_string());
                        if let Some((_, range)) = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                        {
                            let spec = range.strip_prefix("bytes=").ok_or(Errno::EINVAL)?;
                            let (s, e) = spec.split_once('-').ok_or(Errno::EINVAL)?;
                            let start: usize = s.parse().map_err(|_| Errno::EINVAL)?;
                            let end: usize = e.parse().map_err(|_| Errno::EINVAL)?;
                            let slice = blob[start..=end].to_vec();
                            return Ok(reply(
                                206,
                                vec![
                                    ("Content-Length", slice.len().to_string()),
                                    (
                                        "Content-Range",
                                        format!("bytes {start}-{end}/{}", blob.len()),
                                    ),
                                    ("Docker-Content-Digest", digest.into()),
                                ],
                                slice,
                            ));
                        }
                        return Ok(reply(
                            200,
                            vec![
                                ("Content-Length", blob.len().to_string()),
                                ("Docker-Content-Digest", digest.into()),
                            ],
                            blob.clone(),
                        ));
                    }
                }
                if let Some((repo, subject_digest)) = rest.rsplit_once("/referrers/")
                    && method == "GET"
                {
                    let filter_at = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("artifactType="))
                        .map(|v| v.replace("%2B", "+").replace("%2F", "/").replace("%2f", "/"));
                    let manifests = self.manifests.borrow();
                    let mut descs = Vec::new();
                    for ((r, d), m) in manifests.iter() {
                        if r == repo && m.subject_digest.as_deref() == Some(subject_digest) {
                            if let Some(ref want) = filter_at
                                && m.artifact_type.as_deref() != Some(want.as_str())
                            {
                                continue;
                            }
                            descs.push(OciDescriptor {
                                media_type: m.media_type.clone(),
                                digest: d.clone(),
                                size: m.bytes.len() as u64,
                                urls: None,
                                annotations: m.annotations.clone(),
                                artifact_type: m.artifact_type.clone(),
                                platform: None,
                                data: None,
                            });
                        }
                    }
                    let idx = OciImageIndex {
                        schema_version: 2,
                        media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
                        artifact_type: None,
                        manifests: descs,
                        subject: None,
                        annotations: None,
                    };
                    return Ok(reply(
                        200,
                        vec![("Content-Type", OCI_IMAGE_INDEX_MEDIA_TYPE.into())],
                        serde_json::to_vec(&idx).unwrap(),
                    ));
                }
                if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
                    if method == "PUT" {
                        let digest = oci_sha256(body).to_prefixed();
                        let mt = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.clone())
                            .unwrap_or_else(|| OCI_IMAGE_MANIFEST_MEDIA_TYPE.into());
                        let val: serde_json::Value =
                            os_image::parse(body).map_err(|_| Errno::EINVAL)?;
                        let (artifact_type, subject_digest, annotations) =
                            if val.get("manifests").is_some() {
                                let idx: OciImageIndex =
                                    serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
                                (
                                    idx.artifact_type,
                                    idx.subject.map(|s| s.digest),
                                    idx.annotations,
                                )
                            } else {
                                let m: OciImageManifest =
                                    serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
                                (
                                    m.effective_artifact_type().map(str::to_owned),
                                    m.subject.map(|s| s.digest),
                                    m.annotations,
                                )
                            };
                        self.manifests.borrow_mut().insert(
                            (repo.into(), digest.clone()),
                            MockManifest {
                                media_type: mt,
                                artifact_type,
                                subject_digest,
                                annotations,
                                bytes: body.to_vec(),
                            },
                        );
                        if !reference.starts_with("sha256:") {
                            self.tags
                                .borrow_mut()
                                .insert((repo.into(), reference.into()), digest.clone());
                        }
                        return Ok(reply(201, vec![("Docker-Content-Digest", digest)], Vec::new()));
                    }
                    if method == "GET" {
                        let digest = if reference.starts_with("sha256:") {
                            reference.to_string()
                        } else {
                            let Some(d) = self
                                .tags
                                .borrow()
                                .get(&(repo.into(), reference.into()))
                                .cloned()
                            else {
                                return Ok(reply(404, vec![], b"{}".to_vec()));
                            };
                            d
                        };
                        let manifests = self.manifests.borrow();
                        let Some(m) = manifests.get(&(repo.into(), digest.clone())) else {
                            return Ok(reply(404, vec![], b"{}".to_vec()));
                        };
                        return Ok(reply(
                            200,
                            vec![
                                ("Content-Type", m.media_type.clone()),
                                ("Docker-Content-Digest", digest),
                            ],
                            m.bytes.clone(),
                        ));
                    }
                }
                Ok(reply(404, vec![], b"{}".to_vec()))
            })
        }
    }

    fn sign_manifest(seed: &[u8; 32], subject_bytes: &[u8]) -> (os_image::Trust, String, Vec<u8>) {
        let pk = os_image::mldsa87_public_key_from_seed(seed);
        let slh_sk = crate::release::test_slh_secret_key(seed[0]);
        let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
        let mut trust = os_image::Trust::default();
        let key_id = trust.add_release_key(&pk).unwrap();
        trust.add_release_slh_key(&slh_pk).unwrap();
        let sig = os_image::sign_dual_v4(
            os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4,
            subject_bytes,
            seed,
            &slh_sk,
        )
        .unwrap();
        let sig_json = serde_json::to_vec(&sig).unwrap();
        (trust, key_id, sig_json)
    }

    fn base_auth() -> SandboxRemoteAuth {
        SandboxRemoteAuth {
            base_url: "http://mock.invalid".into(),
            storage_token: "tok".into(),
            instance_id: "inst".into(),
            attempt_deadline: None,
            trust: None,
            trust_path: None,
            allow_unsigned_dev: false,
            tls_config: None,
        }
    }

    #[test]
    fn resolve_sandbox_oci_trust_uses_external_anchor_and_fails_closed() {
        let base = std::env::temp_dir().join(format!(
            "os-native-oci-trust-resolve-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let store_dir = base.join("kubelet-store");
        let anchor_dir = base.join("anchor");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::create_dir_all(&anchor_dir).unwrap();

        let (trust, _, _) = sign_manifest(&[0x71u8; 32], b"probe");
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        let ext_path = anchor_dir.join("trust.json");
        let in_store_path = store_dir.join("trust.json");
        std::fs::write(&ext_path, &trust_bytes).unwrap();
        std::fs::write(&in_store_path, &trust_bytes).unwrap();

        // 1. Default auth (no trust, allow_unsigned_dev=false) fails closed.
        assert_eq!(
            resolve_sandbox_oci_trust(&store_dir, &base_auth()),
            Err(Errno::EACCES)
        );

        // 2. External trust file outside kubelet_store_dir succeeds via load_external_trust.
        let mut ext_auth = base_auth();
        ext_auth.trust_path = Some(ext_path);
        assert_eq!(
            resolve_sandbox_oci_trust(&store_dir, &ext_auth),
            Ok((Some(trust.clone()), false))
        );

        // 3. Trust file inside kubelet_store_dir is rejected by load_external_trust (EACCES).
        let mut inside_auth = base_auth();
        inside_auth.trust_path = Some(in_store_path);
        inside_auth.allow_unsigned_dev = true;
        assert_eq!(
            resolve_sandbox_oci_trust(&store_dir, &inside_auth),
            Err(Errno::EACCES)
        );

        // 4. Explicit dev flag with no trust anchor permits unsigned mode.
        let mut dev_auth = base_auth();
        dev_auth.allow_unsigned_dev = true;
        assert_eq!(
            resolve_sandbox_oci_trust(&store_dir, &dev_auth),
            Ok((None, true))
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn oci_cache_rechecks_trust_on_hit_rejects_unsigned_and_revoked_and_allows_dev() {
        let base = std::env::temp_dir().join(format!(
            "os-native-oci-cache-trust-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let cache_dir = base.join("kubelet-store");
        let anchor_dir = base.join("anchor");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&anchor_dir).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let src_hs = Rc::new(NativeSqliteHeadStore::open(&src_dir).unwrap());
            let src_ps = Rc::new(NativePackStore::open(&src_dir).unwrap());
            let src_vol = VolumeId("src-native-oci".into());
            let lin = cowtree::generate_lineage_id().unwrap();
            let dek = cowtree::VolumeDek::generate().unwrap();
            let mut kr = cowtree::LineageKeyring::new();
            kr.insert(lin, 1, dek).unwrap();
            let enc_ctx =
                cowtree::VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
            CowFs::format_volume_with_crypto(
                &*src_hs,
                &*src_ps,
                src_vol.clone(),
                0,
                0,
                0o755,
                (clock)(),
                None,
                Some(&enc_ctx),
            )
            .await
            .unwrap();
            let fs = CowFs::open(
                Rc::clone(&src_hs),
                Rc::clone(&src_ps),
                src_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(enc_ctx.clone()),
            )
            .await
            .unwrap();
            let mut cred = Cred::root();
            cred.umask = 0;
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let (_, fh) = fs.create(&cred, &fs.root(), "hello.txt", 0o644, &opts).await.unwrap();
            fs.write_at(&fh, b"native-signed-oci-image", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();

            let reg = Rc::new(MockOciReg::default());
            let client = OciClient::new("http://mock.invalid", Rc::clone(&reg));
            push_cowfs_snapshot(
                &*src_hs,
                &*src_ps,
                &src_vol,
                None,
                &client,
                "org/native-app",
                "v1",
                OciPushOptions::default(),
            )
            .await
            .unwrap();
            let (sub_dig, sub_mt, sub_bytes) =
                client.get_manifest("org/native-app", "v1").await.unwrap();
            let (mut trust, key_id, sig_json) = sign_manifest(&[0x81u8; 32], &sub_bytes);

            let cache_hs = Rc::new(NativeSqliteHeadStore::open(&cache_dir).unwrap());
            let cache_ps = Rc::new(NativePackStore::open(&cache_dir).unwrap());

            // 1. Unsigned snapshot MUST be rejected in production mode.
            assert_eq!(
                ensure_oci_image_cached(
                    &cache_hs,
                    &cache_ps,
                    &client,
                    "org/native-app",
                    "v1",
                    Some(&trust),
                    false,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                ensure_oci_image_cached(
                    &cache_hs,
                    &cache_ps,
                    &client,
                    "org/native-app",
                    "v1",
                    None,
                    false,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                open_oci_snapshot_cowfs(
                    client.clone(),
                    "org/native-app",
                    "v1",
                    CowFsConfig::local_native(Rc::clone(&clock)),
                    Some(&trust),
                    false,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // 2. Explicit dev flag allows caching & lazy-mounting unsigned snapshot.
            let (dev_vol, dev_snap) = ensure_oci_image_cached(
                &cache_hs,
                &cache_ps,
                &client,
                "org/native-app",
                "v1",
                None,
                true,
                Rc::clone(&clock),
            )
            .await
            .expect("dev flag allows unsigned pull");
            assert!(cache_hs.get_snapshot(&dev_vol, &dev_snap).await.is_ok());
            assert!(
                open_oci_snapshot_cowfs(
                    client.clone(),
                    "org/native-app",
                    "v1",
                    CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(enc_ctx.clone()),
                    None,
                    true,
                )
                .await
                .is_ok()
            );

            // 3. Even though `img:<hex>@base` is NOW cached locally, production mode MUST reject
            //    the cached unsigned snapshot (both with trust and with trust=None/dev=false)!
            assert_eq!(
                ensure_oci_image_cached(
                    &cache_hs,
                    &cache_ps,
                    &client,
                    "org/native-app",
                    "v1",
                    Some(&trust),
                    false,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                ensure_oci_image_cached(
                    &cache_hs,
                    &cache_ps,
                    &client,
                    "org/native-app",
                    "v1",
                    None,
                    false,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );

            // 4. Attach valid ML-DSA-87 referrer and persist external trust anchor on disk.
            attach_pqc_signature(
                &client,
                "org/native-app",
                &sub_dig,
                &sub_mt,
                sub_bytes.len() as u64,
                &sig_json,
            )
            .await
            .unwrap();
            let trust_file = anchor_dir.join("trust.json");
            std::fs::write(&trust_file, serde_json::to_vec(&trust).unwrap()).unwrap();
            let mut auth = base_auth();
            auth.trust_path = Some(trust_file.clone());
            let (loaded_trust, loaded_dev) = resolve_sandbox_oci_trust(&cache_dir, &auth).unwrap();
            assert!(!loaded_dev);

            // Clear blob telemetry: cached hit with valid trust fetches ONLY the referrer sig blob,
            // NEVER re-fetching snapshot COWP packs/nodepacks!
            reg.blob_gets.borrow_mut().clear();
            let (hit_vol, hit_snap) = ensure_oci_image_cached(
                &cache_hs,
                &cache_ps,
                &client,
                "org/native-app",
                "v1",
                loaded_trust.as_ref(),
                loaded_dev,
                Rc::clone(&clock),
            )
            .await
            .expect("valid signed cache hit succeeds");
            assert_eq!(hit_vol, dev_vol);
            assert_eq!(hit_snap, dev_snap);
            assert_eq!(
                reg.blob_gets.borrow().len(),
                1,
                "cache hit should only fetch the referrer signature blob, not re-download image packs"
            );

            // 5. Revoke the publisher key in the external trust file on disk -> reload via
            //    resolve_sandbox_oci_trust -> cached snapshot MUST now be REFUSED (EACCES)!
            trust.revoked.insert(key_id);
            std::fs::write(&trust_file, serde_json::to_vec(&trust).unwrap()).unwrap();
            let (revoked_trust, revoked_dev) =
                resolve_sandbox_oci_trust(&cache_dir, &auth).unwrap();
            assert!(!revoked_dev);
            assert_eq!(
                ensure_oci_image_cached(
                    &cache_hs,
                    &cache_ps,
                    &client,
                    "org/native-app",
                    "v1",
                    revoked_trust.as_ref(),
                    revoked_dev,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );
            // Lazy RO input mount also rejects the revoked key!
            assert_eq!(
                open_oci_snapshot_cowfs(
                    client,
                    "org/native-app",
                    "v1",
                    CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(enc_ctx),
                    revoked_trust.as_ref(),
                    revoked_dev,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // 6. H3: Workloads MUST NOT bypass OCI publisher re-authorization by addressing the
            //    cached `img:<hex>@base` volume directly via `local:snapshot:` (neither as image
            //    nor as input backing)!
            let cancel = Arc::new(AtomicBool::new(false));
            let cache_bypass_ref = format!("local:snapshot:{}@{}", dev_vol.0, dev_snap);
            assert_eq!(
                ensure_image_cached(
                    &cache_dir,
                    &cache_hs,
                    &cache_ps,
                    &cache_bypass_ref,
                    None,
                    &cancel,
                    Rc::clone(&clock),
                )
                .await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                open_input_backing(
                    &cache_dir,
                    &cache_bypass_ref,
                    &cache_hs,
                    &cache_ps,
                    None,
                    &cancel,
                    Rc::clone(&clock),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            for reserved in [
                "local:snapshot:IMG:deadbeef@base",
                "local:snapshot:oci:team/app@base",
                "local:snapshot:sb-root-job1-1-abcd@base",
                "local:snapshot:sb-out-job1-1-abcd@base",
            ] {
                assert_eq!(
                    ensure_image_cached(
                        &cache_dir,
                        &cache_hs,
                        &cache_ps,
                        reserved,
                        None,
                        &cancel,
                        Rc::clone(&clock),
                    )
                    .await,
                    Err(Errno::EACCES),
                    "expected EACCES for image_ref {reserved}"
                );
                assert_eq!(
                    open_input_backing(
                        &cache_dir,
                        reserved,
                        &cache_hs,
                        &cache_ps,
                        None,
                        &cancel,
                        Rc::clone(&clock),
                    )
                    .await
                    .err(),
                    Some(Errno::EACCES),
                    "expected EACCES for input_ref {reserved}"
                );
            }
            assert!(!is_oci_cache_volume("img-test"));
            assert!(!is_oci_cache_volume("in-test"));
        });

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sandbox_remote_auth_propagates_os_strict_tls_config_to_all_transports() {
        use crate::tls::test_certs::loopback_ml_dsa_87_bundle;
        use crate::tls::{os_strict_server_config, os_strict_tls_config};
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let base = std::env::temp_dir().join(format!(
            "os-native-sandbox-tls-prop-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let bundle = loopback_ml_dsa_87_bundle();
            let srv_cfg =
                os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
            let cli_cfg = os_strict_tls_config(bundle.root_store()).unwrap();
            let acceptor = TlsAcceptor::from(srv_cfg);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let base_url = format!("https://127.0.0.1:{port}");

            let hs_ok = Arc::new(AtomicUsize::new(0));
            let hs_err = Arc::new(AtomicUsize::new(0));
            let hs_ok_srv = Arc::clone(&hs_ok);
            let hs_err_srv = Arc::clone(&hs_err);

            let srv = tokio::spawn(async move {
                for _ in 0..4 {
                    let (sock, _) = listener.accept().await.unwrap();
                    match acceptor.accept(sock).await {
                        Ok(mut tls) => {
                            hs_ok_srv.fetch_add(1, Ordering::SeqCst);
                            let mut buf = [0u8; 512];
                            let _ = tls.read(&mut buf).await;
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = tls.shutdown().await;
                        }
                        Err(_) => {
                            hs_err_srv.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });

            let hs = Rc::new(NativeSqliteHeadStore::open(&base).unwrap());
            let ps = Rc::new(NativePackStore::open(&base).unwrap());
            let cancel = Arc::new(AtomicBool::new(false));
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec { sec: 100, nsec: 0 });

            let strict_auth = SandboxRemoteAuth {
                base_url: base_url.clone(),
                allow_unsigned_dev: true,
                tls_config: Some(cli_cfg),
                ..base_auth()
            };
            // 1. ensure_image_cached -> NativeOciTransport
            assert!(
                ensure_image_cached(
                    &base,
                    &hs,
                    &ps,
                    "oci:team/app:latest",
                    Some(&strict_auth),
                    &cancel,
                    Rc::clone(&clock),
                )
                .await
                .is_err()
            );
            assert_eq!(hs_ok.load(Ordering::SeqCst), 1);

            // 2. open_input_backing (OCI) -> NativeOciTransport
            assert!(
                open_input_backing(
                    &base,
                    "oci:team/input:latest",
                    &hs,
                    &ps,
                    Some(&strict_auth),
                    &cancel,
                    Rc::clone(&clock),
                )
                .await
                .is_err()
            );
            assert_eq!(hs_ok.load(Ordering::SeqCst), 2);

            // 3. open_input_backing (RemoteSnapshot) -> NativeVolumeTransport
            assert!(
                open_input_backing(
                    &base,
                    "remote:snapshot:vol-1@snap-1",
                    &hs,
                    &ps,
                    Some(&strict_auth),
                    &cancel,
                    Rc::clone(&clock),
                )
                .await
                .is_err()
            );
            assert_eq!(hs_ok.load(Ordering::SeqCst), 3);

            // 4. Control: tls_config: None falls back to default webpki roots and rejects pinned CA.
            let default_auth = SandboxRemoteAuth {
                base_url,
                allow_unsigned_dev: true,
                tls_config: None,
                ..base_auth()
            };
            assert!(
                ensure_image_cached(
                    &base,
                    &hs,
                    &ps,
                    "oci:team/app:latest",
                    Some(&default_auth),
                    &cancel,
                    clock,
                )
                .await
                .is_err()
            );
            srv.await.unwrap();
            assert_eq!(hs_ok.load(Ordering::SeqCst), 3);
            assert_eq!(hs_err.load(Ordering::SeqCst), 1);
        });

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn r2_m24_sandbox_dev_strips_control_nodes_and_mqueue() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let dev_fs = DevTmpFs::new(
                FsId("devtmpfs:sandbox-m24".to_string()),
                1,
                Box::new(|| (1, 0)),
                DefaultDeviceBackend,
            );
            let root_cred = Cred::root();
            strip_sandbox_dev_nodes(&dev_fs, &root_cred).await;
            let dev_root = dev_fs.root();
            for removed in [
                "tty",
                "console",
                "ptmx",
                "system",
                "cloud-ctl",
                "ext-ctl",
                "homed-ctl",
                "boot-ctl",
                "tpm-ctl",
                "pts",
                "shm",
                "mqueue",
            ] {
                assert_eq!(
                    dev_fs.lookup(&root_cred, &dev_root, removed).await.unwrap_err(),
                    Errno::ENOENT,
                    "sandbox /dev/{removed} must be removed (R2-M24)"
                );
            }
            for kept in ["null", "zero", "full", "random", "urandom"] {
                assert!(dev_fs.lookup(&root_cred, &dev_root, kept).await.is_ok());
            }
        }));
    }
}
