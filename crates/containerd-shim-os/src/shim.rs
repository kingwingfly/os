//! Containerd shim v2/v3 TTRPC service (`OsShimService`) bridging OCI bundles + CSI volumes
//! into isolated `os-native` Wasm/WASIX containers.

use crate::SHIM_VERSION;
use crate::events::{
    EventPublisher, PublishBinaryEventPublisher, PublishedEvent, TOPIC_TASK_CREATE,
    TOPIC_TASK_DELETE, TOPIC_TASK_EXIT, TOPIC_TASK_START, TaskCreateEvent,
    encode_task_create_event,
    encode_task_delete_event, encode_task_exit_event, encode_task_start_event,
};
use crate::oci_spec::{OciProcess, OciSpec, validate_no_parent_traversal};
use crate::task_proto::{
    ConnectRequest, ConnectResponse, CreateTaskRequest, CreateTaskResponse, DeleteRequest,
    DeleteResponse, ExecProcessRequest, KillRequest, Mount, PidsRequest, PidsResponse, ProcessInfo,
    ShutdownRequest, StartRequest, StartResponse, StateRequest, StateResponse, TASK_V2_SERVICE,
    TASK_V3_SERVICE, TaskStatus, Timestamp, WaitRequest, WaitResponse,
};
use crate::ttrpc::{RpcCode, RpcStatus, TtrpcHandler, TtrpcRequest};
use abi::Errno;
use os_csi::fencing::CsiVolumeKind;
use os_csi::node::{
    PublicationState, PublishedVolumeDescriptor, read_published_descriptor, verify_live_publication,
};
use os_native::oci_runtime::{
    OciBundleRunSpec, OciContainerHandle, OciContainerState, OciCowFsEncryptionDescriptor,
    OciCsiFenceCheck, OciExecHandle, OciExecSpec, OciExitStatus, OciVolumeMount,
    validate_stdio_path,
};
use os_native::overlay::{NativeCniAttachment, NativeOverlaySwitch};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

static WORK_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`OsShimService`].
#[derive(Clone, Debug)]
pub struct ShimConfig {
    pub namespace: String,
    pub csi_node_state_dir: Option<PathBuf>,
    pub cni_state_dir: Option<PathBuf>,
    pub cni_tenant: Option<String>,
    pub work_root: PathBuf,
    pub containerd_address: Option<String>,
    pub publish_binary: Option<PathBuf>,
    pub event_publisher: Option<Arc<dyn EventPublisher>>,
    /// Optional path to `0600` node/SA `ML-KEM-1024` + `ML-DSA-87` key bundle for Wave E
    /// encrypted volume verification (default read from `OS_SHIM_KEY_BUNDLE` / `OS_CSI_KEY_BUNDLE`).
    pub key_bundle_path: Option<PathBuf>,
}

struct ManagedExec {
    stdin: String,
    stdout: String,
    stderr: String,
    terminal: bool,
    handle: Arc<OciExecHandle>,
    exit_tx: watch::Sender<Option<OciExitStatus>>,
    exit_rx: watch::Receiver<Option<OciExitStatus>>,
    exit_watcher_started: AtomicBool,
}

struct ManagedContainer {
    id: String,
    bundle: String,
    stdin: String,
    stdout: String,
    stderr: String,
    terminal: bool,
    work_store_dir: PathBuf,
    handle: Arc<OciContainerHandle>,
    lifecycle: tokio::sync::Mutex<bool>,
    execs: Mutex<HashMap<String, ManagedExec>>,
    creating_execs: Mutex<HashSet<String>>,
    exit_tx: watch::Sender<Option<OciExitStatus>>,
    exit_rx: watch::Receiver<Option<OciExitStatus>>,
    exit_watcher_started: AtomicBool,
}

struct CreatingGuard<'a> {
    creating: &'a Mutex<HashSet<String>>,
    id: String,
}

impl Drop for CreatingGuard<'_> {
    fn drop(&mut self) {
        self.creating.lock().unwrap().remove(&self.id);
    }
}

/// RAII guard that resets `*deleting = false` if `handle_delete` fails before container teardown
/// (`CLOUD2-P1-20`), and stays disarmed once `h.delete()` succeeds.
struct DeletingGuard<'a> {
    flag: tokio::sync::MutexGuard<'a, bool>,
    disarmed: bool,
}

impl<'a> DeletingGuard<'a> {
    fn arm(mut flag: tokio::sync::MutexGuard<'a, bool>) -> Self {
        *flag = true;
        Self {
            flag,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for DeletingGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            *self.flag = false;
        }
    }
}

/// Containerd TTRPC `Task` (v2 & v3) service managing isolated `os-native` Wasm/WASIX containers.
pub struct OsShimService {
    cfg: ShimConfig,
    containers: Mutex<HashMap<String, Arc<ManagedContainer>>>,
    creating: Mutex<HashSet<String>>,
    overlay_switch: Arc<NativeOverlaySwitch>,
    event_publisher: Option<Arc<dyn EventPublisher>>,
    shutdown_tx: watch::Sender<bool>,
}

impl OsShimService {
    pub fn new(mut cfg: ShimConfig, shutdown_tx: watch::Sender<bool>) -> Self {
        cfg.csi_node_state_dir = cfg
            .csi_node_state_dir
            .or_else(|| std::env::var_os("OS_CSI_NODE_STATE").map(PathBuf::from));
        let event_publisher = cfg.event_publisher.clone().or_else(|| {
            cfg.publish_binary.clone().map(|bin| {
                Arc::new(PublishBinaryEventPublisher::spawn(
                    bin,
                    cfg.containerd_address.clone().unwrap_or_default(),
                )) as Arc<dyn EventPublisher>
            })
        });
        Self {
            cfg,
            containers: Mutex::new(HashMap::new()),
            creating: Mutex::new(HashSet::new()),
            overlay_switch: NativeOverlaySwitch::new(),
            event_publisher,
            shutdown_tx,
        }
    }

    fn emit_event(&self, topic: &str, payload: Vec<u8>) {
        if let Some(ref pub_) = self.event_publisher {
            pub_.publish(PublishedEvent {
                namespace: self.cfg.namespace.clone(),
                topic: topic.to_string(),
                payload,
            });
        }
    }

    fn start_container_exit_watcher(&self, ctr: &Arc<ManagedContainer>) {
        if ctr
            .exit_watcher_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let h = Arc::clone(&ctr.handle);
        let tx = ctr.exit_tx.clone();
        let publisher = self.event_publisher.clone();
        let ns = self.cfg.namespace.clone();
        let cid = ctr.id.clone();
        let _ = std::thread::Builder::new()
            .name(format!("os-shim-wait-{}", sanitize_id(&ctr.id)))
            .spawn(move || {
                let status = h.wait();
                let pid = h.state().pid;
                if let Some(pub_) = publisher {
                    let payload = encode_task_exit_event(
                        &cid,
                        &cid,
                        pid,
                        status.exit_code as u32,
                        Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
                        "",
                    );
                    pub_.publish(PublishedEvent {
                        namespace: ns,
                        topic: TOPIC_TASK_EXIT.to_string(),
                        payload,
                    });
                }
                let _ = tx.send(Some(status));
            });
    }

    fn start_exec_exit_watcher(&self, ctr_id: &str, exec_id: &str, exec: &ManagedExec) {
        if exec
            .exit_watcher_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let h = Arc::clone(&exec.handle);
        let tx = exec.exit_tx.clone();
        let publisher = self.event_publisher.clone();
        let ns = self.cfg.namespace.clone();
        let cid = ctr_id.to_string();
        let eid = exec_id.to_string();
        let _ = std::thread::Builder::new()
            .name(format!("os-shim-execwait-{}", sanitize_id(&eid)))
            .spawn(move || {
                let status = h.wait();
                let pid = h.state().pid;
                if let Some(pub_) = publisher {
                    let payload = encode_task_exit_event(
                        &cid,
                        &eid,
                        pid,
                        status.exit_code as u32,
                        Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
                        &eid,
                    );
                    pub_.publish(PublishedEvent {
                        namespace: ns,
                        topic: TOPIC_TASK_EXIT.to_string(),
                        payload,
                    });
                }
                let _ = tx.send(Some(status));
            });
    }

    fn get_container(&self, id: &str) -> Result<Arc<ManagedContainer>, RpcStatus> {
        self.containers
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| RpcStatus::err(RpcCode::NotFound, format!("container {id} not found")))
    }

    fn errno_to_status(errno: Errno, ctx: &str) -> RpcStatus {
        match errno {
            Errno::ENOEXEC => RpcStatus::err(
                RpcCode::InvalidArgument,
                format!(
                    "ENOEXEC ({ctx}): only WebAssembly (\\0asm) binaries are supported; Linux ELF executables are rejected"
                ),
            ),
            Errno::ESTALE => RpcStatus::err(
                RpcCode::FailedPrecondition,
                format!("ESTALE ({ctx}): CSI volume fenced by competing writer"),
            ),
            Errno::EBUSY => RpcStatus::err(
                RpcCode::FailedPrecondition,
                format!(
                    "EBUSY ({ctx}): CSI volume already exclusively attached by another container"
                ),
            ),
            Errno::ENOENT => RpcStatus::err(RpcCode::NotFound, format!("ENOENT ({ctx})")),
            Errno::EEXIST => RpcStatus::err(RpcCode::AlreadyExists, format!("EEXIST ({ctx})")),
            Errno::EPERM | Errno::EACCES | Errno::EROFS => {
                RpcStatus::err(RpcCode::PermissionDenied, format!("{errno:?} ({ctx})"))
            }
            Errno::EINVAL => RpcStatus::err(RpcCode::InvalidArgument, format!("EINVAL ({ctx})")),
            other => RpcStatus::err(RpcCode::Internal, format!("{other:?} ({ctx})")),
        }
    }

    fn map_state(s: OciContainerState) -> TaskStatus {
        match s {
            OciContainerState::Created => TaskStatus::Created,
            OciContainerState::Running => TaskStatus::Running,
            OciContainerState::Stopped => TaskStatus::Stopped,
        }
    }

    fn resolve_volumes(&self, spec: &OciSpec) -> Result<Vec<OciVolumeMount>, RpcStatus> {
        let csi_state = self.cfg.csi_node_state_dir.as_deref();
        if let Some(root) = csi_state {
            if !root.is_absolute() || !root.is_dir() {
                return Err(RpcStatus::err(
                    RpcCode::FailedPrecondition,
                    "invalid trusted CSI state directory",
                ));
            }
            validate_host_path_no_symlinks(root, "CSI state root", true)?;
        } else if spec.annotations.contains_key("os.csi/node-state") {
            return Err(RpcStatus::err(
                RpcCode::PermissionDenied,
                "CSI mounts require an operator-configured state root",
            ));
        }

        let mut mounts = Vec::new();
        let mut used_vdevs: HashSet<String> = HashSet::new();

        for m in &spec.mounts {
            if m.options.iter().any(|o| o.starts_with("os-csi-")) {
                return Err(RpcStatus::err(
                    RpcCode::PermissionDenied,
                    "direct CSI mount options are forbidden",
                ));
            }
            let dest = m.destination.trim();
            // Skip standard virtual mounts that os-native provides natively in its isolated kernel.
            if matches!(
                dest,
                "/proc"
                    | "/dev"
                    | "/dev/pts"
                    | "/dev/shm"
                    | "/dev/mqueue"
                    | "/sys"
                    | "/sys/fs/cgroup"
            ) || (dest == "/tmp" && m.mount_type == "tmpfs")
                || matches!(
                    m.mount_type.as_str(),
                    "proc" | "sysfs" | "devpts" | "cgroup" | "cgroup2" | "mqueue"
                )
            {
                continue;
            }

            let opt_ro = m.options.iter().any(|o| o == "ro" || o == "readonly");
            let opt_public_unencrypted =
                os_csi::volume_crypto::has_public_unencrypted_flag(&m.options);

            let desc = match (csi_state, m.source.is_empty()) {
                (Some(root), false) => read_published_descriptor(root, Path::new(&m.source))
                    .map_err(|e| RpcStatus::err(RpcCode::FailedPrecondition, e.to_string()))?,
                _ => None,
            };
            if let Some(desc) = desc {
                let root = csi_state.unwrap();
                verify_live_publication(root, &desc)
                    .map_err(|e| RpcStatus::err(RpcCode::FailedPrecondition, e.to_string()))?;
                if desc.readonly && m.options.iter().any(|o| o == "rw") {
                    return Err(RpcStatus::err(
                        RpcCode::PermissionDenied,
                        "CSI publication is read-only",
                    ));
                }
                validate_published_descriptor(&desc)?;
                let readonly = desc.readonly || opt_ro;
                if (opt_public_unencrypted || desc.public_unencrypted_ro) && !readonly {
                    return Err(RpcStatus::err(
                        RpcCode::PermissionDenied,
                        "public_unencrypted mount requires read-only (ro) mode (EACCES)",
                    ));
                }
                match desc.encryption_mode {
                    Some(abi::remote_volume::VolumeEncryptionMode::PublicUnencrypted) => {
                        if !readonly || !(desc.public_unencrypted_ro || opt_public_unencrypted) {
                            return Err(RpcStatus::err(
                                RpcCode::PermissionDenied,
                                "PublicUnencrypted CSI volume requires explicit public_unencrypted,ro opt-in (EACCES)",
                            ));
                        }
                    }
                    Some(abi::remote_volume::VolumeEncryptionMode::Encrypted) => {
                        if opt_public_unencrypted || desc.public_unencrypted_ro {
                            return Err(RpcStatus::err(
                                RpcCode::PermissionDenied,
                                "cannot mount Encrypted CSI volume as public_unencrypted (EACCES)",
                            ));
                        }
                        if desc.volume_kind == CsiVolumeKind::Cowfs {
                            // `OciVolumeMount::CowFsVolume` reopens SQLite inside `oci_runtime`
                            // (including when staged via `fuse3`), so ALWAYS require and validate
                            // both the `0600` key bundle AND the `0600` wrap manifest here and
                            // forward them intact on the mount descriptor (Wave E Medium 6).
                            let kp = self.cfg.key_bundle_path.as_ref().ok_or_else(|| {
                                RpcStatus::err(
                                    RpcCode::PermissionDenied,
                                    "Encrypted CowFS CSI volume requires 0600 shim PQC key bundle (EACCES)",
                                )
                            })?;
                            let wp = desc.dek_wrap_path.as_ref().ok_or_else(|| {
                                RpcStatus::err(
                                    RpcCode::PermissionDenied,
                                    "Encrypted CowFS CSI volume publication missing 0600 dek_wrap_path (EACCES)",
                                )
                            })?;
                            os_csi::volume_crypto::open_crypto_from_local_wrap_0600(
                                kp,
                                wp,
                                desc.keyring_path.as_deref(),
                                readonly,
                            )
                            .map_err(|_| {
                                RpcStatus::err(
                                    RpcCode::PermissionDenied,
                                    "invalid or unauthorized 0600 shim PQC key bundle / dek_wrap_path for Encrypted CowFS volume (EACCES)",
                                )
                            })?;
                        } else if let Some(ref kp) = self.cfg.key_bundle_path {
                            os_csi::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(kp)
                                .map_err(|_| {
                                    RpcStatus::err(
                                        RpcCode::PermissionDenied,
                                        "invalid or insecure (expected 0600) shim PQC key bundle (EACCES)",
                                    )
                                })?;
                        } else {
                            return Err(RpcStatus::err(
                                RpcCode::PermissionDenied,
                                "Encrypted CSI volume requires 0600 PQC key bundle (EACCES)",
                            ));
                        }
                    }
                    None => {}
                }
                let csi_fence = desc.fence_file.map(|fence_file| OciCsiFenceCheck {
                    fence_file,
                    expected_epoch: desc.fence_epoch,
                    expected_lease_id: desc.lease_id,
                });
                match desc.volume_kind {
                    CsiVolumeKind::Cowfs => {
                        let enc_desc = if desc.encryption_mode.is_some()
                            || desc.public_unencrypted_ro
                            || opt_public_unencrypted
                            || desc.dek_wrap_path.is_some()
                            || desc.keyring_path.is_some()
                        {
                            Some(OciCowFsEncryptionDescriptor {
                                encryption_mode: desc.encryption_mode,
                                public_unencrypted_ro: desc.public_unencrypted_ro
                                    || opt_public_unencrypted,
                                key_bundle_path: self.cfg.key_bundle_path.clone(),
                                dek_wrap_path: desc.dek_wrap_path,
                                keyring_path: desc.keyring_path,
                            })
                        } else {
                            None
                        };
                        mounts.push(OciVolumeMount::CowFsVolume {
                            store_dir: desc.store_dir,
                            volume_id: desc.volume_id,
                            container_path: dest.to_string(),
                            readonly,
                            fence_flag: None,
                            lock_file: desc.lock_file,
                            handoff_socket: desc.handoff_socket,
                            csi_fence,
                            encryption: enc_desc,
                        });
                    }
                    CsiVolumeKind::Block => {
                        let dev_name = derive_vdev_name(dest, &mut used_vdevs)?;
                        let nbd_socket = desc.nbd_socket.ok_or_else(|| {
                            RpcStatus::err(RpcCode::FailedPrecondition, "missing active NBD export")
                        })?;
                        mounts.push(OciVolumeMount::NbdBlockDevice {
                            nbd_socket,
                            export_name: desc.volume_id,
                            dev_name,
                            readonly,
                            lock_file: desc.lock_file,
                            csi_fence,
                        });
                    }
                }
                continue;
            }

            if opt_public_unencrypted && !opt_ro {
                return Err(RpcStatus::err(
                    RpcCode::PermissionDenied,
                    "public_unencrypted mount requires read-only (ro) mode (EACCES)",
                ));
            }
            // Read-only host directory bind mount (e.g. ConfigMap/Secret projection).
            if !m.source.is_empty()
                && opt_ro
                && matches!(m.mount_type.as_str(), "" | "bind" | "none")
            {
                let src = PathBuf::from(&m.source);
                validate_host_path_no_symlinks(&src, "mount.source", true)?;
                if src.is_dir() {
                    mounts.push(OciVolumeMount::ReadOnlyHostDir {
                        host_path: src,
                        container_path: dest.to_string(),
                    });
                    continue;
                }
            }
            return Err(RpcStatus::err(
                RpcCode::FailedPrecondition,
                "mount requires a trusted CSI publication or read-only host directory",
            ));
        }

        Ok(mounts)
    }

    async fn handle_create(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = CreateTaskRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        if req.id.is_empty() || req.bundle.is_empty() {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "Create requires non-empty id and bundle",
            ));
        }
        if req.id.contains(['/', '\0']) || req.id == "." || req.id == ".." {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "invalid container id",
            ));
        }
        validate_no_parent_traversal(&req.bundle, "bundle")
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;

        let stdin_path = validate_opt_stdio(&req.stdin, true, "Create stdin")?;
        let stdout_path = validate_opt_stdio(&req.stdout, false, "Create stdout")?;
        let stderr_path = validate_opt_stdio(&req.stderr, false, "Create stderr")?;

        // Atomically reserve container ID before blocking work so concurrent `Create` calls
        // with the same ID cannot race and double-spawn.
        {
            let ctrs = self.containers.lock().unwrap();
            let mut creating = self.creating.lock().unwrap();
            if ctrs.contains_key(&req.id) || creating.contains(&req.id) {
                return Err(RpcStatus::err(
                    RpcCode::AlreadyExists,
                    format!("container {} already exists", req.id),
                ));
            }
            creating.insert(req.id.clone());
        }
        let _creating_guard = CreatingGuard {
            creating: &self.creating,
            id: req.id.clone(),
        };

        let bundle_dir = PathBuf::from(&req.bundle);
        let spec = OciSpec::load_from_bundle(&bundle_dir)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let rootfs_dir = spec
            .resolve_rootfs(&bundle_dir)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;

        let volumes = self.resolve_volumes(&spec)?;
        let proc_spec = spec.process.clone().unwrap_or_default();
        let is_sandbox = spec.is_cri_sandbox();
        let user = proc_spec.user.unwrap_or_default();
        let cni_state_dir = self
            .cfg
            .cni_state_dir
            .clone()
            .or_else(|| std::env::var_os("OS_CNI_STATE").map(PathBuf::from));
        let cni_attachment = match cni_state_dir {
            Some(ref dir) => self.load_scoped_cni_attachment(dir, &spec, &req.id)?,
            None => None,
        };
        let overlay_switch = cni_attachment
            .as_ref()
            .map(|_| Arc::clone(&self.overlay_switch));

        let work_store_dir = self.cfg.work_root.join(format!(
            "ctr-{}-{}-{}",
            sanitize_id(&req.id),
            std::process::id(),
            WORK_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));

        // RAII guard ensures any recorded rootfs mounts and work_store_dir are unwound on every
        // error/cancel/panic path until the container is registered in `self.containers`.
        let mut work_guard = RootfsWorkGuard::new(work_store_dir.clone());

        // CLOUD2-P1-17: Apply snapshotter `req.rootfs` mounts onto the validated bundle rootfs
        // (persisting mount metadata before mounting and failing closed instead of launching empty).
        if !req.rootfs.is_empty() {
            apply_rootfs_mounts(&work_store_dir, &rootfs_dir, &req.rootfs)?;
        }

        let run_spec = OciBundleRunSpec {
            container_id: req.id.clone(),
            bundle_dir: bundle_dir.clone(),
            rootfs_dir,
            work_store_dir: work_store_dir.clone(),
            argv: proc_spec.args,
            env: proc_spec.env,
            cwd: if proc_spec.cwd.is_empty() {
                "/".to_string()
            } else {
                proc_spec.cwd
            },
            uid: user.uid,
            gid: user.gid,
            umask: user.umask.map(|u| (u & 0o777) as u16).unwrap_or(0o022),
            memory_max_bytes: spec.memory_limit_bytes(),
            pids_max: spec.pids_limit(),
            cpu_max: spec.cpu_max(),
            cpu_weight: spec.cpu_weight(),
            io_max: Vec::new(),
            stdin_path,
            stdout_path,
            stderr_path,
            terminal: req.terminal || proc_spec.terminal,
            is_sandbox,
            volumes,
            cni_attachment,
            overlay_switch,
        };

        let handle = tokio::task::spawn_blocking(move || OciContainerHandle::create(run_spec))
            .await
            .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("create join: {e}")))
            .and_then(|res| res.map_err(|errno| Self::errno_to_status(errno, "Create")))?;

        let pid = handle.state().pid;
        let (exit_tx, exit_rx) = watch::channel(None);
        let managed = Arc::new(ManagedContainer {
            id: req.id.clone(),
            bundle: req.bundle.clone(),
            stdin: req.stdin.clone(),
            stdout: req.stdout.clone(),
            stderr: req.stderr.clone(),
            terminal: req.terminal,
            work_store_dir,
            handle: Arc::new(handle),
            lifecycle: tokio::sync::Mutex::new(false),
            execs: Mutex::new(HashMap::new()),
            creating_execs: Mutex::new(HashSet::new()),
            exit_tx,
            exit_rx,
            exit_watcher_started: AtomicBool::new(false),
        });
        self.containers.lock().unwrap().insert(req.id.clone(), managed);
        work_guard.disarm();

        self.emit_event(
            TOPIC_TASK_CREATE,
            encode_task_create_event(&TaskCreateEvent {
                container_id: &req.id,
                bundle: &req.bundle,
                rootfs: &req.rootfs,
                stdin: &req.stdin,
                stdout: &req.stdout,
                stderr: &req.stderr,
                terminal: req.terminal,
                checkpoint: &req.checkpoint,
                pid,
            }),
        );

        Ok(CreateTaskResponse { pid }.encode())
    }

    async fn handle_start(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = StartRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let ctr = self.get_container(&req.id)?;
        let deleting = ctr.lifecycle.lock().await;
        if *deleting {
            return Err(RpcStatus::err(
                RpcCode::FailedPrecondition,
                "container is deleting",
            ));
        }
        let pid = if req.exec_id.is_empty() {
            let h = Arc::clone(&ctr.handle);
            let pid = tokio::task::spawn_blocking(move || h.start())
                .await
                .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("start join: {e}")))?
                .map_err(|errno| Self::errno_to_status(errno, "Start"))?;
            // Emit TaskStart BEFORE launching the exit watcher so start always precedes exit.
            self.emit_event(TOPIC_TASK_START, encode_task_start_event(&req.id, pid));
            self.start_container_exit_watcher(&ctr);
            pid
        } else {
            let exec_h = {
                let g = ctr.execs.lock().unwrap();
                g.get(&req.exec_id)
                    .map(|e| Arc::clone(&e.handle))
                    .ok_or_else(|| {
                        RpcStatus::err(RpcCode::NotFound, format!("exec {} not found", req.exec_id))
                    })?
            };
            let pid = tokio::task::spawn_blocking(move || exec_h.start())
                .await
                .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("exec start join: {e}")))?
                .map_err(|errno| Self::errno_to_status(errno, "ExecStart"))?;
            if let Some(ex) = ctr.execs.lock().unwrap().get(&req.exec_id) {
                self.start_exec_exit_watcher(&req.id, &req.exec_id, ex);
            }
            pid
        };
        Ok(StartResponse { pid }.encode())
    }

    async fn handle_state(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = StateRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let ctr = self.get_container(&req.id)?;
        let resp = if req.exec_id.is_empty() {
            let snap = ctr.handle.state();
            StateResponse {
                id: ctr.id.clone(),
                bundle: ctr.bundle.clone(),
                pid: snap.pid,
                status: Self::map_state(snap.state),
                stdin: ctr.stdin.clone(),
                stdout: ctr.stdout.clone(),
                stderr: ctr.stderr.clone(),
                terminal: ctr.terminal,
                exit_status: snap
                    .exit_status
                    .as_ref()
                    .map(|s| s.exit_code as u32)
                    .unwrap_or(0),
                exited_at: snap
                    .exit_status
                    .as_ref()
                    .map(|s| Timestamp::from_unix_nanos(s.exited_at_ns)),
                exec_id: String::new(),
            }
        } else {
            let g = ctr.execs.lock().unwrap();
            let ex = g.get(&req.exec_id).ok_or_else(|| {
                RpcStatus::err(RpcCode::NotFound, format!("exec {} not found", req.exec_id))
            })?;
            let snap = ex.handle.state();
            StateResponse {
                id: ctr.id.clone(),
                bundle: ctr.bundle.clone(),
                pid: snap.pid,
                status: Self::map_state(snap.state),
                stdin: ex.stdin.clone(),
                stdout: ex.stdout.clone(),
                stderr: ex.stderr.clone(),
                terminal: ex.terminal,
                exit_status: snap
                    .exit_status
                    .as_ref()
                    .map(|s| s.exit_code as u32)
                    .unwrap_or(0),
                exited_at: snap
                    .exit_status
                    .as_ref()
                    .map(|s| Timestamp::from_unix_nanos(s.exited_at_ns)),
                exec_id: req.exec_id,
            }
        };
        Ok(resp.encode())
    }

    async fn handle_kill(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = KillRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let ctr = self.get_container(&req.id)?;
        // CLOUD2-P1-20: Never block or reject `Kill` based on `*deleting` so a running container
        // remains killable even during or after a failed `Delete`.
        let sig = u8::try_from(req.signal)
            .map_err(|_| RpcStatus::err(RpcCode::InvalidArgument, "signal out of range"))?;
        if req.exec_id.is_empty() {
            let h = Arc::clone(&ctr.handle);
            let all = req.all;
            tokio::task::spawn_blocking(move || h.kill(sig, all))
                .await
                .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("kill join: {e}")))?
                .map_err(|errno| Self::errno_to_status(errno, "Kill"))?;
        } else {
            let exec_h = {
                let g = ctr.execs.lock().unwrap();
                g.get(&req.exec_id)
                    .map(|e| Arc::clone(&e.handle))
                    .ok_or_else(|| {
                        RpcStatus::err(RpcCode::NotFound, format!("exec {} not found", req.exec_id))
                    })?
            };
            tokio::task::spawn_blocking(move || exec_h.kill(sig))
                .await
                .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("exec kill join: {e}")))?
                .map_err(|errno| Self::errno_to_status(errno, "ExecKill"))?;
        }
        Ok(Vec::new())
    }

    async fn handle_wait(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = WaitRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let ctr = self.get_container(&req.id)?;
        // CLOUD2-P2-20: Share a single cancellable watch notifier across all Wait callers so
        // timed-out Wait RPCs never leak extra blocking OS threads.
        let mut rx = if req.exec_id.is_empty() {
            if let Some(st) = ctr.handle.state().exit_status {
                let _ = ctr.exit_tx.send(Some(st));
            }
            ctr.exit_rx.clone()
        } else {
            let g = ctr.execs.lock().unwrap();
            let ex = g.get(&req.exec_id).ok_or_else(|| {
                RpcStatus::err(RpcCode::NotFound, format!("exec {} not found", req.exec_id))
            })?;
            if let Some(st) = ex.handle.state().exit_status {
                let _ = ex.exit_tx.send(Some(st));
            }
            ex.exit_rx.clone()
        };
        let status = rx
            .wait_for(|opt| opt.is_some())
            .await
            .map_err(|_| RpcStatus::err(RpcCode::NotFound, "process removed before exit"))?
            .expect("exit status present");
        Ok(WaitResponse {
            exit_status: status.exit_code as u32,
            exited_at: Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
        }
        .encode())
    }

    async fn handle_exec(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = ExecProcessRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        if req.exec_id.is_empty() {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "Exec requires non-empty exec_id",
            ));
        }
        let stdin_path = validate_opt_stdio(&req.stdin, true, "Exec stdin")?;
        let stdout_path = validate_opt_stdio(&req.stdout, false, "Exec stdout")?;
        let stderr_path = validate_opt_stdio(&req.stderr, false, "Exec stderr")?;

        let ctr = self.get_container(&req.id)?;
        let deleting = ctr.lifecycle.lock().await;
        if *deleting {
            return Err(RpcStatus::err(
                RpcCode::FailedPrecondition,
                "container is deleting",
            ));
        }
        {
            let exs = ctr.execs.lock().unwrap();
            let mut creating_exs = ctr.creating_execs.lock().unwrap();
            if exs.contains_key(&req.exec_id) || creating_exs.contains(&req.exec_id) {
                return Err(RpcStatus::err(
                    RpcCode::AlreadyExists,
                    format!("exec {} already exists", req.exec_id),
                ));
            }
            creating_exs.insert(req.exec_id.clone());
        }
        let _exec_creating_guard = CreatingGuard {
            creating: &ctr.creating_execs,
            id: req.exec_id.clone(),
        };
        let proc_bytes = req
            .spec
            .as_ref()
            .map(|a| a.value.as_slice())
            .ok_or_else(|| RpcStatus::err(RpcCode::InvalidArgument, "Exec missing process spec"))?;
        let proc_spec: OciProcess = serde_json::from_slice(proc_bytes).map_err(|e| {
            RpcStatus::err(RpcCode::InvalidArgument, format!("parse exec spec: {e}"))
        })?;
        if proc_spec.args.is_empty() {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "Exec process.args must be non-empty",
            ));
        }

        let exec_spec = OciExecSpec {
            exec_id: req.exec_id.clone(),
            argv: proc_spec.args,
            env: proc_spec.env,
            cwd: if proc_spec.cwd.is_empty() {
                "/".to_string()
            } else {
                proc_spec.cwd
            },
            uid: proc_spec.user.map(|u| u.uid),
            stdin_path,
            stdout_path,
            stderr_path,
        };

        let h = Arc::clone(&ctr.handle);
        let exec_handle = tokio::task::spawn_blocking(move || h.exec(exec_spec))
            .await
            .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("exec join: {e}")))?
            .map_err(|errno| Self::errno_to_status(errno, "Exec"))?;

        let (exit_tx, exit_rx) = watch::channel(None);
        ctr.execs.lock().unwrap().insert(
            req.exec_id,
            ManagedExec {
                stdin: req.stdin,
                stdout: req.stdout,
                stderr: req.stderr,
                terminal: req.terminal,
                handle: exec_handle,
                exit_tx,
                exit_rx,
                exit_watcher_started: AtomicBool::new(false),
            },
        );
        Ok(Vec::new())
    }

    async fn handle_delete(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = DeleteRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        self.delete_internal(req, false).await
    }

    async fn delete_internal(&self, req: DeleteRequest, force: bool) -> Result<Vec<u8>, RpcStatus> {
        let ctr = self.get_container(&req.id)?;
        let lifecycle = ctr.lifecycle.lock().await;
        if !Arc::ptr_eq(&self.get_container(&req.id)?, &ctr) {
            return Err(RpcStatus::err(
                RpcCode::NotFound,
                "container generation changed",
            ));
        }
        let mut deleting_guard = if req.exec_id.is_empty() {
            Some(DeletingGuard::arm(lifecycle))
        } else {
            None
        };
        if !force {
            if req.exec_id.is_empty() {
                if ctr.handle.state().state == OciContainerState::Running {
                    return Err(RpcStatus::err(
                        RpcCode::FailedPrecondition,
                        "cannot delete a running container; kill it first",
                    ));
                }
                let has_running_exec = ctr
                    .execs
                    .lock()
                    .unwrap()
                    .values()
                    .any(|e| e.handle.state().state == OciContainerState::Running);
                if has_running_exec {
                    return Err(RpcStatus::err(
                        RpcCode::FailedPrecondition,
                        "cannot delete container with running exec; kill it first",
                    ));
                }
            } else {
                let is_running = {
                    let g = ctr.execs.lock().unwrap();
                    let entry = g
                        .get(&req.exec_id)
                        .ok_or_else(|| RpcStatus::err(RpcCode::NotFound, "exec not found"))?;
                    entry.handle.state().state == OciContainerState::Running
                };
                if is_running {
                    return Err(RpcStatus::err(
                        RpcCode::FailedPrecondition,
                        "cannot delete a running exec; kill it first",
                    ));
                }
            }
        }
        let exec_ids: Vec<String> = if req.exec_id.is_empty() {
            ctr.execs.lock().unwrap().keys().cloned().collect()
        } else {
            vec![req.exec_id.clone()]
        };
        for id in exec_ids {
            let (ex, ex_started, mut ex_rx, ex_tx) = {
                let g = ctr.execs.lock().unwrap();
                let entry = g
                    .get(&id)
                    .ok_or_else(|| RpcStatus::err(RpcCode::NotFound, "exec not found"))?;
                (
                    entry.handle.clone(),
                    entry.exit_watcher_started.load(Ordering::SeqCst),
                    entry.exit_rx.clone(),
                    entry.exit_tx.clone(),
                )
            };
            let pid = ex.state().pid;
            let status = tokio::task::spawn_blocking(move || ex.delete())
                .await
                .map_err(|e| RpcStatus::err(RpcCode::Internal, e.to_string()))?
                .map_err(|e| Self::errno_to_status(e, "ExecDelete"))?;
            if ex_started {
                let _ = ex_rx.wait_for(|opt| opt.is_some()).await;
            } else {
                let _ = ex_tx.send(Some(status));
            }
            ctr.execs.lock().unwrap().remove(&id);
            if !req.exec_id.is_empty() {
                self.emit_event(
                    TOPIC_TASK_DELETE,
                    encode_task_delete_event(
                        &req.id,
                        pid,
                        status.exit_code as u32,
                        Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
                        &id,
                    ),
                );
                return Ok(DeleteResponse {
                    pid,
                    exit_status: status.exit_code as u32,
                    exited_at: Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
                }
                .encode());
            }
        }
        let pid = ctr.handle.state().pid;
        let h = ctr.handle.clone();
        let del_res = tokio::task::spawn_blocking(move || h.delete())
            .await
            .map_err(|e| RpcStatus::err(RpcCode::Internal, e.to_string()))?;
        // Once `OciContainerHandle::delete()` has irreversibly torn down the container to
        // `Stopped`, disarm `DeletingGuard` so `*deleting` remains `true` across retryable
        // post-teardown flush/cleanup failures (e.g. `ESTALE` or obstructed `work_store_dir`).
        // If teardown did not happen (still `Created`/`Running`), keep the guard armed so
        // `*deleting` resets to `false` (`CLOUD2-P1-20`).
        if ctr.handle.state().state == OciContainerState::Stopped
            && let Some(ref mut g) = deleting_guard
        {
            g.disarm();
        }
        let status = del_res.map_err(|e| Self::errno_to_status(e, "Delete"))?;
        // Ensure TaskExit was already emitted if the container was started, or wake any Wait.
        if ctr.exit_watcher_started.load(Ordering::SeqCst) {
            let mut rx = ctr.exit_rx.clone();
            let _ = rx.wait_for(|opt| opt.is_some()).await;
        } else {
            let _ = ctr.exit_tx.send(Some(status));
        }
        unwind_recorded_rootfs_mounts(&ctr.work_store_dir)
            .map_err(|e| RpcStatus::err(RpcCode::Internal, e))?;
        match std::fs::remove_dir_all(&ctr.work_store_dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(RpcStatus::err(RpcCode::Internal, e.to_string()));
            }
            _ => {}
        }
        self.containers.lock().unwrap().remove(&req.id);
        self.emit_event(
            TOPIC_TASK_DELETE,
            encode_task_delete_event(
                &req.id,
                pid,
                status.exit_code as u32,
                Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
                &req.id,
            ),
        );
        Ok(DeleteResponse {
            pid,
            exit_status: status.exit_code as u32,
            exited_at: Some(Timestamp::from_unix_nanos(status.exited_at_ns)),
        }
        .encode())
    }

    async fn handle_pids(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = PidsRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let ctr = self.get_container(&req.id)?;
        let h = Arc::clone(&ctr.handle);
        let pids = tokio::task::spawn_blocking(move || h.pids())
            .await
            .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("pids join: {e}")))?;
        Ok(PidsResponse {
            processes: pids.into_iter().map(|pid| ProcessInfo { pid }).collect(),
        }
        .encode())
    }

    async fn handle_connect(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let req = ConnectRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        let task_pid = self
            .containers
            .lock()
            .unwrap()
            .get(&req.id)
            .map(|c| c.handle.state().pid)
            .unwrap_or(0);
        Ok(ConnectResponse {
            shim_pid: std::process::id(),
            task_pid,
            version: SHIM_VERSION.to_string(),
        }
        .encode())
    }

    async fn handle_shutdown(&self, payload: &[u8]) -> Result<Vec<u8>, RpcStatus> {
        let _req = ShutdownRequest::decode(payload)
            .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
        self.shutdown().await?;
        Ok(Vec::new())
    }

    pub async fn shutdown(&self) -> Result<(), RpcStatus> {
        let ids: Vec<_> = self.containers.lock().unwrap().keys().cloned().collect();
        for id in ids {
            self.delete_internal(
                DeleteRequest {
                    id,
                    exec_id: String::new(),
                },
                true,
            )
            .await?;
        }
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }

    /// Resolve a tenant/network/ifname-scoped CNI attachment descriptor (`CLOUD2-P1-11`).
    /// Never reads the removed host-global `<cni_dir>/attachments/<container_id>.json` alias.
    fn load_scoped_cni_attachment(
        &self,
        cni_dir: &Path,
        spec: &OciSpec,
        container_id: &str,
    ) -> Result<Option<NativeCniAttachment>, RpcStatus> {
        validate_host_path_no_symlinks(cni_dir, "CNI state dir", true)?;
        let expected_tenant = match self.cfg.cni_tenant.as_deref() {
            Some(t) if !t.is_empty() => t,
            _ => {
                let ns = self.cfg.namespace.as_str();
                ns.strip_prefix("t-").unwrap_or(ns)
            }
        };
        if !abi::cluster_state::valid_tenant_name(expected_tenant) {
            return Err(RpcStatus::err(
                RpcCode::PermissionDenied,
                format!("authenticated shim namespace '{expected_tenant}' is not a valid CNI tenant"),
            ));
        }
        if let Some(ann_tenant) = spec.annotations.get("os.cni/tenant")
            && ann_tenant != expected_tenant
        {
            return Err(RpcStatus::err(
                RpcCode::PermissionDenied,
                format!(
                    "container annotation os.cni/tenant '{ann_tenant}' does not match authenticated shim tenant '{expected_tenant}'"
                ),
            ));
        }
        let expected_network = spec
            .annotations
            .get("os.cni/network")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let expected_ifname = spec
            .annotations
            .get("os.cni/ifname")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("eth0");
        if !abi::overlay::valid_overlay_network_name(expected_network)
            || !abi::overlay::valid_tun_ifname(expected_ifname)
        {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "invalid os.cni/network or os.cni/ifname annotation",
            ));
        }
        let scoped_dir = cni_dir
            .join("networks")
            .join(expected_tenant)
            .join(expected_network)
            .join(expected_ifname);
        if !scoped_dir.exists() {
            return Ok(None);
        }
        validate_host_path_no_symlinks(&scoped_dir, "CNI scoped state dir", true)?;
        let Some(att) = NativeCniAttachment::load_nofollow(&scoped_dir, container_id)
            .map_err(|errno| Self::errno_to_status(errno, "CNI attachment"))?
        else {
            return Ok(None);
        };
        if att.tenant != expected_tenant
            || att.network != expected_network
            || att.ifname != expected_ifname
            || att.container_id != container_id
        {
            return Err(RpcStatus::err(
                RpcCode::PermissionDenied,
                "CNI attachment descriptor identity mismatch",
            ));
        }
        Ok(Some(att))
    }
}

const ROOTFS_MOUNTS_FILE: &str = "rootfs-mounts.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordedRootfsMount {
    target: PathBuf,
    mount_id: Option<u64>,
}

fn read_fd_mount_id(path: &Path) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}

fn is_path_mountpoint(path: &Path) -> bool {
    let Some(cur) = read_fd_mount_id(path) else {
        return false;
    };
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(par) = read_fd_mount_id(parent) else {
        return false;
    };
    cur != par
}

fn write_recorded_mounts(work_dir: &Path, mounts: &[RecordedRootfsMount]) -> Result<(), RpcStatus> {
    std::fs::create_dir_all(work_dir)
        .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("create work dir: {e}")))?;
    let final_path = work_dir.join(ROOTFS_MOUNTS_FILE);
    let tmp_path = work_dir.join(format!(".{ROOTFS_MOUNTS_FILE}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec(mounts)
        .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("encode rootfs mounts: {e}")))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("create mount state: {e}")))?;
    if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(RpcStatus::err(
            RpcCode::Internal,
            format!("write mount state: {e}"),
        ));
    }
    drop(f);
    std::fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        RpcStatus::err(RpcCode::Internal, format!("commit mount state: {e}"))
    })?;
    Ok(())
}

struct RootfsWorkGuard {
    work_store_dir: PathBuf,
    armed: bool,
}

impl RootfsWorkGuard {
    fn new(work_store_dir: PathBuf) -> Self {
        Self {
            work_store_dir,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RootfsWorkGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = unwind_recorded_rootfs_mounts(&self.work_store_dir);
            let _ = std::fs::remove_dir_all(&self.work_store_dir);
        }
    }
}

const BIND_REMOUNT_FLAGS: libc::c_ulong = libc::MS_RDONLY
    | libc::MS_NOSUID
    | libc::MS_NODEV
    | libc::MS_NOEXEC
    | libc::MS_RELATIME
    | libc::MS_NOATIME
    | libc::MS_STRICTATIME
    | libc::MS_SYNCHRONOUS
    | libc::MS_DIRSYNC;

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedMountOptions {
    mount_flags: libc::c_ulong,
    propagation_flags: libc::c_ulong,
    data: String,
    is_bind: bool,
}

fn bind_remount_flags(mount_flags: libc::c_ulong) -> Option<libc::c_ulong> {
    let vfs_flags = mount_flags & BIND_REMOUNT_FLAGS;
    (vfs_flags != 0).then_some(libc::MS_BIND | libc::MS_REMOUNT | vfs_flags)
}

fn parse_mount_flags_and_data(options: &[String]) -> Result<ParsedMountOptions, RpcStatus> {
    let mut mount_flags: libc::c_ulong = 0;
    let mut propagation_flags: libc::c_ulong = 0;
    let mut data_opts = Vec::new();
    let mut is_bind = false;
    for opt in options {
        if opt.contains('\0') {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "NUL byte in rootfs mount option",
            ));
        }
        match opt.as_str() {
            "bind" => {
                mount_flags |= libc::MS_BIND;
                is_bind = true;
            }
            "rbind" => {
                mount_flags |= libc::MS_BIND | libc::MS_REC;
                is_bind = true;
            }
            "ro" => mount_flags |= libc::MS_RDONLY,
            "rw" => {}
            "nosuid" => mount_flags |= libc::MS_NOSUID,
            "nodev" => mount_flags |= libc::MS_NODEV,
            "noexec" => mount_flags |= libc::MS_NOEXEC,
            "relatime" => mount_flags |= libc::MS_RELATIME,
            "noatime" => mount_flags |= libc::MS_NOATIME,
            "strictatime" => mount_flags |= libc::MS_STRICTATIME,
            "sync" => mount_flags |= libc::MS_SYNCHRONOUS,
            "dirsync" => mount_flags |= libc::MS_DIRSYNC,
            "private" => propagation_flags |= libc::MS_PRIVATE,
            "rprivate" => propagation_flags |= libc::MS_PRIVATE | libc::MS_REC,
            other => {
                // Validate overlayfs path options (`lowerdir=...`, `upperdir=...`, `workdir=...`).
                if let Some(paths) = other
                    .strip_prefix("lowerdir=")
                    .or_else(|| other.strip_prefix("upperdir="))
                    .or_else(|| other.strip_prefix("workdir="))
                {
                    for p in paths.split(':') {
                        if p.is_empty() {
                            return Err(RpcStatus::err(
                                RpcCode::InvalidArgument,
                                "empty overlayfs directory option",
                            ));
                        }
                        validate_host_path_no_symlinks(Path::new(p), "rootfs overlay option", true)?;
                    }
                }
                data_opts.push(other.to_string());
            }
        }
    }
    Ok(ParsedMountOptions {
        mount_flags,
        propagation_flags,
        data: data_opts.join(","),
        is_bind,
    })
}

fn apply_rootfs_mounts(
    work_dir: &Path,
    rootfs_dir: &Path,
    mounts: &[Mount],
) -> Result<(), RpcStatus> {
    if let Err(e) = apply_rootfs_mounts_inner(work_dir, rootfs_dir, mounts) {
        let _ = unwind_recorded_rootfs_mounts(work_dir);
        return Err(e);
    }
    Ok(())
}

fn apply_rootfs_mounts_inner(
    work_dir: &Path,
    rootfs_dir: &Path,
    mounts: &[Mount],
) -> Result<(), RpcStatus> {
    validate_host_path_no_symlinks(rootfs_dir, "rootfs", false)?;
    std::fs::create_dir_all(rootfs_dir)
        .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("create rootfs dir: {e}")))?;

    let mut recorded: Vec<RecordedRootfsMount> = Vec::new();
    for m in mounts {
        if m.mount_type.contains('\0') || m.source.contains('\0') || m.target.contains('\0') {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                "NUL byte in rootfs mount",
            ));
        }
        let target = if m.target.is_empty() || m.target == "/" {
            rootfs_dir.to_path_buf()
        } else {
            validate_no_parent_traversal(&m.target, "rootfs.target")
                .map_err(|e| RpcStatus::err(RpcCode::InvalidArgument, e))?;
            let rel = m.target.trim_start_matches('/');
            let joined = rootfs_dir.join(rel);
            validate_host_path_no_symlinks(&joined, "rootfs.target", false)?;
            std::fs::create_dir_all(&joined)
                .map_err(|e| RpcStatus::err(RpcCode::Internal, format!("create mount target: {e}")))?;
            joined
        };

        let parsed = parse_mount_flags_and_data(&m.options)?;
        let mut flags = parsed.mount_flags;
        let propagation_flags = parsed.propagation_flags;
        let data = parsed.data;
        let mtype = m.mount_type.as_str();
        let effective_bind = parsed.is_bind || matches!(mtype, "bind" | "rbind");
        let fs_type: Option<&str> = match mtype {
            "bind" => {
                flags |= libc::MS_BIND;
                None
            }
            "rbind" => {
                flags |= libc::MS_BIND | libc::MS_REC;
                None
            }
            "" | "none" if effective_bind => None,
            "overlay" | "overlayfs" => Some("overlay"),
            "erofs" => Some("erofs"),
            "ext4" => Some("ext4"),
            "xfs" => Some("xfs"),
            "squashfs" => Some("squashfs"),
            "tmpfs" => Some("tmpfs"),
            other => {
                return Err(RpcStatus::err(
                    RpcCode::FailedPrecondition,
                    format!("unsupported rootfs mount type '{other}'"),
                ));
            }
        };

        if effective_bind || matches!(fs_type, Some("erofs" | "ext4" | "xfs" | "squashfs")) {
            if m.source.is_empty() {
                return Err(RpcStatus::err(
                    RpcCode::InvalidArgument,
                    "rootfs mount requires non-empty source",
                ));
            }
            validate_host_path_no_symlinks(Path::new(&m.source), "rootfs.source", true)?;
        }

        // Persist target BEFORE calling mount(2) so even a mid-mount crash is unwound on delete.
        recorded.push(RecordedRootfsMount {
            target: target.clone(),
            mount_id: None,
        });
        write_recorded_mounts(work_dir, &recorded)?;

        let src_c = if m.source.is_empty() {
            CString::new(fs_type.unwrap_or("none")).unwrap()
        } else {
            CString::new(m.source.as_bytes()).map_err(|_| {
                RpcStatus::err(RpcCode::InvalidArgument, "invalid rootfs source path")
            })?
        };
        let tgt_c = CString::new(target.as_os_str().as_bytes())
            .map_err(|_| RpcStatus::err(RpcCode::InvalidArgument, "invalid rootfs target path"))?;
        let fstype_c = fs_type.map(|s| CString::new(s).unwrap());
        let data_c = if data.is_empty() {
            None
        } else {
            Some(CString::new(data.as_bytes()).map_err(|_| {
                RpcStatus::err(RpcCode::InvalidArgument, "invalid rootfs mount options")
            })?)
        };

        // Linux ignores VFS mount flags on initial MS_BIND and requires propagation flags
        // (e.g. MS_PRIVATE) in a separate mount(2) call.
        let mount_flags = if effective_bind {
            (flags & (libc::MS_BIND | libc::MS_REC)) | libc::MS_BIND
        } else {
            flags
        };
        let rc = unsafe {
            libc::mount(
                src_c.as_ptr(),
                tgt_c.as_ptr(),
                fstype_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                mount_flags,
                data_c
                    .as_ref()
                    .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            recorded.pop();
            let _ = write_recorded_mounts(work_dir, &recorded);
            let code = if err.raw_os_error() == Some(libc::EPERM) {
                RpcCode::PermissionDenied
            } else {
                RpcCode::FailedPrecondition
            };
            return Err(RpcStatus::err(
                code,
                format!("mount rootfs ({mtype} -> {}): {err}", target.display()),
            ));
        }

        if effective_bind
            && let Some(remount_flags) = bind_remount_flags(flags)
        {
            let remount_rc = unsafe {
                libc::mount(
                    std::ptr::null(),
                    tgt_c.as_ptr(),
                    std::ptr::null(),
                    remount_flags,
                    std::ptr::null(),
                )
            };
            if remount_rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(RpcStatus::err(
                    RpcCode::FailedPrecondition,
                    format!("remount bind rootfs {}: {err}", target.display()),
                ));
            }
        }

        if propagation_flags != 0 {
            let prop_rc = unsafe {
                libc::mount(
                    std::ptr::null(),
                    tgt_c.as_ptr(),
                    std::ptr::null(),
                    propagation_flags,
                    std::ptr::null(),
                )
            };
            if prop_rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(RpcStatus::err(
                    RpcCode::FailedPrecondition,
                    format!("set rootfs mount propagation {}: {err}", target.display()),
                ));
            }
        }

        if let Some(last) = recorded.last_mut() {
            last.mount_id = read_fd_mount_id(&target);
        }
        write_recorded_mounts(work_dir, &recorded)?;
    }
    Ok(())
}

/// Unwind recorded rootfs mounts inside one container work directory in reverse mount order.
pub fn unwind_recorded_rootfs_mounts(work_dir: &Path) -> Result<(), String> {
    let state_path = work_dir.join(ROOTFS_MOUNTS_FILE);
    let raw = match std::fs::read(&state_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}", state_path.display())),
    };
    let mounts: Vec<RecordedRootfsMount> = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", state_path.display()))?;
    for m in mounts.iter().rev() {
        if !m.target.exists() {
            continue;
        }
        let mounted = match m.mount_id {
            Some(id) => read_fd_mount_id(&m.target) == Some(id) && is_path_mountpoint(&m.target),
            None => is_path_mountpoint(&m.target),
        };
        if !mounted {
            continue;
        }
        let tgt_c = CString::new(m.target.as_os_str().as_bytes())
            .map_err(|_| format!("invalid mount target {}", m.target.display()))?;
        if unsafe { libc::umount2(tgt_c.as_ptr(), 0) } != 0 {
            let err = std::io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                return Err(format!("unmount rootfs {}: {err}", m.target.display()));
            }
        }
    }
    match std::fs::remove_file(&state_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", state_path.display())),
    }
}

/// Unwind all recorded rootfs mounts under a shim `work_root` (used by offline `shim delete`, `CLOUD2-P1-17`).
pub fn unwind_all_work_root_mounts(work_root: &Path) -> Result<(), String> {
    unwind_recorded_rootfs_mounts(work_root)?;
    let entries = match std::fs::read_dir(work_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read work_root {}: {e}", work_root.display())),
    };
    for ent in entries {
        let ent = ent.map_err(|e| format!("read work_root entry: {e}"))?;
        if ent.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            unwind_recorded_rootfs_mounts(&ent.path())?;
        }
    }
    Ok(())
}

impl TtrpcHandler for OsShimService {
    fn handle<'a>(
        &'a self,
        req: TtrpcRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RpcStatus>> + 'a>> {
        Box::pin(async move {
            if req.service != TASK_V2_SERVICE && req.service != TASK_V3_SERVICE {
                return Err(RpcStatus::err(
                    RpcCode::Unimplemented,
                    format!("unsupported TTRPC service: {}", req.service),
                ));
            }
            match req.method.as_str() {
                "Create" => self.handle_create(&req.payload).await,
                "Start" => self.handle_start(&req.payload).await,
                "State" => self.handle_state(&req.payload).await,
                "Kill" => self.handle_kill(&req.payload).await,
                "Wait" => self.handle_wait(&req.payload).await,
                "Exec" => self.handle_exec(&req.payload).await,
                "Delete" => self.handle_delete(&req.payload).await,
                "Pids" => self.handle_pids(&req.payload).await,
                "Connect" => self.handle_connect(&req.payload).await,
                "Shutdown" => self.handle_shutdown(&req.payload).await,
                other => Err(RpcStatus::err(
                    RpcCode::Unimplemented,
                    format!("unsupported Task method: {other}"),
                )),
            }
        })
    }
}

fn validate_opt_stdio(
    raw: &str,
    is_input: bool,
    label: &str,
) -> Result<Option<PathBuf>, RpcStatus> {
    if raw.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(raw);
    validate_stdio_path(&path, is_input).map_err(|e| OsShimService::errno_to_status(e, label))?;
    Ok(Some(path))
}

fn validate_host_path_no_symlinks(
    path: &Path,
    label: &str,
    must_exist: bool,
) -> Result<(), RpcStatus> {
    if path.as_os_str().is_empty() || path.as_os_str().as_bytes().contains(&0) {
        return Err(RpcStatus::err(
            RpcCode::InvalidArgument,
            format!("{label} is empty or contains NUL"),
        ));
    }
    if !path.is_absolute() {
        return Err(RpcStatus::err(
            RpcCode::InvalidArgument,
            format!("{label} must be absolute: {}", path.display()),
        ));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(RpcStatus::err(
                RpcCode::PermissionDenied,
                format!("{label} must not contain '..': {}", path.display()),
            ));
        }
        cur.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RpcStatus::err(
                        RpcCode::PermissionDenied,
                        format!("refusing symlink component in {label}: {}", cur.display()),
                    ));
                }
            }
            Err(_) if !must_exist && cur == path => {}
            Err(_) => {
                return Err(RpcStatus::err(
                    RpcCode::NotFound,
                    format!("{label} path not found: {}", cur.display()),
                ));
            }
        }
    }
    Ok(())
}

fn validate_published_descriptor(desc: &PublishedVolumeDescriptor) -> Result<(), RpcStatus> {
    use std::os::unix::fs::FileTypeExt;
    if desc.state != PublicationState::Published {
        return Err(RpcStatus::err(
            RpcCode::FailedPrecondition,
            "CSI publication is not in published state",
        ));
    }
    if !matches!(desc.stage_backend.as_str(), "shim" | "fuse3") {
        return Err(RpcStatus::err(
            RpcCode::FailedPrecondition,
            "unsupported publication backend",
        ));
    }
    if desc.public_unencrypted_ro && !desc.readonly {
        return Err(RpcStatus::err(
            RpcCode::PermissionDenied,
            "public_unencrypted CSI publication must be read-only (EACCES)",
        ));
    }
    if desc.encryption_mode == Some(abi::remote_volume::VolumeEncryptionMode::PublicUnencrypted)
        && (!desc.readonly || !desc.public_unencrypted_ro)
    {
        return Err(RpcStatus::err(
            RpcCode::PermissionDenied,
            "PublicUnencrypted CSI publication requires explicit public_unencrypted_ro and readonly (EACCES)",
        ));
    }
    if desc.encryption_mode == Some(abi::remote_volume::VolumeEncryptionMode::Encrypted)
        && desc.public_unencrypted_ro
    {
        return Err(RpcStatus::err(
            RpcCode::PermissionDenied,
            "Encrypted CSI publication cannot declare public_unencrypted_ro (EACCES)",
        ));
    }
    if desc.volume_kind == CsiVolumeKind::Cowfs && !desc.readonly && desc.handoff_socket.is_none() {
        return Err(RpcStatus::err(
            RpcCode::FailedPrecondition,
            "missing writer handoff socket",
        ));
    }
    for path in desc.handoff_socket.iter().chain(desc.nbd_socket.iter()) {
        if !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            return Err(RpcStatus::err(
                RpcCode::FailedPrecondition,
                "storage socket unavailable",
            ));
        }
    }
    validate_host_path_no_symlinks(&desc.store_dir, "csi.store_dir", true)?;
    if let Some(ref sock) = desc.nbd_socket {
        validate_host_path_no_symlinks(sock, "csi.nbd_socket", true)?;
    }
    if let Some(ref f) = desc.fence_file {
        validate_host_path_no_symlinks(f, "csi.fence_file", false)?;
    }
    if let Some(ref h) = desc.handoff_socket {
        validate_host_path_no_symlinks(h, "csi.handoff_socket", true)?;
    }
    if let Some(ref l) = desc.lock_file {
        validate_host_path_no_symlinks(l, "csi.lock_file", false)?;
    }
    Ok(())
}

fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect()
}

fn derive_vdev_name(dest: &str, used: &mut HashSet<String>) -> Result<String, RpcStatus> {
    if let Some(rest) = dest.strip_prefix("/dev/")
        && rest.starts_with("vd")
        && rest.len() >= 3
        && rest[2..].bytes().all(|b| b.is_ascii_digit())
    {
        if !used.insert(rest.to_string()) {
            return Err(RpcStatus::err(
                RpcCode::InvalidArgument,
                format!("duplicate block device target /dev/{rest}"),
            ));
        }
        return Ok(rest.to_string());
    }
    for i in 0..64 {
        let cand = format!("vd{i}");
        if used.insert(cand.clone()) {
            return Ok(cand);
        }
    }
    Err(RpcStatus::err(
        RpcCode::InvalidArgument,
        "too many raw block devices attached to container",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::RecordingEventPublisher;

    fn service(root: &Path, state: Option<PathBuf>) -> OsShimService {
        OsShimService::new(
            ShimConfig {
                namespace: "u1000".into(),
                work_root: root.into(),
                csi_node_state_dir: state,
                cni_state_dir: None,
                cni_tenant: None,
                containerd_address: None,
                publish_binary: None,
                event_publisher: None,
                key_bundle_path: None,
            },
            watch::channel(false).0,
        )
    }

    fn service_with_events(
        root: &Path,
        ns: &str,
        cni_dir: Option<PathBuf>,
        events: Arc<RecordingEventPublisher>,
    ) -> OsShimService {
        OsShimService::new(
            ShimConfig {
                namespace: ns.into(),
                work_root: root.into(),
                csi_node_state_dir: None,
                cni_state_dir: cni_dir,
                cni_tenant: None,
                containerd_address: None,
                publish_binary: None,
                event_publisher: Some(events),
                key_bundle_path: None,
            },
            watch::channel(false).0,
        )
    }

    #[test]
    fn rejects_bundle_state_and_direct_csi_options() {
        let root = std::env::temp_dir();
        let spec: OciSpec = serde_json::from_value(serde_json::json!({
            "annotations":{"os.csi/node-state":"/untrusted"},
            "mounts":[{"destination":"/data","source":"/untrusted/target","options":["rw"]}]
        }))
        .unwrap();
        assert!(service(&root, None).resolve_volumes(&spec).is_err());
        let shim = service(&root, Some(root.clone()));
        for opt in ["os-csi-store=/untrusted", "os-csi-vol=vol0"] {
            let mut direct = spec.clone();
            direct.mounts[0].source = root.display().to_string();
            direct.mounts[0].options = vec!["ro".into(), opt.into()];
            assert!(
                matches!(shim.resolve_volumes(&direct),Err(e) if e.code==RpcCode::PermissionDenied as i32)
            );
        }
    }

    #[tokio::test]
    async fn unsupported_io_methods_return_unimplemented() {
        let shim = service(&std::env::temp_dir(), None);
        for method in ["CloseIO", "ResizePty"] {
            let req = TtrpcRequest {
                service: TASK_V2_SERVICE.into(),
                method: method.into(),
                ..Default::default()
            };
            assert_eq!(
                shim.handle(req).await.unwrap_err().code,
                RpcCode::Unimplemented as i32
            );
        }
    }

    #[tokio::test]
    async fn delete_retains_deleting_entry_through_failed_cleanup_and_retry() {
        let root = std::env::temp_dir().join(format!("shim-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        std::fs::write(bundle.join("config.json"),br#"{"ociVersion":"1.0.2","annotations":{"io.kubernetes.cri.container-type":"sandbox"}}"#).unwrap();
        let shim = service(&root, None);
        let id = "retry";
        shim.handle_create(
            &CreateTaskRequest {
                id: id.into(),
                bundle: bundle.display().to_string(),
                ..Default::default()
            }
            .encode(),
        )
        .await
        .unwrap();
        let ctr = shim.get_container(id).unwrap();
        let path = ctr.work_store_dir.clone();
        let saved = root.join("saved");
        std::fs::rename(&path, &saved).unwrap();
        std::fs::write(&path, b"cleanup obstruction").unwrap();
        let del = DeleteRequest {
            id: id.into(),
            exec_id: String::new(),
        }
        .encode();
        assert_eq!(
            shim.handle_delete(&del).await.unwrap_err().code,
            RpcCode::Internal as i32
        );
        assert!(Arc::ptr_eq(&ctr, &shim.get_container(id).unwrap()));
        let start = StartRequest {
            id: id.into(),
            exec_id: String::new(),
        }
        .encode();
        assert_eq!(
            shim.handle_start(&start).await.unwrap_err().code,
            RpcCode::FailedPrecondition as i32
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(saved, &path).unwrap();
        shim.handle_delete(&del).await.unwrap();
        assert!(!path.exists());
        assert!(shim.get_container(id).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn delete_on_running_container_resets_deleting_allows_kill_and_emits_ordered_events() {
        let root = std::env::temp_dir().join(format!("shim-r2-kill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        std::fs::write(
            bundle.join("config.json"),
            br#"{"ociVersion":"1.0.2","annotations":{"io.kubernetes.cri.container-type":"sandbox"}}"#,
        )
        .unwrap();
        let events = Arc::new(RecordingEventPublisher::new());
        let shim = service_with_events(&root, "u1000", None, Arc::clone(&events));
        let id = "live-pod";

        shim.handle_create(
            &CreateTaskRequest {
                id: id.into(),
                bundle: bundle.display().to_string(),
                ..Default::default()
            }
            .encode(),
        )
        .await
        .unwrap();
        shim.handle_start(
            &StartRequest {
                id: id.into(),
                exec_id: String::new(),
            }
            .encode(),
        )
        .await
        .unwrap();

        // CLOUD2-P1-20: Delete while running fails with FailedPrecondition (EBUSY),
        // MUST reset `*deleting = false`, and Kill MUST succeed!
        let del_bytes = DeleteRequest {
            id: id.into(),
            exec_id: String::new(),
        }
        .encode();
        assert_eq!(
            shim.handle_delete(&del_bytes).await.unwrap_err().code,
            RpcCode::FailedPrecondition as i32
        );

        // Timed-out Wait cancels cleanly without leaking threads (CLOUD2-P2-20).
        let wait_bytes = WaitRequest {
            id: id.into(),
            exec_id: String::new(),
        }
        .encode();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                shim.handle_wait(&wait_bytes),
            )
            .await
            .is_err()
        );

        // Kill MUST succeed after failed Delete on running container!
        shim.handle_kill(
            &KillRequest {
                id: id.into(),
                exec_id: String::new(),
                signal: 9,
                all: true,
            }
            .encode(),
        )
        .await
        .unwrap();

        // Wait for async exit event WITHOUT calling Wait first (CLOUD2-P2-19)!
        for _ in 0..100 {
            if events
                .snapshot()
                .iter()
                .any(|e| e.topic == TOPIC_TASK_EXIT)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Now Delete succeeds cleanly.
        shim.handle_delete(&del_bytes).await.unwrap();

        let snap = events.snapshot();
        let topics: Vec<&str> = snap.iter().map(|e| e.topic.as_str()).collect();
        assert_eq!(
            topics,
            vec![
                TOPIC_TASK_CREATE,
                TOPIC_TASK_START,
                TOPIC_TASK_EXIT,
                TOPIC_TASK_DELETE
            ]
        );
        assert!(snap.iter().all(|e| e.namespace == "u1000"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scoped_cni_lookup_rejects_cross_tenant_and_ignores_global_alias() {
        let root = std::env::temp_dir().join(format!("shim-r2-cni-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cni_dir = root.join("cni");
        std::fs::create_dir_all(cni_dir.join("attachments")).unwrap();
        let make_desc = |tenant: &str, net: &str| {
            serde_json::json!({
                "version": 1,
                "container_id": "pod-1",
                "ifname": "eth0",
                "netns": "/run/netns/p1",
                "tenant": tenant,
                "cluster": "default",
                "network": net,
                "node_id": "node-a",
                "ip": "10.65.0.2",
                "prefix_len": 24,
                "gateway": "10.65.0.1",
                "cidr": "10.65.0.0/24",
                "mtu": 1420,
                "lease_id": 7,
                "fence_epoch": 1,
                "driver": "userspace",
                "created_at": 1
            })
        };
        // Plant an unscoped global alias for tenant u2000 AND a scoped file for u2000.
        std::fs::write(
            cni_dir.join("attachments/pod-1.json"),
            serde_json::to_vec(&make_desc("u2000", "default")).unwrap(),
        )
        .unwrap();
        let u2000_dir = cni_dir.join("networks/u2000/default/eth0/attachments");
        std::fs::create_dir_all(&u2000_dir).unwrap();
        std::fs::write(
            u2000_dir.join("pod-1.json"),
            serde_json::to_vec(&make_desc("u2000", "default")).unwrap(),
        )
        .unwrap();

        let events = Arc::new(RecordingEventPublisher::new());
        let shim_u1000 = service_with_events(&root, "u1000", Some(cni_dir.clone()), events);
        let spec = OciSpec::default();
        // Shim authenticated for tenant u1000 MUST NOT load u2000's global alias or scoped file!
        assert!(
            shim_u1000
                .load_scoped_cni_attachment(&cni_dir, &spec, "pod-1")
                .unwrap()
                .is_none()
        );
        // Annotation trying to claim tenant u2000 must be rejected with PermissionDenied.
        let mut forged = OciSpec::default();
        forged
            .annotations
            .insert("os.cni/tenant".into(), "u2000".into());
        assert_eq!(
            shim_u1000
                .load_scoped_cni_attachment(&cni_dir, &forged, "pod-1")
                .unwrap_err()
                .code,
            RpcCode::PermissionDenied as i32
        );

        // Legitimate u1000 scoped attachment loads cleanly.
        let u1000_dir = cni_dir.join("networks/u1000/default/eth0/attachments");
        std::fs::create_dir_all(&u1000_dir).unwrap();
        std::fs::write(
            u1000_dir.join("pod-1.json"),
            serde_json::to_vec(&make_desc("u1000", "default")).unwrap(),
        )
        .unwrap();
        let loaded = shim_u1000
            .load_scoped_cni_attachment(&cni_dir, &spec, "pod-1")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.tenant, "u1000");
        assert_eq!(loaded.ip, "10.65.0.2");

        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn snapshotter_rootfs_mounts_fail_closed_on_unsupported_type() {
        let root = std::env::temp_dir().join(format!("shim-r2-rootfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(
            bundle.join("config.json"),
            br#"{"ociVersion":"1.0.2","annotations":{"io.kubernetes.cri.container-type":"sandbox"}}"#,
        )
        .unwrap();
        let shim = service(&root, None);
        let err = shim
            .handle_create(
                &CreateTaskRequest {
                    id: "bad-rootfs".into(),
                    bundle: bundle.display().to_string(),
                    rootfs: vec![Mount {
                        mount_type: "unknownfs".into(),
                        source: "/nonexistent".into(),
                        target: String::new(),
                        options: Vec::new(),
                    }],
                    ..Default::default()
                }
                .encode(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, RpcCode::FailedPrecondition as i32);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bind_remount_preserves_security_and_atime_flags_and_separates_propagation() {
        let rw_opts = parse_mount_flags_and_data(&[
            "bind".into(),
            "nosuid".into(),
            "nodev".into(),
            "noexec".into(),
            "relatime".into(),
            "private".into(),
        ])
        .unwrap();
        assert!(rw_opts.is_bind);
        assert_eq!(rw_opts.propagation_flags, libc::MS_PRIVATE);
        assert_eq!(
            rw_opts.mount_flags & (libc::MS_BIND | libc::MS_REC),
            libc::MS_BIND
        );
        assert_eq!(
            bind_remount_flags(rw_opts.mount_flags),
            Some(
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC
                    | libc::MS_RELATIME
            )
        );

        let ro_opts = parse_mount_flags_and_data(&[
            "rbind".into(),
            "ro".into(),
            "nosuid".into(),
            "noatime".into(),
            "strictatime".into(),
            "sync".into(),
            "dirsync".into(),
            "rprivate".into(),
        ])
        .unwrap();
        assert!(ro_opts.is_bind);
        assert_eq!(ro_opts.propagation_flags, libc::MS_PRIVATE | libc::MS_REC);
        assert_eq!(
            ro_opts.mount_flags & (libc::MS_BIND | libc::MS_REC),
            libc::MS_BIND | libc::MS_REC
        );
        assert_eq!(
            bind_remount_flags(ro_opts.mount_flags),
            Some(
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NOATIME
                    | libc::MS_STRICTATIME
                    | libc::MS_SYNCHRONOUS
                    | libc::MS_DIRSYNC
            )
        );

        // `rprivate` must NOT leak `MS_REC` into a non-recursive `bind`.
        let rpriv_bind = parse_mount_flags_and_data(&["bind".into(), "rprivate".into()]).unwrap();
        assert_eq!(
            rpriv_bind.mount_flags & (libc::MS_BIND | libc::MS_REC),
            libc::MS_BIND
        );
        assert_eq!(rpriv_bind.propagation_flags, libc::MS_PRIVATE | libc::MS_REC);
        assert_eq!(bind_remount_flags(rpriv_bind.mount_flags), None);
    }

    #[test]
    fn wave_e_shim_descriptor_and_mount_option_policy() {
        let dir = std::env::temp_dir().join(format!("os-shim-wave-e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();

        let base_desc = PublishedVolumeDescriptor {
            state: PublicationState::Published,
            mount_id: None,
            volume_id: "v-enc".into(),
            volume_kind: CsiVolumeKind::Cowfs,
            store_dir: store.clone(),
            staging_target_path: dir.join("stage"),
            target_path: dir.join("target"),
            readonly: true,
            fence_epoch: 1,
            lease_id: 1,
            node_id: "n0".into(),
            block_size: 4096,
            capacity_bytes: 1024 * 1024,
            stage_backend: "shim".into(),
            nbd_socket: None,
            fence_file: None,
            handoff_socket: None,
            lock_file: None,
            encryption_mode: Some(abi::remote_volume::VolumeEncryptionMode::PublicUnencrypted),
            public_unencrypted_ro: true,
            dek_wrap_path: None,
            keyring_path: None,
        };
        // Explicit RO PublicUnencrypted descriptor passes validation.
        assert!(validate_published_descriptor(&base_desc).is_ok());

        // Missing public_unencrypted_ro opt-in -> PermissionDenied!
        let mut no_opt = base_desc.clone();
        no_opt.public_unencrypted_ro = false;
        assert_eq!(
            validate_published_descriptor(&no_opt).unwrap_err().code,
            RpcCode::PermissionDenied as i32
        );

        // RW PublicUnencrypted -> PermissionDenied!
        let mut rw_pub = base_desc.clone();
        rw_pub.readonly = false;
        assert_eq!(
            validate_published_descriptor(&rw_pub).unwrap_err().code,
            RpcCode::PermissionDenied as i32
        );

        // Encrypted with public_unencrypted_ro -> PermissionDenied!
        let mut enc_downgrade = base_desc;
        enc_downgrade.encryption_mode = Some(abi::remote_volume::VolumeEncryptionMode::Encrypted);
        assert_eq!(
            validate_published_descriptor(&enc_downgrade)
                .unwrap_err()
                .code,
            RpcCode::PermissionDenied as i32
        );

        // OCI mount with rw + rootflags=public_unencrypted -> PermissionDenied!
        let svc = service(&dir, None);
        let spec: OciSpec = serde_json::from_value(serde_json::json!({
            "mounts": [{
                "destination": "/sysroot",
                "source": store.to_str().unwrap(),
                "options": ["rw", "rootflags=public_unencrypted"]
            }]
        }))
        .unwrap();
        let err = svc.resolve_volumes(&spec).unwrap_err();
        assert_eq!(err.code, RpcCode::PermissionDenied as i32);

        // Medium 6: resolve_volumes preserves validated key_bundle_path + dek_wrap_path on
        // `OciVolumeMount::CowFsVolume` AND rejects `fuse3` encrypted descriptors lacking keys!
        let csi_state = dir.join("csi-state");
        let target = dir.join("pub-target");
        let pub_dir = csi_state.join("published");
        let fence_dir = csi_state.join("fences");
        let lock_dir = csi_state.join("locks");
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::create_dir_all(&fence_dir).unwrap();
        std::fs::create_dir_all(&lock_dir).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let vol_hash = os_csi::fencing::sha256_hex("v-enc-handoff");
        let fence_file = fence_dir.join(format!("{}.json", &vol_hash[..16]));
        let lock_file = lock_dir.join(format!("{}.lock", &vol_hash[..16]));
        let _stage_lock = std::fs::File::create(lock_file.with_extension("stage")).unwrap();
        _stage_lock.lock().unwrap();
        let fence_state = os_csi::node::FenceStateFile {
            volume_id: "v-enc-handoff".into(),
            fence_epoch: 1,
            lease_id: 7,
            node_id: "n0".into(),
            fenced: false,
        };
        std::fs::write(&fence_file, serde_json::to_vec(&fence_state).unwrap()).unwrap();

        let bundle = os_csi::volume_crypto::NativeVolumeKeyBundle::generate().unwrap();
        let kp_path = dir.join("shim-key.json");
        let kp_json = serde_json::json!({
            "ml_kem_1024_seed_b64": base64_url_no_pad(bundle.kem_seed()),
            "ml_dsa_87_seed_b64": base64_url_no_pad(bundle.dsa_seed()),
        });
        os_csi::volume_crypto::write_private_file_0600_exclusive(
            &kp_path,
            &serde_json::to_vec(&kp_json).unwrap(),
        )
        .unwrap();
        let (_ctx, upd) =
            os_csi::volume_crypto::provision_local_encrypted_volume_context(&bundle).unwrap();
        let wrap_path = store.join("v-enc-handoff.update.json");
        os_csi::volume_crypto::write_private_file_0600_exclusive(
            &wrap_path,
            &serde_json::to_vec(&upd).unwrap(),
        )
        .unwrap();

        let enc_pub = PublishedVolumeDescriptor {
            state: PublicationState::Published,
            mount_id: None,
            volume_id: "v-enc-handoff".into(),
            volume_kind: CsiVolumeKind::Cowfs,
            store_dir: store.clone(),
            staging_target_path: dir.join("stage"),
            target_path: target.clone(),
            readonly: true,
            fence_epoch: 1,
            lease_id: 7,
            node_id: "n0".into(),
            block_size: 4096,
            capacity_bytes: 1024 * 1024,
            stage_backend: "fuse3".into(),
            nbd_socket: None,
            fence_file: Some(fence_file),
            handoff_socket: None,
            lock_file: Some(lock_file),
            encryption_mode: Some(abi::remote_volume::VolumeEncryptionMode::Encrypted),
            public_unencrypted_ro: false,
            dek_wrap_path: Some(wrap_path.clone()),
            keyring_path: None,
        };
        let desc_file = pub_dir.join(format!(
            "{}.json",
            os_csi::fencing::sha256_hex(&target.to_string_lossy())
        ));
        std::fs::write(&desc_file, serde_json::to_vec(&enc_pub).unwrap()).unwrap();
        let enc_spec: OciSpec = serde_json::from_value(serde_json::json!({
            "mounts": [{
                "destination": "/data",
                "source": target.to_str().unwrap(),
                "options": ["ro"]
            }]
        }))
        .unwrap();

        // Even with `stage_backend == "fuse3"`, missing shim key bundle MUST fail closed!
        let (tx_no, _) = watch::channel(false);
        let svc_no_key = OsShimService::new(
            ShimConfig {
                namespace: "default".into(),
                csi_node_state_dir: Some(csi_state.clone()),
                cni_state_dir: None,
                cni_tenant: None,
                work_root: dir.join("work-no"),
                containerd_address: None,
                publish_binary: None,
                event_publisher: None,
                key_bundle_path: None,
            },
            tx_no,
        );
        assert_eq!(
            svc_no_key.resolve_volumes(&enc_spec).unwrap_err().code,
            RpcCode::PermissionDenied as i32
        );

        // With valid 0600 key bundle, `OciVolumeMount::CowFsVolume` carries the full descriptor!
        let (tx_ok, _) = watch::channel(false);
        let svc_with_key = OsShimService::new(
            ShimConfig {
                namespace: "default".into(),
                csi_node_state_dir: Some(csi_state),
                cni_state_dir: None,
                cni_tenant: None,
                work_root: dir.join("work-ok"),
                containerd_address: None,
                publish_binary: None,
                event_publisher: None,
                key_bundle_path: Some(kp_path.clone()),
            },
            tx_ok,
        );
        let resolved = svc_with_key.resolve_volumes(&enc_spec).unwrap();
        assert_eq!(resolved.len(), 1);
        match &resolved[0] {
            OciVolumeMount::CowFsVolume { encryption, .. } => {
                let ed = encryption.as_ref().expect("encryption descriptor carried");
                assert_eq!(
                    ed.encryption_mode,
                    Some(abi::remote_volume::VolumeEncryptionMode::Encrypted)
                );
                assert_eq!(ed.key_bundle_path.as_deref(), Some(kp_path.as_path()));
                assert_eq!(ed.dek_wrap_path.as_deref(), Some(wrap_path.as_path()));
                assert!(!ed.public_unencrypted_ro);
            }
            other => panic!("expected CowFsVolume, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn base64_url_no_pad(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
            let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TBL[((n >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TBL[(n & 0x3f) as usize] as char);
            }
        }
        out
    }

    #[tokio::test]
    async fn handle_create_loads_cni_before_rootfs_mounts_and_unwinds_work_dir_on_error() {
        let root = std::env::temp_dir().join(format!("shim-r3-cni-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        let cni_dir = root.join("cni");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::create_dir_all(&cni_dir).unwrap();
        // Forged tenant annotation fails load_scoped_cni_attachment with PermissionDenied.
        std::fs::write(
            bundle.join("config.json"),
            br#"{"ociVersion":"1.0.2","annotations":{"io.kubernetes.cri.container-type":"sandbox","os.cni/tenant":"u2000"}}"#,
        )
        .unwrap();
        let events = Arc::new(RecordingEventPublisher::new());
        let shim = service_with_events(&root, "u1000", Some(cni_dir), events);
        let err = shim
            .handle_create(
                &CreateTaskRequest {
                    id: "cni-before-rootfs".into(),
                    bundle: bundle.display().to_string(),
                    rootfs: vec![Mount {
                        mount_type: "unknownfs".into(),
                        source: "/nonexistent".into(),
                        target: String::new(),
                        options: Vec::new(),
                    }],
                    ..Default::default()
                }
                .encode(),
            )
            .await
            .unwrap_err();
        // Must fail on CNI permission check BEFORE apply_rootfs_mounts (which would return FailedPrecondition).
        assert_eq!(err.code, RpcCode::PermissionDenied as i32);
        // No leaked work_store_dir under work_root.
        let work_root = root.join("work");
        if work_root.exists() {
            assert_eq!(std::fs::read_dir(&work_root).unwrap().count(), 0);
        }

        // Verify RootfsWorkGuard cleans up work_store_dir and recorded state on drop unless disarmed.
        let wd = root.join("guard-test");
        write_recorded_mounts(&wd, &[RecordedRootfsMount {
            target: root.join("nonexistent-target"),
            mount_id: None,
        }])
        .unwrap();
        assert!(wd.join(ROOTFS_MOUNTS_FILE).exists());
        {
            let _guard = RootfsWorkGuard::new(wd.clone());
        }
        assert!(!wd.exists());

        // Verify apply_rootfs_mounts unwinds recorded state on mid-loop `?` error.
        let wd2 = root.join("mid-loop-test");
        let rootfs2 = root.join("rootfs2");
        write_recorded_mounts(&wd2, &[RecordedRootfsMount {
            target: root.join("nonexistent-target-2"),
            mount_id: None,
        }])
        .unwrap();
        let err2 = apply_rootfs_mounts(
            &wd2,
            &rootfs2,
            &[Mount {
                mount_type: "bind".into(),
                source: "/src".into(),
                target: "../escape".into(),
                options: Vec::new(),
            }],
        )
        .unwrap_err();
        assert_eq!(err2.code, RpcCode::InvalidArgument as i32);
        assert!(!wd2.join(ROOTFS_MOUNTS_FILE).exists());

        std::fs::remove_dir_all(root).unwrap();
    }
}
