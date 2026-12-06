//! Ephemeral, isolated browser/Node WASM `SandboxKernel` for `kubelet` task execution (#84).
//!
//! Instantiated by `kubelet-agent.js` with ZERO shared state with the tab's host OS kernel:
//! - Fresh `LocalProcessTable` (PID 1 only, `memory.max` & `pids.max` enforced on `/`)
//! - Fresh `Vfs` + `MountNamespace` over an O(1)-forked `cowfs` root (`SandboxCowStore`)
//! - Minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom` ONLY — zero host devices!)
//! - Isolated `/proc` (PID 1 only), fresh `tmpfs` `/tmp`, strictly read-only `/input` (lazy
//!   range-verified OCI snapshot and/or `extra_inputs` at `/input/<name>`), writable `cowfs` `/output`
//! - Explicit rejection of ELF (`\x7fELF`) and non-Wasm binaries with `Errno::ENOEXEC`
//! - Direct `cowfs::push_cowfs_snapshot` staging with attempt-unique manifest annotations.

use crate::vfs_engine::{json_to_js, map_errno, wasi_errno_num};
use crate::vfs_engine::JsDeviceBackend;
use abi::Errno;
use abi::contract::{InstanceIdentity, mount_flags};
use abi::fs::Timespec;
use os_oci::{
    COWFS_SNAPSHOT_ARTIFACT_TYPE, COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE, OciImageConfig,
    OciImageManifest, OciReference, parse_sha256_digest,
};
use cowfs::oci_snapshot::{
    COWFS_ENCRYPTION_MODE_ANNOTATION, COWFS_KEY_EPOCH_ANNOTATION,
    COWFS_ORIGIN_LINEAGE_ID_ANNOTATION, ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OciPullOptions,
    open_oci_snapshot_cowfs_with_options, pull_cowfs_snapshot_with_options,
};
use cowfs::{
    CowFs, CowFsConfig, CowFsOpenMode, OciClient, OciHttpReply, OciPushOptions,
    OciTarImportOptions, OciTarLayerInput, OciTransport, import_oci_tar_layers,
    push_cowfs_snapshot,
};
use cowtree::pack::decode_pack_trailer;
use cowtree::{
    BlockLoc, COWFS_FORMAT_VERSION, CommitRequest, Digest, ForkRequest, GcLockGuard, GcRoot,
    HeadStore, PackId, PackMeta, PackStore, PackTrailer, ReceiveCommitRequest, RoPinGuard,
    SnapshotRecord, VolumeHead, VolumeId, WriterLease, WriterLockGuard, WriterMode,
};
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use kernel::proc_table::{LocalProcessTable, ReexecSpec};
use os_core::permissions::Identity;
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use vfs::devfs::DevTmpFs;
use vfs::memfs::MemFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::{
    BoxFuture, Cred, DefaultFilesystemFactory, FileType, Filesystem, FsId, FsType, MountBacking,
    MountFlags, SeekFrom, StartAnchor, Vfs,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

const SANDBOX_HOST_LABEL: &str = "browser-sandbox";
const MAX_SUMMARY_BYTES: usize = 4 * 1024;

struct EphemeralGuard;
impl WriterLockGuard for EphemeralGuard {}
impl GcLockGuard for EphemeralGuard {}
impl RoPinGuard for EphemeralGuard {}

/// Per-attempt ephemeral `HeadStore` + `PackStore` strictly scoped to a single `SandboxKernel`.
/// Never shared with or used as a fallback for the tab's persistent root OS volume.
#[derive(Default)]
struct SandboxCowStoreInner {
    volumes: HashMap<VolumeId, VolumeHead>,
    writers: HashMap<VolumeId, std::rc::Weak<dyn WriterLockGuard>>,
    last_fence: u64,
    snapshots: HashMap<(VolumeId, String), SnapshotRecord>,
    nodes: HashMap<Digest, Vec<u8>>,
    packs: HashMap<PackId, (PackMeta, Vec<u8>)>,
    blocks: HashMap<Digest, BlockLoc>,
}

#[derive(Default)]
struct SandboxCowStore {
    inner: RefCell<SandboxCowStoreInner>,
}

impl HeadStore for SandboxCowStore {
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async { Ok(Some(COWFS_FORMAT_VERSION)) })
    }

    fn grace_window_secs(&self) -> u64 {
        0
    }

    fn create_volume<'a>(
        &'a self,
        head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            if st.volumes.contains_key(&head.volume) {
                return Err(Errno::EEXIST);
            }
            for (d, raw) in initial_nodes {
                st.nodes.insert(*d, raw.clone());
            }
            st.volumes.insert(head.volume.clone(), head.clone());
            Ok(head.clone())
        })
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            self.inner
                .borrow()
                .volumes
                .get(volume)
                .cloned()
                .ok_or(Errno::ENOENT)
        })
    }

    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move { Ok(self.inner.borrow().volumes.values().cloned().collect()) })
    }

    fn commit_received_root<'a>(
        &'a self,
        req: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            for (d, raw) in &req.put_nodes {
                st.nodes.insert(*d, raw.clone());
            }
            for (d, loc) in &req.put_blocks {
                st.blocks.insert(*d, loc.clone());
            }
            let next_head = if let Some(prev) = st.volumes.get(&req.volume) {
                VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: req.volume.clone(),
                    incarnation: prev.incarnation,
                    fence: prev.fence,
                    epoch: prev.epoch.saturating_add(1),
                    root: req.new_root,
                    parent_volume: prev.parent_volume.clone(),
                    ephemeral_if_unmodified: false,
                    modified: true,
                    updated_at: req.committed_at,
                    encryption: None,
                }
            } else {
                VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: req.volume.clone(),
                    incarnation: 1,
                    fence: 1,
                    epoch: 1,
                    root: req.new_root,
                    parent_volume: None,
                    ephemeral_if_unmodified: false,
                    modified: true,
                    updated_at: req.committed_at,
                    encryption: None,
                }
            };
            st.volumes.insert(req.volume.clone(), next_head.clone());
            if let Some(ref snap) = req.snapshot_name {
                st.snapshots.insert(
                    (req.volume.clone(), snap.clone()),
                    SnapshotRecord {
                        volume: req.volume.clone(),
                        name: snap.clone(),
                        root: next_head.root,
                        epoch: next_head.epoch,
                        created_at: req.committed_at,
                    },
                );
            }
            Ok(next_head)
        })
    }

    fn stage_objects<'a>(
        &'a self,
        nodes: &'a [(Digest, Vec<u8>)],
        _packs: &'a [PackMeta],
        blocks: &'a [(Digest, BlockLoc)],
        _now: Timespec,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            for (d, raw) in nodes {
                st.nodes.insert(*d, raw.clone());
            }
            for (d, loc) in blocks {
                st.blocks.insert(*d, loc.clone());
            }
            Ok(())
        })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            let st = self.inner.borrow();
            let mut head = st.volumes.get(volume).cloned().ok_or(Errno::ENOENT)?;
            if let Some(snap_name) = snapshot {
                let snap = st
                    .snapshots
                    .get(&(volume.clone(), snap_name.to_string()))
                    .ok_or(Errno::ENOENT)?;
                head.root = snap.root;
                head.epoch = snap.epoch;
            }
            Ok((head, Box::new(EphemeralGuard) as Box<dyn RoPinGuard>))
        })
    }

    fn unpin_ro_root<'a>(&'a self, _pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn acquire_writer<'a>(
        &'a self,
        volume: &'a VolumeId,
        mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            let prev_fence = st.volumes.get(volume).ok_or(Errno::ENOENT)?.fence;
            if st.writers.get(volume).and_then(|w| w.upgrade()).is_some()
                && mode != WriterMode::ForceTakeover
            {
                return Err(Errno::EBUSY);
            }
            st.last_fence = st
                .last_fence
                .max(prev_fence)
                .checked_add(1)
                .ok_or(Errno::EFBIG)?;
            let fence = st.last_fence;
            let head = st.volumes.get_mut(volume).ok_or(Errno::ENOENT)?;
            head.fence = fence;
            let h = head.clone();
            let guard: Rc<dyn WriterLockGuard> = Rc::new(EphemeralGuard);
            st.writers.insert(volume.clone(), Rc::downgrade(&guard));
            Ok(WriterLease {
                volume: h.volume.clone(),
                incarnation: h.incarnation,
                fence: h.fence,
                epoch: h.epoch,
                head: h,
                forked_from: None,
                expires_at: None,
                guard,
            })
        })
    }

    fn renew_writer<'a>(&'a self, _lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            if st
                .writers
                .get(&lease.volume)
                .and_then(|w| w.upgrade())
                .is_some_and(|w| Rc::ptr_eq(&w, &lease.guard))
            {
                st.writers.remove(&lease.volume);
            }
            Ok(())
        })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.inner
                .borrow()
                .nodes
                .get(digest)
                .cloned()
                .ok_or(Errno::ENOENT)
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move { Ok(self.inner.borrow().blocks.get(digest).cloned()) })
    }

    fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            let head = st.volumes.get(&req.volume).ok_or(Errno::ENOENT)?;
            if head.incarnation != req.expected_incarnation
                || head.fence != req.expected_fence
                || head.epoch != req.expected_epoch
                || st
                    .writers
                    .get(&req.volume)
                    .and_then(|w| w.upgrade())
                    .is_none()
            {
                return Err(Errno::ESTALE);
            }
            let next_epoch = head.epoch.checked_add(1).ok_or(Errno::EFBIG)?;
            for (d, raw) in &req.put_nodes {
                st.nodes.insert(*d, raw.clone());
            }
            for (d, loc) in &req.put_blocks {
                st.blocks.insert(*d, loc.clone());
            }
            let head = st.volumes.get_mut(&req.volume).expect("validated volume");
            head.epoch = next_epoch;
            head.root = req.new_root;
            head.modified = true;
            head.updated_at = req.committed_at;
            Ok(head.clone())
        })
    }

    fn create_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
        head: &'a VolumeHead,
        now: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            let rec = SnapshotRecord {
                volume: volume.clone(),
                name: name.to_string(),
                root: head.root,
                epoch: head.epoch,
                created_at: now,
            };
            self.inner
                .borrow_mut()
                .snapshots
                .insert((volume.clone(), name.to_string()), rec.clone());
            Ok(rec)
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            self.inner
                .borrow()
                .snapshots
                .get(&(volume.clone(), name.to_string()))
                .cloned()
                .ok_or(Errno::ENOENT)
        })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            Ok(self
                .inner
                .borrow()
                .snapshots
                .iter()
                .filter(|((v, _), _)| v == volume)
                .map(|(_, r)| r.clone())
                .collect())
        })
    }

    fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.inner
                .borrow_mut()
                .snapshots
                .remove(&(volume.clone(), name.to_string()));
            Ok(())
        })
    }

    fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            if st.volumes.contains_key(&req.new_volume) {
                return Err(Errno::EEXIST);
            }
            let head = VolumeHead {
                format_version: COWFS_FORMAT_VERSION,
                volume: req.new_volume.clone(),
                incarnation: 1,
                fence: 0,
                epoch: 0,
                root: req.source_root,
                parent_volume: Some(req.source_volume.clone()),
                ephemeral_if_unmodified: req.ephemeral_if_unmodified,
                modified: false,
                updated_at: req.created_at,
                encryption: None,
            };
            st.volumes.insert(req.new_volume.clone(), head.clone());
            Ok(head)
        })
    }

    fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            st.volumes.remove(volume);
            st.writers.remove(volume);
            st.snapshots.retain(|(v, _), _| v != volume);
            Ok(())
        })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut st = self.inner.borrow_mut();
            let head = st.volumes.get(&lease.volume).ok_or(Errno::ENOENT)?;
            if head.incarnation != lease.incarnation
                || head.fence != lease.fence
                || head.epoch != lease.epoch
                || !st
                    .writers
                    .get(&lease.volume)
                    .and_then(|w| w.upgrade())
                    .is_some_and(|w| Rc::ptr_eq(&w, &lease.guard))
            {
                return Err(Errno::ESTALE);
            }
            if only_if_unmodified_ephemeral && (!head.ephemeral_if_unmodified || head.modified) {
                return Ok(false);
            }
            st.volumes.remove(&lease.volume);
            st.writers.remove(&lease.volume);
            st.snapshots
                .retain(|(volume, _), _| volume != &lease.volume);
            Ok(true)
        })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _new_head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn acquire_gc_lock(&self, _exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async { Ok(Box::new(EphemeralGuard) as Box<dyn GcLockGuard>) })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            let st = self.inner.borrow();
            let mut roots = Vec::new();
            for h in st.volumes.values() {
                roots.push(GcRoot {
                    volume: h.volume.clone(),
                    root: h.root,
                    pinned_until: None,
                });
            }
            for s in st.snapshots.values() {
                roots.push(GcRoot {
                    volume: s.volume.clone(),
                    root: s.root,
                    pinned_until: None,
                });
            }
            Ok(roots)
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move { Ok(self.inner.borrow().packs.keys().cloned().collect()) })
    }

    fn prune_abandoned_ephemeral_forks(
        &self,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'_, usize> {
        Box::pin(async { Ok(0) })
    }

    fn sweep_metadata<'a>(
        &'a self,
        _keep_nodes: &'a HashSet<Digest>,
        _keep_packs: &'a HashSet<PackId>,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

impl PackStore for SandboxCowStore {
    fn write_pack<'a>(&'a self, pack_id: &'a PackId, bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async move {
            let entry_count = decode_pack_trailer(bytes)
                .map(|t| t.entries.len() as u32)
                .unwrap_or(0);
            let meta = PackMeta {
                pack_id: pack_id.clone(),
                size: bytes.len() as u32,
                entry_count,
                created_at: Timespec {
                    sec: crate::now_secs(),
                    nsec: 0,
                },
            };
            self.inner
                .borrow_mut()
                .packs
                .insert(pack_id.clone(), (meta.clone(), bytes.to_vec()));
            Ok(meta)
        })
    }

    fn read_pack_range<'a>(
        &'a self,
        pack_id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let st = self.inner.borrow();
            let (_, bytes) = st.packs.get(pack_id).ok_or(Errno::ENOENT)?;
            let start = offset as usize;
            let end = start.checked_add(len as usize).ok_or(Errno::EIO)?;
            if end > bytes.len() {
                return Err(Errno::EIO);
            }
            Ok(bytes[start..end].to_vec())
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let st = self.inner.borrow();
            let (_, bytes) = st.packs.get(pack_id).ok_or(Errno::ENOENT)?;
            decode_pack_trailer(bytes)
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move {
            Ok(self
                .inner
                .borrow()
                .packs
                .get(pack_id)
                .map(|(_, b)| b.len() as u64))
        })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move { Ok(self.inner.borrow().packs.keys().cloned().collect()) })
    }

    fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.inner.borrow_mut().packs.remove(pack_id);
            Ok(())
        })
    }
}

/// OCI HTTP transport scoped strictly to one sandbox attempt's derived storage credential.
struct SandboxOciTransport {
    fetch_fn: Function,
    token: String,
    instance_id: String,
}

impl OciTransport for SandboxOciTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply> {
        let method_s = method.to_string();
        let url_s = url.to_string();
        let hdrs = headers.to_vec();
        let body_v = body.to_vec();
        Box::pin(async move {
            let fields = Object::new();
            for (k, v) in &hdrs {
                Reflect::set(&fields, &k.as_str().into(), &v.as_str().into())
                    .map_err(|_| Errno::EINVAL)?;
            }
            let args = Array::new();
            args.push(&JsValue::from_str(&method_s));
            args.push(&JsValue::from_str(&url_s));
            args.push(&fields);
            args.push(&Uint8Array::from(body_v.as_slice()));
            let raw = self
                .fetch_fn
                .apply(&JsValue::UNDEFINED, &args)
                .map_err(|_| Errno::ENOTCONN)?;
            let reply = JsFuture::from(Promise::resolve(&raw))
                .await
                .map_err(|_| Errno::ENOTCONN)?;
            let get = |k: &str| Reflect::get(&reply, &k.into()).map_err(|_| Errno::EIO);
            let status = get("status")?.as_f64().ok_or(Errno::EIO)? as u16;
            let raw_headers = get("headers")?;
            let mut out_headers = Vec::new();
            if Array::is_array(&raw_headers) {
                let arr = Array::from(&raw_headers);
                for i in 0..arr.length() {
                    let pair = arr.get(i);
                    if Array::is_array(&pair) {
                        let p = Array::from(&pair);
                        if let (Some(k), Some(v)) = (p.get(0).as_string(), p.get(1).as_string()) {
                            out_headers.push((k, v));
                        }
                    }
                }
            }
            let body_bytes = get("body")?
                .dyn_into::<Uint8Array>()
                .map_err(|_| Errno::EIO)?
                .to_vec();
            Ok(OciHttpReply {
                status,
                headers: out_headers,
                body: body_bytes,
            })
        })
    }

    fn token_auth_headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-OS-Instance".into(), self.instance_id.clone()),
            ("X-Process-Token".into(), self.token.clone()),
        ]
    }
}

#[derive(Deserialize)]
struct SandboxBootConfig {
    workload_id: String,
    attempt_generation: u64,
    #[serde(default)]
    node_generation: u64,
    node_id: String,
    image_ref: String,
    entrypoint: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    input_ref: Option<String>,
    #[serde(default)]
    extra_inputs: BTreeMap<String, String>,
    base_url: String,
    storage_token: String,
    instance_id: String,
    #[serde(default = "default_mem_max")]
    memory_max_bytes: u64,
    #[serde(default = "default_pids_max")]
    pids_max: u32,
    #[serde(default)]
    trust_json: Option<String>,
    #[serde(default)]
    allow_unsigned_dev: bool,
    /// Explicit opt-in to stage `/output` as a `public_unencrypted` artifact (still strictly
    /// annotated with `VolumeEncryptionMode::PublicUnencrypted`, never unannotated plaintext).
    /// Defaults to `false`: production sandbox `/output` volumes are formatted as Option 2
    /// encrypted volumes with a fresh per-attempt CSPRNG `VolumeDek` + `LineageId`.
    #[serde(default)]
    allow_public_output: bool,
}

fn resolve_sandbox_trust(cfg: &SandboxBootConfig) -> Result<(Option<image::Trust>, bool), Errno> {
    if let Some(raw) = cfg.trust_json.as_deref() {
        let trust = image::Trust::parse(raw.as_bytes()).map_err(|_| Errno::EINVAL)?;
        return Ok((Some(trust), false));
    }
    if let Some(trust) = crate::current_boot_trust() {
        return Ok((Some(trust), false));
    }
    if cfg.allow_unsigned_dev {
        return Ok((None, true));
    }
    Err(Errno::EACCES)
}

fn default_mem_max() -> u64 {
    64 * 1024 * 1024
}
fn default_pids_max() -> u32 {
    8
}

fn sandbox_clock() -> Rc<dyn Fn() -> Timespec> {
    Rc::new(|| Timespec {
        sec: crate::now_secs(),
        nsec: 0,
    })
}

fn sandbox_cowfs_cfg() -> CowFsConfig {
    CowFsConfig::local_browser(sandbox_clock())
}

fn wasi_errno(e: Errno) -> u16 {
    wasi_errno_num(e) as u16
}

fn wasi_filetype(ft: FileType) -> u8 {
    match ft {
        FileType::Dir => 3,
        FileType::File => 4,
        FileType::Symlink => 7,
        FileType::CharDevice => 2,
        FileType::Socket => 6,
        FileType::Fifo => 0,
    }
}

/// Returns `true` strictly when the manifest/index JSON explicitly annotates
/// `org.os.cowfs.encryption_mode == "public_unencrypted"` with no conflicting encryption fields.
/// Unannotated legacy plaintext manifests return `false`.
fn manifest_declares_public_unencrypted(raw_manifest: &[u8]) -> bool {
    let Ok(val) = image::parse::<Value>(raw_manifest) else {
        return false;
    };
    let Some(ann) = val.get("annotations").and_then(Value::as_object) else {
        return false;
    };
    ann.get(COWFS_ENCRYPTION_MODE_ANNOTATION)
        .and_then(Value::as_str)
        == Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED)
        && !ann.contains_key(COWFS_ORIGIN_LINEAGE_ID_ANNOTATION)
        && !ann.contains_key(COWFS_KEY_EPOCH_ANNOTATION)
}

async fn pull_image_into_sandbox<T: OciTransport>(
    store: &Rc<SandboxCowStore>,
    client: &OciClient<T>,
    image_ref: &str,
    trust: Option<&image::Trust>,
    allow_unsigned_dev: bool,
) -> Result<(VolumeId, String), Errno> {
    let parsed = OciReference::parse(image_ref).ok_or(Errno::EINVAL)?;
    let (digest, raw_manifest) = if let Some(t) = trust {
        let (verified_digest, _key_id) =
            cowfs::verify_pqc_referrers(client, &parsed.repo, &parsed.reference, t).await?;
        let (fetched_digest, _mt, raw) =
            client.get_manifest(&parsed.repo, &verified_digest).await?;
        if fetched_digest != verified_digest {
            return Err(Errno::EIO);
        }
        (verified_digest, raw)
    } else if allow_unsigned_dev {
        let (digest, _mt, raw) = client.get_manifest(&parsed.repo, &parsed.reference).await?;
        (digest, raw)
    } else {
        return Err(Errno::EACCES);
    };
    let hex = parse_sha256_digest(&digest).ok_or(Errno::EIO)?;
    let vol = VolumeId(format!("img:{hex}"));
    let snap = "base".to_string();

    let val: Value = image::parse(&raw_manifest).map_err(|_| Errno::EIO)?;
    let obj = val.as_object().ok_or(Errno::EIO)?;
    let is_cowfs_snapshot = if obj.contains_key("manifests") {
        obj.get("artifactType").and_then(|v| v.as_str()) == Some(COWFS_SNAPSHOT_ARTIFACT_TYPE)
    } else {
        let art =
            obj.get("artifactType").and_then(|v| v.as_str()) == Some(COWFS_SNAPSHOT_ARTIFACT_TYPE);
        let cfg = obj
            .get("config")
            .and_then(|c| c.get("mediaType"))
            .and_then(|v| v.as_str())
            == Some(COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE);
        art || cfg
    };

    let now = Timespec {
        sec: crate::now_secs(),
        nsec: 0,
    };
    if is_cowfs_snapshot {
        let manifest_verified_signed = trust.is_some();
        let allow_public = (manifest_verified_signed
            && manifest_declares_public_unencrypted(&raw_manifest))
            || (!manifest_verified_signed && allow_unsigned_dev);
        let opts = OciPullOptions {
            allow_public_unencrypted: allow_public,
            ..OciPullOptions::default()
        };
        pull_cowfs_snapshot_with_options(
            client,
            &parsed.repo,
            &digest,
            &**store,
            &**store,
            &vol,
            Some(&snap),
            now,
            trust,
            allow_unsigned_dev,
            opts,
        )
        .await?;
    } else {
        let manifest: OciImageManifest = serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
        let cfg_bytes = client
            .get_blob(&parsed.repo, &manifest.config.digest)
            .await?;
        let cfg: OciImageConfig = image::parse(&cfg_bytes).map_err(|_| Errno::EINVAL)?;
        let mut layer_blobs = Vec::with_capacity(manifest.layers.len());
        for desc in &manifest.layers {
            layer_blobs.push(client.get_blob(&parsed.repo, &desc.digest).await?);
        }
        let inputs: Vec<OciTarLayerInput<'_>> = layer_blobs
            .iter()
            .enumerate()
            .map(|(idx, bytes)| OciTarLayerInput {
                bytes: bytes.as_slice(),
                expected_diff_id: cfg.rootfs.diff_ids.get(idx).map(String::as_str),
            })
            .collect();
        import_oci_tar_layers(
            Rc::clone(store),
            Rc::clone(store),
            vol.clone(),
            &inputs,
            &OciTarImportOptions::default(), // StrictConfined + SetuidPolicy::Reject
            Some(&snap),
            sandbox_cowfs_cfg(),
        )
        .await?;
    }
    Ok((vol, snap))
}

async fn mount_oci_ro_input<T: OciTransport + 'static>(
    client: OciClient<T>,
    raw_ref: &str,
    trust: Option<&image::Trust>,
    allow_unsigned_dev: bool,
    crypto: Option<cowtree::VolumeCryptoContext>,
) -> Result<Rc<MountBacking>, Errno> {
    let parsed = OciReference::parse(raw_ref).ok_or(Errno::EINVAL)?;
    let explicit_encrypted = crypto
        .as_ref()
        .is_some_and(cowtree::VolumeCryptoContext::is_encrypted);
    let (pinned_ref, manifest_verified_signed, raw_manifest) = if let Some(t) = trust {
        let (verified_digest, _key_id) =
            cowfs::verify_pqc_referrers(&client, &parsed.repo, &parsed.reference, t).await?;
        let (fetched_digest, _mt, raw) =
            client.get_manifest(&parsed.repo, &verified_digest).await?;
        if fetched_digest != verified_digest {
            return Err(Errno::EIO);
        }
        (verified_digest, true, raw)
    } else if allow_unsigned_dev {
        let (digest, _mt, raw) = client.get_manifest(&parsed.repo, &parsed.reference).await?;
        (digest, false, raw)
    } else {
        return Err(Errno::EACCES);
    };
    // Production jobs (`!allow_unsigned_dev`) allow `public_unencrypted` snapshots ONLY when the
    // Wave B ML-DSA-87 manifest signature verified AND the manifest explicitly carries
    // `org.os.cowfs.encryption_mode == "public_unencrypted"` (never unannotated plaintext!).
    // Explicit encrypted contexts always reject plaintext.
    let allow_public_unencrypted = if explicit_encrypted {
        false
    } else if manifest_verified_signed {
        manifest_declares_public_unencrypted(&raw_manifest)
    } else {
        allow_unsigned_dev
    };
    let mut cfg = sandbox_cowfs_cfg();
    if let Some(ctx) = crypto {
        cfg = cfg.with_crypto(ctx);
    }
    let opts = OciPullOptions {
        allow_public_unencrypted,
        ..OciPullOptions::default()
    };
    let fs = Rc::new(
        open_oci_snapshot_cowfs_with_options(
            client,
            &parsed.repo,
            &pinned_ref,
            cfg,
            trust,
            allow_unsigned_dev,
            opts,
        )
        .await?,
    );
    Ok(Rc::new(
        MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs).with_ceilings(true, true),
    ))
}

/// Format and open a sandbox `/output` CowFS volume with explicit Wave E encryption metadata
/// (never unannotated plaintext!).
///
/// - When `public_unencrypted == false` (production default): generates a fresh CSPRNG `LineageId`
///   and 32-byte `VolumeDek` and formats an Option 2 encrypted volume (`COWE` v2 + `COWP` v2).
/// - When `public_unencrypted == true` (explicit `allow_public_output` opt-in or local unsigned
///   dev mode): formats with explicit `VolumeEncryptionMode::PublicUnencrypted` head metadata so
///   staging still succeeds with `strict_encryption_policy = true`.
async fn format_and_open_sandbox_output(
    store: &Rc<SandboxCowStore>,
    output_vol: VolumeId,
    boot_ts: Timespec,
    public_unencrypted: bool,
) -> Result<Rc<CowFs<SandboxCowStore, SandboxCowStore>>, Errno> {
    let output_ctx = if public_unencrypted {
        cowtree::VolumeCryptoContext::public_unencrypted()
    } else {
        let lineage = cowtree::generate_lineage_id()?;
        let dek = cowtree::VolumeDek::generate()?;
        let mut keyring = cowtree::LineageKeyring::new();
        keyring.insert(lineage, cowtree::KEY_EPOCH_INITIAL, dek)?;
        cowtree::VolumeCryptoContext::encrypted_rw(
            lineage,
            cowtree::KEY_EPOCH_INITIAL,
            std::sync::Arc::new(keyring),
        )?
    };
    CowFs::format_volume_with_crypto(
        &**store,
        &**store,
        output_vol.clone(),
        0,
        0,
        0o755,
        boot_ts,
        None,
        Some(&output_ctx),
    )
    .await?;
    let fs = CowFs::open(
        Rc::clone(store),
        Rc::clone(store),
        output_vol,
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        sandbox_cowfs_cfg().with_crypto(output_ctx),
    )
    .await?;
    Ok(Rc::new(fs))
}

#[allow(clippy::too_many_arguments)]
async fn stage_sandbox_output<T: OciTransport>(
    store: &SandboxCowStore,
    output_fs: &CowFs<SandboxCowStore, SandboxCowStore>,
    output_vol: &VolumeId,
    oci_client: &OciClient<T>,
    repo: &str,
    staging_tag: &str,
    attempt_annotation: &str,
    output_public_unencrypted: bool,
) -> Result<abi::registry::CowfsOciPushResp, Errno> {
    output_fs.commit_tx_group().await?;
    let mut opts = OciPushOptions::default();
    if output_public_unencrypted {
        // Explicit `PublicUnencrypted` head metadata is present, so `strict_encryption_policy`
        // remains `true` (unannotated plaintext is still rejected).
        opts.allow_public_unencrypted = true;
    }
    opts.extra_annotations.insert(
        "org.os.kubelet.attempt".into(),
        attempt_annotation.to_string(),
    );
    push_cowfs_snapshot(
        store,
        store,
        output_vol,
        None,
        oci_client,
        repo,
        staging_tag,
        opts,
    )
    .await
}

#[derive(Clone)]
struct SandboxGuestFd {
    kfd: u32,
    is_dir: bool,
}

/// Isolated per-attempt browser/Node WASM sandbox kernel (`#[wasm_bindgen]`).
#[wasm_bindgen]
pub struct SandboxKernel {
    vfs: Vfs,
    _proc_table: Rc<RefCell<LocalProcessTable>>,
    store: Rc<SandboxCowStore>,
    root_fs: Rc<CowFs<SandboxCowStore, SandboxCowStore>>,
    output_fs: Rc<CowFs<SandboxCowStore, SandboxCowStore>>,
    output_vol: VolumeId,
    oci_client: OciClient<SandboxOciTransport>,
    output_public_unencrypted: bool,
    wasm_bytes: Vec<u8>,
    argv: Vec<String>,
    env: Vec<String>,
    memory_max_bytes: u64,
    guest_fds: RefCell<BTreeMap<u32, SandboxGuestFd>>,
    stdout_buf: RefCell<Vec<u8>>,
    stderr_buf: RefCell<Vec<u8>>,
}

fn valid_input_mount_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name != "primary"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[wasm_bindgen]
impl SandboxKernel {
    /// Boot an isolated ephemeral `SandboxKernel` for a single kubelet attempt.
    /// Rejects ELF (`\x7fELF`) binaries with `ENOEXEC`.
    pub async fn boot(config_json: &str, oci_fetch: Function) -> Result<SandboxKernel, JsValue> {
        let cfg: SandboxBootConfig =
            serde_json::from_str(config_json).map_err(|_| map_errno(Errno::EINVAL))?;
        if !cfg.entrypoint.starts_with('/')
            || cfg.entrypoint.len() > 512
            || cfg.entrypoint.contains('\0')
            || cfg.entrypoint.split('/').any(|s| s == "..")
            || cfg.memory_max_bytes < 1024 * 1024
            || cfg.memory_max_bytes > 512 * 1024 * 1024
            || cfg.pids_max == 0
            || cfg.pids_max > 256
            || cfg.extra_inputs.len() > 16
            || cfg.extra_inputs.keys().any(|k| !valid_input_mount_name(k))
        {
            return Err(map_errno(Errno::EINVAL));
        }
        let (oci_trust, allow_unsigned_dev) =
            resolve_sandbox_trust(&cfg).map_err(map_errno)?;
        let boot_ts = Timespec {
            sec: crate::now_secs(),
            nsec: 0,
        };
        let store = Rc::new(SandboxCowStore::default());
        let transport = Rc::new(SandboxOciTransport {
            fetch_fn: oci_fetch,
            token: cfg.storage_token.clone(),
            instance_id: cfg.instance_id.clone(),
        });
        let oci_client = OciClient::new(&cfg.base_url, transport);

        // 1. Pull OCI image (cowfs snapshot OR standard OCI tar) & O(1) fork ephemeral rootfs.
        let (img_vol, img_snap) = pull_image_into_sandbox(
            &store,
            &oci_client,
            &cfg.image_ref,
            oci_trust.as_ref(),
            allow_unsigned_dev,
        )
        .await
        .map_err(map_errno)?;
        let snap_rec = store
            .get_snapshot(&img_vol, &img_snap)
            .await
            .map_err(map_errno)?;
        let root_vol = VolumeId(format!(
            "sb-root-{}-{}",
            cfg.workload_id, cfg.attempt_generation
        ));
        let output_vol = VolumeId(format!(
            "sb-out-{}-{}",
            cfg.workload_id, cfg.attempt_generation
        ));
        store
            .fork_volume(&ForkRequest {
                source_volume: img_vol,
                source_snapshot: Some(img_snap),
                source_root: snap_rec.root,
                new_volume: root_vol.clone(),
                ephemeral_if_unmodified: false,
                created_at: boot_ts,
            })
            .await
            .map_err(map_errno)?;

        let root_fs = Rc::new(
            CowFs::open(
                Rc::clone(&store),
                Rc::clone(&store),
                root_vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                sandbox_cowfs_cfg(),
            )
            .await
            .map_err(map_errno)?,
        );
        {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let root_h = root_fs.root();
            for dir in ["dev", "proc", "tmp", "input", "output"] {
                if root_fs.lookup(&root_cred, &root_h, dir).await.is_err() {
                    let _ = root_fs.mkdir(&root_cred, &root_h, dir, 0o755).await;
                }
            }
        }

        let output_public_unencrypted = cfg.allow_public_output || allow_unsigned_dev;
        let output_fs = format_and_open_sandbox_output(
            &store,
            output_vol.clone(),
            boot_ts,
            output_public_unencrypted,
        )
        .await
        .map_err(map_errno)?;

        // 2. Isolated `LocalProcessTable` (PID 1 only, `memory.max` + `pids.max` on `/`).
        let sb_instance = format!(
            "sb-{}-{}-{}",
            cfg.workload_id, cfg.attempt_generation, cfg.node_generation
        );
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: sb_instance.clone(),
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
            if cfg.memory_max_bytes > 0 {
                tbl.cgroup_set(
                    &root_ident,
                    "/",
                    "memory.max",
                    &cfg.memory_max_bytes.to_string(),
                    boot_ts.sec,
                )
                .map_err(|e| map_errno(e.errno))?;
            }
            if cfg.pids_max > 0 {
                tbl.cgroup_set(
                    &root_ident,
                    "/",
                    "pids.max",
                    &cfg.pids_max.to_string(),
                    boot_ts.sec,
                )
                .map_err(|e| map_errno(e.errno))?;
            }
            tbl.boot_init(SANDBOX_HOST_LABEL, boot_ts.sec)
                .map_err(|e| map_errno(e.errno))?;
        }

        let mut argv = Vec::with_capacity(1 + cfg.args.len());
        argv.push(cfg.entrypoint.clone());
        argv.extend(cfg.args.iter().cloned());
        let mut env_map = BTreeMap::new();
        for (k, v) in &cfg.env {
            env_map.insert(k.clone(), v.clone());
        }
        env_map.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env_map.insert("HOME".to_string(), "/tmp".to_string());
        env_map.insert("OS_TASK_SDK_VERSION".to_string(), "1".to_string());
        env_map.insert("OS_TASK_WORKLOAD_ID".to_string(), cfg.workload_id.clone());
        env_map.insert(
            "OS_TASK_ATTEMPT_GEN".to_string(),
            cfg.attempt_generation.to_string(),
        );
        env_map.insert("OS_TASK_NODE_ID".to_string(), cfg.node_id.clone());
        env_map.insert(
            "OS_TASK_NODE_GEN".to_string(),
            cfg.node_generation.to_string(),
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
                        path: cfg.entrypoint.clone(),
                        argv: argv.clone(),
                        env: env_vec.clone(),
                        cwd: Some("/".to_string()),
                        runtime: Some("resources-v1".to_string()),
                        cloud_access: false,
                        new_remote: None,
                    },
                    boot_ts.sec,
                )
                .map_err(|e| map_errno(e.errno))?;
        }

        // 3. Isolated `Vfs` + `/proc` + minimal `/dev` + `/tmp` + RO `/input` + RW `/output`.
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::new(|| {
            (crate::now_secs(), 0)
        })));
        let root_backing = Rc::new(MountBacking::new(
            Rc::clone(&root_fs) as Rc<dyn Filesystem>,
            FsType::Cowfs,
        ));
        let vfs = Vfs::boot(&sb_instance, root_backing, "sandbox-root", factory)
            .await
            .map_err(map_errno)?;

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
            let pt3 = Rc::clone(&proc_table);
            vfs.set_uptime_hook(Rc::new(move || {
                pt3.try_borrow()
                    .map(|tbl| tbl.uptime_secs(crate::now_secs()))
                    .unwrap_or(0)
            }));
        }

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // `/proc`
        let proc_fs = Rc::new(ProcFs::new(
            FsId("proc:sandbox".to_string()),
            boot_ts,
            EmptyProcProvider,
        ));
        proc_fs.bind_bridge(vfs.proc_bridge());
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(
                MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
                    .with_ceilings(true, true),
            ),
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
        .await
        .map_err(map_errno)?;

        // Minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom` ONLY!).
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:sandbox".to_string()),
            1,
            Box::new(|| (crate::now_secs(), 0)),
            JsDeviceBackend,
        ));
        {
            let dev_root = dev_fs.root();
            for drop_name in ["tty", "console", "ptmx", "system"] {
                let _ = dev_fs.unlink(&root_cred, &dev_root, drop_name).await;
            }
            for drop_dir in ["pts", "shm"] {
                let _ = dev_fs.rmdir(&root_cred, &dev_root, drop_dir).await;
            }
        }
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                dev_fs as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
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
        .await
        .map_err(map_errno)?;

        // Fresh `/tmp`
        let tmp_fs = Rc::new(MemFs::new(
            FsId("tmpfs:sandbox-tmp".to_string()),
            2,
            0,
            0,
            0o1777,
            Box::new(|| (crate::now_secs(), 0)),
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                tmp_fs as Rc<dyn Filesystem>,
                FsType::TmpFs,
            )),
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
        .await
        .map_err(map_errno)?;

        // Strictly read-only `/input` (lazy range-verified OCI snapshot & optional `extra_inputs`).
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
        if cfg.extra_inputs.is_empty() {
            let backing = if let Some(ref inp) = cfg.input_ref {
                mount_oci_ro_input(
                    oci_client.clone(),
                    inp,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    None,
                )
                .await
                .map_err(map_errno)?
            } else {
                let empty = Rc::new(MemFs::new(
                    FsId("tmpfs:sandbox-input-empty".to_string()),
                    3,
                    0,
                    0,
                    0o555,
                    Box::new(|| (crate::now_secs(), 0)),
                ));
                Rc::new(
                    MountBacking::new(empty as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, true),
                )
            };
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                "sandbox-input",
                "/input",
                ro_flags,
                ro_raw,
                None,
            )
            .await
            .map_err(map_errno)?;
        } else {
            let inp_dir = Rc::new(MemFs::new(
                FsId("tmpfs:sandbox-input-dir".to_string()),
                3,
                0,
                0,
                0o555,
                Box::new(|| (crate::now_secs(), 0)),
            ));
            let inp_root = inp_dir.root();
            if cfg.input_ref.is_some() {
                inp_dir
                    .mkdir(&root_cred, &inp_root, "primary", 0o555)
                    .await
                    .map_err(map_errno)?;
            }
            for name in cfg.extra_inputs.keys() {
                if !valid_input_mount_name(name) {
                    return Err(map_errno(Errno::EINVAL));
                }
                inp_dir
                    .mkdir(&root_cred, &inp_root, name, 0o555)
                    .await
                    .map_err(map_errno)?;
            }
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(
                    MountBacking::new(inp_dir as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, true),
                ),
                None,
                "sandbox-input",
                "/input",
                ro_flags,
                ro_raw,
                None,
            )
            .await
            .map_err(map_errno)?;
            if let Some(ref inp) = cfg.input_ref {
                let b = mount_oci_ro_input(
                    oci_client.clone(),
                    inp,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    None,
                )
                .await
                .map_err(map_errno)?;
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
                .await
                .map_err(map_errno)?;
            }
            for (name, extra_ref) in &cfg.extra_inputs {
                let b = mount_oci_ro_input(
                    oci_client.clone(),
                    extra_ref,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    None,
                )
                .await
                .map_err(map_errno)?;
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
                .await
                .map_err(map_errno)?;
            }
        }

        // Writable `/output` (`cowfs`).
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                Rc::clone(&output_fs) as Rc<dyn Filesystem>,
                FsType::Cowfs,
            )),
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
        .await
        .map_err(map_errno)?;

        // 4. Resolve & load entrypoint executable — EXPLICITLY reject ELF (`\x7fELF`) with ENOEXEC!
        let resolved = vfs
            .resolve_exec(1, &cfg.entrypoint, argv, Some("/usr/bin:/bin"), false)
            .await
            .map_err(map_errno)?;
        let cred = vfs.process_cred(1).map_err(map_errno)?;
        let size = resolved.entry.metadata.size;
        if size > abi::EXEC_MAX {
            let _ = resolved.file.close().await;
            return Err(map_errno(Errno::EFBIG));
        }
        let mut raw = Vec::with_capacity(size as usize);
        let mut off = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match resolved.file.read_at_as(&cred, &mut buf, off).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Err(e) => {
                    let _ = resolved.file.close().await;
                    return Err(map_errno(e));
                }
            }
        }
        let _ = resolved.file.close().await;

        if raw.starts_with(b"\x7fELF") || !raw.starts_with(b"\0asm") {
            return Err(map_errno(Errno::ENOEXEC));
        }

        Ok(SandboxKernel {
            vfs,
            _proc_table: proc_table,
            store,
            root_fs,
            output_fs,
            output_vol,
            oci_client,
            output_public_unencrypted,
            wasm_bytes: raw,
            argv: resolved.argv,
            env: env_vec,
            memory_max_bytes: cfg.memory_max_bytes,
            guest_fds: RefCell::new(BTreeMap::new()),
            stdout_buf: RefCell::new(Vec::new()),
            stderr_buf: RefCell::new(Vec::new()),
        })
    }

    pub fn executable_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.wasm_bytes.as_slice())
    }

    pub fn argv_json(&self) -> String {
        serde_json::to_string(&self.argv).unwrap_or_else(|_| "[]".into())
    }

    pub fn env_json(&self) -> String {
        serde_json::to_string(&self.env).unwrap_or_else(|_| "[]".into())
    }

    pub fn memory_max_bytes(&self) -> f64 {
        self.memory_max_bytes as f64
    }

    pub fn stdout_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.stdout_buf.borrow().as_slice())
    }

    pub fn stderr_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.stderr_buf.borrow().as_slice())
    }

    /// Execute one WASI filesystem/device/proc syscall against this isolated sandbox's `Vfs`.
    pub async fn wasi_call(&self, req_json: &str, data: &[u8]) -> Result<JsValue, JsValue> {
        let req: Value = serde_json::from_str(req_json).map_err(|_| map_errno(Errno::EINVAL))?;
        let op = req["op"].as_str().unwrap_or("");

        let reply_obj =
            |errno: u16, extra: Value, bytes: Option<&[u8]>| -> Result<JsValue, JsValue> {
                let out = Object::new();
                Reflect::set(&out, &"errno".into(), &JsValue::from(errno))?;
                if let Some(map) = extra.as_object() {
                    for (k, v) in map {
                        Reflect::set(&out, &k.as_str().into(), &json_to_js(v)?)?;
                    }
                }
                if let Some(b) = bytes {
                    Reflect::set(&out, &"bytes".into(), &Uint8Array::from(b))?;
                }
                Ok(out.into())
            };

        let resolve_anchor = |dir_fd: u32| -> Result<StartAnchor, Errno> {
            if dir_fd == 3 {
                Ok(StartAnchor::Root)
            } else {
                let g = self.guest_fds.borrow();
                let entry = g.get(&dir_fd).ok_or(Errno::EBADF)?;
                Ok(StartAnchor::DirFd(entry.kfd))
            }
        };

        match op {
            "path_open" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let oflags = req["oflags"].as_u64().unwrap_or(0) as u32;
                let fdflags = req["fdflags"].as_u64().unwrap_or(0) as u32;
                let rights = req["rights_base"].as_u64().unwrap_or(0);
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                let want_read = (rights & (1 << 1)) != 0 || (rights & (1 << 14)) != 0;
                let want_write = (rights & (1 << 6)) != 0
                    || (oflags & 1) != 0
                    || (oflags & 8) != 0
                    || (fdflags & 1) != 0;
                let mut flags = match (want_read, want_write) {
                    (true, true) => abi::O_RDWR,
                    (false, true) => abi::O_WRONLY,
                    _ => abi::O_RDONLY,
                };
                if (oflags & 1) != 0 {
                    flags |= abi::O_CREAT;
                }
                if (oflags & 2) != 0 {
                    flags |= abi::O_DIRECTORY;
                }
                if (oflags & 4) != 0 {
                    flags |= abi::O_EXCL;
                }
                if (oflags & 8) != 0 {
                    flags |= abi::O_TRUNC;
                }
                if (fdflags & 1) != 0 {
                    flags |= abi::O_APPEND;
                }
                match self.vfs.openat(1, anchor, path, flags, 0o644).await {
                    Ok(kfd) => {
                        let is_dir = self
                            .vfs
                            .fstat(1, kfd)
                            .await
                            .map(|s| s.is_dir())
                            .unwrap_or(false);
                        let mut g = self.guest_fds.borrow_mut();
                        let mut new_fd = 4u32;
                        while g.contains_key(&new_fd) {
                            new_fd += 1;
                        }
                        g.insert(new_fd, SandboxGuestFd { kfd, is_dir });
                        reply_obj(0, json!({ "fd": new_fd, "is_dir": is_dir }), None)
                    }
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_close" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                if fd <= 3 {
                    return reply_obj(0, json!({}), None);
                }
                let entry = self.guest_fds.borrow_mut().remove(&fd);
                match entry {
                    Some(ent) => {
                        let _ = self.vfs.close(1, ent.kfd).await;
                        reply_obj(0, json!({}), None)
                    }
                    None => reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                }
            }
            "fd_read" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let max_len = (req["len"].as_u64().unwrap_or(0) as usize).min(1024 * 1024);
                if fd == 0 {
                    return reply_obj(0, json!({}), Some(&[]));
                }
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                let mut buf = vec![0u8; max_len];
                match self.vfs.read(1, kfd, &mut buf).await {
                    Ok(n) => {
                        buf.truncate(n);
                        reply_obj(0, json!({}), Some(&buf))
                    }
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_write" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                if fd == 1 {
                    let mut out = self.stdout_buf.borrow_mut();
                    let take = data.len().min((64 * 1024usize).saturating_sub(out.len()));
                    out.extend_from_slice(&data[..take]);
                    return reply_obj(0, json!({ "written": data.len() }), None);
                }
                if fd == 2 {
                    let mut err = self.stderr_buf.borrow_mut();
                    let take = data.len().min((64 * 1024usize).saturating_sub(err.len()));
                    err.extend_from_slice(&data[..take]);
                    return reply_obj(0, json!({ "written": data.len() }), None);
                }
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                match self.vfs.write(1, kfd, data).await {
                    Ok(n) => reply_obj(0, json!({ "written": n }), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_seek" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let offset = req["offset"].as_i64().unwrap_or(0);
                let whence = req["whence"].as_u64().unwrap_or(0) as u8;
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                let from = match whence {
                    0 => {
                        if offset < 0 {
                            return reply_obj(wasi_errno(Errno::EINVAL), json!({}), None);
                        }
                        SeekFrom::Start(offset as u64)
                    }
                    1 => SeekFrom::Current(offset),
                    2 => SeekFrom::End(offset),
                    _ => return reply_obj(wasi_errno(Errno::EINVAL), json!({}), None),
                };
                match self.vfs.lseek(1, kfd, from).await {
                    Ok(pos) => reply_obj(0, json!({ "pos": pos }), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_fdstat_get" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                if fd == 3 {
                    return reply_obj(0, json!({ "filetype": 3, "fdflags": 0 }), None);
                }
                if fd <= 2 {
                    return reply_obj(0, json!({ "filetype": 2, "fdflags": 0 }), None);
                }
                let Some(entry) = self.guest_fds.borrow().get(&fd).cloned() else {
                    return reply_obj(wasi_errno(Errno::EBADF), json!({}), None);
                };
                let ft = if entry.is_dir { 3 } else { 4 };
                reply_obj(0, json!({ "filetype": ft, "fdflags": 0 }), None)
            }
            "fd_filestat_get" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                if fd == 3 {
                    return reply_obj(
                        0,
                        json!({ "dev": 1, "ino": 1, "filetype": 3, "nlink": 2, "size": 0 }),
                        None,
                    );
                }
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                match self.vfs.fstat(1, kfd).await {
                    Ok(st) => reply_obj(
                        0,
                        json!({
                            "dev": st.dev,
                            "ino": st.ino,
                            "filetype": if st.is_dir() { 3 } else if st.is_link() { 7 } else if st.is_file() { 4 } else { 2 },
                            "nlink": st.nlink,
                            "size": st.size,
                        }),
                        None,
                    ),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_readdir" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let list_res = if fd == 3 {
                    match self
                        .vfs
                        .openat(
                            1,
                            StartAnchor::Root,
                            "/",
                            abi::O_RDONLY | abi::O_DIRECTORY,
                            0,
                        )
                        .await
                    {
                        Ok(tmp_kfd) => {
                            let r = self.vfs.fd_readdir(1, tmp_kfd).await;
                            let _ = self.vfs.close(1, tmp_kfd).await;
                            r
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let maybe_kfd = self.guest_fds.borrow().get(&fd).map(|e| e.kfd);
                    match maybe_kfd {
                        Some(kfd) => self.vfs.fd_readdir(1, kfd).await,
                        None => Err(Errno::EBADF),
                    }
                };
                match list_res {
                    Ok(entries) => {
                        let mapped: Vec<Value> = entries
                            .into_iter()
                            .map(|e| {
                                json!({
                                    "name": e.name,
                                    "ino": e.node.ino,
                                    "filetype": wasi_filetype(e.file_type),
                                })
                            })
                            .collect();
                        reply_obj(0, json!({ "entries": mapped }), None)
                    }
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_filestat_get" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let follow = req["follow"].as_bool().unwrap_or(true);
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self.vfs.statat(1, anchor, path, follow).await {
                    Ok(st) => reply_obj(
                        0,
                        json!({
                            "dev": st.dev,
                            "ino": st.ino,
                            "filetype": if st.is_dir() { 3 } else if st.is_link() { 7 } else if st.is_file() { 4 } else { 2 },
                            "nlink": st.nlink,
                            "size": st.size,
                        }),
                        None,
                    ),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_create_directory" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self.vfs.mkdirat(1, anchor, path, 0o755).await {
                    Ok(_) => reply_obj(0, json!({}), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_unlink_file" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self.vfs.unlinkat(1, anchor, path, false).await {
                    Ok(_) => reply_obj(0, json!({}), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_remove_directory" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self.vfs.unlinkat(1, anchor, path, true).await {
                    Ok(_) => reply_obj(0, json!({}), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_rename" => {
                let old_fd = req["old_fd"].as_u64().unwrap_or(3) as u32;
                let old_path = req["old_path"].as_str().unwrap_or("");
                let new_fd = req["new_fd"].as_u64().unwrap_or(3) as u32;
                let new_path = req["new_path"].as_str().unwrap_or("");
                let a1 = match resolve_anchor(old_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                let a2 = match resolve_anchor(new_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self
                    .vfs
                    .renameat(1, a1, old_path, a2, new_path, vfs::RenameFlags::empty())
                    .await
                {
                    Ok(_) => reply_obj(0, json!({}), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "path_readlink" => {
                let dir_fd = req["dir_fd"].as_u64().unwrap_or(3) as u32;
                let path = req["path"].as_str().unwrap_or("");
                let anchor = match resolve_anchor(dir_fd) {
                    Ok(a) => a,
                    Err(e) => return reply_obj(wasi_errno(e), json!({}), None),
                };
                match self.vfs.readlinkat(1, anchor, path).await {
                    Ok(target) => reply_obj(0, json!({ "target": target }), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_sync" | "fd_datasync" | "fd_fdstat_set_flags" => reply_obj(0, json!({}), None),
            "fd_tell" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                match self.vfs.lseek(1, kfd, SeekFrom::Current(0)).await {
                    Ok(pos) => reply_obj(0, json!({ "pos": pos }), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_pread" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let max_len = (req["len"].as_u64().unwrap_or(0) as usize).min(1024 * 1024);
                let offset = req["offset"].as_u64().unwrap_or(0);
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                let mut buf = vec![0u8; max_len];
                match self.vfs.pread(1, kfd, &mut buf, offset).await {
                    Ok(n) => {
                        buf.truncate(n);
                        reply_obj(0, json!({}), Some(&buf))
                    }
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_pwrite" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let offset = req["offset"].as_u64().unwrap_or(0);
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                match self.vfs.pwrite(1, kfd, data, offset).await {
                    Ok(n) => reply_obj(0, json!({ "written": n }), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            "fd_filestat_set_size" => {
                let fd = req["fd"].as_u64().unwrap_or(0) as u32;
                let size = req["size"].as_u64().unwrap_or(0);
                let kfd = match self.guest_fds.borrow().get(&fd) {
                    Some(e) => e.kfd,
                    None => return reply_obj(wasi_errno(Errno::EBADF), json!({}), None),
                };
                match self.vfs.ftruncate(1, kfd, size).await {
                    Ok(_) => reply_obj(0, json!({}), None),
                    Err(e) => reply_obj(wasi_errno(e), json!({}), None),
                }
            }
            _ => reply_obj(wasi_errno(Errno::ENOSYS), json!({}), None),
        }
    }

    /// Read optional `/output/.os-task-summary.txt` written by the guest task.
    pub async fn read_summary(&self) -> Option<String> {
        let root_cred = Cred::root();
        let out_root = self.output_fs.root();
        let ent = self
            .output_fs
            .lookup(&root_cred, &out_root, ".os-task-summary.txt")
            .await
            .ok()?;
        let mut open_opts = vfs::OpenOptions::new();
        open_opts.read(true);
        let open_ref = self
            .output_fs
            .open(&root_cred, &ent.handle, &open_opts)
            .await
            .ok()?;
        let mut buf = vec![0u8; MAX_SUMMARY_BYTES];
        let n = self
            .output_fs
            .read_at(&open_ref, &mut buf, 0)
            .await
            .unwrap_or(0);
        let _ = self.output_fs.release(&open_ref).await;
        if n == 0 {
            return None;
        }
        buf.truncate(n);
        Some(String::from_utf8_lossy(&buf).trim().to_string())
    }

    /// Commit `/output` `cowfs` volume and push a `COWFS_SNAPSHOT_ARTIFACT_TYPE` staging artifact
    /// to OCI with attempt-unique `org.os.kubelet.attempt` annotation.
    pub async fn stage_output(
        &self,
        repo: &str,
        staging_tag: &str,
        attempt_annotation: &str,
    ) -> Result<String, JsValue> {
        let pushed = stage_sandbox_output(
            &self.store,
            &self.output_fs,
            &self.output_vol,
            &self.oci_client,
            repo,
            staging_tag,
            attempt_annotation,
            self.output_public_unencrypted,
        )
        .await
        .map_err(map_errno)?;
        serde_json::to_string(&json!({
            "repo": pushed.repo,
            "staging_tag": staging_tag,
            "manifest_digest": pushed.manifest_digest,
            "media_type": pushed.media_type,
            "output_ref": format!("oci:{}@{}", pushed.repo, pushed.manifest_digest),
            "encryption_mode": if self.output_public_unencrypted { "public_unencrypted" } else { "encrypted" },
        }))
        .map_err(|_| map_errno(Errno::EIO))
    }

    /// Close open sandbox filesystems cleanly.
    pub async fn close(&self) {
        let fds: Vec<SandboxGuestFd> = self.guest_fds.borrow_mut().values().cloned().collect();
        for f in fds {
            let _ = self.vfs.close(1, f.kfd).await;
        }
        let _ = self.output_fs.close_clean().await;
        self.output_fs.lock_and_purge_plaintext_caches();
        let _ = self.root_fs.close_clean().await;
    }
}

#[cfg(test)]
mod store_tests {
    use super::*;

    fn ready<F: std::future::Future>(future: F) -> F::Output {
        vfs::now_or_never(future).expect("sandbox store operation completes synchronously")
    }

    fn volume(store: &SandboxCowStore, ephemeral: bool) -> VolumeHead {
        let head = VolumeHead {
            format_version: COWFS_FORMAT_VERSION,
            volume: VolumeId("test".into()),
            incarnation: 1,
            fence: 0,
            epoch: 1,
            root: abi::CasDigest([1; 48]),
            parent_volume: None,
            ephemeral_if_unmodified: ephemeral,
            modified: false,
            updated_at: (1, 0).into(),
            encryption: None,
        };
        ready(store.create_volume(&head, &[])).unwrap()
    }

    #[test]
    fn rejected_commit_preserves_all_objects_and_head() {
        let store = SandboxCowStore::default();
        let h = volume(&store, true);
        let lease = ready(store.acquire_writer(&h.volume, WriterMode::Exclusive)).unwrap();
        let req = CommitRequest {
            op_id: [0; 16],
            volume: h.volume.clone(),
            expected_incarnation: lease.incarnation,
            expected_epoch: lease.epoch,
            expected_fence: lease.fence,
            new_root: abi::CasDigest([2; 48]),
            put_nodes: vec![(abi::CasDigest([3; 48]), vec![1])],
            put_packs: vec![],
            put_blocks: vec![(
                abi::CasDigest([4; 48]),
                BlockLoc {
                    pack_id: PackId("a".repeat(96)),
                    offset: 0,
                    len: 1,
                    raw_len: 1,
                    flags: 0,
                },
            )],
            committed_at: (2, 0).into(),
        };
        for bad in [
            CommitRequest {
                expected_epoch: 0,
                ..req.clone()
            },
            CommitRequest {
                expected_fence: 0,
                ..req.clone()
            },
            CommitRequest {
                expected_incarnation: 2,
                ..req.clone()
            },
            CommitRequest {
                volume: VolumeId("missing".into()),
                ..req.clone()
            },
        ] {
            assert!(ready(store.commit_head(&bad)).is_err());
        }
        ready(store.release_writer(lease.clone())).unwrap();
        assert_eq!(ready(store.commit_head(&req)).unwrap_err(), Errno::ESTALE);
        let st = store.inner.borrow();
        assert!(st.nodes.is_empty() && st.blocks.is_empty());
        assert_eq!(st.volumes[&h.volume], lease.head);
    }

    #[test]
    fn pruning_requires_a_current_lease_and_an_unmodified_ephemeral_volume() {
        for (ephemeral, modified) in [(false, false), (true, true), (true, false)] {
            let store = SandboxCowStore::default();
            let h = volume(&store, ephemeral);
            store
                .inner
                .borrow_mut()
                .volumes
                .get_mut(&h.volume)
                .unwrap()
                .modified = modified;
            let old = ready(store.acquire_writer(&h.volume, WriterMode::Exclusive)).unwrap();
            let current =
                ready(store.acquire_writer(&h.volume, WriterMode::ForceTakeover)).unwrap();
            for stale in [
                old,
                WriterLease {
                    epoch: 0,
                    ..current.clone()
                },
                WriterLease {
                    incarnation: 2,
                    ..current.clone()
                },
            ] {
                assert_eq!(
                    ready(store.delete_volume_with_lease(stale, false)),
                    Err(Errno::ESTALE)
                );
            }
            let removed = ready(store.delete_volume_with_lease(current, true)).unwrap();
            assert_eq!(removed, ephemeral && !modified);
            assert_eq!(
                store.inner.borrow().volumes.contains_key(&h.volume),
                !removed
            );
        }
    }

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
                            descs.push(os_oci::OciDescriptor {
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
                    let idx = os_oci::OciImageIndex {
                        schema_version: 2,
                        media_type: Some(os_oci::OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
                        artifact_type: None,
                        manifests: descs,
                        subject: None,
                        annotations: None,
                    };
                    return Ok(reply(
                        200,
                        vec![("Content-Type", os_oci::OCI_IMAGE_INDEX_MEDIA_TYPE.into())],
                        serde_json::to_vec(&idx).unwrap(),
                    ));
                }
                if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
                    if method == "PUT" {
                        let digest = cowfs::oci_sha256(body).to_prefixed();
                        let mt = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.clone())
                            .unwrap_or_else(|| os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into());
                        let val: Value = image::parse(body).map_err(|_| Errno::EINVAL)?;
                        let (artifact_type, subject_digest, annotations) =
                            if val.get("manifests").is_some() {
                                let idx: os_oci::OciImageIndex =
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

    fn make_trust_and_sig(seed: &[u8; 32], subject_bytes: &[u8]) -> (image::Trust, String, Vec<u8>) {
        let pk = image::mldsa87_public_key_from_seed(seed);
        let mut trust = image::Trust::default();
        let key_id = trust.add_release_key(&pk).unwrap();
        let sig = image::sign_mldsa87(image::SIGNING_DOMAIN_OCI_ARTIFACT_V3, subject_bytes, seed)
            .unwrap();
        let sig_json = serde_json::to_vec(&sig).unwrap();
        (trust, key_id, sig_json)
    }

    fn sample_boot_cfg(trust_json: Option<String>, allow_unsigned_dev: bool) -> SandboxBootConfig {
        SandboxBootConfig {
            workload_id: "wl-1".into(),
            attempt_generation: 1,
            node_generation: 1,
            node_id: "node-1".into(),
            image_ref: "oci:org/app:v1".into(),
            entrypoint: "/usr/bin/app.wasm".into(),
            args: vec![],
            env: BTreeMap::new(),
            input_ref: None,
            extra_inputs: BTreeMap::new(),
            base_url: "http://mock.invalid".into(),
            storage_token: "tok".into(),
            instance_id: "inst-1".into(),
            memory_max_bytes: default_mem_max(),
            pids_max: default_pids_max(),
            trust_json,
            allow_unsigned_dev,
            allow_public_output: false,
        }
    }

    #[test]
    fn sandbox_trust_plumbing_fails_closed_inherits_boot_trust_and_honors_dev_flag() {
        crate::set_boot_trust_slot(None);

        // 1. Production default: no trust + allow_unsigned_dev=false -> EACCES.
        let prod_default = sample_boot_cfg(None, false);
        assert_eq!(resolve_sandbox_trust(&prod_default), Err(Errno::EACCES));

        // 2. Invalid trust_json -> EINVAL (never silently falls back to unsigned!).
        let bad_trust = sample_boot_cfg(Some("{not-valid-trust}".into()), true);
        assert_eq!(resolve_sandbox_trust(&bad_trust), Err(Errno::EINVAL));

        // 3. Explicit allow_unsigned_dev=true with no trust anchor -> unsigned dev mode.
        let dev_cfg = sample_boot_cfg(None, true);
        assert_eq!(resolve_sandbox_trust(&dev_cfg), Ok((None, true)));

        // 4. Worker boot trust slot (plumbed via Kernel::set_trust / set_boot_trust) is inherited.
        let (trust, _, _) = make_trust_and_sig(&[0x51u8; 32], b"probe");
        crate::set_boot_trust_slot(Some(trust.clone()));
        assert_eq!(
            resolve_sandbox_trust(&sample_boot_cfg(None, false)),
            Ok((Some(trust.clone()), false))
        );
        // Even with allow_unsigned_dev=true, configured boot trust is enforced.
        assert_eq!(
            resolve_sandbox_trust(&sample_boot_cfg(None, true)),
            Ok((Some(trust.clone()), false))
        );

        // 5. Explicit per-attempt trust_json overrides boot trust slot.
        let (other_trust, _, _) = make_trust_and_sig(&[0x52u8; 32], b"probe");
        let other_json = serde_json::to_string(&other_trust).unwrap();
        assert_eq!(
            resolve_sandbox_trust(&sample_boot_cfg(Some(other_json), false)),
            Ok((Some(other_trust), false))
        );

        // 6. Kernel instance OCI trust lookup inherits boot trust & isolates per-instance dev opt-in.
        let cfg_a = crate::oci_trust_for_instance("inst-a");
        assert_eq!(cfg_a.trust, Some(trust.clone()));
        assert!(!cfg_a.allow_unsigned_dev);
        crate::set_boot_trust_slot(None);
        crate::set_instance_oci_trust("inst-dev", None, true);
        let cfg_dev = crate::oci_trust_for_instance("inst-dev");
        assert!(cfg_dev.trust.is_none() && cfg_dev.allow_unsigned_dev);
        let cfg_prod = crate::oci_trust_for_instance("inst-prod");
        assert!(cfg_prod.trust.is_none() && !cfg_prod.allow_unsigned_dev);
    }

    #[test]
    fn sandbox_oci_pull_and_ro_input_reject_unsigned_and_revoked_allow_signed_and_dev() {
        let src_store = Rc::new(SandboxCowStore::default());
        let src_vol = VolumeId("src-sb".into());
        let ts = Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        };
        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, dek).unwrap();
        let enc_ctx =
            cowtree::VolumeCryptoContext::encrypted_rw(lin, 1, std::sync::Arc::new(kr)).unwrap();
        ready(CowFs::format_volume_with_crypto(
            &*src_store,
            &*src_store,
            src_vol.clone(),
            0,
            0,
            0o755,
            ts,
            None,
            Some(&enc_ctx),
        ))
        .unwrap();
        let src_fs = ready(CowFs::open(
            Rc::clone(&src_store),
            Rc::clone(&src_store),
            src_vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            sandbox_cowfs_cfg().with_crypto(enc_ctx.clone()),
        ))
        .unwrap();
        let mut cred = Cred::root();
        cred.umask = 0;
        let mut opts = vfs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        let (_, fh) = ready(src_fs.create(&cred, &src_fs.root(), "data.txt", 0o644, &opts)).unwrap();
        ready(src_fs.write_at(&fh, b"verified-sandbox-payload", vfs::WriteAt::Offset(0))).unwrap();
        ready(src_fs.release(&fh)).unwrap();
        ready(src_fs.commit_tx_group()).unwrap();
        ready(src_fs.close_clean()).unwrap();

        let reg = Rc::new(MockOciReg::default());
        let client = OciClient::new("http://mock.invalid", Rc::clone(&reg));
        ready(push_cowfs_snapshot(
            &*src_store,
            &*src_store,
            &src_vol,
            None,
            &client,
            "org/sb",
            "v1",
            OciPushOptions::default(),
        ))
        .unwrap();
        let (sub_dig, sub_mt, sub_bytes) = ready(client.get_manifest("org/sb", "v1")).unwrap();
        let (mut trust, key_id, sig_json) = make_trust_and_sig(&[0x61u8; 32], &sub_bytes);

        // 1. Unsigned snapshot rejected in prod mode (both pull and lazy RO input mount).
        let dst_store = Rc::new(SandboxCowStore::default());
        assert_eq!(
            ready(pull_image_into_sandbox(
                &dst_store,
                &client,
                "oci:org/sb:v1",
                Some(&trust),
                false,
            )),
            Err(Errno::EACCES)
        );
        assert_eq!(
            ready(pull_image_into_sandbox(
                &dst_store,
                &client,
                "oci:org/sb:v1",
                None,
                false,
            )),
            Err(Errno::EACCES)
        );
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/sb:v1",
                Some(&trust),
                false,
                Some(enc_ctx.clone()),
            ))
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/sb:v1",
                None,
                false,
                Some(enc_ctx.clone()),
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // 2. Explicit dev flag allows unsigned pull and lazy RO mount.
        let dev_store = Rc::new(SandboxCowStore::default());
        let (dev_vol, dev_snap) = ready(pull_image_into_sandbox(
            &dev_store,
            &client,
            "oci:org/sb:v1",
            None,
            true,
        ))
        .expect("dev flag allows unsigned pull");
        assert!(ready(dev_store.get_snapshot(&dev_vol, &dev_snap)).is_ok());
        assert!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/sb:v1",
                None,
                true,
                Some(enc_ctx.clone()),
            ))
            .is_ok()
        );

        // 3. Attach ML-DSA-87 referrer -> prod mode succeeds!
        ready(cowfs::attach_pqc_signature(
            &client,
            "org/sb",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &sig_json,
        ))
        .unwrap();
        let prod_store = Rc::new(SandboxCowStore::default());
        let (prod_vol, prod_snap) = ready(pull_image_into_sandbox(
            &prod_store,
            &client,
            "oci:org/sb:v1",
            Some(&trust),
            false,
        ))
        .expect("signed snapshot pull succeeds");
        assert!(ready(prod_store.get_snapshot(&prod_vol, &prod_snap)).is_ok());
        assert!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/sb:v1",
                Some(&trust),
                false,
                Some(enc_ctx.clone()),
            ))
            .is_ok()
        );

        // 4. Revoked key rejects both pull and lazy RO mount!
        trust.revoked.insert(key_id);
        let rev_store = Rc::new(SandboxCowStore::default());
        assert_eq!(
            ready(pull_image_into_sandbox(
                &rev_store,
                &client,
                "oci:org/sb:v1",
                Some(&trust),
                false,
            )),
            Err(Errno::EACCES)
        );
        assert_eq!(
            ready(mount_oci_ro_input(
                client,
                "oci:org/sb:v1",
                Some(&trust),
                false,
                Some(enc_ctx),
            ))
            .err(),
            Some(Errno::EACCES)
        );
    }

    #[test]
    fn prod_sandbox_mounts_signed_public_input_rejects_unannotated_and_stages_encrypted_output() {
        let ts = Timespec {
            sec: 1_700_000_200,
            nsec: 0,
        };
        let mut cred = Cred::root();
        cred.umask = 0;
        let mut wopts = vfs::OpenOptions::new();
        wopts.write(true).create(true).truncate(true);
        let mut ropts = vfs::OpenOptions::new();
        ropts.read(true);

        // 1. Build & push an explicitly annotated `public_unencrypted` input snapshot.
        let pub_store = Rc::new(SandboxCowStore::default());
        let pub_vol = VolumeId("pub-input".into());
        let pub_fs = ready(format_and_open_sandbox_output(
            &pub_store,
            pub_vol.clone(),
            ts,
            true,
        ))
        .unwrap();
        let (_, pfh) = ready(pub_fs.create(&cred, &pub_fs.root(), "hello.txt", 0o644, &wopts)).unwrap();
        ready(pub_fs.write_at(&pfh, b"signed-public-dataset", vfs::WriteAt::Offset(0))).unwrap();
        ready(pub_fs.release(&pfh)).unwrap();

        let reg = Rc::new(MockOciReg::default());
        let client = OciClient::new("http://mock.invalid", Rc::clone(&reg));
        ready(stage_sandbox_output(
            &pub_store,
            &pub_fs,
            &pub_vol,
            &client,
            "org/pub-in",
            "v1",
            "att-pub-1",
            true,
        ))
        .unwrap();
        let (pub_dig, pub_mt, pub_bytes) = ready(client.get_manifest("org/pub-in", "v1")).unwrap();
        assert!(manifest_declares_public_unencrypted(&pub_bytes));
        let (mut trust, key_id, pub_sig) = make_trust_and_sig(&[0x72u8; 32], &pub_bytes);

        // Unsigned public_unencrypted snapshot MUST be rejected in production mode!
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/pub-in:v1",
                Some(&trust),
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/pub-in:v1",
                None,
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // Attach Wave B ML-DSA-87 signature -> production mount with `crypto = None` SUCCEEDS!
        ready(cowfs::attach_pqc_signature(
            &client,
            "org/pub-in",
            &pub_dig,
            &pub_mt,
            pub_bytes.len() as u64,
            &pub_sig,
        ))
        .unwrap();
        let mounted = ready(mount_oci_ro_input(
            client.clone(),
            "oci:org/pub-in:v1",
            Some(&trust),
            false,
            None,
        ))
        .expect("signed public_unencrypted input must mount cleanly in production");
        let ent = ready(mounted.fs.lookup(&cred, &mounted.fs.root(), "hello.txt")).unwrap();
        let rfh = ready(mounted.fs.open(&cred, &ent.handle, &ropts)).unwrap();
        let mut buf = vec![0u8; 64];
        let n = ready(mounted.fs.read_at(&rfh, &mut buf, 0)).unwrap();
        assert_eq!(&buf[..n], b"signed-public-dataset");

        // Explicit encrypted context MUST still reject a signed `public_unencrypted` snapshot!
        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, dek).unwrap();
        let enc_ctx =
            cowtree::VolumeCryptoContext::encrypted_rw(lin, 1, std::sync::Arc::new(kr)).unwrap();
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/pub-in:v1",
                Some(&trust),
                false,
                Some(enc_ctx),
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // Signed base CowFS image pull also accepts `public_unencrypted`.
        let img_store = Rc::new(SandboxCowStore::default());
        let (img_vol, img_snap) = ready(pull_image_into_sandbox(
            &img_store,
            &client,
            "oci:org/pub-in:v1",
            Some(&trust),
            false,
        ))
        .expect("signed public_unencrypted CowFS base image pull succeeds");
        assert!(ready(img_store.get_snapshot(&img_vol, &img_snap)).is_ok());

        // Signed but UNANNOTATED legacy plaintext manifest MUST be rejected in production!
        let mut unann_val: Value = serde_json::from_slice(&pub_bytes).unwrap();
        unann_val
            .as_object_mut()
            .unwrap()
            .get_mut("annotations")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(COWFS_ENCRYPTION_MODE_ANNOTATION);
        let unann_bytes = serde_json::to_vec(&unann_val).unwrap();
        assert!(!manifest_declares_public_unencrypted(&unann_bytes));
        let (unann_dig, _) =
            ready(client.put_manifest("org/pub-in", "legacy", &pub_mt, &unann_bytes)).unwrap();
        let (legacy_trust, _, legacy_sig) = make_trust_and_sig(&[0x73u8; 32], &unann_bytes);
        ready(cowfs::attach_pqc_signature(
            &client,
            "org/pub-in",
            &unann_dig,
            &pub_mt,
            unann_bytes.len() as u64,
            &legacy_sig,
        ))
        .unwrap();
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/pub-in:legacy",
                Some(&legacy_trust),
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // Revoked signer rejects signed `public_unencrypted` snapshot too.
        trust.revoked.insert(key_id);
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/pub-in:v1",
                Some(&trust),
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // 2. Production `/output` staging (`output_public_unencrypted = false`):
        //    formats Option 2 encrypted with fresh CSPRNG DEK + LineageId and pushes cleanly
        //    under strict default `OciPushOptions`!
        let out_store = Rc::new(SandboxCowStore::default());
        let out_vol = VolumeId("prod-output".into());
        let out_fs = ready(format_and_open_sandbox_output(
            &out_store,
            out_vol.clone(),
            ts,
            false,
        ))
        .unwrap();
        let (_, ofh) =
            ready(out_fs.create(&cred, &out_fs.root(), "result.bin", 0o600, &wopts)).unwrap();
        ready(out_fs.write_at(&ofh, b"confidential-job-result", vfs::WriteAt::Offset(0))).unwrap();
        ready(out_fs.release(&ofh)).unwrap();
        let pushed = ready(stage_sandbox_output(
            &out_store,
            &out_fs,
            &out_vol,
            &client,
            "org/job-out",
            "attempt-1",
            "wl-1/1",
            false,
        ))
        .expect("production encrypted sandbox /output staging must succeed");

        let out_head = ready(out_store.read_head(&out_vol)).unwrap();
        let out_enc = out_head
            .encryption
            .as_ref()
            .expect("production /output must carry explicit VolumeEncryptionMeta");
        assert_eq!(
            out_enc.mode,
            abi::remote_volume::VolumeEncryptionMode::Encrypted
        );
        assert_eq!(out_enc.key_epoch, cowtree::KEY_EPOCH_INITIAL);
        assert!(cowtree::is_encrypted_envelope(
            &ready(out_store.get_node(&out_head.root)).unwrap()
        ));

        let (_, _, staged_manifest_bytes) =
            ready(client.get_manifest("org/job-out", &pushed.manifest_digest)).unwrap();
        let staged_val: Value = serde_json::from_slice(&staged_manifest_bytes).unwrap();
        let ann = staged_val["annotations"].as_object().unwrap();
        assert_eq!(
            ann.get(COWFS_ENCRYPTION_MODE_ANNOTATION)
                .and_then(Value::as_str),
            Some(cowfs::oci_snapshot::ENCRYPTION_MODE_ENCRYPTED)
        );
        assert_eq!(
            ann.get(COWFS_KEY_EPOCH_ANNOTATION).and_then(Value::as_str),
            Some("1")
        );
        assert_eq!(
            ann.get(COWFS_ORIGIN_LINEAGE_ID_ANNOTATION)
                .and_then(Value::as_str),
            Some(out_enc.origin_lineage_id.to_hex().as_str())
        );
        assert_eq!(
            ann.get("org.os.kubelet.attempt").and_then(Value::as_str),
            Some("wl-1/1")
        );

        // And an unkeyed caller (`crypto = None`) MUST NOT mount the staged encrypted output!
        let (out_dig, out_mt, out_mbytes) =
            ready(client.get_manifest("org/job-out", "attempt-1")).unwrap();
        let (out_trust, _, out_sig) = make_trust_and_sig(&[0x74u8; 32], &out_mbytes);
        ready(cowfs::attach_pqc_signature(
            &client,
            "org/job-out",
            &out_dig,
            &out_mt,
            out_mbytes.len() as u64,
            &out_sig,
        ))
        .unwrap();
        assert_eq!(
            ready(mount_oci_ro_input(
                client,
                "oci:org/job-out:attempt-1",
                Some(&out_trust),
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );
    }
}
