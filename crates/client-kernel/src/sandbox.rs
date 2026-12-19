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
    COWFS_ORIGIN_LINEAGE_ID_ANNOTATION, ENCRYPTION_MODE_ENCRYPTED,
    ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OciPullOptions, open_oci_snapshot_cowfs_with_options,
    pull_cowfs_snapshot_with_options,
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
use sha2::{Digest as Sha2Digest, Sha384};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};
use vfs::cgroupfs::{
    CgroupBridge, CgroupCpuStat, CgroupDirInfo, CgroupFs, CgroupIoDeviceStat, CgroupMemoryEvents,
    CgroupPidsEvents,
};
use vfs::devfs::DevTmpFs;
use vfs::memfs::MemFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::{
    BoxFuture, Cred, DefaultFilesystemFactory, FileType, Filesystem, FsId, FsType, MountBacking,
    MountFlags, SeekFrom, StartAnchor, Vfs, VfsIoHook,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

const SANDBOX_HOST_LABEL: &str = "browser-sandbox";
const MAX_SUMMARY_BYTES: usize = 4 * 1024;
const DEK_WRAP_V2_VERSION: u8 = 2;
const DEK_WRAP_V2_KEM_CT_BYTES: usize = 1568;
const DEK_WRAP_V2_NONCE_BYTES: usize = 12;
const DEK_WRAP_V2_COMMIT_BYTES: usize = 48;
const DEK_WRAP_V2_WRAPPED_DEK_BYTES: usize = 48;
const DEK_WRAP_V2_ML_DSA_87_PK_BYTES: usize = image::ML_DSA_87_PUBLIC_KEY_LEN;
const DEK_WRAP_V2_ML_DSA_87_SIG_BYTES: usize = image::ML_DSA_87_SIGNATURE_LEN;
const DOMAIN_VOL_DEK_COMMIT_V2: &[u8] = b"os.vol-dek-commit.v2";
const CTX_VOL_DEK_WRAP_V2: &str = "os.vol-dek-wrap.v2";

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

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxKeyEntryConfig {
    origin_lineage_id: String,
    key_epoch: u32,
    /// Canonical unpadded base64url-encoded 32-byte `VolumeDek` (zeroized on drop).
    dek_b64: String,
}

impl Drop for SandboxKeyEntryConfig {
    fn drop(&mut self) {
        self.dek_b64.zeroize();
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxInputCryptoConfig {
    #[serde(default)]
    keys: Vec<SandboxKeyEntryConfig>,
    #[serde(default)]
    origin_lineage_id: Option<String>,
    #[serde(default)]
    key_epoch: Option<u32>,
    #[serde(default)]
    dek_b64: Option<String>,
    /// Optional canonical `COWK` v2 sealed keyring (unpadded base64url), opened with the primary
    /// `(origin_lineage_id, key_epoch, dek_b64)` key to supply historical/ancestor epoch DEKs.
    #[serde(default)]
    sealed_keyring_b64: Option<String>,
}

impl Drop for SandboxInputCryptoConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.dek_b64 {
            s.zeroize();
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum SandboxGranterVkSpec {
    /// Single canonical unpadded base64url 2592-byte FIPS 204 ML-DSA-87 verifying key.
    Single(String),
    /// Map of lowercase 96-hex `granter_kid_hex` (`SHA-384(granter_vk)`) to canonical unpadded
    /// base64url 2592-byte FIPS 204 ML-DSA-87 verifying key.
    Map(BTreeMap<String, String>),
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxOutputCryptoConfig {
    origin_lineage_id: String,
    key_epoch: u32,
    /// Canonical unpadded base64url-encoded 32-byte `VolumeDek` (zeroized on drop; NEVER returned).
    dek_b64: String,
    /// Durable wrapped key custody manifest (`KeyEpochUpdate` JSON with verified `DekWrapV2`
    /// recipient wraps whose `dek_commit_b64` matches `dek_b64` and whose ML-DSA-87 signatures
    /// verify under `granter_vk_b64`).
    #[serde(default)]
    initial_epoch_json: Option<String>,
    /// Optional opaque external durable custody reference (only valid alongside verified wraps).
    #[serde(default)]
    custody_ref: Option<String>,
    /// Required granter FIPS 204 ML-DSA-87 verifying key(s): either a single unpadded base64url
    /// 2592-byte key or a map keyed by lowercase 96-hex `granter_kid_hex`.
    #[serde(default)]
    granter_vk_b64: Option<SandboxGranterVkSpec>,
    /// Optional map alias (`granter_kid_hex` -> unpadded base64url 2592-byte ML-DSA-87 key).
    #[serde(default)]
    granter_vks_b64: BTreeMap<String, String>,
}

impl Drop for SandboxOutputCryptoConfig {
    fn drop(&mut self) {
        self.dek_b64.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DekWrapV2CustodyView {
    version: u8,
    origin_lineage_id_hex: String,
    key_epoch: u32,
    recipient_kid_hex: String,
    granter_kid_hex: String,
    kem_ct_b64: String,
    nonce_b64: String,
    dek_commit_b64: String,
    wrapped_dek_b64: String,
    granter_sig_b64: String,
}

/// Strictly non-secret durable key custody metadata returned by `stage_output` for encrypted
/// sandbox `/output` artifacts (NEVER holds or serializes any plaintext `VolumeDek`).
#[derive(Clone, Debug)]
struct SandboxOutputCustody {
    origin_lineage_id: cowtree::LineageId,
    key_epoch: cowtree::KeyEpoch,
    dek_commit_b64: String,
    recipient_kids: Vec<String>,
    granter_kids: Vec<String>,
    wrap_count: usize,
    custody_ref: Option<String>,
    initial_epoch: abi::remote_volume::KeyEpochUpdate,
    initial_epoch_sha384: String,
}

struct ResolvedSandboxOutputKey {
    ctx: cowtree::VolumeCryptoContext,
    custody: SandboxOutputCustody,
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_b64url_canonical(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_b64url_canonical(s: &str) -> Result<Vec<u8>, Errno> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Errno::EINVAL);
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64url_val(bytes[i]).ok_or(Errno::EINVAL)?;
        let b = b64url_val(bytes[i + 1]).ok_or(Errno::EINVAL)?;
        let c = b64url_val(bytes[i + 2]).ok_or(Errno::EINVAL)?;
        let d = b64url_val(bytes[i + 3]).ok_or(Errno::EINVAL)?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match bytes.len() - i {
        2 => {
            let a = b64url_val(bytes[i]).ok_or(Errno::EINVAL)?;
            let b = b64url_val(bytes[i + 1]).ok_or(Errno::EINVAL)?;
            if (b & 0x0f) != 0 {
                return Err(Errno::EINVAL);
            }
            out.push((((a << 2) | (b >> 4)) & 0xff) as u8);
        }
        3 => {
            let a = b64url_val(bytes[i]).ok_or(Errno::EINVAL)?;
            let b = b64url_val(bytes[i + 1]).ok_or(Errno::EINVAL)?;
            let c = b64url_val(bytes[i + 2]).ok_or(Errno::EINVAL)?;
            if (c & 0x03) != 0 {
                return Err(Errno::EINVAL);
            }
            let n = (a << 12) | (b << 6) | c;
            out.push(((n >> 10) & 0xff) as u8);
            out.push(((n >> 2) & 0xff) as u8);
        }
        _ => {}
    }
    Ok(out)
}

fn decode_volume_dek_b64(s: &str) -> Result<cowtree::VolumeDek, Errno> {
    let raw = Zeroizing::new(decode_b64url_canonical(s)?);
    if raw.len() != cowtree::VolumeDek::LEN {
        return Err(Errno::EINVAL);
    }
    let mut arr = Zeroizing::new([0u8; cowtree::VolumeDek::LEN]);
    arr.copy_from_slice(&raw);
    Ok(cowtree::VolumeDek::from_zeroizing(arr))
}

fn parse_nonzero_lineage_hex(hex: &str) -> Result<cowtree::LineageId, Errno> {
    let lin = cowtree::LineageId::from_hex(hex)?;
    if lin.is_zero() {
        return Err(Errno::EINVAL);
    }
    Ok(lin)
}

/// Computes `HMAC-SHA-384(dek, encode_fields(&[b"os.vol-dek-commit.v2", lineage_id, epoch_be]))`
/// matching `pqc_auth::compute_volume_dek_commit_v2` byte-for-byte.
fn compute_dek_commit_v2(
    dek: &cowtree::VolumeDek,
    lineage: &cowtree::LineageId,
    key_epoch: cowtree::KeyEpoch,
) -> Result<[u8; DEK_WRAP_V2_COMMIT_BYTES], Errno> {
    if lineage.is_zero() || key_epoch < cowtree::KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    const BLOCK_LEN: usize = 128; // SHA-384 block size
    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for (i, &kb) in dek.as_bytes().iter().enumerate() {
        ipad[i] ^= kb;
        opad[i] ^= kb;
    }
    let epoch_be = key_epoch.to_be_bytes();
    let fields: [&[u8]; 3] = [DOMAIN_VOL_DEK_COMMIT_V2, lineage.as_bytes(), &epoch_be];
    let mut inner = Sha384::new();
    inner.update(ipad.as_slice());
    inner.update((fields.len() as u32).to_be_bytes());
    for f in fields {
        inner.update((f.len() as u32).to_be_bytes());
        inner.update(f);
    }
    let mut inner_raw = inner.finalize();
    let mut inner_digest = Zeroizing::new([0u8; 48]);
    inner_digest.copy_from_slice(inner_raw.as_slice());
    zeroize::Zeroize::zeroize(inner_raw.as_mut_slice());
    let mut outer = Sha384::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest.as_slice());
    let tag = outer.finalize();
    let mut out = [0u8; DEK_WRAP_V2_COMMIT_BYTES];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn sandbox_js_err(errno: Errno, detail: &str) -> JsValue {
    let err = map_errno(errno);
    if !detail.is_empty() && err.is_object() {
        let _ = Reflect::set(&err, &"message".into(), &JsValue::from_str(detail));
        let _ = Reflect::set(&err, &"detail".into(), &JsValue::from_str(detail));
    }
    err
}

fn build_input_crypto_context(
    cfg: &SandboxInputCryptoConfig,
) -> Result<cowtree::VolumeCryptoContext, Errno> {
    let mut keyring = cowtree::LineageKeyring::new();
    let insert_checked = |kr: &mut cowtree::LineageKeyring,
                          lin: cowtree::LineageId,
                          ep: cowtree::KeyEpoch,
                          dek: cowtree::VolumeDek|
     -> Result<(), Errno> {
        if let Some(existing) = kr.get(&lin, ep) {
            if !ct_eq_bytes(existing.as_bytes(), dek.as_bytes()) {
                return Err(Errno::EINVAL);
            }
            return Ok(());
        }
        kr.insert(lin, ep, dek)?;
        Ok(())
    };
    let has_primary = cfg.origin_lineage_id.is_some()
        || cfg.key_epoch.is_some()
        || cfg.dek_b64.is_some();
    let mut primary_tuple = None;
    if has_primary {
        let lin_hex = cfg.origin_lineage_id.as_deref().ok_or(Errno::EINVAL)?;
        let ep = cfg.key_epoch.ok_or(Errno::EINVAL)?;
        let dek_b64 = cfg.dek_b64.as_deref().ok_or(Errno::EINVAL)?;
        if ep < cowtree::KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let lin = parse_nonzero_lineage_hex(lin_hex)?;
        let dek = decode_volume_dek_b64(dek_b64)?;
        insert_checked(&mut keyring, lin, ep, dek.clone())?;
        primary_tuple = Some((lin, ep, dek));
    }
    if let Some(ref sealed_b64) = cfg.sealed_keyring_b64
        && !sealed_b64.is_empty()
    {
        let (p_lin, p_ep, p_dek) = primary_tuple.as_ref().ok_or(Errno::EINVAL)?;
        let sealed = decode_b64url_canonical(sealed_b64)?;
        let opened = cowtree::LineageKeyring::open_keyring(&sealed, *p_lin, *p_ep, p_dek)?;
        keyring.merge(&opened)?;
    }
    for entry in &cfg.keys {
        if entry.key_epoch < cowtree::KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let lin = parse_nonzero_lineage_hex(&entry.origin_lineage_id)?;
        let dek = decode_volume_dek_b64(&entry.dek_b64)?;
        insert_checked(&mut keyring, lin, entry.key_epoch, dek)?;
    }
    if keyring.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(cowtree::VolumeCryptoContext::encrypted_ro(Arc::new(
        keyring,
    )))
}

fn resolve_sandbox_input_crypto(
    cfg: &SandboxBootConfig,
    mount_name: Option<&str>,
    raw_ref: &str,
) -> Result<Option<cowtree::VolumeCryptoContext>, (Errno, &'static str)> {
    let chosen = match mount_name {
        None => {
            let a = cfg.input_crypto.as_ref();
            let b = cfg.input_cryptos.get("primary");
            let c = cfg.input_cryptos.get(raw_ref);
            let count = [a.is_some(), b.is_some(), c.is_some()]
                .into_iter()
                .filter(|&x| x)
                .count();
            if count > 1 {
                return Err((
                    Errno::EINVAL,
                    "ambiguous sandbox primary input crypto configuration",
                ));
            }
            a.or(b).or(c)
        }
        Some(name) => {
            let by_name = cfg.input_cryptos.get(name);
            let by_ref = cfg.input_cryptos.get(raw_ref);
            if by_name.is_some() && by_ref.is_some() {
                return Err((
                    Errno::EINVAL,
                    "ambiguous sandbox extra_inputs crypto configuration",
                ));
            }
            by_name.or(by_ref)
        }
    };
    match chosen {
        Some(spec) => build_input_crypto_context(spec)
            .map(Some)
            .map_err(|e| (e, "invalid sandbox input crypto keyring specification")),
        None => Ok(None),
    }
}

/// Canonical length-prefixed transcript encoding matching `pqc_common::encode_fields`:
/// `u32_be(fields.len()) || (u32_be(field.len()) || field)*`.
fn encode_pqc_fields(fields: &[&[u8]]) -> Vec<u8> {
    let total: usize = 4 + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Canonical `DekWrapV2` signing preimage matching `pqc_auth::dek_wrap::dek_wrap_v2_signing_input`
/// byte-for-byte.
#[allow(clippy::too_many_arguments)]
fn encode_dek_wrap_v2_signing_input(
    lineage: &cowtree::LineageId,
    key_epoch: cowtree::KeyEpoch,
    recipient_kid: &[u8; 48],
    granter_kid: &[u8; 48],
    kem_ct: &[u8],
    nonce: &[u8],
    dek_commit: &[u8],
    wrapped_dek: &[u8],
) -> Vec<u8> {
    let version = [DEK_WRAP_V2_VERSION];
    let epoch_be = key_epoch.to_be_bytes();
    encode_pqc_fields(&[
        CTX_VOL_DEK_WRAP_V2.as_bytes(),
        &version,
        lineage.as_bytes(),
        &epoch_be,
        recipient_kid,
        granter_kid,
        kem_ct,
        nonce,
        dek_commit,
        wrapped_dek,
    ])
}

fn decode_and_insert_granter_vk(
    out: &mut BTreeMap<String, Vec<u8>>,
    declared_kid_hex: Option<&str>,
    vk_b64: &str,
) -> Result<(), (Errno, &'static str)> {
    let vk_bytes = decode_b64url_canonical(vk_b64.trim())
        .map_err(|_| (Errno::EINVAL, "invalid output_crypto granter_vk_b64 base64url"))?;
    if vk_bytes.len() != DEK_WRAP_V2_ML_DSA_87_PK_BYTES {
        return Err((
            Errno::EINVAL,
            "invalid output_crypto granter_vk_b64 ML-DSA-87 public key length",
        ));
    }
    let actual_kid = Sha384::digest(&vk_bytes);
    let actual_kid_hex = encode_hex_lower(&actual_kid);
    if let Some(declared) = declared_kid_hex {
        let declared_bytes = image::unhex::<48>(declared).map_err(|_| {
            (
                Errno::EINVAL,
                "invalid lowercase 96-hex granter_kid_hex key in output_crypto",
            )
        })?;
        if !ct_eq_bytes(&actual_kid, &declared_bytes) {
            return Err((
                Errno::EACCES,
                "output_crypto granter_vk_b64 SHA-384 does not match granter_kid_hex",
            ));
        }
    }
    if let Some(existing) = out.get(&actual_kid_hex)
        && !ct_eq_bytes(existing, &vk_bytes)
    {
        return Err((
            Errno::EINVAL,
            "conflicting output_crypto granter_vk_b64 entries for same granter_kid_hex",
        ));
    }
    out.insert(actual_kid_hex, vk_bytes);
    Ok(())
}

fn resolve_output_granter_vks(
    out_cfg: &SandboxOutputCryptoConfig,
) -> Result<BTreeMap<String, Vec<u8>>, (Errno, &'static str)> {
    let mut map = BTreeMap::new();
    match out_cfg.granter_vk_b64.as_ref() {
        Some(SandboxGranterVkSpec::Single(s)) => {
            decode_and_insert_granter_vk(&mut map, None, s)?;
        }
        Some(SandboxGranterVkSpec::Map(entries)) => {
            for (kid_hex, vk_b64) in entries {
                decode_and_insert_granter_vk(&mut map, Some(kid_hex), vk_b64)?;
            }
        }
        None => {}
    }
    for (kid_hex, vk_b64) in &out_cfg.granter_vks_b64 {
        decode_and_insert_granter_vk(&mut map, Some(kid_hex), vk_b64)?;
    }
    if map.is_empty() {
        return Err((
            Errno::EACCES,
            "encrypted sandbox output_crypto requires granter_vk_b64 to cryptographically verify DekWrapV2 ML-DSA-87 signatures",
        ));
    }
    Ok(map)
}

fn resolve_sandbox_output_custody(
    cfg: &SandboxBootConfig,
    allow_unsigned_dev: bool,
) -> Result<(bool, Option<ResolvedSandboxOutputKey>), (Errno, &'static str)> {
    let has_output_cfg =
        cfg.output_crypto.is_some() || cfg.output_initial_epoch_json.is_some();
    if cfg.allow_public_output && has_output_cfg {
        return Err((
            Errno::EINVAL,
            "allow_public_output cannot be combined with output_crypto or output_initial_epoch_json",
        ));
    }
    if !has_output_cfg && (cfg.allow_public_output || allow_unsigned_dev) {
        return Ok((true, None));
    }
    let Some(out_cfg) = cfg.output_crypto.as_ref() else {
        return Err((
            Errno::EACCES,
            "encrypted sandbox /output requires durable key custody (output_crypto with verified DekWrapV2 wraps); refusing throwaway ephemeral DEK",
        ));
    };
    let inline_epoch = out_cfg
        .initial_epoch_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let top_epoch = cfg
        .output_initial_epoch_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let epoch_json = match (inline_epoch, top_epoch) {
        (Some(a), Some(b)) if a != b => {
            return Err((
                Errno::EINVAL,
                "conflicting output_crypto.initial_epoch_json and output_initial_epoch_json",
            ));
        }
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => {
            return Err((
                Errno::EACCES,
                "encrypted sandbox /output requires output_initial_epoch_json with verified DekWrapV2 recipient wraps; refusing unrecoverable output key",
            ));
        }
    };
    if out_cfg.key_epoch < cowtree::KEY_EPOCH_INITIAL {
        return Err((Errno::EINVAL, "output_crypto.key_epoch must be >= 1"));
    }
    let lineage = parse_nonzero_lineage_hex(&out_cfg.origin_lineage_id)
        .map_err(|e| (e, "invalid output_crypto.origin_lineage_id"))?;
    let dek = decode_volume_dek_b64(&out_cfg.dek_b64)
        .map_err(|e| (e, "invalid output_crypto.dek_b64"))?;
    let update: abi::remote_volume::KeyEpochUpdate =
        serde_json::from_str(epoch_json).map_err(|_| {
            (
                Errno::EINVAL,
                "output_initial_epoch_json is not a valid KeyEpochUpdate JSON object",
            )
        })?;
    update.validate().map_err(|e| {
        (
            e,
            "output_initial_epoch_json failed KeyEpochUpdate validation",
        )
    })?;
    if update.origin_lineage_id != lineage || update.new_key_epoch != out_cfg.key_epoch {
        return Err((
            Errno::EINVAL,
            "output_initial_epoch_json lineage/epoch does not match output_crypto",
        ));
    }
    let expected_commit = compute_dek_commit_v2(&dek, &lineage, out_cfg.key_epoch)
        .map_err(|e| (e, "failed to compute DekWrapV2 dek_commit"))?;
    let expected_commit_b64 = encode_b64url_canonical(&expected_commit);
    let granter_vks = resolve_output_granter_vks(out_cfg)?;
    let lineage_hex = lineage.to_hex();
    let mut recipient_set = BTreeSet::new();
    let mut granter_set = BTreeSet::new();
    for stored in &update.wraps {
        let parsed: DekWrapV2CustodyView =
            serde_json::from_str(&stored.wrap_json).map_err(|_| {
                (
                    Errno::EINVAL,
                    "output_initial_epoch_json contains malformed DekWrapV2 wrap_json",
                )
            })?;
        if parsed.version != DEK_WRAP_V2_VERSION
            || parsed.origin_lineage_id_hex != lineage_hex
            || parsed.key_epoch != out_cfg.key_epoch
            || parsed.recipient_kid_hex != stored.recipient_kid_hex
            || parsed.granter_kid_hex != stored.granter_kid_hex
        {
            return Err((
                Errno::EINVAL,
                "output_initial_epoch_json DekWrapV2 metadata mismatch",
            ));
        }
        let recipient_kid = image::unhex::<48>(&parsed.recipient_kid_hex).map_err(|_| {
            (
                Errno::EINVAL,
                "invalid DekWrapV2 recipient_kid_hex encoding",
            )
        })?;
        let granter_kid = image::unhex::<48>(&parsed.granter_kid_hex)
            .map_err(|_| (Errno::EINVAL, "invalid DekWrapV2 granter_kid_hex encoding"))?;
        let kem_ct = decode_b64url_canonical(&parsed.kem_ct_b64)
            .map_err(|e| (e, "invalid DekWrapV2 kem_ct_b64"))?;
        let nonce = decode_b64url_canonical(&parsed.nonce_b64)
            .map_err(|e| (e, "invalid DekWrapV2 nonce_b64"))?;
        let wrapped_dek = decode_b64url_canonical(&parsed.wrapped_dek_b64)
            .map_err(|e| (e, "invalid DekWrapV2 wrapped_dek_b64"))?;
        let sig_bytes = decode_b64url_canonical(&parsed.granter_sig_b64)
            .map_err(|e| (e, "invalid DekWrapV2 granter_sig_b64"))?;
        let commit_bytes = decode_b64url_canonical(&parsed.dek_commit_b64)
            .map_err(|e| (e, "invalid DekWrapV2 dek_commit_b64"))?;
        if kem_ct.len() != DEK_WRAP_V2_KEM_CT_BYTES
            || nonce.len() != DEK_WRAP_V2_NONCE_BYTES
            || wrapped_dek.len() != DEK_WRAP_V2_WRAPPED_DEK_BYTES
            || sig_bytes.len() != DEK_WRAP_V2_ML_DSA_87_SIG_BYTES
            || !ct_eq_bytes(&commit_bytes, &expected_commit)
        {
            return Err((
                Errno::EACCES,
                "output_initial_epoch_json DekWrapV2 failed length or dek_commit_b64 verification",
            ));
        }
        let Some(granter_vk) = granter_vks.get(&parsed.granter_kid_hex) else {
            return Err((
                Errno::EACCES,
                "output_initial_epoch_json DekWrapV2 granter_kid_hex does not match any provided granter_vk_b64",
            ));
        };
        if !ct_eq_bytes(&Sha384::digest(granter_vk), &granter_kid) {
            return Err((
                Errno::EACCES,
                "output_crypto granter_vk_b64 SHA-384 mismatch against DekWrapV2 granter_kid_hex",
            ));
        }
        let signing_input = encode_dek_wrap_v2_signing_input(
            &lineage,
            out_cfg.key_epoch,
            &recipient_kid,
            &granter_kid,
            &kem_ct,
            &nonce,
            &commit_bytes,
            &wrapped_dek,
        );
        if !image::verify_mldsa87_raw(CTX_VOL_DEK_WRAP_V2, &signing_input, granter_vk, &sig_bytes) {
            return Err((
                Errno::EACCES,
                "output_initial_epoch_json DekWrapV2 failed ML-DSA-87 signature verification",
            ));
        }
        recipient_set.insert(stored.recipient_kid_hex.clone());
        granter_set.insert(stored.granter_kid_hex.clone());
    }
    let mut keyring = cowtree::LineageKeyring::new();
    if !update.sealed_keyring.is_empty() {
        let opened = cowtree::LineageKeyring::open_keyring(
            &update.sealed_keyring,
            lineage,
            out_cfg.key_epoch,
            &dek,
        )
        .map_err(|e| {
            (
                e,
                "output_initial_epoch_json sealed_keyring failed decryption under output_crypto DEK",
            )
        })?;
        let Some(entry_dek) = opened.get(&lineage, out_cfg.key_epoch) else {
            return Err((
                Errno::EINVAL,
                "output_initial_epoch_json sealed_keyring omitted active output epoch DEK",
            ));
        };
        if !ct_eq_bytes(entry_dek.as_bytes(), dek.as_bytes()) {
            return Err((
                Errno::EACCES,
                "output_initial_epoch_json sealed_keyring active DEK mismatch",
            ));
        }
        keyring
            .merge(&opened)
            .map_err(|e| (e, "failed to merge output sealed_keyring"))?;
    } else {
        keyring
            .insert(lineage, out_cfg.key_epoch, dek)
            .map_err(|e| (e, "failed to insert output DEK into keyring"))?;
    }
    let custody_ref = out_cfg
        .custody_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if custody_ref.as_deref().is_some_and(|s| s.len() > 512) {
        return Err((Errno::EINVAL, "output_crypto.custody_ref exceeds 512 bytes"));
    }
    let canonical_update_bytes = serde_json::to_vec(&update)
        .map_err(|_| (Errno::EIO, "failed to serialize output custody manifest"))?;
    let initial_epoch_sha384 = encode_hex_lower(&Sha384::digest(&canonical_update_bytes));
    let ctx =
        cowtree::VolumeCryptoContext::encrypted_rw(lineage, out_cfg.key_epoch, Arc::new(keyring))
            .map_err(|e| (e, "failed to build encrypted sandbox output crypto context"))?;
    let custody = SandboxOutputCustody {
        origin_lineage_id: lineage,
        key_epoch: out_cfg.key_epoch,
        dek_commit_b64: expected_commit_b64,
        recipient_kids: recipient_set.into_iter().collect(),
        granter_kids: granter_set.into_iter().collect(),
        wrap_count: update.wraps.len(),
        custody_ref,
        initial_epoch: update,
        initial_epoch_sha384,
    };
    Ok((false, Some(ResolvedSandboxOutputKey { ctx, custody })))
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
    /// Optional read-only crypto keyring for primary `input_ref` (required when manifest is encrypted).
    #[serde(default)]
    input_crypto: Option<SandboxInputCryptoConfig>,
    /// Optional per-input read-only crypto keyrings keyed by `extra_inputs` mount name (or `"primary"`)
    /// or exact OCI snapshot reference.
    #[serde(default)]
    input_cryptos: BTreeMap<String, SandboxInputCryptoConfig>,
    /// Explicit durable key custody for encrypted `/output` (required whenever `/output` is
    /// encrypted; never falls back to a throwaway ephemeral DEK).
    #[serde(default)]
    output_crypto: Option<SandboxOutputCryptoConfig>,
    /// Optional top-level `KeyEpochUpdate` JSON containing verified `DekWrapV2` recipient wraps
    /// for `/output` (alias for `output_crypto.initial_epoch_json`).
    #[serde(default)]
    output_initial_epoch_json: Option<String>,
    base_url: String,
    storage_token: String,
    instance_id: String,
    #[serde(default = "default_mem_max")]
    memory_max_bytes: u64,
    #[serde(default = "default_pids_max")]
    pids_max: u32,
    #[serde(default)]
    cpu_max: Option<String>,
    #[serde(default)]
    cpu_weight: Option<u32>,
    #[serde(default)]
    io_max: Vec<String>,
    #[serde(default)]
    trust_json: Option<String>,
    #[serde(default)]
    allow_unsigned_dev: bool,
    /// Explicit opt-in to stage `/output` as a `public_unencrypted` artifact (still strictly
    /// annotated with `VolumeEncryptionMode::PublicUnencrypted`, never unannotated plaintext).
    /// Defaults to `false`: production encrypted `/output` requires durable wrapped key custody
    /// (`output_crypto` + verified `DekWrapV2` `initial_epoch_json`) and fails closed with `EACCES`
    /// if omitted.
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

/// Returns `true` when an OCI manifest declares `org.os.cowfs.encryption_mode == "encrypted"`
/// (or carries encrypted lineage/epoch annotations).
fn manifest_declares_encrypted(raw_manifest: &[u8]) -> bool {
    let Ok(val) = image::parse::<Value>(raw_manifest) else {
        return false;
    };
    let Some(ann) = val.get("annotations").and_then(Value::as_object) else {
        return false;
    };
    ann.get(COWFS_ENCRYPTION_MODE_ANNOTATION)
        .and_then(Value::as_str)
        == Some(ENCRYPTION_MODE_ENCRYPTED)
        || ann.contains_key(COWFS_ORIGIN_LINEAGE_ID_ANNOTATION)
        || ann.contains_key(COWFS_KEY_EPOCH_ANNOTATION)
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
    // Wave E New High 3: Encrypted OCI input snapshots MUST fail closed with `Errno::EACCES`
    // whenever no encrypted crypto context was provided (even in `allow_unsigned_dev` mode).
    if manifest_declares_encrypted(&raw_manifest) && !explicit_encrypted {
        return Err(Errno::EACCES);
    }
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
/// and mandatory durable key custody for encrypted outputs (never unannotated plaintext and NEVER
/// a throwaway unrecoverable ephemeral DEK!).
///
/// - When `public_unencrypted == false`: requires caller-supplied [`ResolvedSandboxOutputKey`]
///   backed by verified `DekWrapV2` recipient wraps; fails closed with `Errno::EACCES` if `None`.
/// - When `public_unencrypted == true` (explicit `allow_public_output` opt-in or local unsigned
///   dev mode with no output crypto): formats with explicit `VolumeEncryptionMode::PublicUnencrypted`
///   head metadata so staging still succeeds with `strict_encryption_policy = true`.
async fn format_and_open_sandbox_output(
    store: &Rc<SandboxCowStore>,
    output_vol: VolumeId,
    boot_ts: Timespec,
    public_unencrypted: bool,
    output_key: Option<ResolvedSandboxOutputKey>,
) -> Result<
    (
        Rc<CowFs<SandboxCowStore, SandboxCowStore>>,
        Option<SandboxOutputCustody>,
    ),
    Errno,
> {
    let (output_ctx, custody) = if public_unencrypted {
        if output_key.is_some() {
            return Err(Errno::EINVAL);
        }
        (cowtree::VolumeCryptoContext::public_unencrypted(), None)
    } else {
        let Some(resolved) = output_key else {
            return Err(Errno::EACCES);
        };
        if !resolved.ctx.is_encrypted() || resolved.ctx.is_locked() {
            return Err(Errno::EACCES);
        }
        (resolved.ctx, Some(resolved.custody))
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
    Ok((Rc::new(fs), custody))
}

fn format_stage_output_response_json(
    pushed: &abi::registry::CowfsOciPushResp,
    staging_tag: &str,
    output_public_unencrypted: bool,
    output_custody: Option<&SandboxOutputCustody>,
) -> Result<String, Errno> {
    let payload = if output_public_unencrypted {
        json!({
            "repo": pushed.repo,
            "staging_tag": staging_tag,
            "manifest_digest": pushed.manifest_digest,
            "media_type": pushed.media_type,
            "output_ref": format!("oci:{}@{}", pushed.repo, pushed.manifest_digest),
            "encryption_mode": ENCRYPTION_MODE_PUBLIC_UNENCRYPTED,
        })
    } else {
        let custody = output_custody.ok_or(Errno::EACCES)?;
        let lineage_hex = custody.origin_lineage_id.to_hex();
        let mut key_custody = json!({
            "origin_lineage_id": lineage_hex,
            "key_epoch": custody.key_epoch,
            "dek_commit_b64": custody.dek_commit_b64,
            "recipient_kids": custody.recipient_kids,
            "granter_kids": custody.granter_kids,
            "wrap_count": custody.wrap_count,
            "initial_epoch_sha384": custody.initial_epoch_sha384,
            "initial_epoch": custody.initial_epoch,
        });
        if let Some(ref cref) = custody.custody_ref {
            key_custody["custody_ref"] = json!(cref);
        }
        json!({
            "repo": pushed.repo,
            "staging_tag": staging_tag,
            "manifest_digest": pushed.manifest_digest,
            "media_type": pushed.media_type,
            "output_ref": format!("oci:{}@{}", pushed.repo, pushed.manifest_digest),
            "encryption_mode": ENCRYPTION_MODE_ENCRYPTED,
            "origin_lineage_id": lineage_hex,
            "key_epoch": custody.key_epoch,
            "key_custody": key_custody,
        })
    };
    serde_json::to_string(&payload).map_err(|_| Errno::EIO)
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
    output_custody: Option<&SandboxOutputCustody>,
) -> Result<abi::registry::CowfsOciPushResp, Errno> {
    if !output_public_unencrypted && output_custody.is_none() {
        return Err(Errno::EACCES);
    }
    output_fs.commit_tx_group().await?;
    if let Some(custody) = output_custody {
        let head = store.read_head(output_vol).await?;
        let enc = head.encryption.as_ref().ok_or(Errno::EACCES)?;
        if enc.mode != abi::remote_volume::VolumeEncryptionMode::Encrypted
            || enc.origin_lineage_id != custody.origin_lineage_id
            || enc.key_epoch != custody.key_epoch
        {
            return Err(Errno::EACCES);
        }
    }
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

struct SandboxVfsIoHook {
    proc_table: Rc<RefCell<LocalProcessTable>>,
}

impl VfsIoHook for SandboxVfsIoHook {
    fn pace_io<'a>(
        &'a self,
        pid: u32,
        dev_key: &'a str,
        is_write: bool,
        bytes: u64,
        nonblock: bool,
    ) -> BoxFuture<'a, ()> {
        if bytes == 0 {
            return Box::pin(async { Ok(()) });
        }
        let dir = if is_write {
            kernel::cgroup_accounting::IoDirection::Write
        } else {
            kernel::cgroup_accounting::IoDirection::Read
        };
        let now_ms = crate::now_ms();
        let decision = {
            let mut tbl = self.proc_table.borrow_mut();
            tbl.pace_local_io(pid, dev_key, dir, bytes, 1, now_ms, nonblock)
        };
        Box::pin(async move {
            match decision {
                Ok(dec) => {
                    if dec.sleep_ms > 0 {
                        #[cfg(target_arch = "wasm32")]
                        {
                            let _ = crate::helper::sleep_ms(
                                dec.sleep_ms.min(u32::MAX as u64) as u32,
                            )
                            .await;
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            std::thread::sleep(std::time::Duration::from_millis(
                                dec.sleep_ms.min(50),
                            ));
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
            kernel::cgroup_accounting::IoDirection::Write
        } else {
            kernel::cgroup_accounting::IoDirection::Read
        };
        if let Ok(mut tbl) = self.proc_table.try_borrow_mut() {
            let _ = tbl.record_local_io(pid, dev_key, dir, bytes);
        }
    }
}

struct SandboxCgroupBridge {
    proc_table: Rc<RefCell<LocalProcessTable>>,
}

impl CgroupBridge for SandboxCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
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

    fn create_cgroup(&self, _cred: &Cred, _path: &str) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn remove_cgroup(&self, _cred: &Cred, _path: &str) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn set_control(&self, _cred: &Cred, _path: &str, _key: &str, _value: &str) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn attach_pid(&self, _cred: &Cred, _pid: u32, _path: &str) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn chown_cgroup(
        &self,
        _cred: &Cred,
        _path: &str,
        _uid: Option<u32>,
        _gid: Option<u32>,
    ) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }
}

/// Isolated per-attempt browser/Node WASM sandbox kernel (`#[wasm_bindgen]`).
#[wasm_bindgen]
pub struct SandboxKernel {
    vfs: Vfs,
    proc_table: Rc<RefCell<LocalProcessTable>>,
    store: Rc<SandboxCowStore>,
    root_fs: Rc<CowFs<SandboxCowStore, SandboxCowStore>>,
    output_fs: Rc<CowFs<SandboxCowStore, SandboxCowStore>>,
    output_vol: VolumeId,
    oci_client: OciClient<SandboxOciTransport>,
    output_public_unencrypted: bool,
    output_custody: Option<SandboxOutputCustody>,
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
        // Validate durable `/output` key custody & `/input` keyrings fail-closed BEFORE pulling
        // OCI layers or allocating sandbox filesystems.
        let (output_public_unencrypted, output_key) =
            resolve_sandbox_output_custody(&cfg, allow_unsigned_dev)
                .map_err(|(e, msg)| sandbox_js_err(e, msg))?;
        let primary_input_crypto = if let Some(ref inp) = cfg.input_ref {
            resolve_sandbox_input_crypto(&cfg, None, inp)
                .map_err(|(e, msg)| sandbox_js_err(e, msg))?
        } else {
            None
        };
        let mut extra_input_cryptos = BTreeMap::new();
        for (name, extra_ref) in &cfg.extra_inputs {
            if let Some(ctx) = resolve_sandbox_input_crypto(&cfg, Some(name), extra_ref)
                .map_err(|(e, msg)| sandbox_js_err(e, msg))?
            {
                extra_input_cryptos.insert(name.clone(), ctx);
            }
        }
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

        let (output_fs, output_custody) = format_and_open_sandbox_output(
            &store,
            output_vol.clone(),
            boot_ts,
            output_public_unencrypted,
            output_key,
        )
        .await
        .map_err(|e| {
            sandbox_js_err(
                e,
                "failed to open sandbox /output with verified encryption key custody",
            )
        })?;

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
            let seg: String = cfg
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
                if cfg.memory_max_bytes > 0 {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "memory.max",
                        &cfg.memory_max_bytes.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| map_errno(e.errno))?;
                }
                if cfg.pids_max > 0 {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "pids.max",
                        &cfg.pids_max.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| map_errno(e.errno))?;
                }
                if let Some(cpu_max) = cfg.cpu_max.as_deref() {
                    tbl.cgroup_set(&root_ident, target_cg, "cpu.max", cpu_max, boot_ts.sec)
                        .map_err(|e| map_errno(e.errno))?;
                }
                if let Some(cpu_weight) = cfg.cpu_weight {
                    tbl.cgroup_set(
                        &root_ident,
                        target_cg,
                        "cpu.weight",
                        &cpu_weight.to_string(),
                        boot_ts.sec,
                    )
                    .map_err(|e| map_errno(e.errno))?;
                }
                for io_line in &cfg.io_max {
                    tbl.cgroup_set(&root_ident, target_cg, "io.max", io_line, boot_ts.sec)
                        .map_err(|e| map_errno(e.errno))?;
                }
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
            vfs.set_io_hook(Rc::new(SandboxVfsIoHook {
                proc_table: Rc::clone(&proc_table),
            }));
        }

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // Mount read-only `/sys/fs/cgroup` so sandbox workloads can inspect their effective
        // `cpu.max`, `cpu.stat`, `memory.max`, `io.max`, `io.stat`, and `pids.max` limits.
        let _ = vfs.mkdirat(1, StartAnchor::Root, "/sys", 0o755).await;
        let _ = vfs.mkdirat(1, StartAnchor::Root, "/sys/fs", 0o755).await;
        let _ = vfs
            .mkdirat(1, StartAnchor::Root, "/sys/fs/cgroup", 0o755)
            .await;
        let cg_fs = Rc::new(CgroupFs::new(
            FsId("cgroup2:sandbox".to_string()),
            boot_ts,
            Rc::new(SandboxCgroupBridge {
                proc_table: Rc::clone(&proc_table),
            }),
        ));
        let _ = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(
                    MountBacking::new(cg_fs as Rc<dyn Filesystem>, FsType::Cgroup2)
                        .with_ceilings(true, true),
                ),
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
                let has_key = primary_input_crypto.is_some();
                mount_oci_ro_input(
                    oci_client.clone(),
                    inp,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    primary_input_crypto,
                )
                .await
                .map_err(|e| {
                    if e == Errno::EACCES && !has_key {
                        sandbox_js_err(
                            e,
                            &format!(
                                "failed to mount sandbox /input '{inp}': missing signature trust or encrypted input key context"
                            ),
                        )
                    } else {
                        map_errno(e)
                    }
                })?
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
                let has_key = primary_input_crypto.is_some();
                let b = mount_oci_ro_input(
                    oci_client.clone(),
                    inp,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    primary_input_crypto,
                )
                .await
                .map_err(|e| {
                    if e == Errno::EACCES && !has_key {
                        sandbox_js_err(
                            e,
                            &format!(
                                "failed to mount sandbox /input/primary '{inp}': missing signature trust or encrypted input key context"
                            ),
                        )
                    } else {
                        map_errno(e)
                    }
                })?;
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
                let extra_crypto = extra_input_cryptos.remove(name);
                let has_key = extra_crypto.is_some();
                let b = mount_oci_ro_input(
                    oci_client.clone(),
                    extra_ref,
                    oci_trust.as_ref(),
                    allow_unsigned_dev,
                    extra_crypto,
                )
                .await
                .map_err(|e| {
                    if e == Errno::EACCES && !has_key {
                        sandbox_js_err(
                            e,
                            &format!(
                                "failed to mount sandbox /input/{name} '{extra_ref}': missing signature trust or encrypted input key context"
                            ),
                        )
                    } else {
                        map_errno(e)
                    }
                })?;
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
            proc_table,
            store,
            root_fs,
            output_fs,
            output_vol,
            oci_client,
            output_public_unencrypted,
            output_custody,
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

    /// Request a bounded CPU execution slice for sandbox PID 1 from its `cpu.max`/`cpu.weight`
    /// hierarchical cgroup scheduler.
    pub fn request_cpu_slice(&self, quantum_usec: u64) -> Result<String, JsValue> {
        let now_usec = crate::now_ms().saturating_mul(1_000);
        let decision = self
            .proc_table
            .borrow_mut()
            .request_cpu_slice(1, now_usec, quantum_usec.clamp(1_000, 50_000))
            .map_err(|e| map_errno(e.errno))?;
        match decision {
            kernel::scheduler::SliceDecision::Granted {
                slice_usec,
                period_gen,
            } => Ok(json!({
                "granted": true,
                "slice_usec": slice_usec,
                "period_gen": period_gen,
            })
            .to_string()),
            kernel::scheduler::SliceDecision::Throttled {
                wake_at_usec,
                throttled_cgroup,
                quota_throttled,
            } => Ok(json!({
                "granted": false,
                "wake_at_usec": wake_at_usec,
                "wait_usec": wake_at_usec.saturating_sub(now_usec),
                "throttled_cgroup": throttled_cgroup.0,
                "quota_throttled": quota_throttled,
            })
            .to_string()),
        }
    }

    /// Account executed CPU microseconds for sandbox PID 1 and reconcile unused slice budget.
    pub fn account_cpu_execution(
        &self,
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
    ) -> Result<(), JsValue> {
        let now_usec = crate::now_ms().saturating_mul(1_000);
        self.proc_table
            .borrow_mut()
            .account_cpu_execution(1, user_usec, system_usec, reserved_slice_usec, now_usec)
            .map_err(|e| map_errno(e.errno))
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
            "cgroup_slice" => {
                let user_usec = req["user_usec"].as_u64().unwrap_or(0);
                let system_usec = req["system_usec"].as_u64().unwrap_or(0);
                let reserved_slice_usec = req["reserved_slice_usec"].as_u64().unwrap_or(0);
                let quantum_usec = req["quantum_usec"].as_u64().unwrap_or(4_000).clamp(1_000, 50_000);
                let now_usec = crate::now_ms().saturating_mul(1_000);
                if user_usec > 0 || system_usec > 0 || reserved_slice_usec > 0 {
                    let _ = self.proc_table.borrow_mut().account_cpu_execution(
                        1,
                        user_usec,
                        system_usec,
                        reserved_slice_usec,
                        now_usec,
                    );
                }
                match self
                    .proc_table
                    .borrow_mut()
                    .request_cpu_slice(1, now_usec, quantum_usec)
                {
                    Ok(kernel::scheduler::SliceDecision::Granted {
                        slice_usec,
                        period_gen,
                    }) => reply_obj(
                        0,
                        json!({
                            "granted": true,
                            "slice_usec": slice_usec,
                            "period_gen": period_gen,
                        }),
                        None,
                    ),
                    Ok(kernel::scheduler::SliceDecision::Throttled {
                        wake_at_usec,
                        quota_throttled,
                        ..
                    }) => reply_obj(
                        0,
                        json!({
                            "granted": false,
                            "wait_usec": wake_at_usec.saturating_sub(now_usec),
                            "quota_throttled": quota_throttled,
                        }),
                        None,
                    ),
                    Err(e) => reply_obj(wasi_errno(e.errno), json!({}), None),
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
            self.output_custody.as_ref(),
        )
        .await
        .map_err(|e| {
            if e == Errno::EACCES && !self.output_public_unencrypted && self.output_custody.is_none()
            {
                sandbox_js_err(
                    e,
                    "refusing to stage encrypted sandbox /output without durable wrapped key custody",
                )
            } else {
                map_errno(e)
            }
        })?;
        format_stage_output_response_json(
            &pushed,
            staging_tag,
            self.output_public_unencrypted,
            self.output_custody.as_ref(),
        )
        .map_err(map_errno)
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
        let (trust, slh_sk) = crate::linux_boot::test_dual_trust(seed, seed[0] % 3, 0);
        let key_id = trust.release_keys.keys().next().unwrap().clone();
        let sig_json = crate::linux_boot::test_sign_dual_bytes(
            image::SIGNING_DOMAIN_OCI_ARTIFACT_V4,
            subject_bytes,
            seed,
            &slh_sk,
        );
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
            input_crypto: None,
            input_cryptos: BTreeMap::new(),
            output_crypto: None,
            output_initial_epoch_json: None,
            base_url: "http://mock.invalid".into(),
            storage_token: "tok".into(),
            instance_id: "inst-1".into(),
            memory_max_bytes: default_mem_max(),
            pids_max: default_pids_max(),
            cpu_max: None,
            cpu_weight: None,
            io_max: vec![],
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
        let (pub_fs, pub_custody) = ready(format_and_open_sandbox_output(
            &pub_store,
            pub_vol.clone(),
            ts,
            true,
            None,
        ))
        .unwrap();
        assert!(pub_custody.is_none());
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
            None,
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
        //    (a) MUST fail closed with EACCES when NO durable key custody is supplied (NEVER
        //        silently generate a throwaway ephemeral DEK and lose it on close()!).
        let no_custody_cfg = sample_boot_cfg(None, false);
        assert_eq!(
            resolve_sandbox_output_custody(&no_custody_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );
        let unkeyed_store = Rc::new(SandboxCowStore::default());
        assert_eq!(
            ready(format_and_open_sandbox_output(
                &unkeyed_store,
                VolumeId("no-custody-out".into()),
                ts,
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );

        //    (b) Real `pqc_auth::wasm_wrap_volume_dek_v2` deterministic ML-DSA-87 signed
        //        `DekWrapV2` vector (lineage=[0xab;16], epoch=1, dek=[0xcd;32],
        //        granter_dsa_seed=[0x55;32], recipient_kem_seed=[0x77;64]).
        let out_lineage = cowtree::LineageId([0xab; 16]);
        let out_dek = cowtree::VolumeDek::from_bytes([0xcd; 32]);
        let out_dek_b64 = encode_b64url_canonical(out_dek.as_bytes());
        let out_dek_hex = encode_hex_lower(out_dek.as_bytes());
        let commit_bytes =
            compute_dek_commit_v2(&out_dek, &out_lineage, cowtree::KEY_EPOCH_INITIAL).unwrap();
        let commit_b64 = encode_b64url_canonical(&commit_bytes);
        assert_eq!(
            commit_b64,
            "1XrY943NuP_ZAZhtHbDBwP7Cj1o5ZFoxiLjvUAJL8lb3KipHZ4adaDAJdEDa1U7u"
        );
        const REAL_GRANTER_VK_B64: &str = "NP7ZYdDTuJsGSlzCpHEdoF2K3hccJ1dATHWPdg5J5ly9nRTxI56-q_znoq6iqlLY45Rm3ApPqN7a0RW9X0C_LwQUJoeSqhBAF482gT4gyNMn3DJxoZH5P8Wp9wABxO56ue9eNLwLzkCSJDX7TIoeDiQhWBmMlxScM4aFycmPopsNKJH6tM5YWgc4ytgFohg2xV96OBaA7cLLJVL9P1X338XBj37_0ToxIRykDJrMS7UB-S9hi2EHQl_QDdfnBTd7-ddsOny4vWHIKswXQUPNMNkzmF4KuKLDF6yR5TfhGhvqLuxX3qiiqpzwqBcQm_8N6VDVCU01Zghwx3FC1Nkznlx1ndoE_OyI57jLGBv7HMruUyqQeQSOTYC9DBBx8jNiqKiqIQWU_1UNRGFmAVbvRU1hy0biCCYskP-I6n214Xu9ygKbVrXllZHKYZtyDAEHRHsy_VNfLYFaS4aPD3RD8RXiv_qDlURoXneov1IC6Hp71hGCVybIJnEFX-Vy5QF9FpVLjpdP7O1zNCXs9lpbQ803fiwojoSaCUu51iQ5IBHgBv4pLgDx_xjGheq9V9-D0p9jebI34SczI99aHN2YSaHCjV66Izr4wkd8TIP-V7xTItdZj4zoKrvGdgqOwzTiFsiELVlUz6nqZK8Jn6-gt9L7rY5IzWwM4XRagyG0cYWQtetY9V4ccKgF4qzDvo2OgqzwLM9mqPDv3r8dPmRg61YgjAAb5iTcshMX-1RqjAd8-4OawO_2MESb_ZrjPr02Y8brUz_sSOIxZCNVb3HwAjFPXkUfIoBIpFvKP31wIh0p66mKGt8uvMSnT1njJwceaFPEN1SaYBvrOMWyq5Y9ULNRWh_5Gz-AvQ7NDDqLY9CsVVZqrA3jNS5PWxwef_xgHyQ59-TMdyhRzBo-RQsNC5AYXtDXMh0MbevZjk6TOnrCNyDo-LnEFjTr0Rq6tqhNJjbTxjuiplFXWFKV6DqjDDG1-B9vX08F_7AHCW_GXn0eDJDIdzlkPE1OQR892Hp1fb2yQCY77MWAkCjrn_u91CaNEah0Z55-pYVUbw1mTEpDxxzS9S4zEhlmegSDRHT5VCofr0le4oPmz6x0CGJ4y2rxRFkS6TE6Je41YzrNuIhPmK3CD2Von1hieAUAcQt9xb3R5jPk5wOtf8h-a0kKi1SEPfgL1j5LKrYoeDlzFAmWmOgn8CsNiHcaGMXlb9gjAKEJMo0JczO5XWzXhJ0oIEPglSmcJz8fkl0VqEyWn97xMqKw5elgdlP-L-sopPNcwJ251JzvNWpAYdQnTbdOyyyXOJqsEwYDM8twPKYAwVybS0Zj-6WhqUoIQSVI8AL-vfvSS7bMP856dABtywWVMnpgqrqNCmU-gdJUvwV8rhdSSCp4jAEr0wE6tn7LnEFMc1wl-ss5ToEB5HePPBwBUcF9AhAL06-9RIBataceS6ZInNc9v_Lhf9b7hT5cE7-ZHZA5rxlSOQuap2gDJP5LbCqNxMujL7ivtjajWEr6rvfIvQNebrckQu21mLAqyrdBh_BXF1x994Hf6S_S73ESEbViPTSsiECeP8phOkm1B5xq0AduGZpBfScd5rh0iOICzdVCm8_zElfluy-MRWRkihWq86li8YGLtf1vbFoWo4Et2BkDigwuOzy1aN2ZbnHZEgQ-Lrl9lUpcBqRJfBMq6srbQ-xQs_t79_obHje6uf2Qvg80epZoE0usHoukL813MYkkyzdNpbeEZw9NoeR8WZ3EGX__-Eh3u6SVxJgofY6DZVeE5KFxhR_qDJLteTr4Pt0JhgksUVPN8RhpRKX5oJoWptDaxlgzH-c4KwW2ZUHsRJfBiHMmDMCN8NwzfL3i0k3uy1K0ZOhE4FXU70hO4HuBFBCy9z-d-sLW0faMm8NyKf40ic9jyQe33AebHw9TzJVGgOHn8st7QsSYXYsCELA-4kzYFJZ9VXi0SXuudw7UwmO8mgmluFs6dEEM70otdD02o5CUXeSwFqqwSL76LdOYyaSVmC0yhM-zJdjeoG20aE3bqb2ugemNv87oMUPUHpkHqaeojWzUivcT0cHmN-H0VKuzjKxDw_JzSyroldS2bgQJw28u5W139fz5ceqHnL6Yn8USWw13OExlfTTLtlVGfQA7171SM9Qz9rNnDAqlzy-U_uONcodKpvifTb80bCuEvR3CFTvAqkp1y9aWVKCZI3q4AV058oOxDiEnY6lpQGePEXuQsTVAG480dkv56luuFK1J8Opg-NXG6Um3cK0oeCYQQa2evWhisYM7bD2cXxU59wX-sWQyZJINU6mc-o8ZkcLxJnJj4xHYKvhj2qBeUPH1V1EQan3VxRgJOx3REozOOsqCGB53kd4pVRQr0vcHYkvz1UrO6DR06Vy08upQMCuWpKdW6Sv5UQiJvw4r4mjvo8ZfSxSfJ1Mgg0qvvtSFVw64KX1UHSy-mtvv2O-9gzeTmgBVT0vEjRTg9ttoci8ETD95xxW3ZSGMyh6rrPK9cXYHZov5TbFQWRnPAuhh_cnmTsye1GOmg8j2U64IRhcUldZ0J_M1DzCkUAYiDqlwIb4QvUfxTQY4MMMaFci6jJPwc7pliPl1V2CvDR4w8gVf4R_JGYc9pj1KvTsMRQshW1zw_LzNKSay3xPZYcQeXVqfSSnJOXV3krkn86DvzVNMLfV8rX63WsAOMjr9eoRS5rbIraNSDARPEkC8PjKYUxzcI1KtiGjpq1GIoPk0yUaZYvGlzHBHPJT0Bnx57J7NcBRnaHDrsZkSiAgdJ7ZMtRrluCEfvjLampoyw6WVQWRAf5hvYgV0Q4uzygdqEVBcg9mMS3lIso2r0FOGS8hdyOXdtgUebX0zZNeH2DJtj8rc1t8fp_iUqV33sUxkDhAxHqkBVcb29oYUoSjAasX0_1aZxp7HjwZAm2-VdrFHLKsw3wvx44qBGpCzyh1-C9074cI9Ex-6o6hHSFeEG9nPGw-VNHv1JqSULmeisdbrodL4qZvEFsFj053-DkxcAiU24ooEmCBLEn3_IW_KVZy0zNbW2KESjN_X13SQrKg8HYw7sNgk7NaarUldgjuaGzz3WmfsF7_VRqxWTL4osaIdZRyVQ-PNf6EumdSM6E29WKOwLdv8v34pFKr0D72Fvw4KhWzpuKCA08el6wRfSkwCVmbPuX3SZq6fg7MBFWncfqISKiVHnzAZH17qt6NcjRbR4FgupzF_hHjq7qbfQ6ufQgp7WJOCLlpX6yCQwS5rQ6nCaIah2bFASYLkAKqkZBJwSnzkNN0DdIMFM2BdlLjZieU7GaraGU0Un7qH3Yj2c-uiypbua-dHfn1OFgn-nj9lkWrZ7hQYM1oha9HO-rFAEjv_YLGs4DjuO3OigC_6JT00Py5vNcfBJ8WhYwXhMs_IGjW-YTGWn8ONFe8nnT_DTUMaPmBhrenVFpYYVhEFWjG8wE-xzDmCrq-xfHf2";
        const REAL_KEM_CT_B64: &str = "9Gwse9PzoWH5FJMrP1MUUWri4tY8854X65AcrDdcglORNq34vMa_dNUeJ3Y8rIWy0Jf_qwNWfkEvznIVYdY-Z6fsw2ZnLHqCNPMiLYDaA9TxMZyCA7TnHSnDCzXu6Ox_n9nLLDkUkXE4oYo2ESSdek6iNbJr682xKD-iA86uFvxUjdOgJb9wNEmwCnKY8VbYXevzr3EbphMC8r_3kOA86wDvm-o9vEtQIDvmXZXFehqJQVLERL5sD7CXqtthztrpsPHJ0kVQk8_-tb06d5nUeZIaIzmC6vKGTsqLLLrwcSsn5JEVebZN7fNtCprMBNopmhJPIsZteF0HZw7kmpuD4urI4WlCRmNC4RcDuLxFrynxcMWLoj3PeWRd00OgJrsj6jnmGLD6ZTPilmAkfuUenP7Zn9xRNmVlPGKtKykmPAVUxzqlyGxbb0WSVqTjMmtv9kKgUPsq76uw6NRWEdytajA6jPofAatAAwWekX5E1Jse8eRiZprbD8eIlWKQVvJkq8L5Z2ls78yZ54XXpY7JCpVxGItP3Iv6b7c-bm5pQr9YMz8f-MiRE7BP_QqqW-4qf7QiQqWWrU3nyd_PE33xoKOMAxy4ZHi1zwb1w-5NB3muF4KPbu3-6Y3pXidpv0p8oY5txWgFaPHuZsMe_ifjiHOv4wjKFRFViH732r4ltwaZIlWeMr_dTi5FArfpQvmIAVDaWPrEBGTwScdpcVz1F1d0JtSl525sFibj2lHUe89K-_rFTBcOurrXrj0M2MFefG3n5ikGDQjd0kx68ts0jLIz6cXtEQ1mJsxrZqlvBXe8PXzyZ-XhKw-VAw0oUCVsBDPrCx7GKiK4U3lJMjT7vSTiVDEyW6rEmZzW_BzzmcAkv6t2mdZK3kHVikJqY8aPScZyxJsNDKVX9s2WU5VwV-3Pt-vw7wlC9prIf6zHIlfyBxY4ESXPDjXxaTvD4BVNHWF55uIi5k54UB1P-aZue-bGJw8a0_hrqVpPs3As8L-X3T7mgDcjaQUVdYShCCAWhEyX6GtUMLJK5SLrgnKmrjAy785U_4kx7HbzzJ2bA5FblZBL4EfpVik5-8W5NjyXENAzA1rTssJ1moKbyuw7WgA2Zk6O33lzICMDM01umNXte2qrdeiONcO-ifc2UGs77Kq0tr2cgJ3R4awggZmWgWI8dH2DfBCgs0EmtwJcEReBcg7lIfZ6UQukXjCDUHQqeZEWFJP5GtDOvITY85Wo6u1IPk3Y2zGXtcFkAUxE8N3g4mJsSm_EcAWNREAh99eOeP6ur5bbv_bMmJXNBlOXlU8aMdYm47A1AjPttaZIkEYwa6s10kpJZUeFjLonUMM5qPypkezz9q6OtAflMz60HM4szQHUDtlwZrsxgKfObK0c0ewKl9Z2-pnKFY2nMOI9nwqx2DqxXcy8YQDa7OVi5TfV0gg-mjh4x6n0QWPR9PI1wJ-xoYEon1xqPQYU4aMiELPtDvq1X6Cs6bAjCk71m_JIqekx2pLrqp2XY4ViYzHxvAoptYFT74LbhOJWkkn-HJfGreKfmPST1SGqlj1JiUcOS8wTaIlwwpLWRJYmVEGegDN_n8jmGWzem91lTW3VhbxJLcHxD2R6B3Su23y_nOUthJfZKKNEwdRruIx6-O4N-cD38DHTFAMJINZvUflV0FZI6cMLI13s0WcTvS2CcZ5qPq3WDt4iTJoeXfzXjTIsV63yc37qR5FuaTVx-erd-8l4FoZEUtZWNdBEEGxJa0KHiVXEAauaMdBB78JivGJmmeGCIHIm95TfgzDTwO_iLQ0ChGI_0og0c9-k0cOnETJUsDH8qEzersnmwEQfT0-bcgpUMfiStEdMm-OcWoRF3-sbUfxOtWfiMYzVxalecLbSRa2opw4qqjhjzcnmJPxz21OvvSNNd_xuxH_EGEg7p1frrdUGn7MreWuZoihitkxoXGsh2ePFhSc4It0-s9Wahrx66d-hht_ZYRG-8Jiv-uVFfRKLhxfRMh25iBH9b0ZMGhDUgXWbMnrjdi5o1T6EbvI7O1I4au44sJnKKR1frwsk7EZaOmbdICzEZxPcZUPlDqTLJApXJsIN7bpRNw0";
        const REAL_NONCE_B64: &str = "WatfljnCueoqRNUj";
        const REAL_WRAPPED_DEK_B64: &str = "mPmxU4UTQLDWw5mklXDr6YDaGuzX_tpcVdUASiSxZ3dHH6vG9n8XfjSmrewregBz";
        const REAL_GRANTER_SIG_B64: &str = "46y_fzkIfxQSaP2MC3IOzUk95nU9fy1CseFArT3NV7PQeMr1E4utULbIXSNqVy46JQCbuIzWz1HDwGVcLruspaVB_hRwhSxgYUpyFzRjp5M34gTZjqaLoDt0bUQf0YZA2eNWUEaAMlcJvRR3-nAkvxOh_27MJTPnX8lGk6ZCoS61dD1C146WFNO0cCaPzG8o9qi3RzTpkaamUpJkzP2YpXiH3xApQiKW4Hq3VHU6j83X8LHQ7VYTXDwNE0V9UlawVsOhoSz-r2sFgUgJAzjeEJH-MWVGHmDfZtk0-4ehuqx6BIyL34ijWjAgUTghgkzHU6c2NL6EUgqmqfxL3GiK9Zg81rb-4ZarK0iT--006R8Fx6Dj6i2YWD0btXYO7N0Yz8mnDPvFueZFF56OZM4uJ-ipafnNm4RJWPXt1WjhgtqDwxBuPuMSn-WpT7M2A2JB4_z1BY1iK0yZGzQ10PF2_cCvpR4tuXAEDbqgTp0GW5f7XE2CFsZAZVM8h7nkev_9ILPz5z5DkNKtXURNP4dEgZ9aJrA0YDpWMxdpBcn-2G2PhM8GJsKLi8gAIiUZc9gImcKVNxNRci2B2BFTIa1MRedjaekqrWHRSsIA-nUJPwvJPYzp1H1bSJ8vtEHloQut5r2ZAMOagso0slhsn2LEnX0o6xH4wfPnSwfTEAF2waWxCsoWHLxP6dJvJG62F9nz5SDVlGgRcsWYzMavpzHG9ct19nhrFVQogx00cbHg0DalKgzXZQbCGa59Ssfnmhuf070IWzSjJ5wQYO52Vcnyh4lJMp7UUWgc6Oq1bHo-BgZbmAACtA7_HqmwSTKnXB4sj4Kv-Qi3850sQr7l_I--6QuQJYi6jYtudgBQZkdsiEJJiwhAgqTcQWAulgZgFqaTm7t1A-Lsu_8nHseAULUAa80fxFLmroQ2Ul2YdZdzJqmg9LTMZ3ygXIa8Tdffue04jLAa7RP3gXZ5eCHVyY-GK4d_GCe2qQRZrNeKBuKgTHtPoRD_IhLvUAr87NhyLcktP1rryc01brCOJJ6P9OqcwVrBV3o2uJzRFYBmZrv3PHX8lFB9iTWXv9YhJSCAEKKmThXhUkhoN2CWmZaaLuo1uY86FVUyHtrkqEUgT782mPkCYRXleyFeSd61yU9_hvHgXM15AgdoHhySBEURplRywc8ysLkj4QdFq2oS0QjZSTuR50m8vDtYUHBZM6PGzbBZ4_7HTTEgP03vDYnYbRgOTi3OuVekOLN0jsHSrvVImRs8N8hTwGnlreMQR0X4Q61pDn7o5dC5ckXgZ_mijcrykmXHOCU1Uym1d4eKLOTPR3ULy3FslxVFepM38u6t8CSk_TXCCsTTS7Xy6YlC2VvVYqlZ6lzA1AYAK3famzrYFg4PQrUoZ6keZQcRBbCSSyd5HtpgqRKNpVRbrHtRdFm3CYNkD5NDuA7ALP7hSUedu9obkG8XsTR9OQvfpnlxxi9LapiA5XPaWp6TXncVJogyKB1s3P6fMTKglfqJv3hCKGF919feIvj0WmKTQQg9N8SrwTkQR8IuoE8hZaFJugOg4aWgeagCSGo35OchBUEyAc6Kl6wADLVKOmwaPSnkQIhPQsoRF-LfcRu2Thyp6G92N4vZZKBQLgTUur4S3K7WUiEt6e2-MW_aFiNm7WJZnbEs9_q6rxVh-8obbXVAr6LBJSeE8HHws37Y-Ph2msvh5lFj6GFsbhbqdTgLoOpmexUt6mumfJNHms_9Me3JT-5ArV16H9I0qAp_J56eWV_QbuA35F9qO3i42DeP0QZQRgY_Z-SxcCVTGelnNtIKg26Ai2H7ZvYTbKgeiSkgxD1wOmC1QYFIpgGyDHhmVZZVcsQNVmvDZ5-8zqgK4SP1gIwn6Aum_3VyqQ3BD2nCFIPKbGKDe4x3qgV0lAYwnihq6uHYh7o93oB8GPSe4KVHBRng6H7ogaps-glzUVepooFogzjWAL6qFh_Z1f7Hi0H4vc5MX17QpR1Dijjrp7GguxWXxqe7sLCuPmq-eqwuJb3rqiy1KDXInVkTHfzgTDcVoG6tuYXA_U-ZT2Rbof4IfXRefHBM4MfvgxTCw9krODrCKaq4tRb-23CtoASrYWJ79cdTMtcmBcU4BuSKC8MN1G-Cg34AA-N2zNMK0JSKetin3II23vNZMILI5diII0vMNKdrHDcKOdBf3pBfHKH2A1uwmn9pOkTLWJsyhYYg4ZZpWsOiUywabsrathpTkFzOcGHR2PWMOXH-QEZXi7bdONmbmTS9Mjf6Vp_PDDZ1483mWrF6wB7ERDAXSjZcs0gZVlFUfLTVPNtzG1w-8oc5RN8FK8AgHo0EP5uc3A-YmICdxWH26stsGDTvcKeNabkH0Sk0mhuELgCmyc9YF7ERzxmXwCsOCqllb56H8Zr603jsjreQgxg-7OSPwY7ks_hwb05_qULH22j4nHkE5nu-KDayNEe-8Iw4OZ9pk9dJv3jbPN6oKGRXJ4rHpNMrjqq8UPkVhq5pw3ZjzynR0kmu68Rt9rZUc-R1KpE5wIoO3RFcwgH5MVbA6M8K29qy8qaNRW_Tm3EGR4XMesqUWaNKE4I4cCsXaZmh-3EESfquEfg7RFctoBYgj7X0Xbo2bzjyAuc-bKBypIYoM1wTkdIDOHd6kdUFJ1dTo5odXlFhh_g14PpO4CIXOH2fMjrrR0ZGF4oAAzyOeC0lxBH9UuYp7UtwhWQSxWjeVWgD3REeGfT8hws0K0C-yeEBSimomViXVk3q8xG_dIlPt8rv0YWN2mr7kYWjdSe1wG_eMF0pzcrjx6vyTmcq0B8A70c9bTIDLcFbliXOQjBDmhHA9uh6iOHdY9FlTZpwoN75Hfk--GwDflBgKMyGZ_R75un5BeudJNUnedf5bD2FmINMXuWzfeN6ppOHeThomtl6CnaMs5xeWmMIi-O1A7fLJsyQzEnTCn2zdjknXecFxPwzINmbUoJvMA4wn0_Gw4c9gf18SwZ61KAEEE9wY-8vWxv2ASDZUCf8l28BvfpVUOti8I-QR7u4468Cdc15ENP1uPabeAg7fgXGhZgPBki38fmQQvLdMQf9hMlJvVTn-11Q-THIeCTujqS-_PJuFyI4tR1PYCxDHvQhuj0S0c1OdLEM8Uvc-pBApBFkK5Y7dmSsHVcBBwBOtW-Z9cGn1K236CcbDQEqpZ-0S9tLFuyG9buIk1p9QzaQ0ed0sgj1Kp89GwwDe2x790Ch7XLj4zEZDVwBkCVzk4fD9cppk_SoYSyZgbiQMnye8j__RvUZA1KOMa0dKV36QE8_pDNOZkiZ3UJD7uLkObuVebDiRdNTTVCYzJI1yeN3k3jbEMiQ-6Qq4VkGMOD5yIbx6hBvtjZolqXhYVDqIpi0QWII8iaPJ9VIJFYthEFIwMdUdpzLvj__nt_bJBYCzw2F7cySef7_0ZvkaKAjkT3GyFSuLy_IQo_DyamtJTOG4v01sWOfiNrII_xexZZIuwzDKj2t0rrcnE7Zbqrsb3SAoKMNF39Nte_dW6oGYbxVVxz08HMEIhv6yAmB0CJozS-te7fF3BMKg1rxpsOexLRtCG3G9QW2J4ZZiIwdDTxobbbJ269Vq7kPWq-q_7AKQwXayW8G6nNs0OvB3JhoAvk91M6IIUWE-aVvwEK6G1xrGfUjScLMYx8EDxvNw-_Jd3OArO-_aDShGPW9f2xkDKkOVayL077ABYLlkgC05xfjK9nbxs3OvUko7TvE5c2YDUO3VGz-ZiIhBP2D2Hh3m48wSYwvRN_vMHgtf21_3UBJderMORDl1rD3ZQMmkwHc_T55NucB8Ludb-F73L5hvtIgXFmlqBEfHJIN1ASY3R9AImmOfEBdEdHqLjHThMMeU603gQYMOzAtt7EtcLjylipN34YIoVMWQMgxV7jqgE6H0ozw4Gw18DjnTquM8ctOjyVD-SbaSABSZFCQhDSfZ9ogn9XErRsPqnq4E0T9xCKbtSUkUBpf4yH2Mch2mc_2psEmyUTZTB-X1TeUJOAbAjQiQxKUDXVf6_msQpP979chbZWSELnUyBGZZGjcU6aEjyAofgWs8LWj9Fcv5OnXM80uwBl08wIg5mgX0M483z9eClHLKLl9fVsqkYVAxiXOYSK6JWUGRDJrzTxLna2WfhmUTjBiQl6C0SGThoMPpKG3xHxKR7o_XAQyoeTLJ7rg7CpqwJoHEpwOVTZGaC7kauFhIKNUTm0p8h6qYZ_b-1bVyK1Uf55TnCEm0J0Nib6cztBEy-doPoJI97D7N5JNy02fEXMHj7irXDALhZBMhP7ydsKY068M1XlTQLkaYJYb1LFIeevLEd6bX9lGfum2m7HjbLBTsQfOy4hrkQPWIayI2G2sqk9rlvvodKIxM9MrDt1oyjQPio0tWJXZDyiBwOmS1sTR8GMXGcXmkN3pGZqxHtmzsU0j2KV_v9bM_PAU0tQSX-2lcXqpNc3yUnJmcvDh1NU9Z7KByiBqSSaoSA-ZvW-WOqpd6ugEyBW2PpKvL7W7hSPH5ep2-s46qSKJ31Ewx9PX1g7Nu7aBcaZvIa-UJLOUAkaC7mz3vnUjG2zZCXAUP-OxUFL9_Dw3dXL_gQK7x83B9su0SdUB1aNKOUgVaQAk2VMn4iuIyCiq7zCnsNsWbS8mf_yJ9cX0W4GbQoOBd1d1PcZHxki_dyMYeyyn14G8sNihFNje5ggoCKcOmmkVdPN3d2ofsoA7HWRmdbnLiML9wzqtZ_d6sBhQCAL-Tm7pIV4sgETUFJ1uzY8Fbtyb0Wahqx0EvaToJUgzxU0oYaOodlwJ7UwPXT11euAbVWyb1j2ZSM6Jl6TXTdHVC8H1yJYbM2F1T1fabr7VRlM4fzUuoRUD2AsD1ADRGjvCavZ8IVqggLIpeiIHQfgevkeNnFGLSMSLZlp30XY2pAKs-usd5hgA3-rB_1vLSvqs9MZphErQEOMkoZzOfeUKXQY3vW0hg0MGWhVZakNQvkyLcVCCulcApGIRyoGT0cIRX4krW9NYVtPkuU4xbSOU2A5VgKZPo9-8A-Y_UGsIlOBkE89yMLwv8mXqEWOqK4zCZSLkizyoxiCnyRBmrJoHEiEoh8qHMtjOPuI2Syb3GhZAFkhXok9ILFfhGUi7_XAfXW3tluy757WEsoVQME4avV8vEu1Z9iZaGkVjiFS4GYu18_zu0PeM4HpJP0YHns2G0S4YBp18lHPUPXar4bxxPm0QHPWNDVwAtEWlMroenDES9vxIx0tB_1tj58-ZzNzoQcS3kZxS4zLfrtv9hs6BjYnJVG4OTghE37zMFQeIEpRfSByY94MCP-KZAqetM38d4v5MzPE82YiUA60TiTaIajs9yjc2s2t3Chza8eeZoTJ9EZofrkI_egZtvJa1eq0NVm_JYJbau1W-0A6JHyMVELc9QANc3ohjjbrxExe0kvgwyhvOPFL0zzj35OebEJGA3vf7KPDLdQLFUIqdHfxsFPzRXIIhhIG5EiweTsofjuG5Mf3XdFMnB_20ldlKPLBqdHcfrYErY4aE2ut2P_E1lJmKey-CgGXakxvY6lQce-g0YxbQn5KWb3xLfDTsl7UwsfSIlJVYIrV7Yha4-3Ima8Ba8x2cSF6ubkeLHXgoalLcGdrC10KpQjIwJk2kDOROTgJYu1p0I7NRmLlp9athdplDgVXpazvNUHpwQwYPOUdO6Mdb9Taa4C3NikujQtvGb04sGbqh-MBd8szIChVoefSuoLT7aYYQ5flz9S5hZJgV_aqk0AGCiRM2ROvw4Jh00SlgmdJ3Eo1KFpY8tD_MXs-Jo4LeIYfoxk9D0kkQRYKXowptlRWeRh0CV1SLga_CJl9NE2EHIYEPl8JDlB5JwGCK-S7atuiCgVrWBiJmM02yTXaHGaLUZUvh30hMBZnVCMrd12E4xr8MoMFdJkGmSlubMCfe7OV0LVr3r-udsC9AwMFKAo5fv9tUp-bnkf4WjnVjLoW9IItqaJos0Iq1rcral6CPNywj-uURAgzEfy_6OCN9RRCxV-yfE6nGFyUYKrIWh1UuRXBhFH6JZVArJCsDF2mj6l6YPhQGpRLxvicWJU1PhK3tBQ5LTYqY2iZZa3errcPO3y45S1ZYcZMTU2RsobbJ0T5MaJevt83q_iYtRliH5vQvW4iMjZ6ftrfBxwAAAAAAAAAAAAAHDhceJi82QQ";
        let recipient_kid = "5787ddc0ec30ba1f5a8c955236e5d9bc2ae40800e2a05959441b51df4f51e61db41a2fd7afc94a8fad46429b69f4a1d0".to_string();
        let granter_kid = "29d0937a52e4af4a579faf8b869c7e58b2d161446fd54308f35dea1307c23691986f2e491e3870a46e5b429be6927dd7".to_string();
        let make_wrap_json = |commit: &str, sig_b64: &str| {
            serde_json::to_string(&json!({
                "version": 2,
                "origin_lineage_id_hex": out_lineage.to_hex(),
                "key_epoch": 1,
                "recipient_kid_hex": recipient_kid,
                "granter_kid_hex": granter_kid,
                "kem_ct_b64": REAL_KEM_CT_B64,
                "nonce_b64": REAL_NONCE_B64,
                "dek_commit_b64": commit,
                "wrapped_dek_b64": REAL_WRAPPED_DEK_B64,
                "granter_sig_b64": sig_b64,
            }))
            .unwrap()
        };
        let make_initial_epoch_json = |wrap_json: String, sealed: Vec<u8>| {
            serde_json::to_string(&abi::remote_volume::KeyEpochUpdate {
                origin_lineage_id: out_lineage,
                new_key_epoch: cowtree::KEY_EPOCH_INITIAL,
                wraps: vec![abi::remote_volume::StoredDekWrap {
                    recipient_kid_hex: recipient_kid.clone(),
                    granter_kid_hex: granter_kid.clone(),
                    origin_lineage_id: out_lineage,
                    key_epoch: cowtree::KEY_EPOCH_INITIAL,
                    wrap_json,
                }],
                sealed_keyring: sealed,
            })
            .unwrap()
        };
        let valid_wrap_json = make_wrap_json(&commit_b64, REAL_GRANTER_SIG_B64);

        // Missing initial_epoch_json fails closed with EACCES.
        let mut missing_wrap_cfg = sample_boot_cfg(None, false);
        missing_wrap_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: None,
            custody_ref: Some("kms://orphan-ref-without-wrap".into()),
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&missing_wrap_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Missing `granter_vk_b64` fails closed with EACCES even when signature is valid!
        let mut missing_vk_cfg = sample_boot_cfg(None, false);
        missing_vk_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(valid_wrap_json.clone(), vec![])),
            custody_ref: None,
            granter_vk_b64: None,
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&missing_vk_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Wrong `granter_vk_b64` (different ML-DSA-87 key whose SHA-384 != granter_kid_hex) fails with EACCES.
        let other_vk = image::mldsa87_public_key_from_seed(&[0x99u8; 32]);
        let other_vk_b64 = encode_b64url_canonical(&other_vk);
        let mut wrong_vk_cfg = sample_boot_cfg(None, false);
        wrong_vk_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(valid_wrap_json.clone(), vec![])),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(other_vk_b64.clone())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&wrong_vk_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );
        // Map entry claiming `granter_kid` -> `other_vk_b64` fails SHA-384 binding check with EACCES.
        let mut spoofed_map_cfg = sample_boot_cfg(None, false);
        spoofed_map_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(valid_wrap_json.clone(), vec![])),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Map(BTreeMap::from([(
                granter_kid.clone(),
                other_vk_b64,
            )]))),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&spoofed_map_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Wrong `dek_commit_b64` (wrap bound to a different DEK) fails closed with EACCES.
        let wrong_commit_b64 = encode_b64url_canonical(&[0xffu8; DEK_WRAP_V2_COMMIT_BYTES]);
        let mut bad_commit_cfg = sample_boot_cfg(None, false);
        bad_commit_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(
                make_wrap_json(&wrong_commit_b64, REAL_GRANTER_SIG_B64),
                vec![],
            )),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&bad_commit_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Truncated ML-DSA-87 signature in wrap fails closed with EACCES.
        let mut short_sig_cfg = sample_boot_cfg(None, false);
        short_sig_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(
                make_wrap_json(&commit_b64, &encode_b64url_canonical(&[0x44u8; 64])),
                vec![],
            )),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&short_sig_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Wave E Round-4 Blocker (New High 3): Matching `dek_commit_b64` with a DUMMY 4627-byte
        // signature MUST fail closed with EACCES!
        let dummy_sig_b64 = encode_b64url_canonical(&vec![0x44u8; DEK_WRAP_V2_ML_DSA_87_SIG_BYTES]);
        let mut dummy_sig_cfg = sample_boot_cfg(None, false);
        dummy_sig_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(
                make_wrap_json(&commit_b64, &dummy_sig_b64),
                vec![],
            )),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&dummy_sig_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Matching `dek_commit_b64` with a 1-bit corrupted valid 4627-byte signature fails EACCES!
        let mut flipped_sig = decode_b64url_canonical(REAL_GRANTER_SIG_B64).unwrap();
        flipped_sig[0] ^= 0x01;
        let flipped_sig_b64 = encode_b64url_canonical(&flipped_sig);
        let mut flipped_sig_cfg = sample_boot_cfg(None, false);
        flipped_sig_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(
                make_wrap_json(&commit_b64, &flipped_sig_b64),
                vec![],
            )),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&flipped_sig_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Tampered `wrapped_dek_b64` under original signature also fails EACCES!
        let mut bad_wrapped = decode_b64url_canonical(REAL_WRAPPED_DEK_B64).unwrap();
        bad_wrapped[0] ^= 0x80;
        let tampered_wrap_json = serde_json::to_string(&json!({
            "version": 2,
            "origin_lineage_id_hex": out_lineage.to_hex(),
            "key_epoch": 1,
            "recipient_kid_hex": recipient_kid,
            "granter_kid_hex": granter_kid,
            "kem_ct_b64": REAL_KEM_CT_B64,
            "nonce_b64": REAL_NONCE_B64,
            "dek_commit_b64": commit_b64,
            "wrapped_dek_b64": encode_b64url_canonical(&bad_wrapped),
            "granter_sig_b64": REAL_GRANTER_SIG_B64,
        }))
        .unwrap();
        let mut tampered_wrapped_cfg = sample_boot_cfg(None, false);
        tampered_wrapped_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: Some(make_initial_epoch_json(tampered_wrap_json, vec![])),
            custody_ref: None,
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        assert_eq!(
            resolve_sandbox_output_custody(&tampered_wrapped_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EACCES)
        );

        // Valid durable custody with cryptographically verified ML-DSA-87 wrap & sealed COWK v2 keyring succeeds!
        let mut out_kr = cowtree::LineageKeyring::new();
        out_kr.insert(out_lineage, 1, out_dek.clone()).unwrap();
        let sealed_out_kr = out_kr.seal_keyring(out_lineage, 1, &out_dek).unwrap();
        let valid_epoch_json = make_initial_epoch_json(valid_wrap_json, sealed_out_kr.clone());
        let mut valid_out_cfg = sample_boot_cfg(None, false);
        valid_out_cfg.output_crypto = Some(SandboxOutputCryptoConfig {
            origin_lineage_id: out_lineage.to_hex(),
            key_epoch: 1,
            dek_b64: out_dek_b64.clone(),
            initial_epoch_json: None,
            custody_ref: Some("vault://org/job-out/epoch-1".into()),
            granter_vk_b64: Some(SandboxGranterVkSpec::Single(REAL_GRANTER_VK_B64.into())),
            granter_vks_b64: BTreeMap::new(),
        });
        valid_out_cfg.output_initial_epoch_json = Some(valid_epoch_json.clone());
        let (is_pub, resolved_key) = resolve_sandbox_output_custody(&valid_out_cfg, false)
            .expect("valid ML-DSA-87 signed wrapped custody must resolve cleanly");
        assert!(!is_pub);

        // Map form of `granter_vk_b64` keyed by `granter_kid_hex` also deserializes and verifies!
        let map_cfg_json = serde_json::to_string(&json!({
            "origin_lineage_id": out_lineage.to_hex(),
            "key_epoch": 1,
            "dek_b64": out_dek_b64,
            "initial_epoch_json": valid_epoch_json,
            "granter_vk_b64": { granter_kid.clone(): REAL_GRANTER_VK_B64 },
        }))
        .unwrap();
        let mut map_out_cfg = sample_boot_cfg(None, false);
        map_out_cfg.output_crypto = Some(serde_json::from_str(&map_cfg_json).unwrap());
        assert!(resolve_sandbox_output_custody(&map_out_cfg, false).is_ok());

        // Conflicting `allow_public_output: true` + `output_crypto` rejected with EINVAL.
        let mut conflict_cfg = sample_boot_cfg(None, false);
        conflict_cfg.allow_public_output = true;
        conflict_cfg.output_crypto = valid_out_cfg.output_crypto.clone();
        assert_eq!(
            resolve_sandbox_output_custody(&conflict_cfg, false)
                .err()
                .map(|(e, _)| e),
            Some(Errno::EINVAL)
        );

        let out_store = Rc::new(SandboxCowStore::default());
        let out_vol = VolumeId("prod-output".into());
        let (out_fs, out_custody) = ready(format_and_open_sandbox_output(
            &out_store,
            out_vol.clone(),
            ts,
            false,
            resolved_key,
        ))
        .unwrap();
        let out_custody = out_custody.expect("encrypted output must return durable custody");
        let (_, ofh) =
            ready(out_fs.create(&cred, &out_fs.root(), "result.bin", 0o600, &wopts)).unwrap();
        ready(out_fs.write_at(&ofh, b"confidential-job-result", vfs::WriteAt::Offset(0))).unwrap();
        ready(out_fs.release(&ofh)).unwrap();
        // Defense-in-depth: staging encrypted output without custody fails closed with EACCES.
        assert_eq!(
            ready(stage_sandbox_output(
                &out_store,
                &out_fs,
                &out_vol,
                &client,
                "org/job-out",
                "attempt-1-no-custody",
                "wl-1/1",
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );
        let pushed = ready(stage_sandbox_output(
            &out_store,
            &out_fs,
            &out_vol,
            &client,
            "org/job-out",
            "attempt-1",
            "wl-1/1",
            false,
            Some(&out_custody),
        ))
        .expect("production encrypted sandbox /output staging with custody must succeed");

        let resp_json =
            format_stage_output_response_json(&pushed, "attempt-1", false, Some(&out_custody))
                .expect("stage_output response JSON must serialize");
        // CRITICAL: ZERO raw plaintext DEK bytes may ever appear in stage_output JSON!
        assert!(!resp_json.contains(&out_dek_b64));
        assert!(!resp_json.contains(&out_dek_hex));
        let resp_val: Value = serde_json::from_str(&resp_json).unwrap();
        assert_eq!(resp_val["encryption_mode"], ENCRYPTION_MODE_ENCRYPTED);
        assert_eq!(resp_val["origin_lineage_id"], out_lineage.to_hex());
        assert_eq!(resp_val["key_epoch"], 1);
        assert_eq!(resp_val["key_custody"]["dek_commit_b64"], commit_b64);
        assert_eq!(resp_val["key_custody"]["wrap_count"], 1);
        assert_eq!(
            resp_val["key_custody"]["recipient_kids"],
            json!([recipient_kid])
        );
        assert_eq!(resp_val["key_custody"]["granter_kids"], json!([granter_kid]));
        assert_eq!(
            resp_val["key_custody"]["custody_ref"],
            "vault://org/job-out/epoch-1"
        );
        assert_eq!(
            resp_val["key_custody"]["initial_epoch_sha384"]
                .as_str()
                .map(str::len),
            Some(96)
        );
        assert_eq!(
            resp_val["key_custody"]["initial_epoch"]["origin_lineage_id"],
            out_lineage.to_hex()
        );

        let out_head = ready(out_store.read_head(&out_vol)).unwrap();
        let out_enc = out_head
            .encryption
            .as_ref()
            .expect("production /output must carry explicit VolumeEncryptionMeta");
        assert_eq!(
            out_enc.mode,
            abi::remote_volume::VolumeEncryptionMode::Encrypted
        );
        assert_eq!(out_enc.origin_lineage_id, out_lineage);
        assert_eq!(out_enc.key_epoch, cowtree::KEY_EPOCH_INITIAL);
        assert!(cowtree::is_encrypted_envelope(
            &ready(out_store.get_node(&out_head.root)).unwrap()
        ));
        // Close / zeroize sandbox output keys and confirm ciphertext remains reopenable via custody!
        out_fs.lock_and_purge_plaintext_caches();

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

        // (c) Encrypted `/input` without key context MUST fail closed with EACCES in BOTH
        //     production AND unsigned dev modes!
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
                client.clone(),
                "oci:org/job-out:attempt-1",
                Some(&out_trust),
                false,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/job-out:attempt-1",
                None,
                true,
                None,
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // Providing `input_crypto` (including `sealed_keyring_b64`) or `input_cryptos` (for
        // `extra_inputs`) decrypts and reads back the staged output artifact cleanly!
        let mut inp_cfg = sample_boot_cfg(None, false);
        inp_cfg.input_ref = Some("oci:org/job-out:attempt-1".into());
        inp_cfg.input_crypto = Some(SandboxInputCryptoConfig {
            keys: vec![],
            origin_lineage_id: Some(out_lineage.to_hex()),
            key_epoch: Some(1),
            dek_b64: Some(out_dek_b64.clone()),
            sealed_keyring_b64: Some(encode_b64url_canonical(&sealed_out_kr)),
        });
        inp_cfg.input_cryptos.insert(
            "shard0".into(),
            SandboxInputCryptoConfig {
                keys: vec![SandboxKeyEntryConfig {
                    origin_lineage_id: out_lineage.to_hex(),
                    key_epoch: 1,
                    dek_b64: out_dek_b64,
                }],
                origin_lineage_id: None,
                key_epoch: None,
                dek_b64: None,
                sealed_keyring_b64: None,
            },
        );
        let primary_ctx =
            resolve_sandbox_input_crypto(&inp_cfg, None, "oci:org/job-out:attempt-1")
                .unwrap()
                .expect("primary input_crypto resolved");
        let extra_ctx =
            resolve_sandbox_input_crypto(&inp_cfg, Some("shard0"), "oci:org/job-out:attempt-1")
                .unwrap()
                .expect("extra input_cryptos resolved");
        for ctx in [primary_ctx, extra_ctx] {
            let enc_in = ready(mount_oci_ro_input(
                client.clone(),
                "oci:org/job-out:attempt-1",
                Some(&out_trust),
                false,
                Some(ctx),
            ))
            .expect("encrypted OCI input with valid crypto context must mount");
            let rent = ready(enc_in.fs.lookup(&cred, &enc_in.fs.root(), "result.bin")).unwrap();
            let rfh = ready(enc_in.fs.open(&cred, &rent.handle, &ropts)).unwrap();
            let mut rbuf = vec![0u8; 64];
            let rn = ready(enc_in.fs.read_at(&rfh, &mut rbuf, 0)).unwrap();
            assert_eq!(&rbuf[..rn], b"confidential-job-result");
        }

        // (d) Explicit `allow_public_output = true` and `allow_unsigned_dev = true` continue to
        //     format and stage explicit `public_unencrypted` `/output` cleanly!
        let mut pub_opt_cfg = sample_boot_cfg(None, false);
        pub_opt_cfg.allow_public_output = true;
        let (pub_flag, pub_key) = resolve_sandbox_output_custody(&pub_opt_cfg, false).unwrap();
        assert!(pub_flag && pub_key.is_none());
        let dev_cfg = sample_boot_cfg(None, true);
        let (dev_pub_flag, dev_pub_key) = resolve_sandbox_output_custody(&dev_cfg, true).unwrap();
        assert!(dev_pub_flag && dev_pub_key.is_none());

        let pub_out_store = Rc::new(SandboxCowStore::default());
        let pub_out_vol = VolumeId("pub-output".into());
        let (pub_out_fs, pub_out_custody) = ready(format_and_open_sandbox_output(
            &pub_out_store,
            pub_out_vol.clone(),
            ts,
            true,
            None,
        ))
        .unwrap();
        assert!(pub_out_custody.is_none());
        let (_, pfh) =
            ready(pub_out_fs.create(&cred, &pub_out_fs.root(), "public.txt", 0o644, &wopts))
                .unwrap();
        ready(pub_out_fs.write_at(&pfh, b"open-dataset", vfs::WriteAt::Offset(0))).unwrap();
        ready(pub_out_fs.release(&pfh)).unwrap();
        let pub_pushed = ready(stage_sandbox_output(
            &pub_out_store,
            &pub_out_fs,
            &pub_out_vol,
            &client,
            "org/pub-out",
            "attempt-pub",
            "wl-pub/1",
            true,
            None,
        ))
        .expect("explicit public_unencrypted /output staging must succeed");
        let pub_resp: Value = serde_json::from_str(
            &format_stage_output_response_json(&pub_pushed, "attempt-pub", true, None).unwrap(),
        )
        .unwrap();
        assert_eq!(pub_resp["encryption_mode"], ENCRYPTION_MODE_PUBLIC_UNENCRYPTED);
        assert!(pub_resp.get("key_custody").is_none());
    }
}
