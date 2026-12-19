//! Unified `os_vfs::Vfs` runtime engine inside `crates/client-kernel` (#51, #52, #53).
//!
//! Owns `system_mnt_ns`, per-login-session derived `MountNamespace`s, user mounts (`opfs`,
//! `hostfs`, `snapshot`, `helperfs`, `sharefs`, and private `image` extensions), per-process
//! `MountNamespace`/`FsContext`/`FdTable` state, service `MountNamespaceGrant` instantiation,
//! all L2 mount/namespace/`chroot`/`cwd` syscalls, `*at` & `kfd_*` operations, `proc_sys`,
//! `vfs_sys`, and `proc_resolve_exec`.

use crate::cloudfs::{AuthorityPageFd, CloudMountDriver, installed, promised};
use crate::mounts::errno_code;

use crate::INIT;
use abi::{Errno, FdRef};
use futures_util::lock::Mutex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha384};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use vfs::devfs::{DevPtsFs, DeviceBackend};
use vfs::dmcrypt::DmCryptRegistry;
use vfs::imagefs::{BlobStore, BuildAssetSizes};
use vfs::loopdev::LoopRegistry;
use vfs::memfs::MemFs;
use vfs::vblk::VblkRegistry;
use vfs::{
    BoxFuture, Cred, FileRef, FsId, Handle, MountBacking, MountFlags, MountId, MountNamespace,
    NodeId, ProviderState, StartAnchor, Vfs, format_mountinfo,
};
use wasm_bindgen::prelude::*;

mod atomic_writes;
mod batch_dispatch;
mod boot_init;
mod fd_alloc;
mod fd_ops;
mod grants;
mod ioctl_ops;
mod mounts;
mod ns_guards;
mod procfs;
mod user_mounts;

#[cfg(test)]
mod tests;

use self::batch_dispatch::unescape_mountinfo;
use self::ns_guards::{AccountFileStamp, SeatDevFs};
pub(crate) use ns_guards::PendingSessionNsGuard;
pub(crate) use procfs::{BrowserProcFs, BrowserProcProvider};

const MAX_USER_MOUNTS: usize = 16;
const LOCAL_WATCH_WD_BASE: u32 = 0x4000_0000;
/// H3 / R4-1: Page-local virtual descriptors for delegated CloudFS uploads
/// (`0x1000_0000..SERVER_DEV_FD_BASE`). Keeps raw primary-DO descriptors (`0..0x1000_0000`)
/// disjoint from secondary-DO and multi-claim uploads while staying `< CLIENT_PAGE_FD_BASE`.
const DELEGATED_UPLOAD_FD_BASE: u32 = 0x1000_0000;
const SERVER_DEV_FD_BASE: u32 = 0x2000_0000;
const GUEST_DEV_FD_BASE: u32 = 0x3000_0000;
const CLIENT_PAGE_FD_BASE: u32 = 0x4000_0000;
const CLIENT_PAGE_FD_LIMIT: u32 = 0x7000_0000;

fn is_delegated_upload_fd(fd: u32) -> bool {
    (DELEGATED_UPLOAD_FD_BASE..SERVER_DEV_FD_BASE).contains(&fd)
}

/// Bind a delegated upload's `fd_epoch` to its `(sysroot_id, claim_generation, remote_fd_epoch)`
/// authority tuple so an epoch from one DO/claim can never close a descriptor on another.
fn scoped_delegated_fd_epoch(remote: &AuthorityPageFd) -> String {
    let mut h = Sha384::new();
    h.update(b"os.delegated-fd-epoch.v1\0");
    match &remote.sysroot {
        Some((sr_id, claim_gen)) => {
            h.update(b"sysroot\0");
            h.update(sr_id.as_bytes());
            h.update(b"\0");
            h.update(claim_gen.to_le_bytes());
        }
        None => {
            h.update(b"primary\0");
        }
    }
    h.update(b"\0");
    h.update(remote.fd_epoch.as_bytes());
    image::hex(&h.finalize())
}

/// H12: Never let CloudFS delegation bypass verified `O_TRUNC` semantics.
/// - `O_RDONLY | O_TRUNC` returns a plain reader server-side without truncating or verifying.
/// - Digest-only (`size: None`, `sha256: Some(_)`) mutating opens enter growing mode server-side.
fn should_bypass_cloud_delegation(flags: u32, size: Option<u64>, sha256: Option<&str>) -> bool {
    let is_path_open = (flags & abi::O_PATH) != 0;
    if is_path_open {
        return false;
    }
    let truncates = (flags & abi::O_TRUNC) != 0;
    let creates = (flags & abi::O_CREAT) != 0;
    let writes_access = (flags & abi::O_ACCMODE) != abi::O_RDONLY;
    let mutates_open = writes_access || truncates;
    (truncates && !writes_access)
        || (creates && !writes_access && (size.is_some() || sha256.is_some()))
        || (mutates_open && sha256.is_some() && size.is_none())
}
pub(crate) const SCOPED_PAGE_PID_BASE: u32 = 0x7fff_0000;
const READ_STREAM_MAX: usize = 64;
const PRIVATE_EXT_MAX_BYTES: u64 = 128 * 1024 * 1024;
#[allow(dead_code)]
const WASM_HEADER_STUB: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

fn is_nextroot_bridge_path(canonical_target: &str) -> bool {
    canonical_target == abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH
        || canonical_target.starts_with("/run/nextroot/")
}

struct NextrootMirrorEntry {
    backing: Rc<MountBacking>,
    root: Handle,
    root_in_fs: String,
    source: String,
    flags: MountFlags,
    locked_flags: u64,
    owner_uid: Option<u32>,
    allow_other: bool,
    target_path: String,
}

fn mirror_entry_from_mount(
    entry: &vfs::mount::MountEntry,
    target_path: String,
) -> NextrootMirrorEntry {
    NextrootMirrorEntry {
        backing: Rc::clone(&entry.slot.backing),
        root: entry.root.clone(),
        root_in_fs: entry.root_in_fs.clone(),
        source: entry.source.clone(),
        flags: entry.slot.flags(),
        locked_flags: entry.slot.locked_flags(),
        owner_uid: entry.slot.owner_uid,
        allow_other: entry.slot.allow_other(),
        target_path,
    }
}

async fn extract_nextroot_mirrors(
    src_ns: &Rc<RefCell<MountNamespace>>,
    mount_ids: &[MountId],
    root_target: &str,
) -> vfs::Result<Vec<NextrootMirrorEntry>> {
    if mount_ids.is_empty() {
        return Err(Errno::ENOENT);
    }
    if mount_ids.len() == 1 {
        let ns_ref = src_ns.borrow();
        let entry = ns_ref.entry(mount_ids[0]).ok_or(Errno::ENOENT)?;
        return Ok(vec![mirror_entry_from_mount(
            entry,
            root_target.to_string(),
        )]);
    }
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let root_anchor = src_ns.borrow().root_anchor();
    let mi = format_mountinfo(&root_cred, src_ns, &root_anchor, true).await;
    let mut id_to_path: HashMap<MountId, String> = HashMap::new();
    for line in mi.lines() {
        let mut cols = line.split_whitespace();
        let Some(raw_id) = cols.next() else {
            continue;
        };
        let Ok(id_num) = raw_id.parse::<u64>() else {
            continue;
        };
        if let Some(raw_target) = cols.nth(3) {
            id_to_path.insert(MountId(id_num), unescape_mountinfo(raw_target));
        }
    }
    let ns_ref = src_ns.borrow();
    let mut mirrors = Vec::with_capacity(mount_ids.len());
    for (idx, &mid) in mount_ids.iter().enumerate() {
        let entry = ns_ref.entry(mid).ok_or(Errno::ENOENT)?;
        let path = if idx == 0 {
            root_target.to_string()
        } else {
            id_to_path.get(&mid).cloned().ok_or(Errno::ENOENT)?
        };
        mirrors.push(mirror_entry_from_mount(entry, path));
    }
    Ok(mirrors)
}

pub(crate) fn vfs_js_err(errno: Errno, detail: impl Into<String>) -> JsValue {
    let detail_str = detail.into();
    let msg = if detail_str.is_empty() {
        errno.text().to_string()
    } else {
        detail_str.clone()
    };
    let code = errno_code(errno);
    let err = js_sys::Error::new(&msg);
    let _ = js_sys::Reflect::set(&err, &"errno".into(), &JsValue::from_str(&code));
    let _ = js_sys::Reflect::set(&err, &"code".into(), &JsValue::from_str(&code));
    let _ = js_sys::Reflect::set(&err, &"detail".into(), &JsValue::from_str(&msg));
    let _ = js_sys::Reflect::set(
        &err,
        &"errnoNum".into(),
        &JsValue::from_f64(wasi_errno_num(errno) as f64),
    );
    err.into()
}

pub(crate) fn map_errno(errno: Errno) -> JsValue {
    let detail = crate::cloudfs::take_last_page_error_detail(errno).unwrap_or_default();
    vfs_js_err(errno, detail)
}

pub(crate) fn wasi_errno_num(errno: Errno) -> i32 {
    match errno {
        Errno::E2BIG => 1,
        Errno::EACCES => 2,
        Errno::EADDRINUSE => 3,
        Errno::EADDRNOTAVAIL => 4,
        Errno::EAFNOSUPPORT => 5,
        Errno::EAGAIN => 6,
        Errno::EBADF => 8,
        Errno::EBUSY => 10,
        Errno::ECANCELED => 11,
        Errno::ECHILD => 12,
        Errno::ECONNABORTED => 13,
        Errno::ECONNREFUSED => 14,
        Errno::ECONNRESET => 15,
        Errno::EDEADLK => 16,
        Errno::EDQUOT => 19,
        Errno::EEXIST => 20,
        Errno::EFBIG => 22,
        Errno::EINTR => 27,
        Errno::EINVAL => 28,
        Errno::EIO => 29,
        Errno::EISCONN => 30,
        Errno::EISDIR => 31,
        Errno::ELOOP => 32,
        Errno::EMFILE => 33,
        Errno::EMLINK => 34,
        Errno::EMSGSIZE => 35,
        Errno::ENAMETOOLONG => 37,
        Errno::ENOBUFS => 42,
        Errno::ENODEV => 43,
        Errno::ENOENT => 44,
        Errno::ENOEXEC => 45,
        Errno::ENOLCK => 46,
        Errno::ENOSPC => 51,
        Errno::ENOSYS => 52,
        Errno::ENOTCONN => 53,
        Errno::ENOTDIR => 54,
        Errno::ENOTEMPTY => 55,
        Errno::ENOTSOCK => 57,
        Errno::EOPNOTSUPP => 58,
        Errno::ENOTTY => 59,
        Errno::ENXIO => 60,
        Errno::ENODATA => 61,
        Errno::ENOTBLK => 218,
        Errno::EPERM => 63,
        Errno::EPIPE => 64,
        Errno::EPROTONOSUPPORT => 66,
        Errno::EPROTOTYPE => 67,
        Errno::ERANGE => 68,
        Errno::EROFS => 69,
        Errno::ESPIPE => 70,
        Errno::ESRCH => 71,
        Errno::ESTALE => 72,
        Errno::ETIMEDOUT => 73,
        Errno::ETXTBSY => 74,
        Errno::EXDEV => 75,
        Errno::ETOOMANYREFS => 109,
    }
}

pub(crate) fn json_to_js(val: &Value) -> Result<JsValue, JsValue> {
    let text = serde_json::to_string(val).map_err(|e| vfs_js_err(Errno::EIO, e.to_string()))?;
    js_sys::JSON::parse(&text).map_err(|_| vfs_js_err(Errno::EIO, "JSON parse failed"))
}

fn js_now_timespec() -> (u64, u32) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let ts = crate::cowfs_bridge::now_timespec();
        (ts.sec, ts.nsec)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if !ms.is_finite() || ms <= 0.0 {
            return (0, 0);
        }
        let whole_ms = ms.trunc() as u64;
        let sub_ns = ((ms.fract() * 1_000_000.0).round() as u64).min(999_999);
        let total_ns = whole_ms.saturating_mul(1_000_000).saturating_add(sub_ns);
        (total_ns / 1_000_000_000, (total_ns % 1_000_000_000) as u32)
    }
}

fn parse_anchor(anchor_kfd: i32) -> vfs::Result<StartAnchor> {
    if anchor_kfd == -100 {
        return Ok(StartAnchor::AtFdCwd);
    }
    StartAnchor::from_kfd(anchor_kfd)
}

fn parse_fd_ref(fd_ref: FdRef, refs: &[Option<u32>]) -> vfs::Result<u32> {
    match fd_ref {
        FdRef::Fd(fd) => Ok(fd),
        FdRef::Ref { call } => refs.get(call).copied().flatten().ok_or(Errno::EBADF),
    }
}

fn parse_mount_flags_js(val: &JsValue) -> Result<u64, JsValue> {
    if val.is_undefined() || val.is_null() {
        return Ok(0);
    }
    if let Some(n) = val.as_f64() {
        if !n.is_finite() || n < 0.0 || n.fract() != 0.0 {
            return Err(vfs_js_err(Errno::EINVAL, "invalid mount flags"));
        }
        return Ok(n as u64);
    }
    if val.is_bigint() {
        let s = js_sys::BigInt::from(val.clone())
            .to_string(10)
            .map_err(|_| vfs_js_err(Errno::EINVAL, "invalid mount flags"))?
            .as_string()
            .ok_or_else(|| vfs_js_err(Errno::EINVAL, "invalid mount flags"))?;
        return s
            .parse::<u64>()
            .map_err(|_| vfs_js_err(Errno::EINVAL, "mount flags out of u64 range"));
    }
    if let Some(s) = val.as_string() {
        return s
            .parse::<u64>()
            .map_err(|_| vfs_js_err(Errno::EINVAL, "invalid mount flags string"));
    }
    Err(vfs_js_err(Errno::EINVAL, "invalid mount flags"))
}

fn emit_mounts_changed(session_id: &str, generation: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (session_id, generation);
    }
    #[cfg(target_arch = "wasm32")]
    if let Ok((global, cb)) = installed("onKernelMountsChanged") {
        let payload = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &payload,
            &"sessionId".into(),
            &JsValue::from_str(session_id),
        );
        let _ = js_sys::Reflect::set(
            &payload,
            &"generation".into(),
            &JsValue::from_f64(generation as f64),
        );
        let _ = cb.call1(&global, &payload);
    }
}

#[derive(Clone, Default)]
pub(crate) struct JsDeviceBackend;

impl DeviceBackend for JsDeviceBackend {
    fn fill_random(&self, buf: &mut [u8]) -> vfs::Result<()> {
        crate::fill_csprng_bytes(buf)
    }
}

/// Blob store fetching `/usr/bin/*.wasm` or `/boot/blobs/<sha>` via `self.imageBlobRead`,
/// falling back to a valid 8-byte Wasm header stub in headless unit tests.
#[allow(dead_code)]
#[derive(Clone, Default)]
pub(crate) struct JsAssetBlobStore {
    cache: Rc<RefCell<HashMap<String, Vec<u8>>>>,
}

impl BlobStore for JsAssetBlobStore {
    fn read_at<'a>(
        &'a self,
        blob_id: &'a str,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            if let Some(bytes) = self.cache.borrow().get(blob_id) {
                if offset >= bytes.len() as u64 {
                    return Ok(0);
                }
                let start = offset as usize;
                let n = (bytes.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&bytes[start..start + n]);
                return Ok(n);
            }
            if let Ok((global, reader)) = installed("imageBlobRead") {
                let answer = reader
                    .call3(
                        &global,
                        &JsValue::from_str(blob_id),
                        &JsValue::from_f64(offset as f64),
                        &JsValue::from_f64(buf.len() as f64),
                    )
                    .map_err(|_| Errno::EIO)?;
                let val = promised(answer).await?;
                let data = js_sys::Uint8Array::new(&val).to_vec();
                if offset == 0 && data.len() < buf.len() {
                    self.cache
                        .borrow_mut()
                        .insert(blob_id.to_string(), data.clone());
                }
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                return Ok(n);
            }
            // Headless unit test fallback: serve 8-byte valid Wasm magic header.
            if offset >= WASM_HEADER_STUB.len() as u64 {
                return Ok(0);
            }
            let start = offset as usize;
            let n = (WASM_HEADER_STUB.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&WASM_HEADER_STUB[start..start + n]);
            Ok(n)
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BootVfsOptions {
    #[serde(default, alias = "build_asset_sizes")]
    pub(crate) build_asset_sizes: Option<BuildAssetSizes>,
    #[serde(default)]
    pub(crate) gui_asset_sizes: BTreeMap<String, u64>,
    #[serde(default, alias = "system_composition")]
    pub(crate) system_composition: Option<String>,
    #[serde(default, alias = "base_image")]
    pub(crate) base_image: Option<String>,
    #[serde(default, alias = "extension_images")]
    pub(crate) extension_images: Vec<String>,
    #[serde(default, alias = "root_template")]
    pub(crate) root_template: Option<String>,
    /// Optional Stage 1 `Kind::Initramfs` manifest JSON for booting via real `/init` -> `switch_root` (`WEB-R3-P1-02`).
    #[serde(default)]
    pub(crate) initramfs: Option<String>,
    #[serde(default, alias = "execute_stage1_init")]
    pub(crate) execute_stage1_init: bool,
    #[serde(default, alias = "bind_mounts")]
    pub(crate) bind_mounts: Vec<ServiceBindSpec>,
    #[serde(default, alias = "boot_entry")]
    pub(crate) boot_entry: Option<String>,
    #[serde(default, alias = "cmdline_override")]
    pub(crate) cmdline_override: Option<String>,
    /// Direct BLS entry payload (e.g., an online Cloud Boot Preset not yet saved in local ESP).
    #[serde(default, alias = "boot_entry_override")]
    pub(crate) boot_entry_override: Option<abi::boot::BlsEntry>,
    /// Optional explicit Cloud volume ID / tenant hint for `cowfs:sr:...` / `oci:sr:...` boots.
    #[serde(default, alias = "cloud_volume_id")]
    pub(crate) cloud_volume_id: Option<String>,
    #[serde(default, alias = "cloud_tenant")]
    pub(crate) cloud_tenant: Option<String>,
    /// Optional Cloud `/boot` ESP source coordinates & pinned root (`#134` Phase 3).
    #[serde(default, alias = "cloud_esp_tenant")]
    pub(crate) cloud_esp_tenant: Option<String>,
    #[serde(default, alias = "cloud_esp_volume_id")]
    pub(crate) cloud_esp_volume_id: Option<String>,
    #[serde(default, alias = "cloud_esp_expected_public_root")]
    pub(crate) cloud_esp_expected_public_root: Option<String>,
    /// Optional OCI image/catalog hint for `oci:sr:...` boots (`#134` Phase 3).
    #[serde(default, alias = "cloud_image_ref")]
    pub(crate) cloud_image_ref: Option<String>,
    #[serde(default, alias = "cloud_catalog_id")]
    pub(crate) cloud_catalog_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceBindSpec {
    pub(crate) source: String,
    pub(crate) target: String,
    #[serde(default, alias = "read_only")]
    pub(crate) read_only: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ServiceGrantSpec {
    #[serde(default)]
    export_impersonate: bool,
    #[serde(default, alias = "mount_namespace")]
    mount_namespace: String,
    #[serde(default, alias = "bind_mounts")]
    bind_mounts: Vec<ServiceBindSpec>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default, alias = "cloud_scope")]
    cloud_scope: Option<abi::auth_v2::RemoteScope>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcSpawnInitOpts {
    pid: u32,
    #[serde(default = "default_ppid")]
    ppid: u32,
    #[serde(default)]
    parent_pid: Option<u32>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(default)]
    groups: Vec<u32>,
    #[serde(default = "default_umask")]
    umask: u16,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    clone_flags: u32,
    #[serde(default)]
    token: Option<String>,
    #[serde(default = "default_true")]
    cloud_access: bool,
    #[serde(default)]
    service_grant: Option<ServiceGrantSpec>,
}

pub(crate) fn drain_releases(vfs: &Vfs) {
    for release in vfs.releases().take_pending() {
        wasm_bindgen_futures::spawn_local(async move {
            let _ = release.await;
        });
    }
}

fn default_ppid() -> u32 {
    INIT
}
fn default_umask() -> u16 {
    0o022
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountUserSpec {
    #[serde(default)]
    flags: u64,
    kind: String,
    name: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    writable: bool,
    #[serde(default)]
    execute: Option<bool>,
    #[serde(default)]
    cloud: bool,
    #[serde(default)]
    allow_other: bool,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    manifests: Vec<String>,
}

struct UploadDigest {
    expected: String,
    // None after a non-sequential change. Only the verifier may read the underlying bytes.
    sequential: Mutex<Option<(u64, Sha384)>>,
    fresh_contents: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct StagedCommit {
    pub(crate) parent: Handle,
    pub(crate) tmp_name: String,
    pub(crate) target_name: String,
    pub(crate) tmp_node: vfs::NodeId,
    /// `Some(ino)` for atomic overwrite of an existing target; `None` for exclusive staged create.
    pub(crate) target_node: Option<vfs::NodeId>,
    pub(crate) target_mode: u16,
    /// Exact inherited `system.posix_acl_access` JSON bytes when a staged create occurs in a
    /// directory with an extended `system.posix_acl_default` (R6 H2).
    pub(crate) target_acl: Option<Vec<u8>>,
}

#[derive(Clone)]
struct PageOpenFd {
    file: FileRef,
    path: String,
    creation: Option<(Handle, String)>,
    commit_rename: Option<StagedCommit>,
    rollback_bytes: Option<Vec<u8>>,
    cloexec: bool,
    append: bool,
    created: bool,
    chunk_size: u64,
    expected_size: Option<u64>,
    digest: Option<Rc<UploadDigest>>,
}

#[derive(Clone)]
pub(crate) struct SharedUserMount {
    pub(crate) target: String,
    pub(crate) backing: Rc<MountBacking>,
    pub(crate) subroot: Option<(vfs::Handle, String)>,
    pub(crate) source_str: String,
    pub(crate) mflags: MountFlags,
    pub(crate) locked: u64,
    pub(crate) owner_uid: u32,
}

pub(crate) struct AttachedUserMount {
    pub(crate) created_dir: Option<vfs::NodeId>,
    pub(crate) mount_id: MountId,
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) cloud: bool,
    pub(crate) provider: Rc<ProviderState>,
}

pub(crate) struct SessionVfs {
    pub(crate) page_proxy: Option<u32>,
    pub(crate) gui_session_helper: Option<u32>,
    epoch: Rc<()>,
    pub(crate) session_id: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) groups: BTreeSet<u32>,
    pub(crate) mnt_ns: Rc<RefCell<MountNamespace>>,
    pub(crate) baseline_mounts: BTreeSet<MountId>,
    pub(crate) generation: u64,
    pub(crate) user_mounts: BTreeMap<String, AttachedUserMount>,
    pending_mounts: HashSet<String>,
    page_fds: HashMap<u32, PageOpenFd>,
    delegated_uploads: HashMap<u32, (AuthorityPageFd, vfs::mount::WritableMountPin)>,
    next_delegated_fd: u32,
    next_page_fd: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct ServerFdTarget {
    pub(crate) effective_sfd: u32,
    pub(crate) sysroot: Option<(String, u64)>,
    pub(crate) dev_path: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ServerFdEntry {
    pub(crate) sfd: Rc<u32>,
    pub(crate) target: Rc<RefCell<ServerFdTarget>>,
    pub(crate) closing: bool,
    pub(crate) cloexec: bool,
    /// When transferred over `SCM_RIGHTS` (`U-10`), pins this single fd to the sender's
    /// originating `(owner_pid, token)` without granting the receiver broader cloud scope.
    pub(crate) attenuated_token: Option<(u32, String)>,
}

const LOCAL_VERSIONED_ROLLBACK_MAX: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct LocalVersionedFd {
    pub(crate) path: String,
    pub(crate) creation: Option<(Handle, String)>,
    pub(crate) commit_rename: Option<StagedCommit>,
    pub(crate) expected_version: Option<(Handle, String)>,
    pub(crate) created: bool,
    pub(crate) mutates: bool,
    pub(crate) expected_size: Option<u64>,
    pub(crate) expected_sha256: Option<String>,
    pub(crate) rollback_bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
pub(crate) struct GuestDeviceFd {
    pub(crate) path: String,
    pub(crate) cached_read: Option<Vec<u8>>,
    pub(crate) server_fd: Option<u32>,
}

pub(crate) struct ProcessVfsMeta {
    pub(crate) supervisor: bool,
    // A manager-spawned child may consume its grant on its next verified exec only.
    pub(crate) pending_unit: Option<bool>,
    pub(crate) unit_image: Option<&'static str>,
    pub(crate) verified_builtin_app: Option<&'static str>,
    pub(crate) verified_mounts_image: bool,
    pub(crate) verified_settings_image: bool,
    pub(crate) verified_preview_image: bool,
    pub(crate) verified_present_image: bool,
    pub(crate) login_session: Option<String>,
    pub(crate) login_generation: Option<u64>,
    pub(crate) gui_reads: HashMap<u32, crate::gui_bridge::PendingBundleRead>,
    pub(crate) gui_pick_fd: Option<(u32, u64, u64)>,
    pub(crate) session_id: Option<String>,
    pub(crate) cloud_access: bool,
    pub(crate) cred: Cred,
    pub(crate) server_fds: HashMap<u32, ServerFdEntry>,
    pub(crate) next_server_fd: u32,
    /// Guest (cloud-signed-out) remote device descriptors (`/dev/snd/*`).
    pub(crate) guest_dev_fds: HashMap<u32, GuestDeviceFd>,
    pub(crate) next_guest_dev_fd: u32,
    /// Single-fd `CloudFs` open refs received via `SCM_RIGHTS` (`kfd -> (origin_pid, origin_token)`).
    pub(crate) attenuated_kfds: HashMap<u32, (u32, Option<String>)>,
    /// Local WASI descriptors opened with conditional `version` / `size` tracking (`#64` L6c-1).
    pub(crate) versioned_kfds: HashMap<u32, LocalVersionedFd>,
    /// Optional monotonic `/dev` allowlist from `ServiceGrant.devices` (`None` = unrestricted).
    pub(crate) allowed_devices: Option<BTreeSet<String>>,
}

struct CachedExecTicket {
    session_id: Option<String>,
    bytes: Option<Vec<u8>>,
    mount_id: MountId,
    provider: Rc<ProviderState>,
}

struct ReadStreamEntry {
    session_id: String,
    file: FileRef,
    offset: u64,
    remaining: u64,
}

#[derive(Default)]
pub(crate) struct LockCancel {
    cancelled: Cell<bool>,
    waker: RefCell<Option<std::task::Waker>>,
}

pub(crate) struct CowfsMountTrack {
    pub(crate) volume_id: String,
    pub(crate) vd_tag: Option<String>,
    pub(crate) fs:
        Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    pub(crate) mount_count: usize,
    pub(crate) _dirty_guard: Option<crate::cowfs_bridge::DirtyFlushGuard>,
}

#[derive(Default)]
pub(crate) struct CowfsMountContext {
    pub(crate) dm_root: Option<Rc<crate::linux_boot::DmBootRoot>>,
    pub(crate) store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    pub(crate) active_volumes: HashMap<
        String,
        Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    >,
    /// Keyed by `Rc::as_ptr(&fs) as usize` so every distinct `CowFs` instance (RW or multiple RO
    /// mounts) is ref-counted independently across primary and `-o subvol=` views.
    pub(crate) mounted_secondary: HashMap<usize, CowfsMountTrack>,
    /// Secondary `CowFs` instances whose last mount dropped and are awaiting `close_clean()`.
    pub(crate) pending_close:
        Vec<Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>>,
    pub(crate) remote_mounts: HashMap<usize, crate::remote_volume_bridge::TrackedMount>,
    #[cfg(test)]
    pub(crate) test_mem_stores: Option<(
        Rc<cowtree::memory::MemoryHeadStore>,
        Rc<cowtree::memory::MemoryPackStore>,
    )>,
}

pub(crate) struct VfsRuntime {
    pub(crate) vfs: Vfs,
    pub(crate) cloud_mount: Rc<CloudMountDriver>,
    pub(crate) extra_cloud_mounts: HashMap<String, Rc<CloudMountDriver>>,
    /// H11: Serialize staged verified `O_TRUNC` verification + rename per `(fs_id, parent_node)`.
    pub(crate) staged_publish_locks: HashMap<(FsId, NodeId), Rc<Mutex<()>>>,
    pub(crate) root_cowfs: Option<
        Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    >,
    pub(crate) root_dirty_guard: Option<crate::cowfs_bridge::DirtyFlushGuard>,
    /// Auto-discovered DPS role volumes (`/var`, `/home`, `/usr`) kept alive for clean sync/close.
    pub(crate) dps_cowfs:
        Vec<Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>>,
    pub(crate) dps_dirty_guards: Vec<crate::cowfs_bridge::DirtyFlushGuard>,
    pub(crate) ext_state: Rc<RefCell<crate::ext_bridge::ExtManagerState>>,
    pub(crate) homed_state: Rc<RefCell<crate::homed_bridge::HomedManagerState>>,
    pub(crate) esp_cowfs: Option<
        Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    >,
    pub(crate) esp_mount_read_only: bool,
    pub(crate) esp_dirty_guard: Option<crate::cowfs_bridge::DirtyFlushGuard>,
    pub(crate) active_boot_entry: Option<abi::boot::ActiveBootEntry>,
    pub(crate) boot_policy: crate::linux_boot::BootPolicyCell,
    pub(crate) boot_ctl: crate::boot_ctl::BootCtlState,
    pub(crate) tpm_ctl: crate::tpm_ctl::BrowserTpmCtl,
    pub(crate) stage1_failure: Option<abi::boot::Stage1Failure>,
    pub(crate) stage1_failure_errno: Option<String>,
    pub(crate) mounted_root: Option<crate::boot_stage::MountedRootInfo>,
    pub(crate) boot_profile: crate::boot_stage::BootProfile,
    pub(crate) boot_stage: crate::boot_stage::BootStage,
    pub(crate) recovery: Option<crate::boot_stage::RecoveryState>,
    pub(crate) banners: Vec<String>,
    pub(crate) last_shutdown: Option<Value>,
    pub(crate) dev_fs: Rc<SeatDevFs>,
    pub(crate) dev_pts: Rc<DevPtsFs<JsDeviceBackend>>,
    pub(crate) vblk: Rc<VblkRegistry>,
    pub(crate) loop_reg: Rc<LoopRegistry>,
    pub(crate) dm_reg: Arc<DmCryptRegistry>,
    pub(crate) cowfs_ctx: Rc<RefCell<CowfsMountContext>>,
    pub(crate) stage1_fs_weak: std::rc::Weak<MemFs>,
    pub(crate) stage1_reclaimed_entries: usize,
    pub(crate) fsck_report: Option<cowfs::FsckReport>,
    pub(crate) console_pid: Option<u32>,
    pub(crate) console_pty: Option<u32>,
    pub(crate) console_user: Option<String>,
    pub(crate) console_home: Option<String>,
    pub(crate) console_shell: Option<String>,
    pub(crate) usr_fs_id: FsId,
    pub(crate) usr_blob_paths: Rc<HashMap<u64, String>>,
    /// Verified SHA-256 digests of trusted supervisor binaries (`/usr/bin/init`, `/usr/bin/supervise`)
    /// from the active verified Release v2 `Kind::Base` system image (used when `/usr` executes via
    /// local verified OPFS bytes instead of HTTP build-asset URLs).
    pub(crate) trusted_service_digests: HashMap<String, String>,
    pub(crate) sessions: HashMap<String, SessionVfs>,
    /// Per-session async mutexes serializing concurrent `session_begin_core` calls for the same
    /// `session_id` so two in-flight begins can never clobber an existing `SessionVfs` (`R3-M17`).
    pub(crate) session_begin_locks: HashMap<String, Rc<Mutex<()>>>,
    /// Unpublished in-flight cloned mount namespaces (`R6-H3`, e.g. `session_begin_core` between
    /// `vfs.clone_namespace(&sys_ns)` and `rt.sessions.insert`, or `proc_apply_service_grant`
    /// during async bind setup), swept by `collect_extra_namespaces()` so failed homed activation
    /// rollback NEVER misses an in-flight cloned namespace!
    pub(crate) pending_session_nss: BTreeMap<u64, Rc<RefCell<MountNamespace>>>,
    pub(crate) next_pending_session_ns_id: u64,
    pub(crate) shared_user_mounts: BTreeMap<String, SharedUserMount>,
    pub(crate) guest_page: Option<SessionVfs>,
    pub(crate) active_session_id: Option<String>,
    pub(crate) proc_meta: HashMap<u32, ProcessVfsMeta>,
    pub(crate) gui_pinned_fds: Rc<RefCell<HashMap<u64, crate::gui_bridge::PinnedGuiFd>>>,
    pub(crate) next_gui_pin_id: u64,
    pub(crate) cloud_exec_by_fs: HashMap<FsId, bool>,
    exec_tickets: HashMap<String, CachedExecTicket>,
    next_exec_ticket: u64,
    read_streams: HashMap<u32, ReadStreamEntry>,
    next_read_stream: u32,
    pub(crate) lock_waits: HashMap<(u32, u32), Rc<LockCancel>>,
    pub(crate) unix_sock: Rc<RefCell<vfs::unix_sock::UnixSocketTable>>,
    pub(crate) io_urings: Rc<RefCell<kernel::io_uring::IoUringTable>>,
    pub(crate) io_uring_fds: Rc<RefCell<HashMap<u64, Rc<vfs::fs::anon_inodes::IoUringFd>>>>,
    pub(crate) io_uring_accepted: Rc<RefCell<HashMap<(u64, u64), Value>>>,
    pub(crate) pending_sock_cleanup: crate::unix_sock_bridge::PendingSockCleanup,
    pub(crate) uid_names: HashMap<u32, String>,
    pub(crate) gid_names: HashMap<u32, String>,
    /// Bounded negative lookup caches for UIDs/GIDs absent from `/etc/passwd`, `/etc/group`,
    /// and active `homed` records (`R5`), avoiding repeated `/etc/{passwd,group}` reads & parses
    /// on every `stat`/`dirent` for unmapped owners.
    pub(crate) negative_uid_names: HashSet<u32>,
    negative_uid_order: VecDeque<u32>,
    pub(crate) negative_gid_names: HashSet<u32>,
    negative_gid_order: VecDeque<u32>,
    /// Last observed `(homed mount_gen, active homed registry fingerprint)` when account caches
    /// were populated/validated (`R5`).
    account_cache_homed_fp: (u64, u64),
    /// Last observed `(/etc/passwd, /etc/group)` stat stamps when negative caches were populated.
    account_cache_etc_stamps: Option<(AccountFileStamp, AccountFileStamp)>,
    #[cfg(test)]
    pub(crate) account_cache_refresh_count: u64,
    next_tmp_id: u64,
    next_scoped_pid: u32,
}
