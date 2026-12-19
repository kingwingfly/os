//! Unified `os_vfs::Vfs` runtime engine inside `crates/client-kernel` (#51, #52, #53).
//!
//! Owns `system_mnt_ns`, per-login-session derived `MountNamespace`s, user mounts (`opfs`,
//! `hostfs`, `snapshot`, `helperfs`, `sharefs`, and private `image` extensions), per-process
//! `MountNamespace`/`FsContext`/`FdTable` state, service `MountNamespaceGrant` instantiation,
//! all L2 mount/namespace/`chroot`/`cwd` syscalls, `*at` & `kfd_*` operations, `proc_sys`,
//! `vfs_sys`, and `proc_resolve_exec`.

use crate::cloudfs::{
    Actor, AuthorityPageFd, CloudMountDriver, Connector, installed, page_batch_target,
    page_sys_batch_with_session, promised,
};
use crate::local_accounts::seed_local_stage1_memfs;
use crate::mounts::{Grant, errno_code};

use crate::{INIT, Kernel};
use abi::accelerator::{self, Operation, PathAt, Submit};
use abi::contract::{cowfs_ioctl, dm_ioctl, loop_ioctl, mount_flags, umount_flags, unshare_flags};
use abi::{
    Batch, Bytes, Call, Dirent, Errno, FICLONE, FdRef, LocalExecutable, OS_FD_CWD, OS_FD_ROOT,
    Return, Time,
};
use futures_util::lock::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use vfs::cgroupfs::{
    CgroupBridge, CgroupCpuStat, CgroupDirInfo, CgroupFs, CgroupIoDeviceStat, CgroupMemoryEvents,
    CgroupPidsEvents,
};
use vfs::debugfs::new_debugfs;
use vfs::devfs::{DevPtsFs, DevTmpFs, DeviceBackend};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry};
use vfs::guidev::{GuiDeviceBackend, GuiDeviceRegistry};
use vfs::imagefs::{
    BlobStore, BuildAssetSizes, ImageEntry, ImageFs, ImageNodeKind, MemoryBlobStore,
};
use vfs::loopdev::{LoopDeviceBackend, LoopRegistry, parse_loop_device_path, parse_loop_rdev};
use vfs::memfs::MemFs;
use vfs::mqueue::MqueueFs;
use vfs::procfs::{ProcDynamicEntry, ProcFs, ProcProvider};
use vfs::securityfs::new_securityfs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::tundev::{TunDeviceBackend, TunPolicy, TunRegistry};
use vfs::vblk::{
    CowfsMountOptions, VblkDeviceBackend, VblkRegistry, is_cowfs_or_blk_ioctl,
    is_non_block_tree_source,
};
use vfs::{
    BoxFuture, Cred, FILE_MAX, FileRef, FileType, Filesystem, FsId, Handle, Identity, LockFamily,
    LockKind, LockRange, MountBacking, MountFlags, MountId, MountNamespace, NodeId, ProviderHealth,
    ProviderState, RenameFlags, SeekFrom, SetAttr, StartAnchor, Timespec, Vfs, VfsIoHook,
    XattrFlags, check_component, format_mountinfo, now_or_never,
};
use wasm_bindgen::prelude::*;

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
        return Ok(vec![mirror_entry_from_mount(entry, root_target.to_string())]);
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

/// `/proc` provider: numeric PIDs (`1`, `2`, ...), `self`, `mounts`, and `uptime` are served 100%
/// locally inside `os_vfs::ProcFs` via `ProcBridge` hooks with ZERO network RPCs (#54 L3a).
/// Non-numeric remote server accelerator/container job entries (`/proc/<hex-job-id>`) are queried
/// ONLY when remote accelerator devices (`archive` or `media`) are attached on this instance.
#[derive(Clone)]
pub(crate) struct BrowserProcProvider {
    state: Rc<RefCell<crate::State>>,
    cloud_mount: Rc<CloudMountDriver>,
}

impl BrowserProcProvider {
    fn new(state: Rc<RefCell<crate::State>>, cloud_mount: Rc<CloudMountDriver>) -> Self {
        Self { state, cloud_mount }
    }

    fn can_query_remote(&self, cred: &Cred) -> bool {
        let (remote_attached, has_accel) = {
            let st = self.state.borrow();
            (
                st.remote_attached && st.cloud_session.is_some(),
                st.attached_devices.contains_key("archive")
                    || st.attached_devices.contains_key("media"),
            )
        };
        if !remote_attached || !has_accel || !self.cloud_mount.is_cloud_signed_in() {
            return false;
        }
        if cred.token.as_deref().is_some_and(|t| !t.is_empty()) {
            return installed("cloudFsPost").is_ok();
        }
        if let Some(pid) = self
            .cloud_mount
            .active_pid
            .get()
            .filter(|&p| p < SCOPED_PAGE_PID_BASE)
        {
            if self.cloud_mount.is_pid_cloud_denied(pid) {
                return false;
            }
            let cloud_allowed = self
                .state
                .borrow()
                .table
                .proc(pid)
                .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
            return cloud_allowed
                && installed("cloudFsPost").is_ok()
                && installed("serviceAuthPost").is_ok();
        }
        self.cloud_mount.page_cloud_token().is_some() && installed("cloudFsPost").is_ok()
    }

    async fn proc_call(&self, cred: &Cred, call: Call) -> vfs::Result<Value> {
        if !self.can_query_remote(cred) {
            return Err(Errno::ENOENT);
        }
        let proc_pid = self
            .cloud_mount
            .active_pid
            .get()
            .filter(|&p| p < SCOPED_PAGE_PID_BASE);
        let token = if let Some(tok) = cred.token.as_deref().filter(|t| !t.is_empty()) {
            Some(tok.to_string())
        } else if let Some(pid) = proc_pid {
            let existing = self.state.borrow().table.proc(pid).and_then(|p| {
                p.cred
                    .remote
                    .as_ref()
                    .filter(|r| r.cloud_access)
                    .map(|r| r.token.clone())
            });
            if let Some(tok) = existing {
                Some(tok)
            } else {
                let rem = crate::lazy_mint_remote_cred(&self.state, pid)
                    .await
                    .map_err(|_| Errno::ENOENT)?;
                Some(rem.token)
            }
        } else {
            self.cloud_mount.page_cloud_token()
        };
        if let Some(token) = token {
            let Ok((global, post)) = installed("cloudFsPost") else {
                return Err(Errno::ENOENT);
            };
            let instance_id = self.state.borrow().instance_id.clone();
            let body = serde_json::to_vec(&Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: proc_pid,
                process: Some(token.clone()),
            })
            .map_err(|_| Errno::EIO)?;
            let headers = js_sys::Object::new();
            let _ =
                js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
            let _ = js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &token.into());
            if !instance_id.is_empty() {
                let _ =
                    js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &instance_id.into());
            }
            let arr = js_sys::Uint8Array::from(body.as_slice());
            let answer = post
                .call3(&global, &"/api/sys".into(), &headers, &arr)
                .map_err(|_| Errno::EIO)?;
            let reply = promised(answer).await?;
            let status = js_sys::Reflect::get(&reply, &"status".into())
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u16;
            if status != 200 {
                return Err(Errno::ENOENT);
            }
            let raw = js_sys::Reflect::get(&reply, &"body".into()).map_err(|_| Errno::EIO)?;
            let bytes = js_sys::Uint8Array::new(&raw).to_vec();
            let res: abi::Results = serde_json::from_slice(&bytes).map_err(|_| Errno::EIO)?;
            return res
                .results
                .into_iter()
                .next()
                .ok_or(Errno::EIO)?
                .into_result()
                .map_err(|e| e.errno);
        }
        Err(Errno::ENOENT)
    }

    async fn read_proc_file(&self, cred: &Cred, path: &str) -> vfs::Result<Vec<u8>> {
        let val = self
            .proc_call(
                cred,
                Call::Pread {
                    fd: None,
                    path: Some(path.to_string()),
                    offset: 0,
                    count: abi::INLINE_MAX,
                },
            )
            .await?;
        let data: Bytes = serde_json::from_value(val["data"].clone()).map_err(|_| Errno::EIO)?;
        Ok(data.0)
    }
    async fn remote_job_entries(&self, cred: &Cred) -> Vec<(String, FileType)> {
        if !self.can_query_remote(cred) {
            return Vec::new();
        }
        let Ok(val) = self
            .proc_call(
                cred,
                Call::Getdents {
                    path: "/proc".to_string(),
                    cookie: 0,
                    count: None,
                },
            )
            .await
        else {
            return Vec::new();
        };
        let Ok(entries) = serde_json::from_value::<Vec<Dirent>>(val) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in entries {
            if !proc_is_remote_job_id(&e.name) {
                continue;
            }
            let file_type = e
                .stat
                .as_ref()
                .map_or(FileType::Dir, |s| proc_file_type_from_mode(s.mode));
            out.push((e.name, file_type));
        }
        out
    }
}

impl ProcProvider for BrowserProcProvider {
    fn list_pids<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, Vec<u32>> {
        // Numeric PIDs are 100% instance-local in `LocalProcessTable` (ZERO network RPCs).
        Box::pin(async { Ok(Vec::new()) })
    }

    fn top_entries<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, Vec<ProcDynamicEntry>> {
        // Keep `ProcFs::lookup` 100% local (ZERO network RPCs for `/proc/uptime`, `/proc/mounts`,
        // `/proc/self`, or `/proc/<pid>`). Remote accelerator jobs are merged directly in
        // `BrowserProcFs::read_dir` and resolved on demand in `BrowserProcFs::lookup`.
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_top<'a>(&'a self, cred: &'a Cred, name: &'a str) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move { self.read_proc_file(cred, &format!("/proc/{name}")).await })
    }

    fn pid_entries<'a>(
        &'a self,
        _cred: &'a Cred,
        _pid: u32,
    ) -> BoxFuture<'a, Vec<ProcDynamicEntry>> {
        // All numeric `/proc/<pid>/*` entries render 100% locally (ZERO network RPCs).
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_pid<'a>(
        &'a self,
        _cred: &'a Cred,
        _pid: u32,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async { Err(Errno::ENOENT) })
    }
}

const PROC_GENERATION: u64 = 1;
const PROC_ROOT_INO: u64 = 1;
const PROC_REMOTE_TAG: u64 = 8;
const PROC_REMOTE_OPEN_BIT: u64 = 1 << 63;

fn proc_is_remote_ino(ino: u64) -> bool {
    ino <= abi::fs::JS_SAFE && (ino >> 48) == PROC_REMOTE_TAG
}

fn proc_is_local_only_root_child(name: &str) -> bool {
    matches!(
        name,
        "mounts"
            | "self"
            | "uptime"
            | "cmdline"
            | "filesystems"
            | "version"
            | "meminfo"
            | "cpuinfo"
            | "stat"
            | "loadavg"
            | "sys"
    ) || name.parse::<u32>().is_ok_and(|pid| pid.to_string() == name)
}

fn proc_is_remote_job_id(name: &str) -> bool {
    !name.is_empty()
        && !proc_is_local_only_root_child(name)
        && (name.len() == 32 || !name.bytes().all(|b| b.is_ascii_digit()))
        && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn proc_file_type_from_mode(mode: u32) -> FileType {
    match mode & abi::S_IFMT {
        abi::S_IFDIR => FileType::Dir,
        abi::S_IFLNK => FileType::Symlink,
        abi::S_IFCHR => FileType::CharDevice,
        abi::S_IFSOCK => FileType::Socket,
        abi::S_IFIFO => FileType::Fifo,
        _ => FileType::File,
    }
}

fn proc_metadata_from_stat(st: &abi::Stat) -> vfs::Metadata {
    vfs::Metadata {
        file_type: proc_file_type_from_mode(st.mode),
        mode: (st.mode & 0o7777) as u16,
        nlink: st.nlink,
        uid: st.uid,
        gid: st.gid,
        size: st.size,
        atime: Timespec {
            sec: st.atime,
            nsec: st.atime_nsec,
        },
        mtime: Timespec {
            sec: st.mtime,
            nsec: st.mtime_nsec,
        },
        ctime: Timespec {
            sec: st.ctime,
            nsec: st.ctime_nsec,
        },
        rdev: st.rdev.clone(),
        acl: st.acl,
    }
}

struct BrowserProcOpen {
    ino: u64,
    access: vfs::Access,
    bytes: Option<Vec<u8>>,
    metadata: vfs::Metadata,
}

struct BrowserProcState {
    next_remote_id: u64,
    paths: HashMap<u64, String>,
    path_to_ino: HashMap<String, u64>,
    parents: HashMap<u64, (u64, String)>,
    next_open: u64,
    opens: HashMap<u64, BrowserProcOpen>,
}

impl Default for BrowserProcState {
    fn default() -> Self {
        Self {
            next_remote_id: 1,
            paths: HashMap::new(),
            path_to_ino: HashMap::new(),
            parents: HashMap::new(),
            next_open: 1,
            opens: HashMap::new(),
        }
    }
}

impl BrowserProcState {
    fn intern_remote(&mut self, parent_ino: u64, name: &str, path: &str) -> vfs::Result<u64> {
        if let Some(&ino) = self.path_to_ino.get(path) {
            self.parents
                .entry(ino)
                .or_insert_with(|| (parent_ino, name.to_string()));
            return Ok(ino);
        }
        let seq = self.next_remote_id;
        if seq > 0xffff_ffff_ffff {
            return Err(Errno::ENOSPC);
        }
        self.next_remote_id += 1;
        let ino = (PROC_REMOTE_TAG << 48) | seq;
        self.paths.insert(ino, path.to_string());
        self.path_to_ino.insert(path.to_string(), ino);
        self.parents.insert(ino, (parent_ino, name.to_string()));
        Ok(ino)
    }
}

/// Wrapper over [`ProcFs`] delegating non-numeric `/proc/<job-id>` directory hierarchies
/// (`/proc/<job>/{status,cmdline,fd,fd/<n>}`) to `/api/sys` while keeping local PID and namespace
/// entries inside `os_vfs::ProcFs`.
pub(crate) struct BrowserProcFs {
    fs_id: FsId,
    inner: Rc<ProcFs<BrowserProcProvider>>,
    provider: BrowserProcProvider,
    state: RefCell<BrowserProcState>,
}

impl BrowserProcFs {
    fn new(
        fs_id: FsId,
        inner: Rc<ProcFs<BrowserProcProvider>>,
        provider: BrowserProcProvider,
    ) -> Self {
        Self {
            fs_id,
            inner,
            provider,
            state: RefCell::new(BrowserProcState::default()),
        }
    }

    fn handle(&self, ino: u64) -> Handle {
        Handle {
            fs: self.fs_id.clone(),
            node: NodeId {
                ino,
                generation: PROC_GENERATION,
            },
            proof: String::new(),
        }
    }

    fn check_remote_handle(&self, handle: &Handle) -> vfs::Result<String> {
        if handle.fs != self.fs_id || !handle.proof.is_empty() {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != PROC_GENERATION {
            return Err(Errno::ESTALE);
        }
        if !proc_is_remote_ino(handle.node.ino) {
            return Err(Errno::ESTALE);
        }
        self.state
            .borrow()
            .paths
            .get(&handle.node.ino)
            .cloned()
            .ok_or(Errno::ESTALE)
    }

    async fn remote_meta(&self, cred: &Cred, path: &str) -> vfs::Result<vfs::Metadata> {
        let val = self
            .provider
            .proc_call(
                cred,
                Call::Lstat {
                    path: path.to_string(),
                },
            )
            .await?;
        let st: abi::Stat = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
        Ok(proc_metadata_from_stat(&st))
    }

    async fn lookup_remote(
        &self,
        cred: &Cred,
        parent_ino: u64,
        parent_path: &str,
        name: &str,
    ) -> vfs::Result<vfs::Entry> {
        check_component(name)?;
        let child_path = format!("{parent_path}/{name}");
        let metadata = self.remote_meta(cred, &child_path).await?;
        let ino = self
            .state
            .borrow_mut()
            .intern_remote(parent_ino, name, &child_path)?;
        Ok(vfs::Entry {
            handle: self.handle(ino),
            metadata,
        })
    }

    async fn walk_via_lookup(
        &self,
        cred: &Cred,
        dir: &Handle,
        names: &[String],
    ) -> vfs::Result<vfs::Walked> {
        for name in names {
            check_component(name)?;
        }
        let cur_meta = self.metadata(cred, dir).await?;
        if !cur_meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mut cur_handle = dir.clone();
        let mut cur_type = FileType::Dir;
        let mut entries = Vec::new();
        for (idx, name) in names.iter().enumerate() {
            if idx > 0 {
                let stop = match cur_type {
                    FileType::Dir => None,
                    FileType::Symlink => Some(vfs::Stop::Symlink(idx - 1)),
                    _ => Some(vfs::Stop::NotDirectory(idx - 1)),
                };
                if stop.is_some() {
                    return Ok(vfs::Walked { entries, stop });
                }
            }
            match self.lookup(cred, &cur_handle, name).await {
                Ok(entry) => {
                    cur_handle = entry.handle.clone();
                    cur_type = entry.metadata.file_type;
                    entries.push(entry);
                }
                Err(Errno::ENOENT) => {
                    return Ok(vfs::Walked {
                        entries,
                        stop: Some(vfs::Stop::Missing(idx)),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(vfs::Walked {
            entries,
            stop: None,
        })
    }
}

impl Filesystem for BrowserProcFs {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> abi::contract::FsCapabilities {
        self.inner.capabilities()
    }

    fn root(&self) -> Handle {
        self.inner.root()
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let parent_path = self.check_remote_handle(dir)?;
                if !self.remote_meta(cred, &parent_path).await?.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                return self
                    .lookup_remote(cred, dir.node.ino, &parent_path, name)
                    .await;
            }
            check_component(name)?;
            if dir.node.ino == PROC_ROOT_INO && !proc_is_local_only_root_child(name) {
                if !proc_is_remote_job_id(name) || !self.provider.can_query_remote(cred) {
                    return Err(Errno::ENOENT);
                }
                return self.lookup_remote(cred, PROC_ROOT_INO, "/proc", name).await;
            }
            let entry = self.inner.lookup(cred, dir, name).await?;
            // Promote dynamic directory entries under a remote numeric PID (`TAG_PID_DYN = 5`)
            // so `fd/<n>` inside remote PID directories can be traversed too.
            if entry.metadata.is_dir()
                && ((entry.handle.node.ino >> 48) == 5 || (entry.handle.node.ino >> 48) == 1)
                && (dir.node.ino >> 48) == 2
                && (dir.node.ino & 0xffff) == 0
            {
                let pid = ((dir.node.ino >> 16) & 0xffff_ffff) as u32;
                let path = format!("/proc/{pid}/{name}");
                let ino = self
                    .state
                    .borrow_mut()
                    .intern_remote(dir.node.ino, name, &path)?;
                return Ok(vfs::Entry {
                    handle: self.handle(ino),
                    metadata: entry.metadata,
                });
            }
            Ok(entry)
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, vfs::Walked> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                return self.walk_via_lookup(cred, dir, names).await;
            }
            if dir.node.ino == PROC_ROOT_INO
                && names
                    .first()
                    .is_some_and(|n| !proc_is_local_only_root_child(n))
            {
                return self.walk_via_lookup(cred, dir, names).await;
            }
            match self.inner.walk(cred, dir, names).await {
                Ok(mut walked) => {
                    if dir.node.ino == PROC_ROOT_INO
                        && let Some(first) = walked.entries.first_mut()
                        && first.metadata.is_dir()
                        && ((first.handle.node.ino >> 48) == 1
                            || (first.handle.node.ino >> 48) == 5)
                    {
                        return self.walk_via_lookup(cred, dir, names).await;
                    }
                    Ok(walked)
                }
                Err(Errno::ENOTDIR) if names.len() > 1 => {
                    self.walk_via_lookup(cred, dir, names).await
                }
                Err(e) => Err(e),
            }
        })
    }

    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(vfs::Entry, String)>> {
        Box::pin(async move {
            if !proc_is_remote_ino(dir.node.ino) {
                return self.inner.parent(cred, dir).await;
            }
            let _ = self.check_remote_handle(dir)?;
            let parent = self.state.borrow().parents.get(&dir.node.ino).cloned();
            let Some((parent_ino, name)) = parent else {
                return Ok(None);
            };
            let parent_handle = self.handle(parent_ino);
            let metadata = self.metadata(cred, &parent_handle).await?;
            Ok(Some((
                vfs::Entry {
                    handle: parent_handle,
                    metadata,
                },
                name,
            )))
        })
    }

    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let path = self.check_remote_handle(handle)?;
                return self.remote_meta(cred, &path).await;
            }
            self.inner.metadata(cred, handle).await
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let path = self.check_remote_handle(handle)?;
                let meta = self.remote_meta(cred, &path).await?;
                if *attr == SetAttr::default() {
                    return Ok(meta);
                }
                return Err(Errno::EPERM);
            }
            self.inner.setattr(cred, handle, attr).await
        })
    }

    fn read_dir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Vec<vfs::DirEntry>> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let dir_path = self.check_remote_handle(dir)?;
                if !self.remote_meta(cred, &dir_path).await?.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                let val = self
                    .provider
                    .proc_call(
                        cred,
                        Call::Getdents {
                            path: dir_path.clone(),
                            cookie: 0,
                            count: None,
                        },
                    )
                    .await?;
                let entries: Vec<Dirent> = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
                let mut state = self.state.borrow_mut();
                let mut out = Vec::with_capacity(entries.len());
                for de in entries {
                    if de.name == "." || de.name == ".." {
                        continue;
                    }
                    let child_path = format!("{dir_path}/{}", de.name);
                    let ino = state.intern_remote(dir.node.ino, &de.name, &child_path)?;
                    let file_type = de
                        .stat
                        .as_ref()
                        .map(|s| proc_file_type_from_mode(s.mode))
                        .unwrap_or(FileType::File);
                    out.push(vfs::DirEntry {
                        name: de.name,
                        node: NodeId {
                            ino,
                            generation: PROC_GENERATION,
                        },
                        file_type,
                    });
                }
                return Ok(out);
            }
            let mut entries = self.inner.read_dir(cred, dir).await?;
            if dir.node.ino == PROC_ROOT_INO {
                let remote_jobs = self.provider.remote_job_entries(cred).await;
                let mut state = self.state.borrow_mut();
                for de in &mut entries {
                    if !proc_is_local_only_root_child(&de.name) {
                        let child_path = format!("/proc/{}", de.name);
                        de.node.ino = state.intern_remote(PROC_ROOT_INO, &de.name, &child_path)?;
                    }
                }
                for (name, file_type) in remote_jobs {
                    if entries.iter().any(|de| de.name == name) {
                        continue;
                    }
                    let child_path = format!("/proc/{name}");
                    let ino = state.intern_remote(PROC_ROOT_INO, &name, &child_path)?;
                    entries.push(vfs::DirEntry {
                        name,
                        node: NodeId {
                            ino,
                            generation: PROC_GENERATION,
                        },
                        file_type,
                    });
                }
            }
            Ok(entries)
        })
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            if proc_is_remote_ino(link.node.ino) {
                let path = self.check_remote_handle(link)?;
                let val = self
                    .provider
                    .proc_call(cred, Call::Readlink { path })
                    .await?;
                return serde_json::from_value::<String>(val).map_err(|_| Errno::EIO);
            }
            self.inner.read_link(cred, link).await
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a vfs::OpenOptions,
    ) -> BoxFuture<'a, (vfs::Entry, vfs::OpenRef)> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) || dir.node.ino == PROC_ROOT_INO {
                check_component(name)?;
                match self.lookup(cred, dir, name).await {
                    Ok(entry) => {
                        if options.is_create_new() {
                            return Err(Errno::EEXIST);
                        }
                        if entry.metadata.is_dir() {
                            return Err(Errno::EISDIR);
                        }
                        let open = self.open(cred, &entry.handle, options).await?;
                        return Ok((entry, open));
                    }
                    Err(Errno::ENOENT) if proc_is_remote_ino(dir.node.ino) => {
                        return Err(Errno::EACCES);
                    }
                    Err(e) if proc_is_remote_ino(dir.node.ino) => return Err(e),
                    Err(_) => {}
                }
            }
            self.inner.create(cred, dir, name, mode, options).await
        })
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.mkdir(cred, dir, name, mode).await
        })
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.mknod(cred, dir, name, mode, rdev).await
        })
    }

    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                return self
                    .inner
                    .symlink(cred, &self.inner.root(), name, target)
                    .await;
            }
            self.inner.symlink(cred, dir, name, target).await
        })
    }

    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(target.node.ino) || proc_is_remote_ino(dir.node.ino) {
                if proc_is_remote_ino(target.node.ino) {
                    let _ = self.check_remote_handle(target)?;
                }
                if proc_is_remote_ino(dir.node.ino) {
                    let _ = self.check_remote_handle(dir)?;
                }
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.link(cred, target, dir, name).await
        })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.unlink(cred, dir, name).await
        })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.rmdir(cred, dir, name).await
        })
    }

    fn rename<'a>(
        &'a self,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(from_dir.node.ino) || proc_is_remote_ino(to_dir.node.ino) {
                if proc_is_remote_ino(from_dir.node.ino) {
                    let _ = self.check_remote_handle(from_dir)?;
                }
                if proc_is_remote_ino(to_dir.node.ino) {
                    let _ = self.check_remote_handle(to_dir)?;
                }
                check_component(from)?;
                check_component(to)?;
                return Err(Errno::EPERM);
            }
            self.inner
                .rename(cred, from_dir, from, to_dir, to, flags)
                .await
        })
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self.inner.getxattr(cred, &self.inner.root(), name).await;
            }
            self.inner.getxattr(cred, handle, name).await
        })
    }

    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self
                    .inner
                    .setxattr(cred, &self.inner.root(), name, value, flags)
                    .await;
            }
            self.inner.setxattr(cred, handle, name, value, flags).await
        })
    }

    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return Ok(Vec::new());
            }
            self.inner.listxattr(cred, handle).await
        })
    }

    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self.inner.removexattr(cred, &self.inner.root(), name).await;
            }
            self.inner.removexattr(cred, handle, name).await
        })
    }

    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, vfs::StatFs> {
        self.inner.statfs(cred)
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a vfs::OpenOptions,
    ) -> BoxFuture<'a, vfs::OpenRef> {
        Box::pin(async move {
            if !proc_is_remote_ino(handle.node.ino) {
                return self.inner.open(cred, handle, options).await;
            }
            let path = self.check_remote_handle(handle)?;
            let access = options.access()?;
            let mut metadata = self.remote_meta(cred, &path).await?;
            if access != vfs::Access::Path {
                if metadata.is_symlink() {
                    return Err(Errno::ELOOP);
                }
                if metadata.is_dir() {
                    if access.writes() || options.is_truncate() {
                        return Err(Errno::EISDIR);
                    }
                } else if access.writes() || options.is_truncate() || access == vfs::Access::Exec {
                    return Err(Errno::EACCES);
                }
            }
            let bytes = if metadata.is_file() && access != vfs::Access::Path {
                let data = self.provider.read_proc_file(cred, &path).await?;
                metadata.size = data.len() as u64;
                Some(data)
            } else {
                None
            };
            let mut state = self.state.borrow_mut();
            let id = state.next_open | PROC_REMOTE_OPEN_BIT;
            state.next_open += 1;
            state.opens.insert(
                id,
                BrowserProcOpen {
                    ino: handle.node.ino,
                    access,
                    bytes,
                    metadata,
                },
            );
            Ok(vfs::OpenRef {
                fs: self.fs_id.clone(),
                id,
                node: handle.node,
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.open_metadata(open).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Ok(rec.metadata.clone())
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.read_at(open, buf, offset).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if !rec.access.reads() {
                return Err(Errno::EBADF);
            }
            if rec.metadata.is_dir() {
                return Err(Errno::EISDIR);
            }
            let Some(bytes) = rec.bytes.as_deref() else {
                return Err(Errno::EINVAL);
            };
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            if offset >= bytes.len() as u64 || buf.is_empty() {
                return Ok(0);
            }
            let start = offset as usize;
            let len = (bytes.len() - start).min(buf.len());
            buf[..len].copy_from_slice(&bytes[start..start + len]);
            Ok(len)
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        buf: &'a [u8],
        at: vfs::WriteAt,
    ) -> BoxFuture<'a, vfs::Written> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.write_at(open, buf, at).await;
            }
            let state = self.state.borrow();
            let _ = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Err(Errno::EBADF)
        })
    }

    fn set_len<'a>(&'a self, open: &'a vfs::OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.set_len(open, size).await;
            }
            let state = self.state.borrow();
            let _ = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.sync_all(open).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.lock(open, family, kind, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Err(Errno::ENOLCK)
        })
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.lock(open, family, kind, range)
    }

    fn unlock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.unlock(open, family, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<vfs::Conflict>> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.test_lock(open, kind, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(None)
        })
    }

    fn release<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.release(open).await;
            }
            let mut state = self.state.borrow_mut();
            if state
                .opens
                .get(&open.id)
                .is_none_or(|r| open.fs != self.fs_id || r.ino != open.node.ino)
            {
                return Err(Errno::EBADF);
            }
            state.opens.remove(&open.id);
            Ok(())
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

impl PageOpenFd {
    async fn write(&self, cred: &Cred, bytes: &[u8], offset: u64) -> vfs::Result<usize> {
        let mut progress = match &self.digest {
            Some(digest) => Some(digest.sequential.lock().await),
            None => None,
        };
        let (n, start) = if self.append {
            let n = self.file.write_as(cred, bytes).await?;
            (n, self.file.position() - n as u64)
        } else {
            (self.file.write_at_as(cred, bytes, offset).await?, offset)
        };
        if n > 0
            && let Some(state) = progress.as_deref_mut()
            && let Some((next, hash)) = state
        {
            if start == *next {
                hash.update(&bytes[..n]);
                *next += n as u64;
            } else {
                *state = None;
            }
        }
        Ok(n)
    }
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

impl SessionVfs {
    fn identity(&self) -> Identity {
        let mut groups = self.groups.clone();
        groups.insert(self.gid);
        Identity {
            id: self.uid,
            group: self.gid,
            groups,
        }
    }

    fn cred(&self, umask: u16) -> Cred {
        Cred {
            identity: self.identity(),
            umask: umask & 0o777,
            token: None,
        }
    }

    fn alloc_page_fd(&mut self, entry: PageOpenFd) -> vfs::Result<u32> {
        if self.page_fds.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = CLIENT_PAGE_FD_LIMIT - CLIENT_PAGE_FD_BASE;
        let mut cur = self.next_page_fd;
        if !(CLIENT_PAGE_FD_BASE..CLIENT_PAGE_FD_LIMIT).contains(&cur) {
            cur = CLIENT_PAGE_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= CLIENT_PAGE_FD_LIMIT {
                CLIENT_PAGE_FD_BASE
            } else {
                cur + 1
            };
            if !self.page_fds.contains_key(&candidate) {
                self.next_page_fd = cur;
                self.page_fds.insert(candidate, entry);
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }

    fn alloc_delegated_fd(
        &mut self,
        remote: AuthorityPageFd,
        pin: vfs::mount::WritableMountPin,
    ) -> vfs::Result<u32> {
        if self.delegated_uploads.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = SERVER_DEV_FD_BASE - DELEGATED_UPLOAD_FD_BASE;
        let mut cur = self.next_delegated_fd;
        if !is_delegated_upload_fd(cur) {
            cur = DELEGATED_UPLOAD_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= SERVER_DEV_FD_BASE {
                DELEGATED_UPLOAD_FD_BASE
            } else {
                cur + 1
            };
            if !self.delegated_uploads.contains_key(&candidate) {
                self.next_delegated_fd = cur;
                self.delegated_uploads.insert(candidate, (remote, pin));
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }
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

impl VfsRuntime {
    pub(crate) fn apply_device_grant(&mut self, pid: u32, parent: u32, requested: &[String]) {
        let inherited = self
            .proc_meta
            .get(&parent)
            .and_then(|m| m.allowed_devices.as_ref());
        let effective = if requested.is_empty() {
            inherited.cloned()
        } else {
            Some(
                requested
                    .iter()
                    .filter(|d| inherited.is_none_or(|p| p.contains(*d)))
                    .cloned()
                    .collect(),
            )
        };
        self.dev_fs.backend().inner().registry.grant(
            pid,
            &effective.iter().flatten().cloned().collect::<Vec<_>>(),
        );
        if let Some(ref devs) = effective {
            self.dev_fs
                .backend()
                .registry
                .grant(pid, &devs.iter().cloned().collect::<Vec<_>>());
        }
        if let Some(m) = self.proc_meta.get_mut(&pid) {
            m.allowed_devices = effective;
        }
    }
}

impl ProcessVfsMeta {
    fn forget_gui_fd(&mut self, fd: u32) {
        self.gui_reads.remove(&fd);
        if self.gui_pick_fd.is_some_and(|(armed, _, _)| armed == fd) {
            self.gui_pick_fd = None;
        }
    }
    pub(crate) fn new(session_id: Option<String>, cloud_access: bool) -> Self {
        Self::with_cred(session_id, cloud_access, Cred::new(Identity::guest()))
    }

    pub(crate) fn with_cred(session_id: Option<String>, cloud_access: bool, cred: Cred) -> Self {
        Self {
            supervisor: false,
            pending_unit: None,
            unit_image: None,
            verified_builtin_app: None,
            verified_mounts_image: false,
            verified_settings_image: false,
            verified_preview_image: false,
            verified_present_image: false,
            login_session: session_id.clone(),
            login_generation: None,
            gui_pick_fd: None,
            gui_reads: Default::default(),
            session_id,
            cloud_access,
            cred,
            server_fds: HashMap::new(),
            next_server_fd: SERVER_DEV_FD_BASE,
            guest_dev_fds: HashMap::new(),
            next_guest_dev_fd: GUEST_DEV_FD_BASE,
            attenuated_kfds: HashMap::new(),
            versioned_kfds: HashMap::new(),
            allowed_devices: None,
        }
    }

    pub(crate) fn alloc_guest_dev_fd(&mut self, entry: GuestDeviceFd) -> vfs::Result<u32> {
        if self.guest_dev_fds.len() >= 128 {
            return Err(Errno::EMFILE);
        }
        let span = CLIENT_PAGE_FD_BASE - GUEST_DEV_FD_BASE;
        let mut cur = self.next_guest_dev_fd;
        if !(GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&cur) {
            cur = GUEST_DEV_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= CLIENT_PAGE_FD_BASE {
                GUEST_DEV_FD_BASE
            } else {
                cur + 1
            };
            if !self.guest_dev_fds.contains_key(&candidate) {
                self.next_guest_dev_fd = cur;
                self.guest_dev_fds.insert(candidate, entry);
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(crate) fn alloc_server_fd_with_attenuation(
        &mut self,
        sfd: Rc<u32>,
        cloexec: bool,
        attenuated_token: Option<(u32, String)>,
    ) -> vfs::Result<u32> {
        let target = Rc::new(RefCell::new(ServerFdTarget {
            effective_sfd: *sfd,
            sysroot: None,
            dev_path: None,
        }));
        self.alloc_server_fd_full(sfd, target, cloexec, attenuated_token)
    }

    pub(crate) fn alloc_server_fd_full(
        &mut self,
        sfd: Rc<u32>,
        target: Rc<RefCell<ServerFdTarget>>,
        cloexec: bool,
        attenuated_token: Option<(u32, String)>,
    ) -> vfs::Result<u32> {
        if self.server_fds.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = GUEST_DEV_FD_BASE - SERVER_DEV_FD_BASE;
        let mut cur = self.next_server_fd;
        if !(SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&cur) {
            cur = SERVER_DEV_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= GUEST_DEV_FD_BASE {
                SERVER_DEV_FD_BASE
            } else {
                cur + 1
            };
            if !self.server_fds.contains_key(&candidate) {
                self.next_server_fd = cur;
                self.server_fds.insert(
                    candidate,
                    ServerFdEntry {
                        sfd,
                        target,
                        cloexec,
                        closing: false,
                        attenuated_token,
                    },
                );
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }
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

impl LockCancel {
    pub(crate) fn cancel(&self) {
        self.cancelled.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    pub(crate) async fn run<F: std::future::Future<Output = vfs::Result<()>>>(
        &self,
        fut: F,
    ) -> vfs::Result<()> {
        let mut pinned = Box::pin(fut);
        std::future::poll_fn(|cx| {
            if self.cancelled.get() {
                return std::task::Poll::Ready(Err(Errno::EINTR));
            }
            match pinned.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(res),
                std::task::Poll::Pending => {
                    *self.waker.borrow_mut() = Some(cx.waker().clone());
                    if self.cancelled.get() {
                        std::task::Poll::Ready(Err(Errno::EINTR))
                    } else {
                        std::task::Poll::Pending
                    }
                }
            }
        })
        .await
    }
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

impl CowfsMountContext {
    pub(crate) fn has_mounted_volume(&self, volume_id: &str) -> bool {
        self.active_volumes
            .get(volume_id)
            .is_some_and(|fs| !fs.is_closed())
            || self
                .mounted_secondary
                .values()
                .any(|t| t.volume_id == volume_id && t.mount_count > 0 && !t.fs.is_closed())
    }
}

fn release_secondary_cowfs_mount(
    ctx_rel: &Rc<RefCell<CowfsMountContext>>,
    vblk_rel: &Rc<VblkRegistry>,
    fs_key: usize,
) {
    let mut ctx = ctx_rel.borrow_mut();
    let Some(track) = ctx.mounted_secondary.get_mut(&fs_key) else {
        return;
    };
    track.mount_count -= 1;
    if track.mount_count != 0 {
        return;
    }
    let removed = ctx
        .mounted_secondary
        .remove(&fs_key)
        .expect("last secondary backing");
    if ctx
        .active_volumes
        .get(&removed.volume_id)
        .is_some_and(|cur| Rc::ptr_eq(cur, &removed.fs))
    {
        ctx.active_volumes.remove(&removed.volume_id);
        if let (Some(vd), Some(store)) = (removed.vd_tag, ctx.store.clone()) {
            let dev = cowfs::CowFsVolumeDevice::unmounted(
                cowtree::VolumeId(removed.volume_id),
                Rc::clone(&store),
                store,
                abi::contract::WriterModel::Local,
                abi::contract::Durability::TreeCommit,
                Rc::new(crate::cowfs_bridge::now_timespec),
            );
            let _ = vblk_rel.replace_for_rdev(&vd, Rc::new(dev));
        }
    }
    let fs = removed.fs;
    if fs.is_closed() {
        return;
    }
    ctx.pending_close.push(Rc::clone(&fs));
    drop(ctx);
    #[cfg(target_arch = "wasm32")]
    {
        let ctx = Rc::downgrade(ctx_rel);
        wasm_bindgen_futures::spawn_local(async move {
            if fs.close_clean().await.is_ok()
                && let Some(ctx) = ctx.upgrade()
            {
                ctx.borrow_mut()
                    .pending_close
                    .retain(|pending| !Rc::ptr_eq(pending, &fs));
            }
        });
    }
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
    pub(crate) dps_cowfs: Vec<
        Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    >,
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

/// RAII guard registering an unpublished cloned `MountNamespace` in `VfsRuntime::pending_session_nss`
/// (`R6-H3`) so `collect_extra_namespaces()` sweeps it during async setup/teardown and automatically
/// removes it on drop or atomic publish.
pub(crate) struct PendingSessionNsGuard<'a> {
    vfs_rt: &'a RefCell<VfsRuntime>,
    token: Option<u64>,
}

impl<'a> PendingSessionNsGuard<'a> {
    pub(crate) fn register(
        vfs_rt: &'a RefCell<VfsRuntime>,
        ns: &Rc<RefCell<MountNamespace>>,
    ) -> Self {
        let mut rt = vfs_rt.borrow_mut();
        Self::register_locked(vfs_rt, &mut rt, ns)
    }

    pub(crate) fn register_locked(
        vfs_rt: &'a RefCell<VfsRuntime>,
        rt: &mut VfsRuntime,
        ns: &Rc<RefCell<MountNamespace>>,
    ) -> Self {
        rt.next_pending_session_ns_id = rt.next_pending_session_ns_id.wrapping_add(1).max(1);
        let token = rt.next_pending_session_ns_id;
        rt.pending_session_nss.insert(token, Rc::clone(ns));
        Self {
            vfs_rt,
            token: Some(token),
        }
    }

    pub(crate) fn take_token(&mut self) -> Option<u64> {
        self.token.take()
    }
}

impl Drop for PendingSessionNsGuard<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.vfs_rt.borrow_mut().pending_session_nss.remove(&tok);
        }
    }
}

impl VfsRuntime {
    /// Guard `/proc/cmdline` writes against mutation after Stage 1 boot policy lock (`EPERM`).
    #[allow(dead_code)]
    pub(crate) fn try_set_cmdline(&self, cmdline: impl Into<String>) -> Result<(), abi::Error> {
        self.boot_policy.try_set_cmdline(&self.vfs, cmdline)
    }

    /// Guard active boot entry assignment against post-lock mutation or policy divergence (`EPERM`).
    pub(crate) fn try_set_active_boot_entry(
        &mut self,
        entry: abi::boot::ActiveBootEntry,
    ) -> Result<(), abi::Error> {
        if self.boot_policy.is_locked() && self.active_boot_entry.is_some() {
            return Err(abi::Error::because(
                Errno::EPERM,
                "active boot entry is immutable after boot policy lock",
            ));
        }
        self.boot_policy.verify_active_entry_matches(&entry)?;
        self.active_boot_entry = Some(entry);
        Ok(())
    }
}

fn install_vfs_proc_hooks(vfs: &Vfs, state: &Rc<RefCell<crate::State>>) {
    let s1 = Rc::clone(state);
    vfs.set_proc_snapshot_hook(Rc::new(move |pid| {
        let state = s1.try_borrow().ok()?;
        let snap = state.table.proc_snapshot(pid)?;
        Some(vfs::procfs::ProcMetaSnapshot {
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
    let s2 = Rc::clone(state);
    vfs.set_proc_list_hook(Rc::new(move || {
        s2.try_borrow()
            .map(|st| st.table.all_pids())
            .unwrap_or_default()
    }));
    let s3 = Rc::clone(state);
    vfs.set_uptime_hook(Rc::new(move || {
        s3.try_borrow()
            .map(|st| st.table.uptime_secs(crate::now_secs()))
            .unwrap_or(0)
    }));
}

const MAX_NEGATIVE_ACCOUNT_CACHE: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AccountFileStamp {
    exists: bool,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    ctime: u64,
    ctime_nsec: u32,
}

fn homed_account_fingerprint(homed: &crate::homed_bridge::HomedManagerState) -> (u64, u64) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for active in homed.registry.list() {
        let r = active.record();
        for b in r.uid.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in r.gid.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in r.user_name.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (homed.mount_gen, h)
}

fn insert_negative_account_id(set: &mut HashSet<u32>, order: &mut VecDeque<u32>, id: u32) {
    if set.contains(&id) {
        return;
    }
    while set.len() >= MAX_NEGATIVE_ACCOUNT_CACHE {
        if let Some(evicted) = order.pop_front() {
            set.remove(&evicted);
        } else {
            set.clear();
            break;
        }
    }
    set.insert(id);
    order.push_back(id);
}

async fn stat_account_file(vfs: &Vfs, path: &str) -> AccountFileStamp {
    match vfs.statat(INIT, StartAnchor::Root, path, false).await {
        Ok(st) => AccountFileStamp {
            exists: true,
            dev: st.dev,
            ino: st.ino,
            size: st.size,
            mtime: st.mtime,
            mtime_nsec: st.mtime_nsec,
            ctime: st.ctime,
            ctime_nsec: st.ctime_nsec,
        },
        Err(_) => AccountFileStamp::default(),
    }
}

async fn read_etc_account_stamps(vfs: &Vfs) -> (AccountFileStamp, AccountFileStamp) {
    let pw = stat_account_file(vfs, "/etc/passwd").await;
    let gr = stat_account_file(vfs, "/etc/group").await;
    (pw, gr)
}

fn default_uid_names() -> HashMap<u32, String> {
    HashMap::from([
        (0u32, "root".to_string()),
        (998u32, "exportd".to_string()),
        (65534u32, "nobody".to_string()),
    ])
}

fn default_gid_names() -> HashMap<u32, String> {
    HashMap::from([
        (0u32, "root".to_string()),
        (10u32, "wheel".to_string()),
        (998u32, "exportd".to_string()),
        (65534u32, "nogroup".to_string()),
    ])
}

fn default_asset_sizes() -> BuildAssetSizes {
    BuildAssetSizes {
        coreutils: 64 * 1024,
        utilities: 64 * 1024,
        dash: 64 * 1024,
        supervise: 64 * 1024,
        init: 64 * 1024,
        mountd: 64 * 1024,
        exportd: 64 * 1024,
        kubelet: 64 * 1024,
        netd: 64 * 1024,
    }
}

type SeatDevFs = DevTmpFs<
    TunDeviceBackend<
        GuiDeviceBackend<
            DmCryptDeviceBackend<LoopDeviceBackend<VblkDeviceBackend<JsDeviceBackend>>>,
        >,
    >,
>;

type ConstructedVfs = (
    Vfs,
    Rc<SeatDevFs>,
    Rc<DevPtsFs<JsDeviceBackend>>,
    Rc<VblkRegistry>,
    Rc<LoopRegistry>,
    Arc<DmCryptRegistry>,
    Rc<RefCell<CowfsMountContext>>,
    std::rc::Weak<MemFs>,
    FsId,
    Rc<HashMap<u64, String>>,
);

struct DmCryptArchiveReader(std::sync::Arc<vfs::dmcrypt::DmCryptDevice>);

impl cowtree::archive::ArchiveReader for DmCryptArchiveReader {
    fn size(&self) -> vfs::BoxFuture<'_, u64> {
        let sz = self.0.data_size();
        Box::pin(async move { Ok(sz) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> vfs::BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if len == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0u8; len];
            let mut done = 0usize;
            while done < len {
                let n = self
                    .0
                    .read_at(offset.saturating_add(done as u64), &mut buf[done..])
                    .await?;
                if n == 0 {
                    buf.truncate(done);
                    break;
                }
                done += n;
            }
            Ok(buf)
        })
    }
}

struct ActiveBrowserBlockCowFs<B: cowfs::BlockBacking + 'static> {
    key: String,
    fs: Rc<cowfs::CowFs<cowfs::BlockStore<B>, cowfs::BlockStore<B>>>,
    active_map: Rc<RefCell<HashMap<String, std::rc::Weak<ActiveBrowserBlockCowFs<B>>>>>,
    _guard: Box<dyn std::any::Any>,
}

impl<B: cowfs::BlockBacking + 'static> Drop for ActiveBrowserBlockCowFs<B> {
    fn drop(&mut self) {
        let mut map = self.active_map.borrow_mut();
        if map.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
            map.remove(&self.key);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn register_cowfs_mounter(
    factory: &vfs::DefaultFilesystemFactory,
    vblk: Rc<VblkRegistry>,
    loop_reg: Rc<LoopRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
    cowfs_ctx: Rc<RefCell<CowfsMountContext>>,
    devfs: Rc<crate::remote_volume_bridge::BrowserDevFs>,
    state: Rc<RefCell<crate::State>>,
    active_pid: Rc<Cell<Option<u32>>>,
) {
    let active_dm_groups: Rc<
        RefCell<
            HashMap<
                String,
                std::rc::Weak<ActiveBrowserBlockCowFs<cowfs::block_store::DmCryptBlockBacking>>,
            >,
        >,
    > = Rc::new(RefCell::new(HashMap::new()));
    let active_raw_groups: Rc<
        RefCell<
            HashMap<String, std::rc::Weak<ActiveBrowserBlockCowFs<cowfs::VolumeDeviceBlockBacking>>>,
        >,
    > = Rc::new(RefCell::new(HashMap::new()));
    factory.register_async_system_mounter(vfs::FsType::Cowfs, move |cred, source, flags, data| {
        let vblk = Rc::clone(&vblk);
        let loop_reg = Rc::clone(&loop_reg);
        let dm_reg = Arc::clone(&dm_reg);
        let cowfs_ctx = Rc::clone(&cowfs_ctx);
        let devfs = Rc::clone(&devfs);
        let state = Rc::clone(&state);
        let active_dm_groups = Rc::clone(&active_dm_groups);
        let active_raw_groups = Rc::clone(&active_raw_groups);
        let pid = active_pid.get();
        Box::pin(async move {
            let opts = CowfsMountOptions::parse(data.as_deref())?;
            if is_non_block_tree_source(&source) {
                return Err(Errno::ENOTBLK);
            }
            let ro = flags.rdonly || opts.ro;

            let device_tag = source
                .strip_prefix("/dev/")
                .filter(|vd| vd.starts_with("vd"))
                .map(vfs::vblk::vblk_rdev);
            let device = device_tag
                .as_deref()
                .map(|tag| vblk.device_for_rdev(tag))
                .transpose()?;
            let remote_device = device.as_ref().and_then(|d| d.remote_source());
            let remote = remote_device.as_deref().unwrap_or(&source);
            if remote.starts_with("oci:") {
                return crate::oci_bridge::mount_oci_cowfs(
                    remote,
                    &opts,
                    (state, pid, cred),
                    vblk,
                    devfs,
                )
                .await;
            }
            if opts.remote || remote.starts_with("remote:") {
                let ro = ro || device.as_ref().is_some_and(|d| d.is_read_only());
                return crate::remote_volume_bridge::mount_remote_cowfs(
                    (remote, device.as_ref().and_then(|d| d.pinned_remote_head())),
                    &opts,
                    ro,
                    (state, pid, cred),
                    vblk,
                    devfs,
                    cowfs_ctx,
                )
                .await;
            }
            if opts.takeover {
                return Err(Errno::EINVAL);
            }

            // 1. Read-only `.cowpack` (`OSCOWA2`) loop archive mount (`/dev/loopN`).
            if let Some(loop_idx) = parse_loop_device_path(&source) {
                let (backing_file, _binding_ro, archive_format, loop_guard) =
                    loop_reg.acquire_mount(loop_idx, !ro)?;
                if archive_format != "cowpack-v2" {
                    drop(loop_guard);
                    return Err(Errno::EINVAL);
                }
                let reader = Rc::new(cowfs::FileRefArchiveReader(backing_file));
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::CowFsConfig::local_browser(clock)
                    .with_arena(cowtree::ArenaConfig::fixed_32mib())
                    .with_subvol(&opts.subvol);
                let fs =
                    match cowfs::open_archive_cowfs(reader, format!("loop{loop_idx}"), cfg).await {
                        Ok(f) => Rc::new(f),
                        Err(e) => {
                            drop(loop_guard);
                            return Err(e);
                        }
                    };
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(loop_guard)),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // 1b. dm-crypt `/dev/mapper/<name>` mount: supports BOTH RW/RO `OSCOWB1\0`
            // `DmCryptBlockBacking` `BlockStore` volumes (Phase 4 #135, including simultaneous
            // multi-subvolume reuse `-o subvol=@`, `-o subvol=@home`, `-o subvol=@var`) AND
            // read-only `.cowpack` (`OSCOWA1`/`OSCOWA2`) archives (`BOOT-R3-P1-02`).
            if let Some(dm_name) = vfs::dmcrypt::parse_dm_device_path(&source) {
                let existing_dm = active_dm_groups
                    .borrow()
                    .get(dm_name)
                    .and_then(std::rc::Weak::upgrade)
                    .filter(|g| !g.fs.is_closed());
                if let Some(group) = existing_dm {
                    if !ro && opts.excl {
                        return Err(Errno::EBUSY);
                    }
                    if !ro && group.fs.is_read_only() {
                        return Err(Errno::EROFS);
                    }
                    let target_subvol = cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                    let view = group.fs.open_subvol_view(&target_subvol)?;
                    let effective_ro = ro || group.fs.is_subvol_read_only(&target_subvol);
                    let root = view.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> = Rc::new(
                        crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&group.fs),
                            &target_subvol,
                        ),
                    );
                    let holder = Rc::clone(&group);
                    let mut mb = MountBacking::new(view, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(holder));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{target_subvol}"),
                    });
                }

                let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, !ro)?;
                let mut magic = [0u8; 8];
                let is_block_store = dm_dev.data_size() >= cowfs::block_store::BLOCK_STORE_MIN_BYTES
                    && dm_dev.read_at(0, &mut magic).await.is_ok_and(|n| n == 8)
                    && magic == cowfs::block_store::BLOCK_STORE_MAGIC;
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::apply_mount_subvol_options(
                    cowfs::CowFsConfig::local_browser(clock)
                        .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                    &opts,
                );
                if is_block_store {
                    let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(dm_dev));
                    let store = match cowfs::block_store::open_block_store(block_backing).await {
                        Ok(s) => Rc::new(s),
                        Err(e) => {
                            drop(dm_guard);
                            return Err(e);
                        }
                    };
                    let mode = if ro {
                        cowfs::CowFsOpenMode::ReadOnly
                    } else {
                        cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                    };
                    let fs = match cowfs::CowFs::open(
                        Rc::clone(&store),
                        Rc::clone(&store),
                        store.volume_id(),
                        mode,
                        cfg,
                    )
                    .await
                    {
                        Ok(f) => Rc::new(f),
                        Err(e) => {
                            drop(dm_guard);
                            return Err(e);
                        }
                    };
                    let active_subvol = fs.subvol().to_string();
                    let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                    let root = fs.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> = Rc::new(
                        crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&fs),
                            &active_subvol,
                        ),
                    );
                    let group = Rc::new(ActiveBrowserBlockCowFs {
                        key: dm_name.to_string(),
                        fs: Rc::clone(&fs),
                        active_map: Rc::clone(&active_dm_groups),
                        _guard: Box::new(dm_guard),
                    });
                    active_dm_groups
                        .borrow_mut()
                        .insert(dm_name.to_string(), Rc::downgrade(&group));
                    let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(group));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{active_subvol}"),
                    });
                }
                if !ro {
                    drop(dm_guard);
                    return Err(Errno::EROFS);
                }
                let reader = Rc::new(DmCryptArchiveReader(dm_dev));
                let fs = match cowfs::open_archive_cowfs(reader, format!("dm:{dm_name}"), cfg).await
                {
                    Ok(f) => Rc::new(f),
                    Err(e) => {
                        drop(dm_guard);
                        return Err(e);
                    }
                };
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(dm_guard)),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // 1c. Raw block device / GPT partition slice (`/dev/vdNpM` or raw `/dev/vdN`)
            // carrying an `OSCOWB1\0` `BlockStore`, with simultaneous multi-subvolume reuse.
            if let Some(raw_dev) = device.as_ref().filter(|d| d.is_raw_block()) {
                let slot = source.strip_prefix("/dev/").ok_or(Errno::ENOTBLK)?;
                let existing_raw = active_raw_groups
                    .borrow()
                    .get(slot)
                    .and_then(std::rc::Weak::upgrade)
                    .filter(|g| !g.fs.is_closed());
                if let Some(group) = existing_raw {
                    if !ro && opts.excl {
                        return Err(Errno::EBUSY);
                    }
                    if !ro && group.fs.is_read_only() {
                        return Err(Errno::EROFS);
                    }
                    let target_subvol = cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                    let view = group.fs.open_subvol_view(&target_subvol)?;
                    let effective_ro = ro || group.fs.is_subvol_read_only(&target_subvol);
                    let root = view.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> = Rc::new(
                        crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&group.fs),
                            &target_subvol,
                        ),
                    );
                    let holder = Rc::clone(&group);
                    let mut mb = MountBacking::new(view, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(holder));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{target_subvol}"),
                    });
                }

                let rdev = vblk.registered_rdev(slot)?;
                let lease_guard = vblk.acquire_lease(&rdev, !ro)?;
                let mut magic = [0u8; 8];
                let has_magic = cowfs::read_raw_exact(&**raw_dev, 0, &mut magic)
                    .await
                    .is_ok()
                    && magic == cowfs::block_store::BLOCK_STORE_MAGIC;
                if !has_magic {
                    drop(lease_guard);
                    return Err(Errno::EINVAL);
                }
                let block_backing = match cowfs::VolumeDeviceBlockBacking::new(Rc::clone(raw_dev)) {
                    Ok(b) => Rc::new(b),
                    Err(e) => {
                        drop(lease_guard);
                        return Err(e);
                    }
                };
                let store = match cowfs::block_store::open_block_store(block_backing).await {
                    Ok(s) => Rc::new(s),
                    Err(e) => {
                        drop(lease_guard);
                        return Err(e);
                    }
                };
                let mode = if ro {
                    cowfs::CowFsOpenMode::ReadOnly
                } else {
                    cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                };
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::apply_mount_subvol_options(
                    cowfs::CowFsConfig::local_browser(clock)
                        .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                    &opts,
                );
                let fs = match cowfs::CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    store.volume_id(),
                    mode,
                    cfg,
                )
                .await
                {
                    Ok(f) => Rc::new(f),
                    Err(e) => {
                        drop(lease_guard);
                        return Err(e);
                    }
                };
                let active_subvol = fs.subvol().to_string();
                let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> = Rc::new(
                    crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(&fs),
                        &active_subvol,
                    ),
                );
                let group = Rc::new(ActiveBrowserBlockCowFs {
                    key: slot.to_string(),
                    fs: Rc::clone(&fs),
                    active_map: Rc::clone(&active_raw_groups),
                    _guard: Box::new(lease_guard),
                });
                active_raw_groups
                    .borrow_mut()
                    .insert(slot.to_string(), Rc::downgrade(&group));
                let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                    .with_volume_device(dev)
                    .with_on_release(move || drop(group));
                if effective_ro {
                    mb = mb.with_ceilings(true, false);
                }
                return Ok(vfs::MountedFs {
                    backing: Rc::new(mb),
                    root,
                    root_in_fs: format!("/{active_subvol}"),
                });
            }

            // 2. Read-only named snapshot mount (`snapshot:<vol>@<snap>`).
            if let Some(rest) = source.strip_prefix("snapshot:") {
                let (vol_str, snap_name) = rest.split_once('@').ok_or(Errno::EINVAL)?;
                if vol_str.is_empty()
                    || vol_str.contains(['/', '\0'])
                    || snap_name.is_empty()
                    || snap_name.contains(['/', '\0'])
                {
                    return Err(Errno::EINVAL);
                }
                let store = cowfs_ctx.borrow().store.clone().ok_or(Errno::ENODEV)?;
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::CowFsConfig::local_browser(clock)
                    .with_arena(cowtree::ArenaConfig::fixed_32mib())
                    .with_subvol(&opts.subvol);
                let fs = Rc::new(
                    cowfs::CowFs::open(
                        Rc::clone(&store),
                        store,
                        cowtree::VolumeId(vol_str.to_string()),
                        cowfs::CowFsOpenMode::Snapshot(snap_name.to_string()),
                        cfg,
                    )
                    .await?,
                );
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let fs_close = Rc::clone(&fs);
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || {
                            #[cfg(target_arch = "wasm32")]
                            wasm_bindgen_futures::spawn_local(async move {
                                let _ = fs_close.close_clean().await;
                            });
                            #[cfg(not(target_arch = "wasm32"))]
                            let _ = fs_close;
                        }),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // 3. Managed `/dev/vdN` or `volume:<uuid>` mount (reusing an active live `CowFs`
            //    via `open_subvol_view` when already mounted, e.g. `-o subvol=data`).
            let (volume_id, vd_tag) = if let Some(dev) = device {
                (dev.volume_id().to_string(), device_tag)
            } else if let Some(vol) = source.strip_prefix("volume:") {
                if vol.is_empty() || vol.contains(['/', '\0']) {
                    return Err(Errno::EINVAL);
                }
                let vd = vblk
                    .find_by_volume(vol)
                    .map(|(name, _)| vblk.registered_rdev(&name))
                    .transpose()?;
                (vol.to_string(), vd)
            } else {
                return Err(Errno::ENOTBLK);
            };

            let existing = cowfs_ctx
                .borrow()
                .active_volumes
                .get(&volume_id)
                .filter(|fs| !fs.is_closed())
                .cloned();
            if !ro && opts.excl && existing.is_some() {
                return Err(Errno::EBUSY);
            }
            if let Some(existing_fs) = existing.filter(|_| !ro) {
                if existing_fs.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let target_subvol = cowfs::resolve_mount_subvol_name(&existing_fs, &opts)?;
                let view = existing_fs.open_subvol_view(&target_subvol)?;
                let root = view.root();
                let effective_ro = ro || existing_fs.is_subvol_read_only(&target_subvol);
                let dev: Rc<dyn vfs::vblk::VolumeDevice> = Rc::new(
                    crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(&existing_fs),
                        &target_subvol,
                    ),
                );
                let mut backing =
                    MountBacking::new(view, vfs::FsType::Cowfs).with_volume_device(dev);
                if effective_ro {
                    backing = backing.with_ceilings(true, false);
                }
                // Increment secondary mount ref-count so unmounting `@` before `-o subvol=`
                // never closes the shared `CowFs` prematurely.
                let fs_key = Rc::as_ptr(&existing_fs) as usize;
                let tracked_secondary = {
                    let mut ctx = cowfs_ctx.borrow_mut();
                    if let Some(track) = ctx.mounted_secondary.get_mut(&fs_key) {
                        track.mount_count = track.mount_count.saturating_add(1);
                        true
                    } else {
                        false
                    }
                };
                if tracked_secondary {
                    let ctx_rel = Rc::clone(&cowfs_ctx);
                    let vblk_rel = Rc::clone(&vblk);
                    backing = backing.with_on_release(move || {
                        release_secondary_cowfs_mount(&ctx_rel, &vblk_rel, fs_key);
                    });
                }
                return Ok(vfs::MountedFs {
                    backing: Rc::new(backing),
                    root,
                    root_in_fs: if target_subvol == "@" {
                        "/".to_string()
                    } else {
                        format!("/{target_subvol}")
                    },
                });
            }

            #[cfg(test)]
            {
                let test_stores = {
                    let ctx = cowfs_ctx.borrow();
                    if ctx.store.is_none() {
                        ctx.test_mem_stores.clone()
                    } else {
                        None
                    }
                };
                if let Some((hs, ps)) = test_stores {
                    let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                    let cfg = cowfs::apply_mount_subvol_options(
                        cowfs::CowFsConfig::local_browser(clock)
                            .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                        &opts,
                    );
                    let open_mode = if ro {
                        cowfs::CowFsOpenMode::ReadOnly
                    } else {
                        cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                    };
                    let fs = Rc::new(
                        cowfs::CowFs::open(
                            hs,
                            ps,
                            cowtree::VolumeId(volume_id.clone()),
                            open_mode,
                            cfg,
                        )
                        .await?,
                    );
                    let active_subvol = fs.subvol().to_string();
                    let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                    let root = fs.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                        Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let mut backing =
                        MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                            .with_volume_device(dev);
                    if effective_ro {
                        backing = backing.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(backing),
                        root,
                        root_in_fs: if active_subvol == "@" {
                            "/".to_string()
                        } else {
                            format!("/{active_subvol}")
                        },
                    });
                }
            }

            let store = cowfs_ctx.borrow().store.clone().ok_or(Errno::ENODEV)?;
            let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
            let base_cfg = cowfs::apply_mount_subvol_options(
                cowfs::CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                &opts,
            );
            let (cfg, dirty_binder) = crate::cowfs_bridge::bind_dirty_flush_timer::<
                crate::cowfs_bridge::JsCowfsStore,
                crate::cowfs_bridge::JsCowfsStore,
            >(base_cfg);
            let open_mode = if ro {
                cowfs::CowFsOpenMode::ReadOnly
            } else {
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
            };
            let fs = Rc::new(
                cowfs::CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    cowtree::VolumeId(volume_id.clone()),
                    open_mode,
                    cfg,
                )
                .await?,
            );
            let dirty_guard = if ro {
                None
            } else {
                Some(dirty_binder.attach(&fs))
            };
            let fs_key = Rc::as_ptr(&fs) as usize;
            let root = fs.root();
            let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));

            {
                let mut ctx = cowfs_ctx.borrow_mut();
                if !ro {
                    ctx.active_volumes.insert(volume_id.clone(), Rc::clone(&fs));
                    if let Some(ref vd) = vd_tag {
                        let _ = vblk.replace_for_rdev(vd, Rc::clone(&dev));
                    }
                }
                ctx.mounted_secondary.insert(
                    fs_key,
                    CowfsMountTrack {
                        volume_id: volume_id.clone(),
                        vd_tag: if ro { None } else { vd_tag.clone() },
                        fs: Rc::clone(&fs),
                        mount_count: 1,
                        _dirty_guard: dirty_guard,
                    },
                );
            }

            let active_subvol = fs.subvol().to_string();
            let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
            let ctx_rel = Rc::clone(&cowfs_ctx);
            let vblk_rel = Rc::clone(&vblk);
            let mut backing = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                .with_volume_device(dev)
                .with_on_release(move || {
                    release_secondary_cowfs_mount(&ctx_rel, &vblk_rel, fs_key);
                });
            if effective_ro {
                backing = backing.with_ceilings(true, false);
            }
            Ok(vfs::MountedFs {
                backing: Rc::new(backing),
                root,
                root_in_fs: if active_subvol == "@" {
                    "/".to_string()
                } else {
                    format!("/{active_subvol}")
                },
            })
        })
    });
}

struct BrowserVfsIoHook {
    state: Rc<RefCell<crate::State>>,
}

impl VfsIoHook for BrowserVfsIoHook {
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
            let mut st = self.state.borrow_mut();
            st.table
                .pace_local_io(pid, dev_key, dir, bytes, 1, now_ms, nonblock)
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
        if let Ok(mut st) = self.state.try_borrow_mut() {
            let _ = st.table.record_local_io(pid, dev_key, dir, bytes);
        }
    }
}

struct BrowserCgroupBridge {
    state: Rc<RefCell<crate::State>>,
}

impl BrowserCgroupBridge {
    fn new(state: Rc<RefCell<crate::State>>) -> Self {
        Self { state }
    }
}

impl CgroupBridge for BrowserCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
        let st = self.state.borrow();
        let snap = st.table.cgroup_snapshot(path).map_err(|e| e.errno)?;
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
            .state
            .borrow()
            .table
            .cgroup_snapshot(path)
            .map_err(|e| e.errno)?
            .subtree_control)
    }

    fn direct_threads(&self, path: &str) -> vfs::Result<Vec<u32>> {
        self.state
            .borrow()
            .table
            .direct_tids_in_cgroup(path)
            .map_err(|e| e.errno)
    }

    fn list_children(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.state
            .borrow()
            .table
            .cgroup_children(path)
            .map_err(|e| e.errno)
    }

    fn create_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        self.state
            .borrow_mut()
            .table
            .cgroup_create(&cred.identity, None, path, None, None)
            .map_err(|e| e.errno)
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_remove_effects(&cred.identity, path)
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_set_effects(&cred.identity, path, key, value, crate::now_secs())
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_attach_effects(&cred.identity, pid, path)
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn chown_cgroup(
        &self,
        cred: &Cred,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> vfs::Result<()> {
        self.state
            .borrow_mut()
            .table
            .cgroup_chown(&cred.identity, path, uid, gid)
            .map_err(|e| e.errno)
    }
}

async fn construct_vfs(
    instance_id: &str,
    cloud_mount: Rc<CloudMountDriver>,
    state: Rc<RefCell<crate::State>>,
    gui_pinned_fds: Rc<RefCell<HashMap<u64, crate::gui_bridge::PinnedGuiFd>>>,
    opts: Option<BootVfsOptions>,
) -> vfs::Result<ConstructedVfs> {
    let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(js_now_timespec)));
    let vblk = Rc::new(VblkRegistry::new());
    let loop_reg = Rc::new(LoopRegistry::new());
    #[allow(clippy::arc_with_non_send_sync)]
    let dm_reg = Arc::new(DmCryptRegistry::new());
    let cowfs_ctx = Rc::new(RefCell::new(CowfsMountContext::default()));
    // Stage 1 local `tmpfs` `/` seeded with FHS mountpoints, merged-`/usr` symlinks, and
    // local `/etc/{passwd,group,shadow,sudoers}` (ZERO RootCloudDriver, ZERO network RPCs!).
    // `boot_cowfs_root` upgrades `/` to persistent browser-local `os-cowfs` via `switch_root`.
    let stage1_root = Rc::new(MemFs::new(
        FsId("tmpfs:stage1-root".to_string()),
        1,
        0,
        0,
        0o755,
        Box::new(js_now_timespec),
    ));
    let stage1_fs_weak = Rc::downgrade(&stage1_root);
    seed_local_stage1_memfs(&stage1_root).await?;
    let root_backing = Rc::new(MountBacking::new(
        stage1_root as Rc<dyn Filesystem>,
        vfs::FsType::TmpFs,
    ));
    let vfs = Vfs::boot(instance_id, root_backing.clone(), "tmpfs", factory.clone()).await?;
    install_vfs_proc_hooks(&vfs, &state);
    {
        let vfs_hook = vfs.clone();
        let state_hook = Rc::clone(&state);
        cloud_mount.set_on_lazy_mint(Rc::new(move |pid| {
            let info = state_hook.try_borrow().ok().and_then(|st| {
                st.table.proc(pid).map(|p| {
                    (
                        p.cred.identity.clone(),
                        p.cred.remote.as_ref().map(|r| r.token.clone()),
                    )
                })
            });
            if let Some((identity, token)) = info {
                let umask = vfs_hook
                    .process_fs_context(pid)
                    .map(|c| c.borrow().umask)
                    .unwrap_or(0o022);
                let _ = vfs_hook.set_cred(
                    pid,
                    Cred {
                        identity,
                        umask,
                        token,
                    },
                );
            }
        }));
    }
    let sys_ns = vfs.system_namespace();
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    // 1. `/usr` (`ImageFs`)
    let mounted_at = Timespec::from(js_now_timespec());
    let usr_fs_id = FsId("image:usr".to_string());
    let sizes = opts
        .as_ref()
        .and_then(|o| o.build_asset_sizes)
        .unwrap_or_else(default_asset_sizes);
    let blob_store = crate::release_v2::VerifiedAssetBlobStore;
    let has_composition = opts
        .as_ref()
        .is_some_and(|o| o.system_composition.is_some() || o.base_image.is_some());
    let usr_image = if let Some(base_json) = opts.as_ref().and_then(|o| o.base_image.as_ref()) {
        let base_img = image::Image::parse(base_json.as_bytes()).map_err(|_| Errno::EINVAL)?;
        let mut ext_imgs = Vec::new();
        if let Some(o) = opts.as_ref() {
            for ext_json in &o.extension_images {
                ext_imgs.push(image::Image::parse(ext_json.as_bytes()).map_err(|_| Errno::EINVAL)?);
            }
        }
        let entries = crate::release_v2::compose_system_image_entries(&base_img, &ext_imgs)
            .map_err(|_| Errno::EINVAL)?;
        ImageFs::new(usr_fs_id.clone(), true, mounted_at, entries, blob_store)?
    } else if let Some(comp_json) = opts.as_ref().and_then(|o| o.system_composition.as_ref()) {
        ImageFs::from_composition_json(usr_fs_id.clone(), true, mounted_at, comp_json, blob_store)?
    } else {
        ImageFs::from_build_assets_with_gui(
            usr_fs_id.clone(),
            sizes,
            mounted_at,
            blob_store,
            opts.as_ref().map(|o| &o.gui_asset_sizes),
        )
    };
    let mut usr_blob_paths = HashMap::new();
    // Only shortcut to unsigned `/usr/bin/*.wasm` HTTP build assets when NO verified Release v2
    // system composition is provided (Codex Finding #7). Verified releases read strictly through
    // `ImageFs` -> `VerifiedAssetBlobStore` -> OPFS with per-chunk SHA-256 verification.
    if !has_composition {
        for (bin_path, asset_url) in [
            ("/usr/bin/init", "/usr/bin/init.wasm"),
            ("/usr/bin/mountd", "/usr/bin/mountd.wasm"),
            ("/usr/bin/exportd", "/usr/bin/exportd.wasm"),
            ("/usr/bin/kubelet", "/usr/bin/kubelet.wasm"),
            ("/usr/bin/netd", "/usr/bin/netd.wasm"),
            ("/usr/bin/compositor", "/usr/bin/compositor.wasm"),
            ("/usr/bin/desktop-shell", "/usr/bin/desktop-shell.wasm"),
            ("/usr/bin/greeter", "/usr/bin/greeter.wasm"),
            ("/usr/bin/gui-sample-doc", "/usr/bin/gui-sample-doc.wasm"),
            (
                "/usr/bin/gui-sample-pixel",
                "/usr/bin/gui-sample-pixel.wasm",
            ),
            ("/usr/bin/osh", "/usr/bin/osh.wasm"),
            ("/usr/bin/terminal", "/usr/bin/terminal.wasm"),
            ("/usr/bin/files", "/usr/bin/files.wasm"),
            ("/usr/bin/mounts", "/usr/bin/mounts.wasm"),
            ("/usr/bin/settings", "/usr/bin/settings.wasm"),
            ("/usr/bin/editor", "/usr/bin/editor.wasm"),
            ("/usr/bin/preview", "/usr/bin/preview.wasm"),
            ("/usr/bin/present-app", "/usr/bin/present-app.wasm"),
            ("/usr/bin/sysmon", "/usr/bin/sysmon.wasm"),
            ("/usr/bin/supervise", "/usr/bin/supervise.wasm"),
            ("/usr/bin/dash", "/usr/bin/dash.wasm"),
            ("/usr/bin/coreutils", "/usr/bin/coreutils.wasm"),
            ("/usr/bin/utilities", "/usr/bin/utilities.wasm"),
        ] {
            if let Some(h) = usr_image.handle_at(bin_path) {
                usr_blob_paths.insert(h.node.ino, asset_url.to_string());
            }
        }
    }
    let usr_subroot = usr_image.handle_at("/usr").map(|h| (h, "/usr".to_string()));
    let usr_backing = Rc::new(
        MountBacking::new(Rc::new(usr_image), vfs::FsType::Image).with_ceilings(true, false),
    );
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        usr_backing,
        usr_subroot,
        "usr",
        "/usr",
        MountFlags {
            rdonly: true,
            nodev: true,
            ..MountFlags::default()
        },
        mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
        None,
    )
    .await?;

    // 2. `/proc` (`ProcFs` bound to `vfs.proc_bridge()` — 100% local rendering for all numeric
    // PIDs, `self`, `mounts`, and `uptime`; `BrowserProcFs` handles remote container job ids only
    // when a remote credential is attached).
    let proc_provider = BrowserProcProvider::new(Rc::clone(&state), Rc::clone(&cloud_mount));
    let proc_fs = Rc::new(ProcFs::new(
        FsId("proc".to_string()),
        mounted_at,
        proc_provider.clone(),
    ));
    proc_fs.bind_bridge(vfs.proc_bridge());
    let proc_wrapper = Rc::new(BrowserProcFs::new(
        FsId("proc".to_string()),
        proc_fs,
        proc_provider,
    ));
    let proc_backing = Rc::new(
        MountBacking::new(proc_wrapper as Rc<dyn Filesystem>, vfs::FsType::Proc)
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

    // 3. `/dev` (`DevTmpFs` + `LoopDeviceBackend<VblkDeviceBackend<JsDeviceBackend>>` with
    // instance-local devices only, including `/dev/loop-control` and `/dev/loop0..7`; remote
    // devices `archive`, `media`, `present`, `snd` require explicit credentialed `attach_remote`
    // per Contract §2.7) and `/dev/pts` (`DevPtsFs`).
    let tun_reg = Rc::new(TunRegistry::with_policy(
        Rc::new(crate::tun_bridge::BrowserTunSink),
        Rc::clone(&cloud_mount.active_pid),
        TunPolicy {
            allow_root_open: true,
        },
    ));
    let dev_fs = Rc::new(DevTmpFs::new(
        FsId("devtmpfs".to_string()),
        1,
        Box::new(js_now_timespec),
        TunDeviceBackend::new(
            GuiDeviceBackend::new(
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    LoopDeviceBackend::new(
                        (*loop_reg).clone(),
                        VblkDeviceBackend::with_registry(JsDeviceBackend, Rc::clone(&vblk)),
                    ),
                ),
                GuiDeviceRegistry::new(
                    Rc::new(crate::gui_bridge::BrowserGuiSink::new(gui_pinned_fds)),
                    Rc::clone(&cloud_mount.active_pid),
                ),
            ),
            tun_reg.clone(),
        ),
    ));
    dev_fs.register_gui_devices()?;
    dev_fs.register_loop_devices()?;
    loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::loopdev::LoopNodeManager>);
    dev_fs.register_dm_devices()?;
    dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::dmcrypt::DmNodeManager>);
    vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::vblk::VblkNodeSync>);
    dev_fs.register_tun_device()?;

    // 2b. `/sys` (`SysFs` backed by live `vblk`/`loop`/`dm`/`tun` registries) and `/sys/fs/cgroup`
    // (`CgroupFs` backed by live `LocalProcessTable` cgroup v2 hierarchy).
    {
        let sys_provider = RegistrySysFsProvider::new()
            .with_vblk(Rc::clone(&vblk))
            .with_loop((*loop_reg).clone())
            .with_dm(Arc::clone(&dm_reg))
            .with_tun(Rc::clone(&tun_reg));
        let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(BrowserCgroupBridge::new(Rc::clone(&state)));
        vfs.set_io_hook(Rc::new(BrowserVfsIoHook {
            state: Rc::clone(&state),
        }));
        let proc_threads_state = Rc::clone(&state);
        vfs.set_proc_threads_hook(Rc::new(move |pid: u32| {
            proc_threads_state.borrow().table.live_tids(pid)
        }));

        let sys_provider_mounter = sys_provider.clone();
        factory.register_system_mounter(vfs::FsType::SysFs, move |_cred, _src, _flags, _data| {
            let fs = Rc::new(new_sysfs(
                FsId("sysfs".to_string()),
                Timespec::from(js_now_timespec()),
                sys_provider_mounter.clone(),
            ));
            let root = fs.root();
            Ok(vfs::MountedFs {
                backing: Rc::new(MountBacking::new(fs, vfs::FsType::SysFs)),
                root,
                root_in_fs: "/".to_string(),
            })
        });
        let cg_bridge_mounter = Rc::clone(&cg_bridge);
        factory.register_system_mounter(
            vfs::FsType::Cgroup2,
            move |_cred, _src, _flags, _data| {
                let fs = Rc::new(CgroupFs::new(
                    FsId("cgroup2".to_string()),
                    Timespec::from(js_now_timespec()),
                    Rc::clone(&cg_bridge_mounter),
                ));
                let root = fs.root();
                Ok(vfs::MountedFs {
                    backing: Rc::new(MountBacking::new(fs, vfs::FsType::Cgroup2)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            },
        );
        let km_mounter = vfs.kern_mounts().clone();
        factory.register_system_mounter(vfs::FsType::DebugFs, move |_cred, _src, _flags, _data| {
            let fs = Rc::new(new_debugfs(
                FsId("debugfs".to_string()),
                Timespec::from(js_now_timespec()),
                Some(km_mounter.clone()),
            ));
            let root = fs.root();
            Ok(vfs::MountedFs {
                backing: Rc::new(MountBacking::new(fs, vfs::FsType::DebugFs)),
                root,
                root_in_fs: "/".to_string(),
            })
        });

        let sys_fs = Rc::new(new_sysfs(FsId("sysfs".to_string()), mounted_at, sys_provider));
        let sys_backing = Rc::new(MountBacking::new(
            sys_fs as Rc<dyn Filesystem>,
            vfs::FsType::SysFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            sys_backing,
            None,
            "sysfs",
            "/sys",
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

        let cg_fs = Rc::new(CgroupFs::new(
            FsId("cgroup2".to_string()),
            mounted_at,
            cg_bridge,
        ));
        let cg_backing = Rc::new(MountBacking::new(
            cg_fs as Rc<dyn Filesystem>,
            vfs::FsType::Cgroup2,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            cg_backing,
            None,
            "cgroup2",
            "/sys/fs/cgroup",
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

        let sec_fs = Rc::new(new_securityfs(FsId("securityfs".to_string()), mounted_at));
        let sec_backing = Rc::new(MountBacking::new(
            sec_fs as Rc<dyn Filesystem>,
            vfs::FsType::SecurityFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            sec_backing,
            None,
            "securityfs",
            "/sys/kernel/security",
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

        let dbg_fs = Rc::new(new_debugfs(
            FsId("debugfs".to_string()),
            mounted_at,
            Some(vfs.kern_mounts().clone()),
        ));
        let dbg_backing = Rc::new(MountBacking::new(
            dbg_fs as Rc<dyn Filesystem>,
            vfs::FsType::DebugFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            dbg_backing,
            None,
            "debugfs",
            "/sys/kernel/debug",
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
    }
    register_cowfs_mounter(
        &factory,
        Rc::clone(&vblk),
        Rc::clone(&loop_reg),
        Arc::clone(&dm_reg),
        Rc::clone(&cowfs_ctx),
        Rc::clone(&dev_fs),
        Rc::clone(&state),
        Rc::clone(&cloud_mount.active_pid),
    );
    {
        let active_pid = Rc::clone(&cloud_mount.active_pid);
        let st_hook = Rc::clone(&state);
        dev_fs.set_remote_open_hook(Rc::new(move |_cred, driver| {
            let Some(pid) = active_pid.get() else {
                // Page-scoped operation (e.g. built-in app / page API): permitted once attached.
                return Ok(());
            };
            if pid >= SCOPED_PAGE_PID_BASE {
                return Ok(());
            }
            let st = st_hook.try_borrow().map_err(|_| Errno::EACCES)?;
            let proc = st.table.proc(pid).ok_or(Errno::EACCES)?;
            if let Some(rem) = &proc.cred.remote {
                if !rem.scope.allows_device(driver) {
                    return Err(Errno::EACCES);
                }
                return Ok(());
            }
            if !proc.cred.cloud_access {
                return Err(Errno::EACCES);
            }
            Ok(())
        }));
    }
    let dev_backing = Rc::new(MountBacking::new(
        Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
        vfs::FsType::DevTmpFs,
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
        FsId("devpts".to_string()),
        1,
        Box::new(js_now_timespec),
        JsDeviceBackend,
    ));
    let pts_backing = Rc::new(MountBacking::new(
        Rc::clone(&dev_pts) as Rc<dyn Filesystem>,
        vfs::FsType::DevPts,
    ));
    vfs.mount_on_namespace(
        &sys_ns,
        &root_cred,
        pts_backing,
        None,
        "devpts",
        "/dev/pts",
        MountFlags {
            nosuid: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
        None,
    )
    .await?;

    // `/dev/shm` (`tmpfs` `01777`) & `/dev/mqueue` (`mqueue` `01777`).
    {
        let shm_fs = Rc::new(MemFs::new(
            FsId("tmpfs:shm".to_string()),
            90,
            0,
            0,
            0o1777,
            Box::new(js_now_timespec),
        ));
        let shm_root = shm_fs.root();
        let _ = shm_fs
            .setattr(
                &root_cred,
                &shm_root,
                &SetAttr {
                    mode: Some(0o1777),
                    ..SetAttr::default()
                },
            )
            .await;
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(shm_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/dev/shm",
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;

        let mq_fs = Rc::new(MqueueFs::new(FsId("mqueue".to_string()), mounted_at));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                mq_fs as Rc<dyn Filesystem>,
                vfs::FsType::Mqueue,
            )),
            None,
            "mqueue",
            "/dev/mqueue",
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
    }

    // 4. Instance-local `/run`, `/tmp` (`01777` sticky tmpfs, Contract §2.1), writable `/mnt`
    // (`0755 root:root`, `nosuid,nodev` carrier for `/mnt/{local,shared,public,sysroots}` on RO `/`,
    // `#1338` #2), `/mnt/local`, `/mnt/shared`, `/opt/private` (`MemFs` tmpfs carriers).
    crate::linux_boot::mount_writable_mnt_tmpfs(
        &vfs,
        "/mnt",
        "boot:mnt",
        Box::new(js_now_timespec),
    )
    .await?;
    for (idx, target, mode) in [
        (1u64, "/run", 0o755u16),
        (2u64, "/tmp", 0o1777u16),
        (3u64, "/mnt/local", 0o755u16),
        (4u64, "/mnt/shared", 0o755u16),
        (5u64, "/opt/private", 0o755u16),
    ] {
        let fs = Rc::new(MemFs::new(
            FsId(format!("tmpfs:boot:{idx}")),
            idx,
            0,
            0,
            mode,
            Box::new(js_now_timespec),
        ));
        if mode & 0o7000 != 0 {
            let root = fs.root();
            let _ = fs
                .setattr(
                    &root_cred,
                    &root,
                    &SetAttr {
                        mode: Some(mode),
                        ..SetAttr::default()
                    },
                )
                .await;
        }
        let backing = Rc::new(MountBacking::new(fs, vfs::FsType::TmpFs));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            backing,
            None,
            "tmpfs",
            target,
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;
    }

    // 4b. Lazy, strictly read-only `/mnt/public` view of server `/srv` (0 network RPCs at boot).
    {
        let _ = crate::cloud_session::ensure_dir_vfs(&vfs, "/mnt/public", 0o755).await;
        let pub_fs = Rc::new(crate::public_srv::PublicSrvFs::new());
        let pub_backing = Rc::new(MountBacking::new(pub_fs, vfs::FsType::ShareFs));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            pub_backing,
            None,
            "cloud-public",
            "/mnt/public",
            MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;
    }

    // Optional sysext / confext bind mounts from `boot_vfs`
    if let Some(o) = opts {
        for bm in o.bind_mounts {
            let mut mflags = mount_flags::MS_BIND;
            if bm.read_only {
                mflags |= mount_flags::MS_RDONLY;
            }
            let _ = vfs
                .mount(INIT, &bm.source, &bm.target, None, mflags, None)
                .await;
        }
    }

    Ok((
        vfs,
        dev_fs,
        dev_pts,
        vblk,
        loop_reg,
        dm_reg,
        cowfs_ctx,
        stage1_fs_weak,
        usr_fs_id,
        Rc::new(usr_blob_paths),
    ))
}

impl VfsRuntime {
    pub(crate) fn page_mount_pins(&self, sid: &str) -> BTreeSet<MountId> {
        let Some(session) = self.sessions.get(sid) else {
            return BTreeSet::new();
        };
        session
            .page_fds
            .values()
            .map(|fd| &fd.file)
            .chain(
                self.read_streams
                    .values()
                    .filter(|r| r.session_id == sid)
                    .map(|r| &r.file),
            )
            .filter_map(|file| file.mount_pin().map(|pin| pin.id()))
            .chain(session.delegated_uploads.values().map(|(_, pin)| pin.id()))
            .collect()
    }
    pub(crate) fn new_sync(
        instance_id: &str,
        state: Rc<RefCell<crate::State>>,
        current: Rc<RefCell<Actor>>,
        connector: Connector,
    ) -> Self {
        let id = if instance_id.is_empty() {
            "local-instance"
        } else {
            instance_id
        };
        let active_pid = Rc::new(Cell::new(None));
        let page_sudo = Rc::new(Cell::new(false));
        let cloud_mount = Rc::new(CloudMountDriver::new(
            Rc::clone(&state),
            current,
            connector,
            active_pid,
            page_sudo,
        ));
        let gui_pinned_fds = Rc::new(RefCell::new(HashMap::new()));
        let booted = now_or_never(construct_vfs(
            id,
            Rc::clone(&cloud_mount),
            state,
            Rc::clone(&gui_pinned_fds),
            None,
        ));
        let (
            vfs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            usr_fs_id,
            usr_blob_paths,
        ) = booted
            .expect("initial boot_vfs must resolve synchronously")
            .expect("initial boot_vfs must succeed");
        let mut proc_meta = HashMap::new();
        let mut init_meta = ProcessVfsMeta::with_cred(None, false, Cred::root());
        init_meta.supervisor = true;
        proc_meta.insert(INIT, init_meta);
        let homed_state = Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
        let account_cache_homed_fp = homed_account_fingerprint(&homed_state.borrow());
        Self {
            vfs,
            cloud_mount,
            extra_cloud_mounts: HashMap::new(),
            staged_publish_locks: HashMap::new(),
            root_cowfs: None,
            root_dirty_guard: None,
            dps_cowfs: Vec::new(),
            dps_dirty_guards: Vec::new(),
            ext_state: Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new())),
            homed_state,
            esp_cowfs: None,
            esp_mount_read_only: false,
            esp_dirty_guard: None,
            active_boot_entry: None,
            boot_policy: crate::linux_boot::BootPolicyCell::new(),
            boot_ctl: crate::boot_ctl::BootCtlState::new(),
            tpm_ctl: crate::tpm_ctl::BrowserTpmCtl::new(),
            stage1_failure: None,
            stage1_failure_errno: None,
            mounted_root: None,
            boot_profile: crate::boot_stage::BootProfile::default(),
            boot_stage: crate::boot_stage::BootStage::Stage1,
            recovery: None,
            banners: Vec::new(),
            last_shutdown: None,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            stage1_reclaimed_entries: 0,
            fsck_report: None,
            console_pid: None,
            console_pty: None,
            console_user: None,
            console_home: None,
            console_shell: None,
            usr_fs_id,
            usr_blob_paths,
            trusted_service_digests: HashMap::new(),
            sessions: HashMap::new(),
            session_begin_locks: HashMap::new(),
            pending_session_nss: BTreeMap::new(),
            next_pending_session_ns_id: 0,
            shared_user_mounts: BTreeMap::new(),
            guest_page: None,
            active_session_id: None,
            proc_meta,
            gui_pinned_fds,
            next_gui_pin_id: 1,
            cloud_exec_by_fs: HashMap::new(),
            exec_tickets: HashMap::new(),
            next_exec_ticket: 1,
            read_streams: HashMap::new(),
            next_read_stream: 1,
            lock_waits: HashMap::new(),
            unix_sock: Rc::new(RefCell::new(vfs::unix_sock::UnixSocketTable::new())),
            io_urings: Rc::new(RefCell::new(kernel::io_uring::IoUringTable::new())),
            io_uring_fds: Rc::new(RefCell::new(HashMap::new())),
            io_uring_accepted: Rc::new(RefCell::new(HashMap::new())),
            pending_sock_cleanup: crate::unix_sock_bridge::PendingSockCleanup::default(),
            uid_names: default_uid_names(),
            gid_names: default_gid_names(),
            negative_uid_names: HashSet::new(),
            negative_uid_order: VecDeque::new(),
            negative_gid_names: HashSet::new(),
            negative_gid_order: VecDeque::new(),
            account_cache_homed_fp,
            account_cache_etc_stamps: None,
            #[cfg(test)]
            account_cache_refresh_count: 0,
            next_tmp_id: 100,
            next_scoped_pid: SCOPED_PAGE_PID_BASE,
        }
    }

    pub(crate) fn clear_negative_account_caches(&mut self) {
        self.negative_uid_names.clear();
        self.negative_uid_order.clear();
        self.negative_gid_names.clear();
        self.negative_gid_order.clear();
        self.account_cache_etc_stamps = None;
    }

    pub(crate) fn remove_negative_uid(&mut self, uid: u32) {
        if self.negative_uid_names.remove(&uid) {
            self.negative_uid_order.retain(|&x| x != uid);
        }
    }

    pub(crate) fn remove_negative_gid(&mut self, gid: u32) {
        if self.negative_gid_names.remove(&gid) {
            self.negative_gid_order.retain(|&x| x != gid);
        }
    }

    fn alloc_exec_ticket(&mut self, entry: CachedExecTicket) -> vfs::Result<String> {
        // Tickets belong to pending launches, including every stage of one admission batch.
        if self.exec_tickets.len() >= abi::BATCH_MAX {
            return Err(Errno::EAGAIN);
        }
        let seq = self.next_exec_ticket;
        self.next_exec_ticket = self.next_exec_ticket.wrapping_add(1).max(1);
        let ticket = format!("xt:{seq}:{}", crate::random_hex(16)?);
        self.exec_tickets.insert(ticket.clone(), entry);
        Ok(ticket)
    }

    fn evict_mount_execs(&mut self, mount_id: MountId) {
        self.exec_tickets.retain(|_, v| v.mount_id != mount_id);
    }

    pub(crate) fn clear_exec_tickets(&mut self) {
        self.exec_tickets.clear();
    }

    fn alloc_tmp_id(&mut self) -> u64 {
        let id = self.next_tmp_id;
        self.next_tmp_id += 1;
        id
    }

    fn page_session(&self, sid: &str) -> Option<&SessionVfs> {
        if sid.is_empty() {
            self.guest_page.as_ref()
        } else {
            self.sessions.get(sid)
        }
    }

    fn page_session_mut(&mut self, sid: &str) -> Option<&mut SessionVfs> {
        if sid.is_empty() {
            self.guest_page.as_mut()
        } else {
            self.sessions.get_mut(sid)
        }
    }

    fn alloc_scoped_pid(&mut self) -> u32 {
        let pid = self.next_scoped_pid;
        self.next_scoped_pid = if pid >= 0x7fff_fff0 {
            SCOPED_PAGE_PID_BASE
        } else {
            pid + 1
        };
        pid
    }
}

pub(crate) struct RootCloudScope<F> {
    active_pid_cell: Rc<Cell<Option<u32>>>,
    page_sudo_cell: Rc<Cell<bool>>,
    active_pid: Option<u32>,
    page_sudo: bool,
    fut: F,
}

impl<F: std::future::Future> std::future::Future for RootCloudScope<F> {
    type Output = F::Output;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        struct Reset<'a> {
            active_pid_cell: &'a Cell<Option<u32>>,
            page_sudo_cell: &'a Cell<bool>,
            prev_pid: Option<u32>,
            prev_sudo: bool,
        }
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.active_pid_cell.set(self.prev_pid);
                self.page_sudo_cell.set(self.prev_sudo);
            }
        }
        // SAFETY: only `fut` is structurally pinned; the Rc/Cell/Option/bool fields are not.
        let this = unsafe { self.get_unchecked_mut() };
        let prev_pid = this.active_pid_cell.replace(this.active_pid);
        let prev_sudo = this.page_sudo_cell.replace(this.page_sudo);
        let _reset = Reset {
            active_pid_cell: &this.active_pid_cell,
            page_sudo_cell: &this.page_sudo_cell,
            prev_pid,
            prev_sudo,
        };
        unsafe { std::pin::Pin::new_unchecked(&mut this.fut) }.poll(cx)
    }
}

fn clean_mount_name(raw: &str) -> vfs::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 64
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(Errno::EINVAL);
    }
    Ok(trimmed.to_string())
}

fn parse_bounded_ioctl_payload(arg: &Value) -> std::result::Result<Vec<u8>, abi::Error> {
    let raw = if arg.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if raw.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    Ok(raw)
}

fn parse_fsck_req_for_archive_or_loop(
    raw_payload: &[u8],
    is_loop: bool,
) -> std::result::Result<abi::volume::CowfsFsckReq, abi::Error> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    let req: abi::volume::CowfsFsckReq = if raw_payload.is_empty() {
        abi::volume::CowfsFsckReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if (is_loop || req.archive) && (req.snapshot.is_some() || req.volume.is_some()) {
        return Err(Errno::EINVAL.into());
    }
    Ok(req)
}

fn parse_mkfs_req_for_dm(
    raw_payload: &[u8],
) -> std::result::Result<abi::volume::CowfsMkfsReq, abi::Error> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG.into());
    }
    let req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
        abi::volume::CowfsMkfsReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| abi::Error::from(Errno::EINVAL))?
    };
    if let Some(ref lbl) = req.label
        && (lbl.contains('\0') || lbl.len() > 64)
    {
        return Err(Errno::EINVAL.into());
    }
    if let Some(ref vol) = req.volume
        && (vol.is_empty() || vol.len() > 255 || vol.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL.into());
    }
    Ok(req)
}

async fn mkfs_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::CowfsMkfsReq,
    now: Timespec,
) -> std::result::Result<abi::volume::CowfsInfoResp, abi::Error> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY.into());
    }
    let format_res: std::result::Result<abi::volume::CowfsInfoResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(
            &dm_dev,
        )));
        let mut sb0_magic = [0u8; 8];
        let mut sb1_magic = [0u8; 8];
        let has_magic = dm_dev.data_size() >= cowfs::block_store::BLOCK_STORE_MIN_BYTES
            && (dm_dev
                .read_at(
                    cowfs::block_store::SUPERBLOCK_SLOT_0_OFFSET,
                    &mut sb0_magic,
                )
                .await
                .is_ok_and(|n| n == 8 && sb0_magic == cowfs::block_store::BLOCK_STORE_MAGIC)
                || dm_dev
                    .read_at(
                        cowfs::block_store::SUPERBLOCK_SLOT_1_OFFSET,
                        &mut sb1_magic,
                    )
                    .await
                    .is_ok_and(|n| n == 8 && sb1_magic == cowfs::block_store::BLOCK_STORE_MAGIC));

        let existing = cowfs::block_store::open_block_store(Rc::clone(&block_backing)).await;
        if !req.force {
            match &existing {
                Ok(_) | Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EEXIST),
                Err(Errno::ENOSPC) => return Err(Errno::ENOSPC),
                Err(Errno::EINVAL) => return Err(Errno::EINVAL),
                Err(_) if has_magic => return Err(Errno::EEXIST),
                Err(_) => {}
            }
        }

        let target_vol = match (&req.volume, &existing) {
            (Some(explicit), _) => cowtree::VolumeId(explicit.clone()),
            (None, Ok(store)) => store.volume_id(),
            (None, Err(_)) => cowtree::VolumeId(format!("dm:{dm_name}")),
        };
        let (store_rc, mut head) = match existing {
            Ok(store)
                if store.volume_id() == target_vol
                    && cowtree::HeadStore::read_head(&store, &target_vol)
                        .await
                        .is_ok() =>
            {
                let store_rc = Rc::new(store);
                let lease = cowtree::HeadStore::acquire_writer(
                    &*store_rc,
                    &target_vol,
                    cowtree::WriterMode::Exclusive,
                )
                .await?;
                let (new_head, initial_nodes) = cowfs::CowFs::<
                    cowfs::block_store::BlockStore<cowfs::block_store::DmCryptBlockBacking>,
                    cowfs::block_store::BlockStore<cowfs::block_store::DmCryptBlockBacking>,
                >::build_initial_volume_nodes_with_role(
                    target_vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )?;
                let head = cowtree::HeadStore::reformat_volume_with_lease(
                    &*store_rc,
                    lease,
                    &new_head,
                    &initial_nodes,
                )
                .await?;
                (store_rc, head)
            }
            _ => {
                let store_rc = Rc::new(
                    cowfs::block_store::format_block_store(
                        Rc::clone(&block_backing),
                        target_vol.clone(),
                    )
                    .await?,
                );
                let head = cowfs::CowFs::format_volume_with_role(
                    &*store_rc,
                    &*store_rc,
                    target_vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )
                .await?;
                (store_rc, head)
            }
        };
        if let Some(factory_reset) = req.repart_factory_reset {
            let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
            let fs = cowfs::CowFs::open(
                Rc::clone(&store_rc),
                Rc::clone(&store_rc),
                target_vol,
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                cowfs::CowFsConfig::local_browser(clock),
            )
            .await?;
            let stamp_res = async {
                fs.set_repart_factory_reset(factory_reset).await?;
                fs.commit_tx_group().await?;
                Ok::<_, Errno>(fs.current_head())
            }
            .await;
            let close_res = fs.close_clean().await;
            head = stamp_res?;
            close_res?;
        }
        dm_dev.sync_all().await?;
        Ok(abi::volume::CowfsInfoResp {
            snapshot: None,
            format_version: cowtree::COWFS_FORMAT_VERSION,
            volume: head.volume.0,
            root: cowtree::digest_to_hex(&head.root),
            incarnation: head.incarnation,
            fence: head.fence,
            epoch: head.epoch,
            writer_model: abi::contract::WriterModel::Local,
            durability: abi::contract::Durability::TreeCommit,
            read_only: false,
            parent_volume: None,
        })
    }
    .await;
    drop(dm_guard);
    format_res.map_err(abi::Error::from)
}

async fn repart_list_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
) -> std::result::Result<abi::volume::RepartListResp, abi::Error> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, false)?;
    let mounted = dm_dev.mount_count() > 1;
    let res: std::result::Result<abi::volume::RepartListResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(
            &dm_dev,
        )));
        let store = Rc::new(cowfs::block_store::open_block_store(block_backing).await?);
        let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
        let fs = cowfs::CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            store.volume_id(),
            cowfs::CowFsOpenMode::ReadOnly,
            cowfs::CowFsConfig::local_browser(clock).with_defer_orphan_reap(true),
        )
        .await?;
        let info_res = cowfs::ioctl::read_repart_volume_info_from_fs(&fs, mounted).await;
        let _ = fs.close_clean().await;
        let mut info = info_res?;
        if info.size_bytes == 0 {
            info.size_bytes = store.total_bytes();
        }
        info.read_only = dm_dev.read_only();
        Ok(abi::volume::RepartListResp {
            volumes: vec![info],
        })
    }
    .await;
    drop(dm_guard);
    res.map_err(abi::Error::from)
}

async fn repart_grow_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::RepartGrowReq,
) -> std::result::Result<abi::volume::RepartGrowResp, abi::Error> {
    req.validate()
        .map_err(|msg| abi::Error::because(Errno::EINVAL, msg))?;
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY.into());
    }
    let res: std::result::Result<abi::volume::RepartGrowResp, Errno> = async {
        let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(Arc::clone(
            &dm_dev,
        )));
        let store = Rc::new(cowfs::block_store::open_block_store(block_backing).await?);
        let old_total = store.total_bytes();
        let new_total = store.grow_to(req.new_size_bytes).await?;
        let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
        let fs = cowfs::CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            store.volume_id(),
            cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(clock),
        )
        .await?;
        let grow_res = async {
            fs.set_repart_size_bytes(new_total).await?;
            if let Some(rt) = req.repart_type {
                fs.set_repart_type(rt.as_str()).await?;
                if let Some(role) = rt.volume_role()
                    && fs.volume_role().await?.is_none()
                {
                    fs.setxattr(
                        &Cred::root(),
                        &fs.root(),
                        abi::volume::XATTR_COWFS_ROLE,
                        role.as_str().as_bytes(),
                        XattrFlags::empty(),
                    )
                    .await?;
                }
            }
            if let Some(ref uuid) = req.repart_uuid {
                fs.set_repart_uuid(uuid).await?;
            }
            if let Some(fr) = req.factory_reset {
                fs.set_repart_factory_reset(fr).await?;
            }
            fs.commit_tx_group().await?;
            let factory_reset = fs.repart_factory_reset().await?.unwrap_or(false);
            Ok::<_, Errno>(abi::volume::RepartGrowResp {
                volume: store.volume_id().0,
                old_size_bytes: old_total,
                new_size_bytes: new_total,
                grew: new_total > old_total,
                factory_reset,
            })
        }
        .await;
        let close_res = fs.close_clean().await;
        let resp = grow_res?;
        close_res?;
        dm_dev.sync_all().await?;
        Ok(resp)
    }
    .await;
    drop(dm_guard);
    res.map_err(abi::Error::from)
}

impl Kernel {
    /// Resolve PID 1's executable image (`/usr/bin/init` or Stage 1 `/init`) strictly from the
    /// mounted VFS. Returns `"asset": "/usr/bin/init.wasm"` only when running unsigned dev build
    /// assets (`usr_blob_paths` populated); when booted from a verified Release v2 composition or
    /// Stage 1 initramfs, reads chunk-verified bytes straight from VFS and issues a local exec
    /// ticket with ZERO HTTP fetches (Codex Findings #2 & #7).
    pub(crate) async fn resolve_init_exec(&self, init_path: &str) -> vfs::Result<Value> {
        let (vfs, usr_fs_id, usr_blob_paths) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                rt.usr_fs_id.clone(),
                Rc::clone(&rt.usr_blob_paths),
            )
        };
        // Fast path for unsigned dev build assets (`!usr_blob_paths.is_empty()`): avoid probing
        // the binary's 256-byte Wasm magic header over HTTP via `imageBlobRead` before `loader.js`
        // fetches the asset URL, which would double-fetch and hide HTTP error JSON bodies.
        // Verified Release v2 compositions leave `usr_blob_paths` empty and always take the
        // chunk-verified `resolve_exec` + OPFS path below.
        // LIVE E2E #1: unwrap unmodified lower-layer origin via `underlying_lower_origin` so
        // unmodified `/usr/bin/*` binaries under `systemd.volatile=yes` or `sysext` `OverlayFs`
        // keep their verified dev asset URL while volatile-modified or sysext-overridden binaries
        // NEVER do!
        if !usr_blob_paths.is_empty()
            && let Ok(vfs::walk::WalkResult::Found { pin, entry, .. }) = self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(INIT, StartAnchor::Root, init_path, abi::O_PATH),
                )
                .await
            && entry.metadata.file_type == abi::fs::FileType::File
            && (entry.metadata.mode & 0o111) != 0
            && !pin.effective_flags().noexec
        {
            let (origin_fs, origin_ino) = pin
                .fs()
                .underlying_lower_origin(entry.handle.node)
                .unwrap_or((entry.handle.fs.clone(), entry.handle.node));
            if origin_fs == usr_fs_id
                && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
            {
                return Ok(json!({
                    "asset": asset_url,
                    "path": init_path,
                }));
            }
        }
        let resolved = self
            .with_proc_scope(
                INIT,
                vfs.resolve_exec(INIT, init_path, vec![init_path.to_string()], None, false),
            )
            .await?;
        let (origin_fs, origin_ino) = resolved
            .pin
            .fs()
            .underlying_lower_origin(resolved.entry.handle.node)
            .unwrap_or((resolved.entry.handle.fs.clone(), resolved.entry.handle.node));
        if origin_fs == usr_fs_id
            && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
        {
            let _ = resolved.file.close().await;
            drain_releases(&vfs);
            return Ok(json!({
                "asset": asset_url,
                "path": resolved.resolved_path,
            }));
        }
        let size = resolved.entry.metadata.size;
        if size > abi::EXEC_MAX {
            let _ = resolved.file.close().await;
            drain_releases(&vfs);
            return Err(Errno::E2BIG);
        }
        let cap = usize::try_from(size).map_err(|_| Errno::E2BIG)?;
        let mut bytes = vec![0u8; cap];
        let mut off = 0usize;
        while off < bytes.len() {
            let chunk = (bytes.len() - off).min(256 * 1024);
            match resolved
                .file
                .read_at(&mut bytes[off..off + chunk], off as u64)
                .await
            {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(err) => {
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    return Err(err);
                }
            }
        }
        bytes.truncate(off);
        let provider = Rc::clone(resolved.pin.provider());
        let mount_id = resolved.pin.id();
        let resolved_path = resolved.resolved_path;
        let _ = resolved.file.close().await;
        drain_releases(&vfs);
        let digest = image::digest(&bytes);
        let actual_size = bytes.len() as u64;
        let ticket = self
            .vfs_rt
            .borrow_mut()
            .alloc_exec_ticket(CachedExecTicket {
                session_id: None,
                bytes: Some(bytes),
                mount_id,
                provider,
            })?;
        let local = json!({
            "digest": digest,
            "size": actual_size,
            "cloud": false,
        });
        Ok(json!({
            "path": resolved_path,
            "size": actual_size,
            "local": local,
            "localExec": local,
            "execTicket": ticket,
        }))
    }

    async fn fill_stat_names(&self, vfs: &Vfs, pid: u32, st: &mut abi::Stat) {
        self.fill_stat_names_inner(vfs, pid, st, None).await;
    }

    async fn fill_stat_names_inner(
        &self,
        vfs: &Vfs,
        _pid: u32,
        st: &mut abi::Stat,
        mut batch_checked_etc: Option<&mut bool>,
    ) {
        st.writing = None;
        let (missing_uid, missing_gid, homed_changed, cached_stamps) = {
            let rt = self.vfs_rt.borrow();
            let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
            let homed_changed = homed_fp != rt.account_cache_homed_fp;
            let missing_uid = st.user.is_empty() && !rt.uid_names.contains_key(&st.uid);
            let missing_gid = st.group.is_empty() && !rt.gid_names.contains_key(&st.gid);
            (
                missing_uid,
                missing_gid,
                homed_changed,
                rt.account_cache_etc_stamps,
            )
        };

        if homed_changed || missing_uid || missing_gid {
            let already_checked_etc = batch_checked_etc.as_deref().copied().unwrap_or(false);
            let (needs_refresh, stamps_for_refresh) = if homed_changed || cached_stamps.is_none() {
                (true, None)
            } else if already_checked_etc {
                (false, cached_stamps)
            } else {
                let current = read_etc_account_stamps(vfs).await;
                if let Some(checked) = batch_checked_etc.as_deref_mut() {
                    *checked = true;
                }
                (Some(current) != cached_stamps, Some(current))
            };

            if needs_refresh {
                let stamps_before = match stamps_for_refresh {
                    Some(s) => s,
                    None => read_etc_account_stamps(vfs).await,
                };
                self.refresh_local_account_caches(vfs).await;
                let mut rt = self.vfs_rt.borrow_mut();
                rt.clear_negative_account_caches();
                rt.account_cache_etc_stamps = Some(stamps_before);
                let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
                rt.account_cache_homed_fp = homed_fp;
                #[cfg(test)]
                {
                    rt.account_cache_refresh_count += 1;
                }
                if let Some(checked) = batch_checked_etc {
                    *checked = true;
                }
            }
        }

        let mut rt = self.vfs_rt.borrow_mut();
        if st.user.is_empty() {
            if let Some(name) = rt.uid_names.get(&st.uid).cloned() {
                rt.remove_negative_uid(st.uid);
                st.user = name;
            } else {
                if rt.account_cache_etc_stamps.is_some() {
                    let uid = st.uid;
                    let VfsRuntime {
                        negative_uid_names,
                        negative_uid_order,
                        ..
                    } = &mut *rt;
                    insert_negative_account_id(negative_uid_names, negative_uid_order, uid);
                }
                st.user = st.uid.to_string();
            }
        }
        if st.group.is_empty() {
            if let Some(name) = rt.gid_names.get(&st.gid).cloned() {
                rt.remove_negative_gid(st.gid);
                st.group = name;
            } else {
                if rt.account_cache_etc_stamps.is_some() {
                    let gid = st.gid;
                    let VfsRuntime {
                        negative_gid_names,
                        negative_gid_order,
                        ..
                    } = &mut *rt;
                    insert_negative_account_id(negative_gid_names, negative_gid_order, gid);
                }
                st.group = st.gid.to_string();
            }
        }
    }

    async fn fill_symlink_target(
        &self,
        vfs: &Vfs,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        st: &mut abi::Stat,
    ) {
        if st.link.is_none()
            && (st.mode & abi::S_IFMT) == abi::S_IFLNK
            && let Ok(target) = vfs.readlinkat(pid, anchor, path).await
        {
            st.link = Some(target);
        }
    }

    pub(crate) fn vfs_instance(&self) -> Option<Vfs> {
        Some(self.vfs_rt.borrow().vfs.clone())
    }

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

    pub(crate) async fn close_process_server_fds(&self, pid: u32) {
        if self.close_server_descriptors(pid, false).await.is_err() {
            let _ = self.close_server_descriptors(pid, false).await;
        }
        let guest_sfds: Vec<u32> = {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.guest_dev_fds
                    .drain()
                    .filter_map(|(_, g)| g.server_fd)
                    .collect()
            } else {
                Vec::new()
            }
        };
        for sfd in guest_sfds {
            let _ = self
                .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                .await;
        }
    }

    async fn guest_page_sys_call(&self, call: Call) -> std::result::Result<Value, abi::Error> {
        let mut res = page_sys_batch_with_session(
            Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: None,
                process: None,
            },
            None,
        )
        .await
        .map_err(abi::Error::from)?;
        res.pop()
            .ok_or_else(|| abi::Error::from(Errno::EIO))?
            .into_result()
    }

    async fn close_server_descriptors(&self, pid: u32, on_exec: bool) -> vfs::Result<()> {
        let closing: Vec<_> = {
            let rt = self.vfs_rt.borrow();
            rt.proc_meta
                .get(&pid)
                .into_iter()
                .flat_map(|meta| meta.server_fds.iter())
                .filter(|(_, e)| !on_exec || e.cloexec)
                .map(|(&fd, _)| fd)
                .collect()
        };
        let mut result = Ok(());
        for fd in closing {
            if let Err(e) = self.release_server_fd(pid, fd, false).await {
                result = Err(e.errno);
            }
        }
        result
    }

    pub(crate) async fn release_server_fd(
        &self,
        pid: u32,
        fd: u32,
        discard: bool,
    ) -> Result<Value, abi::Error> {
        let (sfd, sysroot, attenuated) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let table = &mut rt.proc_meta.get_mut(&pid).ok_or(Errno::EBADF)?.server_fds;
            let entry = table
                .get_mut(&fd)
                .filter(|e| !e.closing)
                .ok_or(Errno::EBADF)?;
            if Rc::strong_count(&entry.sfd) > 1 {
                table.remove(&fd);
                return Ok(Value::Null);
            }
            entry.closing = true;
            let tgt = entry.target.borrow();
            (
                tgt.effective_sfd,
                tgt.sysroot.clone(),
                entry.attenuated_token.clone(),
            )
        };
        let remote = FdRef::Fd(sfd);
        let call = if discard {
            Call::Discard { fd: remote }
        } else {
            Call::Close { fd: remote }
        };
        let is_attenuated = attenuated.is_some();
        let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        let result = match attenuated {
            Some((owner_pid, owner_tok)) => {
                self.forward_server_call_attenuated_on_sysroot(owner_pid, &owner_tok, call, sr_ref)
                    .await
            }
            None => {
                self.with_proc_scope(
                    pid,
                    self.forward_server_call_on_sysroot(pid, false, call, sr_ref),
                )
                .await
            }
        };
        let revoked_attenuated =
            is_attenuated && result.as_ref().is_err_and(|e| e.errno == Errno::EACCES);
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            if result.is_ok()
                || result.as_ref().is_err_and(|e| e.errno == Errno::EBADF)
                || revoked_attenuated
            {
                meta.server_fds.remove(&fd);
            } else if let Some(entry) = meta.server_fds.get_mut(&fd) {
                entry.closing = false;
            }
        }
        if revoked_attenuated {
            return Ok(Value::Null);
        }
        result
    }

    pub(crate) async fn vfs_process_exit_cleanup(&self, pid: u32, _token: Option<String>) {
        {
            let rt = self.vfs_rt.borrow();
            rt.dev_fs.backend().registry.process_exit(pid);
            rt.dev_fs.backend().inner().registry.process_exit(pid);
        }
        self.exports.release_process(pid).await;
        self.close_process_server_fds(pid).await;
        let (vfs, cloud_mount, waits, unix_sock) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let _ = rt.io_urings.borrow_mut().close_for_tgid(pid);
            {
                let urings = rt.io_urings.borrow();
                rt.io_uring_fds
                    .borrow_mut()
                    .retain(|id, _| urings.get(*id).is_some());
                rt.io_uring_accepted
                    .borrow_mut()
                    .retain(|(rid, _), _| urings.get(*rid).is_some());
            }
            rt.gui_pinned_fds
                .borrow_mut()
                .retain(|_, p| p.owner_pid != pid);
            rt.proc_meta.remove(&pid);
            let keys: Vec<(u32, u32)> = rt
                .lock_waits
                .keys()
                .filter(|(p, _)| *p == pid)
                .copied()
                .collect();
            let waits: Vec<_> = keys
                .into_iter()
                .filter_map(|k| rt.lock_waits.remove(&k))
                .collect();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.cloud_mount),
                waits,
                Rc::clone(&rt.unix_sock),
            )
        };
        let sock_cleanup = unix_sock.borrow_mut().release_process(pid);
        self.record_unix_sock_cleanup(sock_cleanup).await;
        for w in waits {
            w.cancel();
        }
        let _ = self
            .with_proc_scope(pid, async { vfs.exit_process(pid).await })
            .await;
        cloud_mount.set_cloud_access(pid, true);
    }

    /// Register a newly admitted local process in `Vfs` (`execs_of`) with ZERO network RPCs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_local_exec_in_vfs(
        &self,
        pid: u32,
        ppid: u32,
        identity: Identity,
        token: Option<String>,
        cwd: &str,
        session_id: Option<&str>,
        cloud_access: bool,
        service_grant_json: Option<&str>,
    ) -> Result<(), JsValue> {
        let cred = Cred {
            identity,
            umask: 0o022,
            token,
        };
        let grant = service_grant_json
            .map(serde_json::from_str::<ServiceGrantSpec>)
            .transpose()
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let (vfs, cloud, ns, sid) = {
            let rt = self.vfs_rt.borrow();
            let sid = session_id
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| rt.active_session_id.clone());
            let ns = match &grant {
                Some(g) => {
                    resolve_service_namespace_locked(
                        &rt.vfs,
                        &rt.sessions,
                        g,
                        cred.identity.id,
                        None,
                        sid.as_deref(),
                    )
                    .map_err(|e| vfs_js_err(e.errno, e.to_string()))?
                    .0
                }
                None => match &sid {
                    Some(id) => rt
                        .sessions
                        .get(id)
                        .map(|s| Rc::clone(&s.mnt_ns))
                        .unwrap_or_else(|| rt.vfs.system_namespace()),
                    None => rt.vfs.system_namespace(),
                },
            };
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), ns, sid)
        };
        cloud.set_cloud_access(pid, cloud_access);
        vfs.spawn_process(pid, ppid, cred.clone(), Some(Rc::clone(&ns)), None, None)
            .map_err(map_errno)?;
        self.vfs_rt.borrow_mut().proc_meta.insert(
            pid,
            ProcessVfsMeta::with_cred(sid, cloud_access, cred.clone()),
        );
        self.vfs_rt.borrow_mut().apply_device_grant(
            pid,
            ppid,
            grant.as_ref().map_or(&[][..], |g| &g.devices),
        );
        self.with_proc_scope(pid, async {
            if let Some(grant) = grant {
                for bind in &grant.bind_mounts {
                    apply_service_bind(&vfs, &ns, &cred, bind).await?;
                }
            }
            if !cwd.is_empty() && cwd != "/" {
                vfs.chdir(pid, cwd).await?;
            }
            Ok(())
        })
        .await
        .map_err(map_errno)?;
        Ok(())
    }

    /// Ensure `/run/user` (`0755`, root:root) and `/run/user/<uid>` (`0700`, `uid:gid`) exist
    /// for a login session so per-user daemons and GUI control sockets (`files.sock`,
    /// `mounts.sock`, `terminal.sock`, `desktop-actions.sock`) can bind immediately after account
    /// switching.
    async fn ensure_user_runtime_dir(vfs: &Vfs, uid: u32, gid: u32) {
        match vfs
            .statat(INIT, StartAnchor::Root, "/run/user", false)
            .await
        {
            Ok(st) if (st.mode & abi::S_IFMT) == abi::S_IFDIR && st.uid == 0 => {}
            Ok(_) => return,
            Err(_) => {
                if vfs
                    .mkdirat(INIT, StartAnchor::Root, "/run/user", 0o755)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
        let user_dir = format!("/run/user/{uid}");
        if vfs
            .statat(INIT, StartAnchor::Root, &user_dir, false)
            .await
            .is_err()
        {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, &user_dir, 0o700).await;
        }
        if let Ok(st) = vfs.statat(INIT, StartAnchor::Root, &user_dir, false).await
            && (st.mode & abi::S_IFMT) == abi::S_IFDIR
        {
            let _ = vfs
                .setattrat(
                    INIT,
                    StartAnchor::Root,
                    &user_dir,
                    &vfs::SetAttr {
                        uid: Some(uid),
                        gid: Some(gid),
                        mode: Some(0o700),
                        ..vfs::SetAttr::default()
                    },
                    false,
                )
                .await;
        }
    }

    /// Notify active sessions whose `MountNamespace` matches `target_ns_id` that mounts changed,
    /// pruning any user mounts that were detached (e.g. by CLI `umount`).
    pub(crate) fn notify_ns_changed(&self, target_ns_id: vfs::NamespaceId) {
        let mut notifications = Vec::new();
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let mut detached_mounts = Vec::new();
            for sess in rt.sessions.values_mut() {
                if sess.mnt_ns.borrow().id() == target_ns_id {
                    let ns = sess.mnt_ns.borrow();
                    sess.user_mounts.retain(|_, um| {
                        let live = ns.contains_mount(um.mount_id);
                        if !live {
                            detached_mounts.push(um.mount_id);
                        }
                        live
                    });
                    drop(ns);
                    sess.generation = sess.generation.wrapping_add(1);
                    notifications.push((sess.session_id.clone(), sess.generation));
                }
            }
            for mid in detached_mounts {
                rt.evict_mount_execs(mid);
            }
        }
        for (sid, generation) in notifications {
            emit_mounts_changed(&sid, generation);
        }
    }

    /// Collect every live cloned `MountNamespace` distinct from `vfs.system_namespace()` (active
    /// desktop/shell sessions, guest session, and any per-process cloned namespaces).
    pub(crate) fn collect_extra_namespaces(&self, vfs: &Vfs) -> Vec<Rc<RefCell<MountNamespace>>> {
        let sys_id = vfs.system_namespace().borrow().id();
        let mut seen = BTreeSet::new();
        seen.insert(sys_id);
        let mut out = Vec::new();
        {
            let rt = self.vfs_rt.borrow();
            for sess in rt.sessions.values() {
                let id = sess.mnt_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(&sess.mnt_ns));
                }
            }
            for pending_ns in rt.pending_session_nss.values() {
                let id = pending_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(pending_ns));
                }
            }
            if let Some(guest) = &rt.guest_page {
                let id = guest.mnt_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(&guest.mnt_ns));
                }
            }
        }
        let pids = self.state.borrow().table.all_pids();
        for p in pids {
            if let Ok(ns) = vfs.process_namespace(p) {
                let id = ns.borrow().id();
                if seen.insert(id) {
                    out.push(ns);
                }
            }
        }
        out
    }

    /// Notify `vfs.system_namespace()` and all supplied extra namespaces that mounts changed.
    pub(crate) fn notify_namespaces_changed(
        &self,
        vfs: &Vfs,
        extra_nss: &[Rc<RefCell<MountNamespace>>],
    ) {
        self.notify_ns_changed(vfs.system_namespace().borrow().id());
        for ns in extra_nss {
            self.notify_ns_changed(ns.borrow().id());
        }
    }

    fn collect_mount_ids(ns: &Rc<RefCell<MountNamespace>>) -> Vec<MountId> {
        ns.borrow().mounts().keys().copied().collect()
    }

    fn evict_detached_mount_ids(&self, ns: &Rc<RefCell<MountNamespace>>, before: Vec<MountId>) {
        let ns_b = ns.borrow();
        let gone: Vec<MountId> = before
            .into_iter()
            .filter(|mid| !ns_b.contains_mount(*mid))
            .collect();
        drop(ns_b);
        if !gone.is_empty() {
            let mut rt = self.vfs_rt.borrow_mut();
            for mid in gone {
                rt.evict_mount_execs(mid);
            }
        }
    }

    fn with_root_cloud_scope<F>(
        &self,
        active_pid: Option<u32>,
        page_sudo: bool,
        fut: F,
    ) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        RootCloudScope {
            active_pid_cell: Rc::clone(&cloud_mount.active_pid),
            page_sudo_cell: Rc::clone(&cloud_mount.page_sudo),
            active_pid,
            page_sudo,
            fut,
        }
    }

    pub(crate) fn with_proc_scope<F>(&self, pid: u32, fut: F) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        self.with_root_cloud_scope(Some(pid), false, fut)
    }

    /// Resolve which PID's `CloudFs` scope should execute a single-fd `kfd_*` I/O call.
    /// Ordinarily returns `pid`. For a `CloudFs` open reference transferred over `SCM_RIGHTS`
    /// (`U-10`) to a receiver without cloud scope, permits ONLY single-fd I/O under the
    /// originating sender's scope while the sender's originating token remains active and unrevoked.
    pub(crate) fn scope_pid_for_kfd(&self, pid: u32, kfd: u32) -> vfs::Result<u32> {
        let attenuated = {
            let rt = self.vfs_rt.borrow();
            let Some(meta) = rt.proc_meta.get(&pid) else {
                return Ok(pid);
            };
            meta.attenuated_kfds.get(&kfd).cloned()
        };
        let Some((origin_pid, origin_token)) = attenuated else {
            return Ok(pid);
        };
        let state = self.state.borrow();
        if let Some(ref tok) = origin_token {
            if state.pending_revocations.contains(tok) {
                return Err(Errno::EACCES);
            }
            let valid_owner = state.table.proc(origin_pid).is_some_and(|p| {
                p.state != abi::ProcState::Zombie
                    && p.cred.cloud_access
                    && p.cred.remote.as_ref().is_some_and(|r| r.token == *tok)
            });
            if !valid_owner {
                return Err(Errno::EACCES);
            }
        } else {
            let valid_owner = state
                .table
                .proc(origin_pid)
                .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
            if !valid_owner {
                return Err(Errno::EACCES);
            }
        }
        Ok(origin_pid)
    }

    pub(crate) async fn with_proc_scope_retry<T, F, Fut>(
        &self,
        pid: u32,
        mut make: F,
    ) -> vfs::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = vfs::Result<T>>,
    {
        let before_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let res = self.with_proc_scope(pid, make()).await;
        let after_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let hydrated = before_uid == Some(os_core::permissions::GUEST)
            && after_uid.is_some_and(os_core::permissions::is_guest_id);
        if hydrated || after_uid != before_uid {
            self.sync_vfs_proc_creds(pid);
            if hydrated {
                let other_pids: Vec<u32> = self
                    .state
                    .borrow()
                    .table
                    .all_pids()
                    .into_iter()
                    .filter(|&p| p != pid && p != 1)
                    .collect();
                for opid in other_pids {
                    self.sync_vfs_proc_creds(opid);
                }
            }
        }
        if hydrated && matches!(res, Err(Errno::EACCES | Errno::EPERM)) {
            return self.with_proc_scope(pid, make()).await;
        }
        res
    }

    pub(crate) fn with_page_scope<F>(&self, sudo: bool, fut: F) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        self.with_root_cloud_scope(None, sudo, fut)
    }
}

#[wasm_bindgen]
impl Kernel {
    // =========================================================================
    // 1. Boot, Login Session Lifecycle & User Mount Service
    // =========================================================================

    /// Re-initialize `system_mnt_ns` with optional composition / build asset options (ZERO RPCs).
    pub async fn boot_vfs(&self, opts_json: Option<String>) -> Result<(), JsValue> {
        let opts: Option<BootVfsOptions> = opts_json
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| serde_json::from_str(s).map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string())))
            .transpose()?;
        let (inst_id, cloud_mount) = {
            let state = self.state.borrow();
            let id = if state.namespace.is_empty() {
                if state.instance_id.is_empty() {
                    "local-instance".to_string()
                } else {
                    state.instance_id.clone()
                }
            } else {
                state.namespace.clone()
            };
            (id, Rc::clone(&self.vfs_rt.borrow().cloud_mount))
        };
        let gui_pinned_fds = Rc::new(RefCell::new(HashMap::new()));
        let (
            vfs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            dm_reg,
            cowfs_ctx,
            stage1_fs_weak,
            usr_fs_id,
            usr_blob_paths,
        ) = construct_vfs(
            &inst_id,
            cloud_mount,
            Rc::clone(&self.state),
            Rc::clone(&gui_pinned_fds),
            opts,
        )
        .await
        .map_err(map_errno)?;
        let (old_vfs, old_sessions, old_streams) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let old_vfs = std::mem::replace(&mut rt.vfs, vfs);
            rt.gui_pinned_fds.borrow_mut().clear();
            rt.gui_pinned_fds = gui_pinned_fds;
            rt.dev_fs = dev_fs;
            rt.dev_pts = dev_pts;
            rt.vblk = vblk;
            rt.loop_reg = loop_reg;
            rt.dm_reg = dm_reg;
            rt.cowfs_ctx = cowfs_ctx;
            rt.stage1_fs_weak = stage1_fs_weak;
            rt.stage1_reclaimed_entries = 0;
            rt.usr_fs_id = usr_fs_id;
            rt.usr_blob_paths = usr_blob_paths;
            rt.trusted_service_digests.clear();
            // LIVE E2E #2 + `R6-H9`: Reset boot-scoped policy, entry, extension, and homed state
            // across warm reboot (`remountRootForReboot` -> `boot_vfs` -> `boot_cowfs_root`) by
            // replacing the `Rc` handles themselves so any in-flight prior-boot async ioctl stays
            // strictly isolated to its orphaned `Rc` and cannot bypass the new boot's `op_lock`!
            rt.boot_policy.reset_for_reboot();
            rt.active_boot_entry = None;
            rt.boot_ctl.soft_reboot_plan = None;
            rt.boot_ctl.pending_soft_reboot_event = None;
            rt.boot_ctl.factory_reset_pending = false;
            rt.boot_ctl.soft_reboot_count = 0;
            rt.ext_state = Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new()));
            rt.homed_state = Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
            rt.clear_negative_account_caches();
            let homed_fp = homed_account_fingerprint(&rt.homed_state.borrow());
            rt.account_cache_homed_fp = homed_fp;
            rt.active_session_id = None;
            rt.exec_tickets.clear();
            rt.proc_meta.clear();
            let mut init_meta = ProcessVfsMeta::with_cred(None, false, Cred::root());
            init_meta.supervisor = true;
            rt.proc_meta.insert(INIT, init_meta);
            let mut old_sessions: Vec<_> = rt.sessions.drain().collect();
            rt.session_begin_locks.clear();
            rt.pending_session_nss.clear();
            if let Some(guest) = rt.guest_page.take() {
                old_sessions.push((String::new(), guest));
            }
            let old_streams: Vec<(u32, ReadStreamEntry)> = rt.read_streams.drain().collect();
            (old_vfs, old_sessions, old_streams)
        };
        for (_, stream) in old_streams {
            let _ = stream.file.close().await;
        }
        for (sid, mut sess) in old_sessions {
            if let Some(pid) = sess.page_proxy {
                let _ = self.exit(pid, 0, None, "mount-page").await;
                let _ = self.state.borrow_mut().table.reap_init_child(
                    "mount-page",
                    &sess.identity(),
                    pid,
                );
            }
            if let Some(pid) = sess.gui_session_helper {
                let _ = self.exit(pid, 0, None, "gui-session-helper").await;
                let _ = self.state.borrow_mut().table.reap_init_child(
                    "gui-session-helper",
                    &sess.identity(),
                    pid,
                );
            }
            for (_, (remote, _pin)) in sess.delegated_uploads.drain() {
                let _ = remote.close(false).await;
            }
            for (_, fd_entry) in sess.page_fds.drain() {
                let _ = fd_entry.file.close().await;
            }
            for (_, um) in sess.user_mounts {
                let _ = sess.mnt_ns.borrow_mut().detach_subtree(um.mount_id);
            }
            emit_mounts_changed(&sid, 0);
        }
        drain_releases(&old_vfs);
        Ok(())
    }

    /// Reconcile a session's mount namespace against ALL currently active `homed` mounts and
    /// `ext_state` hierarchy overlays (`R3-H7` + `R4-M13`), propagating any mount/reconcile error
    /// and returning `Errno::EAGAIN` if `mount_gen` fails to converge after 4 passes.
    async fn sync_active_homed_and_ext_mounts_on(
        &self,
        sess_ns: &Rc<RefCell<MountNamespace>>,
        session_id: Option<&str>,
    ) -> Result<(), Errno> {
        let (vfs, homed_state, ext_state) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.homed_state),
                Rc::clone(&rt.ext_state),
            )
        };
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let mut converged = false;
        for _ in 0..4 {
            let gen_before = (homed_state.borrow().mount_gen, ext_state.borrow().mount_gen);

            // 1. Reconcile active homed mounts onto `sess_ns`.
            let homed_mounts: Vec<(String, String, MountFlags, u64, Rc<MountBacking>)> = homed_state
                .borrow()
                .active_mounts
                .values()
                .map(|m| {
                    (
                        m.mount_point.clone(),
                        m.source_label.clone(),
                        m.mflags,
                        m.locked_flags,
                        Rc::clone(&m.backing),
                    )
                })
                .collect();
            for (mp, src_label, mflags, locked_flags, backing) in homed_mounts {
                let already = sess_ns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing));
                if !already {
                    vfs.mount_on_namespace(
                        sess_ns,
                        &root_cred,
                        backing,
                        None,
                        &src_label,
                        &mp,
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await?;
                }
            }

            // 2. Reconcile active/unmerged ext overlays (`/etc`, `/usr`, `/opt`) onto `sess_ns`.
            for hierarchy in ["/etc", "/usr", "/opt"] {
                crate::ext_bridge::sync_hierarchy_overlay_to_namespace(
                    &vfs,
                    &ext_state,
                    sess_ns,
                    hierarchy,
                )
                .await
                .map_err(|e| e.errno)?;
            }

            if let Some(sid) = session_id {
                let updated_baseline: BTreeSet<MountId> =
                    sess_ns.borrow().mounts().keys().copied().collect();
                if let Some(sess) = self.vfs_rt.borrow_mut().sessions.get_mut(sid) {
                    let user_ids: BTreeSet<MountId> =
                        sess.user_mounts.values().map(|u| u.mount_id).collect();
                    sess.baseline_mounts = updated_baseline
                        .into_iter()
                        .filter(|id| !user_ids.contains(id))
                        .collect();
                }
            }

            let gen_after = (homed_state.borrow().mount_gen, ext_state.borrow().mount_gen);
            if gen_after == gen_before {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(Errno::EAGAIN);
        }
        Ok(())
    }

    pub(crate) async fn session_begin_core(
        &self,
        session_id: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<(u64, u64), Errno> {
        if session_id.trim().is_empty() {
            return Err(Errno::EINVAL);
        }
        // `R3-M17`: Serialize concurrent `session_begin_core` calls for the same `session_id`
        // across all async setup steps so a second caller can never clobber an existing entry.
        struct SessionBeginLockCleanup<'a> {
            vfs_rt: &'a RefCell<VfsRuntime>,
            session_id: String,
            lock: Rc<Mutex<()>>,
        }
        impl Drop for SessionBeginLockCleanup<'_> {
            fn drop(&mut self) {
                if let Ok(mut rt) = self.vfs_rt.try_borrow_mut()
                    && rt
                        .session_begin_locks
                        .get(&self.session_id)
                        .is_some_and(|entry| Rc::ptr_eq(entry, &self.lock) && Rc::strong_count(entry) == 2)
                {
                    rt.session_begin_locks.remove(&self.session_id);
                }
            }
        }
        let begin_lock = {
            let mut rt = self.vfs_rt.borrow_mut();
            Rc::clone(
                rt.session_begin_locks
                    .entry(session_id.clone())
                    .or_insert_with(|| Rc::new(Mutex::new(()))),
            )
        };
        let begin_cleanup = SessionBeginLockCleanup {
            vfs_rt: &self.vfs_rt,
            session_id: session_id.clone(),
            lock: begin_lock,
        };
        let _begin_guard = begin_cleanup.lock.lock().await;

        let existing_ns = {
            let mut rt = self.vfs_rt.borrow_mut();
            let prev_active = rt.active_session_id.clone();
            let ns_opt = if let Some(existing) = rt.sessions.get_mut(&session_id) {
                if existing.uid != uid {
                    return Err(Errno::EACCES);
                }
                let prev_gid = existing.gid;
                let prev_groups = existing.groups.clone();
                existing.gid = gid;
                existing.groups = groups.iter().copied().collect();
                existing.groups.insert(gid);
                Some((
                    existing.mnt_ns.borrow().id().0,
                    existing.generation,
                    Rc::clone(&existing.mnt_ns),
                    prev_gid,
                    prev_groups,
                    prev_active,
                ))
            } else {
                None
            };
            if ns_opt.is_some() {
                rt.active_session_id = Some(session_id.clone());
            }
            ns_opt
        };
        if let Some((ns_id, generation, existing_mnt_ns, prev_gid, prev_groups, prev_active)) =
            existing_ns
        {
            let vfs = self.vfs_rt.borrow().vfs.clone();
            Self::ensure_user_runtime_dir(&vfs, uid, gid).await;
            let _ = self.ensure_cloud_fs_mounted_on(&existing_mnt_ns).await;
            if let Err(err) = Box::pin(
                self.sync_active_homed_and_ext_mounts_on(&existing_mnt_ns, Some(&session_id)),
            )
            .await
            {
                // `R5-M17`: Restore prior credentials and `active_session_id` on failed resume.
                let mut rt = self.vfs_rt.borrow_mut();
                if let Some(existing) = rt.sessions.get_mut(&session_id) {
                    existing.gid = prev_gid;
                    existing.groups = prev_groups;
                }
                if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                    rt.active_session_id = prev_active
                        .filter(|prev| prev == &session_id || rt.sessions.contains_key(prev));
                }
                return Err(err);
            }
            return Ok((ns_id, generation));
        }

        let (vfs, tmp_ids) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let ids = [rt.alloc_tmp_id(), rt.alloc_tmp_id(), rt.alloc_tmp_id()];
            (rt.vfs.clone(), ids)
        };
        Self::ensure_user_runtime_dir(&vfs, uid, gid).await;
        let sys_ns = vfs.system_namespace();
        let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
        // `R6-H3`: Register `sess_ns` immediately in `pending_session_nss` with an RAII guard so
        // `collect_extra_namespaces()` (and failed `activate_homed_user_dynamic` rollback) sweeps
        // it during every async mount/unmount below until `rt.sessions.insert` or error unwind!
        let mut pending_ns_guard =
            PendingSessionNsGuard::register(&self.vfs_rt, &sess_ns);
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let inherited_shared: Vec<String> = self
            .vfs_rt
            .borrow()
            .shared_user_mounts
            .keys()
            .cloned()
            .collect();
        for shared_target in &inherited_shared {
            let _ = vfs
                .unmount_on_namespace(&sess_ns, &root_cred, shared_target)
                .await;
        }

        for (tmp_id, target, mode) in [
            (tmp_ids[0], "/mnt/local", 0o700u16),
            (tmp_ids[1], "/mnt/shared", 0o755u16),
            (tmp_ids[2], "/opt/private", 0o700u16),
        ] {
            // Replace the inherited system tmpfs carrier in this session's mount namespace
            // instead of stacking a duplicate mount entry at the same path.
            let _ = vfs.unmount_on_namespace(&sess_ns, &root_cred, target).await;
            let fs = Rc::new(MemFs::new(
                FsId(format!("tmpfs:sess:{session_id}:{tmp_id}")),
                tmp_id,
                uid,
                gid,
                mode,
                Box::new(js_now_timespec),
            ));
            let backing = Rc::new(MountBacking::new(fs, vfs::FsType::TmpFs));
            vfs.mount_on_namespace(
                &sess_ns,
                &root_cred,
                backing,
                None,
                "tmpfs",
                target,
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        }

        let _ = self.ensure_cloud_fs_mounted_on(&sess_ns).await;
        self.ensure_shared_allow_other_mounts_on(&sess_ns).await;

        let ns_id = sess_ns.borrow().id().0;
        let baseline_mounts = sess_ns.borrow().mounts().keys().copied().collect();
        let mut group_set: BTreeSet<u32> = groups.into_iter().collect();
        group_set.insert(gid);
        if self.vfs_rt.borrow().guest_page.is_some() {
            self.session_end_core(String::new()).await;
        }
        let (raced_existing, prev_active_session_id) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let prev_active = rt.active_session_id.clone();
            if let Some(existing) = rt.sessions.get_mut(&session_id) {
                if existing.uid != uid {
                    return Err(Errno::EACCES);
                }
                let prev_gid = existing.gid;
                let prev_groups = existing.groups.clone();
                existing.gid = gid;
                existing.groups = group_set;
                let out = (
                    existing.mnt_ns.borrow().id().0,
                    existing.generation,
                    Rc::clone(&existing.mnt_ns),
                    prev_gid,
                    prev_groups,
                );
                rt.active_session_id = Some(session_id.clone());
                if let Some(tok) = pending_ns_guard.take_token() {
                    rt.pending_session_nss.remove(&tok);
                }
                (Some(out), prev_active)
            } else {
                rt.active_session_id = Some(session_id.clone());
                rt.sessions.insert(
                    session_id.clone(),
                    SessionVfs {
                        epoch: Rc::new(()),
                        page_proxy: None,
                        gui_session_helper: None,
                        session_id: session_id.clone(),
                        uid,
                        gid,
                        groups: group_set,
                        mnt_ns: Rc::clone(&sess_ns),
                        baseline_mounts,
                        generation: 1,
                        user_mounts: BTreeMap::new(),
                        pending_mounts: HashSet::new(),
                        page_fds: HashMap::new(),
                        delegated_uploads: HashMap::new(),
                        next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
                        next_page_fd: CLIENT_PAGE_FD_BASE,
                    },
                );
                if let Some(tok) = pending_ns_guard.take_token() {
                    rt.pending_session_nss.remove(&tok);
                }
                (None, prev_active)
            }
        };
        if let Some((ex_ns_id, ex_gen, ex_mnt_ns, prev_gid, prev_groups)) = raced_existing {
            if let Err(err) =
                Box::pin(self.sync_active_homed_and_ext_mounts_on(&ex_mnt_ns, Some(&session_id)))
                    .await
            {
                let mut rt = self.vfs_rt.borrow_mut();
                if let Some(existing) = rt.sessions.get_mut(&session_id) {
                    existing.gid = prev_gid;
                    existing.groups = prev_groups;
                }
                if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                    rt.active_session_id = prev_active_session_id
                        .filter(|prev| prev == &session_id || rt.sessions.contains_key(prev));
                }
                return Err(err);
            }
            return Ok((ex_ns_id, ex_gen));
        }
        // Re-check in case `cloud_sign_in`, `HOMED_IOC_ACTIVATE`, or `EXT_IOC_*` completed
        // while awaiting setup above (`R3-H7` + `R4-M13` + `R5-M17`). Roll back the new session
        // entry AND restore the predecessor `active_session_id` if mount reconciliation fails!
        let _ = self.ensure_cloud_fs_mounted_on(&sess_ns).await;
        if let Err(err) =
            Box::pin(self.sync_active_homed_and_ext_mounts_on(&sess_ns, Some(&session_id))).await
        {
            self.session_end_core(session_id).await;
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.active_session_id.is_none()
                && let Some(prev) = prev_active_session_id
                && rt.sessions.contains_key(&prev)
            {
                rt.active_session_id = Some(prev);
            }
            return Err(err);
        }
        emit_mounts_changed(&session_id, 1);
        Ok((ns_id, 1u64))
    }

    pub(crate) async fn session_end_core(&self, session_id: String) {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let removed = {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.active_session_id.as_deref() == Some(session_id.as_str()) {
                rt.active_session_id = None;
            }
            let streams: Vec<_> = rt
                .read_streams
                .extract_if(|_, entry| entry.session_id == session_id)
                .map(|(_, e)| e.file)
                .collect();
            rt.exec_tickets
                .retain(|_, ticket| ticket.session_id.as_deref() != Some(&session_id));
            let removed = if session_id.is_empty() {
                rt.guest_page.take()
            } else {
                rt.sessions.remove(&session_id)
            };
            let pending_teardown_guard = removed.as_ref().map(|sess| {
                PendingSessionNsGuard::register_locked(&self.vfs_rt, &mut rt, &sess.mnt_ns)
            });
            (removed, streams, pending_teardown_guard)
        };
        let _pending_teardown_guard = removed.2;
        for file in removed.1 {
            let _ = file.close().await;
        }
        let Some(mut sess) = removed.0 else {
            return;
        };
        if let Some(pid) = sess.page_proxy {
            let _ = self.exit(pid, 0, None, "mount-page").await;
            let _ =
                self.state
                    .borrow_mut()
                    .table
                    .reap_init_child("mount-page", &sess.identity(), pid);
        }
        if let Some(pid) = sess.gui_session_helper {
            let _ = self.exit(pid, 0, None, "gui-session-helper").await;
            let _ = self.state.borrow_mut().table.reap_init_child(
                "gui-session-helper",
                &sess.identity(),
                pid,
            );
        }
        for (_, (remote, _pin)) in sess.delegated_uploads.drain() {
            let _ = remote.close(false).await;
        }
        for (_, fd_entry) in sess.page_fds.drain() {
            if fd_entry.expected_size.is_some() || fd_entry.digest.is_some() || fd_entry.append {
                let _ = Self::discard_created_file(&fd_entry).await;
            }
            let _ = fd_entry.file.close().await;
        }
        let detached_ids: Vec<MountId> = sess.user_mounts.values().map(|u| u.mount_id).collect();
        for (_, um) in sess.user_mounts {
            let _ = sess.mnt_ns.borrow_mut().detach_subtree(um.mount_id);
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            for mid in detached_ids {
                rt.evict_mount_execs(mid);
            }
        }
        drain_releases(&vfs);
        emit_mounts_changed(&session_id, 0);
    }

    /// Derive or resume a private `MountNamespace` for login session `session_id`.
    pub async fn session_begin(
        &self,
        session_id: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<JsValue, JsValue> {
        let (ns_id, generation) = self
            .session_begin_core(session_id, uid, gid, groups)
            .await
            .map_err(|e| match e {
                Errno::EINVAL => vfs_js_err(Errno::EINVAL, "session_id is required"),
                Errno::EACCES => {
                    vfs_js_err(Errno::EACCES, "session_id is already bound to a different uid")
                }
                other => map_errno(other),
            })?;
        json_to_js(&json!({ "nsId": ns_id, "generation": generation }))
    }

    pub fn set_active_session(&self, session_id: Option<String>) {
        self.vfs_rt.borrow_mut().active_session_id = session_id.filter(|s| !s.is_empty());
    }

    /// Tear down login session `session_id` and detach all its user mounts cleanly.
    pub async fn session_end(&self, session_id: String) -> Result<(), JsValue> {
        self.session_end_core(session_id).await;
        Ok(())
    }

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

    async fn attach_shared_mount_on_ns(
        &self,
        vfs: &Vfs,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
        entry: &SharedUserMount,
    ) {
        let spid = self.vfs_rt.borrow_mut().alloc_scoped_pid();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        if vfs
            .spawn_process(spid, INIT, root_cred.clone(), Some(Rc::clone(ns)), None, None)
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
    async fn build_private_extension_backing(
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

    async fn resolve_page_creds(
        &self,
        vfs: &Vfs,
        session_id: &str,
        umask: u16,
        requested_sudo: bool,
    ) -> vfs::Result<(Rc<RefCell<MountNamespace>>, Cred, bool)> {
        if session_id.is_empty() {
            if requested_sudo {
                return Err(Errno::EPERM);
            }
            let guest = Identity::guest();
            let mut rt = self.vfs_rt.borrow_mut();
            rt.guest_page.get_or_insert_with(|| SessionVfs {
                epoch: Rc::new(()),
                page_proxy: None,
                gui_session_helper: None,
                session_id: String::new(),
                uid: guest.id,
                gid: guest.group,
                groups: guest.groups,
                mnt_ns: vfs.system_namespace(),
                baseline_mounts: BTreeSet::new(),
                generation: 0,
                user_mounts: BTreeMap::new(),
                pending_mounts: HashSet::new(),
                page_fds: HashMap::new(),
                delegated_uploads: HashMap::new(),
                next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
                next_page_fd: CLIENT_PAGE_FD_BASE,
            });
            return Ok((
                vfs.system_namespace(),
                Cred {
                    identity: Identity::guest(),
                    umask,
                    token: None,
                },
                false,
            ));
        }
        let (mnt_ns, mut cred, sess_uid, vfs) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt.sessions.get(session_id).ok_or(Errno::ENOENT)?;
            (
                Rc::clone(&sess.mnt_ns),
                sess.cred(umask),
                sess.uid,
                rt.vfs.clone(),
            )
        };
        if !requested_sudo {
            return Ok((mnt_ns, cred, false));
        }
        // Validate local sudo authorization strictly against local `/etc/sudoers` +
        // `sudo_timestamps` (ZERO network RPCs!).
        if !self.check_local_sudo_authorized(&vfs, sess_uid).await? {
            return Err(Errno::EPERM);
        }
        cred.identity = Identity::root();
        Ok((mnt_ns, cred, true))
    }

    /// Execute a page `abi::Batch` (`POST /api/sys` filesystem calls from `Files` / `shell.rs` /
    /// `upload.mjs`) inside `session_id`'s `MountNamespace`.
    pub async fn vfs_sys(
        &self,
        session_id: String,
        batch_json: String,
        fd_epoch: Option<String>,
    ) -> Result<String, JsValue> {
        let batch: Batch = serde_json::from_str(&batch_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let umask = batch.umask.unwrap_or(0o022);
        let requested_sudo = batch.sudo;

        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let spid = rt.alloc_scoped_pid();
            (rt.vfs.clone(), spid)
        };
        let (mnt_ns, mut cred, effective_sudo) = self
            .resolve_page_creds(&vfs, &session_id, umask, requested_sudo)
            .await
            .map_err(map_errno)?;
        cred.umask = umask;

        vfs.spawn_process(
            scoped_pid,
            INIT,
            cred.clone(),
            Some(Rc::clone(&mnt_ns)),
            None,
            None,
        )
        .map_err(map_errno)?;

        let results = self
            .with_page_scope(effective_sudo, async {
                let results = self
                    .execute_batch_on_pid(
                        &vfs,
                        scoped_pid,
                        Some(session_id.as_str()),
                        fd_epoch.as_deref(),
                        batch.calls,
                        effective_sudo,
                        batch.umask.is_none(),
                        cred.identity.id,
                        cred.umask,
                    )
                    .await;
                let _ = vfs.exit_process(scoped_pid).await;
                results
            })
            .await;
        serde_json::to_string(&abi::Results { results })
            .map_err(|e| vfs_js_err(Errno::EIO, e.to_string()))
    }

    /// Open a streaming read handle for page `/api/file?path=...`, probing size-0 virtual files
    /// (such as `/proc/*`) cleanly and validating HTTP `Range` bounds.
    pub async fn vfs_open_read(
        &self,
        session_id: String,
        path: String,
        range_start: Option<u64>,
        range_end: Option<u64>,
        head_only: bool,
    ) -> Result<JsValue, JsValue> {
        crate::cloudfs::clear_last_page_error();
        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            (rt.vfs.clone(), rt.alloc_scoped_pid())
        };
        let (mnt_ns, cred, _) = self
            .resolve_page_creds(&vfs, &session_id, 0o022, false)
            .await
            .map_err(map_errno)?;

        let epoch = self
            .vfs_rt
            .borrow()
            .page_session(&session_id)
            .ok_or_else(|| map_errno(Errno::ESTALE))?
            .epoch
            .clone();
        vfs.spawn_process(scoped_pid, INIT, cred, Some(mnt_ns), None, None)
            .map_err(map_errno)?;
        enum OpenReadOut {
            Range416 {
                total_size: u64,
            },
            Inline {
                status: u16,
                total_size: u64,
                content_range: Option<String>,
                content_type: &'static str,
                bytes: Vec<u8>,
            },
            Stream {
                status: u16,
                total_size: u64,
                content_range: Option<String>,
                content_type: &'static str,
                file_ref: FileRef,
                offset: u64,
                remaining: u64,
            },
        }
        let content_type = content_type_for_path(&path);
        let out = self
            .with_page_scope(false, async {
                let res = async {
                    let (file_ref, entry) = vfs
                        .open_file(scoped_pid, StartAnchor::Root, &path, abi::O_RDONLY, 0)
                        .await?;
                    if !entry.metadata.is_file() {
                        let _ = file_ref.close().await;
                        return Err(if entry.metadata.is_dir() {
                            Errno::EISDIR
                        } else {
                            Errno::EACCES
                        });
                    }
                    let mut total_size = file_ref.metadata().await?.size;
                    if total_size == 0 {
                        // Virtual files (`/proc/*`, dynamic synthetic nodes) report size 0 until read.
                        let mut probe = vec![0u8; 64 * 1024];
                        let read = file_ref.read_at(&mut probe, 0).await;
                        let _ = file_ref.close().await;
                        let n = read?;
                        drain_releases(&vfs);
                        total_size = n as u64;
                        if total_size == 0 {
                            if range_start.is_some() {
                                return Ok(OpenReadOut::Range416 { total_size: 0 });
                            }
                            return Ok(OpenReadOut::Inline {
                                status: 200,
                                total_size: 0,
                                content_range: None,
                                content_type,
                                bytes: Vec::new(),
                            });
                        }
                        if let Some(start) = range_start {
                            let last = total_size - 1;
                            let end = range_end.unwrap_or(last).min(last);
                            if start >= total_size || start > end {
                                return Ok(OpenReadOut::Range416 { total_size });
                            }
                            let slice = if head_only {
                                Vec::new()
                            } else {
                                probe[start as usize..=(end as usize)].to_vec()
                            };
                            return Ok(OpenReadOut::Inline {
                                status: 206,
                                total_size,
                                content_range: Some(format!("bytes {start}-{end}/{total_size}")),
                                content_type,
                                bytes: slice,
                            });
                        }
                        return Ok(OpenReadOut::Inline {
                            status: 200,
                            total_size,
                            content_range: None,
                            content_type,
                            bytes: if head_only {
                                Vec::new()
                            } else {
                                probe[..n].to_vec()
                            },
                        });
                    }

                    let (status, start, remaining, content_range) = match range_start {
                        Some(start) => {
                            let last = total_size - 1;
                            let end = range_end.unwrap_or(last).min(last);
                            if start >= total_size || start > end {
                                let _ = file_ref.close().await;
                                drain_releases(&vfs);
                                return Ok(OpenReadOut::Range416 { total_size });
                            }
                            (
                                206u16,
                                start,
                                end - start + 1,
                                Some(format!("bytes {start}-{end}/{total_size}")),
                            )
                        }
                        None => (200u16, 0u64, total_size, None),
                    };
                    if head_only || remaining == 0 {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Ok(OpenReadOut::Inline {
                            status,
                            total_size,
                            content_range,
                            content_type,
                            bytes: Vec::new(),
                        });
                    }
                    Ok(OpenReadOut::Stream {
                        status,
                        total_size,
                        content_range,
                        content_type,
                        file_ref,
                        offset: start,
                        remaining,
                    })
                }
                .await;
                let _ = vfs.exit_process(scoped_pid).await;
                res
            })
            .await
            .map_err(map_errno)?;

        let result_obj = js_sys::Object::new();
        match out {
            OpenReadOut::Range416 { total_size } => {
                let _ =
                    js_sys::Reflect::set(&result_obj, &"status".into(), &JsValue::from_f64(416.0));
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
            }
            OpenReadOut::Inline {
                status,
                total_size,
                content_range,
                content_type,
                bytes,
            } => {
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"status".into(),
                    &JsValue::from_f64(f64::from(status)),
                );
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
                if let Some(cr) = content_range {
                    let _ = js_sys::Reflect::set(&result_obj, &"contentRange".into(), &cr.into());
                }
                let _ =
                    js_sys::Reflect::set(&result_obj, &"contentType".into(), &content_type.into());
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"inlineBytes".into(),
                    &js_sys::Uint8Array::from(bytes.as_slice()).into(),
                );
            }
            OpenReadOut::Stream {
                status,
                total_size,
                content_range,
                content_type,
                file_ref,
                offset,
                remaining,
            } => {
                let alloc_stream = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    if !rt
                        .page_session(&session_id)
                        .is_some_and(|s| Rc::ptr_eq(&s.epoch, &epoch))
                    {
                        Err(Errno::EBADF)
                    } else if rt.read_streams.len() >= READ_STREAM_MAX {
                        Err(Errno::EMFILE)
                    } else {
                        let mut id = rt.next_read_stream;
                        while id == 0 || rt.read_streams.contains_key(&id) {
                            id = id.wrapping_add(1).max(1);
                        }
                        rt.next_read_stream = id.wrapping_add(1).max(1);
                        rt.read_streams.insert(
                            id,
                            ReadStreamEntry {
                                session_id,
                                file: file_ref.clone(),
                                offset,
                                remaining,
                            },
                        );
                        Ok(id)
                    }
                };
                let stream_id = match alloc_stream {
                    Ok(id) => id,
                    Err(Errno::EBADF) => {
                        file_ref.close().await.map_err(map_errno)?;
                        return Err(map_errno(Errno::EBADF));
                    }
                    Err(err) => {
                        let _ = file_ref.close().await;
                        return Err(map_errno(err));
                    }
                };
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"status".into(),
                    &JsValue::from_f64(f64::from(status)),
                );
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"totalSize".into(),
                    &JsValue::from_f64(total_size as f64),
                );
                if let Some(cr) = content_range {
                    let _ = js_sys::Reflect::set(&result_obj, &"contentRange".into(), &cr.into());
                }
                let _ =
                    js_sys::Reflect::set(&result_obj, &"contentType".into(), &content_type.into());
                let _ = js_sys::Reflect::set(
                    &result_obj,
                    &"streamId".into(),
                    &JsValue::from_f64(f64::from(stream_id)),
                );
            }
        }
        Ok(result_obj.into())
    }

    pub async fn vfs_read_stream_chunk(
        &self,
        session_id: String,
        stream_id: u32,
        max_bytes: Option<u32>,
    ) -> Result<Vec<u8>, JsValue> {
        let (file, offset, remaining) = {
            let rt = self.vfs_rt.borrow();
            let entry = rt
                .read_streams
                .get(&stream_id)
                .filter(|e| e.session_id == session_id)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            (entry.file.clone(), entry.offset, entry.remaining)
        };
        if remaining == 0 {
            self.vfs_close_read_stream(session_id, stream_id).await?;
            return Ok(Vec::new());
        }
        let max_req = (max_bytes.unwrap_or(256 * 1024) as usize).clamp(1, 4 * 1024 * 1024);
        let to_read = remaining.min(max_req as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let res = self
            .with_page_scope(false, file.read_at(&mut buf, offset))
            .await;
        match res {
            Ok(0) => {
                let _ = self.vfs_close_read_stream(session_id, stream_id).await;
                Ok(Vec::new())
            }
            Ok(n) => {
                buf.truncate(n);
                let mut rt = self.vfs_rt.borrow_mut();
                {
                    let entry = rt
                        .read_streams
                        .get_mut(&stream_id)
                        .filter(|e| {
                            e.session_id == session_id && e.file.ptr_eq(&file) && e.offset == offset
                        })
                        .ok_or_else(|| map_errno(Errno::EBADF))?;
                    entry.offset = entry.offset.saturating_add(n as u64);
                    entry.remaining = entry.remaining.saturating_sub(n as u64);
                }
                Ok(buf)
            }
            Err(err) => {
                let _ = self.vfs_close_read_stream(session_id, stream_id).await;
                Err(map_errno(err))
            }
        }
    }

    pub async fn vfs_close_read_stream(
        &self,
        session_id: String,
        stream_id: u32,
    ) -> Result<(), JsValue> {
        let removed = {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt
                .read_streams
                .get(&stream_id)
                .is_some_and(|e| e.session_id != session_id)
            {
                return Err(map_errno(Errno::EBADF));
            }
            rt.read_streams.remove(&stream_id)
        };
        if let Some(entry) = removed {
            let _ = self.with_page_scope(false, entry.file.close()).await;
        }
        Ok(())
    }

    /// Write an upload chunk to a client-side page upload `fd` (`>= 0x4000_0000`).
    pub async fn vfs_pwrite_chunk(
        &self,
        session_id: String,
        fd: u32,
        offset: u64,
        bytes: &[u8],
        chunk_index: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        crate::cloudfs::clear_last_page_error();
        let (entry, cred) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            let entry = sess
                .page_fds
                .get(&fd)
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            (entry.clone(), sess.cred(0o022))
        };
        let offset = match chunk_index {
            Some(idx) => idx
                .checked_mul(entry.chunk_size)
                .ok_or_else(|| map_errno(Errno::EFBIG))?,
            None => offset,
        };
        let written = self
            .with_page_scope(false, entry.write(&cred, bytes, offset))
            .await
            .map_err(map_errno)?;
        json_to_js(&json!({ "written": written }))
    }

    pub async fn vfs_fstat_fd(&self, session_id: String, fd: u32) -> Result<JsValue, JsValue> {
        let (file_ref, cred) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "no active session"))?;
            let file = sess
                .page_fds
                .get(&fd)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "bad file descriptor"))?
                .file
                .clone();
            (file, sess.cred(0o022))
        };
        let meta = self
            .with_page_scope(false, file_ref.metadata_as(&cred))
            .await
            .map_err(map_errno)?;
        let mut st = vfs::stat::stat(file_ref.fs().id(), file_ref.handle().node, &meta);
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_page_scope(
            false,
            self.fill_stat_names(&vfs, SCOPED_PAGE_PID_BASE, &mut st),
        )
        .await;
        json_to_js(&json!(st))
    }

    pub async fn vfs_fsync_fd(
        &self,
        session_id: String,
        fd: u32,
        data_only: bool,
    ) -> Result<(), JsValue> {
        let file_ref = {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(&session_id)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "no active session"))?;
            sess.page_fds
                .get(&fd)
                .ok_or_else(|| vfs_js_err(Errno::EBADF, "bad file descriptor"))?
                .file
                .clone()
        };
        let res = self
            .with_page_scope(false, async {
                if data_only {
                    file_ref.sync_data().await
                } else {
                    file_ref.sync_all().await
                }
            })
            .await;
        res.map_err(map_errno)
    }

    pub async fn vfs_ftruncate_fd(
        &self,
        session_id: String,
        fd: u32,
        size: u64,
    ) -> Result<(), JsValue> {
        let entry = self
            .vfs_rt
            .borrow()
            .page_session(&session_id)
            .and_then(|s| s.page_fds.get(&fd))
            .cloned()
            .ok_or_else(|| map_errno(Errno::EBADF))?;
        let mut progress = match &entry.digest {
            Some(digest) => Some(digest.sequential.lock().await),
            None => None,
        };
        self.with_page_scope(false, entry.file.set_len(size))
            .await
            .map_err(map_errno)?;
        if let Some(state) = progress.as_deref_mut() {
            if size == 0 {
                *state = Some((0, Sha384::new()));
            } else if state.as_ref().is_none_or(|(n, _)| *n != size) {
                *state = None;
            }
        }
        Ok(())
    }

    // =========================================================================
    // 2. Process Lifecycle & Service MountNamespaceGrant Instantiation
    // =========================================================================

    pub async fn proc_spawn_init(&self, opts_json: String) -> Result<JsValue, JsValue> {
        let opts: ProcSpawnInitOpts = serde_json::from_str(&opts_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;

        if opts.service_grant.is_some() && opts.parent_pid.is_some() {
            return Err(map_errno(Errno::EPERM));
        }
        let mut groups_set: BTreeSet<u32> = opts.groups.iter().copied().collect();
        groups_set.insert(opts.gid);
        let cred = Cred {
            identity: Identity {
                id: opts.uid,
                group: opts.gid,
                groups: groups_set,
            },
            umask: opts.umask & 0o777,
            token: opts.token.clone(),
        };

        // If `parentPid` is given without a service grant, fork from `parentPid` with `cloneFlags`
        // and update credentials/umask!
        if let Some(parent_pid) = opts.parent_pid
            && opts.service_grant.is_none()
        {
            let (vfs, cloud_mount, parent_sess) = {
                let mut rt = self.vfs_rt.borrow_mut();
                let psess = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|m| m.session_id.clone());
                rt.proc_meta.insert(
                    opts.pid,
                    ProcessVfsMeta::with_cred(
                        opts.session_id.clone().or(psess.clone()),
                        opts.cloud_access,
                        cred.clone(),
                    ),
                );
                rt.apply_device_grant(opts.pid, parent_pid, &[]);
                let generation = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|m| m.login_generation);
                if let Some(child) = rt.proc_meta.get_mut(&opts.pid) {
                    child.login_generation = generation;
                }
                (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), psess)
            };
            let _ = parent_sess;
            let _ = self
                .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                .await;
            cloud_mount.set_cloud_access(opts.pid, opts.cloud_access);
            if let Err(err) = vfs.fork_process(parent_pid, opts.pid, opts.clone_flags) {
                cloud_mount.set_cloud_access(opts.pid, true);
                return Err(map_errno(err));
            }
            vfs.set_cred(opts.pid, cred).map_err(map_errno)?;
            vfs.set_umask(opts.pid, opts.umask).map_err(map_errno)?;
            if let Some(cwd) = &opts.cwd
                && !cwd.is_empty()
            {
                self.with_proc_scope_retry(opts.pid, || vfs.chdir(opts.pid, cwd))
                    .await
                    .map_err(map_errno)?;
            }
            let ns_id = vfs
                .process_namespace(opts.pid)
                .map_err(map_errno)?
                .borrow()
                .id()
                .0;
            return json_to_js(&json!({ "pid": opts.pid, "nsId": ns_id }));
        }

        let (vfs, cloud_mount, base_ns, resolved_sess) = {
            let rt = self.vfs_rt.borrow();
            let vfs = rt.vfs.clone();
            let rc = Rc::clone(&rt.cloud_mount);
            if let Some(grant) = &opts.service_grant {
                let (ns, sid) = resolve_service_namespace_locked(
                    &vfs,
                    &rt.sessions,
                    grant,
                    opts.uid,
                    opts.parent_pid,
                    opts.session_id.as_deref(),
                )
                .map_err(|e| vfs_js_err(e.errno, e.to_string()))?;
                (vfs, rc, ns, sid)
            } else if let Some(sid) = &opts.session_id {
                let sess = rt
                    .sessions
                    .get(sid)
                    .ok_or_else(|| vfs_js_err(Errno::ENOENT, "no such login session"))?;
                (vfs, rc, Rc::clone(&sess.mnt_ns), Some(sid.clone()))
            } else {
                (vfs.clone(), rc, vfs.system_namespace(), None)
            }
        };

        let _ = self
            .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
            .await;
        cloud_mount.set_cloud_access(opts.pid, opts.cloud_access);
        if let Err(err) = vfs.spawn_process(
            opts.pid,
            opts.ppid,
            cred.clone(),
            Some(Rc::clone(&base_ns)),
            None,
            None,
        ) {
            cloud_mount.set_cloud_access(opts.pid, true);
            return Err(map_errno(err));
        }

        if let Some(grant) = &opts.service_grant
            && !grant.bind_mounts.is_empty()
        {
            let mut bind_cred = cred.clone();
            if opts.uid == 0 {
                bind_cred = Cred::root();
            }
            let _ = vfs.set_cred(opts.pid, bind_cred);
            for bm in &grant.bind_mounts {
                let src_res = self
                    .with_proc_scope(opts.pid, apply_service_bind(&vfs, &base_ns, &cred, bm))
                    .await;
                if let Err(err) = src_res {
                    let _ = self
                        .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                        .await;
                    cloud_mount.set_cloud_access(opts.pid, true);
                    return Err(map_errno(err));
                }
            }
            let _ = vfs.set_cred(opts.pid, cred.clone());
        }

        if let Some(cwd) = &opts.cwd
            && !cwd.is_empty()
            && cwd != "/"
            && let Err(err) = self
                .with_proc_scope_retry(opts.pid, || vfs.chdir(opts.pid, cwd))
                .await
        {
            let _ = self
                .with_proc_scope(opts.pid, async { vfs.exit_process(opts.pid).await })
                .await;
            cloud_mount.set_cloud_access(opts.pid, true);
            return Err(map_errno(err));
        }

        let live_cred = self
            .state
            .borrow()
            .table
            .proc(opts.pid)
            .map(|p| Cred {
                identity: p.cred.identity.clone(),
                umask: opts.umask,
                token: p.cred.remote.as_ref().map(|r| r.token.clone()),
            })
            .unwrap_or(cred);
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let mut meta = ProcessVfsMeta::with_cred(resolved_sess, opts.cloud_access, live_cred);
            let state = self.state.borrow();
            if meta.login_session.as_deref() == Some(&state.login_session.id) {
                meta.login_generation = Some(state.login_session.generation());
            }
            if opts.pid == INIT {
                meta.supervisor = true;
            }
            rt.proc_meta.insert(opts.pid, meta);
            rt.apply_device_grant(
                opts.pid,
                opts.parent_pid.unwrap_or(opts.ppid),
                opts.service_grant.as_ref().map_or(&[][..], |g| &g.devices),
            );
        }
        let ns_id = base_ns.borrow().id().0;
        json_to_js(&json!({ "pid": opts.pid, "nsId": ns_id }))
    }

    pub(crate) fn proc_authorize_service_grant_inner(
        &self,
        pid: u32,
        allow_rebind_init: bool,
    ) -> Result<(), Errno> {
        let rt = self.vfs_rt.borrow();
        let parent = rt.proc_meta.get(&pid).ok_or(Errno::EPERM)?;
        if !parent.supervisor {
            return Err(Errno::EPERM);
        }
        if parent
            .login_session
            .as_ref()
            .is_some_and(|s| !rt.sessions.contains_key(s))
        {
            // LIVE E2E #4 + `R6-M17`: A persistent `user-session@UID` (`init --user`) keeps its
            // prior `login_session` across `session_end(old_sid)` until `proc_apply_service_grant`
            // rebinds it on a `"session"` grant. Authorize stale `init --user` ONLY when
            // `allow_rebind_init` is true (pre-fork check / `"session"` grant pre-rebind);
            // non-`"session"` grants (`""`, `"isolated"`) and post-rebind checks MUST reject stale
            // `login_session` with `EPERM`!
            let can_rebind_init = allow_rebind_init
                && parent.unit_image == Some("init")
                && self.is_proc_live(pid)
                && self.kernel_peer_cred(pid).is_ok_and(|peer| {
                    let state = self.state.borrow();
                    state.login_session.uid == peer.uid && state.login_session.shutdown.is_none()
                });
            if !can_rebind_init {
                return Err(Errno::EPERM);
            }
        }
        let ctx = rt.vfs.process_fs_context(pid)?;
        let ns = rt.vfs.process_namespace(pid)?;
        if !ctx.borrow().root.same_anchor(&ns.borrow().root_anchor()) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    pub(crate) fn proc_authorize_service_grant_core(&self, pid: u32) -> Result<(), Errno> {
        self.proc_authorize_service_grant_inner(pid, true)
    }

    pub fn proc_authorize_service_grant(&self, pid: u32) -> Result<(), JsValue> {
        self.proc_authorize_service_grant_core(pid).map_err(map_errno)
    }

    pub(crate) async fn proc_apply_service_grant_core(
        &self,
        pid: u32,
        parent_pid: u32,
        grant: ServiceGrantSpec,
    ) -> Result<u64, abi::Error> {
        if grant.mount_namespace == "session" && self.is_service_image(parent_pid, "init") {
            let peer = self.kernel_peer_cred(parent_pid).map_err(abi::Error::from)?;
            let session = {
                let state = self.state.borrow();
                (state.login_session.uid == peer.uid && state.login_session.shutdown.is_none())
                    .then(|| state.login_session.id.clone())
            };
            if let Some(sid) = session {
                if !self.vfs_rt.borrow().sessions.contains_key(&sid) {
                    let groups = self
                        .vfs_rt
                        .borrow()
                        .vfs
                        .process_cred(parent_pid)
                        .map_err(abi::Error::from)?
                        .identity
                        .groups;
                    self.session_begin_core(
                        sid.clone(),
                        peer.uid,
                        peer.gid,
                        groups.into_iter().collect(),
                    )
                    .await
                    .map_err(abi::Error::from)?;
                }
                let mut rt = self.vfs_rt.borrow_mut();
                rt.vfs
                    .check_service_child(parent_pid, pid)
                    .map_err(abi::Error::from)?;
                let previous = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|p| p.login_session.clone());
                let generation = self.state.borrow().login_session.generation();
                let child = rt
                    .proc_meta
                    .get_mut(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
                if child.login_session != previous {
                    return Err(abi::Error::from(Errno::EPERM));
                }
                child.login_session = Some(sid.clone());
                child.login_generation = Some(generation);
                rt.proc_meta
                    .get_mut(&parent_pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                    .login_session = Some(sid);
            }
        }
        let (vfs, cred, base_ns, resolved_sess, parent_uid, mut pending_ns_guard) = {
            // `R6-M17`: Enforce `allow_rebind_init = false` strictly AFTER the `"session"`-only
            // rebind block above so non-`"session"` grants (`""` or `"isolated"`) from a stale
            // `user-session@UID` (`init --user`) are ALWAYS rejected with `EPERM`!
            self.proc_authorize_service_grant_inner(parent_pid, false)
                .map_err(abi::Error::from)?;
            let mut rt = self.vfs_rt.borrow_mut();
            let (parent_uid, parent_unit_image, parent_login_session) = {
                let parent = rt
                    .proc_meta
                    .get(&parent_pid)
                    .ok_or_else(|| abi::Error::from(Errno::EPERM))?;
                (
                    parent.cred.identity.id,
                    parent.unit_image,
                    parent.login_session.clone(),
                )
            };
            if grant.export_impersonate && parent_pid != INIT && parent_unit_image != Some("init") {
                return Err(abi::Error::from(Errno::EPERM));
            }
            rt.vfs
                .check_service_child(parent_pid, pid)
                .map_err(abi::Error::from)?;
            let child_cred = {
                let child = rt
                    .proc_meta
                    .get(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
                if parent_uid != 0
                    && (child.cred.identity.id != parent_uid
                        || child.login_session != parent_login_session
                        || grant.mount_namespace == "system"
                        || grant.user.is_some()
                        || grant.group.is_some())
                {
                    return Err(abi::Error::from(Errno::EPERM));
                }
                child.cred.clone()
            };
            for dev in &grant.devices {
                if dev.is_empty()
                    || dev == "."
                    || dev == ".."
                    || dev.contains('/')
                    || dev.contains('\0')
                {
                    return Err(abi::Error::because(
                        Errno::EINVAL,
                        "invalid device allowlist entry",
                    ));
                }
            }
            let (ns, session) = resolve_service_namespace_locked(
                &rt.vfs,
                &rt.sessions,
                &grant,
                child_cred.identity.id,
                Some(parent_pid),
                parent_login_session.as_deref(),
            )?;
            // `R6-H3`: Track unpublished cloned `base_ns` while `apply_service_bind` awaits.
            let pending_guard = if matches!(grant.mount_namespace.as_str(), "isolated" | "session")
            {
                Some(PendingSessionNsGuard::register_locked(
                    &self.vfs_rt,
                    &mut rt,
                    &ns,
                ))
            } else {
                None
            };
            (
                rt.vfs.clone(),
                child_cred,
                ns,
                session,
                parent_uid,
                pending_guard,
            )
        };
        for bind in &grant.bind_mounts {
            self.with_proc_scope(pid, apply_service_bind(&vfs, &base_ns, &cred, bind))
                .await
                .map_err(abi::Error::from)?;
        }
        // `R6-M17`: Re-authorize strictly WITHOUT `can_rebind_init` AND verify `resolved_sess`
        // is still active in `rt.sessions` and still matches `parent_pid`'s `login_session`!
        self.proc_authorize_service_grant_inner(parent_pid, false)
            .map_err(abi::Error::from)?;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(ref sid) = resolved_sess {
                let sess_still_valid = rt
                    .sessions
                    .get(sid)
                    .is_some_and(|s| grant.mount_namespace != "session" || s.uid == cred.identity.id);
                let parent_matches = rt
                    .proc_meta
                    .get(&parent_pid)
                    .and_then(|p| p.login_session.as_deref())
                    == Some(sid.as_str());
                if !sess_still_valid || !parent_matches {
                    return Err(abi::Error::from(Errno::EPERM));
                }
            }
            let child = rt
                .proc_meta
                .get(&pid)
                .ok_or_else(|| abi::Error::from(Errno::ESRCH))?;
            if child.cred.identity.id != cred.identity.id
                || child.cred.identity.group != cred.identity.group
                || child.cred.identity.groups != cred.identity.groups
            {
                return Err(abi::Error::from(Errno::EPERM));
            }
            vfs.install_service_namespace(parent_pid, pid, Rc::clone(&base_ns))
                .map_err(abi::Error::from)?;
            if let Some(tok) = pending_ns_guard.as_mut().and_then(|g| g.take_token()) {
                rt.pending_session_nss.remove(&tok);
            }
            rt.proc_meta
                .get_mut(&pid)
                .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                .session_id = resolved_sess;
        }
        // Optional `grant.user` / `grant.group` credential drop: ONLY permitted when parent is
        // root (uid 0, e.g. PID 1 spawning `user-session@1000.service` or a group-restricted unit).
        // Drops child local cred to the resolved local user/group and clears ambient remote cred!
        if (grant.user.is_some() || grant.group.is_some()) && parent_uid == 0 {
            let (target_uid, mut target_gid, mut target_groups) =
                if let Some(ref target_user) = grant.user {
                    let acc = self
                        .with_page_scope(false, self.resolve_local_user_account(&vfs, target_user))
                        .await
                        .map_err(abi::Error::from)?;
                    (acc.uid, acc.gid, acc.groups)
                } else {
                    let id = &cred.identity;
                    (id.id, id.group, id.groups.iter().copied().collect())
                };
            if let Some(ref target_group) = grant.group {
                let resolved_gid = self
                    .with_page_scope(false, resolve_local_group_gid(&vfs, target_group))
                    .await
                    .map_err(abi::Error::from)?;
                target_gid = resolved_gid;
                if grant.user.is_none() {
                    target_groups = vec![resolved_gid];
                } else if !target_groups.contains(&resolved_gid) {
                    target_groups.push(resolved_gid);
                }
            }
            let mut gset: BTreeSet<u32> = target_groups.iter().copied().collect();
            gset.insert(target_gid);
            let target_id = Identity {
                id: target_uid,
                group: target_gid,
                groups: gset,
            };
            let revoked = {
                let mut st = self.state.borrow_mut();
                let host = st
                    .table
                    .proc(pid)
                    .map(|p| p.owner_host.clone())
                    .unwrap_or_else(|| "browser".into());
                let rev = st
                    .table
                    .set_cred(&host, pid, target_id.clone(), None)?;
                for tok in &rev {
                    st.stripped_control_tokens.remove(tok);
                }
                st.bump_proc_cred_gen(pid);
                rev
            };
            crate::revoke_remote_tokens_state(&self.state, revoked).await;
            let enable_cloud_root_access = {
                let mut st = self.state.borrow_mut();
                let ok = st.cloud_root_active
                    && target_uid != os_core::permissions::GUEST
                    && st.cloud_session.as_ref().is_some_and(|cs| {
                        !cs.revoked
                            && cs.scope.cloud_fs
                            && (target_uid == cs.local_uid || target_uid == 0)
                    });
                if ok {
                    let host = st
                        .table
                        .proc(pid)
                        .map(|p| p.owner_host.clone())
                        .unwrap_or_else(|| "browser".into());
                    let ep = st.account_epoch;
                    st.proc_account_epoch.insert(pid, ep);
                    st.table.enable_cloud_root_service_access(&host, pid).is_ok()
                } else {
                    false
                }
            };
            let _ = self.proc_set_creds(
                pid,
                target_uid,
                target_gid,
                target_groups,
                None,
                enable_cloud_root_access,
            );
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            if parent_pid == INIT
                || rt
                    .proc_meta
                    .get(&parent_pid)
                    .is_some_and(|m| m.unit_image == Some("init"))
            {
                rt.proc_meta
                    .get_mut(&pid)
                    .ok_or_else(|| abi::Error::from(Errno::ESRCH))?
                    .pending_unit = Some(grant.export_impersonate);
            }
        }
        self.vfs_rt
            .borrow_mut()
            .apply_device_grant(pid, parent_pid, &grant.devices);
        // Enforce declared `cloud_scope` monotonically (attenuates cloud_access & revokes excess).
        if let Some(scope) = grant.cloud_scope {
            // R7-H14 / R7-H15 (#134): Reject malformed inactive `volume_ids` and enforce
            // `RemoteScope::preserves_volume_pin_for_control` against both per-process ceilings
            // and the active cloud session scope before narrowing `allowed_remote_scope`.
            crate::validate_remote_scope_well_formed(&scope)?;
            let revoked = {
                let mut st = self.state.borrow_mut();
                if let Some(eff_cap) = st.effective_proc_scope_cap(pid) {
                    let narrowed = kernel::proc_table::intersect_remote_scope(&eff_cap, &scope);
                    if !eff_cap.contains(&scope)
                        || !eff_cap.contains(&narrowed)
                        || !crate::intersection_preserves_volume_pin(&eff_cap, &scope, &narrowed)
                    {
                        return Err(abi::Error::from(Errno::EPERM));
                    }
                }
                if let Some(cs) = st.cloud_session.as_ref().filter(|cs| !cs.revoked) {
                    let narrowed = kernel::proc_table::intersect_remote_scope(&cs.scope, &scope);
                    if !crate::intersection_preserves_volume_pin(&cs.scope, &scope, &narrowed) {
                        return Err(abi::Error::from(Errno::EPERM));
                    }
                }
                let host = st
                    .table
                    .proc(pid)
                    .map(|p| p.owner_host.clone())
                    .unwrap_or_else(|| "browser".into());
                let rev = st.table.set_remote_scope_cap(&host, pid, scope)?;
                for tok in &rev {
                    st.stripped_control_tokens.remove(tok);
                }
                st.bump_proc_cred_gen(pid);
                rev
            };
            crate::revoke_remote_tokens_state(&self.state, revoked).await;
            self.sync_vfs_proc_creds(pid);
        }
        Ok(base_ns.borrow().id().0)
    }

    pub async fn proc_apply_service_grant(
        &self,
        pid: u32,
        parent_pid: u32,
        grant_json: String,
    ) -> Result<JsValue, JsValue> {
        let grant: ServiceGrantSpec = serde_json::from_str(&grant_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let ns_id = self
            .proc_apply_service_grant_core(pid, parent_pid, grant)
            .await
            .map_err(|e| vfs_js_err(e.errno, e.to_string()))?;
        json_to_js(&json!({ "pid": pid, "nsId": ns_id }))
    }

    pub fn proc_fork(
        &self,
        parent_pid: u32,
        child_pid: u32,
        clone_flags: u32,
    ) -> Result<JsValue, JsValue> {
        let (vfs, cloud_mount, parent_meta) = {
            let rt = self.vfs_rt.borrow();
            let meta = rt.proc_meta.get(&parent_pid).map(|m| ProcessVfsMeta {
                supervisor: false,
                pending_unit: None,
                unit_image: None,
                verified_builtin_app: None,
                verified_mounts_image: false,
                verified_settings_image: false,
                verified_preview_image: false,
                verified_present_image: false,
                login_session: m.login_session.clone(),
                login_generation: m.login_generation,
                gui_pick_fd: None,
                gui_reads: Default::default(),
                session_id: m.session_id.clone(),
                cloud_access: m.cloud_access,
                cred: m.cred.clone(),
                server_fds: m
                    .server_fds
                    .iter()
                    .filter(|(_, e)| !e.closing)
                    .map(|(&fd, e)| (fd, e.clone()))
                    .collect(),
                next_server_fd: m.next_server_fd,
                guest_dev_fds: HashMap::new(),
                next_guest_dev_fd: GUEST_DEV_FD_BASE,
                attenuated_kfds: m.attenuated_kfds.clone(),
                versioned_kfds: HashMap::new(),
                allowed_devices: m.allowed_devices.clone(),
            });
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), meta)
        };
        vfs.fork_process(parent_pid, child_pid, clone_flags)
            .map_err(map_errno)?;
        if let Some(meta) = parent_meta {
            let parent_usr_denied = cloud_mount.is_pid_cloud_denied(parent_pid);
            cloud_mount.set_cloud_access(child_pid, !parent_usr_denied);
            let mut rt = self.vfs_rt.borrow_mut();
            rt.proc_meta.insert(child_pid, meta);
            rt.apply_device_grant(child_pid, parent_pid, &[]);
        } else {
            cloud_mount.set_cloud_access(child_pid, true);
        }
        let ns_id = vfs
            .process_namespace(child_pid)
            .map_err(map_errno)?
            .borrow()
            .id()
            .0;
        json_to_js(&json!({ "pid": child_pid, "nsId": ns_id }))
    }

    pub async fn proc_exec_preserve(&self, pid: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, {
            let vfs = vfs.clone();
            async move { vfs.exec_preserve(pid).await }
        })
        .await
        .map_err(map_errno)?;
        let mut guest_sfds = Vec::new();
        if let Ok(fds) = vfs.process_fds(pid) {
            let table = fds.borrow();
            if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
                meta.attenuated_kfds
                    .retain(|&kfd, _| table.get(kfd).is_ok());
                meta.versioned_kfds.retain(|&kfd, _| table.get(kfd).is_ok());
                meta.gui_reads.clear();
                guest_sfds = meta
                    .guest_dev_fds
                    .drain()
                    .filter_map(|(_, g)| g.server_fd)
                    .collect();
                if meta
                    .gui_pick_fd
                    .is_some_and(|(fd, _, _)| table.get(fd).is_err())
                {
                    meta.gui_pick_fd = None;
                }
            }
        }
        for sfd in guest_sfds {
            let _ = self
                .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                .await;
        }
        self.close_server_descriptors(pid, true)
            .await
            .map_err(map_errno)
    }

    /// Strip `pid`'s remote cloud token & `proc_meta.cloud_access` in `Vfs` on `LoginAction::End`
    /// without revoking its local `/usr` system image exec grant so shutdown traps can still run
    /// local utilities while being completely blocked from remote cloud access or token minting.
    pub(crate) fn proc_revoke_remote_creds(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    ) -> Result<(), JsValue> {
        let (vfs, old_umask) = {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.cloud_access = false;
            }
            let um = rt
                .vfs
                .process_fs_context(pid)
                .map(|c| c.borrow().umask)
                .unwrap_or(0o022);
            (rt.vfs.clone(), um)
        };
        let mut gset: BTreeSet<u32> = groups.into_iter().collect();
        gset.insert(gid);
        let cred = Cred {
            identity: Identity {
                id: uid,
                group: gid,
                groups: gset,
            },
            umask: old_umask,
            token: None,
        };
        vfs.set_cred(pid, cred.clone()).map_err(map_errno)?;
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.cred = cred;
        }
        Ok(())
    }

    pub fn proc_set_creds(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        token: Option<String>,
        cloud_access: bool,
    ) -> Result<(), JsValue> {
        let (vfs, old_umask) = {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.cloud_mount.set_cloud_access(pid, cloud_access);
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                if meta.cred.identity.id != uid {
                    meta.supervisor = false;
                    meta.unit_image = None;
                    meta.verified_builtin_app = None;
                    meta.verified_mounts_image = false;
                    meta.verified_settings_image = false;
                    meta.verified_preview_image = false;
                    meta.verified_present_image = false;
                }
                meta.cloud_access = cloud_access;
            }
            let um = rt
                .vfs
                .process_fs_context(pid)
                .map(|c| c.borrow().umask)
                .unwrap_or(0o022);
            (rt.vfs.clone(), um)
        };
        let mut gset: BTreeSet<u32> = groups.into_iter().collect();
        gset.insert(gid);
        let new_cred = Cred {
            identity: Identity {
                id: uid,
                group: gid,
                groups: gset,
            },
            umask: old_umask,
            token,
        };
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.cred = new_cred.clone();
        }
        vfs.set_cred(pid, new_cred).map_err(map_errno)
    }

    pub fn proc_set_umask(&self, pid: u32, umask: u16) -> Result<u16, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.set_umask(pid, umask).map_err(map_errno)
    }

    pub async fn proc_close_server_fds(&self, pid: u32) {
        self.close_process_server_fds(pid).await;
    }

    pub async fn proc_exit(&self, pid: u32) -> Result<(), JsValue> {
        {
            let rt = self.vfs_rt.borrow();
            rt.dev_fs.backend().registry.process_exit(pid);
            rt.dev_fs.backend().inner().registry.process_exit(pid);
        }
        self.exports.release_process(pid).await;
        self.close_process_server_fds(pid).await;
        let (vfs, cloud_mount, waits, unix_sock) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let _ = rt.io_urings.borrow_mut().close_for_tgid(pid);
            {
                let urings = rt.io_urings.borrow();
                rt.io_uring_fds
                    .borrow_mut()
                    .retain(|id, _| urings.get(*id).is_some());
                rt.io_uring_accepted
                    .borrow_mut()
                    .retain(|(rid, _), _| urings.get(*rid).is_some());
            }
            rt.gui_pinned_fds
                .borrow_mut()
                .retain(|_, p| p.owner_pid != pid);
            rt.proc_meta.remove(&pid);
            let keys: Vec<(u32, u32)> = rt
                .lock_waits
                .keys()
                .filter(|(p, _)| *p == pid)
                .copied()
                .collect();
            let waits: Vec<_> = keys
                .into_iter()
                .filter_map(|k| rt.lock_waits.remove(&k))
                .collect();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.cloud_mount),
                waits,
                Rc::clone(&rt.unix_sock),
            )
        };
        let sock_cleanup = unix_sock.borrow_mut().release_process(pid);
        self.record_unix_sock_cleanup(sock_cleanup).await;
        for w in waits {
            w.cancel();
        }
        let res = self
            .with_proc_scope(pid, async move { vfs.exit_process(pid).await })
            .await;
        // Ensure any `/api/overlay/detach` triggered by closing this process's `/dev/net/tun` fds
        // completes BEFORE the process's `ServiceAuth v2` credential is revoked on exit.
        self.flush_overlay_detaches().await;
        cloud_mount.set_cloud_access(pid, true);
        res.map_err(map_errno)
    }

    // =========================================================================
    // 3. Working Directory, Chroot, Mount, Umount2, Statfs, Unshare, Setns
    // =========================================================================

    pub async fn sys_chdir(&self, pid: u32, path: String) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let path = path.clone();
            async move { vfs.chdir(pid, &path).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn sys_fchdir(&self, pid: u32, kfd: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, async move { vfs.fchdir(pid, kfd).await })
            .await
            .map_err(map_errno)
    }

    pub async fn sys_chroot(&self, pid: u32, path: String) -> Result<(), JsValue> {
        self.sys_chroot_core(pid, path).await.map_err(map_errno)
    }

    pub async fn sys_getcwd(&self, pid: u32) -> Result<String, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(pid, async move { vfs.getcwd(pid).await })
            .await
            .map_err(map_errno)
    }

    pub async fn sys_mount(
        &self,
        pid: u32,
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        flags: JsValue,
        data: Option<String>,
    ) -> Result<(), JsValue> {
        let raw_flags = parse_mount_flags_js(&flags)?;
        self.sys_mount_core(pid, source, target, fstype, raw_flags, data)
            .await
            .map_err(map_errno)
    }

    pub async fn sys_umount2(&self, pid: u32, target: String, flags: u32) -> Result<(), JsValue> {
        self.sys_umount_core(pid, target, flags)
            .await
            .map_err(map_errno)
    }

    pub async fn sys_statfs(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sfs = self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let anchor = anchor.clone();
                let path = path.clone();
                async move { vfs.statfs(pid, anchor, &path).await }
            })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(safe_statfs_for_js(sfs)))
    }

    pub async fn sys_fstatfs(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sfs = self
            .with_proc_scope(scope_pid, async move { vfs.fstatfs(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(safe_statfs_for_js(sfs)))
    }

    pub fn sys_unshare(&self, pid: u32, flags: u32) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.unshare(pid, flags).map_err(map_errno)?;
        if flags & unshare_flags::CLONE_NEWNS != 0
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.session_id = None;
        }
        Ok(())
    }

    pub fn sys_setns(&self, pid: u32, kfd: u32, nstype: i32) -> Result<(), JsValue> {
        if nstype < 0 {
            return Err(map_errno(Errno::EINVAL));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        vfs.setns(pid, kfd, nstype as u32).map_err(map_errno)?;
        if (nstype == 0 || (nstype as u32 & unshare_flags::CLONE_NEWNS) != 0)
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.session_id = None;
        }
        Ok(())
    }

    // =========================================================================
    // 4. Per-Process *at Operations, `proc_sys` & Open `kfd_*` Operations
    // =========================================================================

    pub async fn proc_openat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        oflags: u32,
        mode: u16,
        cloexec: Option<bool>,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let (vfs, cloud_mount) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount))
        };
        let cloexec = cloexec.unwrap_or(false) || (oflags & vfs::vfs::O_CLOEXEC != 0);
        let pass_flags = if (oflags & abi::O_PATH) != 0 && (oflags & abi::O_NOFOLLOW) != 0 {
            oflags & !abi::O_DIRECTORY
        } else {
            oflags
        };
        enum OpenOutcome {
            Kfd {
                kfd: u32,
                stat: abi::Stat,
                entry_meta: vfs::Metadata,
                is_ns: bool,
                pin_fstype: Option<vfs::FsType>,
            },
            ServerDev {
                canonical_dev: String,
                stat: abi::Stat,
                device: Option<String>,
            },
        }
        let outcome = match self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let cloud_mount = Rc::clone(&cloud_mount);
                let anchor = anchor.clone();
                let path = path.clone();
                async move {
                    let (file_ref, entry) =
                        vfs.open_file(pid, anchor, &path, pass_flags, mode).await?;
                    if (oflags & abi::O_DIRECTORY) != 0 && !entry.metadata.is_dir() {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Err(Errno::ENOTDIR);
                    }
                    let allowed_devs = self
                        .vfs_rt
                        .borrow()
                        .proc_meta
                        .get(&pid)
                        .and_then(|m| m.allowed_devices.clone());
                    if (oflags & abi::O_PATH) == 0
                        && let Err(e) = check_proc_device_allowlist(
                            allowed_devs.as_ref(),
                            file_ref.mount_pin().map(|p| p.fstype()),
                            &entry.metadata,
                        )
                    {
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Err(e);
                    }
                    let mut st =
                        vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
                    if (oflags & abi::O_PATH) == 0
                        && entry.metadata.file_type == FileType::CharDevice
                        && let Some(rdev) = &entry.metadata.rdev
                        && let Some(canonical_dev) =
                            canonical_server_dev_path(&cloud_mount, &entry.handle, rdev)
                    {
                        let device = Some(rdev.clone());
                        let _ = file_ref.close().await;
                        drain_releases(&vfs);
                        return Ok(OpenOutcome::ServerDev {
                            canonical_dev,
                            stat: st,
                            device,
                        });
                    }
                    let is_ns = file_ref.mount_ns().is_some();
                    let fstype = file_ref.mount_pin().map(|p| p.fstype());
                    let fds = vfs.process_fds(pid)?;
                    let insert_res = fds.borrow_mut().insert(file_ref, cloexec);
                    let fd = match insert_res {
                        Ok(fd) => fd,
                        Err(e) => {
                            drain_releases(&vfs);
                            return Err(e);
                        }
                    };
                    st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
                    Ok::<_, Errno>(OpenOutcome::Kfd {
                        kfd: fd,
                        stat: st,
                        entry_meta: entry.metadata,
                        is_ns,
                        pin_fstype: fstype,
                    })
                }
            })
            .await
        {
            Ok(out) => out,
            Err(e) => return Err(map_errno(e)),
        };

        match outcome {
            OpenOutcome::ServerDev {
                canonical_dev,
                mut stat,
                device,
            } => {
                let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
                self.fill_stat_names(&vfs_for_names, pid, &mut stat).await;
                let (vfd, _) = self
                    .open_server_device_fd(
                        pid,
                        false,
                        canonical_dev,
                        oflags,
                        mode,
                        cloexec,
                        None,
                        None,
                        None,
                    )
                    .await
                    .map_err(|e| vfs_js_err(e.errno, e.detail.unwrap_or_default()))?;
                json_to_js(&json!({
                    "fd": vfd,
                    "kfd": vfd,
                    "serverDev": true,
                    "stat": stat,
                    "isDir": false,
                    "mountNs": false,
                    "device": device,
                    "fstype": "devtmpfs",
                }))
            }
            OpenOutcome::Kfd {
                kfd,
                mut stat,
                entry_meta,
                is_ns,
                pin_fstype,
            } => {
                if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
                    meta.attenuated_kfds.remove(&kfd);
                }
                let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
                self.fill_stat_names(&vfs_for_names, pid, &mut stat).await;
                let device = if entry_meta.file_type == FileType::CharDevice {
                    entry_meta.rdev.clone()
                } else {
                    None
                };
                json_to_js(&json!({
                    "fd": kfd,
                    "kfd": kfd,
                    "serverDev": false,
                    "stat": stat,
                    "isDir": entry_meta.is_dir(),
                    "mountNs": is_ns,
                    "device": device,
                    "fstype": pin_fstype.map(|f| f.as_str()),
                }))
            }
        }
    }

    pub async fn proc_statat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        follow: bool,
    ) -> Result<JsValue, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let mut st = match self
            .with_proc_scope_retry(pid, || {
                let vfs = vfs.clone();
                let anchor = anchor.clone();
                let path = path.clone();
                async move {
                    let mut st = vfs.statat(pid, anchor.clone(), &path, follow).await?;
                    if !follow
                        && st.link.is_none()
                        && (st.mode & abi::S_IFMT) == abi::S_IFLNK
                        && let Ok(target) = vfs.readlinkat(pid, anchor, &path).await
                    {
                        st.link = Some(target);
                    }
                    Ok(st)
                }
            })
            .await
        {
            Ok(s) => s,
            Err(e) => return Err(map_errno(e)),
        };
        let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
        self.fill_stat_names(&vfs_for_names, pid, &mut st).await;
        json_to_js(&json!(st))
    }

    pub async fn proc_accessat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
        follow: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.accessat(pid, anchor, &path, mode, follow).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_mkdirat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.mkdirat(pid, anchor, &path, mode).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_mknodat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        mode: u16,
        rdev: Option<String>,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let rdev_str = rdev.unwrap_or_default();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            let rdev_str = rdev_str.clone();
            async move { vfs.mknodat(pid, anchor, &path, mode, &rdev_str).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_unlinkat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        dir: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.unlinkat(pid, anchor, &path, dir).await }
        })
        .await
        .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(())
    }

    pub async fn proc_renameat(
        &self,
        pid: u32,
        old_kfd: i32,
        old_path: String,
        new_kfd: i32,
        new_path: String,
        noreplace: bool,
    ) -> Result<(), JsValue> {
        let from_anchor = parse_anchor(old_kfd).map_err(map_errno)?;
        let to_anchor = parse_anchor(new_kfd).map_err(map_errno)?;
        let flags = if noreplace {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let from_anchor = from_anchor.clone();
            let to_anchor = to_anchor.clone();
            let old_path = old_path.clone();
            let new_path = new_path.clone();
            async move {
                vfs.renameat(pid, from_anchor, &old_path, to_anchor, &new_path, flags)
                    .await
            }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_linkat(
        &self,
        pid: u32,
        old_kfd: i32,
        old_path: String,
        new_kfd: i32,
        new_path: String,
        follow: bool,
    ) -> Result<(), JsValue> {
        let from_anchor = parse_anchor(old_kfd).map_err(map_errno)?;
        let to_anchor = parse_anchor(new_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let from_anchor = from_anchor.clone();
            let to_anchor = to_anchor.clone();
            let old_path = old_path.clone();
            let new_path = new_path.clone();
            async move {
                vfs.linkat(pid, from_anchor, &old_path, to_anchor, &new_path, follow)
                    .await
            }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_symlinkat(
        &self,
        pid: u32,
        target: String,
        dir_kfd: i32,
        link_path: String,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(dir_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let target = target.clone();
            let anchor = anchor.clone();
            let link_path = link_path.clone();
            async move { vfs.symlinkat(pid, &target, anchor, &link_path).await }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn proc_readlinkat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
    ) -> Result<String, JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move { vfs.readlinkat(pid, anchor, &path).await }
        })
        .await
        .map_err(map_errno)
    }

    pub async fn proc_utimensat(
        &self,
        pid: u32,
        anchor_kfd: i32,
        path: String,
        atime_json: String,
        mtime_json: String,
        follow: bool,
    ) -> Result<(), JsValue> {
        let anchor = parse_anchor(anchor_kfd).map_err(map_errno)?;
        let atime: Time = serde_json::from_str(&atime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let mtime: Time = serde_json::from_str(&mtime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let anchor = anchor.clone();
            let path = path.clone();
            async move {
                vfs.setattrat(
                    pid,
                    anchor,
                    &path,
                    &SetAttr {
                        atime,
                        mtime,
                        ..SetAttr::default()
                    },
                    follow,
                )
                .await
            }
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    /// Execute an `abi::Batch` for process `pid` against `Vfs`, forwarding permitted non-VFS
    /// authority calls (`Getcreds`, `/dev/*` device ops, `InotifyAddWatch` with `CloudFs` handle,
    /// `Useradd`/`Passwd`/etc.) to `/api/sys` with `pid`'s process token.
    pub async fn proc_sys(&self, pid: u32, batch_json: String) -> Result<String, JsValue> {
        let batch: Batch = serde_json::from_str(&batch_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        if let Some(um) = batch.umask {
            let _ = vfs.set_umask(pid, um);
        }
        let before_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let results = self
            .with_proc_scope(
                pid,
                self.execute_batch_on_pid(
                    &vfs,
                    pid,
                    None,
                    None,
                    batch.calls,
                    false,
                    false,
                    0,
                    0o022,
                ),
            )
            .await;
        let after_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        if after_uid != before_uid {
            self.sync_vfs_proc_creds(pid);
        }
        serde_json::to_string(&abi::Results { results })
            .map_err(|e| vfs_js_err(Errno::EIO, e.to_string()))
    }

    /// Process-worker stdio with one acknowledged chunk in flight per ioctl.
    pub async fn proc_cowfs_stream(
        &self,
        pid: u32,
        fd: u32,
        request: u32,
        arg: String,
        adapter: JsValue,
    ) -> Result<String, JsValue> {
        let mut endpoint = crate::cowfs_bridge::GuestStream(adapter);
        let stream = match request {
            cowfs_ioctl::COWFS_IOC_SEND | cowfs_ioctl::COWFS_IOC_OCI_EXPORT => {
                vfs::vblk::IoctlStream::Sink(&mut endpoint)
            }
            cowfs_ioctl::COWFS_IOC_RECEIVE | cowfs_ioctl::COWFS_IOC_OCI_IMPORT => {
                vfs::vblk::IoctlStream::Source(&mut endpoint)
            }
            _ => return Err(map_errno(Errno::ENOTTY)),
        };
        let (vfs, devices) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), rt.vblk.clone())
        };
        let bytes = self
            .with_proc_scope(
                pid,
                devices.ioctl_fd_stream(&vfs, pid, fd, request, arg.as_bytes(), stream),
            )
            .await
            .map_err(map_errno)?;
        String::from_utf8(bytes).map_err(|_| map_errno(Errno::EIO))
    }

    pub async fn kfd_read(&self, pid: u32, kfd: u32, len: u32) -> Result<Vec<u8>, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cap = (len as usize).min(abi::remote_fs::DATA_MAX as usize);
        let mut buf = vec![0u8; cap];
        let n = self
            .with_proc_scope(scope_pid, async { vfs.read(pid, kfd, &mut buf).await })
            .await
            .map_err(map_errno)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub async fn kfd_write(&self, pid: u32, kfd: u32, data: &[u8]) -> Result<u32, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let n = self
            .with_proc_scope(scope_pid, async { vfs.write(pid, kfd, data).await })
            .await
            .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(n as u32)
    }

    pub async fn kfd_pread(
        &self,
        pid: u32,
        kfd: u32,
        len: u32,
        offset: u64,
    ) -> Result<Vec<u8>, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cap = (len as usize).min(abi::remote_fs::DATA_MAX as usize);
        let mut buf = vec![0u8; cap];
        let n = self
            .with_proc_scope(scope_pid, async {
                vfs.pread(pid, kfd, &mut buf, offset).await
            })
            .await
            .map_err(map_errno)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub async fn kfd_pwrite(
        &self,
        pid: u32,
        kfd: u32,
        data: &[u8],
        offset: u64,
    ) -> Result<u32, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let n = self
            .with_proc_scope(scope_pid, async {
                vfs.pwrite(pid, kfd, data, offset).await
            })
            .await
            .map_err(map_errno)?;
        self.drain_pending_cgroup_effects().await;
        Ok(n as u32)
    }

    pub async fn kfd_seek(
        &self,
        pid: u32,
        kfd: u32,
        offset: i64,
        whence: u8,
    ) -> Result<u64, JsValue> {
        let from = match whence {
            0 => SeekFrom::Start(u64::try_from(offset).map_err(|_| map_errno(Errno::EINVAL))?),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move { vfs.lseek(pid, kfd, from).await })
            .await
            .map_err(map_errno)
    }

    pub async fn kfd_readdir(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let entries = self
            .with_proc_scope(scope_pid, async move { vfs.fd_readdir(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "ino": e.node.ino,
                    "type": match e.file_type {
                        FileType::Dir => "dir",
                        FileType::Symlink => "symlink",
                        FileType::CharDevice => "char",
                        FileType::Socket => "socket",
                        FileType::Fifo => "fifo",
                        FileType::File => "file",
                    },
                })
            })
            .collect();
        json_to_js(&Value::Array(out))
    }

    pub async fn kfd_fstat(&self, pid: u32, kfd: u32) -> Result<JsValue, JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let mut st = self
            .with_proc_scope(scope_pid, async move { vfs.fstat(pid, kfd).await })
            .await
            .map_err(map_errno)?;
        let vfs_for_names = self.vfs_rt.borrow().vfs.clone();
        self.fill_stat_names(&vfs_for_names, pid, &mut st).await;
        json_to_js(&json!(st))
    }

    pub async fn kfd_ftruncate(&self, pid: u32, kfd: u32, size: u64) -> Result<(), JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(
            scope_pid,
            async move { vfs.ftruncate(pid, kfd, size).await },
        )
        .await
        .map_err(map_errno)
    }

    pub async fn kfd_futimens(
        &self,
        pid: u32,
        kfd: u32,
        atime_json: String,
        mtime_json: String,
    ) -> Result<(), JsValue> {
        let atime: Time = serde_json::from_str(&atime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let mtime: Time = serde_json::from_str(&mtime_json)
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            vfs.fsetattr(
                pid,
                kfd,
                &SetAttr {
                    atime,
                    mtime,
                    ..SetAttr::default()
                },
            )
            .await
        })
        .await
        .map(|_| ())
        .map_err(map_errno)
    }

    pub async fn kfd_fsync(&self, pid: u32, kfd: u32, data_only: bool) -> Result<(), JsValue> {
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            if data_only {
                vfs.fdatasync(pid, kfd).await
            } else {
                vfs.fsync(pid, kfd).await
            }
        })
        .await
        .map_err(map_errno)
    }

    pub fn kfd_set_append(&self, pid: u32, kfd: u32, append: bool) -> Result<(), JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        let file = fds.borrow().get(kfd).map_err(map_errno)?;
        file.set_append(append);
        Ok(())
    }

    pub fn kfd_is_append(&self, pid: u32, kfd: u32) -> Result<bool, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        let file = fds.borrow().get(kfd).map_err(map_errno)?;
        Ok(file.is_append())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn kfd_lock(
        &self,
        pid: u32,
        kfd: u32,
        family: String,
        kind: String,
        start: u64,
        end: Option<u64>,
        wait: bool,
    ) -> Result<(), JsValue> {
        let fam = match family.as_str() {
            "flock" => LockFamily::Flock,
            "posix" => LockFamily::Posix,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let lk = match kind.as_str() {
            "shared" => LockKind::Shared,
            "exclusive" => LockKind::Exclusive,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let cancel = if wait {
            let c = Rc::new(LockCancel::default());
            if let Some(prev) = self
                .vfs_rt
                .borrow_mut()
                .lock_waits
                .insert((pid, kfd), Rc::clone(&c))
            {
                prev.cancel();
            }
            Some(c)
        } else {
            None
        };
        let res = self
            .with_proc_scope(scope_pid, async move {
                let fds = vfs.process_fds(pid)?;
                let file = fds.borrow().get(kfd)?;
                if let Some(c) = &cancel {
                    c.run(file.lock(fam, lk, range)).await
                } else {
                    file.try_lock(fam, lk, range).await
                }
            })
            .await;
        if wait {
            self.vfs_rt.borrow_mut().lock_waits.remove(&(pid, kfd));
        }
        res.map_err(map_errno)
    }

    pub fn kfd_cancel(&self, pid: u32, kfd: u32) {
        if let Some(cancel) = self.vfs_rt.borrow_mut().lock_waits.remove(&(pid, kfd)) {
            cancel.cancel();
        }
    }

    pub async fn kfd_unlock(
        &self,
        pid: u32,
        kfd: u32,
        family: String,
        start: u64,
        end: Option<u64>,
    ) -> Result<(), JsValue> {
        let fam = match family.as_str() {
            "flock" => LockFamily::Flock,
            "posix" => LockFamily::Posix,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope(scope_pid, async move {
            let fds = vfs.process_fds(pid)?;
            let file = fds.borrow().get(kfd)?;
            file.unlock(fam, range).await
        })
        .await
        .map_err(map_errno)
    }

    pub async fn kfd_test_lock(
        &self,
        pid: u32,
        kfd: u32,
        kind: String,
        start: u64,
        end: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        let lk = match kind.as_str() {
            "shared" => LockKind::Shared,
            "exclusive" => LockKind::Exclusive,
            _ => return Err(map_errno(Errno::EINVAL)),
        };
        let range = LockRange::new(start, end).ok_or_else(|| map_errno(Errno::EINVAL))?;
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).map_err(map_errno)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let conflict = self
            .with_proc_scope(scope_pid, async move {
                let fds = vfs.process_fds(pid)?;
                let file = fds.borrow().get(kfd)?;
                file.test_lock(lk, range).await
            })
            .await
            .map_err(map_errno)?;
        json_to_js(&json!(conflict))
    }

    pub fn kfd_dup(&self, pid: u32, kfd: u32) -> Result<u32, JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .get_mut(&pid)
                .ok_or_else(|| map_errno(Errno::ESRCH))?;
            let (sfd, target, attenuated_token) = {
                let entry = meta
                    .server_fds
                    .get(&kfd)
                    .filter(|e| !e.closing)
                    .ok_or_else(|| map_errno(Errno::EBADF))?;
                (
                    entry.sfd.clone(),
                    entry.target.clone(),
                    entry.attenuated_token.clone(),
                )
            };
            return meta
                .alloc_server_fd_full(sfd, target, false, attenuated_token)
                .map_err(map_errno);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let new_kfd = vfs.dup(pid, kfd, 0, false).map_err(map_errno)?;
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            if let Some(att) = meta.attenuated_kfds.get(&kfd).cloned() {
                meta.attenuated_kfds.insert(new_kfd, att);
            } else {
                meta.attenuated_kfds.remove(&new_kfd);
            }
        }
        Ok(new_kfd)
    }

    pub async fn kfd_dup2(&self, pid: u32, old_kfd: u32, new_kfd: u32) -> Result<u32, JsValue> {
        let old_is_server = (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&old_kfd);
        let new_is_server = (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&new_kfd);
        if old_is_server || new_is_server {
            if !old_is_server || !new_is_server {
                return Err(map_errno(Errno::EBADF));
            }
            let (sfd, target, attenuated_token) = {
                let rt = self.vfs_rt.borrow();
                let meta = rt
                    .proc_meta
                    .get(&pid)
                    .ok_or_else(|| map_errno(Errno::ESRCH))?;
                let entry = meta
                    .server_fds
                    .get(&old_kfd)
                    .filter(|e| !e.closing)
                    .ok_or_else(|| map_errno(Errno::EBADF))?;
                (
                    entry.sfd.clone(),
                    entry.target.clone(),
                    entry.attenuated_token.clone(),
                )
            };
            if old_kfd == new_kfd {
                return Ok(new_kfd);
            }
            let target_occupied = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .is_some_and(|m| m.server_fds.contains_key(&new_kfd));
            if target_occupied {
                // POSIX dup2 ignores errors when closing the replaced target descriptor.
                let _ = self.release_server_fd(pid, new_kfd, false).await;
            }
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .get_mut(&pid)
                .ok_or_else(|| map_errno(Errno::ESRCH))?;
            if !meta.server_fds.contains_key(&new_kfd) && meta.server_fds.len() >= 1024 {
                return Err(map_errno(Errno::EMFILE));
            }
            meta.server_fds.insert(
                new_kfd,
                ServerFdEntry {
                    sfd,
                    target,
                    cloexec: false,
                    closing: false,
                    attenuated_token,
                },
            );
            return Ok(new_kfd);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let res = vfs.dup2(pid, old_kfd, new_kfd).await.map_err(map_errno)?;
        if old_kfd != res
            && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
        {
            meta.forget_gui_fd(res);
            if let Some(att) = meta.attenuated_kfds.get(&old_kfd).cloned() {
                meta.attenuated_kfds.insert(res, att);
            } else {
                meta.attenuated_kfds.remove(&res);
            }
        }
        Ok(res)
    }

    pub fn kfd_set_cloexec(&self, pid: u32, kfd: u32, cloexec: bool) -> Result<(), JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let mut rt = self.vfs_rt.borrow_mut();
            let entry = rt
                .proc_meta
                .get_mut(&pid)
                .and_then(|m| m.server_fds.get_mut(&kfd))
                .ok_or_else(|| map_errno(Errno::EBADF))?;
            entry.cloexec = cloexec;
            return Ok(());
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        fds.borrow_mut()
            .set_cloexec(kfd, cloexec)
            .map_err(map_errno)
    }

    pub fn kfd_is_cloexec(&self, pid: u32, kfd: u32) -> Result<bool, JsValue> {
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            let rt = self.vfs_rt.borrow();
            return rt
                .proc_meta
                .get(&pid)
                .and_then(|m| m.server_fds.get(&kfd))
                .map(|e| e.cloexec)
                .ok_or_else(|| map_errno(Errno::EBADF));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let fds = vfs.process_fds(pid).map_err(map_errno)?;
        fds.borrow().get_cloexec(kfd).map_err(map_errno)
    }

    pub async fn kfd_close(&self, pid: u32, kfd: u32) -> Result<(), JsValue> {
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.forget_gui_fd(kfd);
        }
        if (SERVER_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&kfd) {
            return self
                .release_server_fd(pid, kfd, false)
                .await
                .map(|_| ())
                .map_err(|e| map_errno(e.errno));
        }
        let scope_pid = self.scope_pid_for_kfd(pid, kfd).unwrap_or(pid);
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.attenuated_kfds.remove(&kfd);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let res = self
            .with_proc_scope(scope_pid, async move { vfs.close(pid, kfd).await })
            .await;
        let should_flush_stage1_releases = res.is_ok()
            && pid == INIT
            && self.vfs_rt.borrow().stage1_fs_weak.strong_count() > 0
            && self
                .vfs_rt
                .borrow()
                .vfs
                .system_namespace()
                .borrow()
                .is_root_switched();
        if should_flush_stage1_releases {
            let vfs = self.vfs_rt.borrow().vfs.clone();
            if let Err(err) = vfs.releases().flush().await {
                let msg = format!("deferred VFS release flush failed on PID 1 close: {err:?}");
                crate::log_kernel_warn(&msg);
                self.vfs_rt.borrow_mut().banners.push(msg);
            }
        }
        res.map_err(map_errno)
    }

    /// Synchronize `/dev/pts/<index>` PTY slave nodes with `web/wasi/devices.mjs`.
    pub fn pty_register(&self, index: u32, uid: u32, gid: u32, mode: u16) {
        self.vfs_rt
            .borrow()
            .dev_pts
            .register_pty(index, uid, gid, mode);
    }

    pub fn pty_close(&self, index: u32) -> bool {
        self.vfs_rt.borrow().dev_pts.close_pty(index)
    }

    // =========================================================================
    // 5. Chroot- & MountNamespace-Faithful Executable + `#!` Shebang Resolution
    // =========================================================================

    pub async fn proc_resolve_exec(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
    ) -> Result<JsValue, JsValue> {
        self.proc_resolve_exec_scoped(pid, file, argv_json, path_env, search_path, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn proc_resolve_exec_scoped(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
        page_sudo: Option<bool>,
        page_session: Option<&str>,
    ) -> Result<JsValue, JsValue> {
        let val = self
            .proc_resolve_exec_scoped_value(
                pid,
                file,
                argv_json,
                path_env,
                search_path,
                page_sudo,
                page_session,
            )
            .await
            .map_err(|(errno, detail)| {
                if detail.is_empty() {
                    map_errno(errno)
                } else {
                    vfs_js_err(errno, detail)
                }
            })?;
        json_to_js(&val)
    }

    #[allow(clippy::too_many_arguments)]
    async fn proc_resolve_exec_scoped_value(
        &self,
        pid: u32,
        file: String,
        argv_json: String,
        path_env: Option<String>,
        search_path: bool,
        page_sudo: Option<bool>,
        page_session: Option<&str>,
    ) -> Result<Value, (Errno, String)> {
        let argv: Vec<String> = if argv_json.is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&argv_json).map_err(|e| (Errno::EINVAL, e.to_string()))?
        };
        let (vfs, cloud_mount, usr_fs_id, usr_blob_paths) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.cloud_mount),
                rt.usr_fs_id.clone(),
                Rc::clone(&rt.usr_blob_paths),
            )
        };

        let owner = {
            let rt = self.vfs_rt.borrow();
            if let Some(sid) = page_session {
                Some(
                    rt.sessions
                        .get(sid)
                        .map(|v| (sid.to_owned(), v.mnt_ns.clone()))
                        .ok_or_else(|| (Errno::ESTALE, String::new()))?,
                )
            } else {
                // Already-running processes keep their own MountNamespace and ProviderState liveness
                // checks even after login-session rotation or shutdown-scope end (e.g. cleanup
                // handlers forking `/usr/bin/*` after `end-session`, or `sh -i` after login change).
                rt.proc_meta
                    .get(&pid)
                    .and_then(|m| m.login_session.as_ref())
                    .and_then(|s| rt.sessions.get(s).map(|v| (s.clone(), v.mnt_ns.clone())))
            }
        };
        let chrooted = {
            let fs_ctx = vfs
                .process_fs_context(pid)
                .map_err(|e| (e, String::new()))?;
            let ns_root = vfs
                .process_namespace(pid)
                .unwrap_or_else(|_| vfs.system_namespace())
                .borrow()
                .root_anchor();
            let proc_root = fs_ctx.borrow().root.clone();
            !proc_root.same_anchor(&ns_root)
        };

        enum ResolveOut {
            Immediate(Value),
            LocalWasm {
                resolved_path: String,
                argv: Vec<String>,
                nosuid: bool,
                fs_id: FsId,
                mount_id: MountId,
                pin_owner: Option<u32>,
                provider: Rc<ProviderState>,
                bytes: Vec<u8>,
            },
        }

        let runtime = if chrooted {
            "resources-v1:chroot"
        } else {
            "resources-v1:no-usr-fallback"
        };

        let active_pid = if page_sudo.is_some() { None } else { Some(pid) };
        let sudo = page_sudo.unwrap_or(false);
        let out = self
            .with_root_cloud_scope(active_pid, sudo, async {
                let resolved = vfs
                    .resolve_exec(pid, &file, argv, path_env.as_deref(), search_path)
                    .await?;

                // Case 1: System `/usr` `ImageFs` (either directly mounted, bind-mounted inside a
                // `chroot`, OR unmodified in the base lower layer of a `systemd.volatile=yes` or
                // `sysext` `OverlayFs` — LIVE E2E #1!). Any binary copied up/created in a volatile
                // upper (`underlying_lower_origin == None`) or overridden by a higher `sysext`
                // layer (`origin_fs != usr_fs_id`) falls through to Case 2 (`local`, unverified).
                let (origin_fs, origin_ino) = resolved
                    .pin
                    .fs()
                    .underlying_lower_origin(resolved.entry.handle.node)
                    .unwrap_or((resolved.entry.handle.fs.clone(), resolved.entry.handle.node));
                if origin_fs == usr_fs_id
                    && let Some(asset_url) = usr_blob_paths.get(&origin_ino.ino).cloned()
                {
                    let canonical_usr_path = asset_url
                        .strip_suffix(".wasm")
                        .unwrap_or(&asset_url)
                        .to_string();
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    if !chrooted {
                        return Ok(ResolveOut::Immediate(json!({
                            "path": resolved.resolved_path,
                            "argv": resolved.argv,
                            "resolvedPath": resolved.resolved_path,
                            "execPath": canonical_usr_path,
                            "asset": asset_url,
                            "runtime": "resources-v1",
                            "noUsrFallback": false,
                            "chroot": false,
                            "chrooted": false,
                            "nosuid": resolved.nosuid,
                            "local": Value::Null,
                        })));
                    }
                    // Inside `chroot` with `/usr` bind-mounted: `/internal/exec` requires `local` when
                    // `chroot == true` so outside-root server `/usr` fallback is completely disabled.
                    let synth_digest = image::digest(asset_url.as_bytes());
                    return Ok(ResolveOut::Immediate(json!({
                        "path": resolved.resolved_path,
                        "argv": resolved.argv,
                        "resolvedPath": resolved.resolved_path,
                        "execPath": canonical_usr_path,
                        "asset": asset_url,
                        "runtime": runtime,
                        "noUsrFallback": true,
                        "chroot": true,
                        "chrooted": true,
                        "nosuid": resolved.nosuid,
                        "local": LocalExecutable {
                            digest: synth_digest,
                            size: 64,
                            cloud: true,
                        },
                    })));
                }

                // Case 2: All non-`/usr` executables (cloud files, Release v2 immutable
                // sysext/confext overlays, local mounts, `tmpfs`, private extension `image`, or
                // chrooted/cloud-attenuated executables) snapshot & verify bytes through `Vfs`
                // and run locally without server `/internal/exec`.
                let size = resolved.entry.metadata.size;
                if size > abi::EXEC_MAX {
                    let _ = resolved.file.close().await;
                    drain_releases(&vfs);
                    return Err(Errno::E2BIG);
                }
                let cap = usize::try_from(size).map_err(|_| Errno::E2BIG)?;
                let mut bytes = vec![0u8; cap];
                let mut off = 0usize;
                while off < bytes.len() {
                    let chunk = (bytes.len() - off).min(256 * 1024);
                    match resolved
                        .file
                        .read_at(&mut bytes[off..off + chunk], off as u64)
                        .await
                    {
                        Ok(0) => break,
                        Ok(n) => off += n,
                        Err(err) => {
                            let _ = resolved.file.close().await;
                            drain_releases(&vfs);
                            return Err(err);
                        }
                    }
                }
                bytes.truncate(off);
                let provider_state = Rc::clone(resolved.pin.provider());
                let mount_id = resolved.pin.id();
                let pin_owner = resolved.pin.owner_uid();
                let fs_id = resolved.entry.handle.fs.clone();
                let _ = resolved.file.close().await;
                drain_releases(&vfs);
                // Execute-only (`0o111`) remote CloudFs probe stub cannot be executed as snapshot local bytes.
                if resolved.pin.fstype() == vfs::FsType::Cloud
                    && cloud_mount.is_cloud_signed_in()
                    && bytes.as_slice() == WASM_HEADER_STUB
                {
                    return Err(Errno::EACCES);
                }
                Ok(ResolveOut::LocalWasm {
                    resolved_path: resolved.resolved_path,
                    argv: resolved.argv,
                    nosuid: resolved.nosuid,
                    fs_id,
                    mount_id,
                    pin_owner,
                    provider: provider_state,
                    bytes,
                })
            })
            .await
            .map_err(|e| (e, String::new()))?;

        let (
            resolved_path,
            resolved_argv,
            nosuid,
            fs_id,
            mount_id,
            pin_owner,
            provider_state,
            bytes,
        ) = match out {
            ResolveOut::Immediate(val) => return Ok(val),
            ResolveOut::LocalWasm {
                resolved_path,
                argv,
                nosuid,
                fs_id,
                mount_id,
                pin_owner,
                provider,
                bytes,
            } => (
                resolved_path,
                argv,
                nosuid,
                fs_id,
                mount_id,
                pin_owner,
                provider,
                bytes,
            ),
        };

        if bytes.len() < 8 || !bytes.starts_with(b"\0asm") {
            return Err((Errno::ENOEXEC, String::new()));
        }
        let off = bytes.len();
        let digest = image::digest(&bytes);
        let (cloud_allowed, exec_ticket) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let fs_cloud = rt
                .cloud_exec_by_fs
                .get(&fs_id)
                .copied()
                .unwrap_or_else(|| pin_owner.is_none());
            let proc_cloud = rt
                .proc_meta
                .get(&pid)
                .map(|m| m.cloud_access)
                .unwrap_or(true);
            if let Some((sid, ns)) = &owner
                && !rt
                    .sessions
                    .get(sid)
                    .is_some_and(|s| Rc::ptr_eq(&s.mnt_ns, ns))
            {
                return Err((Errno::ESTALE, String::new()));
            }
            let ticket = rt
                .alloc_exec_ticket(CachedExecTicket {
                    session_id: owner.map(|(sid, _)| sid),
                    bytes: Some(bytes),
                    mount_id,
                    provider: provider_state,
                })
                .map_err(|e| (e, String::new()))?;
            (fs_cloud && proc_cloud, ticket)
        };
        let exec_path = if resolved_path.starts_with('/') {
            resolved_path.clone()
        } else {
            format!("/{resolved_path}")
        };
        let local = LocalExecutable {
            digest: digest.clone(),
            size: off as u64,
            cloud: cloud_allowed,
        };
        Ok(json!({
            "path": resolved_path,
            "argv": resolved_argv,
            "resolvedPath": resolved_path,
            "execPath": exec_path,
            "asset": Value::Null,
            "runtime": runtime,
            "noUsrFallback": true,
            "chroot": chrooted,
            "chrooted": chrooted,
            "nosuid": nosuid,
            "local": local,
            "digest": digest,
            "execTicket": exec_ticket,
        }))
    }

    /// Retrieve cached verified bytes using a one-shot `execTicket` (or check post-compile mount
    /// liveness when `check_only == Some(true)`), checking `ProviderState`.
    pub fn take_local_exec_bytes(
        &self,
        key: String,
        check_only: Option<bool>,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let mut rt = self.vfs_rt.borrow_mut();
        let Some(entry) = rt.exec_tickets.get_mut(&key) else {
            return Ok(None);
        };
        entry.provider.check_health().map_err(map_errno)?;
        if check_only.unwrap_or(false) {
            Ok(Some(vec![1]))
        } else {
            Ok(entry.bytes.take())
        }
    }

    pub fn release_exec_ticket(&self, ticket: String) {
        self.vfs_rt.borrow_mut().exec_tickets.remove(&ticket);
    }

    /// Resolve a `session_begin`-free page execution request (e.g. shell command resolution
    /// against `session_id`'s `MountNamespace`).
    #[allow(clippy::too_many_arguments)]
    pub async fn session_resolve_exec(
        &self,
        session_id: String,
        file: String,
        argv_json: String,
        cwd: String,
        path_env: Option<String>,
        search_path: bool,
        sudo: bool,
    ) -> Result<JsValue, JsValue> {
        let (vfs, scoped_pid) = {
            let mut rt = self.vfs_rt.borrow_mut();
            (rt.vfs.clone(), rt.alloc_scoped_pid())
        };
        let (mnt_ns, mut cred, effective_sudo) = self
            .resolve_page_creds(&vfs, &session_id, 0o022, sudo)
            .await
            .map_err(map_errno)?;
        cred.umask = 0o022;
        vfs.spawn_process(scoped_pid, INIT, cred, Some(mnt_ns), None, None)
            .map_err(map_errno)?;
        self.with_page_scope(effective_sudo, async {
            if !cwd.is_empty()
                && cwd != "/"
                && let Err(err) = vfs.chdir(scoped_pid, &cwd).await
            {
                let _ = vfs.exit_process(scoped_pid).await;
                return Err(map_errno(err));
            }
            let res = self
                .proc_resolve_exec_scoped(
                    scoped_pid,
                    file,
                    argv_json,
                    path_env,
                    search_path,
                    Some(effective_sudo),
                    (!session_id.is_empty()).then_some(session_id.as_str()),
                )
                .await;
            let _ = vfs.exit_process(scoped_pid).await;
            res
        })
        .await
    }
}

fn check_proc_device_allowlist(
    allowed: Option<&BTreeSet<String>>,
    pin_fstype: Option<vfs::FsType>,
    meta: &vfs::Metadata,
) -> vfs::Result<()> {
    let Some(allow) = allowed else {
        return Ok(());
    };
    if meta.is_dir() {
        return Ok(());
    }
    if pin_fstype == Some(vfs::FsType::DevPts) {
        if allow.contains("ptmx") || allow.contains("pts") || allow.contains("tty") {
            return Ok(());
        }
        return Err(Errno::EPERM);
    }
    let is_dev_node =
        matches!(meta.file_type, FileType::CharDevice) || pin_fstype == Some(vfs::FsType::DevTmpFs);
    if !is_dev_node {
        return Ok(());
    }
    if let Some(rdev) = meta.rdev.as_deref() {
        let name = rdev.split(':').next_back().unwrap_or(rdev);
        if allow.contains(name) || allow.contains(rdev) {
            return Ok(());
        }
        // Standard local device rdev prefixes (e.g. `dev:null`, `pty:ptmx`, `vblk:vd0`).
        if let Some((prefix, rest)) = rdev.split_once(':')
            && (allow.contains(rest)
                || (prefix == "remote" && allow.contains(rest))
                || (prefix == "pty" && allow.contains("ptmx")))
        {
            return Ok(());
        }
    }
    Err(Errno::EPERM)
}

async fn resolve_local_group_gid(vfs: &Vfs, group_spec: &str) -> vfs::Result<u32> {
    let (file, entry) = vfs
        .open_file(
            crate::INIT,
            StartAnchor::Root,
            "/etc/group",
            abi::O_RDONLY,
            0,
        )
        .await?;
    let cap = usize::try_from(entry.metadata.size.min(4 * 1024 * 1024)).unwrap_or(0);
    let mut raw = vec![0u8; cap];
    let mut off = 0usize;
    while off < raw.len() {
        match file.read_at(&mut raw[off..], off as u64).await {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) => {
                let _ = file.close().await;
                return Err(e);
            }
        }
    }
    raw.truncate(off);
    let _ = file.close().await;
    let text = std::str::from_utf8(&raw).map_err(|_| Errno::EIO)?;
    let _ = kernel::accounts::parse_group(text).map_err(|_| Errno::EIO)?;
    let dyn_text = match vfs
        .open_file(
            crate::INIT,
            StartAnchor::Root,
            abi::homed::HOMED_USERDB_GROUP,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await
    {
        Ok((df, de)) => {
            let dcap = usize::try_from(de.metadata.size.min(1024 * 1024)).unwrap_or(0);
            let mut draw = vec![0u8; dcap];
            let mut doff = 0usize;
            while doff < draw.len() {
                match df.read_at(&mut draw[doff..], doff as u64).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => doff += n,
                }
            }
            draw.truncate(doff);
            let _ = df.close().await;
            String::from_utf8(draw).unwrap_or_default()
        }
        Err(_) => String::new(),
    };
    let merged = os_core::userdb::merge_group_entries(text, &dyn_text);
    if let Ok(num_gid) = group_spec.parse::<u32>() {
        merged
            .iter()
            .find(|g| g.gid == num_gid)
            .map(|g| g.gid)
            .ok_or(Errno::ENOENT)
    } else {
        merged
            .iter()
            .find(|g| g.name == group_spec)
            .map(|g| g.gid)
            .ok_or(Errno::ENOENT)
    }
}

fn resolve_service_namespace_locked(
    vfs: &Vfs,
    sessions: &HashMap<String, SessionVfs>,
    grant: &ServiceGrantSpec,
    uid: u32,
    parent_pid: Option<u32>,
    session_id: Option<&str>,
) -> Result<(Rc<RefCell<MountNamespace>>, Option<String>), abi::Error> {
    match grant.mount_namespace.as_str() {
        "" | "system" => {
            if !grant.bind_mounts.is_empty() {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "bind_mounts require isolated or session mount_namespace",
                ));
            }
            if grant.mount_namespace.is_empty()
                && uid != 0
                && let Some(ppid) = parent_pid
            {
                return Ok((
                    vfs.process_namespace(ppid).map_err(abi::Error::from)?,
                    session_id.map(str::to_owned),
                ));
            }
            Ok((vfs.system_namespace(), None))
        }
        "isolated" => {
            let parent_ns = parent_pid
                .and_then(|pp| vfs.process_namespace(pp).ok())
                .unwrap_or_else(|| vfs.system_namespace());
            let (cloned, _) = vfs.clone_namespace(&parent_ns);
            Ok((cloned, None))
        }
        "session" => {
            if uid == 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "session mount_namespace is forbidden for root units",
                ));
            }
            let sid =
                session_id.ok_or_else(|| abi::Error::because(Errno::EPERM, "missing user session"))?;
            let sess = sessions
                .get(sid)
                .ok_or_else(|| abi::Error::because(Errno::EPERM, "missing user session"))?;
            if sess.uid != uid {
                return Err(abi::Error::because(Errno::EPERM, "session uid mismatch"));
            }
            let (cloned, _) = vfs.clone_namespace(&sess.mnt_ns);
            Ok((cloned, Some(sid.to_string())))
        }
        _ => Err(abi::Error::because(
            Errno::EINVAL,
            "unknown service mount_namespace grant",
        )),
    }
}

async fn apply_service_bind(
    vfs: &Vfs,
    ns: &Rc<RefCell<MountNamespace>>,
    cred: &Cred,
    bm: &ServiceBindSpec,
) -> vfs::Result<()> {
    let ns_root = ns.borrow().root_anchor();
    let temp_ctx = vfs::FsContext {
        root: ns_root.clone(),
        cwd: ns_root,
        umask: cred.umask,
    };
    let empty_fds = vfs::FdTable::new();
    let bridge = vfs.proc_bridge().upgrade();
    let walked = vfs::walk::walk(
        cred,
        ns,
        &temp_ctx,
        &empty_fds,
        bridge.as_deref(),
        &StartAnchor::Root,
        &bm.source,
        vfs::WalkFlags::FOLLOW_LAST,
    )
    .await?;
    let vfs::WalkResult::Found {
        pin: src_pin,
        entry: src_entry,
        ..
    } = walked
    else {
        return Err(Errno::ENOENT);
    };
    let mut flags = src_pin.effective_flags();
    let mut locked = src_pin.locked_flags();
    if bm.read_only {
        flags.rdonly = true;
        locked |= mount_flags::MS_RDONLY;
    }
    let source_str = ns
        .borrow()
        .entry(src_pin.id())
        .map(|e| e.source.clone())
        .unwrap_or_else(|| "bind".to_string());
    let owner_uid = src_pin
        .owner_uid()
        .or_else(|| (cred.identity.id != 0).then_some(cred.identity.id));
    vfs.mount_on_namespace(
        ns,
        cred,
        Rc::clone(src_pin.backing()),
        Some((src_entry.handle, bm.source.clone())),
        &source_str,
        &bm.target,
        flags,
        locked,
        owner_uid,
    )
    .await
    .map(|_| ())
}

/// Clamp large 64-bit `StatFs` counters (e.g. `MemFs` returning `u64::MAX` for `files_free`)
/// to IEEE-754 `Number.MAX_SAFE_INTEGER` before passing through the JS JSON bridge, so
/// `JSON.parse` -> `JSON.stringify` never emits floats `>= 2^64` that fail `serde_json::from_value::<StatFs>`.
fn safe_statfs_for_js(mut sfs: abi::StatFs) -> abi::StatFs {
    const MAX_SAFE: u64 = (1u64 << 53) - 1;
    sfs.blocks = sfs.blocks.min(MAX_SAFE);
    sfs.bfree = sfs.bfree.min(MAX_SAFE);
    sfs.bavail = sfs.bavail.min(MAX_SAFE);
    sfs.files = sfs.files.min(MAX_SAFE);
    sfs.ffree = sfs.ffree.min(MAX_SAFE);
    sfs
}

fn unescape_mountinfo(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn content_type_for_path(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "txt" | "md" | "csv" | "log" | "sh" | "rs" | "ts" => "text/plain; charset=utf-8",
        "pdf" => "application/pdf",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

fn canonical_server_dev_path(
    cloud_mount: &CloudMountDriver,
    handle: &Handle,
    rdev: &str,
) -> Option<String> {
    if rdev.starts_with("snd:") {
        Some(
            cloud_mount
                .canonical_cloud_path(handle.node)
                .unwrap_or_else(|| format!("/dev/{}", rdev.replacen(':', "/", 1))),
        )
    } else if rdev == "snd" {
        Some(
            cloud_mount
                .canonical_cloud_path(handle.node)
                .unwrap_or_else(|| format!("/dev/{rdev}")),
        )
    } else if matches!(rdev, "archive" | "media" | "system") {
        Some(format!("/dev/{rdev}"))
    } else {
        None
    }
}

fn is_guest_remote_dev_path(raw: &str, prefix: &str) -> bool {
    if !raw.starts_with(prefix) {
        return false;
    }
    let rest = &raw[prefix.len()..];
    !rest.is_empty() && !rest.contains('/') && !rest.contains('\0') && rest != "." && rest != ".."
}

fn strip_proc_self_fd(path: &str) -> Option<&str> {
    let clean = path.trim_end_matches('/');
    clean
        .strip_prefix("/proc/self/fd/")
        .filter(|rest| !rest.is_empty() && !rest.contains('/'))
}

async fn resolve_default_creation_umask(
    vfs: &Vfs,
    pid: u32,
    anchor: StartAnchor,
    path: &str,
) -> Option<u16> {
    let trimmed = path.trim_end_matches('/');
    let parent_dir = match trimmed.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((p, _)) if !p.is_empty() => p,
        _ => ".",
    };
    if let Ok(sfs) = vfs.statfs(pid, anchor, parent_dir).await
        && matches!(
            sfs.fstype.as_str(),
            "opfs" | "hostfs" | "helperfs" | "sharefs"
        )
    {
        return vfs.set_umask(pid, 0o077).ok();
    }
    None
}

fn require_abs_call_path(path: &str) -> std::result::Result<(), abi::Error> {
    if path.is_empty() {
        return Err(Errno::ENOENT.into());
    }
    if path.contains('\0') {
        return Err(Errno::EINVAL.into());
    }
    if path.len() > abi::PATH_MAX {
        return Err(Errno::ENAMETOOLONG.into());
    }
    if !path.starts_with('/') {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "a path must be absolute",
        ));
    }
    Ok(())
}

fn validate_non_at_call_paths(call: &Call) -> std::result::Result<(), abi::Error> {
    match call {
        Call::Stat { path }
        | Call::Lstat { path }
        | Call::Getdents { path, .. }
        | Call::Access { path, .. }
        | Call::Readlink { path }
        | Call::Mkdir { path, .. }
        | Call::Mknod { path, .. }
        | Call::Rmdir { path }
        | Call::Unlink { path }
        | Call::Symlink { path, .. }
        | Call::Chmod { path, .. }
        | Call::Chown { path, .. }
        | Call::Utimens { path, .. }
        | Call::Statfs { path }
        | Call::Getxattr { path, .. }
        | Call::Setxattr { path, .. }
        | Call::Listxattr { path, .. }
        | Call::Removexattr { path, .. }
        | Call::Open { path, .. }
        | Call::InotifyAddWatch { path, .. } => require_abs_call_path(path),
        Call::Rename { from, to, .. } | Call::Link { from, to, .. } => {
            require_abs_call_path(from)?;
            require_abs_call_path(to)
        }
        Call::Pread {
            path: Some(path), ..
        } => require_abs_call_path(path),
        _ => Ok(()),
    }
}

enum PageForward {
    Local,
    Server,
    Delegated(AuthorityPageFd),
}

impl Kernel {
    pub(crate) async fn sys_chroot_core(&self, pid: u32, path: String) -> Result<(), Errno> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        self.with_proc_scope_retry(pid, || {
            let vfs = vfs.clone();
            let path = path.clone();
            async move { vfs.chroot(pid, &path).await }
        })
        .await?;
        let should_flush_stage1_releases = pid == INIT
            && vfs.system_namespace().borrow().is_root_switched()
            && self.vfs_rt.borrow().stage1_fs_weak.strong_count() > 0;
        if should_flush_stage1_releases
            && let Err(err) = vfs.releases().flush().await
        {
            let msg = format!("deferred VFS release flush failed on PID 1 chroot: {err:?}");
            crate::log_kernel_warn(&msg);
            self.vfs_rt.borrow_mut().banners.push(msg);
        }
        Ok(())
    }

    pub(crate) async fn sys_mount_core(
        &self,
        pid: u32,
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        raw_flags: u64,
        data: Option<String>,
    ) -> Result<(), Errno> {
        let src = source.unwrap_or_default();
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let ns = vfs.process_namespace(pid)?;
        let ns_id = ns.borrow().id();
        // Stage 1 `early_init` (PID 1, uid 0): when Stage 0/1 already pre-mounted `/sysroot`
        // (`cowfs`/`tmpfs`), `/sysroot/home` (`cowfs`), `/sysroot/usr` (`image`), or `/sysroot/tmp`
        // (`tmpfs`) with verified OPFS/IndexedDB handles, treat matching PID 1 mount calls as
        // idempotent so the real packaged `/init` -> `switch_root` -> `/usr/bin/init` chain runs
        // end-to-end (Codex Finding #2).
        if pid == INIT
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
        {
            let expected_fs = match (target.as_str(), fstype.as_deref()) {
                ("/sysroot", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot", Some("tmpfs")) => Some(vfs::FsType::TmpFs),
                ("/sysroot", Some("cloud")) => Some(vfs::FsType::Cloud),
                ("/sysroot/boot", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot/home", Some("cowfs")) => Some(vfs::FsType::Cowfs),
                ("/sysroot/usr", Some("image")) => Some(vfs::FsType::Image),
                ("/sysroot/tmp", Some("tmpfs")) => Some(vfs::FsType::TmpFs),
                _ => None,
            };
            if let Some(want_type) = expected_fs {
                let mut cloud_claim_matches = true;
                if want_type == vfs::FsType::Cloud {
                    let mut req_sr: Option<String> = None;
                    let mut req_gen: Option<u64> = None;
                    if let Some(opts_raw) = data.as_deref() {
                        for item in opts_raw.split(',').filter(|s| !s.is_empty()) {
                            if let Some((k, v)) = item.split_once('=') {
                                if k == "sysroot" {
                                    if !abi::auth_v2::valid_cluster_record_id(v)
                                        || v == abi::sysroot::DEFAULT_SYSROOT_ID
                                    {
                                        return Err(Errno::EINVAL);
                                    }
                                    req_sr = Some(v.to_owned());
                                } else if k == "generation" || k == "claim_generation" {
                                    let parsed = v.parse::<u64>().map_err(|_| Errno::EINVAL)?;
                                    if parsed == 0 {
                                        return Err(Errno::EINVAL);
                                    }
                                    req_gen = Some(parsed);
                                }
                            }
                        }
                    }
                    if req_sr.is_some() || req_gen.is_some() {
                        let root_id = ns.borrow().root_mount_id();
                        let mounted_fs_id = ns
                            .borrow()
                            .mounts()
                            .values()
                            .rfind(|m| {
                                m.slot.backing.fstype == vfs::FsType::Cloud
                                    && m.parent.as_ref().is_some_and(|p| {
                                        p.parent_pin.id() == root_id
                                            && p.mp_name.as_deref() == Some("sysroot")
                                    })
                            })
                            .map(|m| m.slot.backing.fs.id().0.clone());
                        cloud_claim_matches = match mounted_fs_id {
                            Some(fid) => {
                                let rest = fid.strip_prefix("cloud:");
                                let (cur_sr, cur_gen) = rest
                                    .and_then(|r| r.rsplit_once('@'))
                                    .and_then(|(s, g)| g.parse::<u64>().ok().map(|gv| (s, gv)))
                                    .map_or((None, None), |(s, g)| (Some(s), Some(g)));
                                req_sr.as_deref().is_none_or(|want| cur_sr == Some(want))
                                    && req_gen.is_none_or(|want| cur_gen == Some(want))
                            }
                            None => false,
                        };
                    }
                }
                let already = cloud_claim_matches
                    && self
                        .with_proc_scope(INIT, vfs.statfs(INIT, StartAnchor::Root, &target))
                        .await
                        .ok()
                        .map(|sf| match want_type {
                            vfs::FsType::Cowfs => {
                                sf.f_type == abi::contract::fs_magic::OS_COWFS_MAGIC
                                    || (target == "/sysroot/home"
                                        && sf.f_type == abi::contract::fs_magic::TMPFS_MAGIC)
                            }
                            vfs::FsType::Image => {
                                sf.f_type == abi::contract::fs_magic::SQUASHFS_MAGIC
                                    || sf.f_type == abi::contract::fs_magic::OVERLAYFS_SUPER_MAGIC
                                    || sf.f_type == abi::contract::fs_magic::OS_COWFS_MAGIC
                            }
                            vfs::FsType::TmpFs => sf.f_type == abi::contract::fs_magic::TMPFS_MAGIC,
                            vfs::FsType::Cloud => {
                                sf.f_type == abi::contract::fs_magic::OS_CLOUD_MAGIC
                            }
                            _ => false,
                        })
                        .unwrap_or(false);
                if already {
                    return Ok(());
                }
            }
        }
        // Stage 1 PID 1 `early_init` (`stage_extra_into_sysroot`) bind-mounts `/.extra` onto
        // `/sysroot/.extra`. Treat that as idempotent when Stage 1 already mounted verified RO
        // `tmpfs:extra` onto `/sysroot/.extra` so `early_init` never stacks a duplicate mount or
        // bind-mounts `stage1_root` into `/sysroot/.extra` (LIVE E2E #11).
        if pid == INIT
            && (raw_flags & mount_flags::MS_BIND) != 0
            && (raw_flags & (mount_flags::MS_MOVE | mount_flags::MS_REMOUNT)) == 0
            && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
            && src == "/.extra"
            && target == "/sysroot/.extra"
        {
            let already_extra = {
                let ns_ref = ns.borrow();
                let root_id = ns_ref.root_mount_id();
                let sysroot_id = ns_ref
                    .mounts()
                    .values()
                    .rfind(|m| {
                        m.parent.as_ref().is_some_and(|p| {
                            p.parent_pin.id() == root_id && p.mp_name.as_deref() == Some("sysroot")
                        })
                    })
                    .map(|m| m.slot.id);
                sysroot_id.is_some_and(|sr_id| {
                    ns_ref.mounts().values().any(|m| {
                        m.slot.backing.fs.id().0 == "tmpfs:extra"
                            && m.parent.as_ref().is_some_and(|p| {
                                p.parent_pin.id() == sr_id && p.mp_name.as_deref() == Some(".extra")
                            })
                    })
                })
            };
            if already_extra {
                return Ok(());
            }
        }
        // Optional `mount -t cloud` mounts feature-frozen `CloudMountDriver` (`FsType::Cloud`)
        // strictly when signed into Cloud with `scope.cloud_fs == true`; fails `ENOTCONN` offline!
        if fstype.as_deref() == Some("cloud")
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let allowed = self
                .state
                .borrow()
                .cloud_session
                .as_ref()
                .is_some_and(|cs| cs.scope.cloud_fs);
            if !allowed {
                return Err(Errno::ENOTCONN);
            }
            let mut requested_sysroot: Option<String> = None;
            let mut requested_generation: Option<u64> = None;
            if let Some(opts_raw) = data.as_deref() {
                for item in opts_raw.split(',').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = item.split_once('=') {
                        if k == "sysroot" {
                            if !abi::auth_v2::valid_cluster_record_id(v)
                                || v == abi::sysroot::DEFAULT_SYSROOT_ID
                            {
                                return Err(Errno::EINVAL);
                            }
                            requested_sysroot = Some(v.to_owned());
                        } else if k == "generation" || k == "claim_generation" {
                            let parsed = v.parse::<u64>().map_err(|_| Errno::EINVAL)?;
                            if parsed == 0 {
                                return Err(Errno::EINVAL);
                            }
                            requested_generation = Some(parsed);
                        } else {
                            return Err(Errno::EINVAL);
                        }
                    } else if !matches!(item, "ro" | "rw" | "nosuid" | "nodev" | "noexec") {
                        return Err(Errno::EINVAL);
                    }
                }
            }
            // Phase 2 (#133): implicit default `cloudfs` auto-fallback is retired.
            // Require explicit non-default `sysroot=<id>` and positive `generation=<N>`.
            let sr_id = requested_sysroot.ok_or(Errno::EINVAL)?;
            let claim_gen = requested_generation.ok_or(Errno::EINVAL)?;
            // `R3-H3` + `R4-M12`: resolve `target` without following symlinks relative to the
            // caller's namespace root AND enforce BOTH canonical path policy and handle-level
            // `is_locked_base_handle` / `locked_base_paths_under` BEFORE creating a driver or
            // calling `vfs.mount_on_namespace`, preventing overmounts of `/etc/os-release` or
            // non-canonical mounts carrying inherited overlay locks!
            let effective_target = self
                .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
                .await?;
            let (dst_pin, dst_entry) = match self
                .with_proc_scope(
                    pid,
                    vfs.resolve_open(
                        pid,
                        StartAnchor::AtFdCwd,
                        &target,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    ),
                )
                .await?
            {
                vfs::walk::WalkResult::Found { pin, entry, .. } => (pin, entry),
                _ => return Err(Errno::ENOENT),
            };
            if vfs::overlayfs::is_locked_base_mount_target(&effective_target)
                || dst_pin.fs().is_locked_base_handle(&dst_entry.handle)
            {
                return Err(Errno::EPERM);
            }
            let ns_switched = ns.borrow().is_root_switched();
            if !(!ns_switched
                && matches!(
                    effective_target.as_str(),
                    "/sysroot" | "/sysroot/usr" | "/usr"
                ))
                && (vfs::overlayfs::target_shadows_locked_base_path(&effective_target)
                    || !dst_pin
                        .fs()
                        .locked_base_paths_under(&dst_entry.handle)
                        .is_empty())
            {
                return Err(Errno::EPERM);
            }
            let mount_key = format!("{sr_id}@{claim_gen}");
            let cloud_mount = {
                let mut rt = self.vfs_rt.borrow_mut();
                let base = Rc::clone(&rt.cloud_mount);
                rt.extra_cloud_mounts
                    .entry(mount_key)
                    .or_insert_with(|| base.spawn_sysroot_driver(sr_id.clone(), claim_gen))
                    .clone()
            };
            let backing = Rc::new(MountBacking::new(
                cloud_mount as Rc<dyn Filesystem>,
                vfs::FsType::Cloud,
            ));
            let mflags = MountFlags {
                rdonly: raw_flags & mount_flags::MS_RDONLY != 0,
                nosuid: raw_flags & mount_flags::MS_NOSUID != 0,
                nodev: raw_flags & mount_flags::MS_NODEV != 0,
                noexec: raw_flags & mount_flags::MS_NOEXEC != 0,
                ..MountFlags::default()
            };
            let source_label = if !src.is_empty() {
                src.clone()
            } else {
                format!("cloud:{sr_id}")
            };
            let sys_ns = vfs.system_namespace();
            let sys_ns_id = sys_ns.borrow().id();
            let boot_stage = self.vfs_rt.borrow().boot_stage;
            if boot_stage == crate::boot_stage::BootStage::Stage2
                && ns_id != sys_ns_id
                && is_nextroot_bridge_path(&effective_target)
            {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let sys_mid = self
                    .with_page_scope(
                        false,
                        vfs.mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&backing),
                            None,
                            &source_label,
                            &effective_target,
                            mflags,
                            raw_flags,
                            None,
                        ),
                    )
                    .await?;
                if let Err(err) = self
                    .with_page_scope(
                        false,
                        vfs.mount_on_namespace(
                            &ns,
                            &proc_cred,
                            backing,
                            None,
                            &source_label,
                            &effective_target,
                            mflags,
                            raw_flags,
                            None,
                        ),
                    )
                    .await
                {
                    if let Err(um_err) = self
                        .with_proc_scope(
                            INIT,
                            vfs.umount2_expected(
                                INIT,
                                &effective_target,
                                umount_flags::UMOUNT_NOFOLLOW,
                                Some(sys_mid),
                            ),
                        )
                        .await
                        && um_err != Errno::ENOENT
                        && um_err != Errno::EINVAL
                    {
                        let _ = self
                            .with_proc_scope(
                                INIT,
                                vfs.umount2_expected(
                                    INIT,
                                    &effective_target,
                                    umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                    Some(sys_mid),
                                ),
                            )
                            .await;
                    }
                    self.notify_ns_changed(sys_ns_id);
                    return Err(err);
                }
                self.notify_ns_changed(sys_ns_id);
                self.notify_ns_changed(ns_id);
                return Ok(());
            }
            self.with_page_scope(
                false,
                vfs.mount_on_namespace(
                    &ns,
                    &proc_cred,
                    backing,
                    None,
                    &source_label,
                    &effective_target,
                    mflags,
                    raw_flags,
                    None,
                ),
            )
            .await?;
            self.notify_ns_changed(ns_id);
            return Ok(());
        }
        // Phase 5 (#136 R4): Root `/run/nextroot` (and `/run/nextroot/...`) Stage 2 system
        // namespace bridge. Interactive shells and `window.os.exec(..., { sudo: true })` execute
        // inside a private cloned session mount namespace (`sess_ns`), whereas
        // `BOOT_IOC_SOFT_REBOOT_CHECK`/`PREPARE`/`EXEC` inspect `/run/nextroot` via `INIT`
        // (`sys_ns`). Reject non-root callers with `EPERM`, and for Stage 2 root callers in a
        // non-system namespace perform the mount on `sys_ns` AND mirror the exact same
        // `MountBacking`, `MountFlags`, and `source` label onto the caller's namespace (rolling
        // back `sys_ns` if attaching to the caller namespace fails).
        let sys_ns = vfs.system_namespace();
        let sys_ns_id = sys_ns.borrow().id();
        let boot_stage = self.vfs_rt.borrow().boot_stage;
        if let Ok(canonical_target) = self
            .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
            .await
            && is_nextroot_bridge_path(&canonical_target)
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            if boot_stage == crate::boot_stage::BootStage::Stage2 && ns_id != sys_ns_id {
                return self
                    .sys_mount_nextroot_bridge(
                        &vfs,
                        pid,
                        &ns,
                        ns_id,
                        &sys_ns,
                        sys_ns_id,
                        &src,
                        &target,
                        &canonical_target,
                        fstype.as_deref(),
                        raw_flags,
                        data.as_deref(),
                    )
                    .await;
            }
        }
        let remount_target = (raw_flags & mount_flags::MS_REMOUNT != 0).then(|| target.clone());
        let is_move = (raw_flags & mount_flags::MS_MOVE) != 0;
        let in_stage1 = self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage1
            && !vfs.system_namespace().borrow().is_root_switched();
        // `R6-H1`: Resolve `MS_MOVE` target SEMANTICALLY (via `resolve_canonical_mount_target`
        // AND `(dst_pin.id() == ns_root_id && dst_entry.handle.node == dst_pin.root_node())`) so
        // non-literal paths like `"/."` or `"//"` NEVER bypass candidate pinning or Stage 2 merge!
        let move_onto_root = if pid == INIT && is_move {
            if target == "/" {
                true
            } else {
                let canonical_is_root = self
                    .with_proc_scope(INIT, vfs.resolve_canonical_mount_target(INIT, &target))
                    .await
                    .is_ok_and(|p| p == "/");
                if canonical_is_root {
                    true
                } else {
                    let ns_root_id = vfs.system_namespace().borrow().root_mount_id();
                    matches!(
                        self.with_proc_scope(
                            INIT,
                            vfs.resolve_open(
                                INIT,
                                StartAnchor::AtFdCwd,
                                &target,
                                abi::O_PATH | abi::O_NOFOLLOW,
                            ),
                        )
                        .await,
                        Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                            if pin.id() == ns_root_id && entry.handle.node == pin.root_node()
                    )
                }
            }
        } else {
            false
        };
        let target_is_var = target == "/var";

        // `R3-H6` + `R4-H1` + `R5-H1` + `R6-H1`: Whenever PID 1 invokes `switch_root`'s `MS_MOVE`
        // onto the namespace root while still in `Stage1`, ALWAYS resolve and pin
        // `expected_root_move_id = Some(cand_id)` AND ALWAYS dispatch through
        // `vfs.move_mount_root_expected(..., expected_root_move_id)` (NEVER falling through to
        // generic `vfs.mount` when preflight `resolve_open(&src)` failed or `expected_root_move_id`
        // is `None`!). If `/var` is mounted on the candidate root and Stage 2 extension auto-merge
        // hasn't completed yet, run it transactionally via `Stage2AutoMergeTx` BEFORE pivoting
        // `sys_ns`, and unwind candidate overlays + Stage 2 completion flags if either merge OR
        // `move_mount_root_expected` fails!
        type PrePivotExtTx = (
            MountId,
            Vfs,
            Rc<RefCell<crate::ext_bridge::ExtManagerState>>,
            crate::ext_bridge::Stage2AutoMergeTx,
            Vec<String>,
        );
        let mut expected_root_move_id: Option<MountId> = None;
        let mut pre_pivot_tx: Option<PrePivotExtTx> = None;
        let is_stage1_root_pivot = move_onto_root && in_stage1;
        // Dispatch ALL Stage 1 PID 1 `MS_MOVE` calls (including when `move_onto_root` is true and
        // preflight `resolve_open(&src)` failed, or when `target` mutates concurrently toward `/`)
        // through `move_mount_root_expected`, where `None` fails closed with `EACCES` on root `/`
        // and runs non-root `MS_MOVE` normally!
        let enforce_root_expected_move = pid == INIT && is_move && in_stage1;
        if is_stage1_root_pivot
            && let Ok(vfs::walk::WalkResult::Found { pin, entry, .. }) = self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(
                        INIT,
                        StartAnchor::AtFdCwd,
                        &src,
                        abi::O_PATH | abi::O_DIRECTORY,
                    ),
                )
                .await
        {
            let cand_id = pin.id();
            let (root_id, var_mounted_on_cand) = {
                let sys_ns = vfs.system_namespace();
                let ns_ref = sys_ns.borrow();
                let root_id = ns_ref.root_mount_id();
                let var_mounted = ns_ref.mounts().values().any(|m| {
                    m.parent.as_ref().is_some_and(|p| {
                        p.parent_pin.id() == cand_id && p.mp_name.as_deref() == Some("var")
                    })
                });
                (root_id, var_mounted)
            };
            if cand_id != root_id && entry.handle.node == pin.root_node() {
                expected_root_move_id = Some(cand_id);
                let needs_stage2_merge = !self
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow()
                    .stage2_auto_merge_complete();
                if var_mounted_on_cand && needs_stage2_merge {
                    let (open_ref, open_entry) = self
                        .with_proc_scope(
                            INIT,
                            vfs.open_file(
                                INIT,
                                StartAnchor::AtFdCwd,
                                &src,
                                abi::O_PATH | abi::O_DIRECTORY,
                                0,
                            ),
                        )
                        .await?;
                    if open_entry.handle.fs != *pin.fs().id()
                        || open_entry.handle.node != pin.root_node()
                    {
                        let _ = open_ref.close().await;
                        return Err(Errno::EACCES);
                    }
                    struct RestoreInitRootGuard {
                        ctx: vfs::context::SharedFsContext,
                        prev_root: Option<vfs::context::PathAnchor>,
                    }
                    impl Drop for RestoreInitRootGuard {
                        fn drop(&mut self) {
                            if let Some(prev) = self.prev_root.take() {
                                self.ctx.borrow_mut().root = prev;
                            }
                        }
                    }

                    let init_ctx = vfs.process_fs_context(INIT)?;
                    let cand_anchor = vfs::context::PathAnchor {
                        pin: pin.clone(),
                        handle: open_entry.handle,
                        open: open_ref,
                    };
                    let prev_root = std::mem::replace(&mut init_ctx.borrow_mut().root, cand_anchor);
                    let mut root_guard = RestoreInitRootGuard {
                        ctx: init_ctx,
                        prev_root: Some(prev_root),
                    };

                    let (vfs_ref, ext_state, op_lock) = {
                        let rt = self.vfs_rt.borrow();
                        let op_lock = Rc::clone(&rt.ext_state.borrow().op_lock);
                        (rt.vfs.clone(), Rc::clone(&rt.ext_state), op_lock)
                    };
                    let _ext_guard = op_lock.lock().await;
                    let boot_trust = ext_state
                        .borrow()
                        .boot_trust
                        .clone()
                        .or_else(crate::current_boot_trust);
                    let mut ext_tx = crate::ext_bridge::Stage2AutoMergeTx::begin(&ext_state);
                    let merge_res = Box::pin(ext_tx.run_auto_merge(
                        &vfs_ref,
                        &ext_state,
                        &|| self.collect_extra_namespaces(&vfs_ref),
                        boot_trust,
                        crate::now_secs(),
                    ))
                    .await;
                    if let Err(e) = merge_res {
                        ext_tx
                            .rollback_in_current_root(
                                &vfs_ref,
                                &ext_state,
                                &|| self.collect_extra_namespaces(&vfs_ref),
                            )
                            .await;
                        let tmp_anchor = {
                            let prev = root_guard
                                .prev_root
                                .take()
                                .expect("prev_root present before explicit restore");
                            std::mem::replace(&mut root_guard.ctx.borrow_mut().root, prev)
                        };
                        let _ = tmp_anchor.open.close().await;
                        drop(tmp_anchor.pin);
                        return Err(e.errno);
                    }
                    let ext_warnings = merge_res.expect("checked ok");

                    // Restore PID 1's root anchor and close the temporary candidate `PathAnchor`
                    // explicitly before `move_mount_root_expected` runs.
                    let tmp_anchor = {
                        let prev = root_guard
                            .prev_root
                            .take()
                            .expect("prev_root present before explicit restore");
                        std::mem::replace(&mut root_guard.ctx.borrow_mut().root, prev)
                    };
                    let _ = tmp_anchor.open.close().await;
                    drop(tmp_anchor.pin);

                    pre_pivot_tx = Some((cand_id, vfs_ref, ext_state, ext_tx, ext_warnings));
                }
            }
        }

        let vfs_for_mount = vfs.clone();
        // `R5-H3` + `R6-H2`: Exclude BOTH `MS_MOVE` and propagation-only calls (`MS_PRIVATE` /
        // `MS_SHARED` / `MS_SLAVE` / `MS_UNBINDABLE` without `MS_BIND | MS_MOVE` and with empty
        // `fstype`) from destructive `/var` rollback tracking — AND exclude propagation-only calls
        // from `triggers_var_stage2` so `--make-private /var` NEVER tracks or unmounts live `/var`!
        let is_propagation = (raw_flags
            & (mount_flags::MS_PRIVATE
                | mount_flags::MS_SHARED
                | mount_flags::MS_SLAVE
                | mount_flags::MS_UNBINDABLE))
            != 0
            && (raw_flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE)) == 0
            && fstype.as_deref().is_none_or(str::is_empty);
        let triggers_var_stage2 =
            pid == INIT && remount_target.is_none() && target_is_var && !is_propagation;
        let track_var_ids = triggers_var_stage2 && !is_move;
        let mount_res: vfs::Result<Vec<MountId>> = self
            .with_proc_scope(pid, async move {
                if enforce_root_expected_move || expected_root_move_id.is_some() {
                    vfs_for_mount
                        .move_mount_root_expected(pid, &src, &target, raw_flags, expected_root_move_id)
                        .await
                        .map(|_| Vec::new())
                } else if track_var_ids {
                    vfs_for_mount
                        .mount_returning_ids(
                            pid,
                            &src,
                            &target,
                            fstype.as_deref(),
                            raw_flags,
                            data.as_deref(),
                        )
                        .await
                } else {
                    vfs_for_mount
                        .mount(
                            pid,
                            &src,
                            &target,
                            fstype.as_deref(),
                            raw_flags,
                            data.as_deref(),
                        )
                        .await
                        .map(|_| Vec::new())
                }
            })
            .await;
        let mounted_var_ids: Vec<MountId> = match mount_res {
            Ok(ids) => {
                if let Some((_, vfs_ref, _ext_state, ext_tx, ext_warnings)) = pre_pivot_tx.take() {
                    ext_tx.commit().await;
                    if !ext_warnings.is_empty() {
                        self.vfs_rt.borrow_mut().banners.extend(ext_warnings);
                    }
                    let live_nss = self.collect_extra_namespaces(&vfs_ref);
                    self.notify_namespaces_changed(&vfs_ref, &live_nss);
                }
                ids
            }
            Err(err) => {
                if let Some((cand_id, vfs_ref, ext_state, ext_tx, _)) = pre_pivot_tx.take() {
                    let op_lock = Rc::clone(&ext_state.borrow().op_lock);
                    let _ext_guard = op_lock.lock().await;
                    ext_tx
                        .rollback_after_move_failure(
                            &vfs_ref,
                            &ext_state,
                            cand_id,
                            &|| self.collect_extra_namespaces(&vfs_ref),
                        )
                        .await;
                    let live_nss = self.collect_extra_namespaces(&vfs_ref);
                    self.notify_namespaces_changed(&vfs_ref, &live_nss);
                }
                return Err(err);
            }
        };
        // `WEB-R3-P1-02` + `R2-H4` + `R3-H6` + `R4-M15`: transition `boot_stage` from `Stage1` ->
        // `Stage2` strictly AFTER PID 1 completes the real `switch_root` root pivot (`MS_MOVE` onto
        // `"/"`) AND NEVER while mandatory Stage 2 extension merges remain unexecuted (e.g. when
        // `/var` is not yet mounted). When `/var` mounts after `switch_root` (`is_root_switched()`),
        // run Stage 2 auto-merge and undo ONLY newly created owned `/var` mounts on failure (`R5-H3`).
        if move_onto_root {
            let mut rt = self.vfs_rt.borrow_mut();
            if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                let ext = rt.ext_state.borrow();
                let ready =
                    ext.stage2_auto_merge_complete() || !ext.has_mandatory_stage2_selectors();
                drop(ext);
                if ready {
                    rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                }
            }
        } else if triggers_var_stage2
            && vfs.system_namespace().borrow().is_root_switched()
            && !self
                .vfs_rt
                .borrow()
                .ext_state
                .borrow()
                .stage2_auto_merge_complete()
        {
            let (vfs_ref, ext_state, op_lock) = {
                let rt = self.vfs_rt.borrow();
                let op_lock = Rc::clone(&rt.ext_state.borrow().op_lock);
                (rt.vfs.clone(), Rc::clone(&rt.ext_state), op_lock)
            };
            let _ext_guard = op_lock.lock().await;
            let boot_trust = ext_state
                .borrow()
                .boot_trust
                .clone()
                .or_else(crate::current_boot_trust);
            let merge_res = Box::pin(
                crate::ext_bridge::auto_merge_stage2_extensions_dynamic(
                    &vfs_ref,
                    &ext_state,
                    &|| self.collect_extra_namespaces(&vfs_ref),
                    boot_trust,
                    crate::now_secs(),
                ),
            )
            .await;
            let ext_warnings = match merge_res {
                Ok(warnings) => warnings,
                Err(e) => {
                    // `R4-M15` + `R5-H3`: Undo ONLY newly mounted `/var` IDs (never `MS_MOVE`),
                    // using `umount2_expected_owned` with the exact owned ID set so foreign child
                    // mounts created under `/var` during the async merge are NEVER detached!
                    let owned_var_ids: std::collections::BTreeSet<MountId> =
                        mounted_var_ids.iter().copied().collect();
                    for mid in mounted_var_ids.into_iter().rev() {
                        if let Err(um_e) = vfs_ref
                            .umount2_expected_owned(
                                INIT,
                                "/var",
                                abi::umount_flags::UMOUNT_NOFOLLOW,
                                mid,
                                &owned_var_ids,
                            )
                            .await
                            && um_e != Errno::ENOENT
                            && um_e != Errno::EINVAL
                        {
                            let _ = vfs_ref
                                .umount2_expected_owned(
                                    INIT,
                                    "/var",
                                    abi::umount_flags::MNT_DETACH
                                        | abi::umount_flags::UMOUNT_NOFOLLOW,
                                    mid,
                                    &owned_var_ids,
                                )
                                .await;
                        }
                    }
                    self.notify_ns_changed(ns_id);
                    return Err(e.errno);
                }
            };
            if !ext_warnings.is_empty() {
                self.vfs_rt.borrow_mut().banners.extend(ext_warnings);
            }
            if ext_state.borrow().stage2_auto_merge_complete() {
                let mut rt = self.vfs_rt.borrow_mut();
                if rt.boot_stage == crate::boot_stage::BootStage::Stage1 {
                    rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                }
            }
            let live_nss = self.collect_extra_namespaces(&vfs_ref);
            self.notify_namespaces_changed(&vfs_ref, &live_nss);
        }
        if let Some(ref target) = remount_target {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(shared) = rt.shared_user_mounts.get_mut(target) {
                let updated = MountFlags::from_accepted(raw_flags);
                shared.mflags.rdonly = updated.rdonly;
                shared.mflags.noexec = updated.noexec;
                let new_flags = shared.mflags;
                let backing = Rc::clone(&shared.backing);
                let vfs_ref = rt.vfs.clone();
                let mut nss = vec![vfs_ref.system_namespace()];
                for sess in rt.sessions.values() {
                    nss.push(Rc::clone(&sess.mnt_ns));
                }
                drop(rt);
                for other_ns in nss {
                    if Rc::ptr_eq(&other_ns, &ns) {
                        continue;
                    }
                    let ns_ref = other_ns.borrow();
                    for entry in ns_ref.mounts().values() {
                        if entry.slot.allow_other() && Rc::ptr_eq(&entry.slot.backing, &backing) {
                            entry.slot.set_flags(new_flags);
                        }
                    }
                }
            }
        }
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn sys_mount_nextroot_bridge(
        &self,
        vfs: &Vfs,
        pid: u32,
        ns: &Rc<RefCell<MountNamespace>>,
        ns_id: vfs::NamespaceId,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        src: &str,
        target: &str,
        canonical_target: &str,
        fstype: Option<&str>,
        raw_flags: u64,
        data: Option<&str>,
    ) -> Result<(), Errno> {
        let clean_with_priv = mount_flags::accepted(raw_flags)?;
        let clean = clean_with_priv & !mount_flags::MS_PRIVATE;

        // 1. Propagation-only (`MS_PRIVATE [| MS_REC]` with no other action and empty `fstype`).
        if (clean_with_priv & mount_flags::MS_PRIVATE) != 0
            && (clean == 0 || clean == mount_flags::MS_REC)
            && fstype.is_none_or(str::is_empty)
        {
            self.with_proc_scope(
                INIT,
                vfs.mount(INIT, src, canonical_target, None, raw_flags, None),
            )
            .await?;
            self.with_proc_scope(pid, vfs.mount(pid, src, target, None, raw_flags, None))
                .await?;
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 2. Symmetric `MS_REMOUNT` on both `sys_ns` and caller's `ns` with atomic rollback on
        //    `sys_ns` if remounting caller's `ns` fails (e.g. `EBUSY` from open writable FDs).
        if (clean & mount_flags::MS_REMOUNT) != 0 {
            if (clean & mount_flags::MS_MOVE) != 0 {
                return Err(Errno::EINVAL);
            }
            let is_rec_bind_remount =
                (clean & mount_flags::MS_BIND) != 0 && (clean & mount_flags::MS_REC) != 0;
            let saved_flags: Vec<(MountId, MountFlags)> = match self
                .with_proc_scope(
                    INIT,
                    vfs.resolve_open(
                        INIT,
                        StartAnchor::Root,
                        canonical_target,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    ),
                )
                .await
            {
                Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                    if entry.handle.node == pin.root_node() =>
                {
                    let root_id = pin.id();
                    drop(pin);
                    let sys_ref = sys_ns.borrow();
                    let ids = if is_rec_bind_remount {
                        sys_ref.collect_subtree_postorder(root_id)
                    } else {
                        vec![root_id]
                    };
                    ids.into_iter()
                        .filter_map(|id| sys_ref.entry(id).map(|e| (id, e.slot.flags())))
                        .collect()
                }
                _ => Vec::new(),
            };

            self.with_proc_scope(
                INIT,
                vfs.mount(INIT, src, canonical_target, fstype, raw_flags, data),
            )
            .await?;

            // Avoid running `CowFs::refresh_ro` twice when `data` contains `refresh`.
            let mirror_data_owned = data.map(|d| {
                d.split(',')
                    .filter(|opt| !opt.is_empty() && *opt != "refresh")
                    .collect::<Vec<_>>()
                    .join(",")
            });
            let mirror_data = mirror_data_owned.as_deref().filter(|s| !s.is_empty());
            if let Err(err) = self
                .with_proc_scope(
                    pid,
                    vfs.mount(pid, src, target, fstype, raw_flags, mirror_data),
                )
                .await
            {
                if !saved_flags.is_empty() {
                    let mut sys_mut = sys_ns.borrow_mut();
                    for (mid, old_flags) in saved_flags {
                        if let Some(entry) = sys_mut.entry(mid) {
                            entry.slot.set_flags(old_flags);
                        }
                    }
                    sys_mut.bump_generation();
                }
                return Err(err);
            }
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 3. `MS_MOVE` onto `/run/nextroot` (or `/run/nextroot/...`).
        if (clean & mount_flags::MS_MOVE) != 0 {
            if (clean & (mount_flags::MS_BIND | mount_flags::MS_REMOUNT)) != 0 {
                return Err(Errno::EINVAL);
            }
            let src_abs = if src.starts_with('/') {
                src.to_string()
            } else {
                let cwd = self.with_proc_scope(pid, vfs.getcwd(pid)).await?;
                if cwd == "/" {
                    format!("/{src}")
                } else {
                    format!("{cwd}/{src}")
                }
            };
            let sess_src_backing = match self
                .with_proc_scope(
                    pid,
                    vfs.resolve_open(pid, StartAnchor::AtFdCwd, src, abi::O_PATH),
                )
                .await
            {
                Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                    if entry.handle.node == pin.root_node() =>
                {
                    let b = Rc::clone(pin.backing());
                    drop(pin);
                    Some(b)
                }
                _ => None,
            };
            let shared_in_sys = if let Some(ref sb) = sess_src_backing {
                match self
                    .with_proc_scope(
                        INIT,
                        vfs.resolve_open(INIT, StartAnchor::Root, &src_abs, abi::O_PATH),
                    )
                    .await
                {
                    Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                        if entry.handle.node == pin.root_node() =>
                    {
                        let same = Rc::ptr_eq(pin.backing(), sb);
                        drop(pin);
                        same
                    }
                    _ => false,
                }
            } else {
                false
            };

            if shared_in_sys {
                self.with_proc_scope(
                    INIT,
                    vfs.mount(INIT, &src_abs, canonical_target, None, raw_flags, None),
                )
                .await?;
                if let Err(err) = self
                    .with_proc_scope(pid, vfs.mount(pid, src, target, None, raw_flags, None))
                    .await
                {
                    let _ = self
                        .with_proc_scope(
                            INIT,
                            vfs.mount(
                                INIT,
                                canonical_target,
                                &src_abs,
                                None,
                                mount_flags::MS_MOVE,
                                None,
                            ),
                        )
                        .await;
                    return Err(err);
                }
            } else {
                let moved_ids = self
                    .with_proc_scope(
                        pid,
                        vfs.mount_returning_ids(pid, src, target, None, raw_flags, None),
                    )
                    .await?;
                let moved_root = *moved_ids.first().ok_or(Errno::EIO)?;
                let topdown_ids: Vec<MountId> = ns
                    .borrow()
                    .collect_subtree_postorder(moved_root)
                    .into_iter()
                    .rev()
                    .collect();
                let mirrors =
                    extract_nextroot_mirrors(ns, &topdown_ids, canonical_target).await?;
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let mut attached_sys: Vec<(MountId, String)> = Vec::with_capacity(mirrors.len());
                let mut attach_err: Option<Errno> = None;
                for m in mirrors {
                    match self
                        .with_proc_scope(
                            INIT,
                            vfs.mount_on_namespace(
                                sys_ns,
                                &root_cred,
                                m.backing,
                                Some((m.root, m.root_in_fs)),
                                &m.source,
                                &m.target_path,
                                m.flags,
                                m.locked_flags,
                                m.owner_uid,
                            ),
                        )
                        .await
                    {
                        Ok(mid) => {
                            if m.allow_other
                                && let Some(e) = sys_ns.borrow().entry(mid)
                            {
                                e.slot.set_allow_other(true);
                            }
                            attached_sys.push((mid, m.target_path));
                        }
                        Err(e) => {
                            attach_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(err) = attach_err {
                    for (mid, path) in attached_sys.into_iter().rev() {
                        if let Err(um_err) = self
                            .with_proc_scope(
                                INIT,
                                vfs.umount2_expected(
                                    INIT,
                                    &path,
                                    umount_flags::UMOUNT_NOFOLLOW,
                                    Some(mid),
                                ),
                            )
                            .await
                            && um_err != Errno::ENOENT
                            && um_err != Errno::EINVAL
                        {
                            let _ = self
                                .with_proc_scope(
                                    INIT,
                                    vfs.umount2_expected(
                                        INIT,
                                        &path,
                                        umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                        Some(mid),
                                    ),
                                )
                                .await;
                        }
                    }
                    let _ = self
                        .with_proc_scope(
                            pid,
                            vfs.mount(pid, target, src, None, mount_flags::MS_MOVE, None),
                        )
                        .await;
                    return Err(err);
                }
            }
            self.notify_ns_changed(sys_ns_id);
            self.notify_ns_changed(ns_id);
            return Ok(());
        }

        // 4. New filesystem mount (`tmpfs`, `cowfs`, `overlay`, etc.) or `MS_BIND` (`| MS_REC`):
        //    mount onto `sys_ns` via `INIT` and mirror the exact same `MountBacking`, `MountFlags`,
        //    and `source` label onto caller's `ns`, rolling back `sys_ns` if attaching to `ns` fails.
        let mount_src = if (clean & mount_flags::MS_BIND) != 0 && !src.starts_with('/') {
            let cwd = self.with_proc_scope(pid, vfs.getcwd(pid)).await?;
            if cwd == "/" {
                format!("/{src}")
            } else {
                format!("{cwd}/{src}")
            }
        } else {
            src.to_string()
        };
        let sys_before_ids = Self::collect_mount_ids(sys_ns);
        let sys_ids = self
            .with_proc_scope(
                INIT,
                vfs.mount_returning_ids(
                    INIT,
                    &mount_src,
                    canonical_target,
                    fstype,
                    raw_flags,
                    data,
                ),
            )
            .await?;
        let owned_sys_ids: BTreeSet<MountId> = sys_ids.iter().copied().collect();
        let sys_root_id = *sys_ids.first().ok_or(Errno::EIO)?;
        let mirrors = match extract_nextroot_mirrors(sys_ns, &sys_ids, canonical_target).await {
            Ok(m) => m,
            Err(err) => {
                self.rollback_sys_nextroot_mount(
                    vfs,
                    sys_ns,
                    sys_ns_id,
                    canonical_target,
                    sys_root_id,
                    &owned_sys_ids,
                    sys_before_ids,
                )
                .await;
                return Err(err);
            }
        };

        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mut attached_in_caller: Vec<(MountId, String)> = Vec::with_capacity(mirrors.len());
        let mut mirror_err: Option<Errno> = None;
        for m in mirrors {
            match self
                .with_proc_scope(
                    pid,
                    vfs.mount_on_namespace(
                        ns,
                        &root_cred,
                        m.backing,
                        Some((m.root, m.root_in_fs)),
                        &m.source,
                        &m.target_path,
                        m.flags,
                        m.locked_flags,
                        m.owner_uid,
                    ),
                )
                .await
            {
                Ok(attached_id) => {
                    if m.allow_other
                        && let Some(e) = ns.borrow().entry(attached_id)
                    {
                        e.slot.set_allow_other(true);
                    }
                    attached_in_caller.push((attached_id, m.target_path));
                }
                Err(e) => {
                    mirror_err = Some(e);
                    break;
                }
            }
        }

        if let Some(err) = mirror_err {
            for (mid, path) in attached_in_caller.into_iter().rev() {
                if let Err(um_err) = self
                    .with_proc_scope(
                        pid,
                        vfs.umount2_expected(pid, &path, umount_flags::UMOUNT_NOFOLLOW, Some(mid)),
                    )
                    .await
                    && um_err != Errno::ENOENT
                    && um_err != Errno::EINVAL
                {
                    let _ = self
                        .with_proc_scope(
                            pid,
                            vfs.umount2_expected(
                                pid,
                                &path,
                                umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                                Some(mid),
                            ),
                        )
                        .await;
                }
            }
            self.rollback_sys_nextroot_mount(
                vfs,
                sys_ns,
                sys_ns_id,
                canonical_target,
                sys_root_id,
                &owned_sys_ids,
                sys_before_ids,
            )
            .await;
            return Err(err);
        }

        self.notify_ns_changed(sys_ns_id);
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn rollback_sys_nextroot_mount(
        &self,
        vfs: &Vfs,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        canonical_target: &str,
        sys_root_id: MountId,
        owned_sys_ids: &BTreeSet<MountId>,
        sys_before_ids: Vec<MountId>,
    ) {
        if let Err(um_err) = self
            .with_proc_scope(
                INIT,
                vfs.umount2_expected_owned(
                    INIT,
                    canonical_target,
                    umount_flags::UMOUNT_NOFOLLOW,
                    sys_root_id,
                    owned_sys_ids,
                ),
            )
            .await
            && um_err != Errno::ENOENT
            && um_err != Errno::EINVAL
        {
            let _ = self
                .with_proc_scope(
                    INIT,
                    vfs.umount2_expected_owned(
                        INIT,
                        canonical_target,
                        umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
                        sys_root_id,
                        owned_sys_ids,
                    ),
                )
                .await;
        }
        self.evict_detached_mount_ids(sys_ns, sys_before_ids);
        let _ = self.cleanup_unmounted_cowfs().await;
        self.notify_ns_changed(sys_ns_id);
    }

    pub(crate) async fn sys_umount_core(
        &self,
        pid: u32,
        target: String,
        flags: u32,
    ) -> Result<(), Errno> {
        let clean = umount_flags::accepted(flags)?;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let ns = vfs.process_namespace(pid)?;
        let ns_id = ns.borrow().id();
        let sys_ns = vfs.system_namespace();
        let sys_ns_id = sys_ns.borrow().id();
        let boot_stage = self.vfs_rt.borrow().boot_stage;

        if let Ok(canonical_target) = self
            .with_proc_scope(pid, vfs.resolve_canonical_mount_target(pid, &target))
            .await
            && is_nextroot_bridge_path(&canonical_target)
        {
            let proc_cred = vfs.process_cred(pid)?;
            if proc_cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            if boot_stage == crate::boot_stage::BootStage::Stage2 && ns_id != sys_ns_id {
                return self
                    .sys_umount_nextroot_bridge(
                        &vfs,
                        pid,
                        &ns,
                        ns_id,
                        &sys_ns,
                        sys_ns_id,
                        &target,
                        &canonical_target,
                        clean,
                    )
                    .await;
            }
        }

        let before_ids = Self::collect_mount_ids(&ns);
        self.with_proc_scope(pid, async move { vfs.umount2(pid, &target, flags).await })
            .await?;
        self.evict_detached_mount_ids(&ns, before_ids);
        if clean & umount_flags::MNT_DETACH == 0 {
            self.cleanup_unmounted_cowfs().await?;
        }
        self.notify_ns_changed(ns_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn sys_umount_nextroot_bridge(
        &self,
        vfs: &Vfs,
        pid: u32,
        ns: &Rc<RefCell<MountNamespace>>,
        ns_id: vfs::NamespaceId,
        sys_ns: &Rc<RefCell<MountNamespace>>,
        sys_ns_id: vfs::NamespaceId,
        target: &str,
        canonical_target: &str,
        clean: u32,
    ) -> Result<(), Errno> {
        let caller_mirror: Option<NextrootMirrorEntry> = match self
            .with_proc_scope(
                pid,
                vfs.resolve_open(
                    pid,
                    StartAnchor::AtFdCwd,
                    target,
                    abi::O_PATH | abi::O_NOFOLLOW,
                ),
            )
            .await
        {
            Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                if entry.handle.node == pin.root_node()
                    && pin.id() != ns.borrow().root_mount_id() =>
            {
                let mid = pin.id();
                drop(pin);
                ns.borrow()
                    .entry(mid)
                    .map(|e| mirror_entry_from_mount(e, canonical_target.to_string()))
            }
            _ => None,
        };
        let sys_mid: Option<MountId> = match self
            .with_proc_scope(
                INIT,
                vfs.resolve_open(
                    INIT,
                    StartAnchor::Root,
                    canonical_target,
                    abi::O_PATH | abi::O_NOFOLLOW,
                ),
            )
            .await
        {
            Ok(vfs::walk::WalkResult::Found { pin, entry, .. })
                if entry.handle.node == pin.root_node()
                    && pin.id() != sys_ns.borrow().root_mount_id() =>
            {
                let mid = pin.id();
                drop(pin);
                Some(mid)
            }
            _ => None,
        };

        if caller_mirror.is_none() && sys_mid.is_none() {
            return self
                .with_proc_scope(pid, vfs.umount2(pid, target, clean))
                .await;
        }

        // Preflight `sys_ns` busy check before detaching from caller's `ns` on ordinary umount.
        if (clean & umount_flags::MNT_DETACH) == 0
            && let Some(mid) = sys_mid
            && sys_ns.borrow().entry(mid).is_some_and(|e| e.slot.is_busy())
        {
            return Err(Errno::EBUSY);
        }

        let before_caller_ids = Self::collect_mount_ids(ns);
        let before_sys_ids = Self::collect_mount_ids(sys_ns);

        if caller_mirror.is_some() {
            self.with_proc_scope(pid, vfs.umount2(pid, target, clean))
                .await?;
        }

        if let Some(mid) = sys_mid
            && let Err(err) = self
                .with_proc_scope(
                    INIT,
                    vfs.umount2_expected(
                        INIT,
                        canonical_target,
                        clean | umount_flags::UMOUNT_NOFOLLOW,
                        Some(mid),
                    ),
                )
                .await
        {
            // Restore caller's namespace mount if `sys_ns` failed after caller unmounted (non-force).
            if (clean & umount_flags::MNT_FORCE) == 0
                && let Some(m) = caller_mirror
            {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                if let Ok(restored_id) = self
                    .with_proc_scope(
                        pid,
                        vfs.mount_on_namespace(
                            ns,
                            &root_cred,
                            m.backing,
                            Some((m.root, m.root_in_fs)),
                            &m.source,
                            &m.target_path,
                            m.flags,
                            m.locked_flags,
                            m.owner_uid,
                        ),
                    )
                    .await
                    && m.allow_other
                    && let Some(e) = ns.borrow().entry(restored_id)
                {
                    e.slot.set_allow_other(true);
                }
            }
            self.evict_detached_mount_ids(ns, before_caller_ids);
            self.notify_ns_changed(ns_id);
            return Err(err);
        }

        self.evict_detached_mount_ids(ns, before_caller_ids);
        self.evict_detached_mount_ids(sys_ns, before_sys_ids);
        if (clean & umount_flags::MNT_DETACH) == 0 {
            self.cleanup_unmounted_cowfs().await?;
        }
        self.notify_ns_changed(ns_id);
        self.notify_ns_changed(sys_ns_id);
        Ok(())
    }

    /// Execute a list of `abi::Call`s on `pid` (either a live process in `proc_sys` or a scoped
    /// page caller in `vfs_sys`).
    /// Install temporary aliases for the page's retained descriptors used by this syscall.
    /// Procfs and the *at walker then operate on the real open descriptions.
    fn bind_page_descriptors(
        &self,
        vfs: &Vfs,
        pid: u32,
        sid: &str,
        call: &mut Call,
        refs: &[Option<u32>],
        aliases: &mut Vec<u32>,
    ) -> vfs::Result<PageForward> {
        let rt = self.vfs_rt.borrow();
        let session = rt.page_session(sid).ok_or(Errno::EBADF)?;
        let table = vfs.process_fds(pid)?;
        let mut bind = |fd: u32| -> vfs::Result<u32> {
            let entry = session.page_fds.get(&fd).ok_or(Errno::EBADF)?;
            let slot = table
                .borrow_mut()
                .insert(entry.file.clone(), entry.cloexec)?;
            aliases.push(slot);
            Ok(slot)
        };
        let mut dir = |fd: &mut FdRef, path: &str| -> vfs::Result<()> {
            if path.starts_with('/') {
                *fd = FdRef::Fd(abi::OS_FD_ROOT as u32);
                return Ok(());
            }
            let n = parse_fd_ref(*fd, refs)?;
            if !matches!(n as i32, abi::OS_FD_ROOT | abi::OS_FD_CWD | -100) {
                *fd = FdRef::Fd(bind(n)?);
            }
            Ok(())
        };
        match call {
            Call::OpenAt { dirfd, path, .. }
            | Call::ReadlinkAt { dirfd, path }
            | Call::FstatAt { dirfd, path, .. }
            | Call::MkdirAt { dirfd, path, .. }
            | Call::UnlinkAt { dirfd, path, .. }
            | Call::SymlinkAt { dirfd, path, .. }
            | Call::UtimensAt { dirfd, path, .. } => dir(dirfd, path)?,
            Call::RenameAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                ..
            }
            | Call::LinkAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                ..
            } => {
                dir(from_dirfd, from)?;
                dir(to_dirfd, to)?;
            }
            Call::Fstatfs { fd } | Call::Setns { fd, .. } | Call::Fchdir { fd } => {
                let n = parse_fd_ref(*fd, refs)?;
                if is_delegated_upload_fd(n) {
                    let (remote, _) = session.delegated_uploads.get(&n).ok_or(Errno::EBADF)?;
                    *fd = FdRef::Fd(remote.fd);
                    return Ok(PageForward::Delegated(remote.clone()));
                }
                if n < CLIENT_PAGE_FD_BASE {
                    return Ok(PageForward::Server);
                }
                *fd = FdRef::Fd(bind(n)?);
            }
            _ => {}
        }
        let direct_link = matches!(
            call,
            Call::Stat { .. } | Call::Lstat { .. } | Call::Readlink { .. }
        );
        let path = match call {
            Call::Pread { path: Some(p), .. }
            | Call::Stat { path: p }
            | Call::Lstat { path: p }
            | Call::Readlink { path: p }
            | Call::Access { path: p, .. }
            | Call::Open { path: p, .. } => p,
            _ => return Ok(PageForward::Local),
        };
        if let Some((prefix, n)) = path.rsplit_once('/')
            && matches!(prefix, "/proc/self/fdinfo" | "/proc/self/fd")
            && let Ok(n) = n.parse::<u32>()
        {
            if is_delegated_upload_fd(n) {
                let (remote, _) = session.delegated_uploads.get(&n).ok_or(Errno::ENOENT)?;
                *path = format!("{prefix}/{}", remote.fd);
                return Ok(PageForward::Delegated(remote.clone()));
            }
            if n < CLIENT_PAGE_FD_BASE {
                return Ok(PageForward::Server);
            }
            if prefix.ends_with("fdinfo") || !direct_link {
                let kfd = bind(n).map_err(|_| Errno::ENOENT)?;
                *path = format!("{prefix}/{kfd}");
            }
        }
        Ok(PageForward::Local)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_batch_on_pid(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        fd_epoch: Option<&str>,
        calls: Vec<Call>,
        page_sudo: bool,
        default_private_user_umask: bool,
        page_uid: u32,
        page_umask: u16,
    ) -> Vec<Return> {
        let mut results = Vec::with_capacity(calls.len());
        let mut fd_refs: Vec<Option<u32>> = Vec::with_capacity(calls.len());

        for mut call in calls {
            crate::cloudfs::clear_last_page_error();
            let mut aliases = Vec::new();
            let bound = page_session_id.map_or(Ok(PageForward::Local), |sid| {
                self.bind_page_descriptors(vfs, pid, sid, &mut call, &fd_refs, &mut aliases)
            });

            let prev_umask = if default_private_user_umask {
                match &call {
                    Call::Mkdir { path, .. } | Call::Mknod { path, .. } => {
                        resolve_default_creation_umask(vfs, pid, StartAnchor::AtFdCwd, path).await
                    }
                    Call::Open { path, flags, .. } if (flags & abi::O_CREAT) != 0 => {
                        resolve_default_creation_umask(vfs, pid, StartAnchor::AtFdCwd, path).await
                    }
                    Call::MkdirAt { dirfd, path, .. } => {
                        if let Ok(anchor) =
                            parse_fd_ref(*dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32))
                        {
                            resolve_default_creation_umask(vfs, pid, anchor, path).await
                        } else {
                            None
                        }
                    }
                    Call::OpenAt {
                        dirfd, path, flags, ..
                    } if (flags & abi::O_CREAT) != 0 => {
                        if let Ok(anchor) =
                            parse_fd_ref(*dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32))
                        {
                            resolve_default_creation_umask(vfs, pid, anchor, path).await
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            let mut opened_fd: Option<u32> = None;
            let page_sid = page_session_id;
            let outcome: std::result::Result<Value, abi::Error> = match bound {
                Err(e) => Err(e.into()),
                Ok(PageForward::Delegated(remote)) => {
                    remote.call(call, page_sudo).await.map_err(Into::into)
                }
                Ok(PageForward::Server) => {
                    let value = self.forward_server_call(pid, page_sudo, call).await;
                    opened_fd = value
                        .as_ref()
                        .ok()
                        .and_then(|v| v.get("fd"))
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    value
                }
                Ok(PageForward::Local) => {
                    if let Err(err) = validate_non_at_call_paths(&call) {
                        Err(err)
                    } else {
                        match call {
                    Call::Stat { path } => {
                        if let Some(sid) = page_sid
                            && let Some(fd_str) = strip_proc_self_fd(&path)
                            && let Ok(fd_num) = fd_str.parse::<u32>()
                        {
                            self.eval_proc_self_fd_stat(vfs, pid, sid, page_sudo, fd_num, true)
                                .await
                        } else {
                            match vfs.statat(pid, StartAnchor::AtFdCwd, &path, true).await {
                                Ok(mut s) => {
                                    self.fill_stat_names(vfs, pid, &mut s).await;
                                    Ok(json!(s))
                                }
                                Err(e) => Err(e.into()),
                            }
                        }
                    }
                    Call::Lstat { path } => {
                        if let Some(sid) = page_sid
                            && let Some(fd_str) = strip_proc_self_fd(&path)
                            && let Ok(fd_num) = fd_str.parse::<u32>()
                        {
                            self.eval_proc_self_fd_stat(vfs, pid, sid, page_sudo, fd_num, false)
                                .await
                        } else {
                            match vfs.statat(pid, StartAnchor::AtFdCwd, &path, false).await {
                                Ok(mut s) => {
                                    self.fill_stat_names(vfs, pid, &mut s).await;
                                    self.fill_symlink_target(
                                        vfs,
                                        pid,
                                        StartAnchor::AtFdCwd,
                                        &path,
                                        &mut s,
                                    )
                                    .await;
                                    Ok(json!(s))
                                }
                                Err(e) => Err(e.into()),
                            }
                        }
                    }
                    Call::FstatAt {
                        dirfd,
                        path,
                        nofollow,
                    } => match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                        Ok(anchor) => match vfs.statat(pid, anchor.clone(), &path, !nofollow).await
                        {
                            Ok(mut s) => {
                                self.fill_stat_names(vfs, pid, &mut s).await;
                                if nofollow {
                                    self.fill_symlink_target(vfs, pid, anchor, &path, &mut s)
                                        .await;
                                }
                                Ok(json!(s))
                            }
                            Err(e) => Err(e.into()),
                        },
                        Err(e) => Err(e.into()),
                    },
                    Call::Getdents {
                        path,
                        cookie,
                        count,
                    } => {
                        self.eval_getdents(
                            vfs, pid, page_sid, page_sudo, page_uid, page_umask, &path, cookie,
                            count,
                        )
                        .await
                    }
                    Call::Access { path, mode } => vfs
                        .accessat(pid, StartAnchor::AtFdCwd, &path, mode, true)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::Readlink { path } => {
                        if let Some(sid) = page_sid
                            && let Some(fd_str) = strip_proc_self_fd(&path)
                            && let Ok(fd_num) = fd_str.parse::<u32>()
                        {
                            self.eval_proc_self_fd_readlink(pid, sid, page_sudo, fd_num)
                                .await
                        } else {
                            vfs.readlinkat(pid, StartAnchor::AtFdCwd, &path)
                                .await
                                .map(|s| json!(s))
                                .map_err(Into::into)
                        }
                    }
                    Call::ReadlinkAt { dirfd, path } => {
                        match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                            Ok(anchor) => vfs
                                .readlinkat(pid, anchor, &path)
                                .await
                                .map(|s| json!(s))
                                .map_err(Into::into),
                            Err(e) => Err(e.into()),
                        }
                    }
                    Call::Mkdir { path, mode } => vfs
                        .mkdirat(pid, StartAnchor::AtFdCwd, &path, mode)
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::MkdirAt { dirfd, path, mode } => {
                        match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                            Ok(anchor) => vfs
                                .mkdirat(pid, anchor, &path, mode)
                                .await
                                .map(|_| Value::Null)
                                .map_err(Into::into),
                            Err(e) => Err(e.into()),
                        }
                    }
                    Call::Mknod { path, mode, rdev } => {
                        let server_dev_rdev = match rdev.as_deref() {
                            Some("snd") if is_guest_remote_dev_path(&path, "/dev/snd/") => {
                                Some(("snd", "/dev/snd"))
                            }
                            _ => None,
                        };
                        let mut forward_cloud_dev = false;
                        let mut cloud_dev_denied: Option<Errno> = None;
                        let cloud_signed_in = self.vfs_rt.borrow().cloud_mount.is_cloud_signed_in();
                        if let Some((dev_driver, parent_dir)) = server_dev_rdev
                            && cloud_signed_in
                            && matches!(
                                vfs.resolve_open(
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    parent_dir,
                                    abi::O_PATH | abi::O_DIRECTORY,
                                )
                                .await,
                                Ok(vfs::walk::WalkResult::Found { pin, .. })
                                    if pin.fstype() == vfs::FsType::Cloud
                            )
                        {
                            let proc_cloud = self
                                .state
                                .borrow()
                                .table
                                .proc(pid)
                                .is_none_or(|p| p.cred.cloud_access);
                            let (meta_cloud, denied_pid, allowed_devs) = {
                                let rt = self.vfs_rt.borrow();
                                let meta = rt.proc_meta.get(&pid);
                                (
                                    meta.is_none_or(|m| m.cloud_access),
                                    rt.cloud_mount.is_pid_cloud_denied(pid),
                                    meta.and_then(|m| m.allowed_devices.clone()),
                                )
                            };
                            if !proc_cloud || !meta_cloud || denied_pid {
                                cloud_dev_denied = Some(Errno::EACCES);
                            } else if let Some(allow) = allowed_devs.as_ref()
                                && !allow.contains(dev_driver)
                            {
                                cloud_dev_denied = Some(Errno::EPERM);
                            } else {
                                forward_cloud_dev = true;
                            }
                        }
                        if let Some(err) = cloud_dev_denied {
                            Err(err.into())
                        } else if forward_cloud_dev {
                            self.forward_server_call(
                                pid,
                                page_sudo,
                                Call::Mknod { path, mode, rdev },
                            )
                            .await
                        } else {
                            vfs.mknodat(
                                pid,
                                StartAnchor::AtFdCwd,
                                &path,
                                mode,
                                rdev.as_deref().unwrap_or(""),
                            )
                            .await
                            .map(|_| Value::Null)
                            .map_err(Into::into)
                        }
                    }
                    Call::Rmdir { path } => {
                        let res = vfs
                            .unlinkat(pid, StartAnchor::AtFdCwd, &path, true)
                            .await
                            .map(|()| Value::Null)
                            .map_err(Into::into);
                        if res.is_ok() {
                            self.drain_pending_cgroup_effects().await;
                        }
                        res
                    }
                    Call::Unlink { path } => vfs
                        .unlinkat(pid, StartAnchor::AtFdCwd, &path, false)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::UnlinkAt { dirfd, path, rmdir } => {
                        match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                            Ok(anchor) => {
                                let res = vfs
                                    .unlinkat(pid, anchor, &path, rmdir)
                                    .await
                                    .map(|()| Value::Null)
                                    .map_err(Into::into);
                                if res.is_ok() && rmdir {
                                    self.drain_pending_cgroup_effects().await;
                                }
                                res
                            }
                            Err(e) => Err(e.into()),
                        }
                    }
                    Call::Rename {
                        from,
                        to,
                        noreplace,
                    } => {
                        let rf = if noreplace {
                            RenameFlags::NOREPLACE
                        } else {
                            RenameFlags::empty()
                        };
                        vfs.renameat(
                            pid,
                            StartAnchor::AtFdCwd,
                            &from,
                            StartAnchor::AtFdCwd,
                            &to,
                            rf,
                        )
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into)
                    }
                    Call::RenameAt {
                        from_dirfd,
                        from,
                        to_dirfd,
                        to,
                        noreplace,
                    } => match (
                        parse_fd_ref(from_dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)),
                        parse_fd_ref(to_dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)),
                    ) {
                        (Ok(fa), Ok(ta)) => {
                            let rf = if noreplace {
                                RenameFlags::NOREPLACE
                            } else {
                                RenameFlags::empty()
                            };
                            vfs.renameat(pid, fa, &from, ta, &to, rf)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into)
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e.into()),
                    },
                    Call::Link { from, to, follow } => vfs
                        .linkat(
                            pid,
                            StartAnchor::AtFdCwd,
                            &from,
                            StartAnchor::AtFdCwd,
                            &to,
                            follow,
                        )
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::LinkAt {
                        from_dirfd,
                        from,
                        to_dirfd,
                        to,
                        follow,
                    } => match (
                        parse_fd_ref(from_dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)),
                        parse_fd_ref(to_dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)),
                    ) {
                        (Ok(fa), Ok(ta)) => vfs
                            .linkat(pid, fa, &from, ta, &to, follow)
                            .await
                            .map(|_| Value::Null)
                            .map_err(Into::into),
                        (Err(e), _) | (_, Err(e)) => Err(e.into()),
                    },
                    Call::Symlink { target, path } => vfs
                        .symlinkat(pid, &target, StartAnchor::AtFdCwd, &path)
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::SymlinkAt {
                        target,
                        dirfd,
                        path,
                    } => match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                        Ok(anchor) => vfs
                            .symlinkat(pid, &target, anchor, &path)
                            .await
                            .map(|_| Value::Null)
                            .map_err(Into::into),
                        Err(e) => Err(e.into()),
                    },
                    Call::Chmod { path, mode } => vfs
                        .setattrat(
                            pid,
                            StartAnchor::AtFdCwd,
                            &path,
                            &SetAttr {
                                mode: Some(mode),
                                ..SetAttr::default()
                            },
                            true,
                        )
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::Chown {
                        path,
                        uid,
                        gid,
                        nofollow,
                    } => vfs
                        .setattrat(
                            pid,
                            StartAnchor::AtFdCwd,
                            &path,
                            &SetAttr {
                                uid,
                                gid,
                                ..SetAttr::default()
                            },
                            !nofollow,
                        )
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::Utimens {
                        path,
                        atime,
                        mtime,
                        nofollow,
                    } => vfs
                        .setattrat(
                            pid,
                            StartAnchor::AtFdCwd,
                            &path,
                            &SetAttr {
                                atime,
                                mtime,
                                ..SetAttr::default()
                            },
                            !nofollow,
                        )
                        .await
                        .map(|_| Value::Null)
                        .map_err(Into::into),
                    Call::UtimensAt {
                        dirfd,
                        path,
                        atime,
                        mtime,
                        nofollow,
                    } => match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                        Ok(anchor) => vfs
                            .setattrat(
                                pid,
                                anchor,
                                &path,
                                &SetAttr {
                                    atime,
                                    mtime,
                                    ..SetAttr::default()
                                },
                                !nofollow,
                            )
                            .await
                            .map(|_| Value::Null)
                            .map_err(Into::into),
                        Err(e) => Err(e.into()),
                    },
                    Call::Statfs { path } => vfs
                        .statfs(pid, StartAnchor::AtFdCwd, &path)
                        .await
                        .map(|s| json!(safe_statfs_for_js(s)))
                        .map_err(Into::into),
                    Call::Fstatfs { fd } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            if page_sid.is_none()
                                && (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd)
                            {
                                match self.resolve_process_server_fd_entry(pid, raw_fd) {
                                    Ok((sfd, sysroot, Some((owner_pid, owner_tok)))) => {
                                        self.forward_server_call_attenuated_on_sysroot(
                                            owner_pid,
                                            &owner_tok,
                                            Call::Fstatfs { fd: FdRef::Fd(sfd) },
                                            sysroot.as_ref().map(|(s, g)| (s.as_str(), *g)),
                                        )
                                        .await
                                    }
                                    Ok((sfd, sysroot, None)) => {
                                        self.forward_server_call_on_sysroot(
                                            pid,
                                            page_sudo,
                                            Call::Fstatfs { fd: FdRef::Fd(sfd) },
                                            sysroot.as_ref().map(|(s, g)| (s.as_str(), *g)),
                                        )
                                        .await
                                    }
                                    Err(e) => Err(e),
                                }
                            } else {
                                match self.scope_pid_for_kfd(pid, raw_fd) {
                                    Ok(scope_pid) => self
                                        .with_proc_scope(scope_pid, vfs.fstatfs(pid, raw_fd))
                                        .await
                                        .map(|s| json!(safe_statfs_for_js(s)))
                                        .map_err(Into::into),
                                    Err(e) => Err(e.into()),
                                }
                            }
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Mount {
                        source,
                        target,
                        fstype,
                        flags,
                        data,
                    } => {
                        if pid != INIT {
                            let src_opt = if source.is_empty() {
                                None
                            } else {
                                Some(source)
                            };
                            self.sys_mount_core(pid, src_opt, target, fstype, flags, data)
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into)
                        } else {
                            let ns_id = vfs.process_namespace(pid).map(|n| n.borrow().id()).ok();
                            let sys_before_ids = Some(Self::collect_mount_ids(&vfs.system_namespace()));
                            let res = vfs
                                .mount(
                                    pid,
                                    &source,
                                    &target,
                                    fstype.as_deref(),
                                    flags,
                                    data.as_deref(),
                                )
                                .await
                                .map(|()| Value::Null)
                                .map_err(Into::into);
                            if res.is_ok()
                                && let Some(nid) = ns_id
                            {
                                self.notify_ns_changed(nid);
                                // Propagate PID 1 system mounts (e.g. `_netdev` / late `/etc/fstab`
                                // mounts) to existing user session namespaces so active shells observe
                                // system-level mounts without requiring a fresh login.
                                if let Some(before_ids) = sys_before_ids
                                    && !target.starts_with("/sysroot")
                                    && !matches!(
                                        target.as_str(),
                                        "/mnt/local" | "/mnt/shared" | "/opt/private"
                                    )
                                {
                                    let sys_ns = vfs.system_namespace();
                                    let prop_info = {
                                        let ns_b = sys_ns.borrow();
                                        ns_b.mounts().iter().rev().find_map(|(mid, m)| {
                                            if !before_ids.contains(mid) {
                                                Some((
                                                    Rc::clone(&m.slot.backing),
                                                    m.source.clone(),
                                                    m.slot.effective_flags(),
                                                ))
                                            } else {
                                                None
                                            }
                                        })
                                    };
                                    if let Some((backing, src_label, mflags)) = prop_info {
                                        let sess_namespaces: Vec<(
                                            vfs::NamespaceId,
                                            Rc<RefCell<vfs::MountNamespace>>,
                                        )> = {
                                            let rt = self.vfs_rt.borrow();
                                            rt.sessions
                                                .values()
                                                .map(|s| {
                                                    (s.mnt_ns.borrow().id(), Rc::clone(&s.mnt_ns))
                                                })
                                                .collect()
                                        };
                                        let mut root_cred = Cred::root();
                                        root_cred.umask = 0;
                                        let norm_t = {
                                            let t = target.trim_end_matches('/');
                                            if t.is_empty() { "/" } else { t }
                                        };
                                        for (snid, sns) in sess_namespaces {
                                            let root_anchor = sns.borrow().root_anchor();
                                            let mi = format_mountinfo(
                                                &root_cred,
                                                &sns,
                                                &root_anchor,
                                                true,
                                            )
                                            .await;
                                            let already = mi.lines().any(|line| {
                                                line.split_whitespace().nth(4).is_some_and(|p| {
                                                    let u = unescape_mountinfo(p);
                                                    let n = u.trim_end_matches('/');
                                                    (if n.is_empty() { "/" } else { n }) == norm_t
                                                })
                                            });
                                            if !already
                                                && vfs
                                                    .mount_on_namespace(
                                                        &sns,
                                                        &root_cred,
                                                        Rc::clone(&backing),
                                                        None,
                                                        &src_label,
                                                        &target,
                                                        mflags,
                                                        0,
                                                        None,
                                                    )
                                                    .await
                                                    .is_ok()
                                            {
                                                self.notify_ns_changed(snid);
                                            }
                                        }
                                    }
                                }
                            }
                            res
                        }
                    }
                    Call::Umount2 { target, flags } => self
                        .sys_umount_core(pid, target, flags)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::Chdir { path } => vfs
                        .chdir(pid, &path)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::Fchdir { fd } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(kfd) => vfs
                            .fchdir(pid, kfd)
                            .await
                            .map(|()| Value::Null)
                            .map_err(Into::into),
                        Err(e) => Err(e.into()),
                    },
                    Call::Getcwd => vfs.getcwd(pid).await.map(|s| json!(s)).map_err(Into::into),
                    Call::Chroot { path } => vfs
                        .chroot(pid, &path)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::Unshare { flags } => match vfs.unshare(pid, flags) {
                        Ok(()) => {
                            if flags & unshare_flags::CLONE_NEWNS != 0
                                && let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
                            {
                                meta.session_id = None;
                            }
                            Ok(Value::Null)
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Setns { fd, nstype } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(kfd) => match vfs.setns(pid, kfd, nstype) {
                            Ok(()) => {
                                if (nstype == 0 || (nstype & unshare_flags::CLONE_NEWNS) != 0)
                                    && let Some(meta) =
                                        self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid)
                                {
                                    meta.session_id = None;
                                }
                                Ok(Value::Null)
                            }
                            Err(e) => Err(e.into()),
                        },
                        Err(e) => Err(e.into()),
                    },
                    Call::OpenAt {
                        dirfd,
                        path,
                        flags,
                        mode,
                    } => match parse_fd_ref(dirfd, &fd_refs).and_then(|d| parse_anchor(d as i32)) {
                        Ok(anchor) => {
                            match self
                                .eval_open_anchor_call(
                                    vfs, pid, anchor, page_sid, page_sudo, &path, flags, mode,
                                    None, None, None,
                                )
                                .await
                            {
                                Ok((fd, val)) => {
                                    opened_fd = Some(fd);
                                    Ok(val)
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Getxattr {
                        path,
                        name,
                        nofollow,
                    } => vfs
                        .getxattrat(pid, StartAnchor::AtFdCwd, &path, &name, !nofollow)
                        .await
                        .map(|b| json!(Bytes(b)))
                        .map_err(Into::into),
                    Call::Setxattr {
                        path,
                        name,
                        value,
                        flags,
                        nofollow,
                    } => match XattrFlags::from_bits(flags) {
                        Some(xf) => vfs
                            .setxattrat(
                                pid,
                                StartAnchor::AtFdCwd,
                                &path,
                                &name,
                                &value.0,
                                xf,
                                !nofollow,
                            )
                            .await
                            .map(|()| Value::Null)
                            .map_err(Into::into),
                        None => Err(Errno::EINVAL.into()),
                    },
                    Call::Listxattr { path, nofollow } => vfs
                        .listxattrat(pid, StartAnchor::AtFdCwd, &path, !nofollow)
                        .await
                        .map(|names| json!(names))
                        .map_err(Into::into),
                    Call::Removexattr {
                        path,
                        name,
                        nofollow,
                    } => vfs
                        .removexattrat(pid, StartAnchor::AtFdCwd, &path, &name, !nofollow)
                        .await
                        .map(|()| Value::Null)
                        .map_err(Into::into),
                    Call::Open {
                        path,
                        flags,
                        mode,
                        size,
                        sha256,
                        version,
                    } => {
                        match self
                            .eval_open_anchor_call(
                                vfs,
                                pid,
                                StartAnchor::AtFdCwd,
                                page_sid,
                                page_sudo,
                                &path,
                                flags,
                                mode,
                                size,
                                sha256,
                                version,
                            )
                            .await
                        {
                            Ok((fd, val)) => {
                                opened_fd = Some(fd);
                                Ok(val)
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Call::Close { fd } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            self.eval_close_call(
                                vfs, pid, page_sid, fd_epoch, page_sudo, raw_fd, false,
                            )
                            .await
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Discard { fd } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            self.eval_close_call(
                                vfs, pid, page_sid, fd_epoch, page_sudo, raw_fd, true,
                            )
                            .await
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Fchmod { fd, mode } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            self.eval_fchmod(vfs, pid, page_sid, page_sudo, raw_fd, mode)
                                .await
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::Pread {
                        fd,
                        path,
                        offset,
                        count,
                    } => {
                        self.eval_pread(
                            vfs, pid, page_sid, page_sudo, fd, path, offset, count, &fd_refs,
                        )
                        .await
                    }
                    Call::Pwrite { fd, index, data } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            self.eval_pwrite(vfs, pid, page_sid, page_sudo, raw_fd, index, data.0)
                                .await
                        }
                        Err(e) => Err(e.into()),
                    },
                    Call::InotifyAddWatch { path, mask, .. } => {
                        self.eval_inotify_add(vfs, pid, page_sudo, &path, mask)
                            .await
                    }
                    Call::InotifyRmWatch { wd } => {
                        if wd >= LOCAL_WATCH_WD_BASE {
                            let local_wd = (wd - LOCAL_WATCH_WD_BASE) as i32;
                            self.state
                                .borrow_mut()
                                .table
                                .watches_mut()
                                .rm_watch(pid, local_wd)
                                .map(|()| Value::Null)
                        } else {
                            self.forward_server_call(pid, page_sudo, Call::InotifyRmWatch { wd })
                                .await
                        }
                    }
                    Call::Ioctl { fd, request, arg } => match parse_fd_ref(fd, &fd_refs) {
                        Ok(raw_fd) => {
                            self.eval_ioctl(vfs, pid, page_sudo, raw_fd, request, arg, &fd_refs)
                                .await
                        }
                        Err(e) => Err(e.into()),
                    },
                    call @ (Call::Getpid
                    | Call::Getpgid { .. }
                    | Call::Getsid { .. }
                    | Call::Setpgid { .. }
                    | Call::Setsid
                    | Call::Prctl { .. }
                    | Call::ProcStopped { .. }
                    | Call::Waitpid { .. }
                    | Call::CgroupCreate { .. }
                    | Call::CgroupRemove { .. }
                    | Call::CgroupSet { .. }
                    | Call::CgroupAttach { .. }
                    | Call::CgroupStat { .. }
                    | Call::CgroupList { .. }) => {
                        let owner_host = self
                            .state
                            .borrow()
                            .table
                            .proc(pid)
                            .map(|p| p.owner_host.clone());
                        if let Some(h) = owner_host {
                            self.eval_local_process_call(pid, &h, call).await
                        } else if page_sid.is_some() || pid >= SCOPED_PAGE_PID_BASE {
                            // Page-scoped cgroup operations act as the instance's local account.
                            match call {
                                Call::CgroupCreate {
                                    path,
                                    controllers,
                                    lifetime,
                                } => {
                                    let mut state = self.state.borrow_mut();
                                    let cred = state.account.identity();
                                    state
                                        .table
                                        .cgroup_create(
                                            &cred,
                                            None,
                                            &path,
                                            controllers.as_deref(),
                                            lifetime,
                                        )
                                        .map(|()| Value::Null)
                                }
                                Call::CgroupRemove { path } => {
                                    let res = {
                                        let mut state = self.state.borrow_mut();
                                        let cred = state.account.identity();
                                        state.table.cgroup_remove_effects(&cred, &path)
                                    };
                                    match res {
                                        Ok(batch) => {
                                            self.apply_cgroup_effects(batch).await;
                                            Ok(Value::Null)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                                Call::CgroupSet { path, key, value } => {
                                    let res = {
                                        let mut state = self.state.borrow_mut();
                                        let cred = state.account.identity();
                                        state.table.cgroup_set_effects(
                                            &cred,
                                            &path,
                                            &key,
                                            &value,
                                            crate::now_secs(),
                                        )
                                    };
                                    match res {
                                        Ok(batch) => {
                                            self.apply_cgroup_effects(batch).await;
                                            Ok(Value::Null)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                                Call::CgroupAttach {
                                    pid: target_pid,
                                    path,
                                } => {
                                    let res = {
                                        let mut state = self.state.borrow_mut();
                                        let cred = state.account.identity();
                                        state
                                            .table
                                            .cgroup_attach_effects(&cred, target_pid, &path)
                                            .map(|batch| {
                                                let norm =
                                                    kernel::local_cgroups::normalize_cgroup_path(
                                                        &path,
                                                    )
                                                    .unwrap_or(path);
                                                let tok =
                                                    state.table.proc(target_pid).and_then(|p| {
                                                        p.cred
                                                            .remote
                                                            .as_ref()
                                                            .map(|r| r.token.clone())
                                                    });
                                                (batch, norm, tok)
                                            })
                                    };
                                    match res {
                                        Ok((batch, norm, remote_tok)) => {
                                            self.apply_cgroup_effects(batch).await;
                                            if let Some(token) = remote_tok {
                                                self.sync_remote_io_quota_for_token(&token, &norm)
                                                    .await;
                                            }
                                            Ok(Value::Null)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                                Call::CgroupStat { path } => {
                                    self.state.borrow().table.cgroup_stat(&path)
                                }
                                Call::CgroupList { path } => {
                                    Ok(json!(self.state.borrow().table.cgroup_list(&path)))
                                }
                                _ => Err(Errno::ENOSYS.into()),
                            }
                        } else {
                            Err(Errno::ESRCH.into())
                        }
                    }
                    Call::Kill {
                        pid: target_str,
                        signal,
                    } => {
                        let target = abi::Target::of(&target_str);
                        if !matches!(target, abi::Target::Job(_)) {
                            let sig = signal.unwrap_or(abi::SIGTERM);
                            let from =
                                (page_sid.is_none() && pid < SCOPED_PAGE_PID_BASE).then_some(pid);
                            let kill_res = {
                                let mut state = self.state.borrow_mut();
                                let caller_cred = if let Some(fp) = from {
                                    state
                                        .table
                                        .proc(fp)
                                        .filter(|p| p.state != abi::ProcState::Zombie)
                                        .map(|p| p.cred.identity.clone())
                                        .ok_or_else(|| abi::Error::from(Errno::ESRCH))
                                } else {
                                    Ok(state.account.identity())
                                };
                                caller_cred.and_then(|cred| {
                                    state.table.kill_with_revocations(
                                        &cred,
                                        from,
                                        target,
                                        sig,
                                        crate::now_secs(),
                                    )
                                })
                            };
                            match kill_res {
                                Ok((deliveries, revoked)) => {
                                    for d in deliveries {
                                        if d.killed {
                                            self.cloud_exited(d.pid, None).await;
                                        }
                                    }
                                    crate::revoke_remote_tokens_state(&self.state, revoked).await;
                                    Ok(Value::Null)
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            self.forward_server_call(
                                pid,
                                page_sudo,
                                Call::Kill {
                                    pid: target_str,
                                    signal,
                                },
                            )
                            .await
                        }
                    }
                    acct @ (Call::Getcreds
                    | Call::Login { .. }
                    | Call::Logout
                    | Call::Sudo { .. }
                    | Call::Passwd { .. }
                    | Call::Useradd { .. }
                    | Call::Usermod { .. }
                    | Call::Userdel { .. }
                    | Call::Groupadd { .. }
                    | Call::Groupmod { .. }
                    | Call::Groupdel { .. }) => {
                        Box::pin(self.eval_local_account_call(vfs, pid, page_sid, page_sudo, acct))
                            .await
                    }
                    other => self.forward_server_call(pid, page_sudo, other).await,
                        }
                    }
                }
            };

            if let Ok(table) = vfs.process_fds(pid) {
                for alias in aliases {
                    let _ = table.borrow_mut().take(alias);
                }
            }
            if let Some(prev) = prev_umask {
                let _ = vfs.set_umask(pid, prev);
            }
            fd_refs.push(opened_fd);
            results.push(match outcome {
                Ok(v) => Return::Ok(v),
                Err(mut e) => {
                    if e.detail.is_none() {
                        e.detail = crate::cloudfs::take_last_page_error_detail(e.errno);
                    }
                    Return::Err(e)
                }
            });
        }

        results
    }

    fn cloud_driver_for_fs_id(&self, want_id: &vfs::FsId) -> Option<Rc<CloudMountDriver>> {
        let rt = self.vfs_rt.borrow();
        if rt.cloud_mount.id() == want_id {
            Some(Rc::clone(&rt.cloud_mount))
        } else {
            rt.extra_cloud_mounts
                .values()
                .find(|drv| drv.id() == want_id)
                .cloned()
        }
    }

    fn fs_session_for_sysroot(&self, sysroot: Option<(&str, u64)>) -> Option<(String, String)> {
        let rt = self.vfs_rt.borrow();
        if let Some((sr_id, claim_gen)) = sysroot {
            let key = format!("{sr_id}@{claim_gen}");
            if let Some(drv) = rt.extra_cloud_mounts.get(&key) {
                return drv.current_fs_session();
            }
            if rt.cloud_mount.connector().sysroot_id() == Some(sr_id)
                && rt.cloud_mount.connector().claim_generation() == Some(claim_gen)
            {
                return rt.cloud_mount.current_fs_session();
            }
            return None;
        }
        rt.cloud_mount.current_fs_session()
    }

    #[allow(clippy::type_complexity)]
    fn resolve_process_server_fd_target(
        &self,
        pid: u32,
        vfd: u32,
    ) -> std::result::Result<(Rc<RefCell<ServerFdTarget>>, Option<(u32, String)>), abi::Error> {
        let rt = self.vfs_rt.borrow();
        rt.proc_meta
            .get(&pid)
            .and_then(|m| {
                m.server_fds
                    .get(&vfd)
                    .filter(|e| !e.closing)
                    .map(|e| (Rc::clone(&e.target), e.attenuated_token.clone()))
            })
            .ok_or_else(|| Errno::EBADF.into())
    }

    #[allow(clippy::type_complexity)]
    fn resolve_process_server_fd_entry(
        &self,
        pid: u32,
        vfd: u32,
    ) -> std::result::Result<(u32, Option<(String, u64)>, Option<(u32, String)>), abi::Error> {
        let (target_rc, att) = self.resolve_process_server_fd_target(pid, vfd)?;
        let tgt = target_rc.borrow();
        Ok((tgt.effective_sfd, tgt.sysroot.clone(), att))
    }

    pub(crate) async fn forward_server_call_attenuated(
        &self,
        owner_pid: u32,
        owner_token: &str,
        call: Call,
    ) -> std::result::Result<Value, abi::Error> {
        self.forward_server_call_attenuated_on_sysroot(owner_pid, owner_token, call, None)
            .await
    }

    pub(crate) async fn forward_server_call_attenuated_on_sysroot(
        &self,
        owner_pid: u32,
        owner_token: &str,
        call: Call,
        sysroot: Option<(&str, u64)>,
    ) -> std::result::Result<Value, abi::Error> {
        // Verify originating token has NOT been revoked locally (e.g. privilege drop / exit / sign-out).
        let (instance_id, revoked_or_gone) = {
            let state = self.state.borrow();
            let gone = state.pending_revocations.iter().any(|t| t == owner_token)
                || !state.table.proc(owner_pid).is_some_and(|p| {
                    p.state != abi::ProcState::Zombie
                        && p.cred
                            .remote
                            .as_ref()
                            .is_some_and(|r| r.token == owner_token)
                });
            (state.instance_id.clone(), gone)
        };
        if revoked_or_gone {
            return Err(Errno::EACCES.into());
        }
        let fs_session = self.fs_session_for_sysroot(sysroot);
        let batch = Batch {
            calls: vec![call],
            umask: None,
            sudo: false,
            pid: Some(owner_pid),
            process: Some(owner_token.to_string()),
        };
        let Ok((global, post)) = installed("cloudFsPost") else {
            return Err(Errno::ENOTCONN.into());
        };
        let body = serde_json::to_vec(&batch)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        let headers = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
        js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &owner_token.into())
            .map_err(|_| Errno::EIO)?;
        if !instance_id.is_empty() {
            js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &instance_id.into())
                .map_err(|_| Errno::EIO)?;
        }
        if let Some((sr_id, claim_gen)) = sysroot {
            if claim_gen == 0 {
                return Err(Errno::EINVAL.into());
            }
            js_sys::Reflect::set(&headers, &"X-OS-Sysroot".into(), &sr_id.into())
                .map_err(|_| Errno::EIO)?;
            js_sys::Reflect::set(
                &headers,
                &"X-OS-Sysroot-Generation".into(),
                &claim_gen.to_string().into(),
            )
            .map_err(|_| Errno::EIO)?;
        }
        if let Some((ref sid, ref secret)) = fs_session
            && !sid.is_empty()
            && !secret.is_empty()
        {
            let _ = js_sys::Reflect::set(&headers, &"X-Fs-Session".into(), &sid.into());
            let _ = js_sys::Reflect::set(&headers, &"X-Fs-Secret".into(), &secret.into());
        }
        let arr = js_sys::Uint8Array::from(body.as_slice());
        let answer = post
            .call3(&global, &"/api/sys".into(), &headers, &arr)
            .map_err(|_| abi::Error::from(Errno::EIO))?;
        let reply = promised(answer).await?;
        let status = js_sys::Reflect::get(&reply, &"status".into())
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as u16;
        let raw = js_sys::Reflect::get(&reply, &"body".into())
            .map_err(|_| abi::Error::from(Errno::EIO))?;
        let bytes = js_sys::Uint8Array::new(&raw).to_vec();
        if status != 200 {
            let text = String::from_utf8_lossy(&bytes);
            if let Ok(err_val) = serde_json::from_str::<Value>(&text)
                && let Some(code) = err_val["errno"].as_str()
                && let Ok(parsed) = serde_json::from_value::<Errno>(Value::String(code.to_string()))
            {
                return Err(abi::Error::because(
                    parsed,
                    err_val["error"].as_str().unwrap_or(""),
                ));
            }
            return Err(abi::Error::because(Errno::EIO, text.into_owned()));
        }
        let res: abi::Results = serde_json::from_slice(&bytes)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        res.results
            .into_iter()
            .next()
            .ok_or_else(|| abi::Error::from(Errno::EIO))?
            .into_result()
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_server_device_fd(
        &self,
        pid: u32,
        page_sudo: bool,
        canonical_dev: String,
        flags: u32,
        mode: u16,
        cloexec: bool,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        self.open_server_device_fd_on_sysroot(
            pid,
            page_sudo,
            canonical_dev,
            flags,
            mode,
            cloexec,
            size,
            sha256,
            version,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_server_device_fd_on_sysroot(
        &self,
        pid: u32,
        page_sudo: bool,
        canonical_dev: String,
        flags: u32,
        mode: u16,
        cloexec: bool,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
        sysroot: Option<(String, u64)>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        let is_rebindable_accel =
            matches!(canonical_dev.as_str(), "/dev/archive" | "/dev/media") && sysroot.is_none();
        let dev_path = is_rebindable_accel.then(|| canonical_dev.clone());
        let mut val = self
            .forward_server_call_on_sysroot(
                pid,
                page_sudo,
                Call::Open {
                    path: canonical_dev,
                    flags,
                    mode,
                    size,
                    sha256,
                    version,
                },
                sr_ref,
            )
            .await?;
        let sfd = val["fd"].as_u64().ok_or(Errno::EIO)? as u32;
        if pid >= SCOPED_PAGE_PID_BASE || page_sudo {
            if let Some((ref sr_id, claim_gen)) = sysroot
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("sysroot_id".into(), json!(sr_id));
                obj.insert("claim_generation".into(), json!(claim_gen));
            }
            return Ok((sfd, val));
        }
        let target = Rc::new(RefCell::new(ServerFdTarget {
            effective_sfd: sfd,
            sysroot: sysroot.clone(),
            dev_path,
        }));
        let alloc_res = {
            let mut rt = self.vfs_rt.borrow_mut();
            let meta = rt
                .proc_meta
                .entry(pid)
                .or_insert_with(|| ProcessVfsMeta::new(None, true));
            meta.alloc_server_fd_full(Rc::new(sfd), target, cloexec, None)
        };
        let vfd = match alloc_res {
            Ok(v) => v,
            Err(e) => {
                let _ = self
                    .forward_server_call_on_sysroot(
                        pid,
                        page_sudo,
                        Call::Close { fd: FdRef::Fd(sfd) },
                        sr_ref,
                    )
                    .await;
                return Err(e.into());
            }
        };
        val["fd"] = json!(vfd);
        if let Some((ref sr_id, claim_gen)) = sysroot
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("sysroot_id".into(), json!(sr_id));
            obj.insert("claim_generation".into(), json!(claim_gen));
        }
        Ok((vfd, val))
    }

    async fn eval_proc_self_fd_stat(
        &self,
        vfs: &Vfs,
        pid: u32,
        sid: &str,
        page_sudo: bool,
        fd_num: u32,
        follow: bool,
    ) -> std::result::Result<Value, abi::Error> {
        if is_delegated_upload_fd(fd_num) {
            let remote = self
                .vfs_rt
                .borrow()
                .page_session(sid)
                .and_then(|s| s.delegated_uploads.get(&fd_num).map(|(r, _)| r.clone()))
                .ok_or(Errno::ENOENT)?;
            let path = format!("/proc/self/fd/{}", remote.fd);
            let call = if follow {
                Call::Stat { path }
            } else {
                Call::Lstat { path }
            };
            return remote.call(call, page_sudo).await.map_err(Into::into);
        }
        if fd_num < CLIENT_PAGE_FD_BASE {
            let path = format!("/proc/self/fd/{fd_num}");
            let call = if follow {
                Call::Stat { path }
            } else {
                Call::Lstat { path }
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        let (file, path, uid, gid) = {
            let rt = self.vfs_rt.borrow();
            let sess = rt.page_session(sid).ok_or(Errno::ENOENT)?;
            let entry = sess.page_fds.get(&fd_num).ok_or(Errno::ENOENT)?;
            (entry.file.clone(), entry.path.clone(), sess.uid, sess.gid)
        };
        if follow {
            let meta = file.metadata().await?;
            let mut st = vfs::stat::stat(file.fs().id(), file.handle().node, &meta);
            self.fill_stat_names(vfs, pid, &mut st).await;
            return Ok(json!(st));
        }
        let mut st = abi::Stat {
            dev: 0,
            ino: u64::from(fd_num),
            mode: abi::S_IFLNK | 0o700,
            nlink: 1,
            uid,
            gid,
            size: path.len() as u64,
            link: Some(path),
            ..abi::Stat::default()
        };
        self.fill_stat_names(vfs, pid, &mut st).await;
        Ok(json!(st))
    }

    async fn eval_proc_self_fd_readlink(
        &self,
        pid: u32,
        sid: &str,
        page_sudo: bool,
        fd_num: u32,
    ) -> std::result::Result<Value, abi::Error> {
        if is_delegated_upload_fd(fd_num) {
            let remote = self
                .vfs_rt
                .borrow()
                .page_session(sid)
                .and_then(|s| s.delegated_uploads.get(&fd_num).map(|(r, _)| r.clone()))
                .ok_or(Errno::ENOENT)?;
            let call = Call::Readlink {
                path: format!("/proc/self/fd/{}", remote.fd),
            };
            return remote.call(call, page_sudo).await.map_err(Into::into);
        }
        if fd_num < CLIENT_PAGE_FD_BASE {
            let call = Call::Readlink {
                path: format!("/proc/self/fd/{fd_num}"),
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        let rt = self.vfs_rt.borrow();
        let entry = rt
            .page_session(sid)
            .and_then(|s| s.page_fds.get(&fd_num))
            .ok_or(Errno::ENOENT)?;
        Ok(json!(entry.path))
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_getdents(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        _page_uid: u32,
        _page_umask: u16,
        path: &str,
        cookie: u64,
        count: Option<u64>,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id
            && matches!(
                path.trim_end_matches('/'),
                "/proc/self/fd" | "/proc/self/fdinfo"
            )
        {
            let mut combined: BTreeMap<String, Dirent> = BTreeMap::new();
            let can_forward_fd = self.state.borrow().remote_attached
                && self.vfs_rt.borrow().cloud_mount.is_cloud_signed_in();
            if can_forward_fd
                && let Ok(val) = self
                    .forward_server_call(
                        pid,
                        page_sudo,
                        Call::Getdents {
                            path: path.to_string(),
                            cookie: 0,
                            count: None,
                        },
                    )
                    .await
                && let Ok(server_entries) = serde_json::from_value::<Vec<Dirent>>(val)
            {
                for item in server_entries {
                    combined.insert(item.name.clone(), item);
                }
            }
            let (local_fds, uid, gid) = {
                let rt = self.vfs_rt.borrow();
                if let Some(sess) = rt.page_session(sid) {
                    let fds: Vec<(u32, String)> = sess
                        .page_fds
                        .iter()
                        .map(|(&k, v)| (k, v.path.clone()))
                        .collect();
                    (fds, sess.uid, sess.gid)
                } else {
                    (Vec::new(), 0, 0)
                }
            };
            let mut checked_etc = false;
            for (fd_num, target_path) in local_fds {
                let name = fd_num.to_string();
                let mut st = abi::Stat {
                    ino: u64::from(fd_num),
                    mode: if path.trim_end_matches('/').ends_with("fdinfo") {
                        abi::S_IFREG | 0o400
                    } else {
                        abi::S_IFLNK | 0o700
                    },
                    nlink: 1,
                    uid,
                    gid,
                    size: target_path.len() as u64,
                    link: (!path.trim_end_matches('/').ends_with("fdinfo")).then_some(target_path),
                    ..abi::Stat::default()
                };
                self.fill_stat_names_inner(vfs, pid, &mut st, Some(&mut checked_etc))
                    .await;
                combined.insert(
                    name.clone(),
                    Dirent {
                        name,
                        stat: Some(st),
                    },
                );
            }
            let all: Vec<Dirent> = combined.into_values().collect();
            let total = all.len();
            let start = (cookie as usize).min(total);
            let max_items = count.map(|c| c as usize).unwrap_or(total);
            let end = start.saturating_add(max_items).min(total);
            return Ok(json!(&all[start..end]));
        }

        let mut checked_etc = false;
        let resolved = vfs
            .resolve_open(
                pid,
                StartAnchor::AtFdCwd,
                path,
                abi::O_PATH | abi::O_DIRECTORY,
            )
            .await?;
        let vfs::walk::WalkResult::Found {
            pin,
            entry: dir_entry,
            ..
        } = resolved
        else {
            return Err(Errno::ENOENT.into());
        };
        let base = if path == "/" {
            ""
        } else {
            path.trim_end_matches('/')
        };

        if pin.fstype() == vfs::FsType::Proc {
            let dir_entries = vfs.readdir(pid, StartAnchor::AtFdCwd, path).await?;
            let total = dir_entries.len();
            let start = usize::try_from(cookie).unwrap_or(total).min(total);
            let max_items = count
                .map(|c| usize::try_from(c).unwrap_or(total))
                .unwrap_or(total);
            let end = start.saturating_add(max_items).min(total);
            let mut out = Vec::with_capacity(end.saturating_sub(start));
            for de in &dir_entries[start..end] {
                let child_path = format!("{base}/{}", de.name);
                let mut stat = vfs
                    .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                    .await
                    .ok();
                if let Some(st) = stat.as_mut() {
                    self.fill_stat_names_inner(vfs, pid, st, Some(&mut checked_etc))
                        .await;
                    if de.name != "." && de.name != ".." {
                        self.fill_symlink_target(vfs, pid, StartAnchor::AtFdCwd, &child_path, st)
                            .await;
                    }
                }
                out.push(Dirent {
                    name: de.name.clone(),
                    stat,
                });
            }
            return Ok(json!(out));
        }

        let cred = vfs.process_cred(pid)?;
        let ns = vfs.process_namespace(pid)?;
        let page_entries: Vec<vfs::DirEntry> =
            if cookie == 0 && count.is_some_and(|c| c <= vfs::DIR_PAGE_MAX as u64) {
                let max_items = count.unwrap_or(0) as usize;
                pin.guard_op(
                    &cred,
                    false,
                    false,
                    pin.fs()
                        .read_dir_page(&cred, &dir_entry.handle, 0, max_items),
                )
                .await?
                .entries
            } else {
                let dir_entries = pin
                    .guard_op(
                        &cred,
                        false,
                        false,
                        pin.fs().read_dir(&cred, &dir_entry.handle),
                    )
                    .await?;
                let total = dir_entries.len();
                let start = usize::try_from(cookie).unwrap_or(total).min(total);
                let max_items = count
                    .map(|c| usize::try_from(c).unwrap_or(total))
                    .unwrap_or(total);
                let end = start.saturating_add(max_items).min(total);
                dir_entries
                    .into_iter()
                    .skip(start)
                    .take(end.saturating_sub(start))
                    .collect()
            };

        let can_fast_lookup = !pin.is_detached() && ns.borrow().id() == pin.ns_id();
        let mut out = Vec::with_capacity(page_entries.len());
        for de in page_entries {
            let use_fallback = !can_fast_lookup
                || de.name == "."
                || de.name == ".."
                || ns.borrow().may_be_mountpoint_name(pin.id(), &de.name);
            let mut stat = if use_fallback {
                let child_path = format!("{base}/{}", de.name);
                let mut st = vfs
                    .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                    .await
                    .ok();
                if let Some(s) = st.as_mut()
                    && de.name != "."
                    && de.name != ".."
                {
                    self.fill_symlink_target(vfs, pid, StartAnchor::AtFdCwd, &child_path, s)
                        .await;
                }
                st
            } else {
                match pin
                    .guard_op(
                        &cred,
                        false,
                        false,
                        pin.fs().lookup(&cred, &dir_entry.handle, &de.name),
                    )
                    .await
                {
                    Ok(child) => {
                        if ns.borrow().is_mountpoint(pin.id(), child.handle.node) {
                            let child_path = format!("{base}/{}", de.name);
                            let mut st = vfs
                                .statat(pid, StartAnchor::AtFdCwd, &child_path, false)
                                .await
                                .ok();
                            if let Some(s) = st.as_mut() {
                                self.fill_symlink_target(
                                    vfs,
                                    pid,
                                    StartAnchor::AtFdCwd,
                                    &child_path,
                                    s,
                                )
                                .await;
                            }
                            st
                        } else {
                            let mut st = vfs::stat::stat(
                                &child.handle.fs,
                                child.handle.node,
                                &child.metadata,
                            );
                            if child.metadata.file_type == FileType::Symlink
                                && let Ok(target) = pin
                                    .guard_op(
                                        &cred,
                                        false,
                                        false,
                                        pin.fs().read_link(&cred, &child.handle),
                                    )
                                    .await
                            {
                                st.link = Some(target);
                            }
                            Some(st)
                        }
                    }
                    Err(_) => None,
                }
            };
            if let Some(st) = stat.as_mut() {
                self.fill_stat_names_inner(vfs, pid, st, Some(&mut checked_etc))
                    .await;
            }
            out.push(Dirent {
                name: de.name,
                stat,
            });
        }
        Ok(json!(out))
    }

    async fn restore_rollback_bytes_on_handle(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &Cred,
        handle: &Handle,
        orig: &[u8],
    ) -> vfs::Result<()> {
        fs.setattr(
            cred,
            handle,
            &SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .await?;
        let mut wopts = vfs::OpenOptions::new();
        wopts.write(true);
        let wopen = fs.open(cred, handle, &wopts).await?;
        let write_res: vfs::Result<()> = async {
            let mut off = 0usize;
            while off < orig.len() {
                let w = fs
                    .write_at(&wopen, &orig[off..], vfs::WriteAt::Offset(off as u64))
                    .await?;
                if w.len == 0 {
                    return Err(Errno::EIO);
                }
                off += w.len;
            }
            fs.sync_all(&wopen).await?;
            Ok(())
        }
        .await;
        let rel_res = fs.release(&wopen).await;
        write_res?;
        rel_res?;
        Ok(())
    }

    async fn restore_rollback_bytes(file: &FileRef, orig: &[u8]) -> vfs::Result<()> {
        if file.access().writes() {
            file.setattr_as(
                file.cred(),
                &SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                },
            )
            .await?;
            let mut off = 0usize;
            while off < orig.len() {
                let n = file.write_at(&orig[off..], off as u64).await?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                off += n;
            }
            file.sync_all().await?;
            Ok(())
        } else {
            // `O_RDONLY | O_TRUNC` fallback: target already passed write-permission check at open.
            Self::restore_rollback_bytes_on_handle(file.fs(), file.cred(), file.handle(), orig)
                .await
        }
    }

    async fn unlink_staged_sibling(
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &Cred,
        parent: &Handle,
        tmp_name: &str,
        tmp_node: vfs::NodeId,
    ) -> vfs::Result<()> {
        pin.guard_op(
            cred,
            true,
            true,
            fs.unlink_if(cred, parent, tmp_name, tmp_node),
        )
        .await
    }

    async fn cleanup_uninstalled_open(
        vfs: &Vfs,
        file_ref: FileRef,
        creation: Option<(Handle, String)>,
        rollback_bytes: Option<Vec<u8>>,
    ) {
        if let Some((parent, name)) = creation
            && let Some(pin) = file_ref.mount_pin()
        {
            let _ = Self::unlink_staged_sibling(
                file_ref.fs(),
                pin,
                file_ref.cred(),
                &parent,
                &name,
                file_ref.handle().node,
            )
            .await;
        } else if let Some(orig) = rollback_bytes {
            let _ = Self::restore_rollback_bytes(&file_ref, &orig).await;
        }
        let _ = file_ref.close().await;
        drain_releases(vfs);
    }

    async fn discard_created_file(entry: &PageOpenFd) -> vfs::Result<()> {
        if let Some((parent, name)) = &entry.creation {
            let file = &entry.file;
            let pin = file.mount_pin().ok_or(Errno::ESTALE)?;
            Self::unlink_staged_sibling(
                file.fs(),
                pin,
                file.cred(),
                parent,
                name,
                file.handle().node,
            )
            .await?;
        } else if let Some(orig) = &entry.rollback_bytes {
            Self::restore_rollback_bytes(&entry.file, orig).await?;
        }
        Ok(())
    }

    /// Stage a verified `O_TRUNC` overwrite of an existing regular file into a private `0o600`
    /// sibling temp file in the same directory so the live target inode is never truncated or
    /// overwritten until `close` verifies size, SHA-384 digest, and any expected version!
    ///
    /// Preserves the caller's exact descriptor rights (`O_RDONLY`, `O_WRONLY`, `O_RDWR`,
    /// `O_APPEND`), rejects `O_PATH`, and returns `Ok(None)` for non-regular files, hard-linked
    /// targets (`nlink > 1`), or parent directories forbidding temp-file creation.
    #[allow(clippy::too_many_arguments)]
    async fn try_open_staged_overwrite(
        vfs: &Vfs,
        pin: &vfs::MountPin,
        existing: &vfs::Entry,
        parent_pin: &vfs::MountPin,
        parent_handle: &Handle,
        leaf_name: &str,
        cred: &Cred,
        req_flags: u32,
    ) -> vfs::Result<Option<(FileRef, vfs::Entry, StagedCommit)>> {
        if (req_flags & abi::O_PATH) != 0 || existing.metadata.file_type != FileType::File {
            return Ok(None);
        }
        if parent_pin.fs().id() != pin.fs().id() || parent_pin.effective_rdonly() {
            return Ok(None);
        }
        // Preserve hard-link and foreign-ownership semantics via bounded in-place rollback.
        if existing.metadata.nlink > 1
            || (cred.identity.id != 0 && existing.metadata.uid != cred.identity.id)
        {
            return Ok(None);
        }
        let req_opts = vfs::OpenOptions::from_flags(req_flags)?;
        let req_access = req_opts.access()?;
        if req_access == vfs::Access::Path {
            return Ok(None);
        }
        // Always enforce DAC/RBAC write (and requested read) permission on the target file without
        // truncating it.
        let mut probe_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            probe_opts.read(true);
        }
        probe_opts.write(true);
        let probe_open = pin
            .guard_op(cred, true, true, pin.fs().open(cred, &existing.handle, &probe_opts))
            .await?;
        let _ = pin.fs().release(&probe_open).await;

        static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut prefix_end = leaf_name.len().min(180);
        while prefix_end > 0 && !leaf_name.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        let prefix = &leaf_name[..prefix_end];
        let target_mode = existing.metadata.mode & 0o777;
        // H17: Preserve the exact requested descriptor access (`O_RDONLY`/`O_WRONLY`/`O_RDWR` and
        // `O_APPEND`); internal digest/size verification opens a separate handle.
        // H18: Create sibling with strict `0o600` (target `mode & 0o777` applied before publish).
        let mut tmp_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            tmp_opts.read(true);
        }
        if req_access.writes() {
            tmp_opts.write(true);
        }
        if req_opts.is_append() && req_access.writes() {
            tmp_opts.append(true);
        }
        tmp_opts.create(true).create_new(true);
        for _ in 0..8 {
            let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let suffix = Self::random_stage_suffix(seq);
            let tmp_name = format!(".{prefix}.os-stage.{suffix}");
            match parent_pin
                .guard_op(
                    cred,
                    true,
                    true,
                    parent_pin
                        .fs()
                        .create(cred, parent_handle, &tmp_name, 0o600, &tmp_opts),
                )
                .await
            {
                Ok((tmp_entry, tmp_open)) => {
                    let staged = StagedCommit {
                        parent: parent_handle.clone(),
                        tmp_name,
                        target_name: leaf_name.to_owned(),
                        tmp_node: tmp_entry.handle.node,
                        target_node: Some(existing.handle.node),
                        target_mode,
                        target_acl: None,
                    };
                    let fref = FileRef::new_mounted_with_type(
                        parent_pin.clone(),
                        tmp_open,
                        tmp_entry.handle.clone(),
                        Some(FileType::File),
                        cred.clone(),
                        &tmp_opts,
                        vfs.releases(),
                    );
                    return Ok(Some((fref, tmp_entry, staged)));
                }
                Err(Errno::EEXIST) => continue,
                Err(
                    Errno::EACCES
                    | Errno::EPERM
                    | Errno::EROFS
                    | Errno::ENAMETOOLONG
                    | Errno::EOPNOTSUPP,
                ) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn random_stage_suffix(fallback_seq: u64) -> String {
        let mut buf = [0u8; 16];
        if crate::fill_csprng_bytes(&mut buf).is_ok() {
            image::hex(&buf)
        } else {
            format!("s{fallback_seq}")
        }
    }

    /// R6 H2: Compute exact published `(mode_bits, optional_extended_acl_json)` for a newly
    /// created file matching `os_core::permissions::created`: when the parent directory carries
    /// `system.posix_acl_default`, apply `os_core::acl::inherited` (umask ignored, never
    /// broadening default ACL or extended `mask::`); otherwise fall back to `create_mode & !umask`.
    async fn resolve_staged_create_mode(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &Cred,
        parent: &Handle,
        create_mode: u16,
        umask: u16,
    ) -> vfs::Result<(u16, Option<Vec<u8>>)> {
        let req = create_mode & 0o777;
        match fs.getxattr(cred, parent, abi::ACL_DEFAULT).await {
            Ok(raw) => {
                let default_acl: os_core::acl::Entries =
                    serde_json::from_slice(&raw).map_err(|_| Errno::EIO)?;
                let (bits, acl_opt) = os_core::acl::inherited(&default_acl, req);
                let acl_bytes = match acl_opt {
                    Some(acl) => Some(
                        serde_json::to_vec(&os_core::acl::Entries::access(bits, Some(&acl)))
                            .map_err(|_| Errno::EIO)?,
                    ),
                    None => None,
                };
                Ok((bits & 0o777, acl_bytes))
            }
            Err(Errno::ENODATA | Errno::ENOENT | Errno::EOPNOTSUPP) => {
                Ok(((req & !umask) & 0o777, None))
            }
            Err(e) => Err(e),
        }
    }

    /// R5 H4 / R6 H2: Stage a newly created verified file (`size` or `sha256`) inside a private
    /// `0o600` unpredictable hidden sibling and atomically publish it with `RenameFlags::NOREPLACE`
    /// on `close()`, preserving any parent `system.posix_acl_default` without broadening.
    /// Skips `HostFs`/`HelperFs` mounts to preserve their zero-sidecar contract.
    #[allow(clippy::too_many_arguments)]
    async fn try_open_staged_create(
        vfs: &Vfs,
        parent_pin: &vfs::MountPin,
        parent_handle: &Handle,
        leaf_name: &str,
        cred: &Cred,
        req_flags: u32,
        create_mode: u16,
        umask: u16,
    ) -> vfs::Result<Option<(FileRef, vfs::Entry, StagedCommit)>> {
        if (req_flags & abi::O_PATH) != 0 || parent_pin.effective_rdonly() {
            return Ok(None);
        }
        if !matches!(
            parent_pin.fstype(),
            vfs::FsType::Cloud | vfs::FsType::Cowfs | vfs::FsType::TmpFs | vfs::FsType::Opfs
        ) {
            return Ok(None);
        }
        let req_opts = vfs::OpenOptions::from_flags(req_flags)?;
        let req_access = req_opts.access()?;
        if req_access == vfs::Access::Path {
            return Ok(None);
        }
        let (target_mode, target_acl) = Self::resolve_staged_create_mode(
            parent_pin.fs(),
            cred,
            parent_handle,
            create_mode,
            umask,
        )
        .await?;
        static CREATE_STAGE_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let mut prefix_end = leaf_name.len().min(180);
        while prefix_end > 0 && !leaf_name.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        let prefix = &leaf_name[..prefix_end];
        let mut tmp_opts = vfs::OpenOptions::new();
        if req_access.reads() {
            tmp_opts.read(true);
        }
        if req_access.writes() {
            tmp_opts.write(true);
        }
        tmp_opts.create(true).create_new(true);
        for _ in 0..8 {
            let seq = CREATE_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let suffix = Self::random_stage_suffix(seq);
            let tmp_name = format!(".{prefix}.os-create.{suffix}");
            match parent_pin
                .guard_op(
                    cred,
                    true,
                    true,
                    parent_pin
                        .fs()
                        .create(cred, parent_handle, &tmp_name, 0o600, &tmp_opts),
                )
                .await
            {
                Ok((tmp_entry, tmp_open)) => {
                    let staged = StagedCommit {
                        parent: parent_handle.clone(),
                        tmp_name,
                        target_name: leaf_name.to_owned(),
                        tmp_node: tmp_entry.handle.node,
                        target_node: None,
                        target_mode,
                        target_acl,
                    };
                    let fref = FileRef::new_mounted_with_type(
                        parent_pin.clone(),
                        tmp_open,
                        tmp_entry.handle.clone(),
                        Some(FileType::File),
                        cred.clone(),
                        &tmp_opts,
                        vfs.releases(),
                    );
                    return Ok(Some((fref, tmp_entry, staged)));
                }
                Err(Errno::EEXIST) => continue,
                Err(Errno::ENAMETOOLONG | Errno::EOPNOTSUPP) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        // R6 L1: Exhausting retries on a supported staging backend fails closed rather than
        // exposing unchecked bytes at the final path.
        Err(Errno::EEXIST)
    }

    /// Compute the local file version string AND (when `capture_rollback` and size fits) capture
    /// rollback bytes in a **single** `open` call to eliminate open-to-open races.
    async fn compute_local_version_and_rollback(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        capture_rollback: bool,
    ) -> vfs::Result<(String, Option<Vec<u8>>)> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::EISDIR);
            }
            if meta.size > 2_000_000 {
                let ver = format!(
                    "local:v1-meta:{}:{}:{}:{}:{}:{}",
                    handle.fs.0,
                    handle.node.ino,
                    handle.node.generation,
                    meta.size,
                    meta.mtime.sec,
                    meta.mtime.nsec
                );
                let rollback = if capture_rollback && meta.size <= LOCAL_VERSIONED_ROLLBACK_MAX {
                    let mut out = vec![0u8; meta.size as usize];
                    let mut off = 0usize;
                    let mut ok = true;
                    while off < out.len() {
                        match fs.read_at(&open, &mut out[off..], off as u64).await {
                            Ok(0) => {
                                out.truncate(off);
                                break;
                            }
                            Ok(n) => off += n,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    ok.then_some(out)
                } else {
                    None
                };
                return Ok((ver, rollback));
            }
            let mut hash = Sha384::new();
            let mut rollback =
                (capture_rollback && meta.size <= LOCAL_VERSIONED_ROLLBACK_MAX).then(|| {
                    Vec::with_capacity(meta.size as usize)
                });
            let mut buf = vec![0u8; 256 * 1024];
            let mut off = 0u64;
            while off < meta.size {
                let want = (meta.size - off).min(buf.len() as u64) as usize;
                let n = fs.read_at(&open, &mut buf[..want], off).await?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                if let Some(rb) = rollback.as_mut() {
                    rb.extend_from_slice(&buf[..n]);
                }
                off = off.saturating_add(n as u64);
            }
            let ver = format!(
                "local:v1:{}:{}:{}:{}:{}:{}:{}",
                handle.fs.0,
                handle.node.ino,
                handle.node.generation,
                meta.size,
                meta.mtime.sec,
                meta.mtime.nsec,
                image::hex(&hash.finalize())
            );
            Ok((ver, rollback))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    async fn verify_page_digest(
        vfs: &Vfs,
        file: &FileRef,
        length: u64,
        digest: &UploadDigest,
        progress: &Option<(u64, Sha384)>,
        force_read_back: bool,
    ) -> vfs::Result<()> {
        let mut hash = Sha384::new();
        if !force_read_back
            && let Some((n, sequential)) = progress
            && *n == length
        {
            hash = sequential.clone();
        } else if length != 0 {
            let pin = file.mount_pin().ok_or(Errno::EBADF)?;
            let mut options = vfs::OpenOptions::new();
            options.read(true);
            // A private driver read of this exact inode verifies sparse or overwritten bytes.
            // The mount guard and remote grant still use the uploader's authority.
            let open = pin
                .guard_op(file.cred(), false, false, async {
                    let fs = file.fs();
                    match fs.open(file.cred(), file.handle(), &options).await {
                        Err(Errno::EACCES) if digest.fresh_contents => {
                            let mut verifier = file.cred().clone();
                            verifier.identity = Identity::root();
                            fs.open(&verifier, file.handle(), &options).await
                        }
                        result => result,
                    }
                })
                .await?;
            let reader = FileRef::new_mounted_with_type(
                pin.clone(),
                open,
                file.handle().clone(),
                Some(FileType::File),
                file.cred().clone(),
                &options,
                vfs.releases(),
            );
            let result = async {
                let mut buf = vec![0; (256 * 1024).min(length) as usize];
                let mut offset = 0;
                while offset < length {
                    let count = (length - offset).min(buf.len() as u64) as usize;
                    let n = reader.read_at(&mut buf[..count], offset).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    offset += n as u64;
                }
                Ok(())
            }
            .await;
            let close = reader.close().await;
            result?;
            close?;
        }
        if !image::hex(&hash.finalize()).eq_ignore_ascii_case(&digest.expected) {
            return Err(Errno::EIO);
        }
        Ok(())
    }

    async fn compute_local_file_version_on_fs(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
    ) -> vfs::Result<String> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::EISDIR);
            }
            if meta.size > 2_000_000 {
                return Ok(format!(
                    "local:v1-meta:{}:{}:{}:{}:{}:{}",
                    handle.fs.0,
                    handle.node.ino,
                    handle.node.generation,
                    meta.size,
                    meta.mtime.sec,
                    meta.mtime.nsec
                ));
            }
            let mut hash = Sha384::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut off = 0u64;
            while off < meta.size {
                let want = (meta.size - off).min(buf.len() as u64) as usize;
                let n = fs.read_at(&open, &mut buf[..want], off).await?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                off = off.saturating_add(n as u64);
            }
            Ok(format!(
                "local:v1:{}:{}:{}:{}:{}:{}:{}",
                handle.fs.0,
                handle.node.ino,
                handle.node.generation,
                meta.size,
                meta.mtime.sec,
                meta.mtime.nsec,
                image::hex(&hash.finalize())
            ))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    fn check_existing_cloud_digest_open(
        fstype: vfs::FsType,
        truncates: bool,
        has_sha256: bool,
    ) -> std::result::Result<(), Errno> {
        if fstype == vfs::FsType::Cloud && !truncates && has_sha256 {
            return Err(Errno::EEXIST);
        }
        Ok(())
    }

    fn check_unstaged_verified_rollback(
        has_staged: bool,
        has_rollback: bool,
        file_size: u64,
        has_constraint: bool,
    ) -> std::result::Result<(), Errno> {
        if !has_staged && !has_rollback && has_constraint {
            let err = if file_size > LOCAL_VERSIONED_ROLLBACK_MAX {
                Errno::EFBIG
            } else {
                Errno::EIO
            };
            return Err(err);
        }
        Ok(())
    }

    async fn read_local_file_for_rollback(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
    ) -> Option<Vec<u8>> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await.ok()?;
        let res = async {
            let meta = fs.open_metadata(&open).await.ok()?;
            if meta.file_type != FileType::File || meta.size > LOCAL_VERSIONED_ROLLBACK_MAX {
                return None;
            }
            let mut out = vec![0u8; meta.size as usize];
            let mut off = 0usize;
            while off < out.len() {
                let n = fs.read_at(&open, &mut out[off..], off as u64).await.ok()?;
                if n == 0 {
                    out.truncate(off);
                    break;
                }
                off += n;
            }
            Some(out)
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    async fn verify_local_file_size_and_sha256(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> vfs::Result<()> {
        if expected_size.is_none() && expected_sha256.is_none() {
            return Ok(());
        }
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = fs.open(cred, handle, &opts).await?;
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if let Some(exp) = expected_size
                && meta.size != exp
            {
                return Err(Errno::EIO);
            }
            if let Some(exp_hex) = expected_sha256 {
                let mut hash = Sha384::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut off = 0u64;
                while off < meta.size {
                    let want = (meta.size - off).min(buf.len() as u64) as usize;
                    let n = fs.read_at(&open, &mut buf[..want], off).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    off = off.saturating_add(n as u64);
                }
                if !image::hex(&hash.finalize()).eq_ignore_ascii_case(exp_hex) {
                    return Err(Errno::EIO);
                }
            }
            Ok(())
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    fn acquire_staged_publish_lock(&self, fs_id: &FsId, parent_node: NodeId) -> Rc<Mutex<()>> {
        let mut rt = self.vfs_rt.borrow_mut();
        rt.staged_publish_locks
            .retain(|_, lock| Rc::strong_count(lock) > 1);
        Rc::clone(
            rt.staged_publish_locks
                .entry((fs_id.clone(), parent_node))
                .or_insert_with(|| Rc::new(Mutex::new(()))),
        )
    }

    fn has_live_fd_for_node(&self, vfs: &Vfs, fs_id: &FsId, node: NodeId) -> bool {
        let pids: Vec<u32> = {
            let rt = self.vfs_rt.borrow();
            let page_hit = rt
                .guest_page
                .iter()
                .chain(rt.sessions.values())
                .any(|sess| {
                    sess.page_fds
                        .values()
                        .any(|e| e.file.fs().id() == fs_id && e.file.handle().node == node)
                });
            if page_hit {
                return true;
            }
            rt.proc_meta.keys().copied().collect()
        };
        for p in pids {
            if let Ok(tbl) = vfs.process_fds(p) {
                let guard = tbl.borrow();
                for fd in guard.fds() {
                    if let Ok(fref) = guard.get(fd)
                        && fref.fs().id() == fs_id
                        && fref.handle().node == node
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    async fn read_and_hash_closed_inode(
        fs: &Rc<dyn vfs::Filesystem>,
        cred: &vfs::Cred,
        handle: &vfs::Handle,
        fresh_contents: bool,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> vfs::Result<(vfs::Metadata, Option<String>)> {
        let mut opts = vfs::OpenOptions::new();
        opts.read(true);
        let open = match fs.open(cred, handle, &opts).await {
            Err(Errno::EACCES) if fresh_contents => {
                let mut verifier = cred.clone();
                verifier.identity = Identity::root();
                fs.open(&verifier, handle, &opts).await?
            }
            other => other?,
        };
        let res = async {
            let meta = fs.open_metadata(&open).await?;
            if meta.file_type != FileType::File {
                return Err(Errno::ESTALE);
            }
            if let Some(exp) = expected_size
                && meta.size != exp
            {
                return Err(Errno::EIO);
            }
            let need_hash = expected_sha256.is_some() || meta.size <= 2_000_000;
            let digest_hex = if need_hash {
                let mut hash = Sha384::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut off = 0u64;
                while off < meta.size {
                    let want = (meta.size - off).min(buf.len() as u64) as usize;
                    let n = fs.read_at(&open, &mut buf[..want], off).await?;
                    if n == 0 {
                        return Err(Errno::EIO);
                    }
                    hash.update(&buf[..n]);
                    off = off.saturating_add(n as u64);
                }
                let hex = image::hex(&hash.finalize());
                if let Some(exp_hex) = expected_sha256
                    && !hex.eq_ignore_ascii_case(exp_hex)
                {
                    return Err(Errno::EIO);
                }
                Some(hex)
            } else {
                None
            };
            Ok((meta, digest_hex))
        }
        .await;
        let _ = fs.release(&open).await;
        res
    }

    /// H11: Atomically serialize staged sibling verification, permission restoration (from `0o600`),
    /// destination `(node, version)` re-verification, and `rename` under a per-`(fs_id, parent_node)`
    /// publish mutex after the writer's descriptor is closed. Never trusts in-memory write-stream
    /// digests or widens sibling mode before `close()`.
    #[allow(clippy::too_many_arguments)]
    async fn publish_staged_overwrite(
        &self,
        vfs: &Vfs,
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &vfs::Cred,
        staged: &StagedCommit,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        expected_version: Option<&(Handle, String)>,
        fresh_contents: bool,
    ) -> vfs::Result<vfs::Metadata> {
        let fs_id = fs.id();
        let publish_lock = self.acquire_staged_publish_lock(fs_id, staged.parent.node);
        Self::publish_staged_overwrite_inner(
            fs,
            pin,
            cred,
            staged,
            expected_size,
            expected_sha256,
            expected_version,
            fresh_contents,
            publish_lock,
            || self.has_live_fd_for_node(vfs, fs_id, staged.tmp_node),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_staged_overwrite_inner<F>(
        fs: &Rc<dyn vfs::Filesystem>,
        pin: &vfs::MountPin,
        cred: &vfs::Cred,
        staged: &StagedCommit,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        expected_version: Option<&(Handle, String)>,
        fresh_contents: bool,
        publish_lock: Rc<Mutex<()>>,
        has_live_fd: F,
    ) -> vfs::Result<vfs::Metadata>
    where
        F: Fn() -> bool,
    {
        let _guard = publish_lock.lock().await;

        if has_live_fd() {
            return Err(Errno::ESTALE);
        }
        let cur_tmp = fs
            .lookup(cred, &staged.parent, &staged.tmp_name)
            .await
            .map_err(|_| Errno::ESTALE)?;
        if cur_tmp.handle.node != staged.tmp_node
            || cur_tmp.metadata.file_type != FileType::File
            || cur_tmp.metadata.nlink != 1
        {
            return Err(Errno::ESTALE);
        }
        let (verified_meta, verified_digest) = Self::read_and_hash_closed_inode(
            fs,
            cred,
            &cur_tmp.handle,
            fresh_contents,
            expected_size,
            expected_sha256,
        )
        .await?;
        if verified_meta.nlink != 1 {
            return Err(Errno::ESTALE);
        }

        // Restore exact `target_acl` (when inherited from an extended parent default ACL) or
        // `target_mode` strictly inside the closed, locked publish critical section (R6 H2).
        let cur_mode = verified_meta.mode & 0o777;
        let mut perms_updated = false;
        if let Some(acl_bytes) = staged.target_acl.as_deref() {
            pin.guard_op(
                cred,
                true,
                true,
                fs.setxattr(
                    cred,
                    &cur_tmp.handle,
                    abi::ACL_ACCESS,
                    acl_bytes,
                    abi::fs::XattrFlags::empty(),
                ),
            )
            .await?;
            perms_updated = true;
        } else if cur_mode != staged.target_mode {
            pin.guard_op(
                cred,
                true,
                true,
                fs.setattr(
                    cred,
                    &cur_tmp.handle,
                    &SetAttr {
                        mode: Some(staged.target_mode),
                        ..SetAttr::default()
                    },
                ),
            )
            .await?;
            perms_updated = true;
        }
        if perms_updated && (staged.target_mode & 0o077) != 0 {
            // If published permissions opened access beyond `0o600`, re-read and confirm exact
            // on-disk bytes after permission change so a concurrent writer racing chmod/setfacl
            // cannot slip through.
            let recheck_exp = expected_sha256.or(verified_digest.as_deref());
            let (post_chmod_meta, _) = Self::read_and_hash_closed_inode(
                fs,
                cred,
                &cur_tmp.handle,
                fresh_contents,
                Some(verified_meta.size),
                recheck_exp,
            )
            .await?;
            if post_chmod_meta.nlink != 1 || post_chmod_meta.mtime != verified_meta.mtime {
                return Err(Errno::ESTALE);
            }
        }

        let post_tmp = fs
            .lookup(cred, &staged.parent, &staged.tmp_name)
            .await
            .map_err(|_| Errno::ESTALE)?;
        if post_tmp.handle.node != staged.tmp_node
            || post_tmp.metadata.file_type != FileType::File
            || post_tmp.metadata.nlink != 1
            || post_tmp.metadata.size != verified_meta.size
            || post_tmp.metadata.mtime != verified_meta.mtime
            || (post_tmp.metadata.mode & 0o777) != staged.target_mode
        {
            return Err(Errno::ESTALE);
        }

        let rename_flags = if let Some(target_node) = staged.target_node {
            let cur_dst = fs
                .lookup(cred, &staged.parent, &staged.target_name)
                .await
                .map_err(|_| Errno::ESTALE)?;
            let want_target_node = expected_version
                .map(|(h, _)| h.node)
                .unwrap_or(target_node);
            if cur_dst.handle.node != want_target_node {
                return Err(Errno::ESTALE);
            }
            if let Some((_, expected_ver)) = expected_version {
                let actual_ver =
                    Self::compute_local_file_version_on_fs(fs, cred, &cur_dst.handle).await?;
                if actual_ver != *expected_ver {
                    return Err(Errno::ESTALE);
                }
                // Tight final revision check immediately prior to `rename` (zero extraneous I/O).
                let re_tmp = fs
                    .lookup(cred, &staged.parent, &staged.tmp_name)
                    .await
                    .map_err(|_| Errno::ESTALE)?;
                if re_tmp.handle.node != staged.tmp_node
                    || re_tmp.metadata.nlink != 1
                    || re_tmp.metadata.size != post_tmp.metadata.size
                    || re_tmp.metadata.mtime != post_tmp.metadata.mtime
                    || re_tmp.metadata.ctime != post_tmp.metadata.ctime
                    || (re_tmp.metadata.mode & 0o777) != staged.target_mode
                {
                    return Err(Errno::ESTALE);
                }
                let re_dst = fs
                    .lookup(cred, &staged.parent, &staged.target_name)
                    .await
                    .map_err(|_| Errno::ESTALE)?;
                if re_dst.handle.node != want_target_node
                    || re_dst.metadata.size != cur_dst.metadata.size
                    || re_dst.metadata.mtime != cur_dst.metadata.mtime
                    || re_dst.metadata.ctime != cur_dst.metadata.ctime
                {
                    return Err(Errno::ESTALE);
                }
            }
            abi::fs::RenameFlags::empty()
        } else {
            // R6 H3→M: Rely directly on atomic `RenameFlags::NOREPLACE` without an extra
            // pre-rename destination `lookup` RTT between verification and rename.
            abi::fs::RenameFlags::NOREPLACE
        };
        if has_live_fd() {
            return Err(Errno::ESTALE);
        }
        pin.guard_op(
            cred,
            true,
            true,
            fs.rename(
                cred,
                &staged.parent,
                &staged.tmp_name,
                &staged.parent,
                &staged.target_name,
                rename_flags,
            ),
        )
        .await?;
        Ok(post_tmp.metadata)
    }

    async fn rollback_local_versioned_file(
        file: &FileRef,
        vinfo: &LocalVersionedFd,
    ) -> vfs::Result<()> {
        if vinfo.created || vinfo.commit_rename.is_some() {
            if let Some((parent, name)) = &vinfo.creation {
                let pin = file.mount_pin().ok_or(Errno::ESTALE)?;
                Self::unlink_staged_sibling(
                    file.fs(),
                    pin,
                    file.cred(),
                    parent,
                    name,
                    file.handle().node,
                )
                .await?;
            }
        } else if let Some(orig) = &vinfo.rollback_bytes {
            Self::restore_rollback_bytes(file, orig).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_open_anchor_call(
        &self,
        vfs: &Vfs,
        pid: u32,
        anchor: StartAnchor,
        page_session_id: Option<&str>,
        page_sudo: bool,
        path: &str,
        flags: u32,
        mode: u16,
        size: Option<u64>,
        sha256: Option<String>,
        version: Option<String>,
    ) -> std::result::Result<(u32, Value), abi::Error> {
        let page_sid = page_session_id;
        let epoch = page_sid.and_then(|sid| {
            self.vfs_rt
                .borrow()
                .page_session(sid)
                .map(|s| s.epoch.clone())
        });
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        let pass_flags = if (flags & abi::O_PATH) != 0 && (flags & abi::O_NOFOLLOW) != 0 {
            flags & !abi::O_DIRECTORY
        } else {
            flags
        };
        let cloexec = flags & vfs::vfs::O_CLOEXEC != 0;

        // Signed-out Guest read-only access to `/dev/snd/<name>` without mounting CloudFs.
        if page_sid.is_none()
            && !cloud_mount.is_cloud_signed_in()
            && (flags & abi::O_ACCMODE) == abi::O_RDONLY
            && (flags & abi::O_CREAT) == 0
        {
            let guest_driver = if is_guest_remote_dev_path(path, "/dev/snd/") {
                Some("snd")
            } else {
                None
            };
            if let Some(driver) = guest_driver {
                let proc_cloud = self
                    .state
                    .borrow()
                    .table
                    .proc(pid)
                    .is_none_or(|p| p.cred.cloud_access);
                let (meta_cloud, denied_pid, allowed_devs) = {
                    let rt = self.vfs_rt.borrow();
                    let meta = rt.proc_meta.get(&pid);
                    (
                        meta.is_none_or(|m| m.cloud_access),
                        rt.cloud_mount.is_pid_cloud_denied(pid),
                        meta.and_then(|m| m.allowed_devices.clone()),
                    )
                };
                let dev_ok = matches!(
                    vfs.resolve_open(
                        pid,
                        StartAnchor::AtFdCwd,
                        "/dev",
                        abi::O_PATH | abi::O_DIRECTORY,
                    )
                    .await,
                    Ok(vfs::walk::WalkResult::Found { pin, .. })
                        if matches!(pin.fstype(), vfs::FsType::DevTmpFs | vfs::FsType::Cloud)
                );
                if dev_ok {
                    if !proc_cloud || !meta_cloud || denied_pid {
                        return Err(Errno::EACCES.into());
                    }
                    if let Some(allow) = allowed_devs.as_ref()
                        && !allow.contains(driver)
                    {
                        return Err(Errno::EPERM.into());
                    }
                    if driver == "snd" {
                        let mut val = self
                            .guest_page_sys_call(Call::Open {
                                path: path.to_owned(),
                                flags: abi::O_RDONLY,
                                mode: 0,
                                size: None,
                                sha256: None,
                                version: None,
                            })
                            .await?;
                        let sfd = val["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                        let alloc = {
                            let mut rt = self.vfs_rt.borrow_mut();
                            let meta = rt
                                .proc_meta
                                .entry(pid)
                                .or_insert_with(|| ProcessVfsMeta::new(None, true));
                            meta.alloc_guest_dev_fd(GuestDeviceFd {
                                path: path.to_owned(),
                                cached_read: None,
                                server_fd: Some(sfd),
                            })
                        };
                        let gfd = match alloc {
                            Ok(fd) => fd,
                            Err(e) => {
                                let _ = self
                                    .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                                    .await;
                                return Err(e.into());
                            }
                        };
                        val["fd"] = json!(gfd);
                        return Ok((gfd, val));
                    }
                }
            }
        }

        use vfs::walk::WalkResult;

        let resolved = vfs.resolve_open(pid, anchor, path, pass_flags).await?;
        let (pin, node, creation) = match &resolved {
            WalkResult::Found { pin, entry, .. } => (pin, entry.handle.node, None),
            WalkResult::MissingLast {
                parent_pin,
                parent,
                name,
                trailing_slash,
            } => {
                if *trailing_slash || flags & abi::O_DIRECTORY != 0 {
                    return Err(Errno::EISDIR.into());
                }
                (
                    parent_pin,
                    parent.handle.node,
                    Some((parent.handle.clone(), name.clone())),
                )
            }
        };
        let created = creation.is_some();
        let is_streaming_recording = (flags & abi::O_APPEND) != 0
            && (flags & abi::O_ACCMODE) != abi::O_RDONLY
            && (flags & abi::O_CREAT) != 0;
        let is_path_open = (flags & abi::O_PATH) != 0;
        let truncates = !is_path_open && (flags & abi::O_TRUNC) != 0;
        let writes_access = !is_path_open && (flags & abi::O_ACCMODE) != abi::O_RDONLY;
        let mutates_open = writes_access || truncates;
        // R5 H4: Reject `O_APPEND` combined with `sha256` or `size` client-side before delegation
        // or local open (matching server `fds.rs` `EINVAL`).
        if !is_path_open && (flags & abi::O_APPEND) != 0 && (size.is_some() || sha256.is_some()) {
            return Err(Errno::EINVAL.into());
        }
        if page_sid.is_some()
            && !is_path_open
            && (size.is_some() || sha256.is_some() || version.is_some() || is_streaming_recording)
        {
            if pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            if let WalkResult::Found { entry, .. } = &resolved {
                if flags & (abi::O_CREAT | abi::O_EXCL) == abi::O_CREAT | abi::O_EXCL {
                    return Err(Errno::EEXIST.into());
                }
                if entry.metadata.is_symlink() {
                    return Err(Errno::ELOOP.into());
                }
                if entry.metadata.is_dir() {
                    return Err(Errno::EISDIR.into());
                }
            }
            if pin.fstype() == vfs::FsType::Cloud
                && !should_bypass_cloud_delegation(flags, size, sha256.as_deref())
                && let Some(driver) = self.cloud_driver_for_fs_id(pin.fs().id())
                && driver.is_cloud_signed_in()
            {
                use vfs::cloud_http::PageTarget;
                let sysroot_pin = match (
                    driver.connector().sysroot_id(),
                    driver.connector().claim_generation(),
                ) {
                    (Some(sr), Some(claim_gen)) if claim_gen >= 1 => Some((sr.to_owned(), claim_gen)),
                    (Some(_), _) => return Err(Errno::EINVAL.into()),
                    (None, _) => None,
                };
                let canonical = driver.canonical_cloud_path(node).ok_or(Errno::ESTALE)?;
                let (cloud_path, target) = match &creation {
                    Some((_, leaf)) => (
                        format!("{}/{leaf}", canonical.trim_end_matches('/')),
                        PageTarget::MissingIn(node.ino),
                    ),
                    None => (canonical, PageTarget::Inode(node.ino)),
                };
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                let writer = pin.pin_writer(&vfs.process_cred(pid)?)?;
                let fs_session = driver.current_fs_session();
                let mut results = page_batch_target(
                    Batch {
                        calls: vec![Call::Open {
                            path: cloud_path,
                            flags,
                            mode,
                            size,
                            sha256,
                            version,
                        }],
                        umask: Some(umask),
                        sudo: false,
                        pid: None,
                        process: None,
                    },
                    fs_session
                        .as_ref()
                        .map(|(sid, secret)| (sid.as_str(), secret.as_str())),
                    Some(target),
                    None,
                    sysroot_pin.as_ref().map(|(s, g)| (s.as_str(), *g)),
                )
                .await?;
                let mut value = results.pop().ok_or(Errno::EIO)?.into_result()?;
                let mut remote: AuthorityPageFd =
                    serde_json::from_value(value.clone()).map_err(|_| Errno::EIO)?;
                remote.sysroot = sysroot_pin.clone();
                let raw_remote_fd = remote.fd;
                let raw_remote_epoch = remote.fd_epoch.clone();
                let scoped_epoch = scoped_delegated_fd_epoch(&remote);
                let alloc_res = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    page_sid
                        .and_then(|sid| rt.page_session_mut(sid))
                        .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                        .map(|sess| sess.alloc_delegated_fd(remote.clone(), writer))
                };
                match alloc_res {
                    Some(Ok(virt_fd)) => {
                        if let Some(obj) = value.as_object_mut() {
                            obj.insert("fd".into(), json!(virt_fd));
                            obj.insert("remote_fd".into(), json!(raw_remote_fd));
                            obj.insert("remote_fd_epoch".into(), json!(raw_remote_epoch));
                            obj.insert("fd_epoch".into(), json!(scoped_epoch));
                            if let Some((ref sr_id, claim_gen)) = sysroot_pin {
                                obj.insert("sysroot_id".into(), json!(sr_id));
                                obj.insert("claim_generation".into(), json!(claim_gen));
                            }
                        }
                        return Ok((virt_fd, value));
                    }
                    Some(Err(err)) => {
                        let _ = remote.close(false).await;
                        return Err(err.into());
                    }
                    None => {
                        let _ = remote.close(false).await;
                        return Err(Errno::ESTALE.into());
                    }
                }
            }
            if version.is_some() {
                return Err(Errno::EOPNOTSUPP.into());
            }
            if !created
                && mutates_open
                && (size.is_some() || sha256.is_some())
                && flags & abi::O_TRUNC == 0
            {
                return Err(Errno::EEXIST.into());
            }
            if sha256
                .as_ref()
                .is_some_and(|h| h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Errno::EINVAL.into());
            }
        }
        // H19: Check descriptor table capacity BEFORE staging a sibling or truncating in place.
        if let Some(sid) = page_sid {
            let rt = self.vfs_rt.borrow();
            let sess = rt
                .page_session(sid)
                .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                .ok_or(Errno::ESTALE)?;
            if sess.page_fds.len() >= 1024 {
                return Err(Errno::EMFILE.into());
            }
        }
        let mut page_rollback_bytes: Option<Vec<u8>> = None;
        let mut creation = creation;
        let mut commit_rename: Option<StagedCommit> = None;
        let mut expected_version: Option<(Handle, String)> = None;
        let mut staged_open: Option<(FileRef, vfs::Entry)> = None;
        // H17: Include `O_RDONLY | O_TRUNC` (never `O_PATH`) in verified overwrite staging.
        let page_verified_overwrite = page_sid.is_some()
            && !created
            && truncates
            && (size.is_some() || sha256.is_some());
        if page_verified_overwrite
            && let WalkResult::Found {
                pin,
                entry,
                last_step,
                ..
            } = &resolved
        {
            let cred = vfs.process_cred(pid)?;
            if let Some((parent_pin, parent_handle, leaf_name)) = last_step
                && let Some((fref, tmp_entry, staged)) = Self::try_open_staged_overwrite(
                    vfs,
                    pin,
                    entry,
                    parent_pin,
                    parent_handle,
                    leaf_name,
                    &cred,
                    flags,
                )
                .await?
            {
                creation = Some((parent_handle.clone(), staged.tmp_name.clone()));
                commit_rename = Some(staged);
                staged_open = Some((fref, tmp_entry));
            }
            if staged_open.is_none() {
                page_rollback_bytes =
                    Self::read_local_file_for_rollback(pin.fs(), &cred, &entry.handle).await;
                if page_rollback_bytes.is_none() {
                    let err = if entry.metadata.size > LOCAL_VERSIONED_ROLLBACK_MAX {
                        Errno::EFBIG
                    } else {
                        Errno::EIO
                    };
                    return Err(err.into());
                }
            }
        }
        if page_sid.is_some()
            && created
            && !is_path_open
            && (size.is_some() || sha256.is_some())
            && let WalkResult::MissingLast {
                parent_pin,
                parent,
                name,
                ..
            } = &resolved
        {
            let cred = vfs.process_cred(pid)?;
            let umask = vfs.process_fs_context(pid)?.borrow().umask;
            if let Some((fref, tmp_entry, staged)) = Self::try_open_staged_create(
                vfs,
                parent_pin,
                &parent.handle,
                name,
                &cred,
                flags,
                mode,
                umask,
            )
            .await?
            {
                creation = Some((parent.handle.clone(), staged.tmp_name.clone()));
                commit_rename = Some(staged);
                staged_open = Some((fref, tmp_entry));
            } else if parent_pin.fstype() == vfs::FsType::Cloud && sha256.is_some() {
                return Err(Errno::EIO.into());
            }
        }
        let wasi_versioned = page_sid.is_none()
            && !is_path_open
            && (size.is_some() || sha256.is_some() || version.is_some());
        let mut local_rollback_bytes: Option<Vec<u8>> = None;
        if wasi_versioned {
            if mutates_open && pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            if let WalkResult::Found { entry, .. } = &resolved {
                if flags & (abi::O_CREAT | abi::O_EXCL) == abi::O_CREAT | abi::O_EXCL {
                    return Err(Errno::EEXIST.into());
                }
                if entry.metadata.is_symlink() {
                    return Err(Errno::ELOOP.into());
                }
                if entry.metadata.is_dir() {
                    return Err(Errno::EISDIR.into());
                }
            }
            if sha256
                .as_ref()
                .is_some_and(|h| h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(Errno::EINVAL.into());
            }
            if pin.fstype() == vfs::FsType::Cloud
                && !should_bypass_cloud_delegation(flags, size, sha256.as_deref())
                && let Some(driver) = self.cloud_driver_for_fs_id(pin.fs().id())
                && driver.is_cloud_signed_in()
            {
                let sysroot_pin = match (
                    driver.connector().sysroot_id(),
                    driver.connector().claim_generation(),
                ) {
                    (Some(sr), Some(claim_gen)) if claim_gen >= 1 => Some((sr.to_owned(), claim_gen)),
                    (Some(_), _) => return Err(Errno::EINVAL.into()),
                    (None, _) => None,
                };
                let canonical = driver.canonical_cloud_path(node).ok_or(Errno::ESTALE)?;
                let cloud_path = match &creation {
                    Some((_, leaf)) => format!("{}/{leaf}", canonical.trim_end_matches('/')),
                    None => canonical,
                };
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                let fwd_mutates = mutates_open || created;
                let fwd_version = if fwd_mutates { version.clone() } else { None };
                return self
                    .open_server_device_fd_on_sysroot(
                        pid,
                        false,
                        cloud_path,
                        flags,
                        mode & !umask,
                        cloexec,
                        if fwd_mutates { size } else { None },
                        if fwd_mutates { sha256 } else { None },
                        fwd_version,
                        sysroot_pin,
                    )
                    .await;
            }
            if (mutates_open || created) && let Some(ref expected) = version {
                if pin.fstype() == vfs::FsType::Cloud && !expected.starts_with("local:") {
                    return Err(Errno::EOPNOTSUPP.into());
                }
                if created {
                    return Err(Errno::ESTALE.into());
                }
                if let WalkResult::Found { pin, entry, .. } = &resolved {
                    let cred = vfs.process_cred(pid)?;
                    let (actual, rb) = Self::compute_local_version_and_rollback(
                        pin.fs(),
                        &cred,
                        &entry.handle,
                        true,
                    )
                    .await?;
                    if actual != *expected {
                        return Err(Errno::ESTALE.into());
                    }
                    local_rollback_bytes = rb;
                    expected_version = Some((entry.handle.clone(), expected.clone()));
                }
            }
            if created
                && (size.is_some() || sha256.is_some())
                && let WalkResult::MissingLast {
                    parent_pin,
                    parent,
                    name,
                    ..
                } = &resolved
            {
                let cred = vfs.process_cred(pid)?;
                let umask = vfs.process_fs_context(pid)?.borrow().umask;
                if let Some((fref, tmp_entry, staged)) = Self::try_open_staged_create(
                    vfs,
                    parent_pin,
                    &parent.handle,
                    name,
                    &cred,
                    flags,
                    mode,
                    umask,
                )
                .await?
                {
                    creation = Some((parent.handle.clone(), staged.tmp_name.clone()));
                    commit_rename = Some(staged);
                    staged_open = Some((fref, tmp_entry));
                } else if parent_pin.fstype() == vfs::FsType::Cloud && sha256.is_some() {
                    return Err(Errno::EIO.into());
                }
            }
            if mutates_open
                && !created
                && let WalkResult::Found {
                    pin,
                    entry,
                    last_step,
                    ..
                } = &resolved
            {
                let cred = vfs.process_cred(pid)?;
                if truncates
                    && let Some((parent_pin, parent_handle, leaf_name)) = last_step
                    && let Some((fref, tmp_entry, staged)) = Self::try_open_staged_overwrite(
                        vfs,
                        pin,
                        entry,
                        parent_pin,
                        parent_handle,
                        leaf_name,
                        &cred,
                        flags,
                    )
                    .await?
                {
                    creation = Some((parent_handle.clone(), staged.tmp_name.clone()));
                    commit_rename = Some(staged);
                    staged_open = Some((fref, tmp_entry));
                    local_rollback_bytes = None;
                }
                // R4 H10: Match server `fds.rs:471` by rejecting non-`O_TRUNC` digest-verified
                // writes on existing CloudFS files (`EEXIST`) before paying any rollback read,
                // and never permit an un-staged verified/versioned write (`size` / `sha256` /
                // `version`) without a rollback copy even when `O_TRUNC` is absent (e.g. > 4 MiB).
                Self::check_existing_cloud_digest_open(
                    pin.fstype(),
                    truncates,
                    sha256.is_some(),
                )?;
                if staged_open.is_none() && local_rollback_bytes.is_none() {
                    local_rollback_bytes =
                        Self::read_local_file_for_rollback(pin.fs(), &cred, &entry.handle).await;
                }
                Self::check_unstaged_verified_rollback(
                    staged_open.is_some(),
                    local_rollback_bytes.is_some(),
                    entry.metadata.size,
                    size.is_some() || sha256.is_some() || version.is_some(),
                )?;
            }
        }
        // Only an exclusive driver create establishes ownership for abort cleanup.
        let open_flags = if created && (page_sid.is_some() || wasi_versioned) {
            pass_flags | abi::O_EXCL
        } else {
            pass_flags
        };
        let (file_ref, entry) = match staged_open {
            Some(pair) => pair,
            None => vfs.open_resolved(pid, resolved, open_flags, mode).await?,
        };
        if (flags & abi::O_DIRECTORY) != 0 && !entry.metadata.is_dir() {
            Self::cleanup_uninstalled_open(
                vfs,
                file_ref,
                creation,
                page_rollback_bytes.or(local_rollback_bytes),
            )
            .await;
            return Err(Errno::ENOTDIR.into());
        }
        let allowed_devs = self
            .vfs_rt
            .borrow()
            .proc_meta
            .get(&pid)
            .and_then(|m| m.allowed_devices.clone());
        if (flags & abi::O_PATH) == 0
            && let Err(e) = check_proc_device_allowlist(
                allowed_devs.as_ref(),
                file_ref.mount_pin().map(|p| p.fstype()),
                &entry.metadata,
            )
        {
            Self::cleanup_uninstalled_open(
                vfs,
                file_ref,
                creation,
                page_rollback_bytes.or(local_rollback_bytes),
            )
            .await;
            return Err(e.into());
        }
        if (flags & abi::O_PATH) == 0
            && entry.metadata.file_type == FileType::CharDevice
            && let Some(rdev) = &entry.metadata.rdev
            && let Some(canonical_dev) =
                canonical_server_dev_path(&cloud_mount, &entry.handle, rdev)
        {
            let _ = file_ref.close().await;
            drain_releases(vfs);
            return self
                .open_server_device_fd(
                    pid,
                    page_sudo,
                    canonical_dev,
                    flags,
                    mode,
                    cloexec,
                    size,
                    sha256,
                    version,
                )
                .await;
        }

        let metadata =
            if flags & abi::O_NOFOLLOW != 0 && entry.metadata.file_type == FileType::CharDevice {
                match file_ref.metadata().await {
                    Ok(m) => m,
                    Err(e) => {
                        Self::cleanup_uninstalled_open(
                            vfs,
                            file_ref,
                            creation,
                            page_rollback_bytes.or(local_rollback_bytes),
                        )
                        .await;
                        return Err(e.into());
                    }
                }
            } else {
                entry.metadata
            };
        let mut st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &metadata);
        self.fill_stat_names(vfs, pid, &mut st).await;
        if let Some(sid) = page_sid {
            let append = (flags & abi::O_APPEND) != 0;
            let chunk_size = if append {
                abi::INLINE_MAX
            } else {
                abi::remote_fs::DATA_MAX
            };
            let cleanup_file = file_ref.clone();
            let cleanup_creation = creation.clone();
            let alloc_res: vfs::Result<u32> = (|| {
                let mut rt = self.vfs_rt.borrow_mut();
                let sess = rt
                    .page_session_mut(sid)
                    .filter(|s| epoch.as_ref().is_some_and(|e| Rc::ptr_eq(e, &s.epoch)))
                    .ok_or(Errno::ESTALE)?;
                sess.alloc_page_fd(PageOpenFd {
                    file: file_ref,
                    path: path.to_string(),
                    creation,
                    commit_rename,
                    rollback_bytes: page_rollback_bytes.clone(),
                    cloexec,
                    append,
                    created,
                    chunk_size,
                    expected_size: size,
                    digest: sha256.map(|expected| {
                        Rc::new(UploadDigest {
                            expected,
                            sequential: Mutex::new(Some((0, Sha384::new()))),
                            fresh_contents: created || truncates,
                        })
                    }),
                })
            })();
            let pfd = match alloc_res {
                Ok(pfd) => pfd,
                Err(err) => {
                    Self::cleanup_uninstalled_open(
                        vfs,
                        cleanup_file,
                        cleanup_creation,
                        page_rollback_bytes,
                    )
                    .await;
                    return Err(err.into());
                }
            };
            return Ok((
                pfd,
                json!({
                    "fd": pfd,
                    "size": st.size,
                    "chunk_size": chunk_size,
                    "created": created,
                    "stat": st,
                    "committed": [],
                    "resumed": false,
                }),
            ));
        }

        let device = metadata.rdev.as_deref().filter(|tag| {
            metadata.file_type == FileType::CharDevice
                && file_ref
                    .mount_pin()
                    .is_some_and(|p| p.fstype() == vfs::FsType::DevTmpFs)
                && vfs::guidev::GuiDevice::parse(tag).is_some()
        });
        let open_version = if wasi_versioned
            && !mutates_open
            && version.as_deref() == Some("")
            && metadata.file_type == FileType::File
        {
            Self::compute_local_file_version_on_fs(
                file_ref.fs(),
                file_ref.cred(),
                file_ref.handle(),
            )
            .await
            .ok()
        } else {
            None
        };
        let cleanup_file = file_ref.clone();
        let fd = match vfs
            .process_fds(pid)
            .and_then(|fds| fds.borrow_mut().insert(file_ref, cloexec))
        {
            Ok(fd) => {
                drop(cleanup_file);
                fd
            }
            Err(e) => {
                Self::cleanup_uninstalled_open(vfs, cleanup_file, creation, local_rollback_bytes)
                    .await;
                return Err(e.into());
            }
        };
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.attenuated_kfds.remove(&fd);
            if wasi_versioned {
                let mutates_file = mutates_open || created;
                meta.versioned_kfds.insert(
                    fd,
                    LocalVersionedFd {
                        path: path.to_owned(),
                        creation,
                        commit_rename,
                        expected_version,
                        created,
                        mutates: mutates_file,
                        expected_size: if mutates_file { size } else { None },
                        expected_sha256: if mutates_file { sha256 } else { None },
                        rollback_bytes: local_rollback_bytes,
                    },
                );
            } else {
                meta.versioned_kfds.remove(&fd);
            }
        }
        let mut resp = json!({
            "fd": fd,
            "size": st.size,
            "created": created,
            "device": device,
            "stat": st,
        });
        if wasi_versioned {
            resp["chunk_size"] = json!(abi::INLINE_MAX);
            if let Some(ver) = open_version {
                resp["version"] = json!(ver);
            }
        }
        Ok((fd, resp))
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_close_call(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        fd_epoch: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        discard: bool,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let removed = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.page_session_mut(sid)
                        .and_then(|s| s.page_fds.remove(&raw_fd))
                };
                let Some(entry) = removed else {
                    return Err(Errno::EBADF.into());
                };
                if discard {
                    let unlink = Self::discard_created_file(&entry).await;
                    entry.file.close().await?;
                    unlink?;
                    drain_releases(vfs);
                    return Ok(Value::Null);
                }
                let verify_upload = entry.expected_size.is_some() || entry.digest.is_some();
                if !verify_upload {
                    let mut pre_stat = entry.file.metadata().await.ok().map(|meta| {
                        vfs::stat::stat(entry.file.fs().id(), entry.file.handle().node, &meta)
                    });
                    let sync = if entry.file.access().writes() {
                        entry.file.sync_all().await
                    } else {
                        Ok(())
                    };
                    let close_res = entry.file.close().await;
                    sync?;
                    drain_releases(vfs);
                    if let Err(err) = close_res
                        && err != Errno::ESTALE
                    {
                        return Err(err.into());
                    }
                    if let Some(st) = pre_stat.as_mut() {
                        self.fill_stat_names(vfs, pid, st).await;
                        return Ok(json!({
                            "path": entry.path,
                            "size": st.size,
                            "created": entry.created,
                            "stat": st,
                        }));
                    }
                    return Ok(json!({
                        "path": entry.path,
                        "created": entry.created,
                    }));
                }
                let progress = match &entry.digest {
                    Some(digest) => Some(digest.sequential.lock().await),
                    None => None,
                };
                let verified_meta: std::result::Result<vfs::Metadata, abi::Error> = async {
                    if entry.file.access().writes() {
                        entry.file.sync_all().await?;
                    }
                    let meta = entry.file.metadata().await?;
                    if let Some(exp_size) = entry.expected_size
                        && meta.size != exp_size
                    {
                        return Err(Errno::EIO.into());
                    }
                    if let (Some(digest), Some(progress)) = (&entry.digest, &progress) {
                        Self::verify_page_digest(
                            vfs,
                            &entry.file,
                            meta.size,
                            digest,
                            progress,
                            entry.commit_rename.is_some(),
                        )
                        .await?;
                    }
                    Ok(meta)
                }
                .await;
                let meta = match verified_meta {
                    Ok(m) => m,
                    Err(err) => {
                        let rb_res = Self::discard_created_file(&entry).await;
                        let _ = entry.file.close().await;
                        drain_releases(vfs);
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err.errno,
                                format!("upload verification failed and rollback failed ({rb_err:?})"),
                            ));
                        }
                        return Err(err);
                    }
                };
                // H18 & H19: Close the staged descriptor BEFORE atomic rename so a fallible
                // `close()` can never leave the destination replaced while returning an error!
                let fs_for_rename = Rc::clone(entry.file.fs());
                let cred_for_rename = entry.file.cred().clone();
                let handle_for_cleanup = entry.file.handle().clone();
                let pin_for_rename = entry.file.mount_pin().cloned();
                let mut st = vfs::stat::stat(entry.file.fs().id(), entry.file.handle().node, &meta);
                if let Err(close_err) = entry.file.close().await {
                    let rb_res = if let (Some(staged), Some(pin)) =
                        (&entry.commit_rename, pin_for_rename.as_ref())
                    {
                        Self::unlink_staged_sibling(
                            &fs_for_rename,
                            pin,
                            &cred_for_rename,
                            &staged.parent,
                            &staged.tmp_name,
                            staged.tmp_node,
                        )
                        .await
                    } else if let (Some((parent, name)), Some(pin)) =
                        (&entry.creation, pin_for_rename.as_ref())
                    {
                        Self::unlink_staged_sibling(
                            &fs_for_rename,
                            pin,
                            &cred_for_rename,
                            parent,
                            name,
                            handle_for_cleanup.node,
                        )
                        .await
                    } else if let Some(orig) = &entry.rollback_bytes {
                        Self::restore_rollback_bytes_on_handle(
                            &fs_for_rename,
                            &cred_for_rename,
                            &handle_for_cleanup,
                            orig,
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drain_releases(vfs);
                    if let Err(rb_err) = rb_res {
                        return Err(abi::Error::because(
                            close_err,
                            format!("close failed and cleanup failed ({rb_err:?})"),
                        ));
                    }
                    return Err(close_err.into());
                }
                drain_releases(vfs);
                if let Some(staged) = &entry.commit_rename {
                    let pin = pin_for_rename.ok_or(Errno::ESTALE)?;
                    let exp_sha = entry.digest.as_ref().map(|d| d.expected.as_str());
                    let fresh = entry.digest.as_ref().is_none_or(|d| d.fresh_contents);
                    let publish_res = self
                        .publish_staged_overwrite(
                            vfs,
                            &fs_for_rename,
                            &pin,
                            &cred_for_rename,
                            staged,
                            entry.expected_size,
                            exp_sha,
                            None,
                            fresh,
                        )
                        .await;
                    match publish_res {
                        Ok(pub_meta) => {
                            st = vfs::stat::stat(
                                fs_for_rename.id(),
                                handle_for_cleanup.node,
                                &pub_meta,
                            );
                        }
                        Err(err) => {
                            let rb_res = Self::unlink_staged_sibling(
                                &fs_for_rename,
                                &pin,
                                &cred_for_rename,
                                &staged.parent,
                                &staged.tmp_name,
                                staged.tmp_node,
                            )
                            .await;
                            if let Err(rb_err) = rb_res {
                                return Err(abi::Error::because(
                                    err,
                                    format!("staged publish failed and cleanup failed ({rb_err:?})"),
                                ));
                            }
                            return Err(err.into());
                        }
                    }
                }
                self.fill_stat_names(vfs, pid, &mut st).await;
                return Ok(json!({
                    "path": entry.path,
                    "size": st.size,
                    "created": entry.created,
                    "stat": st,
                }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                if let Some(expected) = fd_epoch
                    && scoped_delegated_fd_epoch(&remote) != expected
                {
                    return Err(Errno::EBADF.into());
                }
                let call = if discard {
                    Call::Discard {
                        fd: FdRef::Fd(remote.fd),
                    }
                } else {
                    Call::Close {
                        fd: FdRef::Fd(remote.fd),
                    }
                };
                let result = remote.call(call, page_sudo).await;
                // An incomplete upload may have released its fd while reporting a commit error.
                let released = result.is_ok()
                    || matches!(result, Err(Errno::EBADF))
                    || matches!(remote.close(page_sudo).await, Ok(_) | Err(Errno::EBADF));
                if released {
                    let mut rt = self.vfs_rt.borrow_mut();
                    if let Some(session) = rt.page_session_mut(sid)
                        && let std::collections::hash_map::Entry::Occupied(entry) =
                            session.delegated_uploads.entry(raw_fd)
                        && entry.get().0.fd == remote.fd
                        && entry.get().0.sysroot == remote.sysroot
                        && entry.get().0.fd_epoch == remote.fd_epoch
                    {
                        entry.remove();
                    }
                }
                return result.map_err(Into::into);
            }
            if fd_epoch.is_some() {
                return Err(Errno::EBADF.into());
            }
            let call = if discard {
                Call::Discard {
                    fd: FdRef::Fd(raw_fd),
                }
            } else {
                Call::Close {
                    fd: FdRef::Fd(raw_fd),
                }
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }

        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            return self.release_server_fd(pid, raw_fd, discard).await;
        }
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let removed = self
                .vfs_rt
                .borrow_mut()
                .proc_meta
                .get_mut(&pid)
                .and_then(|m| m.guest_dev_fds.remove(&raw_fd));
            let Some(entry) = removed else {
                return Err(Errno::EBADF.into());
            };
            if let Some(sfd) = entry.server_fd {
                let _ = self
                    .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                    .await;
            }
            return Ok(Value::Null);
        }

        let kfd_file = vfs
            .process_fds(pid)
            .ok()
            .and_then(|fds| fds.borrow().get(raw_fd).ok());
        if let Some(file) = kfd_file {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd).unwrap_or(pid);
            let versioned = self
                .vfs_rt
                .borrow_mut()
                .proc_meta
                .get_mut(&pid)
                .and_then(|meta| {
                    meta.forget_gui_fd(raw_fd);
                    meta.attenuated_kfds.remove(&raw_fd);
                    meta.versioned_kfds.remove(&raw_fd)
                });
            if let Some(vinfo) = versioned {
                let fs = Rc::clone(file.fs());
                let cred = file.cred().clone();
                let handle = file.handle().clone();
                let pin_opt = file.mount_pin().cloned();
                let writes = file.access().writes();
                let mutates = writes || vinfo.mutates;
                if discard {
                    let rb_res = if mutates {
                        self.with_proc_scope(
                            scope_pid,
                            Self::rollback_local_versioned_file(&file, &vinfo),
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drop(file);
                    let close_res = self
                        .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                        .await;
                    drain_releases(vfs);
                    rb_res?;
                    close_res?;
                    return Ok(Value::Null);
                }
                if mutates {
                    let verify_res: vfs::Result<()> = self
                        .with_proc_scope(scope_pid, async {
                            if writes {
                                file.sync_all().await?;
                            }
                            Self::verify_local_file_size_and_sha256(
                                &fs,
                                &cred,
                                &handle,
                                vinfo.expected_size,
                                vinfo.expected_sha256.as_deref(),
                            )
                            .await?;
                            Ok(())
                        })
                        .await;
                    if let Err(err) = verify_res {
                        let rb_res = self
                            .with_proc_scope(
                                scope_pid,
                                Self::rollback_local_versioned_file(&file, &vinfo),
                            )
                            .await;
                        drop(file);
                        let _ = self
                            .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                            .await;
                        drain_releases(vfs);
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err,
                                format!("versioned commit verification failed and rollback failed ({rb_err:?})"),
                            ));
                        }
                        return Err(err.into());
                    }
                }
                // H18 & H19: Close the descriptor BEFORE atomic rename so any close failure keeps
                // the live target intact and unlinks only the staged sibling.
                drop(file);
                if let Err(close_err) = self
                    .with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                    .await
                {
                    let rb_res = if let (Some(staged), Some(pin)) =
                        (&vinfo.commit_rename, pin_opt.as_ref())
                    {
                        self.with_proc_scope(
                            scope_pid,
                            Self::unlink_staged_sibling(
                                &fs,
                                pin,
                                &cred,
                                &staged.parent,
                                &staged.tmp_name,
                                staged.tmp_node,
                            ),
                        )
                        .await
                    } else if mutates && vinfo.created {
                        if let (Some((parent, name)), Some(pin)) =
                            (&vinfo.creation, pin_opt.as_ref())
                        {
                            self.with_proc_scope(
                                scope_pid,
                                Self::unlink_staged_sibling(
                                    &fs,
                                    pin,
                                    &cred,
                                    parent,
                                    name,
                                    handle.node,
                                ),
                            )
                            .await
                        } else {
                            Ok(())
                        }
                    } else if mutates && let Some(orig) = &vinfo.rollback_bytes {
                        self.with_proc_scope(
                            scope_pid,
                            Self::restore_rollback_bytes_on_handle(&fs, &cred, &handle, orig),
                        )
                        .await
                    } else {
                        Ok(())
                    };
                    drain_releases(vfs);
                    if let Err(rb_err) = rb_res {
                        return Err(abi::Error::because(
                            close_err,
                            format!("close failed and rollback failed ({rb_err:?})"),
                        ));
                    }
                    return Err(close_err.into());
                }
                drain_releases(vfs);
                if mutates && let Some(staged) = &vinfo.commit_rename {
                    let pin = pin_opt.ok_or(Errno::ESTALE)?;
                    let publish_res = self
                        .with_proc_scope(
                            scope_pid,
                            self.publish_staged_overwrite(
                                vfs,
                                &fs,
                                &pin,
                                &cred,
                                staged,
                                vinfo.expected_size,
                                vinfo.expected_sha256.as_deref(),
                                vinfo.expected_version.as_ref(),
                                true,
                            ),
                        )
                        .await;
                    if let Err(err) = publish_res {
                        let rb_res = self
                            .with_proc_scope(
                                scope_pid,
                                Self::unlink_staged_sibling(
                                    &fs,
                                    &pin,
                                    &cred,
                                    &staged.parent,
                                    &staged.tmp_name,
                                    staged.tmp_node,
                                ),
                            )
                            .await;
                        if let Err(rb_err) = rb_res {
                            return Err(abi::Error::because(
                                err,
                                format!("staged publish failed and rollback failed ({rb_err:?})"),
                            ));
                        }
                        return Err(err.into());
                    }
                }
                let size = fs
                    .metadata(&cred, &handle)
                    .await
                    .map(|m| m.size)
                    .unwrap_or(0);
                let new_ver = Self::compute_local_file_version_on_fs(&fs, &cred, &handle)
                    .await
                    .unwrap_or_default();
                return Ok(json!({
                    "path": vinfo.path,
                    "size": size,
                    "version": new_ver,
                    "created": vinfo.created,
                }));
            }
            drop(file);
            self.with_proc_scope(scope_pid, async { vfs.close(pid, raw_fd).await })
                .await?;
            return Ok(Value::Null);
        }
        Err(Errno::EBADF.into())
    }

    async fn eval_fchmod(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        mode: u16,
    ) -> std::result::Result<Value, abi::Error> {
        let attr = SetAttr {
            mode: Some(mode),
            ..SetAttr::default()
        };
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let (file, cred) = {
                    let rt = self.vfs_rt.borrow();
                    let sess = rt.page_session(sid).ok_or(Errno::EBADF)?;
                    let file = sess
                        .page_fds
                        .get(&raw_fd)
                        .map(|e| e.file.clone())
                        .ok_or(Errno::EBADF)?;
                    let mut cred = sess.cred(0o022);
                    if page_sudo {
                        cred.identity = Identity::root();
                    }
                    (file, cred)
                };
                file.setattr_as(&cred, &attr).await?;
                return Ok(Value::Null);
            }
            return self
                .forward_server_call(
                    pid,
                    page_sudo,
                    Call::Fchmod {
                        fd: FdRef::Fd(raw_fd),
                        mode,
                    },
                )
                .await;
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Fchmod {
                fd: FdRef::Fd(sfd),
                mode,
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
        self.with_proc_scope(scope_pid, async { vfs.fsetattr(pid, raw_fd, &attr).await })
            .await?;
        Ok(Value::Null)
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_pread(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        fd: Option<FdRef>,
        path: Option<String>,
        offset: u64,
        count: u64,
        fd_refs: &[Option<u32>],
    ) -> std::result::Result<Value, abi::Error> {
        let cap = (count as usize).min(abi::INLINE_MAX as usize);
        if let Some(p) = path {
            let (file_ref, entry) = vfs
                .open_file(pid, StartAnchor::AtFdCwd, &p, abi::O_RDONLY, 0)
                .await?;
            if entry.metadata.is_dir() {
                let _ = file_ref.close().await;
                return Err(Errno::EISDIR.into());
            }
            let mut buf = vec![0u8; cap];
            let res = vfs.read_file_at_paced(pid, &file_ref, &mut buf, offset).await;
            let meta = file_ref.metadata().await.ok();
            let _ = file_ref.close().await;
            let n = res?;
            buf.truncate(n);
            let mut st = vfs::stat::stat(&entry.handle.fs, entry.handle.node, &entry.metadata);
            let size = meta.map(|m| m.size).unwrap_or(st.size);
            st.size = size;
            self.fill_stat_names(vfs, pid, &mut st).await;
            return Ok(json!({ "data": Bytes(buf), "size": size, "stat": st }));
        }
        let raw_fd = parse_fd_ref(fd.ok_or(Errno::EBADF)?, fd_refs)?;
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let file = {
                    let rt = self.vfs_rt.borrow();
                    rt.page_session(sid)
                        .and_then(|s| s.page_fds.get(&raw_fd))
                        .map(|e| e.file.clone())
                        .ok_or(Errno::EBADF)?
                };
                let mut buf = vec![0u8; cap];
                let n = file.read_at(&mut buf, offset).await?;
                let size = file.metadata().await.map(|m| m.size).unwrap_or(n as u64);
                buf.truncate(n);
                return Ok(json!({ "data": Bytes(buf), "size": size }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                let call = Call::Pread {
                    fd: Some(FdRef::Fd(remote.fd)),
                    path: None,
                    offset,
                    count,
                };
                return remote.call(call, page_sudo).await.map_err(Into::into);
            }
            let call = Call::Pread {
                fd: Some(FdRef::Fd(raw_fd)),
                path: None,
                offset,
                count,
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let bytes_opt = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .and_then(|m| m.guest_dev_fds.get(&raw_fd))
                .and_then(|g| g.cached_read.clone());
            let Some(bytes) = bytes_opt else {
                return Err(Errno::EBADF.into());
            };
            let total = bytes.len() as u64;
            let slice = if offset >= total || cap == 0 {
                Vec::new()
            } else {
                let start = offset as usize;
                let end = (start + cap).min(bytes.len());
                bytes[start..end].to_vec()
            };
            return Ok(json!({ "data": Bytes(slice), "size": total }));
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Pread {
                fd: Some(FdRef::Fd(sfd)),
                path: None,
                offset,
                count,
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        if let Ok(fds) = vfs.process_fds(pid)
            && let Ok(file) = {
                let tbl = fds.borrow();
                tbl.get(raw_fd)
            }
        {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
            let mut buf = vec![0u8; cap];
            let (n, meta) = self
                .with_proc_scope(scope_pid, async {
                    let n = vfs.pread(pid, raw_fd, &mut buf, offset).await?;
                    let meta = file.metadata().await.ok();
                    Ok::<_, Errno>((n, meta))
                })
                .await?;
            let size = meta.map(|m| m.size).unwrap_or(n as u64);
            buf.truncate(n);
            return Ok(json!({ "data": Bytes(buf), "size": size }));
        }
        Err(Errno::EBADF.into())
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_pwrite(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_session_id: Option<&str>,
        page_sudo: bool,
        raw_fd: u32,
        index: u64,
        data: Vec<u8>,
    ) -> std::result::Result<Value, abi::Error> {
        if let Some(sid) = page_session_id {
            if raw_fd >= CLIENT_PAGE_FD_BASE {
                let entry = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.page_fds.get(&raw_fd))
                    .cloned()
                    .ok_or(Errno::EBADF)?;
                let offset = index.checked_mul(entry.chunk_size).ok_or(Errno::EFBIG)?;
                let written = entry.write(entry.file.cred(), &data, offset).await?;
                self.drain_pending_cgroup_effects().await;
                return Ok(json!({ "written": written }));
            }
            if is_delegated_upload_fd(raw_fd) {
                let remote = self
                    .vfs_rt
                    .borrow()
                    .page_session(sid)
                    .and_then(|s| s.delegated_uploads.get(&raw_fd).map(|(r, _)| r.clone()))
                    .ok_or(Errno::EBADF)?;
                let call = Call::Pwrite {
                    fd: FdRef::Fd(remote.fd),
                    index,
                    data: Bytes(data),
                };
                return remote.call(call, page_sudo).await.map_err(Into::into);
            }
            let call = Call::Pwrite {
                fd: FdRef::Fd(raw_fd),
                index,
                data: Bytes(data),
            };
            return self.forward_server_call(pid, page_sudo, call).await;
        }
        if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
            let (sfd, sysroot, attenuated) = self.resolve_process_server_fd_entry(pid, raw_fd)?;
            let call = Call::Pwrite {
                fd: FdRef::Fd(sfd),
                index,
                data: Bytes(data),
            };
            let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            return match attenuated {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        owner_pid, &owner_tok, call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, call, sr_ref)
                        .await
                }
            };
        }
        let has_raw_fd = vfs
            .process_fds(pid)
            .ok()
            .is_some_and(|fds| fds.borrow().get(raw_fd).is_ok());
        if has_raw_fd {
            let scope_pid = self.scope_pid_for_kfd(pid, raw_fd)?;
            let offset = index.checked_mul(abi::INLINE_MAX).ok_or(Errno::EFBIG)?;
            let written = self
                .with_proc_scope(scope_pid, async {
                    vfs.pwrite(pid, raw_fd, &data, offset).await
                })
                .await?;
            self.drain_pending_cgroup_effects().await;
            return Ok(json!({ "written": written }));
        }
        Err(Errno::EBADF.into())
    }

    async fn eval_inotify_add(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_sudo: bool,
        path: &str,
        mask: u32,
    ) -> std::result::Result<Value, abi::Error> {
        let (file_ref, entry) = vfs
            .open_file(pid, StartAnchor::AtFdCwd, path, abi::O_RDONLY, 0)
            .await?;
        let fstype = file_ref.mount_pin().map(|p| p.fstype());
        let cred = file_ref.cred().clone();
        let _ = file_ref.close().await;
        if fstype == Some(vfs::FsType::Cgroup2) {
            let wd = self
                .state
                .borrow_mut()
                .table
                .watches_mut()
                .add_watch(pid, path, mask)?;
            return Ok(json!(LOCAL_WATCH_WD_BASE + wd as u32));
        }
        if fstype != Some(vfs::FsType::Cloud) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if entry.metadata.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR.into());
        }
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        let cloud_path = cloud_mount
            .canonical_cloud_path(entry.handle.node)
            .unwrap_or_else(|| path.to_string());
        let handle = if cred.token.is_some() {
            let real_handle = cloud_mount.real_cloud_handle(&cred, &entry.handle).await?;
            (!real_handle.proof.is_empty()).then_some(real_handle)
        } else {
            None
        };
        self.forward_server_call(
            pid,
            page_sudo,
            Call::InotifyAddWatch {
                path: cloud_path,
                mask,
                handle,
            },
        )
        .await
    }

    async fn cleanup_unmounted_cowfs(&self) -> vfs::Result<()> {
        let ctx = Rc::clone(&self.vfs_rt.borrow().cowfs_ctx);
        let pending = ctx.borrow().pending_close.clone();
        for fs in pending {
            fs.close_clean().await?;
        }
        ctx.borrow_mut().pending_close.retain(|fs| !fs.is_closed());
        crate::remote_volume_bridge::close_mounts(&ctx, false).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn eval_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        page_sudo: bool,
        raw_fd: u32,
        request: u32,
        mut arg: Value,
        fd_refs: &[Option<u32>],
    ) -> std::result::Result<Value, abi::Error> {
        if request >> 16 == 0x4755 {
            return Ok(self.gui_ioctl(vfs, pid, raw_fd, request, arg).await?);
        }
        if matches!(
            request,
            abi::overlay::tun_ioctl::TUNSETIFF
                | abi::overlay::tun_ioctl::TUNGETIFF
                | abi::overlay::tun_ioctl::TUNGETFEATURES
                | abi::overlay::tun_ioctl::TUN_IOC_INFO
                | abi::overlay::tun_ioctl::TUN_IOC_STATS
                | abi::overlay::tun_ioctl::TUN_IOC_SET_MTU
        ) {
            return self.tun_ioctl(vfs, pid, raw_fd, request, arg).await;
        }
        if crate::ext_bridge::is_ext_ioctl(request) {
            return Box::pin(self.ext_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if crate::homed_bridge::is_homed_ioctl(request) {
            return Box::pin(self.homed_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::boot_ctl::is_boot_ctl_ioctl(request) {
            return Box::pin(self.boot_ctl_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::tpm_ctl::is_tpm_ctl_ioctl(request) {
            return Box::pin(self.tpm_ctl_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if abi::io_uring::is_io_uring_ioctl(request) {
            return Box::pin(self.io_uring_ioctl(vfs, pid, raw_fd, request, arg)).await;
        }
        if matches!(
            request,
            abi::sysroot::CLOUD_CTL_IOCTL | abi::sysroot::CLOUD_ATTACH_IOCTL
        ) {
            let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
            if file.access() == vfs::Access::Path {
                return Err(Errno::EBADF.into());
            }
            return self.cloud_ctl_ioctl(vfs, pid, raw_fd, request, arg).await;
        }
        if request == abi::export_ctl::EXPORT_DIR_IOCTL {
            let unit = crate::export_bridge::ServiceGrant {
                peer: self.kernel_peer_cred(pid)?,
                export_impersonate: self.is_service_image(pid, "exportd"),
            };
            let call = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            let relay = crate::cloudfs::installed("exportRelayCall")
                .ok()
                .map(|(_, f)| f);
            return Ok(self
                .export_dir_ioctl(&self.exports, &unit, raw_fd, call, relay.as_ref())
                .await?);
        }
        // Cowfs range cloning also accepts bind aliases of the same volume.
        if request == FICLONE || request == cowfs_ioctl::FICLONERANGE {
            let (src_fd, range) = if request == FICLONE {
                let src_ref: FdRef =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                (parse_fd_ref(src_ref, fd_refs)?, None)
            } else {
                if let Some(obj) = arg.as_object_mut()
                    && let Some(sf) = obj.get("src_fd").cloned()
                {
                    let src_ref: FdRef =
                        serde_json::from_value(sf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                    obj.insert("src_fd".to_string(), json!(parse_fd_ref(src_ref, fd_refs)?));
                }
                let req: abi::volume::FileCloneRangeReq =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                (req.src_fd, Some(req))
            };
            let fds = vfs.process_fds(pid)?;
            let (src_file, dst_file) = {
                let tbl = fds.borrow();
                (tbl.get(src_fd)?, tbl.get(raw_fd)?)
            };
            let src_pin = src_file.mount_pin().ok_or(Errno::EBADF)?;
            let dst_pin = dst_file.mount_pin().ok_or(Errno::EBADF)?;
            if !dst_file.access().writes() || !src_file.access().reads() {
                return Err(Errno::EBADF.into());
            }
            if let Some(range) = range
                && (src_pin.fstype() == vfs::FsType::Cowfs
                    || range.src_offset != 0
                    || range.dest_offset != 0
                    || range.src_length != 0)
            {
                vfs.ficlone_range(pid, raw_fd, range).await?;
                return Ok(Value::Null);
            }
            if src_pin.fstype() != vfs::FsType::Cloud {
                vfs.ficlone(pid, raw_fd, src_fd).await?;
                return Ok(Value::Null);
            }
            if src_pin.fs().id() != dst_pin.fs().id() {
                return Err(Errno::EXDEV.into());
            }
            if dst_pin.effective_rdonly() {
                return Err(Errno::EROFS.into());
            }
            let cloud_mount = {
                let rt = self.vfs_rt.borrow();
                let want_id = src_pin.fs().id();
                if rt.cloud_mount.id() == want_id {
                    Rc::clone(&rt.cloud_mount)
                } else {
                    rt.extra_cloud_mounts
                        .values()
                        .find(|drv| drv.id() == want_id)
                        .cloned()
                        .ok_or(Errno::EXDEV)?
                }
            };
            cloud_mount
                .clone_file(
                    pid,
                    dst_file.cred(),
                    src_file.open_ref(),
                    dst_file.open_ref(),
                )
                .await?;
            return Ok(Value::Null);
        }

        // 1a-dm. Local `/dev/mapper/control` dm-crypt ioctls (`DM_*`).
        if matches!(
            request,
            dm_ioctl::DM_DEV_CREATE
                | dm_ioctl::DM_DEV_REMOVE
                | dm_ioctl::DM_DEV_STATUS
                | dm_ioctl::DM_LIST_DEVICES
        ) {
            struct DmArgGuard(Value);
            impl Drop for DmArgGuard {
                fn drop(&mut self) {
                    if let Some(obj) = self.0.as_object_mut()
                        && let Some(Value::String(s)) = obj.get_mut("volume_key_b64")
                    {
                        zeroize::Zeroize::zeroize(s);
                    }
                }
            }
            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
            let mut arg_guard = DmArgGuard(arg);
            if request == dm_ioctl::DM_DEV_CREATE
                && let Some(obj) = arg_guard.0.as_object_mut()
                && let Some(bf) = obj.get("backing_fd").cloned()
            {
                let backing_ref: FdRef =
                    serde_json::from_value(bf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                obj.insert(
                    "backing_fd".to_string(),
                    json!(parse_fd_ref(backing_ref, fd_refs)?),
                );
            }
            let payload = zeroize::Zeroizing::new(if arg_guard.0.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg_guard.0).map_err(|_| abi::Error::from(Errno::EINVAL))?
            });
            drop(arg_guard);
            let reply_bytes = dm_reg
                .ioctl_fd(vfs, pid, raw_fd, request, &payload)
                .await?;
            drop(payload);
            let val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            return Ok(val);
        }

        // 1a. Local `/dev/loop-control` and `/dev/loop0..7` ioctls (`LOOP_*`).
        if matches!(
            request,
            loop_ioctl::LOOP_SET_FD
                | loop_ioctl::LOOP_CLR_FD
                | loop_ioctl::LOOP_GET_STATUS64
                | loop_ioctl::LOOP_CTL_ADD
                | loop_ioctl::LOOP_CTL_REMOVE
                | loop_ioctl::LOOP_CTL_GET_FREE
        ) {
            let loop_reg = Rc::clone(&self.vfs_rt.borrow().loop_reg);
            let payload = if request == loop_ioctl::LOOP_SET_FD {
                let backing_ref: FdRef =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                let backing_fd = parse_fd_ref(backing_ref, fd_refs)?;
                serde_json::to_vec(&backing_fd).map_err(|_| abi::Error::from(Errno::EINVAL))?
            } else if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
            };
            let reply_bytes = loop_reg
                .ioctl_fd(vfs, pid, raw_fd, request, &payload)
                .await?;
            let val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            return Ok(val);
        }

        // 1b. Local `/dev/vdN`, mounted `FsType::Cowfs` dir, `/dev/loopN` archive fsck/mkfs, and
        //     `cowfsck --archive` regular-file verification (`BLK_*`, `COWFS_IOC_*`).
        if is_cowfs_or_blk_ioctl(request) {
            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST
                || request == cowfs_ioctl::COWFS_IOC_REPART_GROW
            {
                let cred = vfs.process_cred(pid)?;
                let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
                if file.access() == vfs::Access::Path {
                    return Err(Errno::EBADF.into());
                }
                if !file.is_virtual() {
                    let meta = file.metadata_as(&cred).await?;
                    if meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST {
                                if !file.access().reads() && cred.identity.id != 0 {
                                    return Err(Errno::EBADF.into());
                                }
                                let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                                let resp = repart_list_dm_cowfs(&dm_reg, dm_name).await?;
                                return serde_json::to_value(resp)
                                    .map_err(|_| abi::Error::from(Errno::EIO));
                            }
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                            let grow_req: abi::volume::RepartGrowReq =
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?;
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let resp = repart_grow_dm_cowfs(&dm_reg, dm_name, &grow_req).await?;
                            return serde_json::to_value(resp)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                        if request == cowfs_ioctl::COWFS_IOC_REPART_GROW
                            && let Some(vd_name) = vfs::vblk::parse_vblk_rdev(rdev)
                        {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                            let grow_req: abi::volume::RepartGrowReq =
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?;
                            grow_req
                                .validate()
                                .map_err(|msg| abi::Error::because(Errno::EINVAL, msg))?;
                            let vblk_chk = Rc::clone(&self.vfs_rt.borrow().vblk);
                            vblk_chk.device_for_rdev(rdev)?;
                            let target_vol = grow_req.volume.clone().or_else(|| {
                                vblk_chk.get(vd_name).map(|d| d.volume_id().to_string())
                            });
                            if let Some(ref vol_id) = target_vol {
                                let mounted_fs = {
                                    let rt = self.vfs_rt.borrow();
                                    rt.root_cowfs
                                        .as_ref()
                                        .filter(|f| !f.is_closed() && f.volume_id().0 == *vol_id)
                                        .cloned()
                                        .or_else(|| {
                                            rt.esp_cowfs
                                                .as_ref()
                                                .filter(|f| {
                                                    !f.is_closed() && f.volume_id().0 == *vol_id
                                                })
                                                .cloned()
                                        })
                                        .or_else(|| {
                                            rt.dps_cowfs
                                                .iter()
                                                .find(|f| {
                                                    !f.is_closed() && f.volume_id().0 == *vol_id
                                                })
                                                .cloned()
                                        })
                                        .or_else(|| {
                                            rt.cowfs_ctx
                                                .borrow()
                                                .active_volumes
                                                .get(vol_id)
                                                .filter(|f| !f.is_closed())
                                                .cloned()
                                        })
                                };
                                if let Some(fs) = mounted_fs {
                                    let resp =
                                        cowfs::ioctl::apply_repart_grow_on_fs(&fs, &grow_req)
                                            .await?;
                                    return serde_json::to_value(resp)
                                        .map_err(|_| abi::Error::from(Errno::EIO));
                                }
                            }
                        }
                    }
                }
            }

            // Check `BLK_PROBE` / `BLK_GET_GEOMETRY` on `/dev/mapper/<name>`, `/dev/loopN`
            // (refuse `COWFS_IOC_MKFS` with `EROFS`/`ENOTBLK`; support `COWFS_IOC_FSCK` on bound
            // archive), `--archive` regular file `COWFS_IOC_FSCK`, and active-mount `EBUSY` guard
            // for `COWFS_IOC_MKFS` (including RO-mounted volumes).
            if matches!(
                request,
                cowfs_ioctl::COWFS_IOC_MKFS
                    | cowfs_ioctl::COWFS_IOC_FSCK
                    | cowfs_ioctl::BLK_PROBE
                    | cowfs_ioctl::BLK_GET_GEOMETRY
            ) {
                let cred = vfs.process_cred(pid)?;
                let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
                if file.access() == vfs::Access::Path {
                    return Err(Errno::EBADF.into());
                }
                let raw_payload = parse_bounded_ioctl_payload(&arg)?;
                if !file.is_virtual() {
                    let meta = file.metadata_as(&cred).await?;
                    if matches!(
                        request,
                        cowfs_ioctl::BLK_PROBE | cowfs_ioctl::BLK_GET_GEOMETRY
                    ) && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if vfs::dmcrypt::is_dm_control_rdev(rdev) {
                            return Err(Errno::ENOTTY.into());
                        }
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if !file.access().reads() && cred.identity.id != 0 {
                                return Err(Errno::EBADF.into());
                            }
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let dm_dev = dm_reg.get_device(dm_name).ok_or(Errno::ENODEV)?;
                            if request == cowfs_ioctl::BLK_PROBE {
                                let clock: cowfs::CowFsClock =
                                    Rc::new(crate::cowfs_bridge::now_timespec);
                                let resp = cowfs::probe_dm_device(dm_dev, dm_name, clock).await?;
                                return serde_json::to_value(resp)
                                    .map_err(|_| abi::Error::from(Errno::EIO));
                            }
                            let geom = cowfs::dm_geometry(&dm_dev, dm_name);
                            return serde_json::to_value(geom)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if matches!(
                        request,
                        cowfs_ioctl::COWFS_IOC_MKFS | cowfs_ioctl::COWFS_IOC_FSCK
                    ) && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                        && let Some(loop_idx) = parse_loop_rdev(rdev)
                    {
                        let loop_reg = Rc::clone(&self.vfs_rt.borrow().loop_reg);
                        if request == cowfs_ioctl::COWFS_IOC_MKFS {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            if loop_reg.is_bound_read_only(loop_idx) {
                                return Err(Errno::EROFS.into());
                            }
                            return Err(Errno::ENOTBLK.into());
                        }
                        if !file.access().reads() && cred.identity.id != 0 {
                            return Err(Errno::EBADF.into());
                        }
                        let _fsck_req = parse_fsck_req_for_archive_or_loop(&raw_payload, true)?;
                        let (backing_file, _ro, _fmt, file_name) =
                            loop_reg.backing_file(loop_idx)?;
                        let resp = cowfs::verify_archive_file(
                            Rc::new(cowfs::FileRefArchiveReader(backing_file)),
                            &file_name,
                        )
                        .await?;
                        return serde_json::to_value(&resp)
                            .map_err(|_| abi::Error::from(Errno::EIO));
                    }
                    if request == cowfs_ioctl::COWFS_IOC_FSCK && meta.file_type == FileType::File {
                        let fsck_req = parse_fsck_req_for_archive_or_loop(&raw_payload, false)?;
                        if fsck_req.archive {
                            if !file.access().reads() {
                                return Err(Errno::EBADF.into());
                            }
                            let label = vfs
                                .readlinkat(
                                    pid,
                                    StartAnchor::Root,
                                    &format!("/proc/self/fd/{raw_fd}"),
                                )
                                .await
                                .unwrap_or_else(|_| format!("fd:{raw_fd}"));
                            let resp = cowfs::verify_archive_file(
                                Rc::new(cowfs::FileRefArchiveReader(file)),
                                &label,
                            )
                            .await?;
                            return serde_json::to_value(&resp)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if request == cowfs_ioctl::COWFS_IOC_MKFS
                        && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                    {
                        if vfs::dmcrypt::is_dm_control_rdev(rdev) {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            return Err(Errno::ENOTBLK.into());
                        }
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_rdev(rdev) {
                            if cred.identity.id != 0 {
                                return Err(Errno::EPERM.into());
                            }
                            let mkfs_req = parse_mkfs_req_for_dm(&raw_payload)?;
                            let dm_reg = Arc::clone(&self.vfs_rt.borrow().dm_reg);
                            let info = mkfs_dm_cowfs(
                                &dm_reg,
                                dm_name,
                                &mkfs_req,
                                crate::cowfs_bridge::now_timespec(),
                            )
                            .await?;
                            return serde_json::to_value(info)
                                .map_err(|_| abi::Error::from(Errno::EIO));
                        }
                    }
                    if request == cowfs_ioctl::COWFS_IOC_MKFS
                        && meta.file_type == FileType::CharDevice
                        && let Some(rdev) = meta.rdev.as_deref()
                        && let Some(vd_name) = vfs::vblk::parse_vblk_rdev(rdev)
                    {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM.into());
                        }
                        let vblk_chk = Rc::clone(&self.vfs_rt.borrow().vblk);
                        if arg.get("remote").is_some() {
                            vblk_chk.device_for_rdev(rdev)?;
                            let request = serde_json::from_slice::<
                                abi::remote_volume::RemoteDeviceFormat,
                            >(&raw_payload)
                            .map_err(|_| Errno::EINVAL)?
                            .remote;
                            let id = request.volume.clone().ok_or(Errno::EINVAL)?;
                            let info = crate::remote_volume_bridge::format_remote_cowfs(
                                self.state.clone(),
                                pid,
                                &cred,
                                &id,
                                request,
                            )
                            .await?;
                            return serde_json::to_value(info).map_err(|_| Errno::EIO.into());
                        }
                        let dev = vblk_chk.device_for_rdev(rdev)?;
                        if !dev.is_raw_block() {
                            let mkfs_req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
                                abi::volume::CowfsMkfsReq::default()
                            } else {
                                serde_json::from_slice(&raw_payload)
                                    .map_err(|_| abi::Error::from(Errno::EINVAL))?
                            };
                            let target_vol = mkfs_req
                                .volume
                                .clone()
                                .or_else(|| vblk_chk.get(vd_name).map(|d| d.volume_id().to_string()));
                            if let Some(ref target_vol) = target_vol {
                                let rt = self.vfs_rt.borrow();
                                let root_mounted = rt
                                    .root_cowfs
                                    .as_ref()
                                    .is_some_and(|r| !r.is_closed() && r.volume_id().0 == *target_vol);
                                let sec_mounted = rt.cowfs_ctx.borrow().has_mounted_volume(target_vol);
                                if root_mounted || sec_mounted {
                                    return Err(Errno::EBUSY.into());
                                }
                            }
                        }
                    }
                }
            }

            if (request == cowfs_ioctl::COWFS_IOC_SEND
                || request == cowfs_ioctl::COWFS_IOC_RECEIVE
                || request == cowfs_ioctl::COWFS_IOC_OCI_IMPORT
                || request == cowfs_ioctl::COWFS_IOC_OCI_EXPORT)
                && let Some(obj) = arg.as_object_mut()
                && let Some(sf) = obj.get("stream_fd").cloned()
            {
                let stream_ref: FdRef =
                    serde_json::from_value(sf).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                obj.insert(
                    "stream_fd".to_string(),
                    json!(parse_fd_ref(stream_ref, fd_refs)?),
                );
            }

            let vblk = Rc::clone(&self.vfs_rt.borrow().vblk);
            let payload = if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).map_err(|_| abi::Error::from(Errno::EINVAL))?
            };
            let reply_bytes = if request == cowfs_ioctl::COWFS_IOC_OCI_PUSH
                || request == cowfs_ioctl::COWFS_IOC_OCI_PULL
            {
                let is_push = request == cowfs_ioctl::COWFS_IOC_OCI_PUSH;
                let ref_str = arg
                    .get("reference")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| abi::Error::from(Errno::EINVAL))?;
                let oci_ref = os_oci::OciReference::parse(ref_str)
                    .ok_or_else(|| abi::Error::from(Errno::EINVAL))?;
                let cred = vfs.process_cred(pid)?;
                let requested_tenant =
                    crate::oci_bridge::extract_oci_ioctl_requested_tenant(&arg, is_push)?;
                let tenant = {
                    let st = self.state.borrow();
                    let proc = st.table.proc(pid);
                    let eff_cap = st.effective_proc_scope_cap(pid);
                    crate::oci_bridge::resolve_oci_ioctl_tenant(
                        requested_tenant,
                        proc.and_then(|p| p.cred.remote.as_ref().map(|r| &r.scope)),
                        eff_cap.as_ref(),
                        st.cloud_session.as_ref().map(|cs| &cs.scope),
                        st.cloud_session.as_ref().map(|cs| cs.cloud_uid),
                    )?
                };
                let transport = crate::oci_bridge::BrowserOciTransport::derive(
                    self.state.clone(),
                    Some(pid),
                    &cred,
                    &oci_ref.repo,
                    is_push,
                    tenant,
                )
                .await?;
                vblk.ioctl_fd_stream(
                    vfs,
                    pid,
                    raw_fd,
                    request,
                    &payload,
                    vfs::vblk::IoctlStream::Oci(Rc::new(transport)),
                )
                .await?
            } else {
                vblk.ioctl_fd(vfs, pid, raw_fd, request, &payload).await?
            };
            let mut val: Value =
                serde_json::from_slice(&reply_bytes).map_err(|_| abi::Error::from(Errno::EIO))?;
            if request == cowfs_ioctl::COWFS_IOC_REPART_LIST
                && let Ok(mut list_resp) =
                    serde_json::from_value::<abi::volume::RepartListResp>(val.clone())
            {
                let rt = self.vfs_rt.borrow();
                for v in &mut list_resp.volumes {
                    let is_mounted = rt
                        .root_cowfs
                        .as_ref()
                        .is_some_and(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt
                            .esp_cowfs
                            .as_ref()
                            .is_some_and(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt
                            .dps_cowfs
                            .iter()
                            .any(|f| !f.is_closed() && f.volume_id().0 == v.volume)
                        || rt.cowfs_ctx.borrow().has_mounted_volume(&v.volume);
                    if is_mounted {
                        v.mounted = true;
                    }
                }
                val = serde_json::to_value(&list_resp).map_err(|_| abi::Error::from(Errno::EIO))?;
            }
            return Ok(val);
        }

        // 1b. Guest (cloud-signed-out) remote device ioctl (`/dev/snd/*`).
        if (GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&raw_fd) {
            let entry = self
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&pid)
                .and_then(|m| m.guest_dev_fds.get(&raw_fd).cloned())
                .ok_or(Errno::EBADF)?;
            let sfd = match entry.server_fd {
                Some(fd) => fd,
                None => {
                    let opened = self
                        .guest_page_sys_call(Call::Open {
                            path: entry.path.clone(),
                            flags: abi::O_RDONLY,
                            mode: 0,
                            size: None,
                            sha256: None,
                            version: None,
                        })
                        .await?;
                    let fd = opened["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                    if let Some(g) = self
                        .vfs_rt
                        .borrow_mut()
                        .proc_meta
                        .get_mut(&pid)
                        .and_then(|m| m.guest_dev_fds.get_mut(&raw_fd))
                    {
                        g.server_fd = Some(fd);
                    }
                    fd
                }
            };
            return self
                .guest_page_sys_call(Call::Ioctl {
                    fd: FdRef::Fd(sfd),
                    request,
                    arg,
                })
                .await;
        }

        // 2. `/dev/archive` & `/dev/media` (`accelerator::SUBMIT`): translate `PathAt.directory`
        //    client descriptors (`kfd`, `OS_FD_CWD`, `OS_FD_ROOT`) into `PathAt.open` (`OpenRef`)
        //    for `CloudFs`, or a temporary server `O_PATH | O_DIRECTORY` fd for system `/usr`
        //    `ImageFs` directories!
        let (target_rc_opt, mut target_fd, mut active_sysroot, attenuated_dev) =
            if (SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&raw_fd) {
                let (trc, att) = self.resolve_process_server_fd_target(pid, raw_fd)?;
                let (sfd, sr) = {
                    let t = trc.borrow();
                    (t.effective_sfd, t.sysroot.clone())
                };
                (Some(trc), sfd, sr, att)
            } else {
                (None, raw_fd, None, None)
            };
        let mut temp_usr_fds: Vec<u32> = Vec::new();
        let mut temp_usr_sysroot: Option<(String, u64)> = None;
        let ioctl_res = async {
            // High #1 (`U-10`): ioctls that resolve external paths or authorize privileged
            // control mutations under the server request token (`accelerator::SUBMIT`,
            // `accelerator::CONFIGURE`, and non-`"status"`
            // `abi::system::CONTROL`) must NEVER delegate a sender's identity to a
            // cloud-denied or lower-privileged receiver. Fail closed with `EACCES` unless
            // the receiver is active, has `cloud_access`, the owner's token is live and
            // unrevoked, and `(uid, gid, groups)` match identically.
            let requires_identity_match = request == accelerator::SUBMIT
                || request == accelerator::CONFIGURE
                || (request == abi::system::CONTROL
                    && arg.get("op").and_then(|v| v.as_str()) != Some("status"));
            if requires_identity_match
                && let Some((owner_pid, owner_tok)) = &attenuated_dev
                && !self.attenuated_owner_identity_matches(pid, *owner_pid, owner_tok)
            {
                return Err(Errno::EACCES.into());
            }
            if request == accelerator::SUBMIT {
                let mut submit: Submit =
                    serde_json::from_value(arg).map_err(|_| abi::Error::from(Errno::EINVAL))?;
                // R2-3: Resolve every Cloud `PathAt` across `rt.cloud_mount` AND
                // `rt.extra_cloud_mounts`, enforcing that all Cloud operands share one claim DO.
                let mut seen_cloud_fs: Option<(vfs::FsId, Option<(String, u64)>)> = None;
                let mut deferred_usr: Vec<(usize, String)> = Vec::new();
                let mut record_cloud = |info: AccelPathResolved, idx: usize| -> Result<(), abi::Error> {
                    match info {
                        AccelPathResolved::Cloud(fs_id, sr) => {
                            if let Some((ref prev_id, _)) = seen_cloud_fs {
                                if prev_id != &fs_id {
                                    return Err(Errno::EXDEV.into());
                                }
                            } else {
                                seen_cloud_fs = Some((fs_id, sr));
                            }
                        }
                        AccelPathResolved::Usr(usr_dir_path) => {
                            deferred_usr.push((idx, usr_dir_path));
                        }
                    }
                    Ok(())
                };
                match &mut submit.operation {
                    Operation::Create { output, inputs, .. } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, output, true).await?;
                        record_cloud(r, 0)?;
                        for (i, inp) in inputs.iter_mut().enumerate() {
                            let r = self
                                .rewrite_accel_path_at(vfs, pid, &mut inp.source, false)
                                .await?;
                            record_cloud(r, i + 1)?;
                        }
                    }
                    Operation::Extract {
                        source,
                        destination,
                        ..
                    } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, source, false).await?;
                        record_cloud(r, 0)?;
                        let r = self
                            .rewrite_accel_path_at(vfs, pid, destination, true)
                            .await?;
                        record_cloud(r, 1)?;
                    }
                    Operation::List { source, .. } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, source, false).await?;
                        record_cloud(r, 0)?;
                    }
                    Operation::Faststart { file } => {
                        let r = self.rewrite_accel_path_at(vfs, pid, file, true).await?;
                        record_cloud(r, 0)?;
                    }
                }
                let want_sysroot = seen_cloud_fs
                    .as_ref()
                    .and_then(|(_, sr)| sr.clone());
                if want_sysroot != active_sysroot {
                    let Some(ref trc) = target_rc_opt else {
                        return Err(Errno::EXDEV.into());
                    };
                    let dev_path = trc.borrow().dev_path.clone().ok_or(Errno::EXDEV)?;
                    let open_dev = Call::Open {
                        path: dev_path,
                        flags: abi::O_RDWR,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    };
                    let want_ref = want_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
                    let reopened = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, open_dev, want_ref,
                            )
                            .await?
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, open_dev, want_ref)
                                .await?
                        }
                    };
                    let new_sfd = reopened["fd"].as_u64().ok_or(Errno::EIO)? as u32;
                    let (old_sfd, old_sr) = {
                        let mut t = trc.borrow_mut();
                        let prev_sfd = t.effective_sfd;
                        let prev_sr = t.sysroot.clone();
                        t.effective_sfd = new_sfd;
                        t.sysroot = want_sysroot.clone();
                        (prev_sfd, prev_sr)
                    };
                    let old_ref = old_sr.as_ref().map(|(s, g)| (s.as_str(), *g));
                    let close_old = Call::Close {
                        fd: FdRef::Fd(old_sfd),
                    };
                    let _ = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, close_old, old_ref,
                            )
                            .await
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, close_old, old_ref)
                                .await
                        }
                    };
                    target_fd = new_sfd;
                    active_sysroot = want_sysroot;
                }
                temp_usr_sysroot = active_sysroot.clone();
                let sr_ref = active_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
                for (idx, usr_dir_path) in deferred_usr {
                    let open_call = Call::Open {
                        path: usr_dir_path,
                        flags: abi::O_PATH | abi::O_DIRECTORY,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    };
                    let opened = match &attenuated_dev {
                        Some((owner_pid, owner_tok)) => {
                            self.forward_server_call_attenuated_on_sysroot(
                                *owner_pid, owner_tok, open_call, sr_ref,
                            )
                            .await?
                        }
                        None => {
                            self.forward_server_call_on_sysroot(pid, page_sudo, open_call, sr_ref)
                                .await?
                        }
                    };
                    let server_fd = opened
                        .get("fd")
                        .and_then(|v| v.as_u64())
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| abi::Error::from(Errno::EIO))?;
                    temp_usr_fds.push(server_fd);
                    let pat = match &mut submit.operation {
                        Operation::Create { output, inputs, .. } => {
                            if idx == 0 {
                                output
                            } else {
                                &mut inputs[idx - 1].source
                            }
                        }
                        Operation::Extract {
                            source,
                            destination,
                            ..
                        } => {
                            if idx == 0 {
                                source
                            } else {
                                destination
                            }
                        }
                        Operation::List { source, .. } => source,
                        Operation::Faststart { file } => file,
                    };
                    pat.open = None;
                    pat.directory = server_fd;
                }
                arg = serde_json::to_value(submit).map_err(|_| abi::Error::from(Errno::EIO))?;
            }

            let ioctl_call = Call::Ioctl {
                fd: FdRef::Fd(target_fd),
                request,
                arg,
            };
            let sr_ref = active_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
            match &attenuated_dev {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        *owner_pid, owner_tok, ioctl_call, sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, ioctl_call, sr_ref)
                        .await
                }
            }
        }
        .await;
        let usr_sr_ref = temp_usr_sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        for sfd in temp_usr_fds {
            let close_call = Call::Close { fd: FdRef::Fd(sfd) };
            let _ = match &attenuated_dev {
                Some((owner_pid, owner_tok)) => {
                    self.forward_server_call_attenuated_on_sysroot(
                        *owner_pid, owner_tok, close_call, usr_sr_ref,
                    )
                    .await
                }
                None => {
                    self.forward_server_call_on_sysroot(pid, page_sudo, close_call, usr_sr_ref)
                        .await
                }
            };
        }
        ioctl_res
    }

    fn attenuated_owner_identity_matches(&self, pid: u32, owner_pid: u32, owner_tok: &str) -> bool {
        if self.vfs_rt.borrow().cloud_mount.is_pid_cloud_denied(pid) {
            return false;
        }
        let st = self.state.borrow();
        if st.pending_revocations.iter().any(|t| t == owner_tok) {
            return false;
        }
        let (Some(recv), Some(owner)) = (st.table.proc(pid), st.table.proc(owner_pid)) else {
            return false;
        };
        recv.state != abi::ProcState::Zombie
            && owner.state != abi::ProcState::Zombie
            && recv.cred.cloud_access
            && owner.cred.cloud_access
            && owner
                .cred
                .remote
                .as_ref()
                .is_some_and(|r| r.token == owner_tok)
            && recv.cred.identity.id == owner.cred.identity.id
            && recv.cred.identity.group == owner.cred.identity.group
            && recv.cred.identity.groups == owner.cred.identity.groups
    }

    async fn rewrite_accel_path_at(
        &self,
        vfs: &Vfs,
        pid: u32,
        pat: &mut PathAt,
        mutating: bool,
    ) -> std::result::Result<AccelPathResolved, abi::Error> {
        pat.open = None;
        let (cloud_mount, usr_fs_id) = {
            let rt = self.vfs_rt.borrow();
            (Rc::clone(&rt.cloud_mount), rt.usr_fs_id.clone())
        };
        let dir_fd = pat.directory as i32;
        let (pin, handle, open_ref) = if dir_fd == OS_FD_ROOT {
            let fs_ctx = vfs.process_fs_context(pid)?;
            let root_anchor = fs_ctx.borrow().root.clone();
            (
                root_anchor.pin,
                root_anchor.handle,
                root_anchor.open.open_ref().clone(),
            )
        } else if dir_fd == OS_FD_CWD || dir_fd == -100 {
            let fs_ctx = vfs.process_fs_context(pid)?;
            let cwd_anchor = fs_ctx.borrow().cwd.clone();
            (
                cwd_anchor.pin,
                cwd_anchor.handle,
                cwd_anchor.open.open_ref().clone(),
            )
        } else {
            let fds = vfs.process_fds(pid)?;
            let dir_file = fds.borrow().get(pat.directory)?;
            let pin = dir_file.mount_pin().ok_or(Errno::EXDEV)?.clone();
            (pin, dir_file.handle().clone(), dir_file.open_ref().clone())
        };

        if pin.fs().id() == &usr_fs_id {
            if mutating {
                return Err(Errno::EROFS.into());
            }
            if cloud_mount.is_pid_cloud_denied(pid) {
                return Err(Errno::EACCES.into());
            }
            let fs = pin.fs();
            let root_cred = Cred::root();
            let meta = fs.metadata(&root_cred, &handle).await?;
            if !meta.is_dir() {
                return Err(Errno::ENOTDIR.into());
            }
            let mut parts = Vec::new();
            let mut cur = handle;
            let mut seen = std::collections::HashSet::from([cur.node]);
            while let Some((parent_entry, name)) = fs.parent(&root_cred, &cur).await? {
                parts.push(name);
                if !seen.insert(parent_entry.handle.node) {
                    return Err(Errno::ESTALE.into());
                }
                cur = parent_entry.handle;
            }
            parts.reverse();
            let usr_dir_path = if parts.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", parts.join("/"))
            };
            if usr_dir_path != "/usr" && !usr_dir_path.starts_with("/usr/") {
                return Err(Errno::EXDEV.into());
            }
            return Ok(AccelPathResolved::Usr(usr_dir_path));
        }

        if pin.fstype() != vfs::FsType::Cloud {
            return Err(Errno::EXDEV.into());
        }
        if mutating && pin.effective_rdonly() {
            return Err(Errno::EROFS.into());
        }
        let driver = self
            .cloud_driver_for_fs_id(pin.fs().id())
            .ok_or(Errno::EXDEV)?;
        let sysroot_pin = match (
            driver.connector().sysroot_id(),
            driver.connector().claim_generation(),
        ) {
            (Some(sr), Some(claim_gen)) if claim_gen >= 1 => Some((sr.to_owned(), claim_gen)),
            (Some(_), _) => return Err(Errno::EINVAL.into()),
            (None, _) => None,
        };
        let real_open = driver
            .real_cloud_open_ref(&open_ref)
            .ok_or(Errno::EBADF)?;
        pat.open = Some(real_open);
        Ok(AccelPathResolved::Cloud(driver.id().clone(), sysroot_pin))
    }

    async fn forward_server_call(
        &self,
        pid: u32,
        page_sudo: bool,
        call: Call,
    ) -> std::result::Result<Value, abi::Error> {
        self.forward_server_call_on_sysroot(pid, page_sudo, call, None)
            .await
    }

    async fn forward_server_call_on_sysroot(
        &self,
        pid: u32,
        page_sudo: bool,
        call: Call,
        sysroot: Option<(&str, u64)>,
    ) -> std::result::Result<Value, abi::Error> {
        let fs_session = self.fs_session_for_sysroot(sysroot);
        let is_page_call = page_sudo || pid >= SCOPED_PAGE_PID_BASE;
        if !is_page_call {
            let existing_rem = self
                .state
                .borrow()
                .table
                .proc(pid)
                .and_then(|p| p.cred.remote.clone());
            let rem = if let Some(rem) = existing_rem {
                let allowed = if rem.cloud_access {
                    true
                } else if !rem.scope.devices.is_empty() {
                    match &call {
                        Call::Open { path, .. } => path
                            .strip_prefix("/dev/")
                            .and_then(|rest| rest.split('/').next())
                            .is_some_and(|driver| rem.scope.allows_device(driver)),
                        Call::Close { .. }
                        | Call::Pread { .. }
                        | Call::Pwrite { .. }
                        | Call::Ioctl { .. }
                        | Call::Discard { .. } => true,
                        _ => false,
                    }
                } else {
                    false
                };
                if !allowed {
                    return Err(Errno::EACCES.into());
                }
                rem
            } else {
                if self.vfs_rt.borrow().cloud_mount.is_pid_cloud_denied(pid)
                    || self
                        .state
                        .borrow()
                        .table
                        .proc(pid)
                        .is_some_and(|p| !p.cred.cloud_access)
                {
                    return Err(Errno::EACCES.into());
                }
                let rem = crate::lazy_mint_remote_cred(&self.state, pid).await?;
                self.sync_vfs_proc_creds(pid);
                rem
            };
            let tok = rem.token;
            let instance_id = self.state.borrow().instance_id.clone();
            let batch = Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: Some(pid),
                process: Some(tok.clone()),
            };
            let Ok((global, post)) = installed("cloudFsPost") else {
                return Err(Errno::ENOTCONN.into());
            };
            let body = serde_json::to_vec(&batch)
                .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            let headers = js_sys::Object::new();
            let _ =
                js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
            js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &tok.into())
                .map_err(|_| Errno::EIO)?;
            if !instance_id.is_empty() {
                js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &instance_id.into())
                    .map_err(|_| Errno::EIO)?;
            }
            if let Some((sr_id, claim_gen)) = sysroot {
                if claim_gen == 0 {
                    return Err(Errno::EINVAL.into());
                }
                js_sys::Reflect::set(&headers, &"X-OS-Sysroot".into(), &sr_id.into())
                    .map_err(|_| Errno::EIO)?;
                js_sys::Reflect::set(
                    &headers,
                    &"X-OS-Sysroot-Generation".into(),
                    &claim_gen.to_string().into(),
                )
                .map_err(|_| Errno::EIO)?;
            }
            if let Some((ref sid, ref secret)) = fs_session
                && !sid.is_empty()
                && !secret.is_empty()
            {
                let _ = js_sys::Reflect::set(&headers, &"X-Fs-Session".into(), &sid.into());
                let _ = js_sys::Reflect::set(&headers, &"X-Fs-Secret".into(), &secret.into());
            }
            let arr = js_sys::Uint8Array::from(body.as_slice());
            let answer = post
                .call3(&global, &"/api/sys".into(), &headers, &arr)
                .map_err(|_| abi::Error::from(Errno::EIO))?;
            let reply = promised(answer).await?;
            let status = js_sys::Reflect::get(&reply, &"status".into())
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u16;
            let raw = js_sys::Reflect::get(&reply, &"body".into())
                .map_err(|_| abi::Error::from(Errno::EIO))?;
            let bytes = js_sys::Uint8Array::new(&raw).to_vec();
            if status != 200 {
                let text = String::from_utf8_lossy(&bytes);
                if let Ok(err_val) = serde_json::from_str::<Value>(&text)
                    && let Some(code) = err_val["errno"].as_str()
                    && let Ok(parsed) =
                        serde_json::from_value::<Errno>(Value::String(code.to_string()))
                {
                    return Err(abi::Error::because(
                        parsed,
                        err_val["error"].as_str().unwrap_or(""),
                    ));
                }
                return Err(abi::Error::because(Errno::EIO, text.into_owned()));
            }
            let res: abi::Results = serde_json::from_slice(&bytes)
                .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            return res
                .results
                .into_iter()
                .next()
                .ok_or_else(|| abi::Error::from(Errno::EIO))?
                .into_result();
        }
        if installed("pageSysPost").is_ok() {
            let mut res = page_batch_target(
                Batch {
                    calls: vec![call],
                    umask: None,
                    sudo: page_sudo,
                    pid: None,
                    process: None,
                },
                fs_session.as_ref().map(|(s, k)| (s.as_str(), k.as_str())),
                None,
                None,
                sysroot,
            )
            .await?;
            return res.pop().ok_or(Errno::EIO)?.into_result();
        }
        Err(Errno::ENOSYS.into())
    }
}

enum AccelPathResolved {
    Cloud(vfs::FsId, Option<(String, u64)>),
    Usr(String),
}

#[cfg(test)]
mod l25c_ioctl_validation_tests {
    use super::*;

    #[test]
    fn archive_and_loop_fsck_enforce_deny_unknown_fields_and_size_bounds() {
        // Valid empty/default and archive payloads pass.
        assert!(parse_fsck_req_for_archive_or_loop(b"", true).is_ok());
        assert!(
            parse_fsck_req_for_archive_or_loop(br#"{"archive":true}"#, false)
                .unwrap()
                .archive
        );

        // Unknown fields fail EINVAL on both `/dev/loopN` and `--archive` regular files!
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"bogus":1}"#, false)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"bogus":1}"#, true)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // Conflicting `snapshot` or `volume` alongside `archive: true` or `/dev/loopN` fails EINVAL!
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"snapshot":"snapA"}"#, false)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"volume":"v1"}"#, false)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"snapshot":"snapA"}"#, true)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert_eq!(
            parse_fsck_req_for_archive_or_loop(br#"{"volume":"v1"}"#, true)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // Oversized payload > VBLK_IOCTL_PAYLOAD_MAX fails E2BIG!
        let huge = json!({ "volume": "a".repeat(vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX + 16) });
        assert_eq!(
            parse_bounded_ioctl_payload(&huge).unwrap_err().errno,
            Errno::E2BIG
        );
    }

    #[test]
    fn h3_delegated_upload_fds_are_virtualized_and_disjoint_from_primary_fd_3() {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mem = Rc::new(MemFs::new(
            FsId("cloud:test-h3".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let backing = Rc::new(MountBacking::new(
            mem as Rc<dyn Filesystem>,
            vfs::FsType::Cloud,
        ));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
        let vfs = now_or_never(Vfs::boot("test-h3", backing, "cloud:test", factory))
            .expect("boot ready")
            .expect("boot ok");
        let ns = vfs.system_namespace();
        let root_pin = ns.borrow().root_entry().slot.pin();
        let wpin1 = root_pin.pin_writer(&Cred::root()).expect("writer pin 1");
        let wpin2 = root_pin.pin_writer(&Cred::root()).expect("writer pin 2");
        let mut sess = SessionVfs {
            page_proxy: None,
            gui_session_helper: None,
            epoch: Rc::new(()),
            session_id: "sess-h3".into(),
            uid: 1000,
            gid: 1000,
            groups: BTreeSet::from([1000]),
            mnt_ns: ns,
            baseline_mounts: BTreeSet::new(),
            generation: 1,
            user_mounts: BTreeMap::new(),
            pending_mounts: HashSet::new(),
            page_fds: HashMap::new(),
            delegated_uploads: HashMap::new(),
            next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
            next_page_fd: CLIENT_PAGE_FD_BASE,
        };
        let remote_a = AuthorityPageFd {
            fd: 3,
            fd_epoch: "a".repeat(96),
            sysroot: Some(("sr_voice_a".into(), 1)),
        };
        let remote_b = AuthorityPageFd {
            fd: 3,
            fd_epoch: "a".repeat(96),
            sysroot: Some(("sr_voice_b".into(), 1)),
        };
        let remote_a_gen2 = AuthorityPageFd {
            fd: 3,
            fd_epoch: "a".repeat(96),
            sysroot: Some(("sr_voice_a".into(), 2)),
        };
        let remote_primary = AuthorityPageFd {
            fd: 3,
            fd_epoch: "a".repeat(96),
            sysroot: None,
        };
        let vfd_a = sess.alloc_delegated_fd(remote_a.clone(), wpin1).unwrap();
        let vfd_b = sess.alloc_delegated_fd(remote_b.clone(), wpin2).unwrap();
        assert_ne!(vfd_a, vfd_b, "concurrent secondary DO fd=3 opens must get distinct virtual fds");
        assert!((DELEGATED_UPLOAD_FD_BASE..SERVER_DEV_FD_BASE).contains(&vfd_a));
        assert!((DELEGATED_UPLOAD_FD_BASE..SERVER_DEV_FD_BASE).contains(&vfd_b));
        assert!(vfd_a < CLIENT_PAGE_FD_BASE && vfd_b < CLIENT_PAGE_FD_BASE);
        assert!(!is_delegated_upload_fd(3), "raw primary DO fd=3 must never enter delegated range");
        assert!(!sess.delegated_uploads.contains_key(&3));
        assert_eq!(sess.delegated_uploads.get(&vfd_a).unwrap().0.fd, 3);
        assert_eq!(
            sess.delegated_uploads.get(&vfd_a).unwrap().0.sysroot,
            Some(("sr_voice_a".into(), 1))
        );
        assert_eq!(
            sess.delegated_uploads.get(&vfd_b).unwrap().0.sysroot,
            Some(("sr_voice_b".into(), 1))
        );
        let ep_a = scoped_delegated_fd_epoch(&remote_a);
        let ep_b = scoped_delegated_fd_epoch(&remote_b);
        let ep_a2 = scoped_delegated_fd_epoch(&remote_a_gen2);
        let ep_p = scoped_delegated_fd_epoch(&remote_primary);
        assert_ne!(ep_a, ep_b, "fd_epoch must distinguish distinct sysroot IDs");
        assert_ne!(ep_a, ep_a2, "fd_epoch must distinguish claim_generation");
        assert_ne!(ep_a, ep_p, "fd_epoch must distinguish secondary vs primary authority");
        assert_ne!(ep_a, remote_a.fd_epoch);
    }

    #[test]
    fn h12_should_bypass_cloud_delegation_covers_ro_trunc_and_digest_only() {
        let digest = "f".repeat(96);
        assert!(should_bypass_cloud_delegation(abi::O_RDONLY | abi::O_TRUNC, None, None));
        assert!(should_bypass_cloud_delegation(
            abi::O_RDONLY | abi::O_TRUNC,
            Some(0),
            Some(&digest)
        ));
        assert!(should_bypass_cloud_delegation(
            abi::O_WRONLY | abi::O_TRUNC,
            None,
            Some(&digest)
        ));
        assert!(should_bypass_cloud_delegation(
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL,
            None,
            Some(&digest)
        ));
        assert!(!should_bypass_cloud_delegation(
            abi::O_PATH | abi::O_TRUNC,
            None,
            Some(&digest)
        ));
        assert!(!should_bypass_cloud_delegation(
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            Some(128),
            Some(&digest)
        ));
        assert!(!should_bypass_cloud_delegation(
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_APPEND,
            None,
            None
        ));
        assert!(!should_bypass_cloud_delegation(
            abi::O_RDONLY,
            None,
            Some(&digest)
        ));
    }

    #[test]
    fn h11_staged_overwrite_keeps_0600_rejects_alias_fd_and_tampered_target_or_bytes() {
        now_or_never(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let mem = Rc::new(MemFs::new(
                FsId("tmpfs:test-h11".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let root_handle = mem.root();
            let fs: Rc<dyn Filesystem> = mem;
            let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
            let vfs = Vfs::boot("test-h11", backing, "tmpfs", factory)
                .await
                .unwrap();
            let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
            let cred = Cred::root();
            let mut wr = vfs::OpenOptions::new();
            wr.read(true).write(true).create(true).create_new(true);
            let (orig_entry, orig_open) = fs
                .create(&cred, &root_handle, "target.txt", 0o644, &wr)
                .await
                .unwrap();
            fs.write_at(&orig_open, b"original", vfs::WriteAt::Offset(0)).await.unwrap();
            fs.release(&orig_open).await.unwrap();
            let orig_ver = Kernel::compute_local_file_version_on_fs(&fs, &cred, &orig_entry.handle)
                .await
                .unwrap();
            let lock = Rc::new(Mutex::new(()));

            // Stage `O_RDONLY | O_APPEND | O_TRUNC` -> stays strictly read-only & 0o600.
            let (ro_ref, _ro_ent, ro_staged) = Kernel::try_open_staged_overwrite(
                &vfs,
                &pin,
                &orig_entry,
                &pin,
                &root_handle,
                "target.txt",
                &cred,
                abi::O_RDONLY | abi::O_APPEND | abi::O_TRUNC,
            )
            .await
            .unwrap()
            .expect("staged");
            assert!(
                !ro_ref.access().writes(),
                "O_RDONLY|O_APPEND|O_TRUNC must not widen to writable"
            );
            assert_eq!(ro_ref.metadata().await.unwrap().mode & 0o777, 0o600);
            ro_ref.close().await.unwrap();
            Kernel::unlink_staged_sibling(
                &fs,
                &pin,
                &cred,
                &root_handle,
                &ro_staged.tmp_name,
                ro_staged.tmp_node,
            )
            .await
            .unwrap();

            // Stage overwrite, write "good", tamper staged inode -> EIO; also live alias fd -> ESTALE.
            let good_sha = image::hex(&Sha384::digest(b"good"));
            let (fref, tmp_ent, staged) = Kernel::try_open_staged_overwrite(
                &vfs,
                &pin,
                &orig_entry,
                &pin,
                &root_handle,
                "target.txt",
                &cred,
                abi::O_WRONLY | abi::O_TRUNC,
            )
            .await
            .unwrap()
            .expect("staged");
            fref.write_at_as(&cred, b"good", 0).await.unwrap();
            fref.close().await.unwrap();
            let err_alias = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged,
                Some(4),
                Some(&good_sha),
                Some(&(orig_entry.handle.clone(), orig_ver.clone())),
                true,
                Rc::clone(&lock),
                || true,
            )
            .await
            .unwrap_err();
            assert_eq!(err_alias, Errno::ESTALE, "live alias fd on staged node must reject publish");
            let mut w_only = vfs::OpenOptions::new();
            w_only.write(true);
            let tamper = fs.open(&cred, &tmp_ent.handle, &w_only).await.unwrap();
            fs.write_at(&tamper, b"evil", vfs::WriteAt::Offset(0)).await.unwrap();
            fs.release(&tamper).await.unwrap();
            let err = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged,
                Some(4),
                Some(&good_sha),
                Some(&(orig_entry.handle.clone(), orig_ver.clone())),
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap_err();
            assert_eq!(err, Errno::EIO, "tampered staged bytes must be rejected");
            Kernel::unlink_staged_sibling(
                &fs,
                &pin,
                &cred,
                &root_handle,
                &staged.tmp_name,
                staged.tmp_node,
            )
            .await
            .unwrap();

            // Stale destination version -> rejected ESTALE without overwriting concurrent writer's data.
            let (fref2, _tmp_ent2, staged2) = Kernel::try_open_staged_overwrite(
                &vfs,
                &pin,
                &orig_entry,
                &pin,
                &root_handle,
                "target.txt",
                &cred,
                abi::O_WRONLY | abi::O_TRUNC,
            )
            .await
            .unwrap()
            .expect("staged2");
            fref2.write_at_as(&cred, b"good", 0).await.unwrap();
            fref2.close().await.unwrap();
            let dst_wr = fs.open(&cred, &orig_entry.handle, &w_only).await.unwrap();
            fs.write_at(&dst_wr, b"newer-data", vfs::WriteAt::Offset(0)).await.unwrap();
            fs.release(&dst_wr).await.unwrap();
            let err2 = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged2,
                Some(4),
                Some(&good_sha),
                Some(&(orig_entry.handle.clone(), orig_ver)),
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap_err();
            assert_eq!(err2, Errno::ESTALE, "concurrent destination mutation must reject publish");
            let cur_ver = Kernel::compute_local_file_version_on_fs(&fs, &cred, &orig_entry.handle)
                .await
                .unwrap();

            // Matching destination version + valid bytes succeeds and restores target mode 0o644!
            let pub_meta = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged2,
                Some(4),
                Some(&good_sha),
                Some(&(orig_entry.handle.clone(), cur_ver)),
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap();
            assert_eq!(pub_meta.mode & 0o777, 0o644);
            let final_ent = fs.lookup(&cred, &root_handle, "target.txt").await.unwrap();
            assert_eq!(final_ent.handle.node, staged2.tmp_node);
            assert_eq!(final_ent.metadata.mode & 0o777, 0o644);
        })
        .expect("future ready");
    }

    #[test]
    fn r5_h10_existing_cloud_digest_and_unstaged_rollback_guards() {
        // Non-O_TRUNC digest write on an existing CloudFS file -> EEXIST (matches fds.rs:471).
        assert_eq!(
            Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, false, true),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, true, true),
            Ok(())
        );
        assert_eq!(
            Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, false, false),
            Ok(())
        );
        assert_eq!(
            Kernel::check_existing_cloud_digest_open(vfs::FsType::TmpFs, false, true),
            Ok(())
        );

        // Unstaged verified/versioned write without rollback bytes fails closed regardless of O_TRUNC.
        assert_eq!(
            Kernel::check_unstaged_verified_rollback(
                false,
                false,
                LOCAL_VERSIONED_ROLLBACK_MAX + 1,
                true,
            ),
            Err(Errno::EFBIG)
        );
        assert_eq!(
            Kernel::check_unstaged_verified_rollback(false, false, 1024, true),
            Err(Errno::EIO)
        );
        assert_eq!(
            Kernel::check_unstaged_verified_rollback(
                true,
                false,
                LOCAL_VERSIONED_ROLLBACK_MAX + 1,
                true,
            ),
            Ok(())
        );
        assert_eq!(
            Kernel::check_unstaged_verified_rollback(false, true, 1024, true),
            Ok(())
        );
        assert_eq!(
            Kernel::check_unstaged_verified_rollback(
                false,
                false,
                LOCAL_VERSIONED_ROLLBACK_MAX + 1,
                false,
            ),
            Ok(())
        );
    }

    #[test]
    fn r6_h4_staged_create_hides_unverified_bytes_and_uses_noreplace() {
        now_or_never(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let mem = Rc::new(MemFs::new(
                FsId("tmpfs:test-r6-h4".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let root_handle = mem.root();
            let fs: Rc<dyn Filesystem> = mem;
            let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
            let vfs = Vfs::boot("test-r6-h4", backing, "tmpfs", factory)
                .await
                .unwrap();
            let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
            let cred = Cred::root();
            let lock = Rc::new(Mutex::new(()));
            let good_sha = image::hex(&Sha384::digest(b"verified-new"));
            // 1. Staged create writes to a private `0o600` sibling; final name stays ENOENT.
            let (fref, tmp_ent, staged) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &root_handle,
                "fresh.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o666,
                0o026,
            )
            .await
            .unwrap()
            .expect("staged create");
            assert_eq!(tmp_ent.metadata.mode & 0o777, 0o600);
            assert!(staged.target_node.is_none());
            assert_eq!(staged.target_mode, 0o640);
            fref.write_at_as(&cred, b"wrong-bytes", 0).await.unwrap();
            assert_eq!(
                fs.lookup(&cred, &root_handle, "fresh.txt").await.unwrap_err(),
                Errno::ENOENT,
                "unverified bytes must never appear at final path before close"
            );
            fref.close().await.unwrap();

            // 2. Digest mismatch fails closed with EIO without publishing `fresh.txt`.
            let err = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap_err();
            assert_eq!(err, Errno::EIO);
            assert_eq!(
                fs.lookup(&cred, &root_handle, "fresh.txt").await.unwrap_err(),
                Errno::ENOENT
            );
            Kernel::unlink_staged_sibling(
                &fs,
                &pin,
                &cred,
                &root_handle,
                &staged.tmp_name,
                staged.tmp_node,
            )
            .await
            .unwrap();

            // 3. Valid staged create rejects EEXIST if a concurrent creator materialized the target.
            let (fref2, _, staged2) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &root_handle,
                "raced.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o644,
                0o022,
            )
            .await
            .unwrap()
            .expect("staged2");
            fref2.write_at_as(&cred, b"verified-new", 0).await.unwrap();
            fref2.close().await.unwrap();
            let mut c_opts = vfs::OpenOptions::new();
            c_opts.write(true).create(true).create_new(true);
            let (winner, w_open) = fs
                .create(&cred, &root_handle, "raced.txt", 0o600, &c_opts)
                .await
                .unwrap();
            fs.release(&w_open).await.unwrap();
            let err2 = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged2,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap_err();
            assert_eq!(err2, Errno::EEXIST);
            assert_eq!(
                fs.lookup(&cred, &root_handle, "raced.txt").await.unwrap().handle.node,
                winner.handle.node
            );
            Kernel::unlink_staged_sibling(
                &fs,
                &pin,
                &cred,
                &root_handle,
                &staged2.tmp_name,
                staged2.tmp_node,
            )
            .await
            .unwrap();

            // 4. Valid staged create with missing target publishes atomically with `target_mode`.
            let (fref3, _, staged3) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &root_handle,
                "fresh.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o666,
                0o026,
            )
            .await
            .unwrap()
            .expect("staged3");
            fref3.write_at_as(&cred, b"verified-new", 0).await.unwrap();
            fref3.close().await.unwrap();
            let pub_meta = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &staged3,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap();
            assert_eq!(pub_meta.mode & 0o777, 0o640);
            let final_ent = fs.lookup(&cred, &root_handle, "fresh.txt").await.unwrap();
            assert_eq!(final_ent.handle.node, staged3.tmp_node);
            assert_eq!(
                fs.lookup(&cred, &root_handle, &staged3.tmp_name).await.unwrap_err(),
                Errno::ENOENT
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r7_h2_staged_create_preserves_default_acl_and_uses_random_suffix() {
        let digest = "a".repeat(96);
        // R6 M2: `O_RDONLY | O_CREAT` with size or digest bypasses cloud delegation.
        assert!(should_bypass_cloud_delegation(
            abi::O_RDONLY | abi::O_CREAT,
            Some(5),
            None
        ));
        assert!(should_bypass_cloud_delegation(
            abi::O_RDONLY | abi::O_CREAT,
            None,
            Some(&digest)
        ));
        assert!(!should_bypass_cloud_delegation(
            abi::O_RDONLY | abi::O_CREAT,
            None,
            None
        ));

        now_or_never(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let mem = Rc::new(MemFs::new(
                FsId("tmpfs:test-r7-h2".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let root_handle = mem.root();
            let fs: Rc<dyn Filesystem> = mem;
            let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
            let vfs = Vfs::boot("test-r7-h2", backing, "tmpfs", factory)
                .await
                .unwrap();
            let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
            let cred = Cred::root();
            let lock = Rc::new(Mutex::new(()));
            let good_sha = image::hex(&Sha384::digest(b"secret"));

            // 1. Minimal restrictive default ACL `0o600` (`other::---`): `0o666` create under
            //    umask `0o022` MUST publish as `0o600` (NOT broadened to `0o644`).
            let dir_min = fs.mkdir(&cred, &root_handle, "d_min", 0o755).await.unwrap();
            let min_acl = os_core::acl::Entries {
                user: 6,
                group: 0,
                other: 0,
                mask: None,
                users: Default::default(),
                groups: Default::default(),
            };
            fs.setxattr(
                &cred,
                &dir_min.handle,
                abi::ACL_DEFAULT,
                &serde_json::to_vec(&min_acl).unwrap(),
                abi::fs::XattrFlags::empty(),
            )
            .await
            .unwrap();
            let (f1, _, st1) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &dir_min.handle,
                "a.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o666,
                0o022,
            )
            .await
            .unwrap()
            .expect("st1");
            // Unpredictable 128-bit (32 hex char) random suffix.
            let suffix = st1.tmp_name.rsplit(".os-create.").next().unwrap();
            assert_eq!(suffix.len(), 32);
            assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
            f1.write_at_as(&cred, b"secret", 0).await.unwrap();
            f1.close().await.unwrap();
            let m1 = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &st1,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap();
            assert_eq!(m1.mode & 0o777, 0o600, "minimal default ACL must not broaden to 0o644");

            // 2. Extended default ACL with `mask::---` (`u::rw-,g::r--,u:2000:rw-,m::---,o::---`):
            //    `0o666` create MUST keep `mode == 0o600` and `mask == Some(0)`.
            let dir_ext0 = fs.mkdir(&cred, &root_handle, "d_ext0", 0o755).await.unwrap();
            let ext0 = os_core::acl::Entries {
                user: 6,
                group: 4,
                other: 0,
                mask: Some(0),
                users: [(2000, 6)].into_iter().collect(),
                groups: Default::default(),
            };
            fs.setxattr(
                &cred,
                &dir_ext0.handle,
                abi::ACL_DEFAULT,
                &serde_json::to_vec(&ext0).unwrap(),
                abi::fs::XattrFlags::empty(),
            )
            .await
            .unwrap();
            let (f2, _, st2) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &dir_ext0.handle,
                "b.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o666,
                0o022,
            )
            .await
            .unwrap()
            .expect("st2");
            f2.write_at_as(&cred, b"secret", 0).await.unwrap();
            f2.close().await.unwrap();
            let m2 = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &st2,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap();
            assert_eq!(m2.mode & 0o777, 0o600);
            let b_ent = fs.lookup(&cred, &dir_ext0.handle, "b.txt").await.unwrap();
            let b_acl: os_core::acl::Entries = serde_json::from_slice(
                &fs.getxattr(&cred, &b_ent.handle, abi::ACL_ACCESS)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(b_acl.mask, Some(0), "extended default ACL mask::--- must not be raised");
            assert_eq!(b_acl.other, 0);
            assert_eq!(b_acl.users.get(&2000), Some(&6));

            // 3. Extended default ACL with `mask::r--`: staged sibling stays `0o600` (`mask=0`)
            //    while writing and publishes at `0o640` (`mask=4`, NOT `6`!).
            let dir_ext4 = fs.mkdir(&cred, &root_handle, "d_ext4", 0o755).await.unwrap();
            let ext4 = os_core::acl::Entries {
                user: 6,
                group: 4,
                other: 0,
                mask: Some(4),
                users: [(2000, 6)].into_iter().collect(),
                groups: Default::default(),
            };
            fs.setxattr(
                &cred,
                &dir_ext4.handle,
                abi::ACL_DEFAULT,
                &serde_json::to_vec(&ext4).unwrap(),
                abi::fs::XattrFlags::empty(),
            )
            .await
            .unwrap();
            let (f3, tmp3, st3) = Kernel::try_open_staged_create(
                &vfs,
                &pin,
                &dir_ext4.handle,
                "c.txt",
                &cred,
                abi::O_WRONLY | abi::O_CREAT,
                0o666,
                0o000,
            )
            .await
            .unwrap()
            .expect("st3");
            assert_eq!(tmp3.metadata.mode & 0o777, 0o600);
            f3.write_at_as(&cred, b"secret", 0).await.unwrap();
            f3.close().await.unwrap();
            let m3 = Kernel::publish_staged_overwrite_inner(
                &fs,
                &pin,
                &cred,
                &st3,
                None,
                Some(&good_sha),
                None,
                true,
                Rc::clone(&lock),
                || false,
            )
            .await
            .unwrap();
            assert_eq!(m3.mode & 0o777, 0o640);
            let c_ent = fs.lookup(&cred, &dir_ext4.handle, "c.txt").await.unwrap();
            let c_acl: os_core::acl::Entries = serde_json::from_slice(
                &fs.getxattr(&cred, &c_ent.handle, abi::ACL_ACCESS)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(c_acl.mask, Some(4));
            assert_eq!(c_acl.other, 0);
            assert_eq!(c_acl.users.get(&2000), Some(&6));
        })
        .expect("future ready");
    }

    #[test]
    fn r4_stage1_tmpfs_dropped_after_standalone_switch_root() {
        let kernel = Kernel::new("boot-r4-tmpfs", "inst-r4-tmpfs").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let stage1_weak = kernel.vfs_rt.borrow().stage1_fs_weak.clone();
        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            for drop_path in [
                "/usr",
                "/tmp",
                "/mnt/local",
                "/mnt/public",
                "/mnt/shared",
                "/opt/private",
            ] {
                let _ = vfs.umount2(INIT, drop_path, umount_flags::MNT_DETACH).await;
            }
            let s1_usr = Rc::new(MemFs::new(
                FsId("mem:s1-usr".into()),
                2,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(s1_usr, vfs::FsType::TmpFs)),
                None,
                "initramfs-usr",
                "/usr",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await
            .unwrap();

            // Mount `/sysroot` with `.extra` + standard mountpoints, and stage verified `tmpfs:extra`
            // at BOTH Stage 1 `/.extra` and `/sysroot/.extra`.
            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:sysroot".into()),
                10,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in [
                ".extra", "proc", "sys", "dev", "run", "etc", "usr", "var", "tmp", "mnt", "home",
                "root",
            ] {
                let _ = sysroot_fs
                    .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                    .await;
            }
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            let extra_fs = Rc::new(MemFs::new(
                FsId("tmpfs:extra".into()),
                11,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let _ = extra_fs
                .mkdir(&root_cred, &extra_fs.root(), "confext", 0o755)
                .await;
            crate::linux_boot::mount_extra_ro_tmpfs(&vfs, Rc::clone(&extra_fs), "/.extra")
                .await
                .unwrap();
            crate::linux_boot::mount_extra_ro_tmpfs(&vfs, Rc::clone(&extra_fs), "/sysroot/.extra")
                .await
                .unwrap();

            // Simulate packaged `early_init` (`stage_extra_into_sysroot`) calling
            // `MS_BIND | MS_REC | MS_RDONLY /.extra -> /sysroot/.extra` before `switch_root`!
            kernel
                .sys_mount_core(
                    INIT,
                    Some("/.extra".to_string()),
                    "/sysroot/.extra".to_string(),
                    None,
                    mount_flags::MS_BIND
                        | mount_flags::MS_REC
                        | mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .unwrap();

            // Exact `switch_root` sequence via `sys_mount_core` + `sys_chroot_core`:
            let oldroot_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/",
                    abi::O_RDONLY | abi::O_DIRECTORY,
                    0,
                )
                .await
                .unwrap();
            vfs.umount2(INIT, "/usr", umount_flags::MNT_DETACH)
                .await
                .unwrap();
            for sub in ["/proc", "/sys", "/dev", "/run"] {
                let dst = format!("/sysroot{sub}");
                kernel
                    .sys_mount_core(
                        INIT,
                        Some(sub.to_string()),
                        dst,
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .unwrap();
            }
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();
            vfs.close(INIT, oldroot_fd).await.unwrap();
            vfs.exec_preserve(INIT).await.unwrap();

            assert_eq!(
                stage1_weak.strong_count(),
                0,
                "LIVE E2E #11: Stage 1 tmpfs must have 0 remaining strong refs after switch_root"
            );
            assert!(
                vfs.statat(INIT, StartAnchor::Root, "/.extra/confext", false)
                    .await
                    .is_ok(),
                "Stage 2 /.extra must stay mounted on verified tmpfs:extra"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r4_volatile_pivot_stage1_mounts_preserves_usr_init_and_os_release() {
        let kernel = Kernel::new("boot-r4-vol-pivot", "inst-r4-vol-pivot").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;

            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:r4-vol-sysroot".into()),
                20,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["proc", "sys", "dev", "run", "etc", "usr", "opt", "var"] {
                let _ = sysroot_fs
                    .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                    .await;
            }
            let etc_dir = sysroot_fs
                .lookup(&root_cred, &sysroot_fs.root(), "etc")
                .await
                .unwrap()
                .handle;
            let (etc_osr, etc_osr_open) = sysroot_fs
                .create(
                    &root_cred,
                    &etc_dir,
                    "os-release",
                    0o644,
                    &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
                )
                .await
                .unwrap();
            let _ = sysroot_fs
                .write_at(&etc_osr_open, b"ID=os\nVERSION_ID=4\n", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            let _ = sysroot_fs.release(&etc_osr_open).await;
            let _ = etc_osr;

            let usr_fs = Rc::new(MemFs::new(
                FsId("mem:r4-vol-usr".into()),
                21,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bin_h = usr_fs
                .mkdir(&root_cred, &usr_fs.root(), "bin", 0o755)
                .await
                .unwrap()
                .handle;
            let (_, init_open) = usr_fs
                .create(
                    &root_cred,
                    &bin_h,
                    "init",
                    0o755,
                    &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
                )
                .await
                .unwrap();
            let _ = usr_fs
                .write_at(&init_open, b"\0asm\x01\0\0\0init-ok", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            let _ = usr_fs.release(&init_open).await;
            let lib_h = usr_fs
                .mkdir(&root_cred, &usr_fs.root(), "lib", 0o755)
                .await
                .unwrap()
                .handle;
            let (_, usr_osr_open) = usr_fs
                .create(
                    &root_cred,
                    &lib_h,
                    "os-release",
                    0o644,
                    &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
                )
                .await
                .unwrap();
            let _ = usr_fs
                .write_at(
                    &usr_osr_open,
                    b"ID=os\nVERSION_ID=4\n",
                    vfs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            let _ = usr_fs.release(&usr_osr_open).await;

            let sr_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
                        vfs::FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Pre-mount volatile overlays on `/sysroot/etc` and `/sysroot/usr` exactly like
            // `cloud_session.rs:3269-3290, 3831-3862`.
            let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            let base_etc = vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
                root: etc_dir,
                label: "base:/etc".to_string(),
            };
            let base_usr = vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&usr_fs) as Rc<dyn Filesystem>,
                root: usr_fs.root(),
                label: "base:/usr".to_string(),
            };
            let etc_upper =
                crate::ext_bridge::make_ephemeral_volatile_upper("etc", Box::new(|| (1, 0)))
                    .await
                    .unwrap();
            let usr_upper =
                crate::ext_bridge::make_ephemeral_volatile_upper("usr", Box::new(|| (1, 0)))
                    .await
                    .unwrap();
            let (etc_backing, etc_flags, etc_locked) = crate::ext_bridge::build_hierarchy_overlay(
                "/etc",
                vec![base_etc.clone()],
                Some(etc_upper.clone()),
            )
            .unwrap();
            let (usr_backing, usr_flags, usr_locked) = crate::ext_bridge::build_hierarchy_overlay(
                "/usr",
                vec![base_usr.clone()],
                Some(usr_upper.clone()),
            )
            .unwrap();
            let etc_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&etc_backing),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    etc_flags,
                    etc_locked,
                    None,
                )
                .await
                .unwrap();
            let usr_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&usr_backing),
                    None,
                    "overlay",
                    "/sysroot/usr",
                    usr_flags,
                    usr_locked,
                    None,
                )
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.configure_boot(
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                    true,
                    Vec::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                );
                st.set_base_layer("/etc", base_etc);
                st.set_base_layer("/usr", base_usr);
                st.volatile_uppers.insert("/etc".to_string(), etc_upper);
                st.volatile_uppers.insert("/usr".to_string(), usr_upper);
                st.record_overlay_mount("/etc", etc_id, etc_backing);
                st.record_overlay_mount("/usr", usr_id, usr_backing);
            }

            // Run `pivot_stage1_mounts` with `auto_merge_stage2_extensions` inside `before_promotion`
            // (exact `systemd.volatile=yes` reboot path from LIVE E2E #1)!
            crate::boot_stage::pivot_stage1_mounts(
                &vfs,
                "/sysroot",
                Some(sr_id),
                Vec::new(),
                None,
                async {
                    let warnings = crate::ext_bridge::auto_merge_stage2_extensions(
                        &vfs,
                        &ext_state,
                        None,
                        10,
                    )
                    .await?;
                    assert!(
                        warnings.is_empty(),
                        "unexpected volatile Stage 2 auto-merge warnings: {warnings:?}"
                    );
                    Ok(())
                },
            )
            .await
            .unwrap();

            // Verify `/usr/bin/init` and `/usr/lib/os-release` remain mounted & readable in Stage 2!
            let init_fd = vfs
                .openat(INIT, StartAnchor::Root, "/usr/bin/init", abi::O_RDONLY, 0)
                .await
                .expect("LIVE E2E #1: /usr/bin/init must remain mounted after volatile switch_root");
            let mut buf = [0u8; 32];
            let n = vfs.pread(INIT, init_fd, &mut buf, 0).await.unwrap();
            vfs.close(INIT, init_fd).await.unwrap();
            assert_eq!(&buf[..n], b"\0asm\x01\0\0\0init-ok");

            let osr_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/usr/lib/os-release",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .expect(
                    "LIVE E2E #1: /usr/lib/os-release must remain mounted after volatile switch_root",
                );
            let mut osr_buf = [0u8; 64];
            let on = vfs.pread(INIT, osr_fd, &mut osr_buf, 0).await.unwrap();
            vfs.close(INIT, osr_fd).await.unwrap();
            assert_eq!(&osr_buf[..on], b"ID=os\nVERSION_ID=4\n");
        })
        .expect("future ready");
    }

    #[test]
    fn r4_h6_switch_root_pre_pivot_mandatory_fail_and_deferred_var_stage2() {
        // Case A: `/sysroot/var` IS mounted and mandatory `os.sysext=missing` fails ->
        // `sys_mount_core(..., MS_MOVE, "/")` fails BEFORE `switch_root_move`, leaving
        // `is_root_switched() == false` and `boot_stage == Stage1` so `switch_root` can retry!
        {
            let kernel = Kernel::new("boot-r4-h6-a", "inst-r4-h6-a").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            now_or_never(async {
                let sys_ns = vfs.system_namespace();
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let sysroot_fs = Rc::new(MemFs::new(
                    FsId("mem:h6-a-sysroot".into()),
                    30,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                for d in ["etc", "usr", "var"] {
                    let _ = sysroot_fs
                        .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                        .await;
                }
                vfs.mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                let var_fs = Rc::new(MemFs::new(
                    FsId("mem:h6-a-var".into()),
                    31,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                vfs.mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(var_fs, vfs::FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/sysroot/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                kernel
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow_mut()
                    .configure_boot(
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                        false,
                        vec!["missing-sysext".to_string()],
                        Vec::new(),
                        None,
                        Vec::new(),
                    );

                vfs.chdir(INIT, "/sysroot").await.unwrap();
                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some(".".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .expect_err("mandatory missing sysext must fail BEFORE pivot");
                assert_eq!(err, Errno::ENOENT);
                assert!(
                    !sys_ns.borrow().is_root_switched(),
                    "R3-H6: sys_ns must NOT pivot when pre-pivot mandatory merge fails"
                );
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage1,
                    "R3-H6: boot_stage must stay Stage1 on pre-pivot mandatory merge failure"
                );

                // Clear the unsatisfiable mandatory selector and retry `switch_root` -> succeeds!
                kernel
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow_mut()
                    .configure_boot(
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                        false,
                        Vec::new(),
                        Vec::new(),
                        None,
                        Vec::new(),
                    );
                kernel
                    .sys_mount_core(
                        INIT,
                        Some(".".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .expect("R3-H6: retry after pre-pivot failure must succeed");
                assert!(sys_ns.borrow().is_root_switched());
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage2
                );
            })
            .expect("future ready");
        }

        // Case B: `/sysroot/var` is NOT mounted yet and mandatory `os.sysext=missing` exists ->
        // `switch_root` must NOT publish `BootStage::Stage2` until `/var` mounts & merge succeeds!
        {
            let kernel = Kernel::new("boot-r4-h6-b", "inst-r4-h6-b").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            now_or_never(async {
                let sys_ns = vfs.system_namespace();
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let sysroot_fs = Rc::new(MemFs::new(
                    FsId("mem:h6-b-sysroot".into()),
                    32,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                for d in ["etc", "usr", "var"] {
                    let _ = sysroot_fs
                        .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                        .await;
                }
                vfs.mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                kernel
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow_mut()
                    .configure_boot(
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                        false,
                        vec!["missing-sysext".to_string()],
                        Vec::new(),
                        None,
                        Vec::new(),
                    );

                vfs.chdir(INIT, "/sysroot").await.unwrap();
                kernel
                    .sys_mount_core(
                        INIT,
                        Some(".".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .unwrap();
                kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
                vfs.chdir(INIT, "/").await.unwrap();
                assert!(sys_ns.borrow().is_root_switched());
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage1,
                    "R3-H6: must NOT publish BootStage::Stage2 while mandatory merges are pending on unmounted /var"
                );

                // Mounting `/var` now triggers Stage 2 auto-merge even while `boot_stage == Stage1`!
                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some("tmpfs".to_string()),
                        "/var".to_string(),
                        Some("tmpfs".to_string()),
                        0,
                        None,
                    )
                    .await
                    .expect_err("R3-H6: /var mount must fail closed on missing mandatory sysext");
                assert_eq!(err, Errno::ENOENT);
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage1
                );

                // Once satisfied (here clearing selector) and mounting `/var` again -> merges & publishes Stage2!
                kernel
                    .vfs_rt
                    .borrow()
                    .ext_state
                    .borrow_mut()
                    .configure_boot(
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                        false,
                        Vec::new(),
                        Vec::new(),
                        None,
                        Vec::new(),
                    );
                kernel
                    .sys_mount_core(
                        INIT,
                        Some("tmpfs".to_string()),
                        "/var".to_string(),
                        Some("tmpfs".to_string()),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage2,
                    "R3-H6: boot_stage must transition to Stage2 once deferred /var auto-merge succeeds"
                );
            })
            .expect("future ready");
        }
    }

    #[test]
    fn r4_h3_mount_cloud_enforces_locked_base_target_policy() {
        let kernel = Kernel::new("boot-r4-h3-cloud", "inst-r4-h3-cloud").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            // Enable signed-in Cloud session with `scope.cloud_fs == true`.
            kernel.state.borrow_mut().cloud_session = Some(crate::CloudSession {
                cloud_user: "alice".to_string(),
                cloud_uid: 1000,
                cloud_gid: 1000,
                cloud_groups: vec![1000],
                local_uid: 1000,
                login_generation: 1,
                scope: abi::auth_v2::RemoteScope {
                    cloud_fs: true,
                    ..Default::default()
                },
                page_token: "tok-1".to_string(),
                signed_in_at: 1,
                revoked: false,
            });
            for dir in ["/etc", "/usr", "/usr/lib", "/var", "/mnt/cloud"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }
            let fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/etc/os-release",
                    abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            let _ = vfs.write(INIT, fd, b"ID=os\n").await.unwrap();
            vfs.close(INIT, fd).await.unwrap();
            let _ = vfs
                .symlinkat(INIT, "/etc", StartAnchor::Root, "/mnt/etc-link")
                .await;

            // Mark namespace root_switched = true to exercise Stage 2 locked-base enforcement.
            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:h3-root".into()),
                40,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            for d in ["etc", "usr", "var", "mnt"] {
                let _ = sysroot_fs
                    .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                    .await;
            }
            let etc_h = sysroot_fs
                .lookup(&root_cred, &sysroot_fs.root(), "etc")
                .await
                .unwrap()
                .handle;
            let (_, osr_open) = sysroot_fs
                .create(
                    &root_cred,
                    &etc_h,
                    "os-release",
                    0o644,
                    &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
                )
                .await
                .unwrap();
            let _ = sysroot_fs.release(&osr_open).await;
            let mnt_h = sysroot_fs
                .lookup(&root_cred, &sysroot_fs.root(), "mnt")
                .await
                .unwrap()
                .handle;
            let _ = sysroot_fs
                .mkdir(&root_cred, &mnt_h, "cloud", 0o755)
                .await
                .unwrap();
            let _ = sysroot_fs
                .symlink(&root_cred, &mnt_h, "etc-link", "/etc")
                .await
                .unwrap();
            let sys_ns = vfs.system_namespace();
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();

            let opts = Some("sysroot=sr_test_1,generation=1".to_string());
            for forbidden in ["/etc", "/etc/os-release", "/usr", "/var/../etc", "/"] {
                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some("cloud".to_string()),
                        forbidden.to_string(),
                        Some("cloud".to_string()),
                        0,
                        opts.clone(),
                    )
                    .await
                    .expect_err(&format!(
                        "R3-H3: mount -t cloud onto {forbidden} must be rejected"
                    ));
                assert_eq!(err, Errno::EPERM, "forbidden target {forbidden}");
            }
            let sym_err = kernel
                .sys_mount_core(
                    INIT,
                    Some("cloud".to_string()),
                    "/mnt/etc-link".to_string(),
                    Some("cloud".to_string()),
                    0,
                    opts.clone(),
                )
                .await
                .expect_err("R3-H3: mount -t cloud onto symlink must be rejected");
            assert_eq!(sym_err, Errno::ELOOP);
            assert!(
                kernel.vfs_rt.borrow().extra_cloud_mounts.is_empty(),
                "R3-H3: forbidden targets must fail BEFORE creating extra_cloud_mounts drivers"
            );

            // Non-protected target `/mnt/cloud` MUST pass target policy check (reaching driver
            // allocation & mount_on_namespace instead of failing `EPERM`/`ELOOP`)!
            let ok_or_transport = kernel
                .sys_mount_core(
                    INIT,
                    Some("cloud".to_string()),
                    "/mnt/cloud".to_string(),
                    Some("cloud".to_string()),
                    0,
                    opts,
                )
                .await;
            assert!(
                !matches!(ok_or_transport, Err(Errno::EPERM | Errno::ELOOP)),
                "R3-H3: /mnt/cloud must pass locked-base target policy (got {ok_or_transport:?})"
            );
            assert!(
                kernel
                    .vfs_rt
                    .borrow()
                    .extra_cloud_mounts
                    .contains_key("sr_test_1@1"),
                "R3-H3: /mnt/cloud must reach cloud driver allocation past policy check"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r4_m17_and_h7_session_begin_serializes_same_id_and_syncs_active_homed_and_ext_mounts() {
        let kernel = Kernel::new("boot-r4-m17-h7", "inst-r4-m17-h7").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private", "/home", "/home/alice", "/etc"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }

            // 1. `R3-M17`: Concurrent `session_begin_core` calls for the SAME `session_id` (driven
            //    concurrently via `futures_util::future::join`) MUST serialize via per-session
            //    mutex, return the EXACT same `(ns_id, gen)` without clobbering `SessionVfs`, and
            //    clean up the idle `session_begin_locks` entry once both finish!
            let (res_a, res_b) = futures_util::future::join(
                kernel.session_begin_core("sid-race".to_string(), 1000, 1000, vec![1000]),
                kernel.session_begin_core("sid-race".to_string(), 1000, 1000, vec![1000]),
            )
            .await;
            let (ns_a, gen_a) = res_a.unwrap();
            let (ns_b, gen_b) = res_b.unwrap();
            assert_eq!(ns_a, ns_b, "R3-M17: concurrent session_begin must not clobber mnt_ns");
            assert_eq!(gen_a, gen_b);
            assert!(
                kernel.vfs_rt.borrow().session_begin_locks.is_empty(),
                "R3-M17: idle session_begin_locks entry must be cleaned up after completion"
            );

            // 2. `R3-H7`: Simulate an active homed mount & active `/etc` overlay recorded in
            //    `homed_state`/`ext_state` while `sess_ns` didn't inherit them (e.g. concurrent
            //    activation/merge across `session_begin_core` awaits) -> `sync_active_homed_and_ext_mounts_on`
            //    (invoked by `session_begin_core`) MUST reconcile BOTH into `sess_ns`!
            let homed_mem = Rc::new(MemFs::new(
                FsId("mem:r4-h7-home".into()),
                50,
                1000,
                1000,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let homed_backing = Rc::new(MountBacking::new(
                Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
                vfs::FsType::TmpFs,
            ));
            {
                let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
                let mut st = homed_state.borrow_mut();
                st.active_mounts.insert(
                    "alice".to_string(),
                    crate::homed_bridge::ActiveHomedMount {
                        mount_point: "/home/alice".to_string(),
                        mount_id: MountId(500),
                        source_label: "/dev/mapper/home-alice".to_string(),
                        mflags: MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        locked_flags: mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        backing: Rc::clone(&homed_backing),
                        mapper_name: None,
                        fs: crate::homed_bridge::ActiveHomedFs::Mem {
                            fs: Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
                        },
                    },
                );
                st.mount_gen += 1;
            }
            let etc_base = Rc::new(MemFs::new(
                FsId("mem:r4-h7-etc".into()),
                51,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (etc_ov_backing, _, _) = crate::ext_bridge::build_hierarchy_overlay(
                "/etc",
                vec![vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&etc_base) as Rc<dyn Filesystem>,
                    root: etc_base.root(),
                    label: "base:/etc".to_string(),
                }],
                None,
            )
            .unwrap();
            {
                let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                ext_state
                    .borrow_mut()
                    .record_overlay_mount("/etc", MountId(501), Rc::clone(&etc_ov_backing));
            }

            // Re-running `session_begin_core` for `sid-race` (or beginning a new session `sid-new`
            // whose cloned `sys_ns` doesn't have those mounts yet) MUST reconcile BOTH into `sess_ns`!
            let (ns_c, _) = kernel
                .session_begin_core("sid-new".to_string(), 1000, 1000, vec![1000])
                .await
                .unwrap();
            let sess_ns = Rc::clone(&kernel.vfs_rt.borrow().sessions["sid-new"].mnt_ns);
            assert_eq!(sess_ns.borrow().id().0, ns_c);
            assert!(
                sess_ns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &homed_backing)),
                "R3-H7: session_begin_core must reconcile active homed mounts into sess_ns"
            );
            assert!(
                sess_ns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &etc_ov_backing)),
                "R3-H7: session_begin_core must reconcile active ext overlays into sess_ns"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r5_e2e1_overlay_usr_exec_verifies_unmodified_lower_and_rejects_volatile_copyup() {
        let kernel = Kernel::new("boot-r5-e2e1", "inst-r5-e2e1").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/usr", 0o755).await;

            // Build a base `/usr` filesystem (representing immutable dev `ImageFs`) with two
            // executable wasm stubs: `/usr/bin/compositor` and `/usr/bin/init`.
            let base_usr_fs_id = FsId("image:usr-r5-e2e1".into());
            let base_usr = Rc::new(MemFs::new(
                base_usr_fs_id.clone(),
                60,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bin_dir = base_usr
                .mkdir(&root_cred, &base_usr.root(), "bin", 0o755)
                .await
                .unwrap();
            let wasm_stub = b"\0asm\x01\x00\x00\x00";
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let (comp_entry, comp_open) = base_usr
                .create(&root_cred, &bin_dir.handle, "compositor", 0o755, &wo)
                .await
                .unwrap();
            base_usr
                .write_at(&comp_open, wasm_stub, vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            base_usr.release(&comp_open).await.unwrap();
            let (init_entry, init_open) = base_usr
                .create(&root_cred, &bin_dir.handle, "init", 0o755, &wo)
                .await
                .unwrap();
            base_usr
                .write_at(&init_open, wasm_stub, vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            base_usr.release(&init_open).await.unwrap();

            // Register `usr_fs_id` + `usr_blob_paths` matching unsigned dev mode!
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.usr_fs_id = base_usr_fs_id;
                let mut blob_paths = HashMap::new();
                blob_paths.insert(
                    comp_entry.handle.node.ino,
                    "/usr/bin/compositor.wasm".to_string(),
                );
                blob_paths.insert(init_entry.handle.node.ino, "/usr/bin/init.wasm".to_string());
                rt.usr_blob_paths = Rc::new(blob_paths);
            }

            // Build a higher-priority `sysext` layer overriding ONLY `/usr/bin/exportd`, plus a
            // volatile upper layer (`systemd.volatile=yes`) mounted as `OverlayFs` at `/usr`!
            let sysext_usr = Rc::new(MemFs::new(
                FsId("sysext:usr-r5-e2e1".into()),
                61,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let ext_bin = sysext_usr
                .mkdir(&root_cred, &sysext_usr.root(), "bin", 0o755)
                .await
                .unwrap();
            let (_, ext_open) = sysext_usr
                .create(&root_cred, &ext_bin.handle, "exportd", 0o755, &wo)
                .await
                .unwrap();
            sysext_usr
                .write_at(&ext_open, wasm_stub, vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysext_usr.release(&ext_open).await.unwrap();
            // Even if `sysext` creates a file with the SAME inode number as `comp_entry`, its
            // `origin_fs != usr_fs_id`, so it must NEVER inherit `usr_blob_paths`!
            let vol_upper =
                crate::ext_bridge::make_ephemeral_volatile_upper("usr-e2e1", Box::new(|| (1, 0)))
                    .await
                    .unwrap();
            let (ov_backing, ov_flags, ov_locked) = crate::ext_bridge::build_hierarchy_overlay(
                "/usr",
                vec![
                    vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&sysext_usr) as Rc<dyn Filesystem>,
                        root: sysext_usr.root(),
                        label: "sysext:/usr".to_string(),
                    },
                    vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                        root: base_usr.root(),
                        label: "base:/usr".to_string(),
                    },
                ],
                Some(vol_upper),
            )
            .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                ov_backing,
                None,
                "overlay",
                "/usr",
                ov_flags,
                ov_locked,
                None,
            )
            .await
            .unwrap();

            // 1. Unmodified `/usr/bin/init` and `/usr/bin/compositor` through `OverlayFs` MUST
            //    resolve `asset = Some(...)` (and `local = null` -> `verified_service == Some(...)`)!
            let init_res = kernel.resolve_init_exec("/usr/bin/init").await.unwrap();
            assert_eq!(init_res["asset"], "/usr/bin/init.wasm");
            let comp_res = kernel
                .proc_resolve_exec_scoped_value(
                    INIT,
                    "/usr/bin/compositor".to_string(),
                    "[]".to_string(),
                    None,
                    false,
                    None,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(comp_res["asset"], "/usr/bin/compositor.wasm");
            assert!(comp_res["local"].is_null());

            // 2. Higher-layer `sysext` binary `/usr/bin/exportd` MUST NOT get `asset`!
            let ext_res = kernel
                .proc_resolve_exec_scoped_value(
                    INIT,
                    "/usr/bin/exportd".to_string(),
                    "[]".to_string(),
                    None,
                    false,
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(ext_res["asset"].is_null());
            assert!(ext_res["local"].is_object());

            // 3. Copy-up `/usr/bin/compositor` into the volatile upper by modifying it:
            //    `underlying_lower_origin` returns `None`, so it MUST NEVER get `asset = Some(...)`!
            let fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/usr/bin/compositor",
                    abi::O_WRONLY | abi::O_TRUNC,
                    0o755,
                )
                .await
                .unwrap();
            vfs.write(INIT, fd, b"\0asm\x01\x00\x00\x00\x00\x00")
                .await
                .unwrap();
            vfs.close(INIT, fd).await.unwrap();

            let mod_comp = kernel
                .proc_resolve_exec_scoped_value(
                    INIT,
                    "/usr/bin/compositor".to_string(),
                    "[]".to_string(),
                    None,
                    false,
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(
                mod_comp["asset"].is_null(),
                "LIVE E2E #1: volatile-modified /usr/bin/compositor must NOT get verified asset URL"
            );
            assert!(mod_comp["local"].is_object());
            let mod_init_via_comp = kernel
                .resolve_init_exec("/usr/bin/compositor")
                .await
                .unwrap();
            assert!(
                mod_init_via_comp.get("asset").is_none(),
                "LIVE E2E #1: resolve_init_exec must NOT return asset URL for volatile-modified binary"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r5_m12_cloud_mount_rejects_handle_level_locked_base_paths_on_non_canonical_target() {
        let kernel = Kernel::new("boot-r5-m12", "inst-r5-m12").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            kernel.state.borrow_mut().cloud_session = Some(crate::CloudSession {
                cloud_user: "alice".to_string(),
                cloud_uid: 1000,
                cloud_gid: 1000,
                cloud_groups: vec![1000],
                local_uid: 1000,
                login_generation: 1,
                scope: abi::auth_v2::RemoteScope {
                    cloud_fs: true,
                    ..Default::default()
                },
                page_token: "tok-m12".to_string(),
                signed_in_at: 1,
                revoked: false,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/mnt", 0o755).await;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/mnt/custom_etc", 0o755)
                .await;

            // Mount an `OverlayFs` carrying `/os-release` as a locked base path at a NON-canonical
            // target `/mnt/custom_etc` (not matched by canonical path-string checks!).
            let base_etc = Rc::new(MemFs::new(
                FsId("mem:m12-etc".into()),
                62,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let (_, f_open) = base_etc
                .create(&root_cred, &base_etc.root(), "os-release", 0o644, &wo)
                .await
                .unwrap();
            base_etc.release(&f_open).await.unwrap();
            let (ov_backing, ov_flags, ov_locked) = crate::ext_bridge::build_hierarchy_overlay(
                "/etc",
                vec![vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&base_etc) as Rc<dyn Filesystem>,
                    root: base_etc.root(),
                    label: "base:/etc".to_string(),
                }],
                None,
            )
            .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                ov_backing,
                None,
                "overlay",
                "/mnt/custom_etc",
                ov_flags,
                ov_locked,
                None,
            )
            .await
            .unwrap();

            let opts = Some("sysroot=sr_test_m12,generation=1".to_string());
            for forbidden in ["/mnt/custom_etc", "/mnt/custom_etc/os-release"] {
                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some("cloud".to_string()),
                        forbidden.to_string(),
                        Some("cloud".to_string()),
                        0,
                        opts.clone(),
                    )
                    .await
                    .expect_err(&format!(
                        "R4-M12: mount -t cloud onto non-canonical locked handle {forbidden} must fail EPERM"
                    ));
                assert_eq!(err, Errno::EPERM);
            }
            assert!(kernel.vfs_rt.borrow().extra_cloud_mounts.is_empty());
        })
        .expect("future ready");
    }

    #[test]
    fn r5_m13_session_begin_propagates_reconcile_error_and_cleans_up_session() {
        let kernel = Kernel::new("boot-r5-m13", "inst-r5-m13").unwrap();
        now_or_never(async {
            // Register an active homed mount targeting a nonexistent path `/home/missing_m13` so
            // `sync_active_homed_and_ext_mounts_on` fails with `ENOENT`!
            let homed_mem = Rc::new(MemFs::new(
                FsId("mem:r5-m13-home".into()),
                63,
                60_001,
                60_001,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let homed_backing = Rc::new(MountBacking::new(
                Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
                vfs::FsType::TmpFs,
            ));
            {
                let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
                let mut st = homed_state.borrow_mut();
                st.active_mounts.insert(
                    "missing_m13".to_string(),
                    crate::homed_bridge::ActiveHomedMount {
                        mount_point: "/home/missing_m13".to_string(),
                        mount_id: MountId(600),
                        source_label: "mem".to_string(),
                        mflags: MountFlags::default(),
                        locked_flags: 0,
                        backing: homed_backing,
                        mapper_name: None,
                        fs: crate::homed_bridge::ActiveHomedFs::Mem {
                            fs: homed_mem as Rc<dyn Filesystem>,
                        },
                    },
                );
                st.mount_gen += 1;
            }

            let err = kernel
                .session_begin_core("sid-m13-fail".to_string(), 1000, 1000, vec![1000])
                .await
                .expect_err("R4-M13: session_begin_core must propagate homed reconcile mount error");
            assert_eq!(err, Errno::ENOENT);
            assert!(
                !kernel.vfs_rt.borrow().sessions.contains_key("sid-m13-fail"),
                "R4-M13: failed new session must be torn down and not left partially reconciled"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r5_m15_failed_deferred_var_merge_undoes_var_mount_so_retry_does_not_stack() {
        let kernel = Kernel::new("boot-r5-m15", "inst-r5-m15").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;

            // Pivot onto a Stage 2 root with `/var` directory NOT yet mounted, and configure a
            // mandatory `os.sysext=missing-ext` selector so deferred `/var` merge fails!
            let sr_fs = Rc::new(MemFs::new(
                FsId("mem:r5-m15-root".into()),
                64,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            sr_fs
                .mkdir(&root_cred, &sr_fs.root(), "var", 0o755)
                .await
                .unwrap();
            let sr_backing = Rc::new(MountBacking::new(sr_fs, vfs::FsType::TmpFs));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                sr_backing,
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                ext_state.borrow_mut().configure_boot(
                    None,
                    false,
                    vec!["missing-mandatory-ext".to_string()],
                    Vec::new(),
                    None,
                    Vec::new(),
                );
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

            // Pivot `/` via `switch_root` sequence (`MS_MOVE` onto `/`, then `chroot("/sysroot")`,
            // pinned via `R4-H1`!). Because `/var` is not mounted yet, pivot succeeds while
            // `boot_stage` stays `Stage1`.
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            vfs.chroot(INIT, ".").await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();
            assert!(vfs.system_namespace().borrow().is_root_switched());
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );

            // Attempt deferred `mount -t tmpfs tmpfs /var`: mandatory `missing-mandatory-ext` fails!
            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("var-tmpfs".to_string()),
                    "/var".to_string(),
                    Some("tmpfs".to_string()),
                    0,
                    None,
                )
                .await
                .expect_err("R4-M15: mandatory Stage 2 extension failure must fail /var mount");
            assert_ne!(err, Errno::ENOSYS);

            // Verify `/var` was UNDONE (0 mounts attached at `/var`), so retrying NEVER stacks!
            let var_mounts_after_fail = vfs
                .system_namespace()
                .borrow()
                .mounts()
                .values()
                .filter(|m| {
                    m.parent
                        .as_ref()
                        .is_some_and(|p| p.mp_name.as_deref() == Some("var"))
                })
                .count();
            assert_eq!(
                var_mounts_after_fail, 0,
                "R4-M15: failed deferred /var merge must undo the newly mounted /var"
            );

            // Clear mandatory selector and retry `mount -t tmpfs tmpfs /var` -> mounts ONCE cleanly!
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .boot_sysext_selectors
                .clear();
            kernel
                .sys_mount_core(
                    INIT,
                    Some("var-tmpfs".to_string()),
                    "/var".to_string(),
                    Some("tmpfs".to_string()),
                    0,
                    None,
                )
                .await
                .unwrap();
            let var_mounts_after_retry = vfs
                .system_namespace()
                .borrow()
                .mounts()
                .values()
                .filter(|m| {
                    m.parent
                        .as_ref()
                        .is_some_and(|p| p.mp_name.as_deref() == Some("var"))
                })
                .count();
            assert_eq!(
                var_mounts_after_retry, 1,
                "R4-M15: retrying /var mount after rollback must leave exactly 1 /var mount"
            );
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage2
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r5_h1_move_onto_root_toctou_swapped_mount_rejected_eacces() {
        use std::future::Future;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        fn noop_waker() -> Waker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            unsafe fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let kernel = Kernel::new("boot-r5-h1-toctou", "inst-r5-h1-toctou").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        let op_lock = Rc::clone(&ext_state.borrow().op_lock);
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;

            // Mount candidate root A at `/sysroot` with `/sysroot/var` mounted so pre-pivot
            // Stage 2 merge acquires `op_lock`!
            let cand_a = Rc::new(MemFs::new(
                FsId("mem:r5-h1-cand-a".into()),
                65,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            cand_a
                .mkdir(&root_cred, &cand_a.root(), "var", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cand_a, vfs::FsType::TmpFs)),
                None,
                "cand-a",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let var_a = Rc::new(MemFs::new(
                FsId("mem:r5-h1-var-a".into()),
                66,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(var_a, vfs::FsType::TmpFs)),
                None,
                "var-a",
                "/sysroot/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

            // Hold `op_lock` so `sys_mount_core` suspends right after verifying `cand_a`!
            let hold_guard = op_lock.lock().await;
            let mut move_fut = Box::pin(kernel.sys_mount_core(
                INIT,
                Some("/sysroot".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            ));
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(
                matches!(move_fut.as_mut().poll(&mut cx), Poll::Pending),
                "sys_mount_core must suspend on op_lock after resolving cand_a"
            );

            // While suspended, swap `/sysroot` by overmounting a DIFFERENT root `cand_b`!
            let cand_b = Rc::new(MemFs::new(
                FsId("mem:r5-h1-cand-b".into()),
                67,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cand_b, vfs::FsType::TmpFs)),
                None,
                "cand-b",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            drop(hold_guard);

            // Resume `sys_mount_core`: `move_mount_root_expected(..., Some(cand_a_id))` MUST
            // reject the swapped root `cand_b` with `EACCES` without pivoting `/`!
            let err = move_fut
                .await
                .expect_err("R4-H1: swapped /sysroot mount during pre-pivot await must fail EACCES");
            assert_eq!(err, Errno::EACCES);
            assert!(
                !vfs.system_namespace().borrow().is_root_switched(),
                "R4-H1: / must NOT be pivoted after candidate mount swap"
            );
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r6_e2e2_boot_vfs_resets_boot_policy_and_double_lock_fails_without_borrow_panic() {
        let kernel = Kernel::new("boot-r6-e2e2", "inst-r6-e2e2").unwrap();
        let make_policy = |cmdline: &str| abi::boot::LockedBootPolicy {
            version: 1,
            qualified_id: "local:default.conf".to_string(),
            source: abi::boot::BlsEntrySource::default(),
            entry_id: "default.conf".to_string(),
            uki_sha384: "0".repeat(96),
            initrd_sha384: None,
            default_cmdline: Some(cmdline.to_string()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
            effective_cmdline: cmdline.to_string(),
            root_target: abi::boot::RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@root".to_string(),
                read_only: false,
            },
            volatile_mode: false,
            init_path: "/usr/bin/init".to_string(),
            locked_at_stage: "stage1".to_string(),
            attempt_id: None,
        };
        now_or_never(async {
            // Boot #1: lock `boot_policy`, set `active_boot_entry`, populate `ext_state`.
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.boot_policy
                    .lock(make_policy("root=cowfs:local"))
                    .expect("boot #1 lock must succeed");
                rt.active_boot_entry = Some(abi::boot::ActiveBootEntry {
                    entry_id: "default.conf".to_string(),
                    source: abi::boot::BlsEntrySource::default(),
                    qualified_id: "local:default.conf".to_string(),
                    title: "OS".to_string(),
                    version: "2.0.0-os".to_string(),
                    linux: "/boot/vmlinuz".to_string(),
                    initrd: Vec::new(),
                    cmdline: "root=cowfs:local".to_string(),
                    oneshot_used: false,
                    fallback_used: false,
                    kernel: None,
                });
                rt.ext_state.borrow_mut().stage2_confext_merged = true;
            }
            // Verify double-lock failure path (matching `cloud_session.rs:5138` & `9593`) drops
            // `RefMut<VfsRuntime>` BEFORE borrowing `self.vfs_rt` again (zero RefCell panic!).
            let double_lock_res = kernel
                .vfs_rt
                .borrow_mut()
                .boot_policy
                .lock(make_policy("root=cowfs:local"))
                .map(|_| ());
            if let Err(e) = double_lock_res {
                assert_eq!(e.errno, Errno::EPERM);
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.stage1_failure_errno = Some("EPERM".to_string());
                drop(rt);
                let _ = kernel.boot_status();
            } else {
                panic!("double lock on already-locked boot_policy must fail EPERM");
            }

            // Warm reboot #1 (`boot_vfs`): MUST reset `boot_policy`, `active_boot_entry`,
            // `ext_state`, and `homed_state` so boot #2's `boot_policy.lock` succeeds!
            kernel.boot_vfs(None).await.expect("reboot #1 boot_vfs");
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                assert!(!rt.boot_policy.is_locked());
                assert!(rt.active_boot_entry.is_none());
                assert!(!rt.ext_state.borrow().stage2_confext_merged);
                rt.boot_policy
                    .lock(make_policy("root=cowfs:local"))
                    .expect("boot #2 lock after boot_vfs must succeed");
            }

            // Warm reboot #2 (`boot_vfs` twice): MUST reset cleanly a second time!
            kernel.boot_vfs(None).await.expect("reboot #2 boot_vfs");
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                assert!(!rt.boot_policy.is_locked());
                assert!(rt.active_boot_entry.is_none());
                rt.boot_policy
                    .lock(make_policy("root=cowfs:local"))
                    .expect("boot #3 lock after second boot_vfs must succeed");
            }
        })
        .expect("future ready");
    }

    #[test]
    fn r6_e2e4_user_session_init_reauthorizes_after_session_end_and_rebind() {
        let kernel = Kernel::new("boot-r6-e2e4", "inst-r6-e2e4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }
            let owner_uid = 60_004u32;
            let owner_gid = 60_004u32;
            let (init_pid, non_init_pid) = {
                let mut state = kernel.state.borrow_mut();
                let _ = state.table.boot_init("boot", 100);
                let cred = crate::LocalCred::local_only(
                    os_core::permissions::Identity {
                        id: owner_uid,
                        group: owner_gid,
                        groups: [owner_gid].into_iter().collect(),
                    },
                    0o022,
                );
                let p1 = state
                    .table
                    .spawn(crate::SpawnSpec::new("/usr/bin/init", cred.clone(), "host"), 101)
                    .unwrap();
                let p2 = state
                    .table
                    .spawn(crate::SpawnSpec::new("/usr/bin/other", cred, "host"), 102)
                    .unwrap();
                (p1.pid, p2.pid)
            };

            let sid1 = "inst-r6-e2e4:s1".to_string();
            kernel
                .session_begin_core(sid1.clone(), owner_uid, owner_gid, vec![owner_gid])
                .await
                .unwrap();

            // Register `user-session@60004` (`init`) AND a non-`init` supervisor, both bound to `sid1`.
            let vfs_cred = Cred {
                identity: os_core::permissions::Identity {
                    id: owner_uid,
                    group: owner_gid,
                    groups: [owner_gid].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                init_pid,
                INIT,
                vfs_cred.clone(),
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            vfs.spawn_process(
                non_init_pid,
                INIT,
                vfs_cred.clone(),
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                let mut init_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred.clone());
                init_meta.supervisor = true;
                init_meta.unit_image = Some("init");
                rt.proc_meta.insert(init_pid, init_meta);

                let mut other_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred);
                other_meta.supervisor = true;
                other_meta.unit_image = Some("other");
                rt.proc_meta.insert(non_init_pid, other_meta);
            }

            // End `sid1` (simulating `owner_user -> root` switch): `init_pid`'s `login_session` is now stale!
            kernel.session_end_core(sid1).await;

            // While root (uid 0) owns `state.login_session`, `init_pid` MUST STILL be rejected!
            {
                let mut state = kernel.state.borrow_mut();
                state.login_session =
                    crate::LoginSession::new("inst-r6-e2e4:s-root".into(), 0, 99_999, 105);
            }
            assert_eq!(
                kernel.proc_authorize_service_grant_core(init_pid),
                Err(Errno::EPERM),
                "LIVE E2E #4: stale user-session init MUST NOT authorize while another UID owns seat"
            );

            // Switch back `root -> owner_user` (`sid2`, `uid == 60004`, `shutdown == None`):
            // `user-session@60004` (`init`) MUST be authorized so `proc_apply_service_grant` can
            // rebind it cleanly to `sid2`, while a non-`init` supervisor stays rejected!
            let sid2 = "inst-r6-e2e4:s2".to_string();
            {
                let mut state = kernel.state.borrow_mut();
                state.login_session =
                    crate::LoginSession::new(sid2.clone(), owner_uid, 99_999, 110);
            }
            assert_eq!(
                kernel.proc_authorize_service_grant_core(init_pid),
                Ok(()),
                "LIVE E2E #4: live user-session init must reauthorize once its UID owns active login_session"
            );
            assert_eq!(
                kernel.proc_authorize_service_grant_core(non_init_pid),
                Err(Errno::EPERM),
                "LIVE E2E #4: non-init supervisor with stale login_session must remain rejected"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r6_h1_rejected_move_onto_root_unwinds_stage2_flags_and_pins_retry() {
        use std::future::Future;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        fn noop_waker() -> Waker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            unsafe fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let kernel = Kernel::new("boot-r6-h1", "inst-r6-h1").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        let op_lock = Rc::clone(&ext_state.borrow().op_lock);
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;

            // Candidate A has `/etc` + `/var` mounted AND `host_os_release` + `base_layers["/etc"]`
            // so pre-pivot Stage 2 auto-merge succeeds and mounts a Stage 2 `/etc` overlay + sets
            // `stage2_confext_merged` & `stage2_sysext_merged`!
            let cand_a = Rc::new(MemFs::new(
                FsId("mem:r6-h1-cand-a".into()),
                70,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_a = cand_a
                .mkdir(&root_cred, &cand_a.root(), "etc", 0o755)
                .await
                .unwrap();
            cand_a
                .mkdir(&root_cred, &cand_a.root(), "var", 0o755)
                .await
                .unwrap();
            let cand_a_id = vfs
                .mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                        vfs::FsType::TmpFs,
                    )),
                    None,
                    "cand-a",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            let var_a = Rc::new(MemFs::new(
                FsId("mem:r6-h1-var-a".into()),
                71,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(var_a, vfs::FsType::TmpFs)),
                None,
                "var-a",
                "/sysroot/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.set_base_layer(
                    "/etc",
                    vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                        root: etc_a.handle,
                        label: "base:/etc".to_string(),
                    },
                );
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

            let hold_guard = op_lock.lock().await;
            let mut move_fut = Box::pin(kernel.sys_mount_core(
                INIT,
                Some("/sysroot".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            ));
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(move_fut.as_mut().poll(&mut cx), Poll::Pending));

            // Swap `/sysroot` to unverified candidate B (with `/var` mounted) while suspended!
            let cand_b = Rc::new(MemFs::new(
                FsId("mem:r6-h1-cand-b".into()),
                72,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            cand_b
                .mkdir(&root_cred, &cand_b.root(), "var", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cand_b, vfs::FsType::TmpFs)),
                None,
                "cand-b",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            drop(hold_guard);

            // Attempt #1 MUST reject swapped candidate B (`EACCES`) AND unwind Stage 2 completion
            // flags + candidate A's merged `/etc` overlay!
            let err = move_fut
                .await
                .expect_err("R5-H1: swapped /sysroot must fail EACCES");
            assert_eq!(err, Errno::EACCES);
            assert!(!vfs.system_namespace().borrow().is_root_switched());
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );
            {
                let st = ext_state.borrow();
                assert!(
                    !st.stage2_confext_merged && !st.stage2_sysext_merged,
                    "R5-H1: rejected MS_MOVE / MUST restore Stage 2 completion flags"
                );
                assert!(
                    st.overlay_mount_ids.is_empty() && st.overlay_backings.is_empty(),
                    "R5-H1: candidate A's newly merged overlays must be unwound"
                );
            }
            // Confirm candidate A has NO leftover overlay child attached under `cand_a_id`.
            let leftover_ov = vfs
                .system_namespace()
                .borrow()
                .mounts()
                .values()
                .any(|m| {
                    m.parent
                        .as_ref()
                        .is_some_and(|p| p.parent_pin.id() == cand_a_id)
                        && m.slot.backing.fstype == vfs::FsType::Overlay
                });
            assert!(!leftover_ov, "R5-H1: candidate A's overlay must be detached on rollback");

            // Attempt #2 (retry on candidate B with a mandatory unsatisfied selector + `/var` on B):
            // Because Stage 2 completion flags were unwound and `expected_root_move_id` is NEVER
            // skipped while in Stage1, retrying MUST NOT promote unverified candidate B!
            let var_b = Rc::new(MemFs::new(
                FsId("mem:r6-h1-var-b".into()),
                73,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(var_b, vfs::FsType::TmpFs)),
                None,
                "var-b",
                "/sysroot/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            ext_state.borrow_mut().boot_sysext_selectors = vec!["must-exist-sysext".to_string()];
            let retry_err = kernel
                .sys_mount_core(
                    INIT,
                    Some("/sysroot".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect_err("R5-H1: retry on candidate B must re-run mandatory Stage 2 check");
            assert_eq!(retry_err, Errno::ENOENT);
            assert!(!vfs.system_namespace().borrow().is_root_switched());
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r6_h3_var_rollback_skips_ms_move_and_preserves_foreign_child_mounts() {
        use std::future::Future;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        fn noop_waker() -> Waker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            unsafe fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        // Part A: `MS_MOVE` onto `/var` MUST NOT destructively unmount the moved pre-existing mount
        // when deferred Stage 2 extension discovery fails!
        {
            let kernel = Kernel::new("boot-r6-h3-move", "inst-r6-h3-move").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            now_or_never(async {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
                let stage2 = Rc::new(MemFs::new(
                    FsId("mem:r6-h3-stage2-a".into()),
                    74,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                stage2.mkdir(&root_cred, &stage2.root(), "var", 0o755).await.unwrap();
                stage2.mkdir(&root_cred, &stage2.root(), "mnt", 0o755).await.unwrap();
                let mnt_e = stage2.lookup(&root_cred, &stage2.root(), "mnt").await.unwrap();
                stage2.mkdir(&root_cred, &mnt_e.handle, "prevar", 0o755).await.unwrap();
                vfs.mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
                    None,
                    "stage2",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                {
                    let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                    let mut st = ext_rc.borrow_mut();
                    st.host_os_release =
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                    st.boot_sysext_selectors = vec!["missing-ext".to_string()];
                }
                kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
                vfs.chdir(INIT, "/sysroot").await.unwrap();
                kernel
                    .sys_mount_core(
                        INIT,
                        Some(".".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .unwrap();
                vfs.chroot(INIT, ".").await.unwrap();
                vfs.chdir(INIT, "/").await.unwrap();

                let prevar_fs = Rc::new(MemFs::new(
                    FsId("mem:r6-h3-prevar".into()),
                    75,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let prevar_id = vfs
                    .mount_on_namespace(
                        &vfs.system_namespace(),
                        &root_cred,
                        Rc::new(MountBacking::new(prevar_fs, vfs::FsType::TmpFs)),
                        None,
                        "prevar",
                        "/mnt/prevar",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();

                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some("/mnt/prevar".to_string()),
                        "/var".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .expect_err("mandatory missing sysext must fail deferred Stage 2 merge");
                assert_eq!(err, Errno::ENOENT);
                assert!(
                    vfs.system_namespace().borrow().contains_mount(prevar_id),
                    "R5-H3: MS_MOVE onto /var MUST NOT destructively unmount the pre-existing moved mount!"
                );
            })
            .expect("future ready");
        }

        // Part B: Ordinary new `/var` mount rollback MUST use `umount2_expected_owned` and NEVER
        // detach a foreign child mount created under `/var` during the async Stage 2 merge!
        {
            let kernel = Kernel::new("boot-r6-h3-child", "inst-r6-h3-child").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            let op_lock = Rc::clone(&ext_state.borrow().op_lock);
            now_or_never(async {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
                let stage2 = Rc::new(MemFs::new(
                    FsId("mem:r6-h3-stage2-b".into()),
                    76,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                stage2.mkdir(&root_cred, &stage2.root(), "var", 0o755).await.unwrap();
                vfs.mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
                    None,
                    "stage2",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                {
                    let mut st = ext_state.borrow_mut();
                    st.host_os_release =
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                    st.boot_sysext_selectors = vec!["missing-ext".to_string()];
                }
                kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
                vfs.chdir(INIT, "/sysroot").await.unwrap();
                kernel
                    .sys_mount_core(
                        INIT,
                        Some(".".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .unwrap();
                vfs.chroot(INIT, ".").await.unwrap();
                vfs.chdir(INIT, "/").await.unwrap();

                // Hold `op_lock` so `sys_mount_core` mounts `/var` then suspends right before
                // deferred Stage 2 extension discovery!
                let hold_guard = op_lock.lock().await;
                let mut var_mount_fut = Box::pin(kernel.sys_mount_core(
                    INIT,
                    Some("var-tmpfs".to_string()),
                    "/var".to_string(),
                    Some("tmpfs".to_string()),
                    0,
                    None,
                ));
                let waker = noop_waker();
                let mut cx = Context::from_waker(&waker);
                assert!(matches!(var_mount_fut.as_mut().poll(&mut cx), Poll::Pending));

                // While suspended, mount a FOREIGN child mount under `/var/foreign`!
                vfs.mkdirat(INIT, StartAnchor::Root, "/var/foreign", 0o755)
                    .await
                    .unwrap();
                let foreign_fs = Rc::new(MemFs::new(
                    FsId("mem:r6-h3-foreign".into()),
                    77,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let foreign_id = vfs
                    .mount_on_namespace(
                        &vfs.system_namespace(),
                        &root_cred,
                        Rc::new(MountBacking::new(foreign_fs, vfs::FsType::TmpFs)),
                        None,
                        "foreign",
                        "/var/foreign",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                drop(hold_guard);

                let err = var_mount_fut
                    .await
                    .expect_err("missing mandatory sysext must fail");
                assert_eq!(err, Errno::ENOENT);
                assert!(
                    vfs.system_namespace().borrow().contains_mount(foreign_id),
                    "R5-H3: owned /var rollback MUST NEVER detach a foreign child mount under /var!"
                );
            })
            .expect("future ready");
        }
    }

    #[test]
    fn r6_m17_failed_session_begin_restores_active_session_and_credentials() {
        let kernel = Kernel::new("boot-r6-m17", "inst-r6-m17").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }
            // Establish two valid sessions: `s0` and `s1` (with `s0` active).
            kernel
                .session_begin_core("s1".to_string(), 1000, 1000, vec![1000])
                .await
                .unwrap();
            kernel
                .session_begin_core("s0".to_string(), 1001, 1001, vec![1001])
                .await
                .unwrap();
            assert_eq!(
                kernel.vfs_rt.borrow().active_session_id.as_deref(),
                Some("s0")
            );

            // Inject a broken `active_mounts` target (`/nonexistent/home/alice`) so
            // `sync_active_homed_and_ext_mounts_on` fails `ENOENT` during `session_begin_core`!
            let dummy_home = Rc::new(MemFs::new(
                FsId("mem:r6-m17-home".into()),
                78,
                1000,
                1000,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let dummy_backing = Rc::new(MountBacking::new(
                Rc::clone(&dummy_home) as Rc<dyn Filesystem>,
                vfs::FsType::TmpFs,
            ));
            {
                let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
                let mut hst = homed_state.borrow_mut();
                hst.active_mounts.insert(
                    "broken".to_string(),
                    crate::homed_bridge::ActiveHomedMount {
                        mount_point: "/nonexistent/home/broken".to_string(),
                        mount_id: MountId(801),
                        source_label: "broken".to_string(),
                        mflags: MountFlags::default(),
                        locked_flags: 0,
                        backing: dummy_backing,
                        mapper_name: None,
                        fs: crate::homed_bridge::ActiveHomedFs::Mem {
                            fs: dummy_home as Rc<dyn Filesystem>,
                        },
                    },
                );
                hst.mount_gen += 1;
            }

            // 1. Failing resume of existing `s1` with mutated `gid`/`groups`: MUST restore
            //    `s1.gid == 1000`, `s1.groups == {1000}`, AND `active_session_id == Some("s0")`!
            let resume_err = kernel
                .session_begin_core("s1".to_string(), 1000, 2000, vec![2000, 3000])
                .await
                .expect_err("R5-M17: broken homed mount must fail session resume");
            assert_eq!(resume_err, Errno::ENOENT);
            {
                let rt = kernel.vfs_rt.borrow();
                assert_eq!(
                    rt.active_session_id.as_deref(),
                    Some("s0"),
                    "R5-M17: failed session resume must restore prior active_session_id"
                );
                let s1 = rt.sessions.get("s1").expect("s1 preserved");
                assert_eq!(s1.gid, 1000, "R5-M17: failed resume must restore prior gid");
                assert_eq!(
                    s1.groups,
                    [1000].into_iter().collect(),
                    "R5-M17: failed resume must restore prior groups"
                );
            }

            // 2. Failing creation of brand-new `s2`: MUST clean up `s2` AND restore predecessor
            //    `active_session_id == Some("s0")`!
            let new_err = kernel
                .session_begin_core("s2".to_string(), 1002, 1002, vec![1002])
                .await
                .expect_err("R5-M17: broken homed mount must fail new session creation");
            assert_eq!(new_err, Errno::ENOENT);
            {
                let rt = kernel.vfs_rt.borrow();
                assert!(
                    !rt.sessions.contains_key("s2"),
                    "R5-M17: failed new session must be removed"
                );
                assert_eq!(
                    rt.active_session_id.as_deref(),
                    Some("s0"),
                    "R5-M17: failed new session rollback must restore predecessor active_session_id"
                );
            }
        })
        .expect("future ready");
    }

    #[test]
    fn r7_h1_semantic_root_move_and_failed_preflight_fail_closed() {
        // Part A: `target == "/."` (non-literal root) MUST resolve semantically as `move_onto_root`
        // in Stage 1, pin the candidate root, run mandatory pre-pivot Stage 2 auto-merge, and fail
        // closed (without pivoting `/`) when a mandatory selector is missing!
        {
            let kernel = Kernel::new("boot-r7-h1-dot", "inst-r7-h1-dot").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            now_or_never(async {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
                let cand_fs = Rc::new(MemFs::new(
                    FsId("mem:r7-h1-cand".into()),
                    81,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                cand_fs
                    .mkdir(&root_cred, &cand_fs.root(), "var", 0o755)
                    .await
                    .unwrap();
                vfs.mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(cand_fs, vfs::FsType::TmpFs)),
                    None,
                    "cand",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                let var_fs = Rc::new(MemFs::new(
                    FsId("mem:r7-h1-var".into()),
                    82,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                vfs.mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(var_fs, vfs::FsType::TmpFs)),
                    None,
                    "var",
                    "/sysroot/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                {
                    let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                    let mut st = ext_rc.borrow_mut();
                    st.host_os_release =
                        Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                    st.boot_sysext_selectors = vec!["must-exist-r7-h1".to_string()];
                }
                kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

                let err = kernel
                    .sys_mount_core(
                        INIT,
                        Some("/sysroot".to_string()),
                        "/.".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .expect_err("R6-H1: MS_MOVE onto '/.' MUST trigger mandatory pre-pivot merge");
                assert_eq!(err, Errno::ENOENT);
                assert!(
                    !vfs.system_namespace().borrow().is_root_switched(),
                    "R6-H1: failed MS_MOVE onto '/.' MUST NOT promote candidate root"
                );
                assert_eq!(
                    kernel.vfs_rt.borrow().boot_stage,
                    crate::boot_stage::BootStage::Stage1
                );
            })
            .expect("future ready");
        }

        // Part B: Failed preflight lookup (`src` missing / not a mount root -> `expected_root_move_id`
        // is `None`) MUST STILL dispatch through `move_mount_root_expected(..., None)` and NEVER
        // promote `/` without a pinned candidate!
        {
            let kernel = Kernel::new("boot-r7-h1-none", "inst-r7-h1-none").unwrap();
            let vfs = kernel.vfs_rt.borrow().vfs.clone();
            now_or_never(async {
                kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
                // 1. Missing `src` on literal `"/"`: fails closed, root stays un-switched.
                let err_missing = kernel
                    .sys_mount_core(
                        INIT,
                        Some("/nonexistent-sysroot".to_string()),
                        "/".to_string(),
                        None,
                        mount_flags::MS_MOVE,
                        None,
                    )
                    .await
                    .expect_err("R6-H1: missing src must fail");
                assert_eq!(err_missing, Errno::ENOENT);
                assert!(!vfs.system_namespace().borrow().is_root_switched());

                // 2. Direct verification that `move_mount_root_expected(..., None)` rejects even a
                //    valid mounted `/sysroot` onto `"/"` or `"/."` with `EACCES`!
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
                let cand_fs = Rc::new(MemFs::new(
                    FsId("mem:r7-h1-cand2".into()),
                    83,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                vfs.mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(cand_fs, vfs::FsType::TmpFs)),
                    None,
                    "cand2",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
                let eacces = vfs
                    .move_mount_root_expected(INIT, "/sysroot", "/.", mount_flags::MS_MOVE, None)
                    .await
                    .expect_err("R6-H1: RootOnly(None) MUST fail closed EACCES on '/.'");
                assert_eq!(eacces, Errno::EACCES);
                assert!(!vfs.system_namespace().borrow().is_root_switched());
            })
            .expect("future ready");
        }
    }

    #[test]
    fn r7_h2_propagation_only_ms_private_on_var_never_unmounts_live_var() {
        let kernel = Kernel::new("boot-r7-h2", "inst-r7-h2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
            let stage2 = Rc::new(MemFs::new(
                FsId("mem:r7-h2-stage2".into()),
                84,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            stage2
                .mkdir(&root_cred, &stage2.root(), "var", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
                None,
                "stage2",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                let mut st = ext_rc.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.boot_sysext_selectors = vec!["missing-r7-h2-ext".to_string()];
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            vfs.chroot(INIT, ".").await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();

            // Pre-existing live `/var` mount (e.g. moved/mounted before deferred Stage 2 completed).
            let live_var_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h2-live-var".into()),
                85,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let live_var_id = vfs
                .mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(live_var_fs, vfs::FsType::TmpFs)),
                    None,
                    "live-var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Propagation-only `MS_PRIVATE` and `MS_PRIVATE | MS_REC` on `/var` MUST succeed,
            // MUST NOT trigger deferred Stage 2 merge, and MUST NEVER unmount `live_var_id`!
            for flags in [
                mount_flags::MS_PRIVATE,
                mount_flags::MS_PRIVATE | mount_flags::MS_REC,
            ] {
                kernel
                    .sys_mount_core(INIT, None, "/var".to_string(), None, flags, None)
                    .await
                    .expect("R6-H2: propagation-only MS_PRIVATE on /var must succeed");
                assert!(
                    vfs.system_namespace().borrow().contains_mount(live_var_id),
                    "R6-H2: propagation-only MS_PRIVATE MUST NEVER unmount live /var!"
                );
            }
        })
        .expect("future ready");
    }

    #[test]
    fn r7_h3_pending_session_ns_guard_swept_by_collect_extra_namespaces() {
        let kernel = Kernel::new("boot-r7-h3", "inst-r7-h3").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let (in_flight_ns, _) = vfs.clone_namespace(&sys_ns);
            let in_flight_id = in_flight_ns.borrow().id();
            // Before registration: unpublished clone is NOT in `collect_extra_namespaces`.
            assert!(
                !kernel
                    .collect_extra_namespaces(&vfs)
                    .iter()
                    .any(|ns| ns.borrow().id() == in_flight_id)
            );
            {
                let _guard = PendingSessionNsGuard::register(&kernel.vfs_rt, &in_flight_ns);
                assert!(
                    kernel
                        .collect_extra_namespaces(&vfs)
                        .iter()
                        .any(|ns| ns.borrow().id() == in_flight_id),
                    "R6-H3: collect_extra_namespaces MUST include unpublished in-flight session clones!"
                );
            }
            // After RAII guard drop (simulating error unwind): removed automatically!
            assert!(
                !kernel
                    .collect_extra_namespaces(&vfs)
                    .iter()
                    .any(|ns| ns.borrow().id() == in_flight_id),
                "R6-H3: dropping PendingSessionNsGuard must unregister the pending namespace"
            );
            assert!(kernel.vfs_rt.borrow().pending_session_nss.is_empty());
        })
        .expect("future ready");
    }

    #[test]
    fn r7_h9_boot_vfs_replaces_ext_and_homed_rc_handles_isolating_prior_boot() {
        let kernel = Kernel::new("boot-r7-h9", "inst-r7-h9").unwrap();
        now_or_never(async {
            let (old_ext_rc, old_homed_rc) = {
                let rt = kernel.vfs_rt.borrow();
                (Rc::clone(&rt.ext_state), Rc::clone(&rt.homed_state))
            };
            kernel.boot_vfs(None).await.expect("boot_vfs warm reboot");

            let (new_ext_rc, new_homed_rc) = {
                let rt = kernel.vfs_rt.borrow();
                (Rc::clone(&rt.ext_state), Rc::clone(&rt.homed_state))
            };
            assert!(
                !Rc::ptr_eq(&old_ext_rc, &new_ext_rc),
                "R6-H9: boot_vfs MUST allocate a fresh ext_state Rc"
            );
            assert!(
                !Rc::ptr_eq(&old_homed_rc, &new_homed_rc),
                "R6-H9: boot_vfs MUST allocate a fresh homed_state Rc"
            );

            // Simulate an orphaned prior-boot async ioctl mutating its old cloned `Rc`s:
            // post-`boot_vfs` live `rt.ext_state` and `rt.homed_state` MUST remain untouched!
            old_ext_rc.borrow_mut().stage2_confext_merged = true;
            old_ext_rc.borrow_mut().mount_gen = 999;
            old_homed_rc.borrow_mut().mount_gen = 777;
            assert!(
                !new_ext_rc.borrow().stage2_confext_merged,
                "R6-H9: mutating orphaned prior-boot ext_state Rc MUST NOT affect new boot!"
            );
            assert_eq!(new_ext_rc.borrow().mount_gen, 0);
            assert_eq!(new_homed_rc.borrow().mount_gen, 0);
        })
        .expect("future ready");
    }

    #[test]
    fn r7_m17_stale_user_init_rejects_non_session_grants_and_verifies_resolved_session() {
        let kernel = Kernel::new("boot-r7-m17", "inst-r7-m17").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
            }
            let owner_uid = 60_004u32;
            let owner_gid = 60_004u32;
            let sid1 = "inst-r7-m17:s1".to_string();
            kernel
                .session_begin_core(sid1.clone(), owner_uid, owner_gid, vec![owner_gid])
                .await
                .unwrap();

            let (init_pid, child_pid) = {
                let mut state = kernel.state.borrow_mut();
                let _ = state.table.boot_init("boot", 100);
                let cred = crate::LocalCred::local_only(
                    Identity {
                        id: owner_uid,
                        group: owner_gid,
                        groups: [owner_gid].into_iter().collect(),
                    },
                    0o022,
                );
                let init_p = state
                    .table
                    .spawn(crate::SpawnSpec::new("/usr/bin/init", cred.clone(), "tab"), 101)
                    .unwrap()
                    .pid;
                let child_p = state
                    .table
                    .spawn(crate::SpawnSpec::new("/usr/bin/app", cred, "tab"), 102)
                    .unwrap()
                    .pid;
                (init_p, child_p)
            };
            let vfs_cred = Cred {
                identity: Identity {
                    id: owner_uid,
                    group: owner_gid,
                    groups: [owner_gid].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                init_pid,
                INIT,
                vfs_cred.clone(),
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            vfs.spawn_process(
                child_pid,
                init_pid,
                vfs_cred.clone(),
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                let mut init_meta =
                    ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred.clone());
                init_meta.supervisor = true;
                init_meta.unit_image = Some("init");
                rt.proc_meta.insert(init_pid, init_meta);

                let child_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred);
                rt.proc_meta.insert(child_pid, child_meta);
            }

            // End `sid1` and give `owner_uid` a fresh active `state.login_session` (`sid2`):
            // `init_pid`'s `login_session` is now stale (`sid1`).
            kernel.session_end_core(sid1).await;
            let sid2 = "inst-r7-m17:s2".to_string();
            {
                let mut state = kernel.state.borrow_mut();
                state.login_session =
                    crate::LoginSession::new(sid2.clone(), owner_uid, 99_999, 110);
            }

            // 1. Non-`"session"` grants (`""` and `"isolated"`) MUST be rejected `EPERM`!
            for mns in ["", "isolated"] {
                let grant = ServiceGrantSpec {
                    mount_namespace: mns.to_string(),
                    ..ServiceGrantSpec::default()
                };
                let err = kernel
                    .proc_apply_service_grant_core(child_pid, init_pid, grant)
                    .await
                    .expect_err("R6-M17: stale user-session init MUST reject non-session grant");
                assert_eq!(
                    err.errno,
                    Errno::EPERM,
                    "R6-M17: mount_namespace='{mns}' must fail EPERM on stale init"
                );
            }

            // 2. `"session"` grant MUST rebind `init_pid` + `child_pid` to `sid2` and succeed!
            let sess_grant = ServiceGrantSpec {
                mount_namespace: "session".to_string(),
                ..ServiceGrantSpec::default()
            };
            kernel
                .proc_apply_service_grant_core(child_pid, init_pid, sess_grant)
                .await
                .expect("R6-M17: session grant must rebind stale user-session init to sid2");
            assert_eq!(
                kernel
                    .vfs_rt
                    .borrow()
                    .proc_meta
                    .get(&child_pid)
                    .and_then(|m| m.session_id.as_deref()),
                Some(sid2.as_str())
            );
        })
        .expect("future ready");
    }

    #[test]
    fn r8_cowfs_ioc_mkfs_dm_crypt_formats_guards_and_mounts_rw() {
        let kernel = Kernel::new("boot-r8-dm-mkfs", "inst-r8-dm-mkfs").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        now_or_never(async {
            let rcred = Cred::root();
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/img", 0o755).await;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/mnt", 0o755).await;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/mnt/p4var", 0o755)
                .await;

            // Create two 2 MiB LUKS2 backing files (writable `p4var` + read-only `p4ro`).
            let make_luks = |pass: &[u8]| {
                let mut raw = vec![0u8; 2 * 1024 * 1024];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    os_luks2::format_to_writer(
                        &mut cur,
                        pass,
                        &os_luks2::FormatOptions {
                            data_offset: Some(1024 * 1024),
                            hdr_size: Some(65_536),
                            kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                                hash: "sha512".into(),
                                iterations: 1_000,
                            },
                            ..os_luks2::FormatOptions::default()
                        },
                    )
                    .unwrap();
                }
                raw
            };
            for (path, mapper, pass, ro) in [
                ("/img/p4var.img", "p4var", b"p4var-pass".as_slice(), false),
                ("/img/p4ro.img", "p4ro", b"p4ro-pass".as_slice(), true),
            ] {
                let raw = make_luks(pass);
                let fd = vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        path,
                        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                        0o600,
                    )
                    .await
                    .unwrap();
                vfs.write(INIT, fd, &raw).await.unwrap();
                let backing_file = vfs.process_fds(INIT).unwrap().borrow().get(fd).unwrap();
                vfs.close(INIT, fd).await.unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(raw.as_slice()),
                    pass,
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.to_string(),
                        path.to_string(),
                        unlocked,
                        ro,
                    )
                    .await
                    .unwrap();
            }

            let empty_refs: [Option<u32>; 0] = [];

            // 1. `/dev/mapper/control` MUST be rejected with `ENOTBLK` for root.
            let ctl_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/control",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOTBLK);
            vfs.close(INIT, ctl_fd).await.unwrap();

            // 2. Non-root caller MUST fail with `EPERM`, and `O_PATH` fd MUST fail with `EBADF`.
            let unpriv_pid = 42u32;
            let unpriv_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                unpriv_pid,
                INIT,
                unpriv_cred,
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            // Open `/dev/mapper/p4var` as root first, then test `O_PATH` and non-root on `dm:control`.
            let path_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_PATH | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    path_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBADF);
            vfs.close(INIT, path_fd).await.unwrap();

            // Temporarily open `/dev/mapper/p4var` inside `unpriv_pid` via `0o644` chmod to verify
            // kernel ioctl itself enforces `uid == 0` -> `EPERM` even if node perms allow open.
            vfs.setattrat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/p4var",
                &SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                },
                true,
            )
            .await
            .unwrap();
            let unpriv_fd = vfs
                .openat(
                    unpriv_pid,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    unpriv_pid,
                    false,
                    unpriv_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EPERM);
            vfs.close(unpriv_pid, unpriv_fd).await.unwrap();
            vfs.setattrat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/p4var",
                &SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                },
                true,
            )
            .await
            .unwrap();

            // 3. Read-only dm-crypt mapping MUST fail with `EROFS`.
            let ro_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/p4ro",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ro_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EROFS);
            vfs.close(INIT, ro_fd).await.unwrap();

            // 4. Format `/dev/mapper/p4var` with `--role var` and `--label p4-var` using
            //    `O_RDONLY | O_NOFOLLOW` (exact flags `mkfs.cowfs` uses!).
            let dm_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "p4-var"}),
                    &empty_refs,
                )
                .await
                .expect("COWFS_IOC_MKFS on /dev/mapper/p4var must succeed");
            let info: abi::volume::CowfsInfoResp = serde_json::from_value(val).unwrap();
            assert_eq!(info.volume, "dm:p4var");
            assert_eq!(info.format_version, cowtree::COWFS_FORMAT_VERSION);
            assert_eq!(info.incarnation, 1);
            assert_eq!(info.epoch, 0);
            assert!(!info.read_only);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 5. Re-running without `--force` MUST fail with `EEXIST` and release mount guard.
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EEXIST);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 6. Mount formatted RW `BlockStore` CowFS, verify role/label xattrs + persistence +
            //    `EBUSY` guard while mounted RW and RO.
            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/p4var".into()),
                    "/mnt/p4var".into(),
                    Some("cowfs".into()),
                    0,
                    None,
                )
                .await
                .expect("mount RW /dev/mapper/p4var must succeed");
            let role_xattr = vfs
                .getxattrat(
                    INIT,
                    StartAnchor::Root,
                    "/mnt/p4var",
                    abi::volume::XATTR_COWFS_ROLE,
                    true,
                )
                .await
                .unwrap();
            assert_eq!(role_xattr, b"var");
            let label_xattr = vfs
                .getxattrat(
                    INIT,
                    StartAnchor::Root,
                    "/mnt/p4var",
                    "trusted.cowfs.label",
                    true,
                )
                .await
                .unwrap();
            assert_eq!(label_xattr, b"p4-var");

            let marker_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/mnt/p4var/marker",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            vfs.write(INIT, marker_fd, b"stage1-extra-var-unlocked\n")
                .await
                .unwrap();
            vfs.fsync(INIT, marker_fd).await.unwrap();
            vfs.close(INIT, marker_fd).await.unwrap();

            // Active RW mount -> `EBUSY` even with `--force`!
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true, "role": "var"}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBUSY);
            vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

            // Remount RO, verify persisted file, and verify RO mount STILL returns `EBUSY`!
            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/p4var".into()),
                    "/mnt/p4var".into(),
                    Some("cowfs".into()),
                    mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .expect("mount RO /dev/mapper/p4var must succeed");
            let rfd = vfs
                .openat(INIT, StartAnchor::Root, "/mnt/p4var/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut got = vec![0u8; 64];
            let n = vfs.read(INIT, rfd, &mut got).await.unwrap();
            vfs.close(INIT, rfd).await.unwrap();
            assert_eq!(&got[..n], b"stage1-extra-var-unlocked\n");

            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBUSY);
            vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

            // 7. Reformat with `--force` -> bumps incarnation to 2, wipes previous files,
            //    updates label/role, and supports explicit `volume` override.
            let val2 = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true, "role": "var", "label": "p4-var-v2"}),
                    &empty_refs,
                )
                .await
                .expect("--force reformat must succeed");
            let info2: abi::volume::CowfsInfoResp = serde_json::from_value(val2).unwrap();
            assert_eq!(info2.volume, "dm:p4var");
            assert_eq!(info2.incarnation, 2);
            vfs.close(INIT, dm_fd).await.unwrap();

            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/p4var".into()),
                    "/mnt/p4var".into(),
                    Some("cowfs".into()),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                vfs.statat(INIT, StartAnchor::Root, "/mnt/p4var/marker", true)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                vfs.getxattrat(
                    INIT,
                    StartAnchor::Root,
                    "/mnt/p4var",
                    "trusted.cowfs.label",
                    true,
                )
                .await
                .unwrap(),
                b"p4-var-v2"
            );
            assert_eq!(
                vfs.getxattrat(
                    INIT,
                    StartAnchor::Root,
                    "/mnt/p4var",
                    abi::volume::XATTR_COWFS_ROLE,
                    true,
                )
                .await
                .unwrap(),
                b"var"
            );
            vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

            dm_reg.remove_mapping(&rcred, "p4var").await.unwrap();
            dm_reg.remove_mapping(&rcred, "p4ro").await.unwrap();
        })
        .expect("future ready");
    }

    #[test]
    fn r5_negative_uid_gid_cache_hits_bounds_and_invalidation() {
        let kernel = Kernel::new("r5-neg-cache", "inst-r5-neg-cache").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            // Prepare `/tmp/r5-neg` containing unmapped owners, a mapped file, a symlink,
            // and a mounted child filesystem to verify `eval_getdents` fast-path + fallback.
            vfs.mkdirat(INIT, StartAnchor::Root, "/tmp/r5-neg", 0o755)
                .await
                .unwrap();
            for (name, uid, gid) in [
                ("a-unmapped", 4242u32, 4343u32),
                ("b-unmapped", 4244u32, 4345u32),
                ("c-root", 0u32, 0u32),
            ] {
                let p = format!("/tmp/r5-neg/{name}");
                let fd = vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        &p,
                        abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                        0o644,
                    )
                    .await
                    .unwrap();
                vfs.close(INIT, fd).await.unwrap();
                vfs.setattrat(
                    INIT,
                    StartAnchor::Root,
                    &p,
                    &SetAttr {
                        uid: Some(uid),
                        gid: Some(gid),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await
                .unwrap();
            }
            vfs.symlinkat(INIT, "a-unmapped", StartAnchor::Root, "/tmp/r5-neg/d-link")
                .await
                .unwrap();
            vfs.mkdirat(INIT, StartAnchor::Root, "/tmp/r5-neg/e-mnt", 0o755)
                .await
                .unwrap();
            let child_mem = Rc::new(MemFs::new(
                FsId("tmpfs:r5-child-mnt".into()),
                88,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let child_dev = child_mem.id().dev();
            let sys_ns = vfs.system_namespace();
            vfs.mount_on_namespace(
                &sys_ns,
                &Cred::root(),
                Rc::new(MountBacking::new(
                    child_mem as Rc<dyn Filesystem>,
                    vfs::FsType::TmpFs,
                )),
                None,
                "tmpfs",
                "/tmp/r5-neg/e-mnt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // 1. First `eval_getdents`: refreshes `/etc/{passwd,group}` ONCE for all unmapped IDs.
            let val = kernel
                .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 0, None)
                .await
                .unwrap();
            let entries: Vec<Dirent> = serde_json::from_value(val).unwrap();
            let by_name: HashMap<String, abi::Stat> = entries
                .iter()
                .filter_map(|d| d.stat.clone().map(|s| (d.name.clone(), s)))
                .collect();
            assert_eq!(by_name["a-unmapped"].user, "4242");
            assert_eq!(by_name["a-unmapped"].group, "4343");
            assert_eq!(by_name["b-unmapped"].user, "4244");
            assert_eq!(by_name["b-unmapped"].group, "4345");
            assert_eq!(by_name["c-root"].user, "root");
            assert_eq!(by_name["c-root"].group, "root");
            assert_eq!(by_name["d-link"].link.as_deref(), Some("a-unmapped"));
            assert_eq!(
                by_name["e-mnt"].dev, child_dev,
                "mountpoint entry in eval_getdents must cross into mounted child fs"
            );
            {
                let rt = kernel.vfs_rt.borrow();
                assert_eq!(rt.account_cache_refresh_count, 1);
                assert!(rt.negative_uid_names.contains(&4242));
                assert!(rt.negative_gid_names.contains(&4343));
                assert!(rt.negative_uid_names.contains(&4244));
                assert!(rt.negative_gid_names.contains(&4345));
            }

            // 2. Paginated `eval_getdents` (`cookie=0, count=2` fast path + `cookie=2, count=2`)
            //    and repeated `fill_stat_names` must hit the negative cache with ZERO extra parses.
            let p0: Vec<Dirent> = serde_json::from_value(
                kernel
                    .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 0, Some(2))
                    .await
                    .unwrap(),
            )
            .unwrap();
            let p1: Vec<Dirent> = serde_json::from_value(
                kernel
                    .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 2, Some(2))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(p0.len(), 2);
            assert_eq!(p1.len(), 2);
            assert_eq!(p0[0].name, entries[0].name);
            assert_eq!(p0[1].name, entries[1].name);
            assert_eq!(p1[0].name, entries[2].name);
            assert_eq!(p1[1].name, entries[3].name);

            for _ in 0..20 {
                let mut st = abi::Stat {
                    uid: 4242,
                    gid: 4343,
                    ..abi::Stat::default()
                };
                kernel.fill_stat_names(&vfs, INIT, &mut st).await;
                assert_eq!(st.user, "4242");
                assert_eq!(st.group, "4343");
            }
            assert_eq!(
                kernel.vfs_rt.borrow().account_cache_refresh_count,
                1,
                "negative cache hits must not re-parse /etc/passwd + /etc/group"
            );

            // 3. Boundedness: querying > MAX_NEGATIVE_ACCOUNT_CACHE distinct unmapped IDs
            //    keeps both negative caches strictly bounded without triggering re-parses.
            for offset in 0..(MAX_NEGATIVE_ACCOUNT_CACHE + 64) as u32 {
                let mut st = abi::Stat {
                    uid: 20_000 + offset,
                    gid: 30_000 + offset,
                    ..abi::Stat::default()
                };
                kernel.fill_stat_names(&vfs, INIT, &mut st).await;
                assert_eq!(st.user, (20_000 + offset).to_string());
                assert_eq!(st.group, (30_000 + offset).to_string());
            }
            {
                let rt = kernel.vfs_rt.borrow();
                assert_eq!(rt.negative_uid_names.len(), MAX_NEGATIVE_ACCOUNT_CACHE);
                assert_eq!(rt.negative_gid_names.len(), MAX_NEGATIVE_ACCOUNT_CACHE);
                assert_eq!(rt.account_cache_refresh_count, 1);
            }

            // 4. Invalidation when `/etc/passwd` and `/etc/group` are updated on disk.
            let mut st_reseed = abi::Stat {
                uid: 4242,
                gid: 4343,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st_reseed).await;
            assert!(kernel.vfs_rt.borrow().negative_uid_names.contains(&4242));
            assert!(kernel.vfs_rt.borrow().negative_gid_names.contains(&4343));

            let pw_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/etc/passwd",
                    abi::O_WRONLY | abi::O_APPEND,
                    0,
                )
                .await
                .unwrap();
            vfs.write(INIT, pw_fd, b"r5user:x:4242:4343:R5:/home/r5user:/bin/sh\n")
                .await
                .unwrap();
            vfs.close(INIT, pw_fd).await.unwrap();
            let gr_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/etc/group",
                    abi::O_WRONLY | abi::O_APPEND,
                    0,
                )
                .await
                .unwrap();
            vfs.write(INIT, gr_fd, b"r5group:x:4343:\n").await.unwrap();
            vfs.close(INIT, gr_fd).await.unwrap();

            let mut st_after_etc = abi::Stat {
                uid: 4242,
                gid: 4343,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st_after_etc).await;
            assert_eq!(st_after_etc.user, "r5user");
            assert_eq!(st_after_etc.group, "r5group");
            {
                let rt = kernel.vfs_rt.borrow();
                assert_eq!(rt.account_cache_refresh_count, 2);
                assert!(!rt.negative_uid_names.contains(&4242));
                assert!(!rt.negative_gid_names.contains(&4343));
            }

            // 5. Invalidation when `homed` dynamic userdb activates a previously unmapped UID/GID.
            let mut st_homed = abi::Stat {
                uid: 60_123,
                gid: 60_123,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st_homed).await;
            assert_eq!(st_homed.user, "60123");
            assert_eq!(st_homed.group, "60123");
            assert!(kernel.vfs_rt.borrow().negative_uid_names.contains(&60_123));
            assert_eq!(kernel.vfs_rt.borrow().account_cache_refresh_count, 2);

            let priv_rec = abi::homed::HomedPrivileged {
                hashed_password: vec![kernel::accounts::hash_password("pw", [0x11u8; 16])],
            };
            let priv_sha =
                image::digest(&abi::homed::encode_homed_privileged(&priv_rec).unwrap());
            let signed = abi::homed::SignedHomedRecord {
                record: abi::homed::HomedRecord {
                    format: abi::homed::HOMED_RECORD_FORMAT.to_string(),
                    version: abi::homed::HOMED_RECORD_VERSION,
                    user_name: "r5homed".to_string(),
                    uid: 60_123,
                    gid: 60_123,
                    real_name: "R5 Homed".to_string(),
                    home_directory: "/home/r5homed".to_string(),
                    shell: "/bin/sh".to_string(),
                    member_of: vec![],
                    environment: vec![],
                    quota_bytes: None,
                    storage: abi::homed::HomedStorage::Luks2 {
                        image_path: "/home/r5homed.home".to_string(),
                        luks_uuid: "22222222-3333-4444-5555-666666666666".to_string(),
                        luks_cipher: abi::homed::HOMED_LUKS_CIPHER.to_string(),
                        luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                    },
                    pqc_pubkey_b64: None,
                    privileged_hash_sha384: priv_sha,
                    revision: 1,
                    last_change_usec: 1_735_000_000_000_000,
                },
                signature: abi::homed::HomedSignature {
                    alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.to_string(),
                    signer_key_id: "b".repeat(96),
                    sig_b64: image::b64url_encode(&[0u8; 4627]),
                },
                privileged: Some(priv_rec),
            };
            {
                let static_pw =
                    kernel::accounts::parse_passwd(kernel::accounts::DEFAULT_PASSWD).unwrap();
                let static_gr =
                    kernel::accounts::parse_group(kernel::accounts::DEFAULT_GROUP).unwrap();
                let rt = kernel.vfs_rt.borrow();
                let mut hst = rt.homed_state.borrow_mut();
                hst.registry
                    .register_active(signed, &static_pw, &static_gr, "/home/r5homed")
                    .unwrap();
                hst.mount_gen = hst.mount_gen.wrapping_add(1);
            }

            let mut st_after_homed = abi::Stat {
                uid: 60_123,
                gid: 60_123,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st_after_homed).await;
            assert_eq!(st_after_homed.user, "r5homed");
            assert_eq!(st_after_homed.group, "r5homed");
            {
                let rt = kernel.vfs_rt.borrow();
                assert_eq!(rt.account_cache_refresh_count, 3);
                assert!(!rt.negative_uid_names.contains(&60_123));
                assert!(!rt.negative_gid_names.contains(&60_123));
            }
        })
        .expect("future ready");
    }

    #[test]
    fn r5_usr_blob_paths_rc_shared_and_sysmon_wiring() {
        let kernel = Kernel::new("r5-rc-blobs", "inst-r5-rc-blobs").unwrap();
        let first = Rc::clone(&kernel.vfs_rt.borrow().usr_blob_paths);
        let second = Rc::clone(&kernel.vfs_rt.borrow().usr_blob_paths);
        assert!(
            Rc::ptr_eq(&first, &second),
            "usr_blob_paths clones must share one Rc without deep-cloning the HashMap"
        );
        assert_eq!(
            crate::canonical_verified_service_path("/usr/bin/sysmon"),
            Some(("/usr/bin/sysmon", "sysmon"))
        );
        assert_eq!(
            crate::builtin_app_id_for_verified_service("sysmon"),
            Some("sysmon")
        );
    }

    #[test]
    fn browser_cgroup_bridge_enqueues_freeze_io_and_kill_revocation_effects() {
        let kernel = Kernel::new("cg-bridge-eff", "inst-cg-bridge-eff").unwrap();
        let state = Rc::clone(&kernel.state);
        let bridge = BrowserCgroupBridge::new(Rc::clone(&state));
        let root_cred = Cred::root();

        bridge
            .create_cgroup(&root_cred, "/user/br-eff")
            .expect("create cgroup");
        let child_pid = {
            let mut st = state.borrow_mut();
            let mut cred = kernel::proc_table::LocalCred::local_only(Identity::root(), 0o022);
            cred.remote = Some(kernel::proc_table::RemoteCredRef {
                token: "tok-browser-cg-kill".to_string(),
                uid: 0,
                gid: 0,
                groups: vec![0],
                instance_id: "inst-cg-bridge-eff".to_string(),
                lineage: "lin-1".to_string(),
                cloud_access: true,
                scope: abi::auth_v2::RemoteScope::default(),
            });
            let mut spec =
                kernel::proc_table::SpawnSpec::new("/usr/bin/work", cred, "browser-host");
            spec.cgroup = Some("/user/br-eff".to_string());
            st.table.spawn(spec, crate::now_secs()).unwrap().pid
        };

        bridge
            .set_control(&root_cred, "/user/br-eff", "cgroup.freeze", "1")
            .unwrap();
        bridge
            .set_control(
                &root_cred,
                "/user/br-eff",
                "io.max",
                "254:0 rbps=4096 wbps=2048 riops=10 wiops=5",
            )
            .unwrap();
        bridge
            .set_control(&root_cred, "/user/br-eff", "cgroup.kill", "1")
            .unwrap();

        let pending = std::mem::take(&mut state.borrow_mut().pending_cgroup_effects);
        assert!(
            pending
                .freeze_transitions
                .iter()
                .any(|f| f.pid == child_pid && f.frozen),
            "BrowserCgroupBridge MUST queue freeze transition instead of dropping it"
        );
        assert!(
            pending
                .io_policy_changes
                .iter()
                .any(|i| i.path == "/user/br-eff" && i.rbps == Some(4096) && i.wiops == Some(5)),
            "BrowserCgroupBridge MUST queue io_policy_changes instead of dropping them"
        );
        assert!(
            pending
                .signals
                .iter()
                .any(|s| s.pid == child_pid && s.signal == abi::SIGKILL && s.killed),
            "BrowserCgroupBridge MUST queue SIGKILL from cgroup.kill instead of dropping it"
        );
        assert!(
            pending
                .revoked_tokens
                .contains(&"tok-browser-cg-kill".to_string()),
            "BrowserCgroupBridge MUST queue revoked remote token from cgroup.kill"
        );
    }
}
