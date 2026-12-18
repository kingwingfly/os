//! The client kernel (`#54` L3a, `docs/architecture/contract.md` §2.1, §2.3, §2.4, §2.7, §2.10):
//! the browser's instance-local kernel in Rust→wasm inside a dedicated Worker.
//!
//! Each OS instance owns its own:
//! - PID namespace, process table, process groups, sessions, signals, waitpid/reaping, subreapers,
//!   and local cgroup v2 policies (`kernel::proc_table::LocalProcessTable`, zero network RPCs)
//! - Local `/proc` rendering (`os_vfs::ProcFs` wired via `ProcBridge` hooks, zero network RPCs)
//! - Local `/run`, `/tmp` (`01777`), `/dev` (local-only devices at boot; remote devices require
//!   explicit credentialed attachment)
//! - Local `Init` reaper and `Login` session scope coordinators
//!
//! Remote cloud services (`CloudFs`, remote `/dev/{archive,media,snd}`, containers, relay)
//! attach lazily on first remote use through `ServiceAuth v2` (`POST /api/service-auth`), fencing
//! `(instance_id, host_proof)` and immediately revoking remote credentials on exit, `SIGKILL`,
//! privilege drop, or login-scope end.
pub mod boot_ctl;
pub mod boot_stage;
mod cloud_session;
mod cloudfs;
mod cowfs_bridge;
pub use cowfs_bridge::{AMUTABLE_LEGACY_ETC_CODE, stamp_amutable_root_layout};
pub mod export_bridge;
pub mod ext_bridge;
pub mod gui_bridge;
mod helper;
pub mod homed_bridge;
mod hostfs;
pub mod kubelet_bridge;
pub mod linux_boot;
mod local_accounts;
pub mod mountd_bridge;
mod mounts;
pub mod netd_bridge;
mod oci_bridge;
mod public_srv;
mod release_v2;
mod remote_volume_bridge;
pub mod sandbox;
mod share_bridge;
pub mod tpm_ctl;
pub mod tun_bridge;
pub mod unix_sock_bridge;
pub mod uring_bridge;
mod vfs_engine;
pub mod ws_bridge;

#[allow(unused_imports)]
use os_net_policy::{RemoteScopeExt, NetScopeExt};
use abi::auth_v2::{
    self, AttachInstance, DeriveServiceCred, DetachInstance, MintServiceCred, RemoteIoQuota,
    RemoteScope, RenewInstance, RevokeTokens,
};
use abi::contract::{Boundary, Hello, InstanceIdentity};
use abi::{
    Call, Errno, Error, Exec, InitAction, InitOwner, LocalExecutable, LoginAction, PROC_POLL_MAX,
    Placement, ProcState, SIGCONT, SIGHUP, SIGKILL, SIGTERM, SharingMode, Target,
};
use futures_util::lock::Mutex;
use kernel::cgroup_accounting::CgroupEffectBatch;
use kernel::init::Init;
use kernel::local_cgroups::normalize_cgroup_path;
use kernel::login::Session as LoginSession;
use kernel::proc_table::{
    LocalCred, LocalProcessTable, ReexecSpec, RemoteCredRef, SpawnSpec, WaitOutcome, WaitOwner,
};
use kernel::registry::in_subtree;
use kernel::startup::{Profile as StartupProfile, Startup};
use os_core::permissions::Identity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// The client kernel's `HostAdapter` protocol version (`abi::contract::HOST_ADAPTER_VERSION`).
pub const VERSION: &str = "2";
/// Linux's init PID.
pub(crate) const INIT: u32 = 1;

#[derive(Clone, Default)]
pub(crate) struct OciTrustConfig {
    pub(crate) trust: Option<image::Trust>,
    pub(crate) allow_unsigned_dev: bool,
}

thread_local! {
    static BOOT_OCI_TRUST: RefCell<Option<image::Trust>> = const { RefCell::new(None) };
    static INSTANCE_OCI_TRUST: RefCell<HashMap<String, OciTrustConfig>> =
        RefCell::new(HashMap::new());
}

pub(crate) fn current_boot_trust() -> Option<image::Trust> {
    BOOT_OCI_TRUST.with(|slot| slot.borrow().clone())
}

pub(crate) fn set_boot_trust_slot(trust: Option<image::Trust>) {
    BOOT_OCI_TRUST.with(|slot| *slot.borrow_mut() = trust);
}

pub(crate) fn oci_trust_for_instance(instance_id: &str) -> OciTrustConfig {
    let instance_cfg = INSTANCE_OCI_TRUST.with(|map| map.borrow().get(instance_id).cloned());
    match instance_cfg {
        Some(mut cfg) => {
            if cfg.trust.is_none() {
                cfg.trust = current_boot_trust();
            }
            cfg
        }
        None => OciTrustConfig {
            trust: current_boot_trust(),
            allow_unsigned_dev: false,
        },
    }
}

#[cfg(test)]
pub(crate) fn set_instance_oci_trust(
    instance_id: &str,
    trust: Option<image::Trust>,
    allow_unsigned_dev: bool,
) {
    INSTANCE_OCI_TRUST.with(|map| {
        map.borrow_mut().insert(
            instance_id.to_string(),
            OciTrustConfig {
                trust,
                allow_unsigned_dev,
            },
        );
    });
}

/// Install a one-time `wasm32` panic hook that logs the full panic location and message to
/// `console.error` via `js_sys` before WebAssembly traps with `unreachable`.
#[cfg(target_arch = "wasm32")]
fn install_wasm_panic_hook() {
    use std::sync::Once;
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let msg = format!("[client-kernel panic] {info}");
            if let Ok(console) = js_sys::Reflect::get(&js_sys::global(), &"console".into())
                && let Ok(err_fn) = js_sys::Reflect::get(&console, &"error".into())
                && let Some(func) = err_fn.dyn_ref::<js_sys::Function>()
            {
                let _ = func.call1(&console, &JsValue::from_str(&msg));
            }
        }));
    });
}

#[cfg(not(target_arch = "wasm32"))]
fn install_wasm_panic_hook() {}

/// Log a non-fatal kernel warning (e.g. deferred VFS release flush error, `R4-L6`) cleanly to
/// `console.warn` on `wasm32` (never silently discarding errors with `let _ = ...`).
pub(crate) fn log_kernel_warn(msg: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(console) = js_sys::Reflect::get(&js_sys::global(), &"console".into())
            && let Ok(warn_fn) = js_sys::Reflect::get(&console, &"warn".into())
            && let Some(func) = warn_fn.dyn_ref::<js_sys::Function>()
        {
            let _ = func.call1(&console, &JsValue::from_str(&format!("[client-kernel warn] {msg}")));
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = msg;
    }
}

/// Set the worker-wide production Trust v3 anchor used by OCI snapshot pulls and lazy OCI mounts.
#[wasm_bindgen]
pub fn set_boot_trust(trust_json: &str) -> Result<(), JsValue> {
    install_wasm_panic_hook();
    let trust = image::Trust::parse(trust_json.as_bytes()).map_err(|e| {
        fail(Error::because(
            Errno::EINVAL,
            format!("invalid trust anchor: {e}"),
        ))
    })?;
    set_boot_trust_slot(Some(trust));
    Ok(())
}

/// Monotonic wall clock in whole milliseconds (works on both `wasm32` and native host tests).
pub(crate) fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms > 0.0 {
            ms.floor() as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(1_700_000_000_000)
    }
}

/// Monotonic wall clock in whole seconds (works on both `wasm32` and native host tests).
pub(crate) fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms > 0.0 {
            (ms / 1000.0).floor() as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000)
    }
}

/// Fill the entire buffer from the platform CSPRNG or report an I/O failure.
pub(crate) fn fill_csprng_bytes(buf: &mut [u8]) -> Result<(), Errno> {
    #[cfg(target_arch = "wasm32")]
    {
        let crypto =
            js_sys::Reflect::get(&js_sys::global(), &"crypto".into()).map_err(|_| Errno::EIO)?;
        let fill = js_sys::Reflect::get(&crypto, &"getRandomValues".into())
            .and_then(|v| v.dyn_into::<js_sys::Function>())
            .map_err(|_| Errno::EIO)?;
        for chunk in buf.chunks_mut(65_536) {
            let arr = js_sys::Uint8Array::new_with_length(chunk.len() as u32);
            fill.call1(&crypto, &arr).map_err(|_| Errno::EIO)?;
            arr.copy_to(chunk);
        }
        Ok(())
    }
    #[cfg(all(not(target_arch = "wasm32"), not(test), unix))]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(buf))
            .map_err(|_| Errno::EIO)
    }
    #[cfg(all(not(target_arch = "wasm32"), test))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        for chunk in buf.chunks_mut(8) {
            let bytes = NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
    #[cfg(all(not(target_arch = "wasm32"), not(test), not(unix)))]
    {
        let _ = buf;
        Err(Errno::EIO)
    }
}

pub(crate) fn random_hex(bytes_len: usize) -> Result<String, Errno> {
    let mut buf = vec![0; bytes_len];
    fill_csprng_bytes(&mut buf)?;
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// The VFS ticket interfaces are infallible. Obtain the secret when opening the
/// transport, where an entropy failure can still be returned to the caller.
pub(crate) struct LockTickets {
    secret: [u8; 32],
    sequence: std::cell::Cell<u64>,
}

impl LockTickets {
    pub(crate) fn new() -> Result<Self, Errno> {
        let mut secret = [0; 32];
        fill_csprng_bytes(&mut secret)?;
        Ok(Self {
            secret,
            sequence: Default::default(),
        })
    }

    pub(crate) fn next(&self) -> String {
        let seq = self.sequence.get();
        self.sequence
            .set(seq.checked_add(1).expect("lock ticket sequence exhausted"));
        let mut input = [0; 40];
        input[..32].copy_from_slice(&self.secret);
        input[32..].copy_from_slice(&seq.to_be_bytes());
        image::digest(&input)
    }
}

fn sha256_hex(input: &str) -> String {
    image::digest(input.as_bytes())
}

/// Notify the page of a `ServiceAuth` / `HostAdapter` protocol version mismatch without
/// auto-reloading (`docs/architecture/contract.md` §2.10).
pub(crate) fn emit_protocol_mismatch(boundary: &str, detail: &str) {
    if let Ok((global, cb)) = cloudfs::installed("onProtocolMismatch") {
        let payload = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&payload, &"boundary".into(), &JsValue::from_str(boundary));
        let _ = js_sys::Reflect::set(
            &payload,
            &"errno".into(),
            &JsValue::from_str("EPROTONOSUPPORT"),
        );
        let _ = js_sys::Reflect::set(&payload, &"detail".into(), &JsValue::from_str(detail));
        let _ = cb.call1(&global, &payload);
    }
}

/// Transport for `POST /api/service-auth` installed as `self.serviceAuthPost(bodyJson)`.
pub(crate) async fn service_auth_request(
    req: &auth_v2::Request,
) -> std::result::Result<auth_v2::Response, Error> {
    let Ok((global, post)) = cloudfs::installed("serviceAuthPost") else {
        return Err(Error::because(
            Errno::ENOTCONN,
            "service auth transport is not installed",
        ));
    };
    let body = serde_json::to_string(req)
        .map_err(|error| Error::because(Errno::EIO, error.to_string()))?;
    let answer = post
        .call1(&global, &JsValue::from_str(&body))
        .map_err(|_| Error::because(Errno::EIO, "serviceAuthPost invocation failed"))?;
    let promise = answer
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| Error::because(Errno::EIO, "serviceAuthPost did not return a Promise"))?;
    let raw = JsFuture::from(promise)
        .await
        .map_err(|_| Error::because(Errno::ENOTCONN, "service auth request failed"))?;
    let raw_text = raw
        .as_string()
        .ok_or_else(|| Error::because(Errno::EIO, "serviceAuthPost reply is not text"))?;
    let reply: Value = serde_json::from_str(&raw_text)
        .map_err(|error| Error::because(Errno::EIO, error.to_string()))?;
    let status = reply["status"].as_u64().unwrap_or(0);
    let text = reply["text"].as_str().unwrap_or("");
    if status != 200 {
        let parsed_err = serde_json::from_str::<Value>(text).ok();
        let detail = parsed_err
            .as_ref()
            .and_then(|v| v["detail"].as_str().or_else(|| v["error"].as_str()))
            .unwrap_or(if text.is_empty() {
                "service auth failed"
            } else {
                text
            })
            .to_string();
        let errno = parsed_err
            .as_ref()
            .and_then(|v| v["errno"].as_str())
            .and_then(|code| serde_json::from_value::<Errno>(Value::String(code.into())).ok())
            .unwrap_or(match status {
                400 => Errno::EINVAL,
                401 | 403 => Errno::EACCES,
                409 => Errno::ESTALE,
                426 | 505 => Errno::EPROTONOSUPPORT,
                429 => Errno::EAGAIN,
                _ => Errno::EIO,
            });
        if errno == Errno::EPROTONOSUPPORT {
            emit_protocol_mismatch("service-auth", &detail);
        }
        return Err(Error::because(errno, detail));
    }
    serde_json::from_str::<auth_v2::Response>(text)
        .map_err(|error| Error::because(Errno::EIO, error.to_string()))
}

/// Ensure this instance is attached to `ServiceAuth v2` (lazy on first remote use).
pub(crate) async fn ensure_remote_attached_state(
    state: &Rc<RefCell<State>>,
) -> std::result::Result<(String, String), Error> {
    let (gen_before, lock) = {
        let s = state.borrow();
        (s.cloud_session_gen, s.attachment_lock.clone())
    };
    let _guard = lock.lock().await;
    if state.borrow().cloud_session_gen != gen_before {
        return Err(Errno::ESTALE.into());
    }
    let (already, instance_id, host_proof) = {
        let s = state.borrow();
        (
            s.remote_attached,
            s.instance_id.clone(),
            s.host_proof.clone(),
        )
    };
    if already {
        return Ok((instance_id, host_proof));
    }
    let req = auth_v2::Request::AttachInstance(AttachInstance {
        instance: InstanceIdentity {
            instance: instance_id.clone(),
            host: "browser".into(),
        },
        host_proof: host_proof.clone(),
    });
    match service_auth_request(&req).await? {
        auth_v2::Response::Attached(res) => {
            let mut s = state.borrow_mut();
            if s.cloud_session_gen != gen_before {
                return Err(Errno::ESTALE.into());
            }
            s.remote_attached = true;
            s.host_epoch = res.host_epoch;
            Ok((instance_id, host_proof))
        }
        _ => Err(Error::because(Errno::EIO, "unexpected attach reply")),
    }
}

/// Decide whether a lazily minted `ServiceAuth v2` credential with `issued_uid` may bind to a
/// local process running as `proc_uid`.
///
/// A local uninitialized guest (`uid == GUEST`, `65534`) may only bind to a per-session guest uid
/// (`is_guest_id(issued_uid)`) while `!signed_in && !account_changed` — NEVER to `root` (`0`) or
/// any named account. All other processes require an exact `issued_uid == proc_uid` match.
#[cfg(test)]
pub(crate) fn lazy_mint_uid_permitted(
    proc_uid: u32,
    issued_uid: u32,
    signed_in: bool,
    account_changed: bool,
) -> bool {
    if issued_uid == proc_uid {
        return true;
    }
    proc_uid == os_core::permissions::GUEST
        && os_core::permissions::is_guest_id(issued_uid)
        && !signed_in
        && !account_changed
}

/// Lazily mint and bind a `ServiceAuth v2` remote credential for an already-running local process
/// `pid` on its first `/mnt/cloud` or remote device access.
/// - Signed out of Cloud -> `Err(ENOTCONN)` with ZERO network RPCs.
/// - Process with `cloud_access == false` or after privilege drop -> `Err(EACCES)` with ZERO RPCs.
/// - Strict local vs remote separation (Contract v2 §2.4): ALWAYS sends `sudo: false` and caps
///   scope to the signed-in `CloudSession.scope`; local `uid 0` / `sudo` NEVER synthesizes remote
///   root, and local `proc.cred.identity` is NEVER overwritten by remote UIDs.
#[derive(Clone, Copy)]
pub(crate) enum ServiceMintKind {
    CloudFs,
    CloudControl,
    Volumes,
    Registry { write: bool },
    NetEgress,
    Overlay,
}

pub(crate) async fn lazy_mint_remote_cred(
    state: &Rc<RefCell<State>>,
    pid: u32,
) -> std::result::Result<RemoteCredRef, Error> {
    mint_for_service(state, pid, ServiceMintKind::CloudFs).await
}

pub(crate) async fn mint_for_registry(
    state: &Rc<RefCell<State>>,
    pid: u32,
    write: bool,
) -> std::result::Result<RemoteCredRef, Error> {
    mint_for_service(state, pid, ServiceMintKind::Registry { write }).await
}

/// Reject malformed `RemoteScope` carrying inactive `volume_ids` while `volumes == false`
/// (`#134` R7-H15) so raw containment/pin checks can never disagree with normalized intersection.
pub(crate) fn validate_remote_scope_well_formed(
    scope: &RemoteScope,
) -> std::result::Result<(), Error> {
    if !scope.volumes && !scope.volume_ids.is_empty() {
        return Err(Error::because(
            Errno::EINVAL,
            "remote scope cannot specify volume_ids when volumes is false",
        ));
    }
    Ok(())
}

/// Returns `true` when `scope` carries at least one control-plane, storage, registry, or cluster
/// capability eligible for `ServiceMintKind::CloudControl` (disallowing pure `net`/`overlay`
/// transport tokens from being reused as `CloudControl`, `#134` R7-H14).
pub(crate) fn is_cloud_control_eligible(scope: &RemoteScope) -> bool {
    scope.cloud_fs
        || scope.volumes
        || scope.registry_pull
        || scope.registry_push
        || scope.containers
        || scope.relay
        || !scope.devices.is_empty()
        || scope.has_cluster()
}

pub(crate) fn issued_scope_fits(
    session: &RemoteScope,
    cap: Option<&RemoteScope>,
    issued: &RemoteScope,
) -> bool {
    if validate_remote_scope_well_formed(issued).is_err() {
        return false;
    }
    let allowed = match cap {
        Some(cap) => {
            if validate_remote_scope_well_formed(cap).is_err() {
                return false;
            }
            let eff = kernel::proc_table::intersect_remote_scope(session, cap);
            if !intersection_preserves_volume_pin(session, cap, &eff) {
                return false;
            }
            eff
        }
        None => session.clone(),
    };
    let narrowed = allowed.attenuate(issued);
    narrowed == *issued && intersection_preserves_volume_pin(&allowed, issued, &narrowed)
}

/// Symmetric positive `volume_ids` pin-preservation guard for browser/client-kernel scope
/// intersections (`#134` R6-H12 / R7-H14 / R8-H3). Rejects clearing either operand's non-empty
/// positive `volume_ids` pin while control-plane or registry capabilities remain (browser
/// `MintServiceCred` tokens carry no parent-derived `volume_pin_restricted` bit).
pub(crate) fn intersection_preserves_volume_pin(
    a: &RemoteScope,
    b: &RemoteScope,
    effective: &RemoteScope,
) -> bool {
    a.preserves_volume_pin_for_control(b, effective)
        && b.preserves_volume_pin_for_control(a, effective)
        && !drops_positive_volume_pin_with_control_caps(a, effective)
        && !drops_positive_volume_pin_with_control_caps(b, effective)
}

/// Returns `true` when attenuating `parent` into `child` erases a non-empty positive `volume_ids`
/// pin while retaining control-plane capabilities (`cloud_fs`, `registry_pull`, `registry_push`,
/// `containers`, `relay`, `devices`, or cluster scope), which would otherwise bypass Worker
/// `has_narrow_resource_pin()` (`#134` R6-H12 / R7-H14 / R7-H15).
pub(crate) fn drops_positive_volume_pin_with_control_caps(
    parent: &RemoteScope,
    child: &RemoteScope,
) -> bool {
    !parent.volume_ids.is_empty()
        && !(child.volumes && !child.volume_ids.is_empty())
        && (child.cloud_fs
            || child.registry_pull
            || child.registry_push
            || child.containers
            || child.relay
            || !child.devices.is_empty()
            || child.has_cluster())
}

/// Gate the `!cloud_access` `NetEgress`/`Overlay` mint exception strictly on an explicit
/// affirmative `LocalCred.allowed_remote_scope` (NEVER on `explicit_proc_scope_ceilings` alone),
/// still bounded by `effective_cap` (`#134` R6-H13).
pub(crate) fn explicit_no_cloud_service_grant(
    kind: ServiceMintKind,
    table_cap: Option<&RemoteScope>,
    effective_cap: Option<&RemoteScope>,
) -> bool {
    let Some(affirmative) = table_cap else {
        return false;
    };
    match kind {
        ServiceMintKind::NetEgress => {
            affirmative.has_net() && effective_cap.is_some_and(|cap| cap.has_net())
        }
        ServiceMintKind::Overlay => {
            affirmative.has_overlay() && effective_cap.is_some_and(|cap| cap.has_overlay())
        }
        _ => false,
    }
}

/// Validate an explicit remote bearer scope against the process's effective scope ceiling
/// BEFORE installing it into `LocalProcessTable` or publishing to VFS (`#134` R6-H14 / R6-H12 /
/// R7-H14 / R7-H15). Rejects malformed inactive `volume_ids` first, then validates the normalized
/// intersection so `narrow_explicit_proc_scope_ceiling` can never drop a positive `volume_ids` pin.
pub(crate) fn validate_explicit_remote_against_ceiling(
    cap: Option<&RemoteScope>,
    rem_scope: &RemoteScope,
) -> std::result::Result<(), Error> {
    validate_remote_scope_well_formed(rem_scope)?;
    if let Some(cap) = cap {
        let normalized = kernel::proc_table::intersect_remote_scope(cap, rem_scope);
        if !cap.contains(rem_scope)
            || !cap.contains(&normalized)
            || !intersection_preserves_volume_pin(cap, rem_scope, &normalized)
        {
            return Err(Error::because(
                Errno::EACCES,
                "remote credential scope exceeds process scope ceiling",
            ));
        }
    }
    Ok(())
}

/// Apply an explicit `stage["remote"]` scope object (or `remote: false` denial) to a parented
/// `execs_of` child credential (`#134` R7-H14 / R7-H16 / R7-H17).
pub(crate) fn resolve_parented_exec_cred(
    parent_cred: LocalCred,
    parent_eff_cap: Option<&RemoteScope>,
    cloud_session: Option<&CloudSession>,
    cloud_allowed: bool,
    disable_remote: bool,
    explicit_scope_obj: Option<&RemoteScope>,
) -> std::result::Result<(LocalCred, Option<RemoteScope>), Error> {
    let parent_had_cloud = parent_cred.cloud_access;
    let parent_had_table_cap = parent_cred.allowed_remote_scope.is_some();
    let mut c = parent_cred;
    c.cloud_access &= cloud_allowed;
    if disable_remote {
        // R7-H17 (#134): Always install an explicit deny-all `allowed_remote_scope` (preserving
        // any inherited `ro_volume_ids` write denials) even when parent had `None`, so a later
        // `set_proc_cred` (`cloud_access: false`) cannot cache a `NetEgress`/`Overlay` bearer.
        c.cloud_access = false;
        c.remote = None;
        let deny_all = match parent_eff_cap {
            Some(cap) => kernel::proc_table::intersect_remote_scope(cap, &RemoteScope::default()),
            None => RemoteScope::default(),
        };
        c.allowed_remote_scope = Some(deny_all);
        return Ok((c, None));
    }
    if let Some(req_scope) = explicit_scope_obj {
        validate_remote_scope_well_formed(req_scope)?;
        let active_cs = cloud_session.filter(|cs| !cs.revoked);
        if let Some(cap) = parent_eff_cap {
            let narrowed = kernel::proc_table::intersect_remote_scope(cap, req_scope);
            if !intersection_preserves_volume_pin(cap, req_scope, &narrowed) {
                return Err(Error::because(
                    Errno::EACCES,
                    "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
        }
        if let Some(cs) = active_cs {
            let session_base = match parent_eff_cap {
                Some(cap) => {
                    let base = kernel::proc_table::intersect_remote_scope(&cs.scope, cap);
                    if !intersection_preserves_volume_pin(&cs.scope, cap, &base) {
                        return Err(Error::because(
                            Errno::EACCES,
                            "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                        ));
                    }
                    base
                }
                None => cs.scope.clone(),
            };
            let narrowed_s = kernel::proc_table::intersect_remote_scope(&session_base, req_scope);
            if !intersection_preserves_volume_pin(&session_base, req_scope, &narrowed_s) {
                return Err(Error::because(
                    Errno::EACCES,
                    "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
        }
        if let Some(ref rem) = c.remote {
            let narrowed_r = kernel::proc_table::intersect_remote_scope(&rem.scope, req_scope);
            if !intersection_preserves_volume_pin(&rem.scope, req_scope, &narrowed_r) {
                return Err(Error::because(
                    Errno::EACCES,
                    "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
        }
        let mut applied = match parent_eff_cap {
            Some(cap) => kernel::proc_table::intersect_remote_scope(cap, req_scope),
            None => req_scope.clone(),
        };
        if let Some(cs) = active_cs {
            let next = kernel::proc_table::intersect_remote_scope(&cs.scope, &applied);
            if !intersection_preserves_volume_pin(&cs.scope, &applied, &next) {
                return Err(Error::because(
                    Errno::EACCES,
                    "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
            applied = next;
        }
        if !parent_had_cloud && !parent_had_table_cap {
            applied = kernel::proc_table::intersect_remote_scope(&applied, &RemoteScope::default());
        }
        c.cloud_access &= applied.cloud_fs;
        c.allowed_remote_scope = Some(applied.clone());
        let keep_remote = c.remote.as_ref().is_some_and(|rem| {
            let narrowed = kernel::proc_table::intersect_remote_scope(&applied, &rem.scope);
            !applied.is_empty()
                && applied.contains(&rem.scope)
                && intersection_preserves_volume_pin(&applied, &rem.scope, &narrowed)
                && (!rem.cloud_access || c.cloud_access)
                && (c.cloud_access || rem.scope.has_net() || rem.scope.has_overlay())
        });
        if keep_remote {
            if let Some(rem) = &mut c.remote {
                rem.cloud_access &= c.cloud_access;
            }
        } else {
            c.remote = None;
        }
        let ceil = ceiling_scope_preserving_requested_epoch(&applied, req_scope.policy_epoch);
        return Ok((c, Some(ceil)));
    }
    if !c.cloud_access {
        c.remote = None;
    } else if let Some(rem) = &mut c.remote {
        rem.cloud_access &= cloud_allowed;
    }
    Ok((c, None))
}

/// Apply an explicit `stage["remote"]` scope object (or `remote: false` denial) to an unparented
/// deferred or `sudo` `execs_of` spawn (`#134` R7-H14 / R7-H16 / R7-H17).
pub(crate) fn resolve_deferred_exec_cred(
    identity: Identity,
    cloud_session: Option<&CloudSession>,
    cloud_allowed: bool,
    disable_remote: bool,
    explicit_scope_obj: Option<&RemoteScope>,
) -> std::result::Result<(LocalCred, Option<RemoteScope>), Error> {
    if disable_remote {
        return Ok((
            LocalCred {
                identity,
                umask: 0o022,
                remote: None,
                cloud_access: false,
                allowed_remote_scope: Some(RemoteScope::default()),
            },
            None,
        ));
    }
    if let Some(req_scope) = explicit_scope_obj {
        validate_remote_scope_well_formed(req_scope)?;
        let active_cs = cloud_session.filter(|cs| !cs.revoked);
        let mut applied = if let Some(cs) = active_cs {
            let eff = cs.scope.attenuate(req_scope);
            if !intersection_preserves_volume_pin(&cs.scope, req_scope, &eff) {
                return Err(Error::because(
                    Errno::EACCES,
                    "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
            eff
        } else {
            req_scope.clone()
        };
        if !cloud_allowed {
            applied = kernel::proc_table::intersect_remote_scope(&applied, &RemoteScope::default());
        }
        let next_cloud = cloud_allowed && applied.cloud_fs;
        let ceil = ceiling_scope_preserving_requested_epoch(&applied, req_scope.policy_epoch);
        return Ok((
            LocalCred {
                identity,
                umask: 0o022,
                remote: None,
                cloud_access: next_cloud,
                allowed_remote_scope: Some(applied),
            },
            Some(ceil),
        ));
    }
    Ok((
        LocalCred {
            identity,
            umask: 0o022,
            remote: None,
            cloud_access: cloud_allowed,
            allowed_remote_scope: None,
        },
        None,
    ))
}

/// Verify that the live `State` still holds the exact unrevoked cloud session captured before an
/// async `execs_of` `MintServiceCred` RPC (`#134` R7-H20).
pub(crate) fn exec_session_matches_snapshot(
    state: &State,
    expected_session_gen: u64,
    expected_account_epoch: u64,
    expected_cloud_uid: u32,
    expected_local_uid: u32,
    expected_login_generation: u64,
) -> bool {
    state.cloud_session_gen == expected_session_gen
        && state.account_epoch == expected_account_epoch
        && state.cloud_session.as_ref().is_some_and(|cur| {
            !cur.revoked
                && cur.cloud_uid == expected_cloud_uid
                && cur.local_uid == expected_local_uid
                && cur.local_uid == state.account.uid
                && cur.login_generation == expected_login_generation
                && cur.login_generation == state.account_epoch
        })
}

fn has_desktop_cap(scope: &RemoteScope) -> bool {
    scope.cloud_fs || scope.containers || scope.relay || !scope.devices.is_empty()
}

/// Returns `true` when an interactive desktop `ServiceMintKind::CloudControl` token should drop
/// explicit `volumes`/`volume_ids` (while ALWAYS preserving `ro_volume_ids` write-denial pins and
/// `registry_*` intact — `R4-H11`, `#134` live `#1143`, `#1161`) so control-plane APIs guarded by
/// `has_narrow_resource_pin()` and catalog APIs (`GET/POST /api/cloud/catalog`) succeed for
/// unpinned interactive desktop sessions (`org_id`/`namespace_id`/`sysroot_id` all `None` and at
/// least one non-volume desktop capability such as `cloud_fs`, `containers`, `relay`, or `devices`),
/// while volume-only or resource-pinned credentials stay strictly blocked and RO-pinned volumes
/// (such as a read-only Cloud ESP) remain write-protected via Worker `sysroot_forced_ro`.
pub(crate) fn should_strip_volume_pin_for_cloud_control(
    effective_scope: &RemoteScope,
    scope_cap: Option<&RemoteScope>,
) -> bool {
    has_desktop_cap(effective_scope)
        && effective_scope.org_id.is_none()
        && effective_scope.namespace_id.is_none()
        && effective_scope.sysroot_id.is_none()
        && (!effective_scope.volume_ids.is_empty()
            || (effective_scope.volumes && !effective_scope.ro_volume_ids.is_empty()))
        && scope_cap.is_none_or(|cap| cap.volume_ids.is_empty() && cap.ro_volume_ids.is_empty())
}

pub(crate) fn strip_volume_pin_for_cloud_control(scope: &RemoteScope) -> RemoteScope {
    let mut out = scope.clone();
    out.volumes = false;
    out.volume_ids.clear();
    out
}

pub(crate) fn scope_matches_effective(cached: &RemoteScope, effective: &RemoteScope) -> bool {
    let mut expected = effective.clone();
    if expected.policy_epoch.is_none() {
        expected.policy_epoch = cached.policy_epoch;
    }
    *cached == expected
}

pub(crate) fn ceiling_scope_preserving_requested_epoch(
    scope: &RemoteScope,
    requested_policy_epoch: Option<u64>,
) -> RemoteScope {
    let mut out = scope.clone();
    out.policy_epoch = requested_policy_epoch;
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CachedRemoteDecision {
    Reuse,
    TransitionStrip,
    TransitionRestoreVolumes,
    Deny,
}

pub(crate) fn decide_cached_remote_for_service(
    cached: &RemoteCredRef,
    cached_stripped_for_cloud_control: bool,
    session_scope: Option<&RemoteScope>,
    scope_cap: Option<&RemoteScope>,
    kind: ServiceMintKind,
) -> CachedRemoteDecision {
    if validate_remote_scope_well_formed(&cached.scope).is_err() {
        return CachedRemoteDecision::Deny;
    }
    // R8-H5 (#134): Compute `session_effective_scope` from raw `cs.scope` here and enforce
    // symmetric volume-pin preservation identically to the fresh-mint path in `mint_for_service`,
    // so a volume-less `scope_cap` under a volume-pinned session can never bypass strip provenance.
    let session_effective_scope = match (session_scope, scope_cap) {
        (Some(raw), Some(cap)) => {
            if validate_remote_scope_well_formed(cap).is_err() {
                return CachedRemoteDecision::Deny;
            }
            let eff = kernel::proc_table::intersect_remote_scope(raw, cap);
            if !intersection_preserves_volume_pin(raw, cap, &eff) {
                return CachedRemoteDecision::Deny;
            }
            Some(eff)
        }
        (Some(raw), None) => Some(raw.clone()),
        (None, _) => None,
    };
    let cap_ok = scope_cap.is_none_or(|cap| {
        if validate_remote_scope_well_formed(cap).is_err() {
            return false;
        }
        let narrowed = cap.attenuate(&cached.scope);
        narrowed == cached.scope && intersection_preserves_volume_pin(cap, &cached.scope, &narrowed)
    });
    if !cap_ok {
        return CachedRemoteDecision::Deny;
    }
    let strip_for_control = matches!(kind, ServiceMintKind::CloudControl)
        && session_effective_scope
            .as_ref()
            .is_some_and(|s| should_strip_volume_pin_for_cloud_control(s, scope_cap));
    // R5-H14 (#134): Strip `volume_ids` for `CloudControl` ONLY when the cached credential
    // represents the FULL eligible session scope. An explicitly narrowed per-process `volume_ids`
    // allowlist (even when the process has no separate `scope_cap`) MUST keep its pin intact!
    let can_strip_existing = strip_for_control
        && session_effective_scope.as_ref().is_some_and(|eff| {
            cached.cloud_access == eff.cloud_fs && scope_matches_effective(&cached.scope, eff)
        });
    let ok = match kind {
        ServiceMintKind::CloudFs => cached.cloud_access,
        ServiceMintKind::CloudControl => {
            // R7-H14 / R8-H5 (#134): Disallow reusing pure `net`/`overlay` transport tokens as
            // `CloudControl`, AND require recorded `stripped_control_tokens` provenance whenever
            // reusing a volume-less token under a volume-pinned raw session or effective scope.
            let has_volume_pin = session_scope.is_some_and(|raw| !raw.volume_ids.is_empty())
                || session_effective_scope
                    .as_ref()
                    .is_some_and(|eff| !eff.volume_ids.is_empty());
            let unpinned_without_strip_provenance = has_volume_pin
                && !(cached.scope.volumes && !cached.scope.volume_ids.is_empty())
                && !(cached_stripped_for_cloud_control && strip_for_control);
            is_cloud_control_eligible(&cached.scope)
                && !unpinned_without_strip_provenance
                && (!can_strip_existing
                    || (!cached.scope.volumes && cached.scope.volume_ids.is_empty()))
        }
        ServiceMintKind::Volumes => cached.scope.volumes,
        ServiceMintKind::Registry { write } => {
            if write {
                cached.scope.registry_push
            } else {
                cached.scope.registry_pull
            }
        }
        ServiceMintKind::NetEgress => cached.scope.has_net(),
        ServiceMintKind::Overlay => cached.scope.has_overlay(),
    };
    if ok {
        return CachedRemoteDecision::Reuse;
    }
    let Some(ref eff) = session_effective_scope else {
        return CachedRemoteDecision::Deny;
    };
    if !can_transition_control_strip_cache(
        &cached.scope,
        cached_stripped_for_cloud_control,
        eff,
        scope_cap,
        kind,
    ) {
        return CachedRemoteDecision::Deny;
    }
    if can_strip_existing {
        CachedRemoteDecision::TransitionStrip
    } else {
        CachedRemoteDecision::TransitionRestoreVolumes
    }
}

pub(crate) fn can_transition_control_strip_cache(
    cached_scope: &RemoteScope,
    cached_stripped_for_cloud_control: bool,
    effective_scope: &RemoteScope,
    scope_cap: Option<&RemoteScope>,
    kind: ServiceMintKind,
) -> bool {
    let should_strip = should_strip_volume_pin_for_cloud_control(effective_scope, scope_cap);
    // R5-H14 (#134): Only strip when `cached_scope` equals the full eligible session scope
    // (modulo `policy_epoch`); never strip an explicitly narrowed per-process `volume_ids` list.
    let want_strip = matches!(kind, ServiceMintKind::CloudControl)
        && should_strip
        && has_desktop_cap(cached_scope)
        && (cached_scope.volumes || !cached_scope.volume_ids.is_empty())
        && scope_matches_effective(cached_scope, effective_scope);
    let mut expected_stripped = strip_volume_pin_for_cloud_control(effective_scope);
    if expected_stripped.policy_epoch.is_none() {
        expected_stripped.policy_epoch = cached_scope.policy_epoch;
    }
    // R4-H23 (#134): Never infer prior `CloudControl` stripping from `!volumes` alone, and never
    // broaden `Registry` permissions (which `strip_volume_pin_for_cloud_control` preserves intact).
    let was_stripped = cached_stripped_for_cloud_control
        && should_strip
        && has_desktop_cap(cached_scope)
        && !cached_scope.volumes
        && cached_scope.volume_ids.is_empty()
        && *cached_scope == expected_stripped
        && matches!(kind, ServiceMintKind::Volumes)
        && effective_scope.volumes;
    want_strip || was_stripped
}

pub(crate) fn local_root_mint_allowed(
    kind: ServiceMintKind,
    proc_uid: u32,
    proc_epoch: Option<u64>,
    session_login_generation: u64,
    cloud_allowed: bool,
    explicit_overlay_cap: bool,
) -> bool {
    proc_uid == 0
        && proc_epoch == Some(session_login_generation)
        && match kind {
            ServiceMintKind::Overlay => cloud_allowed || explicit_overlay_cap,
            ServiceMintKind::CloudControl | ServiceMintKind::Volumes => cloud_allowed,
            _ => false,
        }
}

pub(crate) async fn mint_for_service(
    state: &Rc<RefCell<State>>,
    pid: u32,
    kind: ServiceMintKind,
) -> std::result::Result<RemoteCredRef, Error> {
    let (
        existing,
        existing_stripped,
        cloud_allowed,
        cgroup,
        io_at_mint,
        proc_uid,
        proc_epoch,
        table_cap,
        scope_cap,
        cred_gen_before,
        cloud_session,
        session_gen,
        cloud_root_active,
    ) = {
        let s = state.borrow();
        let proc = s
            .table
            .proc(pid)
            .filter(|p| p.state != ProcState::Zombie)
            .ok_or_else(|| Error::from(Errno::ESRCH))?;
        let io = s.table.cgroups().effective_io_limit(&proc.cgroup);
        let existing_stripped = proc
            .cred
            .remote
            .as_ref()
            .is_some_and(|r| s.stripped_control_tokens.contains(&r.token));
        (
            proc.cred.remote.clone(),
            existing_stripped,
            proc.cred.cloud_access,
            proc.cgroup.clone(),
            io,
            proc.cred.identity.id,
            s.proc_account_epoch.get(&pid).copied(),
            proc.cred.allowed_remote_scope.clone(),
            s.effective_proc_scope_cap(pid),
            s.proc_cred_gen(pid),
            s.cloud_session.clone(),
            s.cloud_session_gen,
            s.cloud_root_active,
        )
    };
    let raw_session_scope = cloud_session
        .as_ref()
        .filter(|cs| !cs.revoked)
        .map(|cs| &cs.scope);
    let session_effective_scope = raw_session_scope.map(|raw| match &scope_cap {
        Some(cap) => kernel::proc_table::intersect_remote_scope(raw, cap),
        None => raw.clone(),
    });
    let mut strip_for_control = matches!(kind, ServiceMintKind::CloudControl)
        && session_effective_scope
            .as_ref()
            .is_some_and(|s| should_strip_volume_pin_for_cloud_control(s, scope_cap.as_ref()));
    let mut strip_base_override: Option<RemoteScope> = None;
    if let Some(rem) = existing {
        match decide_cached_remote_for_service(
            &rem,
            existing_stripped,
            raw_session_scope,
            scope_cap.as_ref(),
            kind,
        ) {
            CachedRemoteDecision::Reuse => return Ok(rem),
            CachedRemoteDecision::TransitionStrip => {
                let eff_epoch = session_effective_scope
                    .as_ref()
                    .and_then(|eff| eff.policy_epoch);
                strip_base_override =
                    Some(ceiling_scope_preserving_requested_epoch(&rem.scope, eff_epoch));
            }
            CachedRemoteDecision::TransitionRestoreVolumes => {
                strip_for_control = false;
            }
            CachedRemoteDecision::Deny => return Err(Errno::EACCES.into()),
        }
    }
    let Some(cs) = cloud_session else {
        return Err(Error::because(
            Errno::ENOTCONN,
            "not signed into Cloud; use Cloud Sign-In first",
        ));
    };
    if cs.revoked {
        return Err(Error::because(
            Errno::EACCES,
            "cloud session tokens were revoked; sign in again",
        ));
    }
    // Least-privilege `net`-only or `overlay`-only scopes (`cloud_fs: false`) have
    // `cloud_access == false` after `set_remote_scope_cap`; allow `NetEgress`/`Overlay` ONLY when
    // an affirmative `LocalCred.allowed_remote_scope` grants them (never from
    // `explicit_proc_scope_ceilings` alone, `R6-H13`).
    let explicit_net_cap = matches!(kind, ServiceMintKind::NetEgress)
        && explicit_no_cloud_service_grant(kind, table_cap.as_ref(), scope_cap.as_ref());
    let explicit_overlay_cap = matches!(kind, ServiceMintKind::Overlay)
        && explicit_no_cloud_service_grant(kind, table_cap.as_ref(), scope_cap.as_ref());
    if !cloud_allowed && !explicit_net_cap && !explicit_overlay_cap {
        return Err(Errno::EACCES.into());
    }
    let effective_scope = match &scope_cap {
        Some(cap) => {
            validate_remote_scope_well_formed(cap)?;
            let eff = kernel::proc_table::intersect_remote_scope(&cs.scope, cap);
            if !intersection_preserves_volume_pin(&cs.scope, cap, &eff) {
                return Err(Error::because(
                    Errno::EACCES,
                    "service scope cannot drop positive volume_ids pin while retaining control-plane capabilities",
                ));
            }
            eff
        }
        None => cs.scope.clone(),
    };
    let scope_ok = match kind {
        ServiceMintKind::CloudFs => effective_scope.cloud_fs,
        ServiceMintKind::CloudControl => is_cloud_control_eligible(&effective_scope),
        ServiceMintKind::Volumes => effective_scope.volumes,
        ServiceMintKind::Registry { write } => {
            if write {
                effective_scope.registry_push
            } else {
                effective_scope.registry_pull
            }
        }
        ServiceMintKind::NetEgress => effective_scope.has_net(),
        ServiceMintKind::Overlay => effective_scope.has_overlay(),
    };
    if !scope_ok {
        return Err(Error::because(
            Errno::EACCES,
            "service scope does not permit this remote operation",
        ));
    }
    // `/dev/net/tun` and `/dev/cloud-ctl` are `0600` local root; local `sudo` / `uid 0` invoking
    // `Overlay`, `CloudControl`, or `Volumes` (e.g. `sudo sysrootctl attach` / `sudo iamctl dek`)
    // is permitted ONLY when spawned within the active signed-in session's login generation and
    // carrying live cloud access (or explicit overlay cap for `Overlay`), always non-elevated
    // (`sudo: false`, bound to the signed-in Cloud owner `cs.cloud_uid`; `#134` R3-H19 / `#1161`).
    let service_local_root_ok = local_root_mint_allowed(
        kind,
        proc_uid,
        proc_epoch,
        cs.login_generation,
        cloud_allowed,
        explicit_overlay_cap,
    );
    // On a `cloudfs` `/` root, PID 1 (`init`) and system daemons running as local `uid 0` must
    // traverse `/` (`CloudFs`) to reach `/usr`, `/etc`, `/run`, etc. They ALWAYS mint a
    // non-elevated (`sudo: false`) token strictly bound to the signed-in Cloud user (`cs.cloud_uid`).
    let cloud_root_system_ok = matches!(kind, ServiceMintKind::CloudFs)
        && cloud_root_active
        && proc_uid == 0
        && cloud_allowed
        && (pid == INIT || proc_epoch == Some(cs.login_generation));
    if proc_uid == os_core::permissions::GUEST
        || (proc_uid != cs.local_uid && !service_local_root_ok && !cloud_root_system_ok)
    {
        return Err(Error::because(
            Errno::EACCES,
            "process local identity does not match active cloud session owner",
        ));
    }
    let (mint_scope, record_stripped_for_control) = if strip_for_control {
        let base = match strip_base_override.as_ref() {
            Some(prev) => kernel::proc_table::intersect_remote_scope(&effective_scope, prev),
            None => effective_scope.clone(),
        };
        (strip_volume_pin_for_cloud_control(&base), true)
    } else {
        (effective_scope.clone(), false)
    };
    let (instance_id, host_proof) = ensure_remote_attached_state(state).await?;
    let mint_req = auth_v2::Request::MintServiceCred(MintServiceCred {
        instance_id: instance_id.clone(),
        host_proof: host_proof.clone(),
        scope: mint_scope.clone(),
        cloud_access: mint_scope.cloud_fs,
        umask: 0o022,
        cgroup: Some(cgroup.clone()),
        generation: None,
        sudo: false,
        rbps: io_at_mint.read,
        wbps: io_at_mint.write,
    });
    let mut retried_attach = false;
    let resp = match service_auth_request(&mint_req).await {
        Ok(r) => r,
        Err(err)
            if err.errno == Errno::EACCES
                && err
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("unknown or detached instance"))
                && {
                    let s = state.borrow();
                    s.cloud_session_gen == session_gen
                        && s.remote_attached
                        && !s.pending_detach
                        && s.cloud_session.as_ref().is_some_and(|cur| {
                            cur.cloud_uid == cs.cloud_uid
                                && cur.local_uid == s.account.uid
                                && cur.login_generation == s.account_epoch
                                && !cur.revoked
                        })
                        && s.proc_cred_gen(pid) == cred_gen_before
                        && s.table.proc(pid).is_some_and(|p| {
                            let eff_cap = s.effective_proc_scope_cap(pid);
                            let scope_allows_now = explicit_no_cloud_service_grant(
                                kind,
                                p.cred.allowed_remote_scope.as_ref(),
                                eff_cap.as_ref(),
                            );
                            p.state != ProcState::Zombie
                                && (p.cred.cloud_access || scope_allows_now)
                                && p.cred.identity.id == proc_uid
                        })
                } =>
        {
            // Another tab in the same browser context rotated the shared `os_session` cookie to
            // a new `Machine` DO shard; re-attach once and retry `MintServiceCred` (the `issued.uid
            // != cs.cloud_uid` check below fails closed and detaches on cross-account cookie swap).
            retried_attach = true;
            state.borrow_mut().remote_attached = false;
            ensure_remote_attached_state(state).await?;
            service_auth_request(&mint_req).await?
        }
        Err(err) => return Err(err),
    };
    let issued = match resp {
        auth_v2::Response::Cred(c) => c,
        _ => return Err(Error::because(Errno::EIO, "unexpected service cred reply")),
    };
    // Verify the issued cloud UID matches the active CloudSession (prevents cookie-swap escalation).
    if issued.uid != cs.cloud_uid {
        revoke_remote_tokens_state(state, vec![issued.token]).await;
        if retried_attach && state.borrow().cloud_session_gen == session_gen {
            let lock = state.borrow().attachment_lock.clone();
            let _guard = lock.lock().await;
            if state.borrow().cloud_session_gen != session_gen {
                return Err(Errno::ESTALE.into());
            }
            let _ = service_auth_request(&auth_v2::Request::DetachInstance(DetachInstance {
                instance_id,
                host_proof,
            }))
            .await;
            if state.borrow().cloud_session_gen == session_gen {
                state.borrow_mut().remote_attached = false;
            }
        }
        return Err(Error::because(
            Errno::EACCES,
            "cloud session identity changed during credential mint",
        ));
    }
    let rem = RemoteCredRef {
        token: issued.token.clone(),
        uid: issued.uid,
        gid: issued.gid,
        groups: issued.groups.clone(),
        instance_id: issued.instance_id.clone(),
        lineage: issued.lineage.clone(),
        cloud_access: issued.cloud_access && cs.scope.cloud_fs,
        scope: issued.scope.clone(),
    };
    // Re-check process & cloud session state after awaiting `MintServiceCred` so a concurrent
    // privilege drop, cloud sign-out, or process exit mid-await can never be overwritten.
    let rebind_result = {
        let mut s = state.borrow_mut();
        if s.cloud_session_gen != session_gen
            || s.cloud_session.as_ref().is_none_or(|cur| {
                cur.cloud_uid != cs.cloud_uid
                    || cur.local_uid != s.account.uid
                    || cur.login_generation != s.account_epoch
                    || cur.revoked
            })
        {
            Err(Errno::ENOTCONN)
        } else {
            let eff_cap_now = s.effective_proc_scope_cap(pid);
            let current_proc = s
                .table
                .proc(pid)
                .filter(|p| p.state != ProcState::Zombie)
                .map(|p| {
                    let scope_allows_now = explicit_no_cloud_service_grant(
                        kind,
                        p.cred.allowed_remote_scope.as_ref(),
                        eff_cap_now.as_ref(),
                    );
                    let issued_fits = if record_stripped_for_control {
                        let eff_now = match eff_cap_now.as_ref() {
                            Some(cap) => validate_remote_scope_well_formed(cap)
                                .ok()
                                .and_then(|()| {
                                    let eff =
                                        kernel::proc_table::intersect_remote_scope(&cs.scope, cap);
                                    intersection_preserves_volume_pin(&cs.scope, cap, &eff)
                                        .then_some(eff)
                                }),
                            None => Some(cs.scope.clone()),
                        };
                        eff_now.is_some_and(|eff| {
                            should_strip_volume_pin_for_cloud_control(&eff, eff_cap_now.as_ref())
                                && issued_scope_fits(&mint_scope, None, &issued.scope)
                                && issued_scope_fits(
                                    &strip_volume_pin_for_cloud_control(&eff),
                                    None,
                                    &issued.scope,
                                )
                        })
                    } else {
                        issued_scope_fits(&cs.scope, eff_cap_now.as_ref(), &issued.scope)
                            && issued_scope_fits(&mint_scope, None, &issued.scope)
                            && strip_base_override
                                .as_ref()
                                .is_none_or(|prev| issued_scope_fits(prev, None, &issued.scope))
                    };
                    (
                        p.owner_host.clone(),
                        (p.cred.cloud_access || scope_allows_now) && issued_fits,
                        p.cred.identity.clone(),
                        p.cgroup.clone(),
                        s.proc_account_epoch.get(&pid).copied(),
                    )
                });
            match current_proc {
                None => Err(Errno::ESRCH),
                Some((_, allowed_now, cur_id, _, cur_epoch))
                    if !allowed_now
                        || cur_id.id != proc_uid
                        || (cur_id.id != cs.local_uid
                            && !(matches!(
                                kind,
                                ServiceMintKind::Overlay
                                    | ServiceMintKind::CloudControl
                                    | ServiceMintKind::Volumes
                            ) && cur_id.id == 0
                                && cur_epoch == Some(cs.login_generation))
                            && !(matches!(kind, ServiceMintKind::CloudFs)
                                && s.cloud_root_active
                                && cur_id.id == 0
                                && (pid == INIT || cur_epoch == Some(cs.login_generation)))) =>
                {
                    Err(Errno::EACCES)
                }
                Some((host, _, _, cur_cg, _)) => s
                    .bind_minted_remote_checked(
                        &host,
                        pid,
                        cred_gen_before,
                        rem.clone(),
                        record_stripped_for_control,
                    )
                    .map(|displaced| {
                        (
                            displaced,
                            cur_cg.clone(),
                            s.table.cgroups().effective_io_limit(&cur_cg),
                        )
                    }),
            }
        }
    };
    let (displaced, active_cgroup, io_limit) = match rebind_result {
        Ok(pair) => pair,
        Err(errno) => {
            revoke_remote_tokens_state(state, vec![rem.token]).await;
            return Err(errno.into());
        }
    };
    revoke_remote_tokens_state(state, displaced).await;
    if active_cgroup != cgroup || io_limit != io_at_mint {
        let _ = service_auth_request(&auth_v2::Request::SetRemoteIoQuota(RemoteIoQuota {
            instance_id,
            host_proof,
            token: rem.token.clone(),
            cgroup: active_cgroup,
            rbps: io_limit.read,
            wbps: io_limit.write,
        }))
        .await;
    }
    let st = state.borrow();
    if st.cloud_session_gen != session_gen
        || !st
            .table
            .proc(pid)
            .and_then(|p| p.cred.remote.as_ref())
            .is_some_and(|r| r.token == rem.token)
    {
        return Err(Errno::ESTALE.into());
    }
    Ok(rem)
}

/// Revoke one or more remote service tokens over `ServiceAuth v2` (chunked at `TOKENS_MAX`),
/// queueing any transient failures into `state.pending_revocations` for durable retry.
pub(crate) async fn revoke_remote_tokens_state(state: &Rc<RefCell<State>>, tokens: Vec<String>) {
    if tokens.is_empty() {
        return;
    }
    let (instance_id, host_proof) = {
        let mut s = state.borrow_mut();
        for token in &tokens {
            s.stripped_control_tokens.remove(token);
            if !s.pending_revocations.contains(token) {
                s.pending_revocations.push(token.clone());
            }
        }
        (s.instance_id.clone(), s.host_proof.clone())
    };
    if cloudfs::installed("serviceAuthPost").is_err() {
        return;
    }
    // Wait for any in-flight `/api/overlay/detach` requests using these tokens before revoking them.
    crate::tun_bridge::flush_overlay_detaches_js().await;
    for chunk in tokens.chunks(auth_v2::TOKENS_MAX) {
        let req = auth_v2::Request::RevokeTokens(RevokeTokens {
            instance_id: instance_id.clone(),
            host_proof: host_proof.clone(),
            tokens: chunk.to_vec(),
        });
        if service_auth_request(&req).await.is_ok() {
            state
                .borrow_mut()
                .pending_revocations
                .retain(|t| !chunk.contains(t));
        }
    }
}

/// Local account identity for this browser instance (starts as local guest with zero RPCs;
/// updated on explicit login/logout or cloud sync).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LocalAccount {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub user: String,
    pub group: String,
    pub home: String,
    pub shell: String,
    pub signed_in: bool,
}

/// Default zero-friction root-only local OS bootstrap account (`uid 0 / gid 0 / "root"`,
/// Phase 4 #135). Zero network RPCs; independent of optional Cloud Sign-In.
impl Default for LocalAccount {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            groups: vec![0],
            user: "root".into(),
            group: "root".into(),
            home: "/root".into(),
            shell: "/bin/sh".into(),
            signed_in: true,
        }
    }
}

/// Optional explicit Cloud / Cluster service credential attached by Cloud Sign-In.
/// Strictly decoupled from local `/etc/passwd` and local process UIDs (NO OS-level `issuer`,
/// NO UID federation).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CloudSession {
    pub cloud_user: String,
    pub cloud_uid: u32,
    pub cloud_gid: u32,
    pub cloud_groups: Vec<u32>,
    pub local_uid: u32,
    pub login_generation: u64,
    pub scope: RemoteScope,
    pub page_token: String,
    pub signed_in_at: u64,
    pub revoked: bool,
}

impl LocalAccount {
    /// Fail-closed unprivileged signed-out account installed whenever local `/etc/passwd`
    /// resolution fails during boot (Codex Finding #24 — NEVER synthesize UID 1000 `wheel`).
    pub(crate) fn signed_out_nobody() -> Self {
        Self {
            uid: 65534,
            gid: 65534,
            groups: vec![65534],
            user: "nobody".into(),
            group: "nogroup".into(),
            home: "/nonexistent".into(),
            shell: "/sbin/nologin".into(),
            signed_in: false,
        }
    }

    pub(crate) fn identity(&self) -> Identity {
        let mut groups: BTreeSet<u32> = self.groups.iter().copied().collect();
        groups.insert(self.gid);
        Identity {
            id: self.uid,
            group: self.gid,
            groups,
        }
    }

    pub(crate) fn to_creds_json(&self) -> Value {
        let wheel_or_root = self.uid == 0 || self.groups.contains(&10);
        json!({
            "uid": self.uid,
            "gid": self.gid,
            "groups": self.groups,
            "user": self.user,
            "group": self.group,
            "home": self.home,
            "shell": self.shell,
            "signed_in": self.signed_in,
            "can_sudo": wheel_or_root,
            "sudo_active": wheel_or_root,
        })
    }
}

pub(crate) struct State {
    pub(crate) instance_id: String,
    pub(crate) host_proof: String,
    pub(crate) boot: String,
    pub(crate) namespace: String,
    pub(crate) table: LocalProcessTable,
    pub(crate) account: LocalAccount,
    pub(crate) account_epoch: u64,
    pub(crate) proc_account_epoch: HashMap<u32, u64>,
    pub(crate) cloud_session: Option<CloudSession>,
    pub(crate) cloud_session_gen: u64,
    attachment_lock: Rc<Mutex<()>>,
    pub(crate) cloud_root_active: bool,
    pub(crate) sudo_timestamps: BTreeMap<(u32, u32), u64>,
    pub(crate) remote_attached: bool,
    pub(crate) pending_detach: bool,
    pub(crate) host_epoch: u64,
    pub(crate) pending_revocations: Vec<String>,
    pub(crate) pending_cgroup_effects: CgroupEffectBatch,
    pub(crate) volume_tokens: BTreeSet<String>,
    /// Tokens minted strictly by `mint_for_service` with `strip_volume_pin_for_cloud_control`
    /// applied to an un-attenuated session effective scope (`R4-H23`).
    pub(crate) stripped_control_tokens: BTreeSet<String>,
    /// Persistent per-process explicit remote scope ceilings independent of bearer lifetime so
    /// portal `force_refresh` (`clear_remote_for_refresh`) cannot broaden an attenuated process
    /// back up to full `cs.scope` (`R5-H15`). Inherited across `fork`/`spawn`/`reexec`,
    /// monotonically narrowed, and cleared on PID exit/reap/sign-out.
    pub(crate) explicit_proc_scope_ceilings: BTreeMap<u32, RemoteScope>,
    /// Next monotonic credential-generation sequence assigned on every per-PID remote credential
    /// or scope-ceiling change (`R5-H15`).
    pub(crate) next_proc_cred_gen: u64,
    /// Per-PID monotonic credential generation counter checked before binding automatic mints
    /// so an in-flight automatic mint can never overwrite a newer explicitly narrowed credential
    /// (`R5-H15`).
    pub(crate) proc_cred_gen: BTreeMap<u32, u64>,
    pub(crate) attached_devices: BTreeMap<String, String>,
    pub(crate) init_state: Init,
    pub(crate) login_session: LoginSession,
    pub(crate) login_profiles: BTreeMap<u32, StartupProfile>,
    pub(crate) seat_policies: BTreeMap<u32, (String, u64)>,
    pub(crate) boot_seq: u64,
    pub(crate) session_seq: u64,
}

impl State {
    pub(crate) fn proc_cred_gen(&self, pid: u32) -> u64 {
        self.proc_cred_gen.get(&pid).copied().unwrap_or(0)
    }

    pub(crate) fn bump_proc_cred_gen(&mut self, pid: u32) -> u64 {
        let cred_gen = self.next_proc_cred_gen.max(1);
        self.next_proc_cred_gen = cred_gen.wrapping_add(1).max(1);
        self.proc_cred_gen.insert(pid, cred_gen);
        cred_gen
    }

    /// Effective per-process remote scope cap combining `LocalCred.allowed_remote_scope` and any
    /// persistent `explicit_proc_scope_ceilings` entry (`R5-H15`).
    pub(crate) fn effective_proc_scope_cap(&self, pid: u32) -> Option<RemoteScope> {
        let table_cap = self
            .table
            .proc(pid)
            .and_then(|p| p.cred.allowed_remote_scope.as_ref());
        let explicit_cap = self.explicit_proc_scope_ceilings.get(&pid);
        match (table_cap, explicit_cap) {
            (Some(a), Some(b)) => Some(kernel::proc_table::intersect_remote_scope(a, b)),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        }
    }

    /// Monotonically narrow `pid`'s persistent explicit scope ceiling and advance its credential
    /// generation counter (`R5-H15`).
    pub(crate) fn narrow_explicit_proc_scope_ceiling(&mut self, pid: u32, ceiling: RemoteScope) {
        let next = match self.explicit_proc_scope_ceilings.get(&pid) {
            Some(prev) => kernel::proc_table::intersect_remote_scope(prev, &ceiling),
            None => ceiling,
        };
        self.explicit_proc_scope_ceilings.insert(pid, next);
        self.bump_proc_cred_gen(pid);
    }

    /// Clear per-PID explicit ceiling & generation state when `pid` exits or is reaped (`R5-H15`).
    pub(crate) fn clear_proc_cred_tracking(&mut self, pid: u32) {
        self.explicit_proc_scope_ceilings.remove(&pid);
        self.proc_cred_gen.remove(&pid);
    }

    /// Clear all strip-provenance markers and per-PID ceilings on session invalidation / sign-out,
    /// FIRST disabling `cloud_access` on every PID carrying an explicit ceiling or cleared
    /// mid-refresh (`R6-H15`), and advancing active PIDs' credential generations to invalidate any
    /// in-flight mints (`R5-H15` / `R5-L4`).
    pub(crate) fn clear_all_remote_cred_tracking(&mut self) {
        let ceiling_pids: Vec<u32> = self.explicit_proc_scope_ceilings.keys().copied().collect();
        self.table
            .revoke_cloud_access_for_refresh_and_pids(ceiling_pids);
        self.stripped_control_tokens.clear();
        self.explicit_proc_scope_ceilings.clear();
        let pids = self.table.all_pids();
        self.proc_cred_gen.clear();
        for pid in pids {
            self.bump_proc_cred_gen(pid);
        }
    }

    /// Centralized retirement of a revoked remote bearer token: drops strip-provenance marker,
    /// clears `cloud_access` and removes `token` from `table` (including any PID currently
    /// refresh-pending after clearing `token`, `#134` R7-H18), zeros any retained
    /// `explicit_proc_scope_ceilings` entry (preserving `ro_volume_ids` write denials, `R6-H13`),
    /// and bumps `proc_cred_gen` for every affected PID (`R5-H15` / `R5-L4`).
    pub(crate) fn retire_revoked_remote_token(&mut self, token: &str) {
        self.retire_remote_token_inner(token, None);
    }

    /// Retire a session remote token during voluntary Cloud sign-out / session replacement
    /// (`#155`): clears `p.cred.remote`, bumps `proc_cred_gen`, and revokes `cloud_access` on any
    /// attenuated/refresh-pending process while preserving `cloud_access = true` on unattenuated
    /// processes in `preserve_cloud_access_pids`.
    pub(crate) fn retire_session_remote_token(
        &mut self,
        token: &str,
        preserve_cloud_access_pids: &BTreeSet<u32>,
    ) {
        self.retire_remote_token_inner(token, Some(preserve_cloud_access_pids));
    }

    fn retire_remote_token_inner(
        &mut self,
        token: &str,
        preserve_cloud_access_pids: Option<&BTreeSet<u32>>,
    ) {
        self.stripped_control_tokens.remove(token);
        let holders: Vec<u32> = self
            .table
            .all_pids()
            .into_iter()
            .filter(|&pid| {
                self.table.refresh_pending_token(pid) == Some(token)
                    || self
                        .table
                        .proc(pid)
                        .and_then(|p| p.cred.remote.as_ref())
                        .is_some_and(|r| r.token == token)
            })
            .collect();
        match preserve_cloud_access_pids {
            Some(preserved) => self.table.clear_remote_token_for_sign_out(token, preserved),
            None => self.table.drop_revoked_remote_token(token),
        }
        for pid in holders {
            let preserve = preserve_cloud_access_pids.is_some_and(|set| set.contains(&pid));
            if !preserve
                && let Some(ceil) = self.explicit_proc_scope_ceilings.get_mut(&pid)
            {
                *ceil = kernel::proc_table::intersect_remote_scope(ceil, &RemoteScope::default());
            }
            self.bump_proc_cred_gen(pid);
        }
    }

    /// Retire `token` after an async `RenewInstance` reply, also revoking any pre-`await`
    /// `(pid, birth, token)` snapshot whose PID entered `refresh_pending_pids` mid-`await`
    /// (`#134` R7-H18). Returns deduplicated `(pid, identity)` pairs for VFS credential sync.
    pub(crate) fn retire_revoked_remote_token_with_snapshot(
        &mut self,
        token: &str,
        snapshotted_holders: &[(u32, u64, String)],
    ) -> Vec<(u32, Identity)> {
        let mut affected_pids = BTreeSet::new();
        for pid in self.table.all_pids() {
            if self.table.refresh_pending_token(pid) == Some(token)
                || self
                    .table
                    .proc(pid)
                    .and_then(|p| p.cred.remote.as_ref())
                    .is_some_and(|r| r.token == token)
            {
                affected_pids.insert(pid);
            }
        }
        let mut extra_pending = Vec::new();
        for &(pid, birth, ref snap_tok) in snapshotted_holders {
            if snap_tok == token
                && self.table.is_refresh_pending(pid)
                && self.table.proc(pid).is_some_and(|p| p.birth() == birth)
                && affected_pids.insert(pid)
            {
                extra_pending.push(pid);
            }
        }
        let out: Vec<(u32, Identity)> = affected_pids
            .iter()
            .filter_map(|&pid| {
                self.table
                    .proc(pid)
                    .map(|p| (pid, p.cred.identity.clone()))
            })
            .collect();
        self.retire_revoked_remote_token(token);
        for pid in extra_pending {
            self.table.revoke_cloud_access_for_pid(pid);
            if let Some(ceil) = self.explicit_proc_scope_ceilings.get_mut(&pid) {
                *ceil = kernel::proc_table::intersect_remote_scope(ceil, &RemoteScope::default());
            }
            self.bump_proc_cred_gen(pid);
        }
        out
    }

    /// Clear a cached remote bearer for portal `force_refresh` WITHOUT losing explicit attenuation
    /// carried only by that bearer (`R5-H15`), and drop stale strip-provenance when unreferenced
    /// (`R5-L4`).
    pub(crate) fn clear_remote_for_refresh_preserving_ceiling(&mut self, pid: u32, tok: &str) {
        let was_stripped = self.stripped_control_tokens.contains(tok);
        let maybe_scope = self
            .table
            .proc(pid)
            .and_then(|p| p.cred.remote.as_ref())
            .filter(|r| r.token == tok)
            .map(|r| r.scope.clone());
        if let Some(ref rem_scope) = maybe_scope
            && !was_stripped
        {
            let cur_eff = self.cloud_session.as_ref().map(|cs| {
                match self.effective_proc_scope_cap(pid) {
                    Some(cap) => kernel::proc_table::intersect_remote_scope(&cs.scope, &cap),
                    None => cs.scope.clone(),
                }
            });
            if cur_eff
                .as_ref()
                .is_none_or(|eff| !scope_matches_effective(rem_scope, eff))
            {
                let req_epoch = self
                    .cloud_session
                    .as_ref()
                    .and_then(|cs| cs.scope.policy_epoch);
                self.narrow_explicit_proc_scope_ceiling(
                    pid,
                    ceiling_scope_preserving_requested_epoch(rem_scope, req_epoch),
                );
            }
        }
        if self.table.clear_remote_for_refresh(pid, tok) {
            self.bump_proc_cred_gen(pid);
        }
        let still_held = self.table.all_pids().into_iter().any(|p| {
            self.table
                .proc(p)
                .and_then(|pr| pr.cred.remote.as_ref())
                .is_some_and(|r| r.token == tok)
        });
        if !still_held {
            self.stripped_control_tokens.remove(tok);
        }
        if !self.pending_revocations.iter().any(|t| t == tok) {
            self.pending_revocations.push(tok.to_string());
        }
    }

    /// Bind an automatically minted remote credential strictly when `pid`'s monotonic credential
    /// generation still equals `expected_gen` snapshotted synchronously before `await` (`R5-H15`).
    pub(crate) fn bind_minted_remote_checked(
        &mut self,
        host: &str,
        pid: u32,
        expected_gen: u64,
        rem: RemoteCredRef,
        record_stripped_for_control: bool,
    ) -> std::result::Result<Vec<String>, Errno> {
        if self.proc_cred_gen(pid) != expected_gen {
            return Err(Errno::ESTALE);
        }
        match self.table.bind_minted_remote(host, pid, rem.clone()) {
            Ok(displaced) => {
                for tok in &displaced {
                    self.stripped_control_tokens.remove(tok);
                }
                if record_stripped_for_control {
                    self.stripped_control_tokens.insert(rem.token);
                } else {
                    self.stripped_control_tokens.remove(&rem.token);
                }
                self.bump_proc_cred_gen(pid);
                Ok(displaced)
            }
            Err(e) => Err(e.errno),
        }
    }

    /// Transfer `stripped_control_tokens` provenance across a verified same-scope cloud-enabled
    /// `reexec` token rotation and prune dropped old tokens (`R5-M14` / `R5-L4`).
    pub(crate) fn transfer_stripped_provenance_on_reexec(
        &mut self,
        prev_remote: Option<&RemoteCredRef>,
        derived_remote: Option<&RemoteCredRef>,
        cloud_req: bool,
        dropped: &[String],
    ) {
        let prev_was_stripped = prev_remote
            .is_some_and(|r| self.stripped_control_tokens.contains(&r.token));
        for tok in dropped {
            self.stripped_control_tokens.remove(tok);
        }
        if prev_was_stripped
            && cloud_req
            && let (Some(old), Some(new)) = (prev_remote, derived_remote)
            && old.cloud_access == new.cloud_access
            && scope_matches_effective(
                &new.scope,
                &ceiling_scope_preserving_requested_epoch(&old.scope, None),
            )
        {
            self.stripped_control_tokens.insert(new.token.clone());
        }
    }

    pub(crate) fn seat_policy(&self) -> (String, u64) {
        self.seat_policies
            .get(&self.account.uid)
            .cloned()
            .unwrap_or_else(|| ("control".into(), 0))
    }

    pub(crate) fn set_seat_policy(&mut self, uid: u32, sharing: String, revision: u64) {
        self.seat_policies.insert(uid, (sharing, revision));
    }

    pub(crate) fn sync_account(&mut self, account: LocalAccount) -> Vec<u32> {
        let prev_uid = self.account.uid;
        let initial_guest_hydration = prev_uid == os_core::permissions::GUEST
            && !self.account.signed_in
            && os_core::permissions::is_guest_id(account.uid)
            && !account.signed_in;
        let uid_changed = prev_uid != account.uid
            || self.account.signed_in != account.signed_in
            || self.account.user != account.user;
        self.account = account;
        let mut hydrated_pids = Vec::new();
        if initial_guest_hydration {
            // Hydrating the boot fallback guest (65534) to this browser's own unauthenticated
            // guest cookie UID keeps the same login scope and account epoch so in-flight local
            // guest processes are not falsely rejected as cross-account.
            self.login_session.uid = self.account.uid;
            if let Some(prof) = self.login_profiles.remove(&prev_uid) {
                self.login_profiles.entry(self.account.uid).or_insert(prof);
            }
            if let Some(pol) = self.seat_policies.remove(&prev_uid) {
                self.seat_policies.entry(self.account.uid).or_insert(pol);
            }
            let cur_epoch = self.account_epoch;
            let hydrated_id = self.account.identity();
            let candidates: Vec<(u32, String)> = self
                .table
                .all_pids()
                .into_iter()
                .filter_map(|pid| {
                    let p = self.table.proc(pid)?;
                    if p.pid != 1
                        && p.state != ProcState::Zombie
                        && p.cred.identity.id == os_core::permissions::GUEST
                        && p.cred.remote.is_none()
                        && self.proc_account_epoch.get(&pid).copied().unwrap_or(0) == cur_epoch
                    {
                        Some((pid, p.owner_host.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            for (pid, host) in candidates {
                if self
                    .table
                    .hydrate_guest_identity(&host, pid, hydrated_id.clone(), None)
                    .is_ok()
                {
                    hydrated_pids.push(pid);
                }
            }
        } else if uid_changed {
            self.account_epoch = self.account_epoch.saturating_add(1);
            let now = now_secs();
            self.session_seq = self.session_seq.saturating_add(1);
            let sid = format!("{}:s{}", self.instance_id, self.session_seq);
            let mut next = LoginSession::new(sid, self.account.uid, now + 86_400, now);
            if let Some(profile) = self.login_profiles.get(&self.account.uid) {
                next.startup = Some(Startup::new(profile.clone()));
            }
            self.login_session = next;
        }
        hydrated_pids
    }

    #[cfg(test)]
    pub(crate) fn hydrate_guest_account_if_uninitialized(
        &mut self,
        uid: u32,
        gid: u32,
        groups: &[u32],
    ) -> Vec<u32> {
        if self.account.uid == os_core::permissions::GUEST
            && !self.account.signed_in
            && os_core::permissions::is_guest_id(uid)
        {
            let mut next = self.account.clone();
            next.uid = uid;
            next.gid = gid;
            next.groups = if groups.is_empty() {
                vec![gid]
            } else {
                groups.to_vec()
            };
            return self.sync_account(next);
        }
        Vec::new()
    }

    pub(crate) fn login_view(&self) -> Value {
        let mut view = self.login_session.view();
        let (sharing, revision) = self.seat_policy();
        if let Some(obj) = view.as_object_mut() {
            obj.insert(
                "seat_policy".into(),
                json!({
                    "sharing": sharing,
                    "revision": revision,
                }),
            );
        }
        view
    }

    pub(crate) fn refresh_login_shutdown(&mut self, now: u64) -> Vec<String> {
        let mut revoked = Vec::new();
        let sid = self.login_session.id.clone();
        if let Some(shutdown) = &mut self.login_session.shutdown
            && !shutdown.complete
        {
            let live = self.table.login_scope_pids(&sid);
            if live.is_empty() {
                shutdown.complete = true;
            } else if shutdown.due(now) {
                for pid in live {
                    if let Ok((_, rev)) = self.table.kill_with_revocations(
                        &Identity::root(),
                        None,
                        Target::Pid(pid),
                        SIGKILL,
                        now,
                    ) {
                        revoked.extend(rev);
                    }
                }
                if self.table.login_scope_pids(&sid).is_empty() {
                    shutdown.complete = true;
                }
            }
        }
        revoked
    }
}

pub(crate) fn canonical_verified_service_path(path: &str) -> Option<(&'static str, &'static str)> {
    let stripped = path.strip_suffix(".wasm").unwrap_or(path);
    let normalized = stripped.strip_prefix("/bin/").unwrap_or_else(|| {
        stripped.strip_prefix("/usr/bin/").unwrap_or("")
    });
    if stripped.strip_prefix("/usr/bin/").is_none() && stripped.strip_prefix("/bin/").is_none() {
        return None;
    }
    match normalized {
        "init" => Some(("/usr/bin/init", "init")),
        "supervise" => Some(("/usr/bin/supervise", "supervise")),
        "mountd" => Some(("/usr/bin/mountd", "mountd")),
        "exportd" => Some(("/usr/bin/exportd", "exportd")),
        "kubelet" => Some(("/usr/bin/kubelet", "kubelet")),
        "netd" => Some(("/usr/bin/netd", "netd")),
        "compositor" => Some(("/usr/bin/compositor", "compositor")),
        "desktop-shell" => Some(("/usr/bin/desktop-shell", "desktop-shell")),
        "greeter" => Some(("/usr/bin/greeter", "greeter")),
        "gui-sample-doc" => Some(("/usr/bin/gui-sample-doc", "gui-sample-doc")),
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

pub(crate) fn builtin_app_id_for_verified_service(service: &str) -> Option<&'static str> {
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

pub(crate) fn verified_service(
    exec: &Exec,
    trusted_digests: &HashMap<String, String>,
) -> Option<&'static str> {
    let path = exec.path.as_deref()?;
    let (canonical_path, name) = canonical_verified_service_path(path)?;
    let verified = match &exec.local {
        Some(local) => trusted_digests.get(canonical_path) == Some(&local.digest),
        None => exec.asset.is_some() && exec.asset == system_usr_asset(canonical_path),
    };
    verified.then_some(name)
}

fn system_usr_asset(path: &str) -> Option<String> {
    match path {
        "/usr/bin/mountd"
        | "/usr/bin/exportd"
        | "/usr/bin/kubelet"
        | "/usr/bin/netd"
        | "/usr/bin/compositor"
        | "/usr/bin/desktop-shell"
        | "/usr/bin/greeter"
        | "/usr/bin/gui-sample-doc"
        | "/usr/bin/gui-sample-pixel"
        | "/usr/bin/osh"
        | "/usr/bin/terminal"
        | "/usr/bin/files"
        | "/usr/bin/mounts"
        | "/usr/bin/settings"
        | "/usr/bin/editor"
        | "/usr/bin/preview"
        | "/usr/bin/present-app"
        | "/usr/bin/sysmon" => Some(format!("{path}.wasm")),
        "/usr/bin/init" => Some("/usr/bin/init.wasm".into()),
        "/usr/bin/supervise" => Some("/usr/bin/supervise.wasm".into()),
        "/usr/bin/dash" | "/usr/bin/sh" | "/bin/sh" => Some("/usr/bin/dash.wasm".into()),
        "/usr/bin/coreutils" => Some("/usr/bin/coreutils.wasm".into()),
        "/usr/bin/utilities" => Some("/usr/bin/utilities.wasm".into()),
        _ => None,
    }
}

fn validate_local_exec(local: &LocalExecutable) -> std::result::Result<(), Error> {
    if local.size == 0 || local.size > abi::EXEC_MAX {
        return Err(Error::because(
            Errno::EINVAL,
            "invalid local executable size",
        ));
    }
    if local.digest.len() != 96 || !local.digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::because(
            Errno::EINVAL,
            "invalid local executable digest",
        ));
    }
    Ok(())
}

#[wasm_bindgen]
pub struct Kernel {
    state: Rc<RefCell<State>>,
    /// The process a cloud call acts for now (cloudfs.rs), read before the driver awaits.
    current: Rc<RefCell<cloudfs::Actor>>,
    /// The instance's cloud filesystem session (cloudfs.rs).
    cloud: cloudfs::Connector,
    /// Unified `os_vfs::Vfs` mount/namespace/descriptor engine (vfs_engine.rs).
    vfs_rt: RefCell<vfs_engine::VfsRuntime>,
    /// Serializes account DB read-validate-publish-commit across concurrent calls.
    account_lock: Rc<Mutex<()>>,
    esp_lock: Mutex<()>,
    cloud_transition: Mutex<()>,
    cloud_mount_lock: Mutex<()>,
    tun_pending: tun_bridge::TunReservations,
    optional_cloud_mounts: RefCell<Vec<(std::rc::Weak<vfs::MountBacking>, vfs::Handle)>>,
    exports: Rc<export_bridge::ExportBridge>,
    cgroup_effect_handler: RefCell<Option<js_sys::Function>>,
}

impl Drop for Kernel {
    fn drop(&mut self) {
        let instance_id = self.state.borrow().instance_id.clone();
        INSTANCE_OCI_TRUST.with(|map| {
            map.borrow_mut().remove(&instance_id);
        });
    }
}

impl Kernel {
    pub(crate) fn install_boot_trust(&self, trust: image::Trust) {
        let instance_id = self.state.borrow().instance_id.clone();
        INSTANCE_OCI_TRUST.with(|map| {
            let mut m = map.borrow_mut();
            let entry = m.entry(instance_id).or_default();
            entry.trust = Some(trust.clone());
        });
        set_boot_trust_slot(Some(trust));
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Create a fresh isolated client kernel instance (ZERO network RPCs).
    #[wasm_bindgen(constructor)]
    pub fn new(boot: &str, id: &str) -> Result<Kernel, JsValue> {
        install_wasm_panic_hook();
        let now = now_secs();
        let instance_id = if !id.is_empty() && auth_v2::valid_id(id) {
            id.to_string()
        } else if !boot.is_empty() && auth_v2::valid_id(boot) {
            boot.to_string()
        } else {
            format!("inst-{}", random_hex(12).map_err(vfs_engine::map_errno)?)
        };
        let host_proof = random_hex(32).map_err(vfs_engine::map_errno)?;
        let boot_id = if !boot.is_empty() {
            boot.to_string()
        } else {
            format!("{instance_id}:b1")
        };
        let identity = InstanceIdentity {
            instance: instance_id.clone(),
            host: "browser".into(),
        };
        let mut table = LocalProcessTable::new(identity, now);
        let _ = table.boot_init("boot", now);
        let init_state = Init::new(boot_id.clone(), now);
        let account = LocalAccount::default();
        let login_session =
            LoginSession::new(format!("{instance_id}:s1"), account.uid, now + 86_400, now);

        let current = Rc::default();
        let state = Rc::new(RefCell::new(State {
            instance_id: instance_id.clone(),
            host_proof,
            boot: boot_id,
            namespace: instance_id.clone(),
            table,
            account,
            account_epoch: 1,
            proc_account_epoch: HashMap::new(),
            cloud_session: None,
            cloud_session_gen: 0,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: false,
            pending_detach: false,
            host_epoch: 0,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            attached_devices: BTreeMap::new(),
            init_state,
            login_session,
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        }));
        let connector = cloudfs::Connector::default();
        let vfs_rt = RefCell::new(vfs_engine::VfsRuntime::new_sync(
            &instance_id,
            Rc::clone(&state),
            Rc::clone(&current),
            connector.clone(),
        ));
        Ok(Kernel {
            current,
            cloud: connector,
            state,
            vfs_rt,
            account_lock: Rc::default(),
            esp_lock: Mutex::new(()),
            cloud_transition: Mutex::new(()),
            cloud_mount_lock: Mutex::new(()),
            tun_pending: Default::default(),
            optional_cloud_mounts: Default::default(),
            exports: Default::default(),
            cgroup_effect_handler: RefCell::new(None),
        })
    }

    /// The `HostAdapter` protocol version (`"2"`).
    pub fn version(&self) -> String {
        VERSION.into()
    }

    /// This instance's globally unique identifier.
    pub fn instance_id(&self) -> String {
        self.state.borrow().instance_id.clone()
    }

    /// The namespace/instance identifier.
    pub fn namespace(&self) -> String {
        self.state.borrow().namespace.clone()
    }

    /// Instance-local account credentials for workspace binding (ZERO network RPCs).
    pub fn workspace_credentials(&self) -> String {
        self.state.borrow().account.to_creds_json().to_string()
    }

    /// Configure the production Trust v3 anchor for OCI snapshot pulls and lazy OCI mounts.
    /// Also updates the worker's boot trust slot so `SandboxKernel::boot` inherits it.
    pub fn set_trust(&self, trust_json: &str) -> Result<(), JsValue> {
        let trust = image::Trust::parse(trust_json.as_bytes()).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid trust anchor: {e}"),
            ))
        })?;
        self.vfs_rt
            .borrow_mut()
            .boot_ctl
            .anchor_trust(&trust, Some(trust_json.as_bytes()), now_secs());
        self.install_boot_trust(trust);
        Ok(())
    }

    /// Invalidate active OCI trust state for this kernel instance and the worker's boot
    /// trust slot (fail-closed when a trust-rotation sync cannot reread committed IDB).
    pub fn clear_trust(&self) {
        let instance_id = self.state.borrow().instance_id.clone();
        INSTANCE_OCI_TRUST.with(|map| {
            let mut m = map.borrow_mut();
            let entry = m.entry(instance_id).or_default();
            entry.trust = None;
            entry.allow_unsigned_dev = false;
        });
        set_boot_trust_slot(None);
    }

    /// Explicitly opt this kernel instance into unsigned OCI development/test mode.
    /// Production boots MUST leave this `false` (the default).
    pub fn set_allow_unsigned_oci_dev(&self, allow: bool) {
        let instance_id = self.state.borrow().instance_id.clone();
        INSTANCE_OCI_TRUST.with(|map| {
            let mut m = map.borrow_mut();
            let entry = m.entry(instance_id).or_insert_with(|| OciTrustConfig {
                trust: current_boot_trust(),
                allow_unsigned_dev: false,
            });
            entry.allow_unsigned_dev = allow;
        });
    }

    /// Update the instance-local account snapshot (ZERO network RPCs).
    pub fn sync_account(&self, account_json: &str) -> Result<String, JsValue> {
        let val: Value = parse(account_json, "account")?;
        let account = parse_account_from_value(&val)?;
        self.apply_account_update(account);
        Ok(self.state.borrow().account.to_creds_json().to_string())
    }

    /// Restore a persisted per-UID seat sharing policy from profile storage (ZERO network RPCs).
    pub fn restore_seat_policy(
        &self,
        uid: u32,
        sharing: &str,
        revision: u64,
    ) -> Result<String, JsValue> {
        if !matches!(sharing, "none" | "view" | "control") {
            return Err(fail(Errno::EINVAL.into()));
        }
        let mut state = self.state.borrow_mut();
        state.set_seat_policy(uid, sharing.to_string(), revision);
        Ok(state.login_view().to_string())
    }

    /// Boot/initialize this local instance (ZERO network RPCs).
    pub async fn init(&self) -> Result<String, JsValue> {
        let (instance_id, boot, namespace) = {
            let mut state = self.state.borrow_mut();
            let now = now_secs();
            let _ = state.table.boot_init("boot", now);
            (
                state.instance_id.clone(),
                state.boot.clone(),
                state.namespace.clone(),
            )
        };
        Ok(json!({
            "namespace": namespace,
            "instance_id": instance_id,
            "boot": boot,
            "version": abi::contract::HOST_ADAPTER_VERSION,
            "local": true,
        })
        .to_string())
    }

    /// Authorize a reboot request (UID 0 + active boot ID match) WITHOUT mutating any state or
    /// tearing down PID 1, so unauthorized or stale reboot attempts have zero side effects.
    pub fn authorize_machine_reboot(&self, boot: &str) -> Result<(), JsValue> {
        let state = self.state.borrow();
        if state.account.uid != 0 {
            return Err(fail(Error::because(
                Errno::EPERM,
                "only root may reboot the instance",
            )));
        }
        if boot.is_empty() || state.init_state.boot != boot {
            return Err(fail(Error::because(
                Errno::ESTALE,
                "machine boot generation has changed",
            )));
        }
        Ok(())
    }

    /// Return all currently live (non-zombie, non-PID-1) user PIDs as a JSON array (`R5-H9`).
    pub fn live_user_pids(&self) -> String {
        let pids = self.state.borrow().table.live_user_pids();
        json!(pids).to_string()
    }

    /// Authorize a reboot request (UID 0 + active `boot` match) and gracefully signal all live
    /// user processes (`SIGHUP` + `SIGTERM` + `SIGCONT`) WITHOUT rotating `state.boot`,
    /// `state.boot_seq`, `state.init_state`, `state.login_session`, or revoking remote tokens
    /// (`R5-H9`). Called BEFORE `close_clean_root()` so live user traps flush to writable
    /// root/`@var`/homes while preserving retry authorization on `boot` if `close_clean_root()`
    /// later fails.
    pub fn machine_drain_for_reboot(&self, boot: &str) -> Result<String, JsValue> {
        let now = now_secs();
        let mut state = self.state.borrow_mut();
        if state.account.uid != 0 {
            return Err(fail(Error::because(
                Errno::EPERM,
                "only root may reboot the instance",
            )));
        }
        if boot.is_empty() || state.init_state.boot != boot {
            return Err(fail(Error::because(
                Errno::ESTALE,
                "machine boot generation has changed",
            )));
        }
        let victims = state.table.live_user_pids();
        for &vpid in &victims {
            for sig in [SIGHUP, SIGTERM, SIGCONT] {
                let _ = state.table.kill_with_revocations(
                    &Identity::root(),
                    None,
                    Target::Pid(vpid),
                    sig,
                    now,
                );
            }
        }
        Ok(json!({
            "signalled": victims.len(),
            "pids": victims,
        })
        .to_string())
    }

    pub(crate) fn machine_force_kill_for_reboot_core(&self, boot: &str) -> Result<String, Error> {
        let now = now_secs();
        let mut state = self.state.borrow_mut();
        if state.account.uid != 0 {
            return Err(Error::because(
                Errno::EPERM,
                "only root may reboot the instance",
            ));
        }
        if boot.is_empty() || state.init_state.boot != boot {
            return Err(Error::because(
                Errno::ESTALE,
                "machine boot generation has changed",
            ));
        }
        let victims = state.table.live_user_pids();
        for &vpid in &victims {
            if let Ok((_, rev)) = state.table.kill_with_revocations(
                &Identity::root(),
                None,
                Target::Pid(vpid),
                SIGKILL,
                now,
            ) {
                for tok in rev {
                    state.retire_revoked_remote_token(&tok);
                }
            }
        }
        Ok(json!({
            "killed": victims.len(),
            "pids": victims,
        })
        .to_string())
    }

    /// Synchronously force-kill all live user processes (`SIGKILL`) during pre-reboot teardown
    /// without mutating `state.boot`, `state.boot_seq`, `state.init_state`, or
    /// `state.login_session` (`R6-H5`). Called when live writers survive
    /// `machine_drain_for_reboot`'s grace window BEFORE `close_clean_root()`.
    pub fn machine_force_kill_for_reboot(&self, boot: &str) -> Result<String, JsValue> {
        self.machine_force_kill_for_reboot_core(boot).map_err(fail)
    }

    /// Local `MachineInit` state-machine action (`inspect`, `claim`, `renew`, `release`, `reboot`).
    /// Runs 100% locally (ZERO network RPCs; `reboot` revokes remote tokens if any are live).
    pub async fn machine_init_action(
        &self,
        action_json: &str,
        _host: &str,
    ) -> Result<String, JsValue> {
        let action: InitAction = parse(action_json, "machine_init action")?;
        let now = now_secs();
        let proof_hash = match &action {
            InitAction::Claim { owner }
            | InitAction::Renew { owner }
            | InitAction::Release { owner }
            | InitAction::Start { owner, .. } => {
                if owner.proof.len() != 64 || !owner.proof.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(fail(Errno::EINVAL.into()));
                }
                if let InitAction::Start { token, .. } = &action
                    && (token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()))
                {
                    return Err(fail(Errno::EINVAL.into()));
                }
                sha256_hex(&owner.proof)
            }
            InitAction::Inspect | InitAction::Reboot { .. } => String::new(),
        };

        let (view, revoked, cleared_pids, is_reboot) = {
            let mut state = self.state.borrow_mut();
            if let InitAction::Reboot { .. } = &action
                && state.account.uid != 0
            {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "only root may reboot the instance",
                )));
            }
            state
                .init_state
                .apply(&action, &proof_hash, now)
                .map_err(fail)?;
            if matches!(action, InitAction::Release { .. }) {
                state.table.detach_init_host();
            }
            if let InitAction::Start { token, .. } = &action {
                state.init_state.start(&sha256_hex(token)).map_err(fail)?;
            }

            let mut revoked = Vec::new();
            let mut cleared_pids = Vec::new();
            let is_reboot = matches!(action, InitAction::Reboot { .. });
            if is_reboot {
                let victims = state.table.live_user_pids();
                // Revoke all remote credentials from this boot immediately while signalling
                // user processes gracefully with SIGHUP + SIGTERM + SIGCONT so trap handlers run.
                for &vpid in &victims {
                    revoked.extend(state.table.clear_remote_access(vpid));
                    if let Some(p) = state.table.proc(vpid) {
                        cleared_pids.push((vpid, p.cred.identity.clone()));
                    }
                }
                let mut active_tokens = state.table.active_remote_tokens();
                active_tokens.extend(std::mem::take(&mut state.volume_tokens));
                state.clear_all_remote_cred_tracking();
                for tok in &active_tokens {
                    state.retire_revoked_remote_token(tok);
                }
                revoked.extend(active_tokens);
                for vpid in victims {
                    for sig in [SIGHUP, SIGTERM, SIGCONT] {
                        let _ = state.table.kill_with_revocations(
                            &Identity::root(),
                            None,
                            Target::Pid(vpid),
                            sig,
                            now,
                        );
                    }
                }
                // Advance to a fresh boot generation and login scope, preserving startup profile.
                state.boot_seq = state.boot_seq.saturating_add(1);
                let next_boot = format!("{}:b{}", state.instance_id, state.boot_seq);
                state.boot = next_boot.clone();
                state.init_state = Init::new(next_boot, now);
                state.session_seq = state.session_seq.saturating_add(1);
                let next_sid = format!("{}:s{}", state.instance_id, state.session_seq);
                let mut next_login =
                    LoginSession::new(next_sid, state.account.uid, now + 86_400, now);
                if let Some(profile) = state.login_profiles.get(&state.account.uid) {
                    next_login.startup = Some(Startup::new(profile.clone()));
                }
                state.login_session = next_login;
            }
            (state.init_state.view(), revoked, cleared_pids, is_reboot)
        };
        for (pid, id) in cleared_pids {
            let _ = self.proc_revoke_remote_creds(
                pid,
                id.id,
                id.group,
                id.groups.into_iter().collect(),
            );
        }
        if is_reboot {
            self.detach_all_remote_devices();
        }
        revoke_remote_tokens_state(&self.state, revoked).await;
        Ok(view.to_string())
    }

    /// Local `LoginSession` state-machine action (`inspect`, `join`, `keep`, `claim`, `renew`,
    /// `leave`, `configure`, `begin`, `attach`, `finish`, `signal`, `end`, `restart`, `seat_policy`).
    /// Runs 100% locally (ZERO network RPCs; `end`/`restart` revoke remote tokens of ended procs).
    pub async fn login_session_action(
        &self,
        action_json: &str,
        host: &str,
    ) -> Result<String, JsValue> {
        let raw: Value = parse(action_json, "login_session action")?;
        let now = now_secs();
        // Support `seat_policy` action directly in addition to `abi::LoginAction`.
        if raw.get("op").and_then(Value::as_str) == Some("seat_policy") {
            let sharing = raw["sharing"]
                .as_str()
                .ok_or_else(|| fail(Errno::EINVAL.into()))?;
            if !matches!(sharing, "none" | "view" | "control") {
                return Err(fail(Errno::EINVAL.into()));
            }
            let expected_session = raw["session"].as_str();
            let expected_rev = raw["expected"].as_u64();
            let mut state = self.state.borrow_mut();
            state.login_session.expire(now);
            if let Some(sid) = expected_session
                && sid != state.login_session.id
            {
                return Err(fail(Errno::ESTALE.into()));
            }
            let (_, cur_rev) = state.seat_policy();
            if let Some(rev) = expected_rev
                && rev != cur_rev
            {
                return Err(fail(Errno::ESTALE.into()));
            }
            let uid = state.account.uid;
            state.set_seat_policy(uid, sharing.to_string(), cur_rev.saturating_add(1));
            return Ok(state.login_view().to_string());
        }

        let action: LoginAction = from_value(raw, "login_session action")?;
        let mut revoked = Vec::new();
        let mut killed_pids = Vec::new();
        let mut cleared_pids = Vec::new();

        let view = {
            let mut state = self.state.borrow_mut();
            state.login_session.expire(now);
            revoked.extend(state.refresh_login_shutdown(now));
            match action {
                LoginAction::Inspect => state.login_view(),
                LoginAction::SeatPolicy {
                    session,
                    expected,
                    sharing,
                } => {
                    let (_, cur_rev) = state.seat_policy();
                    if session != state.login_session.id || expected != cur_rev {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let next_sharing = match sharing {
                        SharingMode::None => "none",
                        SharingMode::View => "view",
                        SharingMode::Control => "control",
                    }
                    .to_string();
                    let uid = state.account.uid;
                    state.set_seat_policy(uid, next_sharing, cur_rev.saturating_add(1));
                    state.login_view()
                }
                LoginAction::Join { host: h, proof } => {
                    let hash = sha256_hex(&proof);
                    state.login_session.join(&h, &hash).map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Keep { member } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .keep(&member.host, &hash)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Claim { member, generation } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .claim(&member.host, &hash, generation)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Renew { member, generation } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .renew(&member.host, &hash, generation)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Leave { member } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .leave(&member.host, &hash)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Configure {
                    member,
                    generation,
                    file,
                } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .authorize(&member.host, &hash, generation)
                        .map_err(fail)?;
                    let uid = state.account.uid;
                    match file {
                        Some(path) => {
                            if state.login_session.managed.is_some()
                                || state
                                    .login_session
                                    .startup
                                    .as_ref()
                                    .is_some_and(|s| s.reserved())
                            {
                                return Err(fail(Errno::EBUSY.into()));
                            }
                            let rev = random_hex(8).map_err(vfs_engine::map_errno)?;
                            let profile = StartupProfile::new(rev, path).map_err(fail)?;
                            state.login_profiles.insert(uid, profile.clone());
                            state.login_session.startup = Some(Startup::new(profile));
                        }
                        None => {
                            state.login_profiles.remove(&uid);
                            if let Some(startup) = &mut state.login_session.startup {
                                startup.disable();
                            }
                        }
                    }
                    state.login_view()
                }
                LoginAction::Begin {
                    member,
                    generation,
                    launch,
                } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .authorize(&member.host, &hash, generation)
                        .map_err(fail)?;
                    let lhash = sha256_hex(&launch.proof);
                    state
                        .login_session
                        .startup
                        .as_mut()
                        .ok_or_else(|| fail(Errno::ESTALE.into()))?
                        .begin(&member.host, generation, &launch.revision, &lhash)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Attach {
                    member,
                    generation,
                    launch,
                    process,
                } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let proc = state
                        .table
                        .proc(process.pid)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .ok_or_else(|| fail(Errno::ESRCH.into()))?;
                    if proc.login_scope.as_deref() != Some(state.login_session.id.as_str()) {
                        return Err(fail(Error::because(
                            Errno::EPERM,
                            "process does not belong to this login scope",
                        )));
                    }
                    if proc.pid != proc.sid {
                        return Err(fail(Error::because(
                            Errno::EPERM,
                            "managed process must lead its own session",
                        )));
                    }
                    let hash = sha256_hex(&member.proof);
                    if let Some(launch) = launch {
                        let lhash = sha256_hex(&launch.proof);
                        state
                            .login_session
                            .attach_startup(
                                &member.host,
                                &hash,
                                generation,
                                process.pid,
                                &launch.revision,
                                &lhash,
                            )
                            .map_err(fail)?;
                    } else {
                        state
                            .login_session
                            .attach(&member.host, &hash, generation, process.pid)
                            .map_err(fail)?;
                    }
                    state.login_view()
                }
                LoginAction::Finish {
                    session,
                    launch,
                    status,
                    error,
                } => {
                    if session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let lhash = sha256_hex(&launch.proof);
                    let is_managed = state.login_session.managed.is_some();
                    let Some(startup) = &mut state.login_session.startup else {
                        return Err(fail(Errno::ESTALE.into()));
                    };
                    startup
                        .authorize_finish(&launch.revision, &lhash)
                        .map_err(fail)?;
                    if is_managed {
                        return Err(fail(Errno::EBUSY.into()));
                    }
                    startup
                        .finish(&launch.revision, &lhash, status, error)
                        .map_err(fail)?;
                    state.login_view()
                }
                LoginAction::Signal {
                    member,
                    generation,
                    pid,
                    signal,
                } => {
                    if member.session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let hash = sha256_hex(&member.proof);
                    state
                        .login_session
                        .signal(&member.host, &hash, generation, pid)
                        .map_err(fail)?;
                    let cred = state.account.identity();
                    let (deliveries, rev) = state
                        .table
                        .kill_with_revocations(&cred, None, Target::Pid(pid), signal, now)
                        .map_err(fail)?;
                    for d in deliveries {
                        if d.killed {
                            killed_pids.push(d.pid);
                        }
                    }
                    revoked.extend(rev);
                    if signal == SIGTERM
                        && let Ok((_, rev2)) = state.table.kill_with_revocations(
                            &cred,
                            None,
                            Target::Pid(pid),
                            SIGCONT,
                            now,
                        )
                    {
                        revoked.extend(rev2);
                    }
                    if killed_pids.contains(&pid)
                        && state
                            .login_session
                            .managed
                            .as_ref()
                            .is_some_and(|m| m.pid == pid)
                    {
                        state.login_session.managed = None;
                        if let Some(startup) = &mut state.login_session.startup
                            && startup.pid == Some(pid)
                        {
                            startup.observed_exit();
                        }
                    }
                    state.login_view()
                }
                LoginAction::End { session } => {
                    let newly_ended = state.login_session.end(&session).map_err(fail)?;
                    let sid = state.login_session.id.clone();
                    state.table.close_login_scope(&sid);
                    if newly_ended {
                        let live = state.table.login_scope_pids(&sid);
                        let cred = Identity::root();
                        for pid in live {
                            if let Ok((_, rev)) = state.table.kill_with_revocations(
                                &cred,
                                None,
                                Target::Pid(pid),
                                SIGTERM,
                                now,
                            ) {
                                revoked.extend(rev);
                            }
                            // F3-03: Immediately clear cloud_access AND drop remote tokens on ALL
                            // processes in the ending login scope so none can lazily mint tokens.
                            revoked.extend(state.table.clear_remote_access(pid));
                            if let Some(p) = state.table.proc(pid) {
                                cleared_pids.push((pid, p.cred.identity.clone()));
                            }
                        }
                    }
                    revoked.extend(state.refresh_login_shutdown(now));
                    state.login_view()
                }
                LoginAction::Restart { session } => {
                    if session != state.login_session.id {
                        return Err(fail(Errno::ESTALE.into()));
                    }
                    let complete = state
                        .login_session
                        .shutdown
                        .as_ref()
                        .is_some_and(|s| s.complete);
                    if !complete && state.account.uid != 0 {
                        return Err(fail(Error::because(
                            Errno::EPERM,
                            "only root may restart an active login session",
                        )));
                    }
                    let old_sid = state.login_session.id.clone();
                    state.table.close_login_scope(&old_sid);
                    for pid in state.table.login_scope_pids(&old_sid) {
                        if let Ok((deliveries, rev)) = state.table.kill_with_revocations(
                            &Identity::root(),
                            None,
                            Target::Pid(pid),
                            SIGKILL,
                            now,
                        ) {
                            for d in deliveries {
                                if d.killed {
                                    killed_pids.push(d.pid);
                                }
                            }
                            revoked.extend(rev);
                        }
                    }
                    state.session_seq = state.session_seq.saturating_add(1);
                    let next_sid = format!("{}:s{}", state.instance_id, state.session_seq);
                    let mut next =
                        LoginSession::new(next_sid, state.account.uid, now + 86_400, now);
                    if let Some(profile) = state.login_profiles.get(&state.account.uid) {
                        next.startup = Some(Startup::new(profile.clone()));
                    }
                    state.login_session = next;
                    state.login_view()
                }
            }
        };

        for (pid, id) in cleared_pids {
            let _ = self.proc_revoke_remote_creds(
                pid,
                id.id,
                id.group,
                id.groups.into_iter().collect(),
            );
        }
        for kpid in killed_pids {
            self.cloud_exited(kpid, None).await;
        }
        revoke_remote_tokens_state(&self.state, revoked).await;
        Ok(view.to_string())
    }

    /// Bind a hosted process to the local login coordinator before guest code starts (0 RPCs).
    pub async fn login_attach(
        &self,
        pid: u32,
        member: &str,
        generation: u64,
        launch: Option<String>,
        host: &str,
    ) -> Result<String, JsValue> {
        let member_val: Value = parse(member, "login member")?;
        let launch_val: Option<Value> = launch
            .as_deref()
            .map(|value| parse(value, "login launch"))
            .transpose()?;
        let action = json!({
            "op": "attach",
            "member": member_val,
            "generation": generation,
            "launch": launch_val,
            "process": { "pid": pid, "proc": "", "signals": [] },
        });
        self.login_session_action(&action.to_string(), host).await
    }

    /// execve: spawn one local process (ZERO network RPCs for local paths & non-sudo).
    #[allow(clippy::too_many_arguments)]
    pub async fn exec(
        &self,
        path: &str,
        argv: &str,
        env: &str,
        cwd: &str,
        cgroup: &str,
        sudo: bool,
        seat: &str,
        host: &str,
    ) -> Result<String, JsValue> {
        let stage = json!({
            "path": path,
            "argv": parse::<Value>(argv, "argv")?,
            "env": parse::<Value>(env, "env")?,
            "cwd": cwd,
            "cgroup": cgroup,
        });
        let mut results = self.execs_of(vec![stage], sudo, seat, host).await?;
        match results.pop() {
            Some(Ok(exec)) => to_json(&exec),
            Some(Err(error)) => Err(fail(error)),
            None => Err(fail(Error::because(Errno::EIO, "no process was made"))),
        }
    }

    /// execve of each stage of a pipeline at once.
    pub async fn execs(
        &self,
        stages: &str,
        sudo: bool,
        seat: &str,
        host: &str,
    ) -> Result<String, JsValue> {
        let stages: Vec<Value> = parse(stages, "stages")?;
        let results = self.execs_of(stages, sudo, seat, host).await?;
        let results: Vec<Value> = results
            .into_iter()
            .map(|result| match result {
                Ok(exec) => json!({ "ok": exec }),
                Err(error) => json!({ "err": { "errno": error.errno, "detail": error.detail } }),
            })
            .collect();
        Ok(Value::Array(results).to_string())
    }

    /// Replace image of `pid` (`execve(2)`): 100% local unless rotating an attached `RemoteCredRef`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reexec(
        &self,
        pid: u32,
        local: &str,
        path: &str,
        argv: &str,
        env: &str,
        cwd: &str,
        _seat: &str,
        host: &str,
    ) -> Result<String, JsValue> {
        let local_exec: Option<LocalExecutable> = parse(local, "local executable")?;
        if let Some(le) = &local_exec {
            validate_local_exec(le).map_err(fail)?;
        }
        let argv_vec: Vec<String> = parse(argv, "argv")?;
        let env_vec: Vec<String> = parse(env, "env")?;
        let cloud_req = local_exec.as_ref().is_none_or(|l| l.cloud);

        let (prev_remote, prev_cloud, cgroup, io_at_derive, generation) = {
            let state = self.state.borrow();
            let proc = state
                .table
                .proc(pid)
                .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                .ok_or_else(|| fail(Error::because(Errno::ESRCH, format!("no process {pid}"))))?;
            let io = state.table.cgroups().effective_io_limit(&proc.cgroup);
            (
                proc.cred.remote.clone(),
                proc.cred.cloud_access,
                proc.cgroup.clone(),
                io,
                state.cloud_session_gen,
            )
        };

        let next_cloud = prev_cloud && cloud_req;
        // F3-03: Derive with `revoke_parent: false`, then let `LocalProcessTable::reexec`
        // atomically determine which old tokens now have zero live holders (revoking either
        // dropped old tokens on success OR the newly derived token on failure).
        let mut derived_remote: Option<RemoteCredRef> = None;
        if let Some(old_rem) = &prev_remote
            && cloud_req
            && (next_cloud
                || !old_rem.scope.devices.is_empty()
                || old_rem.scope.containers
                || old_rem.scope.relay
                || old_rem.scope.has_net())
            && cloudfs::installed("serviceAuthPost").is_ok()
        {
            let (instance_id, host_proof) = ensure_remote_attached_state(&self.state)
                .await
                .map_err(fail)?;
            let resp =
                service_auth_request(&auth_v2::Request::DeriveServiceCred(DeriveServiceCred {
                    instance_id,
                    host_proof,
                    parent_token: old_rem.token.clone(),
                    scope: old_rem.scope.clone(),
                    cloud_access: next_cloud,
                    umask: None,
                    cgroup: Some(cgroup.clone()),
                    revoke_parent: false,
                    rbps: io_at_derive.read,
                    wbps: io_at_derive.write,
                    requested_expires: None,
                }))
                .await
                .map_err(fail)?;
            if let auth_v2::Response::Cred(issued) = resp {
                derived_remote = Some(RemoteCredRef {
                    token: issued.token,
                    uid: issued.uid,
                    gid: issued.gid,
                    groups: issued.groups,
                    instance_id: issued.instance_id,
                    lineage: issued.lineage,
                    cloud_access: issued.cloud_access,
                    scope: issued.scope,
                });
            }
        }

        let reexec_res = {
            let mut state = self.state.borrow_mut();
            let eff_cap = state.effective_proc_scope_cap(pid);
            if derived_remote.as_ref().is_some_and(|derived| {
                state.cloud_session_gen != generation
                    || state.table.proc(pid).is_none_or(|p| {
                        p.cred.remote != prev_remote
                            || prev_remote.as_ref().is_none_or(|parent| {
                                derived.uid != parent.uid
                                    || !issued_scope_fits(
                                        &parent.scope,
                                        eff_cap.as_ref(),
                                        &derived.scope,
                                    )
                                    || drops_positive_volume_pin_with_control_caps(
                                        &parent.scope,
                                        &derived.scope,
                                    )
                            })
                    })
            }) {
                Err(Error::from(Errno::ESTALE))
            } else {
                state
                    .table
                    .reexec(
                        host,
                        pid,
                        ReexecSpec {
                            path: path.into(),
                            argv: argv_vec,
                            env: env_vec,
                            cwd: (!cwd.is_empty()).then(|| cwd.to_string()),
                            runtime: Some(kernel::local_cgroups::RESOURCE_CONTRACT.into()),
                            cloud_access: next_cloud,
                            new_remote: derived_remote.clone(),
                        },
                        now_secs(),
                    )
                    .map(|(proc, mut dropped)| {
                        state.transfer_stripped_provenance_on_reexec(
                            prev_remote.as_ref(),
                            derived_remote.as_ref(),
                            cloud_req,
                            &dropped,
                        );
                        if !cloud_req {
                            if let Ok(extra) = state.table.set_remote_scope_cap(
                                host,
                                pid,
                                RemoteScope::default(),
                            ) {
                                for tok in &extra {
                                    state.stripped_control_tokens.remove(tok);
                                }
                                dropped.extend(extra);
                            }
                            state.narrow_explicit_proc_scope_ceiling(pid, RemoteScope::default());
                        } else if derived_remote.is_some() || !dropped.is_empty() {
                            state.bump_proc_cred_gen(pid);
                        }
                        let updated = state.table.proc(pid).cloned().unwrap_or(proc);
                        (updated, dropped)
                    })
            }
        };
        let (updated_proc, dropped_tokens) = match reexec_res {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(d) = derived_remote {
                    revoke_remote_tokens_state(&self.state, vec![d.token]).await;
                }
                return Err(fail(err));
            }
        };
        revoke_remote_tokens_state(&self.state, dropped_tokens).await;
        if let Some(ref rem) = updated_proc.cred.remote {
            self.sync_remote_io_quota_for_token(&rem.token, &updated_proc.cgroup)
                .await;
        }

        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            meta.supervisor = false;
            meta.unit_image = None;
            meta.verified_builtin_app = None;
            meta.verified_mounts_image = false;
            meta.verified_settings_image = false;
            meta.verified_preview_image = false;
            meta.verified_present_image = false;
        }
        self.exports.release_process(pid).await;
        let setup = self.proc_exec_preserve(pid).await;
        if let Err(error) = setup {
            let _ = self.exit(pid, 126, None, host).await;
            let error = error
                .as_string()
                .and_then(|s| js_sys::JSON::parse(&s).ok())
                .unwrap_or(error);
            let _ = js_sys::Reflect::set(&error, &"execCommitted".into(), &JsValue::TRUE);
            return Err(error);
        }

        // Re-read the table after exec cleanup. A sign-out or attenuation during an
        // await must also be reflected in the VFS credentials and executor reply.
        self.sync_vfs_proc_creds(pid);
        let updated_proc = self
            .state
            .borrow()
            .table
            .proc(pid)
            .filter(|p| p.state != ProcState::Zombie)
            .cloned()
            .ok_or_else(|| fail(Errno::ESRCH.into()))?;
        let new_token = updated_proc.cred.remote.as_ref().map(|r| r.token.clone());
        let boot_id = self.state.borrow().boot.clone();
        let exec = Exec {
            pid,
            boot: Some(boot_id),
            login_scope: updated_proc.login_scope.clone(),
            token: new_token.unwrap_or_default(),
            local: local_exec.as_ref().map(|l| LocalExecutable {
                digest: l.digest.clone(),
                size: l.size,
                cloud: updated_proc.cred.cloud_access,
            }),
            fd: None,
            asset: if local_exec.is_some() {
                None
            } else {
                system_usr_asset(&updated_proc.path)
            },
            path: Some(updated_proc.path.clone()),
            size: local_exec.as_ref().map_or(0, |l| l.size),
            token_read: None,
            version: None,
            cgroup: updated_proc.cgroup.clone(),
            placement: Placement {
                cluster: "local".into(),
                executor: "browser".into(),
                cgroup: updated_proc.cgroup.clone(),
            },
        };
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let image = verified_service(&exec, &rt.trusted_service_digests);
            let mut strip_gui_devices = None;
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.supervisor = matches!(image, Some("init" | "supervise"));
                meta.verified_builtin_app = image.and_then(builtin_app_id_for_verified_service);
                meta.verified_mounts_image = image == Some("mounts");
                meta.verified_settings_image = image == Some("settings");
                meta.verified_preview_image = image == Some("preview");
                meta.verified_present_image = image == Some("present-app");
                meta.unit_image = meta.pending_unit.take().and_then(|export_grant| {
                    image.filter(|&name| name != "exportd" || export_grant)
                });
                if image != Some("compositor") {
                    if let Some(ref mut devs) = meta.allowed_devices {
                        devs.remove("display");
                        devs.remove("input");
                        strip_gui_devices = Some(devs.iter().cloned().collect::<Vec<_>>());
                    } else {
                        strip_gui_devices = Some(Vec::new());
                    }
                }
            }
            if let Some(remaining) = strip_gui_devices {
                rt.dev_fs.backend().inner().registry.grant(pid, &remaining);
            }
        }
        // `WEB-R3-P1-02`: when PID 1 pivots into Stage 2 `/usr/bin/init` after real `switch_root`,
        // refresh local account caches from the new Stage 2 root `/etc/{passwd,group,shadow,sudoers}`.
        if pid == INIT
            && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage2
            && verified_service(&exec, &self.vfs_rt.borrow().trusted_service_digests)
                == Some("init")
        {
            let vfs = self.vfs_rt.borrow().vfs.clone();
            self.vfs_rt.borrow_mut().clear_negative_account_caches();
            self.refresh_local_account_caches(&vfs).await;
        }
        to_json(&exec)
    }

    /// Fork locally in `LocalProcessTable` (ZERO network RPCs).
    pub async fn fork(&self, pid: u32, host: &str, empty_memory: bool) -> Result<String, JsValue> {
        let child = {
            let mut state = self.state.borrow_mut();
            let child = state
                .table
                .fork(host, pid, empty_memory, now_secs())
                .map_err(fail)?;
            if let Some(ep) = state.proc_account_epoch.get(&pid).copied() {
                state.proc_account_epoch.insert(child.pid, ep);
            }
            if let Some(ceil) = state.explicit_proc_scope_ceilings.get(&pid).cloned() {
                state.explicit_proc_scope_ceilings.insert(child.pid, ceil);
            }
            // R6-M18 (#134): Always assign a fresh non-zero generation on fork so PID reuse
            // never aliases generation `0`.
            state.bump_proc_cred_gen(child.pid);
            child
        };
        if let Err(err) = self.proc_fork(pid, child.pid, 0) {
            let mut state = self.state.borrow_mut();
            let _ = state.table.exit(host, child.pid, 126, None, now_secs());
            let _ = state.table.waitpid(host, pid, child.pid as i32, 1);
            state.proc_account_epoch.remove(&child.pid);
            state.clear_proc_cred_tracking(child.pid);
            return Err(err);
        }
        let token = child
            .cred
            .remote
            .as_ref()
            .map(|r| r.token.clone())
            .unwrap_or_default();
        to_json(&json!({ "pid": child.pid, "token": token }))
    }

    /// Process exit: zombie + subreaper/init orphan reparenting + immediate remote token revoke
    /// only when the exiting process was the last live holder of a remote credential.
    pub async fn exit(
        &self,
        pid: u32,
        status: i32,
        signal: Option<u8>,
        host: &str,
    ) -> Result<String, JsValue> {
        let (has_live, token_before) = {
            let state = self.state.borrow();
            let proc = state
                .table
                .proc(pid)
                .filter(|p| p.owner_host == host)
                .ok_or_else(|| fail(Error::because(Errno::ESRCH, format!("no process {pid}"))))?;
            (
                proc.state != ProcState::Zombie,
                proc.cred.remote.as_ref().map(|r| r.token.clone()),
            )
        };
        if !has_live {
            return Err(fail(Errno::ESRCH.into()));
        }
        self.close_process_server_fds(pid).await;
        let outcome = {
            let mut state = self.state.borrow_mut();
            let out = state
                .table
                .exit(host, pid, status, signal, now_secs())
                .map_err(fail)?;
            state.clear_proc_cred_tracking(pid);
            for &kpid in &out.killed_pids {
                state.clear_proc_cred_tracking(kpid);
            }
            if out.host_reap {
                // Hold off PID 1 wildcard reaping while async cloud exit/revocation I/O is
                // in flight, then tighten back to the normal post-return grace window below.
                state
                    .table
                    .set_host_wait_grace(pid, now_ms().saturating_add(5_000));
            }
            if state
                .login_session
                .managed
                .as_ref()
                .is_some_and(|m| m.pid == pid)
            {
                state.login_session.managed = None;
                if let Some(startup) = &mut state.login_session.startup
                    && startup.pid == Some(pid)
                {
                    startup.observed_exit();
                }
            }
            out
        };
        self.cloud_exited(pid, token_before).await;
        for kpid in outcome.killed_pids {
            if kpid != pid {
                self.cloud_exited(kpid, None).await;
            }
        }
        revoke_remote_tokens_state(&self.state, outcome.revoked_tokens).await;
        if outcome.host_reap {
            let mut state = self.state.borrow_mut();
            if state
                .table
                .proc(pid)
                .is_some_and(|p| p.wait_owner == WaitOwner::Host && p.state == ProcState::Zombie)
            {
                state
                    .table
                    .set_host_wait_grace(pid, now_ms().saturating_add(350));
            }
        }
        Ok(json!({ "ppid": outcome.ppid, "host_reap": outcome.host_reap }).to_string())
    }

    /// Reap an ended direct child of PID 1 (ZERO network RPCs).
    pub async fn wait(&self, pid: u32, host: &str) -> Result<String, JsValue> {
        let mut state = self.state.borrow_mut();
        let cred = state.account.identity();
        let reaped = state
            .table
            .reap_init_child(host, &cred, pid)
            .map_err(fail)?;
        state.proc_account_epoch.remove(&pid);
        state.clear_proc_cred_tracking(pid);
        let _ = state.refresh_login_shutdown(now_secs());
        to_json(&reaped)
    }

    /// `wait4(2)` of parent `ppid` for child `pid` (or any child) (ZERO network RPCs).
    pub async fn waitchild(
        &self,
        ppid: u32,
        pid: Option<u32>,
        host: &str,
    ) -> Result<String, JsValue> {
        let selector = pid.map_or(-1, |p| p as i32);
        let mut state = self.state.borrow_mut();
        match state
            .table
            .waitpid(host, ppid, selector, kernel::proc_table::WNOHANG)
            .map_err(fail)?
        {
            WaitOutcome::Reaped(proc) => {
                state.proc_account_epoch.remove(&proc.pid);
                state.clear_proc_cred_tracking(proc.pid);
                let code = if proc.signal.is_some() {
                    128 + i32::from(proc.signal.unwrap_or(0))
                } else {
                    (proc.status >> 8) & 0xff
                };
                Ok(json!({
                    "pid": proc.pid,
                    "ppid": ppid,
                    "status": proc.status,
                    "code": code,
                    "signal": proc.signal,
                })
                .to_string())
            }
            WaitOutcome::Event { pid, status } => Ok(json!({
                "pid": pid,
                "ppid": ppid,
                "status": status,
            })
            .to_string()),
            WaitOutcome::Pending => Err(fail(Errno::EAGAIN.into())),
        }
    }

    /// `kill(2)`: 100% local in `LocalProcessTable` (revokes remote token only if `SIGKILL` ended
    /// the last live holder of a remote credential).
    pub async fn kill(
        &self,
        pid: i32,
        signal: Option<u8>,
        from: Option<u32>,
        host: &str,
    ) -> Result<String, JsValue> {
        let sig = signal.unwrap_or(SIGTERM);
        let target_str = pid.to_string();
        let target = Target::of(&target_str);
        let (deliveries, revoked, host_killed) = {
            let mut state = self.state.borrow_mut();
            let caller_cred = if let Some(from_pid) = from {
                state
                    .table
                    .proc(from_pid)
                    .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                    .ok_or_else(|| {
                        fail(Error::because(
                            Errno::ESRCH,
                            format!("no process {from_pid}"),
                        ))
                    })?
                    .cred
                    .identity
                    .clone()
            } else {
                state.account.identity()
            };
            let (deliveries, revoked) = state
                .table
                .kill_with_revocations(&caller_cred, from, target, sig, now_secs())
                .map_err(fail)?;
            let mut host_killed = Vec::new();
            for d in &deliveries {
                if d.killed
                    && state.table.proc(d.pid).is_some_and(|p| {
                        p.wait_owner == WaitOwner::Host && p.state == ProcState::Zombie
                    })
                {
                    // Protect host-owned zombies from premature PID 1 wildcard reaping while
                    // async cloud revocation I/O is in flight.
                    state
                        .table
                        .set_host_wait_grace(d.pid, now_ms().saturating_add(5_000));
                    host_killed.push(d.pid);
                }
            }
            (deliveries, revoked, host_killed)
        };
        for d in deliveries {
            if d.killed {
                {
                    let mut state = self.state.borrow_mut();
                    let was_managed = state
                        .login_session
                        .managed
                        .as_ref()
                        .is_some_and(|m| m.pid == d.pid);
                    if was_managed {
                        state.login_session.managed = None;
                        if let Some(startup) = state.login_session.startup.as_mut() {
                            startup.observed_exit();
                        }
                    }
                }
                self.cloud_exited(d.pid, None).await;
            }
        }
        revoke_remote_tokens_state(&self.state, revoked).await;
        if !host_killed.is_empty() {
            let mut state = self.state.borrow_mut();
            let grace = now_ms().saturating_add(350);
            for pid in host_killed {
                if state.table.proc(pid).is_some_and(|p| {
                    p.wait_owner == WaitOwner::Host && p.state == ProcState::Zombie
                }) {
                    state.table.set_host_wait_grace(pid, grace);
                }
            }
        }
        Ok("null".into())
    }

    /// Invoke a process lifecycle operation locally in `LocalProcessTable` (ZERO network RPCs).
    pub async fn process_call(&self, pid: u32, call: &str, host: &str) -> Result<String, JsValue> {
        let call: Call = parse(call, "process call")?;
        let val = self
            .eval_local_process_call(pid, host, call)
            .await
            .map_err(fail)?;
        Ok(val.to_string())
    }

    /// Bootstrap a pipeline's session/pgid locally before guest code starts (ZERO network RPCs).
    pub async fn session(&self, pids: &str, host: &str) -> Result<String, JsValue> {
        let pids: Vec<u32> = parse(pids, "session processes")?;
        let mut state = self.state.borrow_mut();
        let _sid = state.table.bootstrap_session(host, &pids).map_err(fail)?;
        let mut rows = Vec::with_capacity(pids.len());
        for pid in pids {
            if let Some(p) = state.table.proc(pid) {
                rows.push(json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "pgid": p.pgid,
                    "sid": p.sid,
                    "uid": p.cred.identity.id,
                    "ctty": p.ctty.unwrap_or(0),
                }));
            }
        }
        Ok(Value::Array(rows).to_string())
    }

    /// Poll visible local processes (`hidepid=invisible`, ZERO network RPCs).
    pub async fn poll(&self, pids: &str) -> Result<String, JsValue> {
        let pids: Vec<u32> = parse(pids, "pids")?;
        if pids.len() > PROC_POLL_MAX {
            return Err(fail(Error::because(
                Errno::E2BIG,
                format!("at most {PROC_POLL_MAX} processes at a time"),
            )));
        }
        let state = self.state.borrow();
        let cred = state.account.identity();
        let procs = state.table.poll(&cred, &pids);
        to_json(&procs)
    }

    /// Record controlling terminal & tty fds for a local process (ZERO network RPCs).
    pub fn terminal(&self, pid: u32, tty: u32, fds: &str, host: &str) -> Result<(), JsValue> {
        let fds: Vec<u32> = parse(fds, "terminal descriptors")?;
        if fds.len() > 256 {
            return Err(fail(Errno::E2BIG.into()));
        }
        self.state
            .borrow_mut()
            .table
            .set_tty(host, pid, tty, fds)
            .map_err(fail)
    }

    /// Start local PID 1 (`init`) under local `InitOwner` fence (ZERO network RPCs).
    pub async fn boot_init(&self, owner: &str, token: &str, host: &str) -> Result<String, JsValue> {
        let owner: InitOwner = parse(owner, "init owner")?;
        if owner.proof.len() != 64
            || !owner.proof.bytes().all(|c| c.is_ascii_hexdigit())
            || token.len() != 64
            || !token.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(fail(Errno::EINVAL.into()));
        }
        let now = now_secs();
        let proof_hash = sha256_hex(&owner.proof);
        let token_hash = sha256_hex(token);
        let is_cloud_root = {
            let rt = self.vfs_rt.borrow();
            rt.mounted_root
                .as_ref()
                .is_some_and(|m| m.fstype == "cloudfs")
        };
        {
            let mut state = self.state.borrow_mut();
            state
                .init_state
                .apply(
                    &InitAction::Start {
                        owner,
                        token: token.into(),
                    },
                    &proof_hash,
                    now,
                )
                .map_err(fail)?;
            state.init_state.start(&token_hash).map_err(fail)?;
            let _ = state.table.boot_init(host, now);
            // Update PID 1's owner_host to this host so `init` Worker can call waitpid/sync.
            let _ = state.table.set_tty(host, INIT, 0, Vec::new());
            state.cloud_root_active = is_cloud_root;
            state.table.set_init_cloud_access(is_cloud_root);
            let ep = state.account_epoch;
            state.proc_account_epoch.insert(INIT, ep);
        }
        let _ = self.proc_set_creds(INIT, 0, 0, vec![0], None, is_cloud_root);
        let init_path = {
            let (stage, vfs, active_init) = {
                let rt = self.vfs_rt.borrow();
                let from_cmdline = rt
                    .active_boot_entry
                    .as_ref()
                    .map(|e| abi::boot::parse_init_from_cmdline(&e.cmdline));
                (rt.boot_stage, rt.vfs.clone(), from_cmdline)
            };
            if stage == boot_stage::BootStage::Stage1
                && self
                    .with_proc_scope(INIT, vfs.statat(INIT, vfs::StartAnchor::Root, "/init", true))
                    .await
                    .is_ok_and(|st| st.kind() == abi::S_IFREG && (st.mode & 0o111) != 0)
            {
                "/init".to_string()
            } else {
                active_init.unwrap_or_else(|| "/usr/bin/init".to_string())
            }
        };
        let init_image = self
            .resolve_init_exec(&init_path)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let mut reply = json!({
            "pid": INIT,
            "ppid": 0,
            "token": "",
            "path": init_path,
            "membership": { "pid": INIT, "ppid": 0, "pgid": INIT, "sid": INIT, "uid": 0, "ctty": 0 }
        });
        if let (Some(dst), Some(src)) = (reply.as_object_mut(), init_image.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        Ok(reply.to_string())
    }

    /// Reconcile local processes owned by `host` and acknowledge delivered signals (ZERO network RPCs).
    pub async fn sync(&self, host: &str, acknowledgements: &str) -> Result<String, JsValue> {
        let acknowledgements: BTreeMap<u32, Vec<u64>> = serde_json::from_str(acknowledgements)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let mut state = self.state.borrow_mut();
        let host_pids: Vec<u32> = state
            .table
            .all_pids()
            .into_iter()
            .filter(|&pid| state.table.proc(pid).is_some_and(|p| p.owner_host == host))
            .collect();
        let mut rows = Vec::with_capacity(host_pids.len());
        for pid in host_pids {
            if let Some(seqs) = acknowledgements.get(&pid)
                && !seqs.is_empty()
            {
                let _ = state.table.ack_signals(host, pid, seqs);
            }
            if let Some(p) = state.table.proc(pid) {
                let mut row = serde_json::to_value(p.to_abi_proc())
                    .map_err(|error| JsValue::from_str(&error.to_string()))?;
                let (eff_frozen, freeze_gen) = state
                    .table
                    .cgroups()
                    .get(&p.cgroup)
                    .map(|g| (g.effective_freeze_requested(), g.freeze_gen))
                    .unwrap_or((false, 0));
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("frozen".into(), json!(eff_frozen));
                    obj.insert("freeze_gen".into(), json!(freeze_gen));
                }
                rows.push(row);
            }
        }
        to_json(&rows)
    }

    /// Authoritative local `(pid, ppid)` (ZERO network RPCs).
    pub async fn getpid(&self, pid: u32) -> Result<String, JsValue> {
        let state = self.state.borrow();
        let proc = state
            .table
            .proc(pid)
            .ok_or_else(|| fail(Error::from(Errno::ESRCH)))?;
        Ok(json!({ "pid": proc.pid, "ppid": proc.ppid }).to_string())
    }

    /// Return a hosted process's local credential snapshot (ZERO network RPCs).
    /// Return a local process's effective credentials using authoritative local `/etc/sudoers`
    /// and `(uid, sid)` timestamp evaluation (ZERO network RPCs).
    pub async fn getcreds_proc(&self, pid: u32, host: &str) -> Result<String, JsValue> {
        let (uid, gid, groups, cloud_access, has_remote, default_home, default_shell, signed_in) = {
            let state = self.state.borrow();
            let proc = state
                .table
                .proc(pid)
                .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
            (
                proc.cred.identity.id,
                proc.cred.identity.group,
                proc.cred
                    .identity
                    .groups
                    .iter()
                    .copied()
                    .collect::<Vec<u32>>(),
                proc.cred.cloud_access,
                proc.cred.remote.is_some(),
                if proc.cred.identity.id == 0 {
                    "/root".to_string()
                } else {
                    state.account.home.clone()
                },
                state.account.shell.clone(),
                state.account.signed_in,
            )
        };
        let vfs = self.vfs_rt.borrow().vfs.clone();
        if let Ok(mut val) = self
            .eval_local_account_call(&vfs, pid, None, false, Call::Getcreds)
            .await
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("shell".into(), json!(default_shell));
            obj.insert("cloud_access".into(), json!(cloud_access));
            obj.insert("has_remote".into(), json!(has_remote));
            return Ok(val.to_string());
        }
        let rt = self.vfs_rt.borrow();
        let user = rt.uid_names.get(&uid).cloned().unwrap_or_else(|| {
            if uid == 0 {
                "root".into()
            } else if uid == 65534 {
                "nobody".into()
            } else {
                uid.to_string()
            }
        });
        let group = rt.gid_names.get(&gid).cloned().unwrap_or_else(|| {
            if gid == 0 {
                "root".into()
            } else if gid == 65534 {
                "nogroup".into()
            } else {
                gid.to_string()
            }
        });
        let group_names: Vec<String> = groups
            .iter()
            .map(|&g| {
                rt.gid_names.get(&g).cloned().unwrap_or_else(|| {
                    if g == 0 {
                        "root".into()
                    } else if g == 65534 {
                        "nogroup".into()
                    } else {
                        g.to_string()
                    }
                })
            })
            .collect();
        Ok(json!({
            "uid": uid,
            "gid": gid,
            "groups": groups,
            "user": user,
            "group": group,
            "group_names": group_names,
            "home": default_home,
            "shell": default_shell,
            "signed_in": signed_in,
            "can_sudo": uid == 0,
            "sudo_active": uid == 0,
            "cloud_access": cloud_access,
            "has_remote": has_remote,
        })
        .to_string())
    }

    /// Local linear-memory reservation (`resources-v1`, ZERO network RPCs).
    /// Always dispatches OOM/watch `CgroupEffectBatch` actions even when admission returns an error.
    pub fn reserve_memory(&self, pid: u32, bytes: u64, host: &str) -> Result<(), JsValue> {
        let (res, batch) = self
            .state
            .borrow_mut()
            .table
            .reserve_memory_with_effects(host, pid, bytes, true, now_secs());
        if !batch.is_empty() {
            self.dispatch_cgroup_effects_sync(&batch);
            if !batch.revoked_tokens.is_empty() {
                let mut rev_only = CgroupEffectBatch::default();
                rev_only.revoked_tokens = batch.revoked_tokens;
                self.state
                    .borrow_mut()
                    .pending_cgroup_effects
                    .merge(rev_only);
            }
        }
        res.map_err(fail)
    }

    /// Install an optional JS host callback invoked whenever `CgroupEffectBatch` produces
    /// host-visible signals, freeze/thaw transitions, scheduler invalidations, or OOM kills.
    pub fn set_cgroup_effect_handler(&self, cb: Option<js_sys::Function>) {
        *self.cgroup_effect_handler.borrow_mut() = cb;
    }

    /// Record a guest Worker acknowledging quiescence (`parked = true`) or resume (`parked = false`)
    /// for `cgroup.freeze`, updating `cgroup.events frozen` once all live subtree tasks park.
    pub async fn ack_freeze(
        &self,
        pid: u32,
        freeze_gen: u64,
        parked: bool,
    ) -> Result<(), JsValue> {
        let batch = {
            let mut state = self.state.borrow_mut();
            state
                .table
                .ack_freeze(pid, freeze_gen, parked)
                .map_err(fail)?
        };
        self.apply_cgroup_effects(batch).await;
        Ok(())
    }

    /// Request a bounded CPU execution slice for `pid` from the hierarchical `CgroupScheduler`.
    pub fn request_cpu_slice(&self, pid: u32, quantum_usec: u64) -> Result<String, JsValue> {
        let now_usec = now_ms().saturating_mul(1_000);
        let decision = self
            .state
            .borrow_mut()
            .table
            .request_cpu_slice(pid, now_usec, quantum_usec)
            .map_err(fail)?;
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

    /// Account executed `(user_usec, system_usec)` for `pid` hierarchically into `cpu.stat`.
    pub fn account_cpu_execution(
        &self,
        pid: u32,
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
    ) -> Result<(), JsValue> {
        let now_usec = now_ms().saturating_mul(1_000);
        self.state
            .borrow_mut()
            .table
            .account_cpu_execution(pid, user_usec, system_usec, reserved_slice_usec, now_usec)
            .map_err(fail)
    }

    /// Local credential update / privilege drop (`docs/architecture/contract.md` §2.4).
    /// Dropping local privilege clears any ambient remote credential unless an explicit lower
    /// remote credential is supplied, immediately revoking any dropped token via `ServiceAuth v2`.
    pub async fn set_proc_cred(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        explicit_remote_json: Option<String>,
        host: &str,
    ) -> Result<String, JsValue> {
        let explicit_remote: Option<RemoteCredRef> = explicit_remote_json
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "null")
            .map(|s| parse(s, "explicit remote cred"))
            .transpose()?;
        let mut gset: BTreeSet<u32> = groups.iter().copied().collect();
        gset.insert(gid);
        let identity = Identity {
            id: uid,
            group: gid,
            groups: gset,
        };
        let (revoked, next_token, next_cloud) = {
            let mut state = self.state.borrow_mut();
            // F3-01: Untrusted HostAdapter `set_proc_cred` can NEVER escalate a non-root process
            // to uid 0, forge a remote credential with `cloud_access: true`, or bind remote uid 0.
            let prev = state
                .table
                .proc(pid)
                .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
            let prev_uid = prev.cred.identity.id;
            if prev_uid != 0 && uid == 0 {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "unprivileged process cannot elevate to uid 0",
                )));
            }
            if let Some(ref rem) = explicit_remote
                && (rem.cloud_access || (prev_uid != 0 && rem.uid == 0))
            {
                return Err(fail(Error::because(
                    Errno::EPERM,
                    "set_proc_cred cannot supply remote cloud_access or root credentials",
                )));
            }
            // R6-H14 / R6-H12 / R7-H15 (#134): Reject malformed `rem.scope` (inactive `volume_ids`
            // with `volumes == false`) and validate the normalized intersection against the full
            // effective process scope ceiling BEFORE calling `table.set_cred`, narrowing ceilings,
            // or publishing to VFS.
            let eff_cap = state.effective_proc_scope_cap(pid);
            if let Some(ref rem) = explicit_remote {
                validate_explicit_remote_against_ceiling(eff_cap.as_ref(), &rem.scope)
                    .map_err(fail)?;
            }
            let explicit_ceiling = explicit_remote.as_ref().map(|r| {
                let normalized = match eff_cap.as_ref() {
                    Some(cap) => kernel::proc_table::intersect_remote_scope(cap, &r.scope),
                    None => r.scope.clone(),
                };
                ceiling_scope_preserving_requested_epoch(&normalized, None)
            });
            let rev = state
                .table
                .set_cred(host, pid, identity.clone(), explicit_remote)
                .map_err(fail)?;
            for tok in &rev {
                state.stripped_control_tokens.remove(tok);
            }
            if let Some(ceil) = explicit_ceiling {
                state.narrow_explicit_proc_scope_ceiling(pid, ceil);
            } else {
                state.bump_proc_cred_gen(pid);
            }
            let proc = state
                .table
                .proc(pid)
                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
            (
                rev,
                proc.cred.remote.as_ref().map(|r| r.token.clone()),
                proc.cred.cloud_access,
            )
        };
        let _ = self.proc_set_creds(
            pid,
            uid,
            gid,
            identity.groups.into_iter().collect(),
            next_token.clone(),
            next_cloud,
        );
        revoke_remote_tokens_state(&self.state, revoked).await;
        Ok(json!({
            "pid": pid,
            "uid": uid,
            "gid": gid,
            "cloud_access": next_cloud,
            "has_remote": next_token.is_some(),
        })
        .to_string())
    }

    /// Local cgroup v2 policy operations (ZERO network RPCs except `io.max` push when remote
    /// attached or `cgroup.kill` revoking remote tokens).
    pub async fn cgroup_create(&self, path: &str) -> Result<String, JsValue> {
        let mut state = self.state.borrow_mut();
        let cred = state.account.identity();
        state
            .table
            .cgroup_create(&cred, None, path, None, None)
            .map_err(fail)?;
        Ok("null".into())
    }

    pub async fn cgroup_set(&self, path: &str, key: &str, value: &str) -> Result<String, JsValue> {
        let batch = {
            let mut state = self.state.borrow_mut();
            let cred = state.account.identity();
            state
                .table
                .cgroup_set_effects(&cred, path, key, value, now_secs())
                .map_err(fail)?
        };
        self.apply_cgroup_effects(batch).await;
        Ok("null".into())
    }

    pub async fn cgroup_attach(&self, pid: u32, path: &str) -> Result<String, JsValue> {
        let (batch, norm, remote_tok) = {
            let mut state = self.state.borrow_mut();
            let cred = state.account.identity();
            let batch = state
                .table
                .cgroup_attach_effects(&cred, pid, path)
                .map_err(fail)?;
            let norm = normalize_cgroup_path(path).unwrap_or_else(|_| path.to_string());
            let tok = state
                .table
                .proc(pid)
                .and_then(|p| p.cred.remote.as_ref().map(|r| r.token.clone()));
            (batch, norm, tok)
        };
        self.apply_cgroup_effects(batch).await;
        if let Some(token) = remote_tok {
            self.sync_remote_io_quota_for_token(&token, &norm).await;
        }
        Ok("null".into())
    }

    pub async fn cgroup_remove(&self, path: &str) -> Result<String, JsValue> {
        let batch = {
            let mut state = self.state.borrow_mut();
            let cred = state.account.identity();
            state.table.cgroup_remove_effects(&cred, path).map_err(fail)?
        };
        self.apply_cgroup_effects(batch).await;
        Ok("null".into())
    }

    pub async fn cgroup_stat(&self, path: &str) -> Result<String, JsValue> {
        let state = self.state.borrow();
        let val = state.table.cgroup_stat(path).map_err(fail)?;
        Ok(val.to_string())
    }

    pub async fn cgroup_list(&self, path: &str) -> Result<String, JsValue> {
        let state = self.state.borrow();
        let list = state.table.cgroup_list(path);
        to_json(&list)
    }

    /// Negotiate `ServiceAuth` protocol version (`Hello` -> `Welcome` or `EPROTONOSUPPORT` without
    /// auto-reload, Contract §2.10).
    pub async fn service_auth_hello(
        &self,
        versions_json: Option<String>,
    ) -> Result<String, JsValue> {
        let versions: Vec<u32> = match versions_json.as_deref() {
            Some(s) if !s.is_empty() => parse(s, "versions")?,
            _ => vec![auth_v2::VERSION],
        };
        let resp = service_auth_request(&auth_v2::Request::Hello(Hello {
            boundary: Boundary::ServiceAuth,
            versions,
        }))
        .await
        .map_err(fail)?;
        to_json(&resp)
    }

    /// Explicitly attach this instance to `ServiceAuth v2`.
    pub async fn service_auth_attach(&self) -> Result<String, JsValue> {
        let (instance_id, _) = ensure_remote_attached_state(&self.state)
            .await
            .map_err(fail)?;
        let epoch = self.state.borrow().host_epoch;
        Ok(json!({
            "version": auth_v2::VERSION,
            "instance_id": instance_id,
            "host_epoch": epoch,
        })
        .to_string())
    }

    /// Explicitly mint and bind a `ServiceAuth v2` remote credential to local process `pid`.
    /// Strictly enforces local vs remote authority separation (Contract v2 §2.4):
    /// - Signed out of Cloud -> `ENOTCONN` (0 network RPCs).
    /// - Local `sudo` / `uid 0` NEVER elevates remote authority (`sudo` is ALWAYS `false` on
    ///   `MintServiceCred`, and scope is capped to the active `CloudSession.scope`).
    pub async fn mint_remote_cred(
        &self,
        pid: u32,
        scope_json: Option<String>,
        sudo: bool,
        host: &str,
    ) -> Result<String, JsValue> {
        if sudo {
            return Err(fail(Error::because(
                Errno::EPERM,
                "local sudo cannot mint elevated remote credentials",
            )));
        }
        let (requested_scope, explicit_scope_provided): (RemoteScope, bool) =
            match scope_json.as_deref() {
                Some(s) if !s.is_empty() && s != "null" => (parse(s, "remote scope")?, true),
                _ => (RemoteScope::full(), false),
            };
        let (cgroup, io_at_mint, proc_uid, scope_cap, cred_gen_before, cs, generation) = {
            let state = self.state.borrow();
            let cs = state.cloud_session.clone().ok_or_else(|| {
                fail(Error::because(
                    Errno::ENOTCONN,
                    "not signed into Cloud; remote credentials unavailable",
                ))
            })?;
            if cs.revoked
                || cs.login_generation != state.account_epoch
                || cs.local_uid != state.account.uid
            {
                return Err(fail(Error::because(
                    Errno::EACCES,
                    "cloud session tokens were revoked; sign in again",
                )));
            }
            let proc = state
                .table
                .proc(pid)
                .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
            if !proc.cred.cloud_access {
                return Err(fail(Error::because(
                    Errno::EACCES,
                    "process has no cloud access",
                )));
            }
            if proc.cred.identity.id == os_core::permissions::GUEST
                || proc.cred.identity.id != cs.local_uid
            {
                return Err(fail(Error::because(
                    Errno::EACCES,
                    "process local identity does not match active cloud session owner",
                )));
            }
            let io = state.table.cgroups().effective_io_limit(&proc.cgroup);
            (
                proc.cgroup.clone(),
                io,
                proc.cred.identity.id,
                state.effective_proc_scope_cap(pid),
                state.proc_cred_gen(pid),
                cs,
                state.cloud_session_gen,
            )
        };
        validate_remote_scope_well_formed(&requested_scope).map_err(fail)?;
        let unattenuated_session_eff = match &scope_cap {
            Some(cap) => {
                validate_remote_scope_well_formed(cap).map_err(fail)?;
                let eff = kernel::proc_table::intersect_remote_scope(&cs.scope, cap);
                if !intersection_preserves_volume_pin(&cs.scope, cap, &eff) {
                    return Err(fail(Error::because(
                        Errno::EACCES,
                        "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                    )));
                }
                eff
            }
            None => cs.scope.clone(),
        };
        let session_capped =
            kernel::proc_table::intersect_remote_scope(&requested_scope, &cs.scope);
        let effective_scope = match &scope_cap {
            Some(cap) => kernel::proc_table::intersect_remote_scope(&session_capped, cap),
            None => session_capped,
        };
        if effective_scope.is_empty() {
            return Err(fail(Error::because(
                Errno::EACCES,
                "service cloud_scope forbids requested remote access",
            )));
        }
        // R6-H12 / R7-H14 / R8-H3 (#134): Reject attenuations that erase a non-empty positive
        // `volume_ids` pin from either side while retaining control-plane or registry caps.
        if !intersection_preserves_volume_pin(
            &unattenuated_session_eff,
            &requested_scope,
            &effective_scope,
        ) {
            return Err(fail(Error::because(
                Errno::EACCES,
                "cannot drop positive volume_ids pin while retaining control-plane capabilities",
            )));
        }
        let (instance_id, host_proof) = ensure_remote_attached_state(&self.state)
            .await
            .map_err(fail)?;
        let resp = service_auth_request(&auth_v2::Request::MintServiceCred(MintServiceCred {
            instance_id: instance_id.clone(),
            host_proof: host_proof.clone(),
            scope: effective_scope.clone(),
            cloud_access: effective_scope.cloud_fs,
            umask: 0o022,
            cgroup: Some(cgroup.clone()),
            generation: None,
            sudo: false,
            rbps: io_at_mint.read,
            wbps: io_at_mint.write,
        }))
        .await
        .map_err(fail)?;
        let issued = match resp {
            auth_v2::Response::Cred(c) => c,
            _ => return Err(fail(Error::because(Errno::EIO, "unexpected cred reply"))),
        };
        if issued.uid != cs.cloud_uid
            || !issued_scope_fits(&effective_scope, None, &issued.scope)
            || drops_positive_volume_pin_with_control_caps(&effective_scope, &issued.scope)
        {
            revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
            return Err(fail(Error::because(
                Errno::EACCES,
                "cloud session identity changed during credential mint",
            )));
        }
        let rem = RemoteCredRef {
            token: issued.token.clone(),
            uid: issued.uid,
            gid: issued.gid,
            groups: issued.groups.clone(),
            instance_id: issued.instance_id.clone(),
            lineage: issued.lineage.clone(),
            cloud_access: issued.cloud_access && effective_scope.cloud_fs,
            scope: issued.scope.clone(),
        };
        let bind_res = {
            let mut state = self.state.borrow_mut();
            if state.cloud_session_gen != generation
                || state.cloud_session.as_ref().is_none_or(|cur| {
                    cur.revoked
                        || cur.cloud_uid != cs.cloud_uid
                        || cur.login_generation != state.account_epoch
                        || cur.local_uid != state.account.uid
                })
            {
                Err(Error::from(Errno::ENOTCONN))
            } else {
                let eff_cap_now = state.effective_proc_scope_cap(pid);
                let current_proc = state
                    .table
                    .proc(pid)
                    .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                    .map(|p| {
                        (
                            p.cred.cloud_access
                                && issued_scope_fits(&cs.scope, eff_cap_now.as_ref(), &issued.scope)
                                && eff_cap_now.as_ref().is_none_or(|cap| {
                                    !drops_positive_volume_pin_with_control_caps(cap, &issued.scope)
                                }),
                            p.cred.identity.clone(),
                            p.cgroup.clone(),
                        )
                    });
                match current_proc {
                    None => Err(Error::from(Errno::ESRCH)),
                    Some(_) if state.proc_cred_gen(pid) != cred_gen_before => {
                        Err(Error::from(Errno::ESTALE))
                    }
                    Some((cloud_now, cur_id, _)) if !cloud_now || cur_id.id != proc_uid => {
                        Err(Error::because(
                            Errno::EACCES,
                            "process credentials changed during remote credential mint",
                        ))
                    }
                    Some((_, cur_id, cur_cg)) => state
                        .table
                        .set_cred(host, pid, cur_id.clone(), Some(rem.clone()))
                        .map(|rev| {
                            for tok in &rev {
                                state.stripped_control_tokens.remove(tok);
                            }
                            state.stripped_control_tokens.remove(&rem.token);
                            if explicit_scope_provided
                                || !scope_matches_effective(&rem.scope, &unattenuated_session_eff)
                            {
                                state.narrow_explicit_proc_scope_ceiling(
                                    pid,
                                    ceiling_scope_preserving_requested_epoch(
                                        &rem.scope,
                                        requested_scope.policy_epoch,
                                    ),
                                );
                            } else {
                                state.bump_proc_cred_gen(pid);
                            }
                            let actual_cloud =
                                state.table.proc(pid).is_some_and(|p| p.cred.cloud_access);
                            (rev, cur_id, cur_cg, actual_cloud)
                        }),
                }
            }
        };
        let (revoked, local_id, active_cg, actual_cloud) = match bind_res {
            Ok(tuple) => tuple,
            Err(err) => {
                revoke_remote_tokens_state(&self.state, vec![rem.token]).await;
                return Err(fail(err));
            }
        };
        let _ = self.proc_set_creds(
            pid,
            local_id.id,
            local_id.group,
            local_id.groups.into_iter().collect(),
            Some(rem.token.clone()),
            actual_cloud,
        );
        revoke_remote_tokens_state(&self.state, revoked).await;
        if active_cg != cgroup {
            self.sync_remote_io_quota_for_token(&rem.token, &active_cg)
                .await;
        }
        let st = self.state.borrow();
        if st.cloud_session_gen != generation
            || st
                .table
                .proc(pid)
                .and_then(|p| p.cred.remote.as_ref())
                .is_none_or(|r| r.token != rem.token)
        {
            return Err(fail(Errno::ESTALE.into()));
        }
        Ok(json!({
            "uid": rem.uid,
            "gid": rem.gid,
            "groups": rem.groups,
            "instance_id": rem.instance_id,
            "lineage": rem.lineage,
            "cloud_access": actual_cloud,
            "scope": rem.scope,
        })
        .to_string())
    }

    /// Explicitly attach a remote device driver (`archive`, `media`, `present`, `snd`) into `/dev`
    /// only after authenticating a `ServiceAuth v2` credential whose scope authorizes `driver`
    /// (`docs/architecture/contract.md` §2.7).
    pub async fn attach_remote_device(
        &self,
        driver: &str,
        pid: Option<u32>,
        host: &str,
    ) -> Result<String, JsValue> {
        let session_gen = self.state.borrow().cloud_session_gen;
        if !vfs::devfs::REMOTE_DEVICE_DRIVERS.contains(&driver) {
            return Err(fail(Errno::ENODEV.into()));
        }
        let scope_label = if let Some(p) = pid {
            let (existing, scope_cap) = {
                let state = self.state.borrow();
                let proc = state
                    .table
                    .proc(p)
                    .filter(|pr| pr.state != ProcState::Zombie && pr.owner_host == host)
                    .ok_or_else(|| fail(Errno::ESRCH.into()))?;
                // R6-H14 (#134): Consult full `effective_proc_scope_cap(p)` (including persistent
                // `explicit_proc_scope_ceilings`), not `allowed_remote_scope` alone.
                (proc.cred.remote.clone(), state.effective_proc_scope_cap(p))
            };
            if let Some(ref cap) = scope_cap
                && !cap.allows_device(driver)
            {
                return Err(fail(Error::because(
                    Errno::EACCES,
                    format!("service cloud_scope does not permit /dev/{driver}"),
                )));
            }
            let rem = existing.ok_or_else(|| {
                fail(Error::because(
                    Errno::EACCES,
                    "remote device attachment requires a verified remote credential",
                ))
            })?;
            if !rem.scope.allows_device(driver) {
                return Err(fail(Error::because(
                    Errno::EACCES,
                    format!("remote credential scope does not permit /dev/{driver}"),
                )));
            }
            format!("service-auth-v2:{}:{driver}", rem.instance_id)
        } else {
            let (instance_id, host_proof) = ensure_remote_attached_state(&self.state)
                .await
                .map_err(fail)?;
            let req = auth_v2::Request::MintServiceCred(MintServiceCred {
                instance_id: instance_id.clone(),
                host_proof: host_proof.clone(),
                scope: RemoteScope {
                    cloud_fs: false,
                    devices: vec![driver.to_string()],
                    containers: false,
                    relay: false,
                    ..Default::default()
                },
                cloud_access: false,
                umask: 0o022,
                cgroup: None,
                generation: None,
                sudo: false,
                rbps: None,
                wbps: None,
            });
            let resp = service_auth_request(&req).await.map_err(fail)?;
            let issued = match resp {
                auth_v2::Response::Cred(c) => c,
                _ => return Err(fail(Errno::EIO.into())),
            };
            if !issued.scope.allows_device(driver) {
                revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
                return Err(fail(Errno::EACCES.into()));
            }
            revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
            format!("service-auth-v2:{instance_id}:{driver}")
        };

        if self.state.borrow().cloud_session_gen != session_gen {
            return Err(fail(Errno::ESTALE.into()));
        }
        let mode = match driver {
            "archive" | "media" => 0o666,
            _ => 0o755,
        };
        let dev_fs = Rc::clone(&self.vfs_rt.borrow().dev_fs);
        dev_fs
            .attach_remote(driver, mode, &scope_label)
            .map_err(|e| fail(Error::from(e)))?;
        self.state
            .borrow_mut()
            .attached_devices
            .insert(driver.to_string(), scope_label.clone());
        if driver == "snd" {
            self.mount_remote_cloud_dev(driver).await;
        }
        if self.state.borrow().cloud_session_gen != session_gen {
            return Err(fail(Errno::ESTALE.into()));
        }
        Ok(json!({ "driver": driver, "attached": true, "scope": scope_label }).to_string())
    }

    /// Detach a previously attached remote device driver from `/dev`.
    pub fn detach_remote_device(&self, driver: &str) -> Result<(), JsValue> {
        self.unmount_remote_cloud_dev(driver);
        let dev_fs = Rc::clone(&self.vfs_rt.borrow().dev_fs);
        dev_fs
            .detach_remote(driver)
            .map_err(|e| fail(Error::from(e)))?;
        self.state.borrow_mut().attached_devices.remove(driver);
        Ok(())
    }

    /// Cleanly detach this instance from `ServiceAuth v2`, revoking all remote credentials and
    /// releasing its host fence immediately.
    pub async fn detach_instance(&self) -> Result<String, JsValue> {
        let (gen_before, lock) = {
            let st = self.state.borrow();
            (st.cloud_session_gen, st.attachment_lock.clone())
        };
        let _guard = lock.lock().await;
        if self.state.borrow().cloud_session_gen != gen_before {
            return Err(fail(Errno::ESTALE.into()));
        }
        let (attached, prev_pending, instance_id, host_proof) = {
            let mut s = self.state.borrow_mut();
            let attached = s.remote_attached;
            let prev_pending = s.pending_detach;
            if attached {
                s.pending_detach = true;
            }
            (
                attached,
                prev_pending,
                s.instance_id.clone(),
                s.host_proof.clone(),
            )
        };
        if !attached {
            self.detach_all_remote_devices();
            return Ok(json!({ "detached": 0 }).to_string());
        }
        let resp = match service_auth_request(&auth_v2::Request::DetachInstance(DetachInstance {
            instance_id,
            host_proof,
        }))
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if self.state.borrow().cloud_session_gen == gen_before {
                    self.state.borrow_mut().pending_detach = prev_pending;
                }
                return Err(fail(err));
            }
        };
        if self.state.borrow().cloud_session_gen != gen_before {
            return Err(fail(Errno::ESTALE.into()));
        }
        let affected: Vec<(u32, Identity)> = {
            let mut s = self.state.borrow_mut();
            s.remote_attached = false;
            s.pending_detach = false;
            s.pending_revocations.clear();
            s.volume_tokens.clear();
            let mut list = Vec::new();
            for pid in s.table.all_pids() {
                if let Some(p) = s.table.proc(pid)
                    && p.state != ProcState::Zombie
                    && (p.cred.remote.is_some() || p.cred.cloud_access)
                {
                    list.push((pid, p.cred.identity.clone()));
                }
            }
            let tokens = s.table.active_remote_tokens();
            s.clear_all_remote_cred_tracking();
            for tok in tokens {
                s.retire_revoked_remote_token(&tok);
            }
            for &(pid, _) in &list {
                let _ = s.table.clear_remote_access(pid);
            }
            list
        };
        for (pid, id) in affected {
            let _ = self.proc_set_creds(
                pid,
                id.id,
                id.group,
                id.groups.into_iter().collect(),
                None,
                false,
            );
        }
        self.detach_all_remote_devices();
        to_json(&resp)
    }

    /// Renew this instance's remote lease and active tokens via `ServiceAuth v2` (chunked at
    /// `TOKENS_MAX`; no-op with 0 network requests when `!remote_attached`).
    pub async fn renew_instance(&self) -> Result<String, JsValue> {
        let (attached, instance_id, host_proof, active_tokens, snapshotted_holders, pending) = {
            let mut s = self.state.borrow_mut();
            if !s.remote_attached {
                return Ok(json!({ "attached": false }).to_string());
            }
            let pending = std::mem::take(&mut s.pending_revocations);
            // R7-H18 (#134): Snapshot `(pid, birth, token)` pre-`await` so any PID whose bearer
            // gets cleared by `clear_remote_for_refresh` while `RenewInstance` is in flight is
            // still revoked if the server reports that token revoked.
            let snapshotted_holders: Vec<(u32, u64, String)> = s
                .table
                .all_pids()
                .into_iter()
                .filter_map(|pid| {
                    let p = s.table.proc(pid)?;
                    let tok = p.cred.remote.as_ref().map(|r| r.token.clone())?;
                    Some((pid, p.birth(), tok))
                })
                .collect();
            (
                true,
                s.instance_id.clone(),
                s.host_proof.clone(),
                s.table
                    .active_remote_tokens()
                    .into_iter()
                    .chain(s.volume_tokens.iter().cloned())
                    .collect::<Vec<_>>(),
                snapshotted_holders,
                pending,
            )
        };
        if !attached {
            return Ok(json!({ "attached": false }).to_string());
        }
        if !pending.is_empty() {
            revoke_remote_tokens_state(&self.state, pending).await;
        }
        let mut all_revoked: Vec<String> = Vec::new();
        let mut last_lease = auth_v2::INSTANCE_LEASE_SECONDS;
        let chunks: Vec<Vec<String>> = if active_tokens.is_empty() {
            vec![Vec::new()]
        } else {
            active_tokens
                .chunks(auth_v2::TOKENS_MAX)
                .map(|c| c.to_vec())
                .collect()
        };
        for batch in chunks {
            let resp = service_auth_request(&auth_v2::Request::RenewInstance(RenewInstance {
                instance_id: instance_id.clone(),
                host_proof: host_proof.clone(),
                active_tokens: batch,
            }))
            .await
            .map_err(fail)?;
            if let auth_v2::Response::Renewed(res) = resp {
                last_lease = res.lease_seconds;
                all_revoked.extend(res.revoked);
            }
        }
        if !all_revoked.is_empty() {
            let affected: Vec<(u32, Identity)> = {
                let mut state = self.state.borrow_mut();
                let mut out = Vec::new();
                for tok in &all_revoked {
                    out.extend(
                        state.retire_revoked_remote_token_with_snapshot(tok, &snapshotted_holders),
                    );
                }
                out
            };
            for (pid, id) in affected {
                let _ = self.proc_set_creds(
                    pid,
                    id.id,
                    id.group,
                    id.groups.into_iter().collect(),
                    None,
                    false,
                );
            }
        }
        to_json(&auth_v2::Response::Renewed(auth_v2::RenewResult {
            version: auth_v2::VERSION,
            lease_seconds: last_lease,
            revoked: all_revoked,
        }))
    }
}

impl Kernel {
    pub(crate) fn detach_all_remote_devices(&self) {
        let drivers: Vec<String> = self
            .state
            .borrow_mut()
            .attached_devices
            .keys()
            .cloned()
            .collect();
        self.state.borrow_mut().attached_devices.clear();
        let dev_fs = Rc::clone(&self.vfs_rt.borrow().dev_fs);
        for driver in drivers {
            self.unmount_remote_cloud_dev(&driver);
            let _ = dev_fs.detach_remote(&driver);
        }
    }

    pub(crate) fn sync_vfs_proc_creds(&self, pid: u32) {
        let info = {
            let state = self.state.borrow();
            state.table.proc(pid).map(|p| {
                (
                    p.cred.identity.clone(),
                    p.cred.remote.as_ref().map(|r| r.token.clone()),
                    p.cred.cloud_access,
                )
            })
        };
        if let Some((id, tok, cloud)) = info {
            let _ = self.proc_set_creds(
                pid,
                id.id,
                id.group,
                id.groups.into_iter().collect(),
                tok,
                cloud,
            );
        }
    }
    pub(crate) fn apply_account_update(&self, account: LocalAccount) {
        let uid = account.uid;
        let gid = account.gid;
        let user = account.user.clone();
        let group = account.group.clone();
        let epoch = self.state.borrow().account_epoch;
        let hydrated_pids = self.state.borrow_mut().sync_account(account);
        if self.state.borrow().account_epoch != epoch {
            self.exports.close_relay();
        }
        {
            let mut rt = self.vfs_rt.borrow_mut();
            if !user.is_empty() {
                rt.uid_names.insert(uid, user);
                rt.remove_negative_uid(uid);
            }
            if !group.is_empty() {
                rt.gid_names.insert(gid, group);
                rt.remove_negative_gid(gid);
            }
        }
        for pid in hydrated_pids {
            self.sync_vfs_proc_creds(pid);
        }
    }

    pub(crate) async fn eval_local_process_call(
        &self,
        pid: u32,
        host: &str,
        call: Call,
    ) -> std::result::Result<Value, Error> {
        match call {
            Call::Getpid => {
                let state = self.state.borrow();
                let proc = state
                    .table
                    .proc(pid)
                    .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                    .ok_or(Errno::ESRCH)?;
                Ok(json!({ "pid": proc.pid, "ppid": proc.ppid }))
            }
            Call::Getpgid { pid: target } => {
                let state = self.state.borrow();
                let _pgid = state.table.getpgid(host, pid, target)?;
                let target_pid = if target == 0 { pid } else { target as u32 };
                let p = state.table.proc(target_pid).ok_or(Errno::ESRCH)?;
                Ok(json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "pgid": p.pgid,
                    "sid": p.sid,
                }))
            }
            Call::Getsid { pid: target } => {
                let state = self.state.borrow();
                let _sid = state.table.getsid(host, pid, target)?;
                let target_pid = if target == 0 { pid } else { target as u32 };
                let p = state.table.proc(target_pid).ok_or(Errno::ESRCH)?;
                Ok(json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "pgid": p.pgid,
                    "sid": p.sid,
                }))
            }
            Call::Setpgid { pid: target, pgid } => {
                let mut state = self.state.borrow_mut();
                state.table.setpgid(host, pid, target, pgid)?;
                let target_pid = if target == 0 { pid } else { target as u32 };
                let p = state.table.proc(target_pid).ok_or(Errno::ESRCH)?;
                Ok(json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "pgid": p.pgid,
                    "sid": p.sid,
                }))
            }
            Call::Setsid => {
                let mut state = self.state.borrow_mut();
                let sid = state.table.setsid(host, pid)?;
                let p = state.table.proc(pid).ok_or(Errno::ESRCH)?;
                Ok(json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "pgid": p.pgid,
                    "sid": sid,
                }))
            }
            Call::Prctl {
                option: 1001,
                value,
            } => {
                // Local primary-GID switch (`newgrp`): verify caller belongs to `target_gid`
                // in local `/etc/{passwd,group}`, update local cred, and drop ambient remote cred.
                let target_gid = value;
                let (cur_id, vfs) = {
                    let st = self.state.borrow();
                    let proc = st
                        .table
                        .proc(pid)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .ok_or(Errno::ESRCH)?;
                    (proc.cred.identity.clone(), self.vfs_rt.borrow().vfs.clone())
                };
                if !self
                    .verify_local_group_membership(&vfs, cur_id.id, target_gid)
                    .await?
                {
                    return Err(Error::because(
                        Errno::EPERM,
                        "not a member of requested local group",
                    ));
                }
                let mut next_groups = cur_id.groups.clone();
                next_groups.insert(target_gid);
                let next_id = Identity {
                    id: cur_id.id,
                    group: target_gid,
                    groups: next_groups.clone(),
                };
                let revoked = {
                    let mut st = self.state.borrow_mut();
                    st.table
                        .set_authenticated_cred(host, pid, next_id.clone(), None)?
                };
                revoke_remote_tokens_state(&self.state, revoked).await;
                let _ = self.proc_set_creds(
                    pid,
                    next_id.id,
                    next_id.group,
                    next_groups.into_iter().collect(),
                    None,
                    false,
                );
                Ok(json!({ "gid": target_gid }))
            }
            Call::Prctl { option, value } => {
                let res = self
                    .state
                    .borrow_mut()
                    .table
                    .prctl(host, pid, option, value)?;
                Ok(json!(res))
            }
            Call::ProcStopped { signal } => {
                self.state
                    .borrow_mut()
                    .table
                    .report_stopped(host, pid, signal)?;
                Ok(Value::Null)
            }
            Call::Waitpid {
                pid: selector,
                options,
            } => {
                let mut state = self.state.borrow_mut();
                let outcome = state
                    .table
                    .waitpid_at_ms(host, pid, selector, options, now_ms())?;
                match outcome {
                    WaitOutcome::Reaped(proc) => {
                        state.proc_account_epoch.remove(&proc.pid);
                        state.clear_proc_cred_tracking(proc.pid);
                        if pid == INIT {
                            state.init_state.reaped();
                        }
                        let code = if proc.signal.is_some() {
                            128 + i32::from(proc.signal.unwrap_or(0))
                        } else {
                            (proc.status >> 8) & 0xff
                        };
                        Ok(json!({
                            "pid": proc.pid,
                            "ppid": pid,
                            "status": proc.status,
                            "code": code,
                            "signal": proc.signal,
                        }))
                    }
                    WaitOutcome::Event { pid: cpid, status } => Ok(json!({
                        "pid": cpid,
                        "ppid": pid,
                        "status": status,
                        "stopped": status != 0xffff,
                        "continued": status == 0xffff,
                    })),
                    WaitOutcome::Pending => {
                        if options & kernel::proc_table::WNOHANG != 0 {
                            Ok(json!({ "nothing": true }))
                        } else {
                            Err(Errno::EAGAIN.into())
                        }
                    }
                }
            }
            Call::CgroupCreate {
                path,
                controllers,
                lifetime,
            } => {
                let mut state = self.state.borrow_mut();
                let cred = state
                    .table
                    .proc(pid)
                    .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                    .ok_or(Errno::ESRCH)?
                    .cred
                    .identity
                    .clone();
                state.table.cgroup_create(
                    &cred,
                    Some(pid),
                    &path,
                    controllers.as_deref(),
                    lifetime,
                )?;
                Ok(Value::Null)
            }
            Call::CgroupRemove { path } => {
                let batch = {
                    let mut state = self.state.borrow_mut();
                    let cred = state
                        .table
                        .proc(pid)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .ok_or(Errno::ESRCH)?
                        .cred
                        .identity
                        .clone();
                    state.table.cgroup_remove_effects(&cred, &path)?
                };
                self.apply_cgroup_effects(batch).await;
                Ok(Value::Null)
            }
            Call::CgroupSet { path, key, value } => {
                let batch = {
                    let mut state = self.state.borrow_mut();
                    let cred = state
                        .table
                        .proc(pid)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .ok_or(Errno::ESRCH)?
                        .cred
                        .identity
                        .clone();
                    state
                        .table
                        .cgroup_set_effects(&cred, &path, &key, &value, now_secs())?
                };
                self.apply_cgroup_effects(batch).await;
                Ok(Value::Null)
            }
            Call::CgroupAttach {
                pid: target_pid,
                path,
            } => {
                let (batch, norm, remote_tok) = {
                    let mut state = self.state.borrow_mut();
                    let cred = state
                        .table
                        .proc(pid)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .ok_or(Errno::ESRCH)?
                        .cred
                        .identity
                        .clone();
                    let batch = state.table.cgroup_attach_effects(&cred, target_pid, &path)?;
                    let norm = normalize_cgroup_path(&path).unwrap_or(path);
                    let tok = state
                        .table
                        .proc(target_pid)
                        .and_then(|p| p.cred.remote.as_ref().map(|r| r.token.clone()));
                    (batch, norm, tok)
                };
                self.apply_cgroup_effects(batch).await;
                if let Some(token) = remote_tok {
                    self.sync_remote_io_quota_for_token(&token, &norm).await;
                }
                Ok(Value::Null)
            }
            Call::CgroupStat { path } => self.state.borrow().table.cgroup_stat(&path),
            Call::CgroupList { path } => {
                let list = self.state.borrow().table.cgroup_list(&path);
                Ok(json!(list))
            }
            _ => Err(Errno::EPERM.into()),
        }
    }

    /// Apply every host-visible effect produced by a cgroup mutation (`cgroup.kill`,
    /// `cgroup.freeze`, `io.max`, `memory.max` OOM, `cgroup.procs` migration, or `rmdir`)
    /// strictly AFTER dropping `self.state` borrows so ZERO signals, freeze transitions,
    /// remote token revocations, or remote IO quota syncs are ever silently dropped.
    pub(crate) fn dispatch_cgroup_effects_sync(&self, batch: &CgroupEffectBatch) {
        if batch.is_empty() {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        if let Some(cb) = self.cgroup_effect_handler.borrow().clone()
            && (!batch.signals.is_empty()
                || !batch.freeze_transitions.is_empty()
                || batch.scheduler_dirty
                || !batch.oom_kills.is_empty())
        {
            let payload = json!({
                "signals": batch
                    .signals
                    .iter()
                    .map(|s| json!({ "pid": s.pid, "signal": s.signal, "killed": s.killed }))
                    .collect::<Vec<_>>(),
                "freeze_transitions": batch
                    .freeze_transitions
                    .iter()
                    .map(|f| json!({
                        "pid": f.pid,
                        "cgroup": f.cgroup,
                        "frozen": f.frozen,
                        "freeze_gen": f.freeze_gen,
                    }))
                    .collect::<Vec<_>>(),
                "scheduler_dirty": batch.scheduler_dirty,
                "oom_kills": batch
                    .oom_kills
                    .iter()
                    .map(|o| json!({
                        "cgroup_path": o.cgroup_path,
                        "victim_pid": o.victim_pid,
                        "usage_bytes": o.usage_bytes,
                        "limit_bytes": o.limit_bytes,
                    }))
                    .collect::<Vec<_>>(),
            })
            .to_string();
            let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(&payload));
        }
    }

    pub(crate) async fn apply_cgroup_effects(&self, batch: CgroupEffectBatch) {
        if batch.is_empty() {
            return;
        }
        self.dispatch_cgroup_effects_sync(&batch);

        for d in &batch.signals {
            if d.killed {
                {
                    let mut state = self.state.borrow_mut();
                    let was_managed = state
                        .login_session
                        .managed
                        .as_ref()
                        .is_some_and(|m| m.pid == d.pid);
                    if was_managed {
                        state.login_session.managed = None;
                        if let Some(startup) = state.login_session.startup.as_mut() {
                            startup.observed_exit();
                        }
                    }
                }
                self.cloud_exited(d.pid, None).await;
            }
        }
        if !batch.revoked_tokens.is_empty() {
            revoke_remote_tokens_state(&self.state, batch.revoked_tokens).await;
        }
        let mut synced_paths = BTreeSet::new();
        for io in &batch.io_policy_changes {
            if synced_paths.insert(io.path.clone()) {
                self.sync_remote_io_quota_subtree(&io.path).await;
            }
        }
    }

    pub(crate) async fn drain_pending_cgroup_effects(&self) {
        let batch = {
            let mut state = self.state.borrow_mut();
            std::mem::take(&mut state.pending_cgroup_effects)
        };
        if !batch.is_empty() {
            self.apply_cgroup_effects(batch).await;
        }
    }

    /// Compute the strictest (minimum finite `rbps`/`wbps`/`riops`/`wiops`) `io.max` policy across ALL live
    /// processes holding `token` (F3-04: prevents moving one holder to `/user` from clearing a
    /// shared token's active limit).
    fn effective_token_io_quota(
        &self,
        token: &str,
        fallback_cg: &str,
    ) -> (String, kernel::resource::IoLimit) {
        let s = self.state.borrow();
        let mut found_any = false;
        let mut min_read: Option<u64> = None;
        let mut min_write: Option<u64> = None;
        let mut min_read_iops: Option<u64> = None;
        let mut min_write_iops: Option<u64> = None;
        let mut best_cg: Option<String> = None;
        let mut best_restricted = false;

        for pid in s.table.all_pids() {
            let Some(p) = s.table.proc(pid) else {
                continue;
            };
            if p.state == ProcState::Zombie {
                continue;
            }
            if p.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(token) {
                continue;
            }
            found_any = true;
            let lim = s.table.cgroups().effective_io_limit(&p.cgroup);
            if let Some(r) = lim.read {
                min_read = Some(min_read.map_or(r, |cur| cur.min(r)));
            }
            if let Some(w) = lim.write {
                min_write = Some(min_write.map_or(w, |cur| cur.min(w)));
            }
            if let Some(ri) = lim.riops {
                min_read_iops = Some(min_read_iops.map_or(ri, |cur| cur.min(ri)));
            }
            if let Some(wi) = lim.wiops {
                min_write_iops = Some(min_write_iops.map_or(wi, |cur| cur.min(wi)));
            }
            let is_restricted = lim.read.is_some()
                || lim.write.is_some()
                || lim.riops.is_some()
                || lim.wiops.is_some();
            let replace = match &best_cg {
                None => true,
                Some(prev) => {
                    (is_restricted && !best_restricted)
                        || (is_restricted == best_restricted && p.cgroup.len() > prev.len())
                }
            };
            if replace {
                best_cg = Some(p.cgroup.clone());
                best_restricted = is_restricted;
            }
        }
        if !found_any {
            let lim = s.table.cgroups().effective_io_limit(fallback_cg);
            return (fallback_cg.to_string(), lim);
        }
        (
            best_cg.unwrap_or_else(|| fallback_cg.to_string()),
            kernel::resource::IoLimit {
                read: min_read,
                write: min_write,
                riops: min_read_iops,
                wiops: min_write_iops,
            },
        )
    }

    async fn sync_remote_io_quota_for_token(&self, token: &str, cgroup: &str) {
        let (attached, instance_id, host_proof) = {
            let s = self.state.borrow();
            (
                s.remote_attached,
                s.instance_id.clone(),
                s.host_proof.clone(),
            )
        };
        if !attached || cloudfs::installed("serviceAuthPost").is_err() {
            return;
        }
        let (effective_cg, io) = self.effective_token_io_quota(token, cgroup);
        let _ = service_auth_request(&auth_v2::Request::SetRemoteIoQuota(RemoteIoQuota {
            instance_id,
            host_proof,
            token: token.to_string(),
            cgroup: effective_cg,
            rbps: io.read,
            wbps: io.write,
        }))
        .await;
    }

    async fn sync_remote_io_quota_subtree(&self, cgroup: &str) {
        let targets: Vec<(String, String)> = {
            let s = self.state.borrow();
            if !s.remote_attached {
                return;
            }
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for pid in s.table.all_pids() {
                if let Some(p) = s.table.proc(pid)
                    && p.state != ProcState::Zombie
                    && in_subtree(&p.cgroup, cgroup)
                    && let Some(rem) = &p.cred.remote
                    && seen.insert(rem.token.clone())
                {
                    out.push((rem.token.clone(), p.cgroup.clone()));
                }
            }
            out
        };
        for (token, cg) in targets {
            self.sync_remote_io_quota_for_token(&token, &cg).await;
        }
    }

    /// Local multi-stage `execve` admission + lazy `ServiceAuth v2` credential minting.
    async fn execs_of(
        &self,
        stages: Vec<Value>,
        sudo: bool,
        _seat: &str,
        host: &str,
    ) -> std::result::Result<Vec<std::result::Result<Exec, Error>>, JsValue> {
        let mut login_generations = BTreeMap::new();
        let mut admitted: Vec<(std::result::Result<Exec, Error>, Value)> =
            Vec::with_capacity(stages.len());

        for stage in stages {
            let path = stage["path"].as_str().unwrap_or_default().to_string();
            let argv: Vec<String> = match serde_json::from_value(stage["argv"].clone()) {
                Ok(v) => v,
                Err(e) => {
                    admitted.push((
                        Err(Error::because(Errno::EINVAL, format!("argv: {e}"))),
                        stage,
                    ));
                    continue;
                }
            };
            let env: Vec<String> = match serde_json::from_value(stage["env"].clone()) {
                Ok(v) => v,
                Err(e) => {
                    admitted.push((
                        Err(Error::because(Errno::EINVAL, format!("env: {e}"))),
                        stage,
                    ));
                    continue;
                }
            };
            let cwd = stage["cwd"].as_str().unwrap_or("/").to_string();
            let cgroup = stage["cgroup"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let runtime = stage["runtime"]
                .as_str()
                .map(str::to_string)
                .or_else(|| Some(kernel::local_cgroups::RESOURCE_CONTRACT.into()));
            let parent_pid = stage["parentPid"].as_u64().map(|p| p as u32);
            let local_exec: Option<LocalExecutable> =
                match serde_json::from_value(stage["local"].clone()) {
                    Ok(v) => v,
                    Err(e) => {
                        admitted.push((
                            Err(Error::because(
                                Errno::EINVAL,
                                format!("local executable: {e}"),
                            )),
                            stage,
                        ));
                        continue;
                    }
                };
            if let Some(le) = &local_exec
                && let Err(err) = validate_local_exec(le)
            {
                admitted.push((Err(err), stage));
                continue;
            }

            let explicit_remote_val = stage.get("remote");
            let remote_explicit_false = explicit_remote_val == Some(&Value::Bool(false));
            let explicit_scope_is_object = matches!(explicit_remote_val, Some(Value::Object(_)));
            let explicit_scope: Option<RemoteScope> = match explicit_remote_val {
                Some(Value::Bool(true)) => Some(RemoteScope::full()),
                Some(Value::Object(_)) => {
                    match serde_json::from_value::<RemoteScope>(
                        explicit_remote_val.unwrap().clone(),
                    ) {
                        Ok(sc) => {
                            if let Err(err) = validate_remote_scope_well_formed(&sc) {
                                admitted.push((Err(err), stage));
                                continue;
                            }
                            Some(sc)
                        }
                        Err(e) => {
                            admitted.push((
                                Err(Error::because(Errno::EINVAL, format!("remote scope: {e}"))),
                                stage,
                            ));
                            continue;
                        }
                    }
                }
                _ => None,
            };
            let explicit_scope_obj = explicit_scope_is_object
                .then(|| explicit_scope.clone())
                .flatten();

            let mut cloud_allowed =
                local_exec.as_ref().is_none_or(|l| l.cloud) && !remote_explicit_false;
            let (
                parent_cred,
                parent_eff_cap,
                parent_explicit_ceiling,
                default_identity,
                active_login_scope,
                account_epoch,
                cloud_session,
                cloud_session_gen_before,
            ) = {
                let s = self.state.borrow();
                let pcred = parent_pid.and_then(|pp| {
                    s.table
                        .proc(pp)
                        .filter(|p| p.state != ProcState::Zombie && p.owner_host == host)
                        .map(|p| p.cred.clone())
                });
                let peff = parent_pid.and_then(|pp| s.effective_proc_scope_cap(pp));
                let pceil = parent_pid.and_then(|pp| s.explicit_proc_scope_ceilings.get(&pp).cloned());
                let parent_login_session = parent_pid.and_then(|pp| {
                    self.vfs_rt
                        .borrow()
                        .proc_meta
                        .get(&pp)
                        .and_then(|m| m.login_session.clone())
                });
                let sid = stage["sessionId"]
                    .as_str()
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .or(parent_login_session)
                    .or_else(|| Some(s.login_session.id.clone()));
                (
                    pcred,
                    peff,
                    pceil,
                    s.account.identity(),
                    sid,
                    s.account_epoch,
                    s.cloud_session.clone(),
                    s.cloud_session_gen,
                )
            };
            if let Some(pp) = parent_pid
                && parent_cred.is_none()
            {
                admitted.push((
                    Err(Error::because(Errno::ESRCH, format!("no process {pp}"))),
                    stage,
                ));
                continue;
            }
            if let Some(pc) = &parent_cred {
                cloud_allowed &= pc.cloud_access;
            }

            let disable_remote =
                remote_explicit_false || local_exec.as_ref().is_some_and(|l| !l.cloud);
            // R6-H13 (#134): Do NOT copy `explicit_proc_scope_ceilings` into `remote: false` (or
            // `local_exec.cloud == false`) children.
            let inherited_parent_ceiling = if disable_remote {
                None
            } else {
                parent_explicit_ceiling
            };
            let mut explicit_mint_ceiling: Option<RemoteScope> = None;
            let mut freshly_minted_token: Option<String> = None;
            let mut eager_mint_session: Option<(u32, u32, u64)> = None;
            let should_mint_remote = cloud_allowed
                && explicit_scope.is_some()
                && cloud_session.is_some()
                && cloudfs::installed("serviceAuthPost").is_ok();

            let cred_result: std::result::Result<LocalCred, Error> = if let Some(pc) = parent_cred {
                // R7-H16 / R7-H17 (#134): Apply explicit `stage["remote"]` scope object and
                // install explicit deny-all cap when `disable_remote` is true.
                resolve_parented_exec_cred(
                    pc,
                    parent_eff_cap.as_ref(),
                    cloud_session.as_ref(),
                    cloud_allowed,
                    disable_remote,
                    explicit_scope_obj.as_ref(),
                )
                .map(|(cred, ceil)| {
                    explicit_mint_ceiling = ceil;
                    cred
                })
            } else if sudo {
                // Local sudo authorization against `/etc/sudoers` (ZERO network RPCs!).
                // Elevates ONLY local identity to uid 0; NEVER synthesizes a remote root token!
                let vfs = self.vfs_rt.borrow().vfs.clone();
                match self
                    .check_local_sudo_authorized(&vfs, default_identity.id)
                    .await
                {
                    Ok(true) => resolve_deferred_exec_cred(
                        Identity::root(),
                        cloud_session.as_ref(),
                        cloud_allowed,
                        disable_remote,
                        explicit_scope_obj.as_ref(),
                    )
                    .map(|(cred, ceil)| {
                        explicit_mint_ceiling = ceil;
                        cred
                    }),
                    Ok(false) => Err(Error::because(
                        Errno::EPERM,
                        "sudo requires local sudoers authorization",
                    )),
                    Err(e) => Err(Error::from(e)),
                }
            } else if should_mint_remote {
                let cs = cloud_session.unwrap();
                let req_scope = explicit_scope.unwrap();
                let req_policy_epoch = req_scope.policy_epoch;
                let effective_scope = cs.scope.attenuate(&req_scope);
                // R7-H14 / R8-H3 (#134): Reject eager `execs_of` scope intersections that erase a
                // non-empty positive `volume_ids` pin from either side while retaining control caps.
                if !intersection_preserves_volume_pin(&cs.scope, &req_scope, &effective_scope) {
                    Err(Error::because(
                        Errno::EACCES,
                        "cannot drop positive volume_ids pin while retaining control-plane capabilities",
                    ))
                } else {
                    let io_at_mint = {
                        let s = self.state.borrow();
                        let target_cg = cgroup.as_deref().unwrap_or("/user");
                        s.table.cgroups().effective_io_limit(target_cg)
                    };
                    match ensure_remote_attached_state(&self.state).await {
                        Ok((instance_id, host_proof)) => {
                            let req_cloud = cloud_allowed && effective_scope.cloud_fs;
                            match service_auth_request(&auth_v2::Request::MintServiceCred(
                                MintServiceCred {
                                    instance_id,
                                    host_proof,
                                    scope: effective_scope.clone(),
                                    cloud_access: req_cloud,
                                    umask: 0o022,
                                    cgroup: cgroup.clone(),
                                    generation: None,
                                    sudo: false,
                                    rbps: io_at_mint.read,
                                    wbps: io_at_mint.write,
                                },
                            ))
                            .await
                            {
                                Ok(auth_v2::Response::Cred(issued)) => {
                                    // R7-H14 / R7-H20 (#134): Verify session generation,
                                    // `account_epoch`, `login_generation`, `uid`, and issued scope
                                    // pin preservation after awaiting `MintServiceCred`.
                                    let session_still_current = exec_session_matches_snapshot(
                                        &self.state.borrow(),
                                        cloud_session_gen_before,
                                        account_epoch,
                                        cs.cloud_uid,
                                        cs.local_uid,
                                        cs.login_generation,
                                    );
                                    if !session_still_current
                                        || issued.uid != cs.cloud_uid
                                        || !issued_scope_fits(&effective_scope, None, &issued.scope)
                                        || drops_positive_volume_pin_with_control_caps(
                                            &effective_scope,
                                            &issued.scope,
                                        )
                                    {
                                        revoke_remote_tokens_state(&self.state, vec![issued.token])
                                            .await;
                                        Err(Error::because(
                                            Errno::EACCES,
                                            "cloud session changed or issued scope invalid during exec",
                                        ))
                                    } else {
                                        explicit_mint_ceiling = Some(
                                            ceiling_scope_preserving_requested_epoch(
                                                &issued.scope,
                                                req_policy_epoch,
                                            ),
                                        );
                                        freshly_minted_token = Some(issued.token.clone());
                                        eager_mint_session = Some((
                                            cs.cloud_uid,
                                            cs.local_uid,
                                            cs.login_generation,
                                        ));
                                        let rem = RemoteCredRef {
                                            token: issued.token,
                                            uid: issued.uid,
                                            gid: issued.gid,
                                            groups: issued.groups,
                                            instance_id: issued.instance_id,
                                            lineage: issued.lineage,
                                            cloud_access: issued.cloud_access && req_cloud,
                                            scope: issued.scope,
                                        };
                                        Ok(LocalCred::with_remote(default_identity, 0o022, rem))
                                    }
                                }
                                Ok(_) => Err(Error::because(Errno::EIO, "unexpected cred reply")),
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
            } else {
                // R7-H16 / R7-H17 (#134): Persist explicit `stage["remote"]` scope object and
                // deny-all cap for `remote: false` on deferred unparented spawns too.
                resolve_deferred_exec_cred(
                    default_identity,
                    cloud_session.as_ref(),
                    cloud_allowed,
                    disable_remote,
                    explicit_scope_obj.as_ref(),
                )
                .map(|(cred, ceil)| {
                    explicit_mint_ceiling = ceil;
                    cred
                })
            };

            let local_cred = match cred_result {
                Ok(c) => c,
                Err(err) => {
                    admitted.push((Err(err), stage));
                    continue;
                }
            };

            let spawn_res = {
                let mut state = self.state.borrow_mut();
                // R7-H20 (#134): Re-verify session generation & account_epoch atomically inside
                // the admission borrow for eagerly minted credentials.
                if let Some((cs_uid, cs_local_uid, cs_login_gen)) = eager_mint_session
                    && !exec_session_matches_snapshot(
                        &state,
                        cloud_session_gen_before,
                        account_epoch,
                        cs_uid,
                        cs_local_uid,
                        cs_login_gen,
                    )
                {
                    Err(Error::because(
                        Errno::ESTALE,
                        "cloud session changed before exec admission",
                    ))
                } else {
                    let spec = SpawnSpec {
                        path: path.clone(),
                        argv,
                        env,
                        cwd: cwd.clone(),
                        cred: local_cred,
                        cgroup: cgroup.clone(),
                        owner_host: host.to_string(),
                        login_scope: active_login_scope,
                        runtime,
                        ppid: parent_pid,
                        pgid: None,
                        sid: None,
                        initial_state: ProcState::Running,
                    };
                    let res = state.table.spawn(spec, now_secs());
                    if let Ok(ref p) = res {
                        if p.login_scope.as_deref() == Some(&state.login_session.id) {
                            login_generations.insert(p.pid, state.login_session.generation());
                        }
                        state.proc_account_epoch.insert(p.pid, account_epoch);
                        // R6-M18 (#134): Always initialize new PIDs to a fresh non-zero generation.
                        state.bump_proc_cred_gen(p.pid);
                        if let Some(ceil) = inherited_parent_ceiling {
                            state.narrow_explicit_proc_scope_ceiling(p.pid, ceil);
                        }
                        if let Some(ceil) = explicit_mint_ceiling {
                            state.narrow_explicit_proc_scope_ceiling(p.pid, ceil);
                        }
                    }
                    res
                }
            };

            match spawn_res {
                Ok(proc) => {
                    let boot_id = self.state.borrow().boot.clone();
                    if let Some(ref rem) = proc.cred.remote {
                        let io = self
                            .state
                            .borrow()
                            .table
                            .cgroups()
                            .effective_io_limit(&proc.cgroup);
                        if io.read.is_some() || io.write.is_some() {
                            self.sync_remote_io_quota_for_token(&rem.token, &proc.cgroup)
                                .await;
                        }
                    }
                    let (live_token, live_cloud) = {
                        let s = self.state.borrow();
                        s.table
                            .proc(proc.pid)
                            .filter(|p| p.state != ProcState::Zombie)
                            .map(|p| {
                                (
                                    p.cred
                                        .remote
                                        .as_ref()
                                        .map(|r| r.token.clone())
                                        .unwrap_or_default(),
                                    p.cred.cloud_access,
                                )
                            })
                            .unwrap_or_else(|| (String::new(), false))
                    };
                    let exec = Exec {
                        pid: proc.pid,
                        boot: Some(boot_id),
                        login_scope: proc.login_scope.clone(),
                        token: live_token,
                        local: local_exec.as_ref().map(|l| LocalExecutable {
                            digest: l.digest.clone(),
                            size: l.size,
                            cloud: live_cloud,
                        }),
                        fd: None,
                        asset: if local_exec.is_some() {
                            None
                        } else {
                            system_usr_asset(&proc.path)
                        },
                        path: Some(proc.path.clone()),
                        size: local_exec.as_ref().map_or(0, |l| l.size),
                        token_read: None,
                        version: None,
                        cgroup: proc.cgroup.clone(),
                        placement: Placement {
                            cluster: "local".into(),
                            executor: "browser".into(),
                            cgroup: proc.cgroup.clone(),
                        },
                    };
                    admitted.push((Ok(exec), stage));
                }
                Err(err) => {
                    // Failed local admission must never leak a freshly minted remote token.
                    if let Some(tok) = freshly_minted_token {
                        revoke_remote_tokens_state(&self.state, vec![tok]).await;
                    }
                    admitted.push((Err(err), stage));
                }
            }
        }

        // Register all admitted stages in `Vfs` locally (ZERO network RPCs).
        let registered: Result<(), JsValue> = async {
            for (res, stage) in &admitted {
                if let Ok(exec) = res {
                    let cwd = stage["cwd"].as_str().unwrap_or("/");
                    let sid = stage["sessionId"].as_str();
                    if let Some(parent_pid) = stage["parentPid"].as_u64().map(|p| p as u32) {
                        self.proc_fork(parent_pid, exec.pid, 0)?;
                        self.proc_exec_preserve(exec.pid).await?;
                        // R7-H20 (#134): Re-read live process credentials AFTER awaiting
                        // `proc_exec_preserve` instead of publishing a stale pre-`await` snapshot.
                        let (identity, token, cloud_allowed) = {
                            let state = self.state.borrow();
                            let p = state
                                .table
                                .proc(exec.pid)
                                .filter(|p| p.state != ProcState::Zombie)
                                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
                            (
                                p.cred.identity.clone(),
                                p.cred.remote.as_ref().map(|r| r.token.clone()),
                                p.cred.cloud_access,
                            )
                        };
                        self.proc_set_creds(
                            exec.pid,
                            identity.id,
                            identity.group,
                            identity.groups.into_iter().collect(),
                            token,
                            cloud_allowed,
                        )?;
                        if !cwd.is_empty() {
                            self.sys_chdir(exec.pid, cwd.to_string()).await?;
                        }
                    } else {
                        let (identity, token, cloud_allowed) = {
                            let state = self.state.borrow();
                            let p = state
                                .table
                                .proc(exec.pid)
                                .filter(|p| p.state != ProcState::Zombie)
                                .ok_or_else(|| fail(Errno::ESRCH.into()))?;
                            (
                                p.cred.identity.clone(),
                                p.cred.remote.as_ref().map(|r| r.token.clone()),
                                p.cred.cloud_access,
                            )
                        };
                        let grant_json = stage
                            .get("serviceGrant")
                            .filter(|v| !v.is_null())
                            .map(Value::to_string);
                        self.register_local_exec_in_vfs(
                            exec.pid,
                            INIT,
                            identity,
                            token,
                            cwd,
                            sid,
                            cloud_allowed,
                            grant_json.as_deref(),
                        )
                        .await?;
                    }
                    {
                        let mut rt = self.vfs_rt.borrow_mut();
                        let image = verified_service(exec, &rt.trusted_service_digests);
                        if stage
                            .get("guiSystemImage")
                            .and_then(Value::as_str)
                            .is_some_and(|expected| image != Some(expected))
                        {
                            return Err(fail(Errno::EACCES.into()));
                        }
                        if stage.get("parentPid").and_then(Value::as_u64).is_none()
                            && stage
                                .pointer("/serviceGrant/devices")
                                .and_then(Value::as_array)
                                .is_some_and(|d| {
                                    d.iter()
                                        .any(|n| matches!(n.as_str(), Some("display" | "input")))
                                })
                            && image != Some("compositor")
                        {
                            return Err(fail(Errno::EACCES.into()));
                        }
                        if let Some(parent) = stage["parentPid"].as_u64()
                            && let Some(devices) = stage.pointer("/serviceGrant/devices")
                        {
                            let requested = serde_json::from_value::<Vec<String>>(devices.clone())
                                .map_err(|_| fail(Errno::EINVAL.into()))?;
                            rt.apply_device_grant(exec.pid, parent as u32, &requested);
                        }
                        let is_sup = matches!(image, Some("init" | "supervise"));
                        if let Some(meta) = rt.proc_meta.get_mut(&exec.pid) {
                            if meta.login_session == exec.login_scope {
                                meta.login_generation = login_generations.get(&exec.pid).copied();
                            }
                            meta.supervisor = is_sup;
                            meta.verified_builtin_app =
                                image.and_then(builtin_app_id_for_verified_service);
                            meta.verified_mounts_image = image == Some("mounts");
                            meta.verified_settings_image = image == Some("settings");
                            meta.verified_preview_image = image == Some("preview");
                            meta.verified_present_image = image == Some("present-app");
                        }
                    }
                }
            }
            Ok(())
        }
        .await;

        if let Err(error) = registered {
            for (exec, _) in &admitted {
                if let Ok(exec) = exec {
                    let _ = self.exit(exec.pid, 126, None, host).await;
                    let _ = self.wait(exec.pid, host).await;
                }
            }
            return Err(error);
        }

        Ok(admitted.into_iter().map(|(res, _)| res).collect())
    }
}

fn parse_account_from_value(val: &Value) -> std::result::Result<LocalAccount, JsValue> {
    let uid = val["uid"]
        .as_u64()
        .ok_or_else(|| fail(Error::because(Errno::EINVAL, "account uid required")))?
        as u32;
    let gid = val["gid"].as_u64().unwrap_or(u64::from(uid)) as u32;
    let mut groups: Vec<u32> = val["groups"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_default();
    if !groups.contains(&gid) {
        groups.push(gid);
    }
    let user = val["user"].as_str().map(str::to_string).unwrap_or_else(|| {
        if uid == 0 {
            "root".into()
        } else if uid == 65534 {
            "guest".into()
        } else {
            uid.to_string()
        }
    });
    let group = val["group"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| user.clone());
    let home = val["home"].as_str().map(str::to_string).unwrap_or_else(|| {
        if uid == 0 {
            "/root".into()
        } else {
            "/tmp".into()
        }
    });
    let shell = val["shell"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| "/usr/bin/dash".into());
    let signed_in = val["signed_in"].as_bool().unwrap_or(uid != 65534);
    Ok(LocalAccount {
        uid,
        gid,
        groups,
        user,
        group,
        home,
        shell,
        signed_in,
    })
}

fn parse<T: serde::de::DeserializeOwned>(
    text: &str,
    what: &str,
) -> std::result::Result<T, JsValue> {
    serde_json::from_str(text)
        .map_err(|error| fail(Error::because(Errno::EINVAL, format!("{what}: {error}"))))
}

fn from_value<T: serde::de::DeserializeOwned>(
    value: Value,
    what: &str,
) -> std::result::Result<T, JsValue> {
    serde_json::from_value(value)
        .map_err(|error| fail(Error::because(Errno::EIO, format!("{what}: {error}"))))
}

fn to_json<T: serde::Serialize>(value: &T) -> std::result::Result<String, JsValue> {
    serde_json::to_string(value)
        .map_err(|error| fail(Error::because(Errno::EIO, error.to_string())))
}

/// An error as the page reads it: its errno, and what it says.
pub(crate) fn fail(error: Error) -> JsValue {
    JsValue::from_str(
        &json!({
            "errno": error.errno,
            "detail": error.detail,
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    /// All three Contract v2 boundaries (`HostAdapter v2`, `ServiceAuth v2`, `Release v2`) match
    /// `abi::contract` across `#54` (L3a), `#77` (L2.5a), and `#78` (L2.5b).
    #[test]
    fn versions_match_the_contract() {
        assert_eq!(
            super::VERSION,
            abi::contract::HOST_ADAPTER_VERSION.to_string()
        );
        assert_eq!(abi::contract::HOST_ADAPTER_VERSION, 2);
        assert_eq!(abi::auth_v2::VERSION, abi::contract::SERVICE_AUTH_VERSION);
        assert_eq!(image::PROTOCOL, abi::contract::RELEASE_VERSION);
        assert_eq!(image::PROTOCOL, 2);
        assert_eq!(image::HOST_ADAPTER, abi::contract::HOST_ADAPTER_VERSION);
    }

    #[test]
    fn lazy_mint_refuses_guest_to_root_or_user_escalation() {
        let guest = os_core::permissions::GUEST;
        let session_guest = os_core::permissions::GUEST_UID_MIN + 7;
        // Exact match always allowed.
        assert!(super::lazy_mint_uid_permitted(0, 0, true, false));
        assert!(super::lazy_mint_uid_permitted(1000, 1000, true, false));
        assert!(super::lazy_mint_uid_permitted(guest, guest, false, false));
        // Uninitialized local guest may bind to a per-session guest uid while unsigned-in.
        assert!(super::lazy_mint_uid_permitted(
            guest,
            session_guest,
            false,
            false
        ));
        // Guest MUST NEVER rebind to root (0) or a real user (1000), even if !signed_in.
        assert!(!super::lazy_mint_uid_permitted(guest, 0, false, false));
        assert!(!super::lazy_mint_uid_permitted(guest, 1000, false, false));
        assert!(!super::lazy_mint_uid_permitted(guest, 0, true, false));
        assert!(!super::lazy_mint_uid_permitted(
            guest,
            session_guest,
            true,
            false
        ));
        assert!(!super::lazy_mint_uid_permitted(
            guest,
            session_guest,
            false,
            true
        ));
        // Cross-uid mismatch between real accounts or guest->root is always refused.
        assert!(!super::lazy_mint_uid_permitted(1000, 0, true, false));
        assert!(!super::lazy_mint_uid_permitted(
            session_guest,
            0,
            false,
            false
        ));
    }

    #[test]
    fn guest_account_hydration_updates_account_login_session_and_inflight_procs() {
        let mut table = super::LocalProcessTable::new(
            super::InstanceIdentity {
                instance: "inst-test".into(),
                host: "browser".into(),
            },
            100,
        );
        let host = "host-local";
        let _ = table.boot_init(host, 100);
        let guest_account = super::LocalAccount {
            uid: os_core::permissions::GUEST,
            gid: os_core::permissions::GUEST,
            groups: vec![os_core::permissions::GUEST],
            user: "guest".into(),
            group: "guest".into(),
            home: "/tmp".into(),
            shell: "/bin/sh".into(),
            signed_in: false,
        };
        let p = table
            .spawn(
                super::SpawnSpec::new(
                    "/usr/bin/sh",
                    super::LocalCred::local_only(guest_account.identity(), 0o022),
                    host,
                ),
                101,
            )
            .expect("spawn local guest");
        let mut proc_epochs = std::collections::HashMap::new();
        proc_epochs.insert(p.pid, 1);
        let mut state = super::State {
            instance_id: "inst-test".into(),
            namespace: "ns-test".into(),
            host_proof: String::new(),
            boot: "boot-1".into(),
            table,
            account: guest_account,
            account_epoch: 1,
            proc_account_epoch: proc_epochs,
            cloud_session: None,
            cloud_session_gen: 0,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: std::collections::BTreeMap::new(),
            remote_attached: false,
            pending_detach: false,
            host_epoch: 0,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: std::collections::BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: std::collections::BTreeMap::new(),
            attached_devices: std::collections::BTreeMap::new(),
            init_state: super::Init::new("boot-1".into(), 100),
            login_session: super::LoginSession::new(
                "inst-test:s1".into(),
                os_core::permissions::GUEST,
                86_500,
                100,
            ),
            login_profiles: std::collections::BTreeMap::new(),
            seat_policies: std::collections::BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        };
        let session_guest = os_core::permissions::GUEST_UID_MIN + 42;
        // Must ignore root/non-guest UIDs.
        assert!(
            state
                .hydrate_guest_account_if_uninitialized(0, 0, &[0])
                .is_empty()
        );
        assert_eq!(state.account.uid, os_core::permissions::GUEST);
        // Hydrating 65534 -> session guest updates account, login_session, and in-flight proc
        // without bumping account_epoch, allowing reap_init_child to succeed!
        let hydrated = state.hydrate_guest_account_if_uninitialized(
            session_guest,
            session_guest,
            &[session_guest],
        );
        assert_eq!(hydrated, vec![p.pid]);
        assert_eq!(state.account.uid, session_guest);
        assert_eq!(state.login_session.uid, session_guest);
        assert_eq!(state.account_epoch, 1);
        assert_eq!(
            state.table.proc(p.pid).unwrap().cred.identity.id,
            session_guest
        );
        state.table.exit(host, p.pid, 0, None, 102).unwrap();
        let caller = state.account.identity();
        assert!(state.table.reap_init_child(host, &caller, p.pid).is_ok());
    }

    #[test]
    fn r6_h9_machine_drain_for_reboot_signals_without_rotating_boot_state() {
        let kernel = super::Kernel::new("boot-r6-h9", "inst-r6-h9").unwrap();
        // Start with UID 0 root and spawn a live user process.
        let pid = {
            let mut state = kernel.state.borrow_mut();
            let _ = state.table.boot_init("boot", 100);
            let p = state
                .table
                .spawn(
                    super::SpawnSpec::new(
                        "/usr/bin/sh",
                        super::LocalCred::local_only(
                            os_core::permissions::Identity {
                                id: 1000,
                                group: 1000,
                                groups: [1000].into_iter().collect(),
                            },
                            0o022,
                        ),
                        "tab-1",
                    ),
                    101,
                )
                .unwrap();
            p.pid
        };
        assert_eq!(kernel.live_user_pids(), format!("[{pid}]"));

        // Non-root must fail EPERM; wrong boot ID must fail ESTALE (tested via native Error path).
        kernel.state.borrow_mut().account.uid = 1000;
        assert!(kernel.state.borrow().account.uid != 0);
        kernel.state.borrow_mut().account.uid = 0;

        let boot_before = kernel.state.borrow().boot.clone();
        let boot_seq_before = kernel.state.borrow().boot_seq;
        let login_sid_before = kernel.state.borrow().login_session.id.clone();

        // Drain live user processes BEFORE close_clean_root(): signals SIGHUP+SIGTERM+SIGCONT
        // WITHOUT rotating `state.boot`, `state.boot_seq`, `state.init_state`, or `login_session`!
        let drained_str = kernel.machine_drain_for_reboot(&boot_before).unwrap();
        let drained: serde_json::Value = serde_json::from_str(&drained_str).unwrap();
        assert_eq!(drained["signalled"], 1);
        assert_eq!(drained["pids"], serde_json::json!([pid]));

        {
            let state = kernel.state.borrow();
            assert_eq!(state.boot, boot_before, "R5-H9: drain MUST NOT rotate state.boot");
            assert_eq!(
                state.boot_seq, boot_seq_before,
                "R5-H9: drain MUST NOT advance boot_seq"
            );
            assert_eq!(
                state.init_state.boot, boot_before,
                "R5-H9: drain MUST NOT mutate init_state.boot"
            );
            assert_eq!(
                state.login_session.id, login_sid_before,
                "R5-H9: drain MUST NOT rotate login_session"
            );
            let proc = state.table.proc(pid).unwrap();
            let pending = &proc.pending_signals;
            assert!(
                pending.iter().any(|s| s.signal == super::SIGHUP)
                    && pending.iter().any(|s| s.signal == super::SIGTERM),
                "R5-H9: live user process must receive SIGHUP + SIGTERM, got: {pending:?}"
            );
        }
        // Retry authorization MUST still succeed after drain (e.g. if close_clean_root() failed).
        assert!(kernel.authorize_machine_reboot(&boot_before).is_ok());
    }

    #[test]
    fn r7_h5_machine_force_kill_for_reboot_sigkills_live_users_without_rotating_boot() {
        let kernel = super::Kernel::new("boot-r7-h5", "inst-r7-h5").unwrap();
        let (pid1, pid2) = {
            let mut state = kernel.state.borrow_mut();
            let _ = state.table.boot_init("boot", 100);
            let cred = super::LocalCred::local_only(
                os_core::permissions::Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                0o022,
            );
            let p1 = state
                .table
                .spawn(super::SpawnSpec::new("/usr/bin/sh", cred.clone(), "tab-1"), 101)
                .unwrap()
                .pid;
            let p2 = state
                .table
                .spawn(super::SpawnSpec::new("/usr/bin/sh", cred, "tab-1"), 102)
                .unwrap()
                .pid;
            (p1, p2)
        };
        let boot_before = kernel.state.borrow().boot.clone();
        let boot_seq_before = kernel.state.borrow().boot_seq;
        let login_sid_before = kernel.state.borrow().login_session.id.clone();

        // Non-root must fail EPERM; wrong/empty boot must fail ESTALE.
        kernel.state.borrow_mut().account.uid = 1000;
        assert_eq!(
            kernel
                .machine_force_kill_for_reboot_core(&boot_before)
                .unwrap_err()
                .errno,
            abi::Errno::EPERM
        );
        kernel.state.borrow_mut().account.uid = 0;
        assert_eq!(
            kernel
                .machine_force_kill_for_reboot_core("stale-boot")
                .unwrap_err()
                .errno,
            abi::Errno::ESTALE
        );
        assert_eq!(
            kernel
                .machine_force_kill_for_reboot_core("")
                .unwrap_err()
                .errno,
            abi::Errno::ESTALE
        );

        // UID 0 + active boot: SIGKILLs all live user PIDs without mutating boot/init/login state!
        let killed_str = kernel
            .machine_force_kill_for_reboot_core(&boot_before)
            .unwrap();
        let killed: serde_json::Value = serde_json::from_str(&killed_str).unwrap();
        assert_eq!(killed["killed"], 2);
        let pids: Vec<u32> = serde_json::from_value(killed["pids"].clone()).unwrap();
        assert!(pids.contains(&pid1) && pids.contains(&pid2));
        assert_eq!(
            kernel.live_user_pids(),
            "[]",
            "R6-H5: SIGKILL must leave zero live user PIDs"
        );
        {
            let state = kernel.state.borrow();
            assert_eq!(state.boot, boot_before);
            assert_eq!(state.boot_seq, boot_seq_before);
            assert_eq!(state.init_state.boot, boot_before);
            assert_eq!(state.login_session.id, login_sid_before);
        }
        assert!(kernel.authorize_machine_reboot(&boot_before).is_ok());
    }
}
