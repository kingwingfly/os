//! Browser transport, Wave E symmetric Option 2 crypto bridge, and timer lifetime for explicitly
//! attached remote CowFS volumes.
//!
//! **CRITICAL SIZE / ISOLATION INVARIANT**: This crate NEVER depends on `ml-kem`, `ml-dsa`, or
//! `pqc-auth`. All `ML-KEM-1024` / `ML-DSA-87` `DekWrapV2` wrap/unwrap operations execute strictly
//! inside the dedicated kernel Worker's `web/kernel/vault-host.js` via lazy `dist/pqc_auth_bg.wasm`
//! and pass raw 32-byte `Uint8Array` DEKs only across the Worker-local WASM boundary (scrubbed via
//! `.fill(0)` immediately on drop/return).
use crate::Kernel;
use abi::{
    Errno,
    contract::{Durability, FsCapabilities, WriterModel},
    fs::{
        Conflict, DirEntry, DirPage, Entry, FsId, Handle, LockFamily, LockKind, LockRange,
        Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, SetAttr, StatFs, Walked, WriteAt,
        Written, XattrFlags,
    },
    registry::{
        CowfsOciExportReq, CowfsOciExportResp, CowfsOciImportReq, CowfsOciImportResp,
        CowfsOciPullReq, CowfsOciPullResp, CowfsOciPushReq, CowfsOciPushResp,
    },
    remote_volume::{
        Fence, KEY_EPOCH_INITIAL, KeyEpoch, KeyEpochUpdate, LineageId, MAX_DEK_WRAP_JSON_BYTES,
        MAX_DEK_WRAPS_PER_UPDATE, RO_PIN_TTL_SECS, StoredDekWrap, VolumeEncryptionMeta,
        VolumeEncryptionMode, VolumeError, WRITER_RENEW_INTERVAL_SECS, is_valid_key_id_hex,
    },
    volume::{
        BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsFsckReq, CowfsFsckResp,
        CowfsGcReq, CowfsGcResp, CowfsInfoResp, CowfsMkfsReq, CowfsReceiveReq, CowfsReceiveResp,
        CowfsSendReq, CowfsSendResp, CowfsSnapDeleteReq, CowfsSnapListResp, CowfsSnapshotReq,
        CowfsSnapshotResp, CowfsSubvolReq, CowfsSubvolResp,
    },
};
use cowfs::{
    COWFS_FORMAT_VERSION, CowFs, CowFsConfig, CowFsOpenMode, HeadStore, LineageKeyring,
    RemoteHttpReply, RemoteVolumeStore, RemoteVolumeTransport, VolumeCryptoContext, VolumeDek,
    digest_to_hex, generate_lineage_id, sha384,
};
use cowtree::{VolumeId, WriterMode};
use serde::Deserialize;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, VecDeque},
    future::Future,
    pin::Pin,
    rc::{Rc, Weak},
    sync::Arc,
    task::{Context, Poll, Waker},
};
use vfs::{
    BoxFuture, CloneSource, Cred, Filesystem, MountBacking, MountedFs,
    vblk::{CowfsMountOptions, OciTransport, StreamSink, StreamSource, VblkRegistry, VolumeDevice},
};
use wasm_bindgen::{JsCast, prelude::*};
use zeroize::Zeroizing;

/// FIPS 203 `ML-KEM-1024` encoded encapsulation key length in bytes.
pub(crate) const ML_KEM_1024_PK_BYTES: usize = 1568;
/// FIPS 204 `ML-DSA-87` encoded verifying key length in bytes.
pub(crate) const ML_DSA_87_PK_BYTES: usize = 2592;
/// Maximum automatic `RotateKeyEpoch` + retry attempts per commit/operation on `rekey_required`.
pub(crate) const MAX_REKEY_RETRIES: usize = 2;

#[cfg(target_arch = "wasm32")]
const REMOTE_DIRTY_IDLE_MS: u64 = 5_000;
#[cfg(target_arch = "wasm32")]
const REMOTE_DIRTY_RETRY_INITIAL_MS: u64 = 500;
#[cfg(target_arch = "wasm32")]
const REMOTE_DIRTY_RETRY_MAX_MS: u64 = 30_000;

pub(crate) type BrowserDevFs = vfs::devfs::DevTmpFs<
    vfs::tundev::TunDeviceBackend<
        vfs::guidev::GuiDeviceBackend<
            vfs::dmcrypt::DmCryptDeviceBackend<
                vfs::loopdev::LoopDeviceBackend<
                    vfs::vblk::VblkDeviceBackend<crate::vfs_engine::JsDeviceBackend>,
                >,
            >,
        >,
    >,
>;
type Store = RemoteVolumeStore<BrowserVolumeTransport>;
pub(crate) type Mount = CowFs<Store, Store>;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = self, js_name = remoteVolumeFetch)]
    async fn fetch_volume(
        method: &str,
        path: &str,
        headers: &JsValue,
        body: &js_sys::Uint8Array,
    ) -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_namespace = self, js_name = volume_dek_identity)]
    fn js_volume_dek_identity() -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_namespace = self, js_name = volume_dek_unwrap)]
    async fn js_volume_dek_unwrap(
        wrap_json: &str,
        expected_granter_vk_b64: &str,
        expected_lineage_id_hex: &str,
        expected_key_epoch: u32,
    ) -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_namespace = self, js_name = volume_dek_wrap)]
    async fn js_volume_dek_wrap(
        dek_bytes: &js_sys::Uint8Array,
        origin_lineage_id_hex: &str,
        key_epoch: u32,
        recipient_ek_b64: &str,
    ) -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_namespace = self, js_name = volume_members_keys)]
    async fn js_volume_members_keys(
        volume_id: &str,
        headers: &JsValue,
    ) -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn monotonic_ms() -> f64;

    #[wasm_bindgen(catch, js_namespace = self, js_name = setInterval)]
    fn interval(cb: &js_sys::Function, ms: u32) -> std::result::Result<i32, JsValue>;

    #[wasm_bindgen(js_namespace = self, js_name = clearInterval)]
    fn clear_interval(id: i32);

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(catch, js_namespace = self, js_name = setTimeout)]
    fn set_timeout(cb: &js_sys::Function, ms: u32) -> std::result::Result<i32, JsValue>;

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_namespace = self, js_name = clearTimeout)]
    fn clear_timeout(id: i32);

    #[wasm_bindgen(js_namespace = console)]
    fn warn(msg: &str);
}

// ---------------------------------------------------------------------------
// Thread-local volume key material cache & live-mount zeroization registry
// ---------------------------------------------------------------------------

trait LiveCryptoHandle {
    fn is_alive(&self) -> bool;
    fn is_locked(&self) -> bool;
    fn lock_crypto(&self);
    fn unlock_same_identity_future(
        &self,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = bool>>>>;
}

struct WeakCowFsCryptoHandle<T: RemoteVolumeTransport + 'static> {
    fs: Weak<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    rekey: Weak<RekeyController<T>>,
}

impl<T: RemoteVolumeTransport + 'static> LiveCryptoHandle for WeakCowFsCryptoHandle<T> {
    fn is_alive(&self) -> bool {
        self.fs.strong_count() > 0
    }

    fn is_locked(&self) -> bool {
        self.fs
            .upgrade()
            .is_some_and(|fs| fs.crypto_is_locked())
    }

    fn lock_crypto(&self) {
        if let Some(fs) = self.fs.upgrade() {
            fs.lock_and_purge_plaintext_caches();
        }
    }

    fn unlock_same_identity_future(
        &self,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = bool>>>> {
        let fs = self.fs.upgrade()?;
        if !fs.crypto_is_locked() {
            return None;
        }
        let rekey = self.rekey.upgrade()?;
        Some(Box::pin(async move {
            if rekey.unlock_same_identity().await.is_err() {
                return false;
            }
            // Immediately attempt read-only receipt reconciliation (`Op::Status`) for any
            // uncertain commit `op_id` preserved across vault lock + same-identity unlock.
            if !rekey.read_only && fs.pending_commit_op_id().is_some() {
                let _ = rekey.commit_tx_group().await;
            }
            true
        }))
    }
}

thread_local! {
    /// Monotonic counter bumped on every `clear_volume_key_material()` so any in-flight async
    /// mount/format/rotation started before vault lock discards its unwrapped DEKs immediately.
    static VOLUME_KEY_EPOCH: Cell<u64> = const { Cell::new(0) };
    /// Cached per-volume symmetric `VolumeCryptoContext` handles (cleared on lock/logout/switch/
    /// poweroff/unmount; every `VolumeDek` inside `LineageKeyring` implements `ZeroizeOnDrop`).
    static VOLUME_CRYPTO_CACHE: RefCell<HashMap<String, VolumeCryptoContext>> =
        RefCell::new(HashMap::new());
    /// Live encrypted `CowFs` mounts tracked by weak reference so `clear_volume_key_material()`
    /// immediately drops their `Arc<LineageKeyring>` and purges plaintext caches fail-closed
    /// (`Errno::EACCES`).
    static ACTIVE_ENCRYPTED_MOUNTS: RefCell<HashMap<usize, Box<dyn LiveCryptoHandle>>> =
        RefCell::new(HashMap::new());
}

fn current_volume_key_epoch() -> u64 {
    VOLUME_KEY_EPOCH.with(Cell::get)
}

fn cache_volume_crypto(volume: &str, ctx: &VolumeCryptoContext) {
    if !ctx.is_encrypted() {
        return;
    }
    VOLUME_CRYPTO_CACHE.with(|cache| {
        cache.borrow_mut().insert(volume.to_owned(), ctx.clone());
    });
}

fn evict_cached_volume_crypto(volume: &str) {
    VOLUME_CRYPTO_CACHE.with(|cache| {
        cache.borrow_mut().remove(volume);
    });
}

fn register_live_encrypted_mount<T: RemoteVolumeTransport + 'static>(
    id: usize,
    fs: &Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    rekey: &Rc<RekeyController<T>>,
) {
    ACTIVE_ENCRYPTED_MOUNTS.with(|reg| {
        let mut map = reg.borrow_mut();
        map.retain(|_, handle| handle.is_alive());
        map.insert(
            id,
            Box::new(WeakCowFsCryptoHandle {
                fs: Rc::downgrade(fs),
                rekey: Rc::downgrade(rekey),
            }),
        );
    });
}

fn unregister_live_encrypted_mount(id: usize, volume: &str) {
    ACTIVE_ENCRYPTED_MOUNTS.with(|reg| {
        reg.borrow_mut().remove(&id);
    });
    evict_cached_volume_crypto(volume);
}

/// Drop and zeroize every cached remote volume `VolumeCryptoContext` / `LineageKeyring` and
/// strip key material from all live encrypted remote `CowFs` mounts (locking them fail-closed
/// with `Errno::EACCES` without affecting `PublicUnencrypted` immutable sysroot mounts).
///
/// Invoked automatically by `web/kernel/client.js` whenever `vault-host.js` locks, logs out,
/// switches users, rotates identity, or powers off.
#[wasm_bindgen]
pub fn clear_volume_key_material() {
    VOLUME_KEY_EPOCH.with(|epoch| {
        epoch.set(epoch.get().wrapping_add(1));
    });
    VOLUME_CRYPTO_CACHE.with(|cache| {
        let drained: Vec<_> = cache.borrow_mut().drain().collect();
        drop(drained);
    });
    ACTIVE_ENCRYPTED_MOUNTS.with(|reg| {
        let mut map = reg.borrow_mut();
        map.retain(|_, handle| {
            if handle.is_alive() {
                handle.lock_crypto();
                true
            } else {
                false
            }
        });
    });
}

/// Re-resolve and reinstall `VolumeCryptoContext` for every live, currently-locked encrypted
/// remote `CowFs` mount whose originating `user_id` matches the newly unlocked Worker vault,
/// eagerly reconciling any uncertain commit's preserved `op_id` via `Op::Status`.
///
/// Cross-user unlocks and locked vaults are strictly refused fail-closed (`Errno::EACCES`) and
/// leave non-matching mounts locked. Returns the count of mounts successfully unlocked.
#[wasm_bindgen]
pub async fn unlock_same_identity_volume_mounts() -> u32 {
    let tasks: Vec<_> = ACTIVE_ENCRYPTED_MOUNTS.with(|reg| {
        let mut map = reg.borrow_mut();
        map.retain(|_, handle| handle.is_alive());
        map.values()
            .filter(|handle| handle.is_locked())
            .filter_map(|handle| handle.unlock_same_identity_future())
            .collect()
    });
    let mut unlocked = 0u32;
    for fut in tasks {
        if fut.await {
            unlocked = unlocked.saturating_add(1);
        }
    }
    unlocked
}

#[wasm_bindgen]
impl Kernel {
    /// Synchronously clear and zeroize all cached remote volume DEKs, keyrings, and live
    /// encrypted remote mount crypto contexts inside this Worker kernel instance.
    #[wasm_bindgen]
    pub fn clear_volume_key_material(&self) {
        clear_volume_key_material();
    }

    /// Re-unlock all live encrypted remote mounts belonging to the newly unlocked vault's
    /// `user_id` and reconcile any preserved uncertain commit `op_id` receipts.
    #[wasm_bindgen]
    pub async fn unlock_same_identity_mounts(&self) -> u32 {
        unlock_same_identity_volume_mounts().await
    }
}

// ---------------------------------------------------------------------------
// Strict canonical base64url & Worker-local vault contract types
// ---------------------------------------------------------------------------

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decode an unpadded canonical `URL_SAFE_NO_PAD` base64url string of exact decoded
/// byte length `N`. Rejects padding, non-base64url bytes, `len % 4 == 1`, and non-zero trailing
/// unused bits.
pub(crate) fn decode_b64url_exact<const N: usize>(input: &str) -> vfs::Result<[u8; N]> {
    let bytes = input.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(Errno::EINVAL);
    }
    let full_groups = bytes.len() / 4;
    let decoded_len = full_groups * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    if decoded_len != N {
        return Err(Errno::EINVAL);
    }
    let mut out = [0u8; N];
    let mut in_i = 0;
    let mut out_i = 0;
    for _ in 0..full_groups {
        let a = b64url_val(bytes[in_i]).ok_or(Errno::EINVAL)?;
        let b = b64url_val(bytes[in_i + 1]).ok_or(Errno::EINVAL)?;
        let c = b64url_val(bytes[in_i + 2]).ok_or(Errno::EINVAL)?;
        let d = b64url_val(bytes[in_i + 3]).ok_or(Errno::EINVAL)?;
        out[out_i] = (a << 2) | (b >> 4);
        out[out_i + 1] = (b << 4) | (c >> 2);
        out[out_i + 2] = (c << 6) | d;
        in_i += 4;
        out_i += 3;
    }
    match rem {
        0 => {}
        2 => {
            let a = b64url_val(bytes[in_i]).ok_or(Errno::EINVAL)?;
            let b = b64url_val(bytes[in_i + 1]).ok_or(Errno::EINVAL)?;
            if (b & 0x0f) != 0 {
                return Err(Errno::EINVAL);
            }
            out[out_i] = (a << 2) | (b >> 4);
        }
        3 => {
            let a = b64url_val(bytes[in_i]).ok_or(Errno::EINVAL)?;
            let b = b64url_val(bytes[in_i + 1]).ok_or(Errno::EINVAL)?;
            let c = b64url_val(bytes[in_i + 2]).ok_or(Errno::EINVAL)?;
            if (c & 0x03) != 0 {
                return Err(Errno::EINVAL);
            }
            out[out_i] = (a << 2) | (b >> 4);
            out[out_i + 1] = (b << 4) | (c >> 2);
        }
        _ => unreachable!(),
    }
    Ok(out)
}

fn verify_pk_matches_kid<const N: usize>(pk_b64: &str, kid_hex: &str) -> vfs::Result<()> {
    if !is_valid_key_id_hex(kid_hex) {
        return Err(Errno::EIO);
    }
    let pk = decode_b64url_exact::<N>(pk_b64).map_err(|_| Errno::EIO)?;
    if digest_to_hex(&sha384(&pk)) != kid_hex {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Public identity metadata returned by Worker-local `vaultHost.getPublicVolumeIdentity()`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicVolumeIdentity {
    pub recipient_kid_hex: String,
    pub granter_kid_hex: String,
    pub ml_kem_1024_pk_b64: String,
    pub ml_dsa_87_pk_b64: String,
    pub user_id: String,
    pub key_version: u32,
}

impl PublicVolumeIdentity {
    fn validate(&self) -> vfs::Result<()> {
        if self.user_id.trim().is_empty() || self.key_version < 1 {
            return Err(Errno::EACCES);
        }
        verify_pk_matches_kid::<ML_KEM_1024_PK_BYTES>(
            &self.ml_kem_1024_pk_b64,
            &self.recipient_kid_hex,
        )
        .map_err(|_| Errno::EACCES)?;
        verify_pk_matches_kid::<ML_DSA_87_PK_BYTES>(&self.ml_dsa_87_pk_b64, &self.granter_kid_hex)
            .map_err(|_| Errno::EACCES)?;
        Ok(())
    }
}

/// Active authorized non-revoked member entry from `GET /api/volumes/members-keys?volume=<id>`.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VolumeMemberKey {
    #[serde(default)]
    #[allow(dead_code)]
    pub uid: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    pub user_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub principal_kind: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub key_version: Option<u32>,
    pub ml_kem_1024_pk_b64: String,
    pub kem_kid_hex: String,
    #[serde(default)]
    pub ml_dsa_87_pk_b64: Option<String>,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub sa_kid: Option<String>,
}

/// Signing-only active or historical/revoked granter key from `GET /api/volumes/members-keys`.
/// Used STRICTLY for verifying pre-existing `DekWrapV2` signatures (NEVER as DEK wrap recipients).
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VolumeGranterKey {
    #[serde(default)]
    #[allow(dead_code)]
    pub uid: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    pub user_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub principal_kind: Option<String>,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub active: Option<bool>,
}

/// Authenticated response from `GET /api/volumes/members-keys?volume=<id>` (#884 contract).
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VolumeMembersKeysResponse {
    #[serde(default)]
    pub volume: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub tenant: Option<String>,
    pub members: Vec<VolumeMemberKey>,
    #[serde(default)]
    pub granters: Vec<VolumeGranterKey>,
}

/// Subset of canonical `DekWrapV2` JSON checked client-side for metadata & uniform `dek_commit_b64`
/// binding (full cryptographic validation happens inside `vault-host.js` / `pqc_auth_bg.wasm`).
#[derive(Deserialize)]
struct DekWrapMetaView {
    version: u8,
    origin_lineage_id_hex: String,
    key_epoch: u32,
    recipient_kid_hex: String,
    granter_kid_hex: String,
    dek_commit_b64: String,
}

pub(crate) trait VolumeVaultHost: 'static {
    fn identity(&self) -> vfs::Result<Option<PublicVolumeIdentity>>;
    fn unwrap_dek<'a>(
        &'a self,
        wrap_json: &'a str,
        expected_granter_vk_b64: &'a str,
        expected_lineage_id_hex: &'a str,
        expected_key_epoch: KeyEpoch,
    ) -> BoxFuture<'a, VolumeDek>;
    fn wrap_dek<'a>(
        &'a self,
        dek: &'a VolumeDek,
        origin_lineage_id_hex: &'a str,
        key_epoch: KeyEpoch,
        recipient_ek_b64: &'a str,
    ) -> BoxFuture<'a, StoredDekWrap>;
    fn members_keys<'a>(&'a self, volume: &'a str) -> BoxFuture<'a, VolumeMembersKeysResponse>;
}

/// RAII scrubber guaranteeing transient JS `Uint8Array` DEK buffers are `.fill(0)`'d on drop.
struct JsUint8ArrayZeroizeGuard(js_sys::Uint8Array);

impl Drop for JsUint8ArrayZeroizeGuard {
    fn drop(&mut self) {
        self.0.fill(0, 0, self.0.length());
    }
}

fn map_vault_js_err(err: &JsValue) -> Errno {
    if let Some(code) = js_sys::Reflect::get(err, &JsValue::from_str("code"))
        .ok()
        .and_then(|v| v.as_string())
        && matches!(code.as_str(), "vault_locked" | "dek_unwrap_failed")
    {
        return Errno::EACCES;
    }
    if let Some(errno_str) = js_sys::Reflect::get(err, &JsValue::from_str("errno"))
        .ok()
        .and_then(|v| v.as_string())
        && let Ok(errno) = serde_json::from_value::<Errno>(serde_json::Value::String(errno_str))
    {
        return errno;
    }
    Errno::EACCES
}

#[derive(Clone)]
struct VolumeAuthContext {
    token: String,
    instance: String,
    tenant: Option<String>,
    state: Rc<RefCell<crate::State>>,
}

impl VolumeAuthContext {
    fn is_live(&self) -> bool {
        self.state.borrow().volume_tokens.contains(&self.token)
    }

    fn build_headers(&self, extra: &[(&str, &str)]) -> vfs::Result<js_sys::Object> {
        let fields = js_sys::Object::new();
        for (k, v) in extra.iter().copied().chain([
            ("X-OS-Instance", self.instance.as_str()),
            ("X-Process-Token", self.token.as_str()),
        ]) {
            js_sys::Reflect::set(&fields, &k.into(), &v.into()).map_err(|_| Errno::EINVAL)?;
        }
        if let Some(tenant) = self.tenant.as_deref() {
            js_sys::Reflect::set(&fields, &"X-OS-Tenant".into(), &tenant.into())
                .map_err(|_| Errno::EINVAL)?;
        }
        Ok(fields)
    }
}

struct BrowserVaultHost {
    auth: VolumeAuthContext,
}

impl VolumeVaultHost for BrowserVaultHost {
    fn identity(&self) -> vfs::Result<Option<PublicVolumeIdentity>> {
        if !self.auth.is_live() {
            return Err(Errno::EACCES);
        }
        let val = js_volume_dek_identity().map_err(|e| map_vault_js_err(&e))?;
        if val.is_null() || val.is_undefined() {
            return Ok(None);
        }
        let raw = if let Some(s) = val.as_string() {
            s
        } else {
            js_sys::JSON::stringify(&val)
                .map_err(|_| Errno::EIO)?
                .as_string()
                .ok_or(Errno::EIO)?
        };
        let id: PublicVolumeIdentity = serde_json::from_str(&raw).map_err(|_| Errno::EACCES)?;
        id.validate()?;
        Ok(Some(id))
    }

    fn unwrap_dek<'a>(
        &'a self,
        wrap_json: &'a str,
        expected_granter_vk_b64: &'a str,
        expected_lineage_id_hex: &'a str,
        expected_key_epoch: KeyEpoch,
    ) -> BoxFuture<'a, VolumeDek> {
        Box::pin(async move {
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            if wrap_json.is_empty() || wrap_json.len() > MAX_DEK_WRAP_JSON_BYTES {
                return Err(Errno::EINVAL);
            }
            let val = js_volume_dek_unwrap(
                wrap_json,
                expected_granter_vk_b64,
                expected_lineage_id_hex,
                expected_key_epoch,
            )
            .await
            .map_err(|e| map_vault_js_err(&e))?;
            let arr = val
                .dyn_into::<js_sys::Uint8Array>()
                .map_err(|_| Errno::EIO)?;
            let guard = JsUint8ArrayZeroizeGuard(arr);
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            if guard.0.length() as usize != VolumeDek::LEN {
                return Err(Errno::EIO);
            }
            let mut raw = Zeroizing::new([0u8; VolumeDek::LEN]);
            guard.0.copy_to(raw.as_mut());
            drop(guard);
            Ok(VolumeDek::from_zeroizing(raw))
        })
    }

    fn wrap_dek<'a>(
        &'a self,
        dek: &'a VolumeDek,
        origin_lineage_id_hex: &'a str,
        key_epoch: KeyEpoch,
        recipient_ek_b64: &'a str,
    ) -> BoxFuture<'a, StoredDekWrap> {
        Box::pin(async move {
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let js_dek = JsUint8ArrayZeroizeGuard(js_sys::Uint8Array::from(dek.as_slice()));
            let val = js_volume_dek_wrap(
                &js_dek.0,
                origin_lineage_id_hex,
                key_epoch,
                recipient_ek_b64,
            )
            .await
            .map_err(|e| map_vault_js_err(&e))?;
            drop(js_dek);
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let raw = if let Some(s) = val.as_string() {
                s
            } else {
                js_sys::JSON::stringify(&val)
                    .map_err(|_| Errno::EIO)?
                    .as_string()
                    .ok_or(Errno::EIO)?
            };
            let wrap: StoredDekWrap = serde_json::from_str(&raw).map_err(|_| Errno::EIO)?;
            wrap.validate()?;
            Ok(wrap)
        })
    }

    fn members_keys<'a>(&'a self, volume: &'a str) -> BoxFuture<'a, VolumeMembersKeysResponse> {
        Box::pin(async move {
            if !abi::auth_v2::valid_id(volume) {
                return Err(Errno::EINVAL);
            }
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let headers = self.auth.build_headers(&[("X-OS-Volume", volume)])?;
            let r = js_volume_members_keys(volume, &headers)
                .await
                .map_err(|_| Errno::ENOTCONN)?;
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let get = |key: &str| js_sys::Reflect::get(&r, &key.into()).map_err(|_| Errno::EIO);
            let status = get("status")?.as_f64().ok_or(Errno::EIO)? as u16;
            let body = get("body")?
                .dyn_into::<js_sys::Uint8Array>()
                .map_err(|_| Errno::EIO)?
                .to_vec();
            parse_members_keys_reply(volume, status, &body)
        })
    }
}

fn parse_members_keys_reply(
    volume: &str,
    status: u16,
    body: &[u8],
) -> vfs::Result<VolumeMembersKeysResponse> {
    if !(200..300).contains(&status) {
        if let Ok(err) = serde_json::from_slice::<VolumeError>(body) {
            return Err(err.errno);
        }
        return Err(match status {
            401 | 403 => Errno::EACCES,
            404 => Errno::ENOENT,
            412 => Errno::ESTALE,
            _ => Errno::EIO,
        });
    }
    let parsed: VolumeMembersKeysResponse = serde_json::from_slice(body).map_err(|_| Errno::EIO)?;
    if let Some(ref resp_vol) = parsed.volume
        && resp_vol != volume
    {
        return Err(Errno::EIO);
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Single-threaded async mutex (serializes concurrent key-epoch rotations)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LocalAsyncMutex {
    locked: Cell<bool>,
    waiters: RefCell<VecDeque<Waker>>,
}

struct LocalAsyncMutexGuard<'a>(&'a LocalAsyncMutex);

impl Drop for LocalAsyncMutexGuard<'_> {
    fn drop(&mut self) {
        self.0.locked.set(false);
        if let Some(waker) = self.0.waiters.borrow_mut().pop_front() {
            waker.wake();
        }
    }
}

impl LocalAsyncMutex {
    async fn lock(&self) -> LocalAsyncMutexGuard<'_> {
        struct LockFut<'a>(&'a LocalAsyncMutex);
        impl<'a> Future for LockFut<'a> {
            type Output = LocalAsyncMutexGuard<'a>;
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                if !self.0.locked.replace(true) {
                    Poll::Ready(LocalAsyncMutexGuard(self.0))
                } else {
                    self.0.waiters.borrow_mut().push_back(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
        LockFut(self).await
    }
}

// ---------------------------------------------------------------------------
// Scope attenuation & BrowserVolumeTransport
// ---------------------------------------------------------------------------

pub(crate) fn remote_volume_request_scope(
    volume: &str,
    ro: bool,
) -> vfs::Result<abi::auth_v2::RemoteScope> {
    if !abi::auth_v2::valid_id(volume) {
        return Err(Errno::EINVAL);
    }
    Ok(abi::auth_v2::RemoteScope {
        volumes: true,
        volumes_ro: ro,
        volume_ids: vec![volume.to_string()],
        ..Default::default()
    })
}

pub(crate) fn remote_volume_grant_matches(
    issued: &abi::auth_v2::RemoteScope,
    volume: &str,
    ro: bool,
) -> bool {
    let Ok(requested) = remote_volume_request_scope(volume, ro) else {
        return false;
    };
    issued.allows_volume(volume, !ro)
        && issued.volume_ids.len() == 1
        && issued.volume_ids[0] == volume
        && (!ro || issued.volumes_ro)
        && issued.registry_repos.is_empty()
        && issued.cluster_prefixes.is_empty()
        && issued.cluster_node_id.is_none()
        && requested.attenuate_without_net(issued) == *issued
}

/// Shared signal between transport and [`RekeyController`].
///
/// When `intercept` is enabled on a mounted RW encrypted volume and `PackGateway` or
/// `StorageVolume` DO returns `VolumeError { errno: ESTALE, rekey_required: true }` (HTTP 412),
/// rewriting the in-flight errno to `EAGAIN` prevents `RemoteVolumeStore` from dropping the live
/// writer `Fence` and prevents `CowFs` from permanently setting `fenced = true` (since the writer
/// still holds the active fence required to submit `Op::RotateKeyEpoch`). [`RekeyController`]
/// consumes `rekey_needed`, rotates the key epoch, updates `CowFs::set_crypto`, and retries up to
/// [`MAX_REKEY_RETRIES`] times — returning `Errno::ESTALE` (never leaking `EAGAIN`) if rotation
/// cannot complete.
#[derive(Clone, Default)]
pub(crate) struct RekeySignal {
    intercept: Rc<Cell<bool>>,
    rekey_needed: Rc<Cell<bool>>,
}

impl RekeySignal {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set_intercept(&self, enabled: bool) {
        self.intercept.set(enabled);
    }

    pub(crate) fn take_rekey_needed(&self) -> bool {
        self.rekey_needed.replace(false)
    }

    fn pause_intercept(&self) -> RekeyInterceptPauseGuard<'_> {
        let prev = self.intercept.replace(false);
        RekeyInterceptPauseGuard { signal: self, prev }
    }

    pub(crate) fn process_reply(&self, mut reply: RemoteHttpReply) -> RemoteHttpReply {
        if (200..300).contains(&reply.status) {
            return reply;
        }
        if let Ok(err) = serde_json::from_slice::<VolumeError>(&reply.body)
            && err.errno == Errno::ESTALE
            && err.rekey_required
        {
            self.rekey_needed.set(true);
            if self.intercept.get()
                && let Ok(rewritten) = serde_json::to_vec(&VolumeError {
                    errno: Errno::EAGAIN,
                    rekey_required: true,
                })
            {
                reply.body = rewritten;
            }
        }
        reply
    }
}

struct RekeyInterceptPauseGuard<'a> {
    signal: &'a RekeySignal,
    prev: bool,
}

impl Drop for RekeyInterceptPauseGuard<'_> {
    fn drop(&mut self) {
        self.signal.intercept.set(self.prev);
    }
}

pub(crate) struct BrowserVolumeTransport {
    auth: VolumeAuthContext,
    rekey_signal: RekeySignal,
}

impl BrowserVolumeTransport {
    /// The mount outlives the process that called mount(2). Give it an attenuated
    /// credential with its own renewal and revocation lifetime.
    async fn derive(
        state: Rc<RefCell<crate::State>>,
        pid: Option<u32>,
        cred: &Cred,
        volume: &str,
        ro: bool,
        tenant: Option<String>,
        rekey_signal: RekeySignal,
    ) -> vfs::Result<Self> {
        use abi::auth_v2::{DeriveServiceCred, Request, Response};
        let requested_scope = remote_volume_request_scope(volume, ro)?;
        let (generation, session_gen) = {
            let s = state.borrow();
            (s.account_epoch, s.cloud_session_gen)
        };
        let parent_token = match &cred.token {
            Some(token) => token.clone(),
            None => {
                crate::mint_for_service(
                    &state,
                    pid.ok_or(Errno::EACCES)?,
                    crate::ServiceMintKind::Volumes,
                )
                .await
                .map_err(|e| e.errno)?
                .token
            }
        };

        let (instance_id, host_proof) = crate::ensure_remote_attached_state(&state)
            .await
            .map_err(|e| e.errno)?;
        let cgroup = pid.and_then(|pid| state.borrow().table.proc(pid).map(|p| p.cgroup.clone()));
        let request = Request::DeriveServiceCred(DeriveServiceCred {
            instance_id: instance_id.clone(),
            host_proof,
            parent_token,
            scope: requested_scope,
            cloud_access: false,
            cgroup,
            umask: None,
            revoke_parent: false,
            rbps: None,
            wbps: None,
            requested_expires: None,
        });
        let Response::Cred(issued) = crate::service_auth_request(&request)
            .await
            .map_err(|e| e.errno)?
        else {
            return Err(Errno::EIO);
        };
        let valid = {
            let s = state.borrow();
            s.remote_attached
                && s.cloud_session_gen == session_gen
                && s.account_epoch == generation
                && !s.pending_detach
                && s.cloud_session
                    .as_ref()
                    .is_some_and(|cs| !cs.revoked && cs.cloud_uid == issued.uid)
                && remote_volume_grant_matches(&issued.scope, volume, ro)
        };
        if !valid {
            crate::revoke_remote_tokens_state(&state, vec![issued.token]).await;
            return Err(Errno::EACCES);
        }
        state
            .borrow_mut()
            .volume_tokens
            .insert(issued.token.clone());
        Ok(Self {
            auth: VolumeAuthContext {
                token: issued.token,
                instance: instance_id,
                tenant,
                state,
            },
            rekey_signal,
        })
    }

    fn vault_host(&self) -> Rc<dyn VolumeVaultHost> {
        Rc::new(BrowserVaultHost {
            auth: self.auth.clone(),
        })
    }
}

impl Drop for BrowserVolumeTransport {
    fn drop(&mut self) {
        if self
            .auth
            .state
            .borrow_mut()
            .volume_tokens
            .remove(&self.auth.token)
        {
            let state = self.auth.state.clone();
            let token = self.auth.token.clone();
            wasm_bindgen_futures::spawn_local(async move {
                crate::revoke_remote_tokens_state(&state, vec![token]).await;
            });
        }
    }
}

impl RemoteVolumeTransport for BrowserVolumeTransport {
    fn keep_alive(
        &self,
        secs: u64,
        renew: cowfs::remote::Renewal,
    ) -> vfs::Result<Box<dyn cowfs::remote::RenewalGuard>> {
        Ok(Box::new(RemoteLeaseGuard::timer(secs, renew)?))
    }
    fn cleanup(&self, cleanup: BoxFuture<'static, ()>) {
        wasm_bindgen_futures::spawn_local(async move {
            let _ = cleanup.await;
        });
    }
    fn monotonic_seconds(&self) -> u64 {
        (monotonic_ms() / 1000.0) as u64
    }
    fn fetch<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, RemoteHttpReply> {
        Box::pin(async move {
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let extra: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let fields = self.auth.build_headers(&extra)?;
            let r = fetch_volume(method, path, &fields, &js_sys::Uint8Array::from(body))
                .await
                .map_err(|_| Errno::ENOTCONN)?;
            if !self.auth.is_live() {
                return Err(Errno::EACCES);
            }
            let get = |key: &str| js_sys::Reflect::get(&r, &key.into()).map_err(|_| Errno::EIO);
            let reply = RemoteHttpReply {
                status: get("status")?.as_f64().ok_or(Errno::EIO)? as u16,
                content_length: get("length")?.as_f64().map(|n| n as u64),
                body: get("body")?
                    .dyn_into::<js_sys::Uint8Array>()
                    .map_err(|_| Errno::EIO)?
                    .to_vec(),
            };
            Ok(self.rekey_signal.process_reply(reply))
        })
    }
}

// ---------------------------------------------------------------------------
// Wave E symmetric crypto resolution, wrapping, initialization, and rotation
// ---------------------------------------------------------------------------

fn validate_and_collect_recipients(
    volume: &str,
    identity: &PublicVolumeIdentity,
    members_resp: &VolumeMembersKeysResponse,
    allow_self_when_empty: bool,
) -> vfs::Result<Vec<(String, String)>> {
    if let Some(ref resp_vol) = members_resp.volume
        && resp_vol != volume
    {
        return Err(Errno::EIO);
    }
    let mut recipients: BTreeMap<String, String> = BTreeMap::new();
    for m in &members_resp.members {
        verify_pk_matches_kid::<ML_KEM_1024_PK_BYTES>(&m.ml_kem_1024_pk_b64, &m.kem_kid_hex)?;
        if let (Some(vk_b64), Some(dsa_kid)) =
            (m.ml_dsa_87_pk_b64.as_deref(), m.dsa_kid_hex.as_deref())
        {
            verify_pk_matches_kid::<ML_DSA_87_PK_BYTES>(vk_b64, dsa_kid)?;
        }
        recipients
            .entry(m.kem_kid_hex.clone())
            .or_insert_with(|| m.ml_kem_1024_pk_b64.clone());
    }
    if recipients.is_empty() {
        if allow_self_when_empty {
            recipients.insert(
                identity.recipient_kid_hex.clone(),
                identity.ml_kem_1024_pk_b64.clone(),
            );
        } else {
            return Err(Errno::EACCES);
        }
    } else if !recipients.contains_key(&identity.recipient_kid_hex) {
        // Active member directory strictly excludes revoked / unauthorized / keyless principals.
        return Err(Errno::EACCES);
    }
    if recipients.len() > MAX_DEK_WRAPS_PER_UPDATE {
        return Err(Errno::E2BIG);
    }
    Ok(recipients.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
async fn wrap_dek_for_validated_recipients(
    vault: &dyn VolumeVaultHost,
    identity: &PublicVolumeIdentity,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    dek: &VolumeDek,
    recipients: Vec<(String, String)>,
    start_key_epoch: u64,
) -> vfs::Result<Vec<StoredDekWrap>> {
    let lineage_hex = origin_lineage_id.to_hex();
    let mut wraps = Vec::with_capacity(recipients.len());
    let mut expected_commit: Option<String> = None;
    for (recipient_kid, recipient_ek_b64) in recipients {
        let wrap = vault
            .wrap_dek(dek, &lineage_hex, key_epoch, &recipient_ek_b64)
            .await?;
        if current_volume_key_epoch() != start_key_epoch {
            return Err(Errno::EACCES);
        }
        wrap.validate()?;
        if wrap.origin_lineage_id != origin_lineage_id
            || wrap.key_epoch != key_epoch
            || wrap.recipient_kid_hex != recipient_kid
            || wrap.granter_kid_hex != identity.granter_kid_hex
        {
            return Err(Errno::EIO);
        }
        let parsed: DekWrapMetaView =
            serde_json::from_str(&wrap.wrap_json).map_err(|_| Errno::EIO)?;
        if parsed.version != 2
            || parsed.origin_lineage_id_hex != lineage_hex
            || parsed.key_epoch != key_epoch
            || parsed.recipient_kid_hex != recipient_kid
            || parsed.granter_kid_hex != identity.granter_kid_hex
            || parsed.dek_commit_b64.is_empty()
        {
            return Err(Errno::EIO);
        }
        match expected_commit.as_deref() {
            None => expected_commit = Some(parsed.dek_commit_b64),
            Some(commit) if commit == parsed.dek_commit_b64 => {}
            Some(_) => return Err(Errno::EIO),
        }
        wraps.push(wrap);
    }
    Ok(wraps)
}

#[allow(clippy::too_many_arguments)]
async fn wrap_dek_for_members(
    vault: &dyn VolumeVaultHost,
    volume: &str,
    identity: &PublicVolumeIdentity,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    dek: &VolumeDek,
    start_key_epoch: u64,
    allow_self_when_empty: bool,
) -> vfs::Result<Vec<StoredDekWrap>> {
    if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    let members_resp = vault.members_keys(volume).await?;
    if current_volume_key_epoch() != start_key_epoch {
        return Err(Errno::EACCES);
    }
    let recipients =
        validate_and_collect_recipients(volume, identity, &members_resp, allow_self_when_empty)?;
    wrap_dek_for_validated_recipients(
        vault,
        identity,
        origin_lineage_id,
        key_epoch,
        dek,
        recipients,
        start_key_epoch,
    )
    .await
}

async fn resolve_granter_vk_b64(
    vault: &dyn VolumeVaultHost,
    volume: &str,
    identity: &PublicVolumeIdentity,
    granter_kid_hex: &str,
    cached_directory: &mut Option<VolumeMembersKeysResponse>,
    start_key_epoch: u64,
) -> vfs::Result<String> {
    if !is_valid_key_id_hex(granter_kid_hex) {
        return Err(Errno::EACCES);
    }
    if granter_kid_hex == identity.granter_kid_hex {
        return Ok(identity.ml_dsa_87_pk_b64.clone());
    }
    if cached_directory.is_none() {
        let resp = vault.members_keys(volume).await?;
        if current_volume_key_epoch() != start_key_epoch {
            return Err(Errno::EACCES);
        }
        if let Some(ref resp_vol) = resp.volume
            && resp_vol != volume
        {
            return Err(Errno::EIO);
        }
        *cached_directory = Some(resp);
    }
    let dir = cached_directory.as_ref().ok_or(Errno::EACCES)?;
    for m in &dir.members {
        if let (Some(dsa_kid), Some(vk_b64)) =
            (m.dsa_kid_hex.as_deref(), m.ml_dsa_87_pk_b64.as_deref())
            && dsa_kid == granter_kid_hex
        {
            verify_pk_matches_kid::<ML_DSA_87_PK_BYTES>(vk_b64, granter_kid_hex)
                .map_err(|_| Errno::EACCES)?;
            return Ok(vk_b64.to_owned());
        }
    }
    for g in &dir.granters {
        if g.dsa_kid_hex == granter_kid_hex {
            verify_pk_matches_kid::<ML_DSA_87_PK_BYTES>(&g.ml_dsa_87_pk_b64, granter_kid_hex)
                .map_err(|_| Errno::EACCES)?;
            return Ok(g.ml_dsa_87_pk_b64.clone());
        }
    }
    Err(Errno::EACCES)
}

fn insert_keyring_checked(
    keyring: &mut LineageKeyring,
    lineage: LineageId,
    epoch: KeyEpoch,
    dek: VolumeDek,
) -> vfs::Result<()> {
    if let Some(existing) = keyring.get(&lineage, epoch) {
        if existing != &dek {
            return Err(Errno::EIO);
        }
        return Ok(());
    }
    keyring.insert(lineage, epoch, dek)?;
    Ok(())
}

async fn unwrap_checked(
    vault: &dyn VolumeVaultHost,
    volume: &str,
    identity: &PublicVolumeIdentity,
    wrap: &StoredDekWrap,
    cached_directory: &mut Option<VolumeMembersKeysResponse>,
    start_key_epoch: u64,
) -> vfs::Result<VolumeDek> {
    wrap.validate()?;
    if wrap.recipient_kid_hex != identity.recipient_kid_hex {
        return Err(Errno::EACCES);
    }
    let granter_vk_b64 = resolve_granter_vk_b64(
        vault,
        volume,
        identity,
        &wrap.granter_kid_hex,
        cached_directory,
        start_key_epoch,
    )
    .await?;
    let dek = vault
        .unwrap_dek(
            &wrap.wrap_json,
            &granter_vk_b64,
            &wrap.origin_lineage_id.to_hex(),
            wrap.key_epoch,
        )
        .await?;
    if current_volume_key_epoch() != start_key_epoch {
        return Err(Errno::EACCES);
    }
    Ok(dek)
}

async fn resolve_volume_encryption_meta<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    head: &cowtree::VolumeHead,
) -> vfs::Result<VolumeEncryptionMeta> {
    let meta = match head.encryption.clone() {
        Some(m) => m,
        None => store.get_encryption_meta().await.map_err(|e| match e {
            Errno::ENOTCONN => Errno::ENOTCONN,
            _ => Errno::EACCES,
        })?,
    };
    meta.validate().map_err(|_| Errno::EACCES)?;
    Ok(meta)
}

struct ResolvedMountCrypto {
    ctx: VolumeCryptoContext,
    meta: VolumeEncryptionMeta,
}

#[allow(clippy::too_many_arguments)]
async fn open_keyring_from_wraps(
    vault: &dyn VolumeVaultHost,
    volume: &str,
    identity: &PublicVolumeIdentity,
    primary_wrap: &StoredDekWrap,
    primary_dek: &VolumeDek,
    all_my_wraps: &[&StoredDekWrap],
    sealed_keyring: Option<&[u8]>,
    cached_directory: &mut Option<VolumeMembersKeysResponse>,
    start_key_epoch: u64,
) -> vfs::Result<LineageKeyring> {
    let mut keyring = if let Some(sealed) = sealed_keyring.filter(|b| !b.is_empty()) {
        match LineageKeyring::open_keyring(
            sealed,
            primary_wrap.origin_lineage_id,
            primary_wrap.key_epoch,
            primary_dek,
        ) {
            Ok(kr) => kr,
            Err(_) => {
                // `GetDekWraps` may fall back to the latest epoch keyring stored for
                // `origin_lineage_id` (#884); try verified older wraps in descending epoch order
                // and fail closed (`EIO`) if none authenticate the sealed keyring.
                let mut candidates: Vec<&StoredDekWrap> = all_my_wraps
                    .iter()
                    .copied()
                    .filter(|w| {
                        w.origin_lineage_id == primary_wrap.origin_lineage_id
                            && w.key_epoch != primary_wrap.key_epoch
                    })
                    .collect();
                candidates.sort_by_key(|a| std::cmp::Reverse(a.key_epoch));
                let mut opened = None;
                for cand in candidates {
                    let cand_dek = unwrap_checked(
                        vault,
                        volume,
                        identity,
                        cand,
                        cached_directory,
                        start_key_epoch,
                    )
                    .await?;
                    if let Ok(mut kr) = LineageKeyring::open_keyring(
                        sealed,
                        cand.origin_lineage_id,
                        cand.key_epoch,
                        &cand_dek,
                    ) {
                        insert_keyring_checked(
                            &mut kr,
                            cand.origin_lineage_id,
                            cand.key_epoch,
                            cand_dek,
                        )?;
                        opened = Some(kr);
                        break;
                    }
                }
                opened.ok_or(Errno::EIO)?
            }
        }
    } else {
        LineageKeyring::new()
    };

    insert_keyring_checked(
        &mut keyring,
        primary_wrap.origin_lineage_id,
        primary_wrap.key_epoch,
        primary_dek.clone(),
    )?;

    if sealed_keyring.is_none_or(<[u8]>::is_empty) {
        for &w in all_my_wraps {
            if !keyring.contains(&w.origin_lineage_id, w.key_epoch) {
                let dek = unwrap_checked(
                    vault,
                    volume,
                    identity,
                    w,
                    cached_directory,
                    start_key_epoch,
                )
                .await?;
                insert_keyring_checked(&mut keyring, w.origin_lineage_id, w.key_epoch, dek)?;
            }
        }
    }

    Ok(keyring)
}

#[allow(clippy::too_many_arguments)]
async fn init_epoch_one_on_empty_volume<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    vault: &dyn VolumeVaultHost,
    volume: &VolumeId,
    head: &cowtree::VolumeHead,
    identity: &PublicVolumeIdentity,
    meta: &VolumeEncryptionMeta,
    writer_mode: WriterMode,
    mut base_keyring: LineageKeyring,
    allow_verified_ancestor_root: bool,
    start_key_epoch: u64,
) -> vfs::Result<ResolvedMountCrypto> {
    if head.epoch != 0 {
        return Err(Errno::EACCES);
    }
    if head.root != cowtree::CasDigest::ZERO {
        if !allow_verified_ancestor_root {
            return Err(Errno::EACCES);
        }
        // Only a freshly forked child whose inherited genesis root is sealed under an ancestor
        // lineage already unwrapped in `base_keyring` may initialize its fresh write lineage.
        let raw_root = store.get_node(&head.root).await?;
        if current_volume_key_epoch() != start_key_epoch {
            return Err(Errno::EACCES);
        }
        if !cowtree::is_encrypted_envelope(&raw_root) {
            return Err(Errno::EACCES);
        }
        let outer = cowtree::inspect_outer_envelope_verified(&head.root, &raw_root)?;
        if outer.kind != cowtree::EnvelopeKind::RootObject
            || outer.origin_lineage_id == meta.origin_lineage_id
            || !meta.ancestor_lineages.contains(&outer.origin_lineage_id)
            || !base_keyring.contains(&outer.origin_lineage_id, outer.key_epoch)
        {
            return Err(Errno::EACCES);
        }
    }
    let target_epoch = if allow_verified_ancestor_root
        && (meta.rekey_required || meta.min_write_epoch > KEY_EPOCH_INITIAL)
    {
        meta.key_epoch
            .checked_add(1)
            .ok_or(Errno::EINVAL)?
            .max(meta.min_write_epoch)
    } else {
        KEY_EPOCH_INITIAL
    };
    let dek = VolumeDek::generate()?;
    insert_keyring_checked(
        &mut base_keyring,
        meta.origin_lineage_id,
        target_epoch,
        dek.clone(),
    )?;
    let sealed_keyring =
        base_keyring.seal_keyring(meta.origin_lineage_id, target_epoch, &dek)?;
    let wraps = wrap_dek_for_members(
        vault,
        &volume.0,
        identity,
        meta.origin_lineage_id,
        target_epoch,
        &dek,
        start_key_epoch,
        !allow_verified_ancestor_root,
    )
    .await?;
    let update = KeyEpochUpdate {
        origin_lineage_id: meta.origin_lineage_id,
        new_key_epoch: target_epoch,
        wraps,
        sealed_keyring,
    };
    update.validate()?;
    if current_volume_key_epoch() != start_key_epoch {
        return Err(Errno::EACCES);
    }
    let updated_meta = if allow_verified_ancestor_root {
        let lease = store.acquire_writer(volume, writer_mode).await?;
        if current_volume_key_epoch() != start_key_epoch
            || lease.head.epoch != 0
            || lease.head.root != head.root
        {
            let _ = store.release_writer(lease).await;
            return Err(Errno::EACCES);
        }
        let fence = Fence::from(&lease.head);
        let res = store.rotate_key_epoch(fence, update).await;
        let _ = store.release_writer(lease).await;
        res?
    } else {
        match store
            .init_volume_mode(VolumeEncryptionMode::Encrypted, Some(update.clone()))
            .await
        {
            Ok(m) => m,
            Err(Errno::EEXIST | Errno::EINVAL) => {
                // Mode row already exists without wraps; re-check under writer lease that the
                // volume is still genuinely empty before registering epoch 1.
                let lease = store.acquire_writer(volume, writer_mode).await?;
                if current_volume_key_epoch() != start_key_epoch
                    || lease.head.epoch != 0
                    || lease.head.root != cowtree::CasDigest::ZERO
                {
                    let _ = store.release_writer(lease).await;
                    return Err(Errno::EACCES);
                }
                let fence = Fence::from(&lease.head);
                let res = store.rotate_key_epoch(fence, update).await;
                let _ = store.release_writer(lease).await;
                res?
            }
            Err(e) => return Err(e),
        }
    };
    updated_meta.validate().map_err(|_| Errno::EIO)?;
    if updated_meta.mode != VolumeEncryptionMode::Encrypted
        || updated_meta.origin_lineage_id != meta.origin_lineage_id
        || updated_meta.key_epoch != target_epoch
    {
        return Err(Errno::EIO);
    }
    if current_volume_key_epoch() != start_key_epoch {
        return Err(Errno::EACCES);
    }
    let ctx = VolumeCryptoContext::encrypted_rw(
        updated_meta.origin_lineage_id,
        updated_meta.key_epoch,
        Arc::new(base_keyring),
    )?;
    Ok(ResolvedMountCrypto {
        ctx,
        meta: updated_meta,
    })
}

#[allow(clippy::too_many_arguments)]
async fn resolve_mount_crypto<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    vault: &dyn VolumeVaultHost,
    volume: &VolumeId,
    head: &cowtree::VolumeHead,
    effective_ro: bool,
    is_snapshot_or_pinned: bool,
    public_unencrypted: bool,
    writer_mode: WriterMode,
    start_key_epoch: u64,
) -> vfs::Result<ResolvedMountCrypto> {
    if public_unencrypted && !effective_ro {
        return Err(Errno::EACCES);
    }
    let meta = resolve_volume_encryption_meta(store, head).await?;
    match meta.mode {
        VolumeEncryptionMode::PublicUnencrypted => {
            if !effective_ro || !public_unencrypted {
                return Err(Errno::EACCES);
            }
            Ok(ResolvedMountCrypto {
                ctx: VolumeCryptoContext::public_unencrypted(),
                meta,
            })
        }
        VolumeEncryptionMode::Encrypted => {
            if public_unencrypted {
                return Err(Errno::EACCES);
            }
            let identity = vault.identity()?.ok_or(Errno::EACCES)?;
            identity.validate()?;
            let (fresh_meta, wraps, sealed_keyring) = store
                .get_dek_wraps(&identity.recipient_kid_hex, None)
                .await?;
            if current_volume_key_epoch() != start_key_epoch {
                return Err(Errno::EACCES);
            }
            fresh_meta.validate().map_err(|_| Errno::EACCES)?;
            if fresh_meta.mode != VolumeEncryptionMode::Encrypted
                || fresh_meta.origin_lineage_id != meta.origin_lineage_id
            {
                return Err(Errno::EACCES);
            }
            for w in &wraps {
                w.validate().map_err(|_| Errno::EIO)?;
            }
            let my_wraps: Vec<&StoredDekWrap> = wraps
                .iter()
                .filter(|w| {
                    w.recipient_kid_hex == identity.recipient_kid_hex
                        && fresh_meta.allows_lineage(&w.origin_lineage_id)
                })
                .collect();

            if my_wraps.is_empty() {
                // Only initialize a fresh epoch-1 DEK when the volume is genuinely empty
                // (`epoch == 0 && root == ZERO`); NEVER overwrite a wrap-less non-zero root!
                if !effective_ro
                    && wraps.is_empty()
                    && head.epoch == 0
                    && head.root == cowtree::CasDigest::ZERO
                    && fresh_meta.key_epoch == KEY_EPOCH_INITIAL
                    && fresh_meta.ancestor_lineages.is_empty()
                {
                    return init_epoch_one_on_empty_volume(
                        store,
                        vault,
                        volume,
                        head,
                        &identity,
                        &fresh_meta,
                        writer_mode,
                        LineageKeyring::new(),
                        false,
                        start_key_epoch,
                    )
                    .await;
                }
                return Err(Errno::EACCES);
            }

            let mut cached_dir = None;
            let active_wrap = my_wraps.iter().copied().find(|w| {
                w.origin_lineage_id == fresh_meta.origin_lineage_id
                    && w.key_epoch == fresh_meta.key_epoch
            });

            if let Some(primary) = active_wrap {
                let primary_dek = unwrap_checked(
                    vault,
                    &volume.0,
                    &identity,
                    primary,
                    &mut cached_dir,
                    start_key_epoch,
                )
                .await?;
                let keyring = open_keyring_from_wraps(
                    vault,
                    &volume.0,
                    &identity,
                    primary,
                    &primary_dek,
                    &my_wraps,
                    sealed_keyring.as_deref(),
                    &mut cached_dir,
                    start_key_epoch,
                )
                .await?;
                if current_volume_key_epoch() != start_key_epoch {
                    return Err(Errno::EACCES);
                }
                let ctx = if effective_ro {
                    VolumeCryptoContext::encrypted_ro(Arc::new(keyring))
                } else {
                    VolumeCryptoContext::encrypted_rw(
                        fresh_meta.origin_lineage_id,
                        fresh_meta.key_epoch,
                        Arc::new(keyring),
                    )?
                };
                return Ok(ResolvedMountCrypto {
                    ctx,
                    meta: fresh_meta,
                });
            }

            // No wrap for current `(origin_lineage_id, key_epoch)`.
            let has_own_lineage_wrap = my_wraps
                .iter()
                .any(|w| w.origin_lineage_id == fresh_meta.origin_lineage_id);

            if is_snapshot_or_pinned && effective_ro {
                let mut candidates = my_wraps.clone();
                candidates.sort_by(|a, b| {
                    let a_own = a.origin_lineage_id == fresh_meta.origin_lineage_id;
                    let b_own = b.origin_lineage_id == fresh_meta.origin_lineage_id;
                    b_own
                        .cmp(&a_own)
                        .then_with(|| b.key_epoch.cmp(&a.key_epoch))
                });
                let primary = *candidates.first().ok_or(Errno::EACCES)?;
                let primary_dek = unwrap_checked(
                    vault,
                    &volume.0,
                    &identity,
                    primary,
                    &mut cached_dir,
                    start_key_epoch,
                )
                .await?;
                let keyring = open_keyring_from_wraps(
                    vault,
                    &volume.0,
                    &identity,
                    primary,
                    &primary_dek,
                    &my_wraps,
                    sealed_keyring.as_deref(),
                    &mut cached_dir,
                    start_key_epoch,
                )
                .await?;
                if current_volume_key_epoch() != start_key_epoch {
                    return Err(Errno::EACCES);
                }
                return Ok(ResolvedMountCrypto {
                    ctx: VolumeCryptoContext::encrypted_ro(Arc::new(keyring)),
                    meta: fresh_meta,
                });
            }

            // Support forked volumes that mint a fresh `origin_lineage_id` while carrying parent
            // ancestor lineage wraps (without downgrading active lineage enforcement).
            if !has_own_lineage_wrap && !fresh_meta.ancestor_lineages.is_empty() {
                let mut anc_wraps: Vec<&StoredDekWrap> = my_wraps
                    .iter()
                    .copied()
                    .filter(|w| fresh_meta.ancestor_lineages.contains(&w.origin_lineage_id))
                    .collect();
                anc_wraps.sort_by_key(|a| std::cmp::Reverse(a.key_epoch));
                if let Some(&anc) = anc_wraps.first() {
                    let anc_dek = unwrap_checked(
                        vault,
                        &volume.0,
                        &identity,
                        anc,
                        &mut cached_dir,
                        start_key_epoch,
                    )
                    .await?;
                    let keyring = open_keyring_from_wraps(
                        vault,
                        &volume.0,
                        &identity,
                        anc,
                        &anc_dek,
                        &my_wraps,
                        sealed_keyring.as_deref(),
                        &mut cached_dir,
                        start_key_epoch,
                    )
                    .await?;
                    if current_volume_key_epoch() != start_key_epoch {
                        return Err(Errno::EACCES);
                    }
                    if effective_ro {
                        return Ok(ResolvedMountCrypto {
                            ctx: VolumeCryptoContext::encrypted_ro(Arc::new(keyring)),
                            meta: fresh_meta,
                        });
                    }
                    if head.epoch == 0 && fresh_meta.key_epoch == KEY_EPOCH_INITIAL {
                        return init_epoch_one_on_empty_volume(
                            store,
                            vault,
                            volume,
                            head,
                            &identity,
                            &fresh_meta,
                            writer_mode,
                            keyring,
                            true,
                            start_key_epoch,
                        )
                        .await;
                    }
                }
            }

            Err(Errno::EACCES)
        }
    }
}

// ---------------------------------------------------------------------------
// Automatic key-epoch rotation controller (`rekey_required` HTTP 412 ESTALE)
// ---------------------------------------------------------------------------

pub(crate) struct RekeyController<T: RemoteVolumeTransport + 'static> {
    volume: VolumeId,
    store: Rc<RemoteVolumeStore<T>>,
    fs: Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    vault: Rc<dyn VolumeVaultHost>,
    signal: RekeySignal,
    encrypted: bool,
    read_only: bool,
    authorized_user_id: Option<String>,
    authorized_key_epoch: Rc<Cell<u64>>,
    rotate_lock: LocalAsyncMutex,
}

impl<T: RemoteVolumeTransport + 'static> RekeyController<T> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        volume: VolumeId,
        store: Rc<RemoteVolumeStore<T>>,
        fs: Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
        vault: Rc<dyn VolumeVaultHost>,
        signal: RekeySignal,
        encrypted: bool,
        read_only: bool,
        authorized_user_id: Option<String>,
        authorized_key_epoch: Rc<Cell<u64>>,
    ) -> Self {
        Self {
            volume,
            store,
            fs,
            vault,
            signal,
            encrypted,
            read_only,
            authorized_user_id,
            authorized_key_epoch,
            rotate_lock: LocalAsyncMutex::default(),
        }
    }

    /// Refresh this mount's authorized write-fence `VOLUME_KEY_EPOCH` strictly after the vault
    /// has been re-unlocked under the exact same `user_id` that originally opened the mount.
    /// Rejects locked mounts or mismatched user identities fail-closed with `Errno::EACCES`.
    #[allow(dead_code)]
    pub(crate) fn refresh_authorized_key_epoch(&self) -> vfs::Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        if self.fs.crypto_is_locked() {
            return Err(Errno::EACCES);
        }
        let expected_uid = self.authorized_user_id.as_deref().ok_or(Errno::EACCES)?;
        let identity = self.vault.identity()?.ok_or(Errno::EACCES)?;
        identity.validate()?;
        if identity.user_id != expected_uid {
            return Err(Errno::EACCES);
        }
        self.authorized_key_epoch.set(current_volume_key_epoch());
        Ok(())
    }

    /// Re-resolve and reinstall `VolumeCryptoContext` after vault lock + same-identity unlock,
    /// refreshing this mount's authorized write-fence generation atomically once keyrings are
    /// restored. Fails closed with `Errno::EACCES` on lock or mismatched `user_id`.
    pub(crate) async fn unlock_same_identity(&self) -> vfs::Result<()> {
        if !self.encrypted {
            return Ok(());
        }
        let expected_uid = self.authorized_user_id.as_deref().ok_or(Errno::EACCES)?;
        let unlock_epoch = current_volume_key_epoch();
        let identity = self.vault.identity()?.ok_or(Errno::EACCES)?;
        identity.validate()?;
        if identity.user_id != expected_uid {
            return Err(Errno::EACCES);
        }
        let head = self.store.read_head(&self.volume).await?;
        if current_volume_key_epoch() != unlock_epoch {
            return Err(Errno::EACCES);
        }
        let resolved = resolve_mount_crypto(
            &self.store,
            &*self.vault,
            &self.volume,
            &head,
            self.read_only,
            false,
            false,
            WriterMode::Exclusive,
            unlock_epoch,
        )
        .await?;
        if current_volume_key_epoch() != unlock_epoch {
            return Err(Errno::EACCES);
        }
        let post_id = self.vault.identity()?.ok_or(Errno::EACCES)?;
        post_id.validate()?;
        if post_id.user_id != expected_uid || !resolved.ctx.is_encrypted() {
            return Err(Errno::EACCES);
        }
        self.fs.set_crypto(resolved.ctx.clone());
        self.authorized_key_epoch.set(unlock_epoch);
        cache_volume_crypto(&self.volume.0, &resolved.ctx);
        Ok(())
    }

    /// Rotate to `new_key_epoch = meta.key_epoch.saturating_add(1).max(meta.min_write_epoch)`
    /// (preserving all historical epochs and forked ancestor keys in the sealed `LineageKeyring`),
    /// or refresh the local keyring if the volume epoch already advanced cleanly.
    pub(crate) async fn rotate_or_refresh_epoch(&self) -> vfs::Result<()> {
        if !self.encrypted || self.read_only {
            return Err(Errno::EACCES);
        }
        let observed_epoch_before = self
            .fs
            .crypto()
            .and_then(|c| c.active_write.map(|(_, ep)| ep));
        let _guard = self.rotate_lock.lock().await;
        let _pause = self.signal.pause_intercept();
        let start_key_epoch = current_volume_key_epoch();

        // H1 invariant: read ONLY non-secret `(cur_lineage, cur_epoch)` before any network `.await`
        // so NO `Arc<LineageKeyring>` or cloned `LineageKeyring` is ever held alive across I/O.
        let (cur_lineage, cur_epoch) = {
            let cur_ctx = self.fs.crypto().ok_or(Errno::EACCES)?;
            if !cur_ctx.is_encrypted() || cur_ctx.keyring.is_none() {
                return Err(Errno::EACCES);
            }
            cur_ctx.active_write.ok_or(Errno::EACCES)?
        };

        // Another task on this exact mount already rotated while we waited for `rotate_lock`.
        if observed_epoch_before.is_some_and(|before| cur_epoch > before) {
            return Ok(());
        }

        let identity = self.vault.identity()?.ok_or(Errno::EACCES)?;
        identity.validate()?;

        let meta = self.store.get_encryption_meta().await?;
        self.check_vault_epoch(start_key_epoch)?;
        meta.validate().map_err(|_| Errno::EIO)?;
        if meta.mode != VolumeEncryptionMode::Encrypted || meta.origin_lineage_id != cur_lineage {
            return Err(Errno::ESTALE);
        }

        if !meta.rekey_required && meta.key_epoch > cur_epoch {
            // Epoch already rotated; fetch wrap + sealed keyring first, then borrow & merge the
            // live keyring strictly synchronously AFTER all network/vault I/O completes.
            let (fresh_meta, wraps, sealed_keyring) = self
                .store
                .get_dek_wraps(&identity.recipient_kid_hex, Some(meta.key_epoch))
                .await?;
            self.check_vault_epoch(start_key_epoch)?;
            fresh_meta.validate().map_err(|_| Errno::EIO)?;
            if fresh_meta.mode != VolumeEncryptionMode::Encrypted
                || fresh_meta.origin_lineage_id != cur_lineage
            {
                return Err(Errno::ESTALE);
            }
            let target = wraps
                .iter()
                .find(|w| {
                    w.recipient_kid_hex == identity.recipient_kid_hex
                        && w.origin_lineage_id == cur_lineage
                        && w.key_epoch == meta.key_epoch
                })
                .ok_or(Errno::EACCES)?;
            let mut cached_dir = None;
            let new_dek = unwrap_checked(
                &*self.vault,
                &self.volume.0,
                &identity,
                target,
                &mut cached_dir,
                start_key_epoch,
            )
            .await?;
            self.check_vault_epoch(start_key_epoch)?;
            let merged = {
                let live_ctx = self.fs.crypto().ok_or(Errno::EACCES)?;
                if !live_ctx.is_encrypted()
                    || live_ctx.active_write.map(|(l, _)| l) != Some(cur_lineage)
                {
                    return Err(Errno::EACCES);
                }
                let live_keyring = live_ctx.keyring.as_deref().ok_or(Errno::EACCES)?;
                let mut merged = live_keyring.clone();
                if let Some(sealed) = sealed_keyring.as_deref().filter(|b| !b.is_empty()) {
                    let opened = LineageKeyring::open_keyring(
                        sealed,
                        cur_lineage,
                        meta.key_epoch,
                        &new_dek,
                    )?;
                    merged.merge(&opened)?;
                }
                insert_keyring_checked(&mut merged, cur_lineage, meta.key_epoch, new_dek)?;
                merged
            };
            self.check_vault_epoch(start_key_epoch)?;
            let next_ctx =
                VolumeCryptoContext::encrypted_rw(cur_lineage, meta.key_epoch, Arc::new(merged))?;
            self.fs.set_crypto(next_ctx.clone());
            cache_volume_crypto(&self.volume.0, &next_ctx);
            return Ok(());
        }

        if !meta.rekey_required && meta.min_write_epoch <= cur_epoch {
            return Err(Errno::ESTALE);
        }

        let incremented = meta.key_epoch.checked_add(1).ok_or(Errno::EINVAL)?;
        let new_key_epoch = incremented.max(meta.min_write_epoch);
        // Fetch member directory BEFORE generating `new_dek` or borrowing the live keyring.
        let members_resp = self.vault.members_keys(&self.volume.0).await?;
        self.check_vault_epoch(start_key_epoch)?;
        let recipients =
            validate_and_collect_recipients(&self.volume.0, &identity, &members_resp, false)?;
        let (update, self_wrap) = {
            let new_dek = VolumeDek::generate()?;
            let wraps = wrap_dek_for_validated_recipients(
                &*self.vault,
                &identity,
                cur_lineage,
                new_key_epoch,
                &new_dek,
                recipients,
                start_key_epoch,
            )
            .await?;
            self.check_vault_epoch(start_key_epoch)?;
            let self_wrap = wraps
                .iter()
                .find(|w| w.recipient_kid_hex == identity.recipient_kid_hex)
                .cloned()
                .ok_or(Errno::EACCES)?;
            // Seal synchronously from the live keyring and drop the temporary clone + `Arc`
            // (as well as `new_dek`) immediately before `rotate_key_epoch` network I/O.
            let sealed_keyring = {
                let live_ctx = self.fs.crypto().ok_or(Errno::EACCES)?;
                if !live_ctx.is_encrypted()
                    || live_ctx.active_write.map(|(l, _)| l) != Some(cur_lineage)
                {
                    return Err(Errno::EACCES);
                }
                let live_keyring = live_ctx.keyring.as_deref().ok_or(Errno::EACCES)?;
                let mut tmp_keyring = live_keyring.clone();
                insert_keyring_checked(
                    &mut tmp_keyring,
                    cur_lineage,
                    new_key_epoch,
                    new_dek.clone(),
                )?;
                tmp_keyring.seal_keyring(cur_lineage, new_key_epoch, &new_dek)?
            };
            let update = KeyEpochUpdate {
                origin_lineage_id: cur_lineage,
                new_key_epoch,
                wraps,
                sealed_keyring,
            };
            update.validate()?;
            (update, self_wrap)
        };
        self.check_vault_epoch(start_key_epoch)?;
        let lease = Fence::from(&self.fs.current_head());
        let updated_meta = self.store.rotate_key_epoch(lease, update).await?;
        self.check_vault_epoch(start_key_epoch)?;
        updated_meta.validate().map_err(|_| Errno::EIO)?;
        if updated_meta.mode != VolumeEncryptionMode::Encrypted
            || updated_meta.origin_lineage_id != cur_lineage
            || updated_meta.key_epoch != new_key_epoch
            || updated_meta.rekey_required
        {
            return Err(Errno::EIO);
        }
        // Recover our freshly accepted epoch DEK strictly from our verified self-wrap after the
        // network rotation call completes, then borrow and update the live keyring synchronously.
        let lineage_hex = cur_lineage.to_hex();
        let rotated_dek = self
            .vault
            .unwrap_dek(
                &self_wrap.wrap_json,
                &identity.ml_dsa_87_pk_b64,
                &lineage_hex,
                new_key_epoch,
            )
            .await?;
        self.check_vault_epoch(start_key_epoch)?;
        let next_keyring = {
            let live_ctx = self.fs.crypto().ok_or(Errno::EACCES)?;
            if !live_ctx.is_encrypted()
                || live_ctx.active_write.map(|(l, _)| l) != Some(cur_lineage)
            {
                return Err(Errno::EACCES);
            }
            let live_keyring = live_ctx.keyring.as_deref().ok_or(Errno::EACCES)?;
            let mut next = live_keyring.clone();
            insert_keyring_checked(&mut next, cur_lineage, new_key_epoch, rotated_dek)?;
            next
        };
        self.check_vault_epoch(start_key_epoch)?;
        let next_ctx =
            VolumeCryptoContext::encrypted_rw(cur_lineage, new_key_epoch, Arc::new(next_keyring))?;
        self.fs.set_crypto(next_ctx.clone());
        cache_volume_crypto(&self.volume.0, &next_ctx);
        Ok(())
    }

    fn check_vault_epoch(&self, start_key_epoch: u64) -> vfs::Result<()> {
        if self.encrypted
            && (self.fs.crypto_is_locked() || current_volume_key_epoch() != start_key_epoch)
        {
            self.fs.lock_and_purge_plaintext_caches();
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    async fn maybe_rotate_after_err(
        &self,
        err: Errno,
        attempt: usize,
        start_key_epoch: u64,
    ) -> vfs::Result<bool> {
        self.check_vault_epoch(start_key_epoch)?;
        let saw_rekey = self.signal.take_rekey_needed() || self.store.last_rekey_required();
        if matches!(err, Errno::EAGAIN | Errno::ESTALE) && saw_rekey {
            if !self.encrypted || self.read_only || attempt >= MAX_REKEY_RETRIES {
                return Err(Errno::ESTALE);
            }
            self.rotate_or_refresh_epoch().await?;
            self.check_vault_epoch(start_key_epoch)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) async fn commit_tx_group(&self) -> vfs::Result<cowtree::VolumeHead> {
        let start_key_epoch = current_volume_key_epoch();
        for attempt in 0..=MAX_REKEY_RETRIES {
            self.check_vault_epoch(start_key_epoch)?;
            self.signal.take_rekey_needed();
            let res = self.fs.commit_tx_group().await;
            self.check_vault_epoch(start_key_epoch)?;
            match res {
                Ok(head) => return Ok(head),
                Err(e) => {
                    if !self
                        .maybe_rotate_after_err(e, attempt, start_key_epoch)
                        .await?
                    {
                        return Err(e);
                    }
                }
            }
        }
        Err(Errno::ESTALE)
    }

    pub(crate) async fn reap_orphans_after_open(&self) -> vfs::Result<usize> {
        let start_key_epoch = current_volume_key_epoch();
        for attempt in 0..=MAX_REKEY_RETRIES {
            self.check_vault_epoch(start_key_epoch)?;
            self.signal.take_rekey_needed();
            let res = self.fs.reap_orphans_after_open().await;
            self.check_vault_epoch(start_key_epoch)?;
            match res {
                Ok(reaped) => return Ok(reaped),
                Err(e) => {
                    if !self
                        .maybe_rotate_after_err(e, attempt, start_key_epoch)
                        .await?
                    {
                        return Err(e);
                    }
                }
            }
        }
        Err(Errno::ESTALE)
    }

    pub(crate) async fn close_clean(&self) -> vfs::Result<()> {
        if self.encrypted
            && !self.read_only
            && !self.fs.is_closed()
            && !self.fs.crypto_is_locked()
            && self.fs.ms_until_dirty_deadline().is_some()
        {
            self.commit_tx_group().await?;
        }
        let res = self.fs.close_clean().await;
        if res.is_ok() && self.encrypted {
            self.fs.lock_and_purge_plaintext_caches();
        }
        res
    }
}

/// Thin `vfs::Filesystem` wrapper over remote `CowFs` that transparently rotates key epochs and
/// retries commits (bounded by [`MAX_REKEY_RETRIES`] = 2) when `PackGateway` / `StorageVolume` DO
/// responds with `rekey_required` (HTTP 412 `ESTALE`).
pub(crate) struct RekeyingRemoteFs<T: RemoteVolumeTransport + 'static> {
    fs: Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    rekey: Rc<RekeyController<T>>,
}

impl<T: RemoteVolumeTransport + 'static> RekeyingRemoteFs<T> {
    pub(crate) fn new(
        fs: Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
        rekey: Rc<RekeyController<T>>,
    ) -> Self {
        Self { fs, rekey }
    }
}

impl<T: RemoteVolumeTransport + 'static> Filesystem for RekeyingRemoteFs<T> {
    fn id(&self) -> &FsId {
        self.fs.id()
    }
    fn capabilities(&self) -> FsCapabilities {
        self.fs.capabilities()
    }
    fn root(&self) -> Handle {
        self.fs.root()
    }
    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.lookup(cred, dir, name)
    }
    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        self.fs.walk(cred, dir, names)
    }
    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.fs.parent(cred, dir)
    }
    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        self.fs.metadata(cred, handle)
    }
    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        self.fs.setattr(cred, handle, attr)
    }
    fn setattr_open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        open: &'a OpenRef,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        self.fs.setattr_open(cred, handle, open, attr)
    }
    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        self.fs.read_dir(cred, dir)
    }
    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        self.fs.read_link(cred, link)
    }
    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        self.fs.create(cred, dir, name, mode, options)
    }
    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs.mkdir(cred, dir, name, mode)
    }
    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.mknod(cred, dir, name, mode, rdev)
    }
    fn mksock<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs.mksock(cred, dir, name, mode)
    }
    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.symlink(cred, dir, name, target)
    }
    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.link(cred, target, dir, name)
    }
    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs.unlink(cred, dir, name)
    }
    fn unlink_if<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        node: NodeId,
    ) -> BoxFuture<'a, ()> {
        self.fs.unlink_if(cred, dir, name, node)
    }
    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs.rmdir(cred, dir, name)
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
        self.fs.rename(cred, from_dir, from, to_dir, to, flags)
    }
    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        self.fs.getxattr(cred, handle, name)
    }
    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        self.fs.setxattr(cred, handle, name, value, flags)
    }
    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        self.fs.listxattr(cred, handle)
    }
    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        self.fs.removexattr(cred, handle, name)
    }
    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        self.fs.statfs(cred)
    }
    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        self.fs.open(cred, handle, options)
    }
    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        self.fs.open_metadata(open)
    }
    fn is_nonseekable_open(&self, open: &OpenRef) -> bool {
        self.fs.is_nonseekable_open(open)
    }
    fn acquire_device_mount_guard(
        &self,
        rdev: &str,
        want_writable: bool,
    ) -> vfs::Result<Option<Box<dyn std::any::Any>>> {
        self.fs.acquire_device_mount_guard(rdev, want_writable)
    }
    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            self.rekey.check_vault_epoch(start_key_epoch)?;
            let res = self.fs.read_at(open, buf, offset).await;
            if let Err(e) = self.rekey.check_vault_epoch(start_key_epoch) {
                cowtree::zeroize_bytes(buf);
                return Err(e);
            }
            res
        })
    }
    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            self.rekey.check_vault_epoch(start_key_epoch)?;
            let append_start = if matches!(at, WriteAt::End) {
                let sz = self.fs.open_metadata(open).await.map(|m| m.size).ok();
                self.rekey.check_vault_epoch(start_key_epoch)?;
                sz
            } else {
                None
            };
            let mut offset_in_buf = 0usize;
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let slice = &buf[offset_in_buf..];
                let target = match at {
                    WriteAt::Offset(off) => WriteAt::Offset(off + offset_in_buf as u64),
                    WriteAt::End => WriteAt::End,
                };
                let res = self.fs.write_at(open, slice, target).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(w) => {
                        let start_off = match at {
                            WriteAt::Offset(off) => off,
                            WriteAt::End => append_start.unwrap_or(w.offset),
                        };
                        return Ok(Written {
                            offset: start_off,
                            len: offset_in_buf + w.len,
                        });
                    }
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                        if let Some(start) = append_start
                            && let Ok(cur) = self.fs.open_metadata(open).await
                        {
                            self.rekey.check_vault_epoch(start_key_epoch)?;
                            if cur.size > start {
                                let advanced = (cur.size - start) as usize;
                                if advanced >= buf.len() {
                                    return Ok(Written {
                                        offset: start,
                                        len: buf.len(),
                                    });
                                }
                                offset_in_buf = advanced;
                            }
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.fs.set_len(open, size)
    }
    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.sync_all(open).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn sync_data<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.sync_data(open).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.lock(open, family, kind, range)
    }
    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.try_lock(open, family, kind, range)
    }
    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.unlock(open, family, range)
    }
    fn test_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        self.fs.test_lock(open, kind, range)
    }
    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.signal.take_rekey_needed();
                match self.fs.release(open).await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn read_dir_page<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        cookie: u64,
        max_entries: usize,
    ) -> BoxFuture<'a, DirPage> {
        self.fs.read_dir_page(cred, dir, cookie, max_entries)
    }
    fn reflink<'a>(
        &'a self,
        cred: &'a Cred,
        src_open: &'a OpenRef,
        dst_open: &'a OpenRef,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.reflink(cred, src_open, dst_open).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn clone_source<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, CloneSource> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.clone_source(open).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(src) => return Ok(src),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn reflink_range<'a>(
        &'a self,
        src: &'a CloneSource,
        dst: &'a OpenRef,
        range: abi::volume::FileCloneRangeReq,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.reflink_range(src, dst, range).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn sync_fs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.fs.sync_fs(cred).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
}

struct RekeyingVolumeDevice<T: RemoteVolumeTransport + 'static> {
    inner: cowfs::CowFsVolumeDevice<RemoteVolumeStore<T>, RemoteVolumeStore<T>>,
    rekey: Rc<RekeyController<T>>,
}

impl<T: RemoteVolumeTransport + 'static> VolumeDevice for RekeyingVolumeDevice<T> {
    fn volume_id(&self) -> &str {
        self.inner.volume_id()
    }
    fn remote_source(&self) -> Option<String> {
        self.inner.remote_source()
    }
    fn pinned_remote_head(&self) -> Option<abi::remote_volume::VolumeHead> {
        self.inner.pinned_remote_head()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn is_raw_block(&self) -> bool {
        self.inner.is_raw_block()
    }
    fn size_bytes(&self) -> Option<u64> {
        self.inner.size_bytes()
    }
    fn read_raw<'a>(&'a self, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        self.inner.read_raw(buf, offset)
    }
    fn write_raw<'a>(&'a self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, usize> {
        self.inner.write_raw(buf, offset)
    }
    fn sync_raw(&self) -> BoxFuture<'_, ()> {
        self.inner.sync_raw()
    }
    fn trim_raw(&self, offset: u64, len: u64) -> BoxFuture<'_, ()> {
        self.inner.trim_raw(offset, len)
    }
    fn refresh_ro(&self) -> BoxFuture<'_, ()> {
        self.inner.refresh_ro()
    }
    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
        self.inner.blk_info(dev_name)
    }
    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
        self.inner.blk_lease()
    }
    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
        self.inner.cowfs_info()
    }
    fn cowfs_fsck<'a>(&'a self, req: &'a CowfsFsckReq) -> BoxFuture<'a, CowfsFsckResp> {
        self.inner.cowfs_fsck(req)
    }
    fn cowfs_snapshot<'a>(&'a self, req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.inner.cowfs_snapshot(req).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn cowfs_fork<'a>(&'a self, req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.inner.cowfs_fork(req).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn mkfs(&self, force: bool) -> BoxFuture<'_, CowfsInfoResp> {
        self.inner.mkfs(force)
    }
    fn cowfs_mkfs<'a>(&'a self, req: &'a CowfsMkfsReq) -> BoxFuture<'a, CowfsInfoResp> {
        self.inner.cowfs_mkfs(req)
    }
    fn cowfs_subvol<'a>(&'a self, req: &'a CowfsSubvolReq) -> BoxFuture<'a, CowfsSubvolResp> {
        Box::pin(async move {
            let start_key_epoch = current_volume_key_epoch();
            for attempt in 0..=MAX_REKEY_RETRIES {
                self.rekey.check_vault_epoch(start_key_epoch)?;
                self.rekey.signal.take_rekey_needed();
                let res = self.inner.cowfs_subvol(req).await;
                self.rekey.check_vault_epoch(start_key_epoch)?;
                match res {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if !self
                            .rekey
                            .maybe_rotate_after_err(e, attempt, start_key_epoch)
                            .await?
                        {
                            return Err(e);
                        }
                    }
                }
            }
            Err(Errno::ESTALE)
        })
    }
    fn cowfs_snap_list(&self) -> BoxFuture<'_, CowfsSnapListResp> {
        self.inner.cowfs_snap_list()
    }
    fn cowfs_snap_delete<'a>(&'a self, req: &'a CowfsSnapDeleteReq) -> BoxFuture<'a, ()> {
        self.inner.cowfs_snap_delete(req)
    }
    fn cowfs_send<'a>(
        &'a self,
        req: &'a CowfsSendReq,
        sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsSendResp> {
        self.inner.cowfs_send(req, sink)
    }
    fn cowfs_receive<'a>(
        &'a self,
        req: &'a CowfsReceiveReq,
        source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsReceiveResp> {
        self.inner.cowfs_receive(req, source)
    }
    fn cowfs_gc<'a>(&'a self, req: &'a CowfsGcReq) -> BoxFuture<'a, CowfsGcResp> {
        self.inner.cowfs_gc(req)
    }
    fn cowfs_oci_push<'a>(
        &'a self,
        req: &'a CowfsOciPushReq,
        transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPushResp> {
        self.inner.cowfs_oci_push(req, transport)
    }
    fn cowfs_oci_pull<'a>(
        &'a self,
        req: &'a CowfsOciPullReq,
        transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPullResp> {
        self.inner.cowfs_oci_pull(req, transport)
    }
    fn cowfs_oci_import<'a>(
        &'a self,
        req: &'a CowfsOciImportReq,
        source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsOciImportResp> {
        self.inner.cowfs_oci_import(req, source)
    }
    fn cowfs_oci_export<'a>(
        &'a self,
        req: &'a CowfsOciExportReq,
        sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsOciExportResp> {
        self.inner.cowfs_oci_export(req, sink)
    }
}

// ---------------------------------------------------------------------------
// Timers & lifecycle tracking
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RemoteDirtyTimer {
    canceled: bool,
    #[cfg(target_arch = "wasm32")]
    handle: Option<i32>,
    #[cfg(target_arch = "wasm32")]
    closure: Option<Closure<dyn FnMut()>>,
    #[cfg(target_arch = "wasm32")]
    consecutive_errors: u32,
}

#[cfg(target_arch = "wasm32")]
fn arm_remote_dirty_timer(
    ctrl: &Rc<RekeyController<BrowserVolumeTransport>>,
    timer: &Rc<RefCell<RemoteDirtyTimer>>,
    min_delay_ms: u64,
) {
    let mut t = timer.borrow_mut();
    if t.canceled || t.handle.is_some() {
        return;
    }
    let Some(delay_ms) = ctrl.fs.ms_until_dirty_deadline() else {
        return;
    };
    let ctrl_c = Rc::clone(ctrl);
    let timer_c = Rc::clone(timer);
    let cb = Closure::new(move || {
        {
            let mut st = timer_c.borrow_mut();
            st.handle = None;
            if st.canceled {
                return;
            }
        }
        let ctrl_c = Rc::clone(&ctrl_c);
        let timer_c = Rc::clone(&timer_c);
        wasm_bindgen_futures::spawn_local(async move {
            // Drop the fired closure after the JS trampoline has unwound.
            let _old_closure = timer_c.borrow_mut().closure.take();
            if timer_c.borrow().canceled || ctrl_c.fs.is_closed() {
                return;
            }
            match ctrl_c.commit_tx_group().await {
                Ok(_) => {
                    timer_c.borrow_mut().consecutive_errors = 0;
                    if !timer_c.borrow().canceled && !ctrl_c.fs.is_closed() {
                        arm_remote_dirty_timer(&ctrl_c, &timer_c, 10);
                    }
                }
                Err(Errno::ESTALE | Errno::EBADF | Errno::EROFS | Errno::EACCES) => {}
                Err(_) => {
                    let err_count = {
                        let mut st = timer_c.borrow_mut();
                        st.consecutive_errors = st.consecutive_errors.saturating_add(1);
                        st.consecutive_errors
                    };
                    let shift = err_count.saturating_sub(1).min(5);
                    let backoff_ms = REMOTE_DIRTY_RETRY_INITIAL_MS
                        .saturating_mul(1u64 << shift)
                        .min(REMOTE_DIRTY_RETRY_MAX_MS);
                    if !timer_c.borrow().canceled && !ctrl_c.fs.is_closed() {
                        arm_remote_dirty_timer(&ctrl_c, &timer_c, backoff_ms);
                    }
                }
            }
        });
    });
    let wait_ms = delay_ms.min(REMOTE_DIRTY_IDLE_MS).max(min_delay_ms) as u32;
    if let Ok(id) = set_timeout(cb.as_ref().unchecked_ref(), wait_ms) {
        t.handle = Some(id);
        t.closure = Some(cb);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn arm_remote_dirty_timer(
    _ctrl: &Rc<RekeyController<BrowserVolumeTransport>>,
    _timer: &Rc<RefCell<RemoteDirtyTimer>>,
    _min_delay_ms: u64,
) {
}

struct RemoteDirtyFlushGuard {
    timer: Rc<RefCell<RemoteDirtyTimer>>,
}

impl Drop for RemoteDirtyFlushGuard {
    fn drop(&mut self) {
        let mut t = self.timer.borrow_mut();
        t.canceled = true;
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(id) = t.handle.take() {
                clear_timeout(id);
            }
            t.closure = None;
        }
    }
}

struct RemoteDirtyFlushBinder {
    timer: Rc<RefCell<RemoteDirtyTimer>>,
    slot: Rc<RefCell<Option<Weak<RekeyController<BrowserVolumeTransport>>>>>,
}

impl RemoteDirtyFlushBinder {
    fn attach(self, ctrl: &Rc<RekeyController<BrowserVolumeTransport>>) -> RemoteDirtyFlushGuard {
        *self.slot.borrow_mut() = Some(Rc::downgrade(ctrl));
        arm_remote_dirty_timer(ctrl, &self.timer, 10);
        RemoteDirtyFlushGuard { timer: self.timer }
    }
}

fn bind_remote_dirty_flush_timer(cfg: CowFsConfig) -> (CowFsConfig, RemoteDirtyFlushBinder) {
    let timer = Rc::new(RefCell::new(RemoteDirtyTimer::default()));
    let slot: Rc<RefCell<Option<Weak<RekeyController<BrowserVolumeTransport>>>>> =
        Rc::new(RefCell::new(None));
    let timer_cb = Rc::clone(&timer);
    let slot_cb = Rc::clone(&slot);
    let cfg = cfg.with_on_dirty(Rc::new(move || {
        if let Some(ctrl) = slot_cb.borrow().as_ref().and_then(Weak::upgrade) {
            arm_remote_dirty_timer(&ctrl, &timer_cb, 10);
        }
    }));
    (cfg, RemoteDirtyFlushBinder { timer, slot })
}

struct RemoteLeaseGuard {
    id: i32,
    _callback: Closure<dyn FnMut()>,
}
impl RemoteLeaseGuard {
    fn start(fs: &Rc<Mount>) -> vfs::Result<Self> {
        let ro = fs.is_read_only();
        let weak = Rc::downgrade(fs);
        let secs = if ro {
            RO_PIN_TTL_SECS / 3
        } else {
            WRITER_RENEW_INTERVAL_SECS
        };
        Self::timer(
            secs,
            Rc::new(move || {
                let fs = weak.upgrade();
                Box::pin(async move {
                    let Some(fs) = fs else { return Ok(()) };
                    if ro {
                        fs.renew_ro_pin().await
                    } else {
                        fs.renew_lease().await
                    }
                })
            }),
        )
    }
    fn timer(secs: u64, renew: cowfs::remote::Renewal) -> vfs::Result<Self> {
        let running = Rc::new(Cell::new(false));
        let cb = Closure::new(move || {
            if running.replace(true) {
                return;
            }
            let running = running.clone();
            let renewal = renew();
            wasm_bindgen_futures::spawn_local(async move {
                if let Err(e) = renewal.await
                    && e != Errno::EBADF
                {
                    warn(&format!("Remote volume lease renewal: {e:?}"));
                }
                running.set(false);
            });
        });
        Ok(Self {
            id: interval(cb.as_ref().unchecked_ref(), (secs * 1000) as u32)
                .map_err(|_| Errno::EIO)?,
            _callback: cb,
        })
    }
}
impl cowfs::remote::RenewalGuard for RemoteLeaseGuard {}
impl Drop for RemoteLeaseGuard {
    fn drop(&mut self) {
        clear_interval(self.id);
    }
}

trait DurableMount {
    fn close(&self) -> BoxFuture<'_, ()>;
}

struct RemoteMount {
    id: usize,
    volume: String,
    rekey: Rc<RekeyController<BrowserVolumeTransport>>,
    _dirty: RemoteDirtyFlushGuard,
}
impl DurableMount for RemoteMount {
    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let res = self.rekey.close_clean().await;
            if res.is_ok() {
                unregister_live_encrypted_mount(self.id, &self.volume);
            }
            res
        })
    }
}

pub(crate) struct TrackedMount {
    mount: Rc<dyn DurableMount>,
    closing: bool,
    renewal: Option<RemoteLeaseGuard>,
}

pub(crate) async fn close_mounts(
    ctx: &Rc<RefCell<crate::vfs_engine::CowfsMountContext>>,
    all: bool,
) -> vfs::Result<()> {
    let mounts: Vec<_> = ctx
        .borrow()
        .remote_mounts
        .iter()
        .filter(|(_, t)| all || t.closing)
        .map(|(id, t)| (*id, t.mount.clone()))
        .collect();
    let mut result = Ok(());
    for (id, mount) in mounts {
        match mount.close().await {
            Ok(()) => {
                ctx.borrow_mut().remote_mounts.remove(&id);
            }
            Err(e) => {
                result = Err(e);
            }
        }
    }
    result
}

pub(crate) async fn close_for_shutdown<T>(
    ctx: &Rc<RefCell<crate::vfs_engine::CowfsMountContext>>,
    flush_root: impl AsyncFnOnce(bool) -> vfs::Result<T>,
) -> vfs::Result<T> {
    let mut mounts = close_mounts(ctx, true).await;
    let secondary = {
        let ctx = ctx.borrow();
        ctx.pending_close
            .iter()
            .cloned()
            .chain(ctx.mounted_secondary.values().map(|t| t.fs.clone()))
            .collect::<Vec<_>>()
    };
    for fs in secondary {
        mounts = mounts.and(fs.close_clean().await);
    }
    {
        let mut ctx = ctx.borrow_mut();
        ctx.pending_close.retain(|fs| !fs.is_closed());
        ctx.mounted_secondary.retain(|_, t| !t.fs.is_closed());
        ctx.active_volumes.retain(|_, fs| !fs.is_closed());
    }
    let closed = flush_root(mounts.is_ok()).await?;
    mounts.map(|()| closed)
}

// ---------------------------------------------------------------------------
// Remote volume format & mount entry points
// ---------------------------------------------------------------------------

async fn format_remote_cowfs_with_host<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    vault: &dyn VolumeVaultHost,
    volume: VolumeId,
    req: &CowfsMkfsReq,
) -> vfs::Result<CowfsInfoResp> {
    let start_key_epoch = current_volume_key_epoch();
    let identity = vault.identity()?.ok_or(Errno::EACCES)?;
    identity.validate()?;
    let now = crate::cowfs_bridge::now_timespec();

    let build_encrypted_seed = async |origin_lineage_id: LineageId| {
        let dek = VolumeDek::generate()?;
        let mut keyring = LineageKeyring::new();
        keyring.insert(origin_lineage_id, KEY_EPOCH_INITIAL, dek.clone())?;
        let sealed_keyring = keyring.seal_keyring(origin_lineage_id, KEY_EPOCH_INITIAL, &dek)?;
        let wraps = wrap_dek_for_members(
            vault,
            &volume.0,
            &identity,
            origin_lineage_id,
            KEY_EPOCH_INITIAL,
            &dek,
            start_key_epoch,
            true,
        )
        .await?;
        let initial_epoch = KeyEpochUpdate {
            origin_lineage_id,
            new_key_epoch: KEY_EPOCH_INITIAL,
            wraps,
            sealed_keyring,
        };
        initial_epoch.validate()?;
        let crypto = VolumeCryptoContext::encrypted_rw(
            origin_lineage_id,
            KEY_EPOCH_INITIAL,
            Arc::new(keyring),
        )?;
        let (head, nodes) =
            CowFs::<RemoteVolumeStore<T>, RemoteVolumeStore<T>>::build_initial_volume_nodes_with_crypto(
                volume.clone(),
                0,
                0,
                0o755,
                now,
                req.label.as_deref(),
                Some(&crypto),
            )?;
        if current_volume_key_epoch() != start_key_epoch {
            return Err(Errno::EACCES);
        }
        Ok((head, nodes, initial_epoch))
    };

    let head = match store.read_head(&volume).await {
        Ok(_) => {
            let lease = store.acquire_writer(&volume, WriterMode::Exclusive).await?;
            if !req.force {
                let readers = store.check_no_readers(&volume).await;
                let _ = store.release_writer(lease).await;
                readers?;
                return Err(Errno::EEXIST);
            }
            let origin_lineage_id = generate_lineage_id()?;
            let (new_head, initial_nodes, initial_epoch) =
                match build_encrypted_seed(origin_lineage_id).await {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = store.release_writer(lease).await;
                        return Err(e);
                    }
                };
            store
                .reformat_volume_with_encryption(
                    lease,
                    &new_head,
                    &initial_nodes,
                    Some(VolumeEncryptionMode::Encrypted),
                    Some(initial_epoch),
                )
                .await?
        }
        Err(Errno::ENOENT) => {
            if let Some(v) = store.format_version().await?
                && v != COWFS_FORMAT_VERSION
            {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let origin_lineage_id = match store.get_encryption_meta().await {
                Ok(meta) => {
                    meta.validate().map_err(|_| Errno::EACCES)?;
                    if meta.mode != VolumeEncryptionMode::Encrypted {
                        return Err(Errno::EACCES);
                    }
                    meta.origin_lineage_id
                }
                Err(Errno::ENOENT) => generate_lineage_id()?,
                Err(e) => return Err(e),
            };
            let (new_head, initial_nodes, initial_epoch) =
                build_encrypted_seed(origin_lineage_id).await?;
            store
                .create_volume_with_encryption(
                    &new_head,
                    &initial_nodes,
                    Some(VolumeEncryptionMode::Encrypted),
                    Some(initial_epoch),
                )
                .await?
        }
        Err(e) => return Err(e),
    };

    evict_cached_volume_crypto(&head.volume.0);
    Ok(CowfsInfoResp {
        snapshot: None,
        format_version: COWFS_FORMAT_VERSION,
        volume: head.volume.0,
        root: digest_to_hex(&head.root),
        incarnation: head.incarnation,
        fence: head.fence,
        epoch: head.epoch,
        writer_model: WriterModel::Fenced,
        durability: Durability::FencedCommit,
        read_only: false,
        parent_volume: None,
    })
}

pub(crate) async fn format_remote_cowfs(
    state: Rc<RefCell<crate::State>>,
    pid: u32,
    cred: &Cred,
    id: &str,
    req: CowfsMkfsReq,
) -> vfs::Result<CowfsInfoResp> {
    format_remote_cowfs_in_tenant(state, Some(pid), cred, id, None, req).await
}

pub(crate) async fn format_remote_cowfs_in_tenant(
    state: Rc<RefCell<crate::State>>,
    pid: Option<u32>,
    cred: &Cred,
    id: &str,
    tenant: Option<String>,
    mut req: CowfsMkfsReq,
) -> vfs::Result<CowfsInfoResp> {
    if !abi::auth_v2::valid_id(id) {
        return Err(Errno::EINVAL);
    }
    let transport =
        BrowserVolumeTransport::derive(state, pid, cred, id, false, tenant, RekeySignal::new())
            .await?;
    let vault = transport.vault_host();
    let volume = VolumeId(id.to_owned());
    let store = RemoteVolumeStore::new(volume.clone(), transport);
    req.volume = Some(id.to_owned());
    format_remote_cowfs_with_host(&store, &*vault, volume, &req).await
}

/// Execute `Operation::FactoryResetVolume` directly over a [`RemoteVolumeTransport`] (sending
/// `POST /api/volumes/rpc`), revoking all historical `volume_dek_wraps` and purging snapshots
/// with a cryptographic lineage break.
pub(crate) async fn factory_reset_via_transport<T: RemoteVolumeTransport + ?Sized>(
    transport: &T,
    volume_id: &str,
    force_evict_readers: bool,
) -> vfs::Result<abi::remote_volume::FactoryResetResp> {
    let raw = serde_json::to_vec(&abi::remote_volume::Request {
        version: abi::remote_volume::REMOTE_VOLUME_PROTOCOL,
        volume: VolumeId(volume_id.to_string()),
        call: abi::remote_volume::Operation::FactoryResetVolume {
            expected: None,
            force_evict_readers,
            new_head: None,
            new_nodes: Vec::new(),
            encryption_mode: None,
            initial_epoch: None,
        },
    })
    .map_err(|_| Errno::EINVAL)?;
    let reply = transport
        .fetch("POST", "/api/volumes/rpc", &[], &raw)
        .await?;
    if reply.status != 200 {
        if let Ok(err) = serde_json::from_slice::<VolumeError>(&reply.body) {
            return Err(err.errno);
        }
        return Err(match reply.status {
            400 => Errno::EINVAL,
            401 | 403 => Errno::EACCES,
            404 => Errno::ENOENT,
            409 => Errno::ESTALE,
            423 => Errno::EBUSY,
            _ => Errno::EIO,
        });
    }
    match serde_json::from_slice::<abi::remote_volume::Response>(&reply.body)
        .map_err(|_| Errno::EIO)?
    {
        abi::remote_volume::Response::FactoryReset(resp) => Ok(resp),
        _ => Err(Errno::EIO),
    }
}

/// Execute Cloud `/var` cryptographic factory reset, preferring the Worker JS coordination hook
/// `self.cloudFactoryResetVolume` (which calls `POST /api/volumes/factory-reset`) when installed,
/// and falling back to `Operation::FactoryResetVolume` over `BrowserVolumeTransport`
/// (`POST /api/volumes/rpc`).
pub(crate) async fn factory_reset_remote_volume(
    state: Rc<RefCell<crate::State>>,
    pid: Option<u32>,
    cred: &Cred,
    tenant: &str,
    volume_id: &str,
    test_transport: Option<Rc<dyn RemoteVolumeTransport>>,
) -> vfs::Result<abi::remote_volume::FactoryResetResp> {
    if !abi::auth_v2::valid_id(volume_id) || !abi::cluster_state::valid_tenant_name(tenant) {
        return Err(Errno::EINVAL);
    }
    if let Some(transport) = test_transport {
        return factory_reset_via_transport(&*transport, volume_id, true).await;
    }
    let transport = BrowserVolumeTransport::derive(
        state,
        pid,
        cred,
        volume_id,
        false,
        Some(tenant.to_string()),
        RekeySignal::new(),
    )
    .await?;
    if let Ok((global, hook)) = crate::cloudfs::installed("cloudFactoryResetVolume") {
        let req_json = serde_json::json!({
            "tenant": tenant,
            "volume_id": volume_id,
            "confirm": abi::boot_ctl::FACTORY_RESET_CONFIRM,
            "force_evict_readers": true,
            "process_token": transport.auth.token,
            "instance_id": transport.auth.instance,
        })
        .to_string();
        let promise = hook
            .call1(&global, &JsValue::from_str(&req_json))
            .map_err(|_| Errno::ENOTCONN)?;
        let js_promise = wasm_bindgen::JsCast::dyn_into::<js_sys::Promise>(promise)
            .map_err(|_| Errno::EIO)?;
        let val = wasm_bindgen_futures::JsFuture::from(js_promise)
            .await
            .map_err(|js_err| {
                if let Ok(err_val) = js_sys::Reflect::get(&js_err, &JsValue::from_str("errno"))
                    && let Some(err_str) = err_val.as_string()
                    && let Ok(errno) =
                        serde_json::from_value::<Errno>(serde_json::Value::String(err_str))
                {
                    return errno;
                }
                if let Ok(st_val) = js_sys::Reflect::get(&js_err, &JsValue::from_str("status"))
                    && let Some(code) = st_val.as_f64()
                {
                    return match code as u16 {
                        400 => Errno::EINVAL,
                        401 | 403 => Errno::EACCES,
                        404 => Errno::ENOENT,
                        409 => Errno::ESTALE,
                        423 => Errno::EBUSY,
                        _ => Errno::EIO,
                    };
                }
                Errno::ENOTCONN
            })?;
        let text = val.as_string().ok_or(Errno::EIO)?;
        let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|_| Errno::EIO)?;
        if let Some(err_code) = parsed.get("errno").and_then(|v| v.as_str())
            && let Ok(errno) =
                serde_json::from_value::<Errno>(serde_json::Value::String(err_code.to_string()))
        {
            return Err(errno);
        }
        let purged_wraps = parsed
            .get("purged_wraps")
            .and_then(|v| v.as_u64())
            .ok_or(Errno::EIO)?;
        let purged_snapshots = parsed
            .get("purged_snapshots")
            .and_then(|v| v.as_u64())
            .ok_or(Errno::EIO)?;
        let purged_keyrings = parsed
            .get("purged_keyrings")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let new_incarnation = parsed
            .get("new_incarnation")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        let new_origin_lineage_id = match parsed
            .get("new_origin_lineage_id")
            .and_then(|v| v.as_str())
        {
            Some(hex) => Some(LineageId::from_hex(hex).map_err(|_| Errno::EIO)?),
            None => None,
        };
        return Ok(abi::remote_volume::FactoryResetResp {
            purged_wraps,
            purged_snapshots,
            purged_keyrings,
            new_incarnation,
            new_origin_lineage_id,
        });
    }
    factory_reset_via_transport(&transport, volume_id, true).await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn open_remote_cowfs_with_host<T: RemoteVolumeTransport + 'static>(
    store: Rc<RemoteVolumeStore<T>>,
    vault: Rc<dyn VolumeVaultHost>,
    rekey_signal: RekeySignal,
    volume: VolumeId,
    pinned: Option<cowtree::VolumeHead>,
    snapshot: Option<&str>,
    opts: &CowfsMountOptions,
    ro: bool,
    base_cfg: impl Fn() -> CowFsConfig,
) -> vfs::Result<(
    Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    Rc<RekeyController<T>>,
    bool,
)> {
    open_remote_cowfs_with_host_pinned_root(
        store,
        vault,
        rekey_signal,
        volume,
        pinned,
        snapshot,
        opts,
        ro,
        None,
        base_cfg,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_remote_cowfs_with_host_pinned_root<T: RemoteVolumeTransport + 'static>(
    store: Rc<RemoteVolumeStore<T>>,
    vault: Rc<dyn VolumeVaultHost>,
    rekey_signal: RekeySignal,
    volume: VolumeId,
    pinned: Option<cowtree::VolumeHead>,
    snapshot: Option<&str>,
    opts: &CowfsMountOptions,
    ro: bool,
    expected_root: Option<cowtree::CasDigest>,
    base_cfg: impl Fn() -> CowFsConfig,
) -> vfs::Result<(
    Rc<CowFs<RemoteVolumeStore<T>, RemoteVolumeStore<T>>>,
    Rc<RekeyController<T>>,
    bool,
)> {
    let is_snapshot_or_pinned = snapshot.is_some() || pinned.is_some();
    let effective_ro = ro || is_snapshot_or_pinned;
    if opts.public_unencrypted && !effective_ro {
        return Err(Errno::EACCES);
    }
    if let Some(exp) = expected_root
        && (exp == cowtree::CasDigest::ZERO || !effective_ro)
    {
        return Err(Errno::EACCES);
    }
    let writer_mode = if opts.takeover {
        WriterMode::ForceTakeover
    } else {
        WriterMode::Exclusive
    };
    let start_key_epoch = current_volume_key_epoch();
    let initial_head = match pinned.clone() {
        Some(h) => h,
        None => store.read_head(&volume).await?,
    };
    if let Some(exp) = expected_root
        && initial_head.root != exp
    {
        return Err(Errno::EACCES);
    }
    let mut resolved = resolve_mount_crypto(
        &store,
        &*vault,
        &volume,
        &initial_head,
        effective_ro,
        is_snapshot_or_pinned,
        opts.public_unencrypted,
        writer_mode,
        start_key_epoch,
    )
    .await?;

    let build_open_mode = || {
        if let Some(ref head) = pinned {
            CowFsOpenMode::Pinned {
                head: head.clone(),
                snapshot: snapshot.map(str::to_owned),
            }
        } else if let Some(s) = snapshot {
            CowFsOpenMode::Snapshot(s.into())
        } else if ro {
            CowFsOpenMode::ReadOnly
        } else {
            CowFsOpenMode::ReadWrite(writer_mode)
        }
    };

    // For encrypted RW mounts, fence every async upload/staging/commit/rotate on `VOLUME_KEY_EPOCH`
    // and defer crash-orphan reaping until AFTER `RekeyController` completes any pending rotation!
    let mut caller_deferred_orphan_reap = false;
    let build_open_cfg = |ctx: &VolumeCryptoContext, defer_flag: &mut bool| {
        let cfg = base_cfg();
        *defer_flag = cfg.defer_orphan_reap;
        let cfg = cfg.with_crypto(ctx.clone());
        if !effective_ro && ctx.is_encrypted() {
            cfg.with_defer_orphan_reap(true)
        } else {
            cfg
        }
    };
    let authorized_key_epoch = Rc::new(Cell::new(start_key_epoch));
    let authorized_user_id = if resolved.ctx.is_encrypted() {
        let id = vault.identity()?.ok_or(Errno::EACCES)?;
        id.validate()?;
        Some(id.user_id)
    } else {
        None
    };
    type RemoteCowFsWeak<U> = Weak<CowFs<RemoteVolumeStore<U>, RemoteVolumeStore<U>>>;
    let fs_fence_slot: Rc<RefCell<Option<RemoteCowFsWeak<T>>>> = Rc::new(RefCell::new(None));
    if let Some(ref expected_user_id) = authorized_user_id {
        let write_epoch = Rc::clone(&authorized_key_epoch);
        let write_vault = Rc::clone(&vault);
        let write_user_id = expected_user_id.clone();
        let write_fs = Rc::clone(&fs_fence_slot);
        store.set_write_fence(Rc::new(move || {
            if current_volume_key_epoch() != write_epoch.get() {
                return false;
            }
            let fs_ok = write_fs
                .borrow()
                .as_ref()
                .is_none_or(|w| w.upgrade().is_some_and(|fs| !fs.crypto_is_locked()));
            if !fs_ok {
                return false;
            }
            matches!(
                write_vault.identity(),
                Ok(Some(id)) if id.user_id == write_user_id
            )
        }));
        // Wave E Round-4 H1: Separate read-only `Op::Status` receipt reconciliation from the
        // new-write epoch fence so that after lock + same-identity unlock advances
        // `VOLUME_KEY_EPOCH`, querying the server receipt for a preserved `pending_commit_op_id`
        // succeeds without waiting on a stale pre-lock vault generation — while still failing
        // closed while locked or when unlocked under a different user identity.
        let rec_vault = Rc::clone(&vault);
        let rec_user_id = expected_user_id.clone();
        let rec_fs = Rc::clone(&fs_fence_slot);
        store.set_reconcile_fence(Rc::new(move || {
            let fs_unlocked = rec_fs
                .borrow()
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|fs| !fs.crypto_is_locked());
            if !fs_unlocked {
                return false;
            }
            matches!(
                rec_vault.identity(),
                Ok(Some(id)) if id.user_id == rec_user_id
            )
        }));
    }

    let open_cfg = build_open_cfg(&resolved.ctx, &mut caller_deferred_orphan_reap);
    let fs = match CowFs::open(
        store.clone(),
        store.clone(),
        volume.clone(),
        build_open_mode(),
        open_cfg,
    )
    .await
    {
        Ok(fs) => Rc::new(fs),
        Err(Errno::EACCES) if resolved.ctx.is_encrypted() => {
            if current_volume_key_epoch() != start_key_epoch {
                return Err(Errno::EACCES);
            }
            // Bounded single refresh if a concurrent writer rotated `key_epoch` mid-open.
            let latest_meta = store.get_encryption_meta().await?;
            latest_meta.validate().map_err(|_| Errno::EACCES)?;
            if latest_meta.mode != VolumeEncryptionMode::Encrypted
                || latest_meta.key_epoch <= resolved.meta.key_epoch
            {
                return Err(Errno::EACCES);
            }
            let latest_head = match pinned.clone() {
                Some(h) => h,
                None => store.read_head(&volume).await?,
            };
            resolved = resolve_mount_crypto(
                &store,
                &*vault,
                &volume,
                &latest_head,
                effective_ro,
                is_snapshot_or_pinned,
                opts.public_unencrypted,
                writer_mode,
                start_key_epoch,
            )
            .await?;
            let retry_cfg = build_open_cfg(&resolved.ctx, &mut caller_deferred_orphan_reap);
            Rc::new(
                CowFs::open(
                    store.clone(),
                    store.clone(),
                    volume.clone(),
                    build_open_mode(),
                    retry_cfg,
                )
                .await?,
            )
        }
        Err(e) => return Err(e),
    };
    *fs_fence_slot.borrow_mut() = Some(Rc::downgrade(&fs));

    if let Some(exp) = expected_root {
        let opened_head = fs.current_head();
        let mode_ok = !opts.public_unencrypted
            || opened_head
                .encryption
                .as_ref()
                .is_some_and(|m| m.mode == VolumeEncryptionMode::PublicUnencrypted);
        if !fs.is_read_only() || opened_head.root != exp || !mode_ok {
            fs.lock_and_purge_plaintext_caches();
            let _ = fs.close_clean().await;
            return Err(Errno::EACCES);
        }
    }

    let encrypted = resolved.ctx.is_encrypted();
    let rekey = Rc::new(RekeyController::new(
        volume.clone(),
        store.clone(),
        fs.clone(),
        vault,
        rekey_signal.clone(),
        encrypted,
        effective_ro,
        authorized_user_id,
        authorized_key_epoch,
    ));

    if encrypted {
        if current_volume_key_epoch() != start_key_epoch {
            fs.lock_and_purge_plaintext_caches();
            let _ = fs.close_clean().await;
            return Err(Errno::EACCES);
        }
        if let Some(opened_meta) = fs.current_head().encryption {
            if opened_meta.validate().is_err()
                || opened_meta.mode != VolumeEncryptionMode::Encrypted
            {
                fs.lock_and_purge_plaintext_caches();
                let _ = fs.close_clean().await;
                return Err(Errno::EACCES);
            }
            let active_ep = resolved.meta.key_epoch;
            if !effective_ro
                && (opened_meta.rekey_required
                    || opened_meta.min_write_epoch > active_ep
                    || opened_meta.key_epoch > active_ep)
                && let Err(e) = rekey.rotate_or_refresh_epoch().await
            {
                fs.lock_and_purge_plaintext_caches();
                let _ = fs.close_clean().await;
                return Err(e);
            }
        } else if !effective_ro
            && (resolved.meta.rekey_required
                || resolved.meta.min_write_epoch > resolved.meta.key_epoch)
            && let Err(e) = rekey.rotate_or_refresh_epoch().await
        {
            fs.lock_and_purge_plaintext_caches();
            let _ = fs.close_clean().await;
            return Err(e);
        }

        let id = Rc::as_ptr(&fs) as usize;
        register_live_encrypted_mount(id, &fs, &rekey);
        if let Some(live_ctx) = fs.crypto() {
            cache_volume_crypto(&volume.0, &live_ctx);
        }
        if current_volume_key_epoch() != start_key_epoch {
            unregister_live_encrypted_mount(id, &volume.0);
            fs.lock_and_purge_plaintext_caches();
            let _ = fs.close_clean().await;
            return Err(Errno::EACCES);
        }
        if !effective_ro {
            rekey_signal.set_intercept(true);
            if !caller_deferred_orphan_reap
                && let Err(e) = rekey.reap_orphans_after_open().await
            {
                unregister_live_encrypted_mount(id, &volume.0);
                fs.lock_and_purge_plaintext_caches();
                let _ = fs.close_clean().await;
                return Err(e);
            }
            if current_volume_key_epoch() != start_key_epoch {
                unregister_live_encrypted_mount(id, &volume.0);
                fs.lock_and_purge_plaintext_caches();
                let _ = fs.close_clean().await;
                return Err(Errno::EACCES);
            }
        }
    }

    Ok((fs, rekey, encrypted))
}

pub(crate) async fn mount_remote_cowfs(
    source_and_pinned: (&str, Option<cowtree::VolumeHead>),
    opts: &CowfsMountOptions,
    ro: bool,
    caller: (Rc<RefCell<crate::State>>, Option<u32>, Cred),
    vblk: Rc<VblkRegistry>,
    devfs: Rc<BrowserDevFs>,
    mounts: Rc<RefCell<crate::vfs_engine::CowfsMountContext>>,
) -> vfs::Result<MountedFs> {
    mount_remote_cowfs_pinned_root(source_and_pinned, opts, ro, None, caller, vblk, devfs, mounts)
        .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn mount_remote_cowfs_pinned_root(
    (source, pinned): (&str, Option<cowtree::VolumeHead>),
    opts: &CowfsMountOptions,
    ro: bool,
    expected_root: Option<cowtree::CasDigest>,
    caller: (Rc<RefCell<crate::State>>, Option<u32>, Cred),
    vblk: Rc<VblkRegistry>,
    devfs: Rc<BrowserDevFs>,
    mounts: Rc<RefCell<crate::vfs_engine::CowfsMountContext>>,
) -> vfs::Result<MountedFs> {
    let src = source.strip_prefix("remote:").unwrap_or(source);
    let (volume, snapshot) = if let Some(id) = src.strip_prefix("volume:") {
        (id, None)
    } else if let Some(s) = src.strip_prefix("snapshot:") {
        let (v, n) = s.split_once('@').ok_or(Errno::EINVAL)?;
        (v, Some(n))
    } else {
        return Err(Errno::ENOTBLK);
    };
    if !abi::auth_v2::valid_id(volume) || snapshot.is_some_and(|s| !abi::auth_v2::valid_id(s)) {
        return Err(Errno::EINVAL);
    }
    let effective_ro = ro || snapshot.is_some() || pinned.is_some();
    if opts.takeover && (effective_ro || opts.excl) {
        return Err(Errno::EINVAL);
    }
    if opts.public_unencrypted && !effective_ro {
        return Err(Errno::EACCES);
    }
    if let Some(exp) = expected_root
        && (exp == cowtree::CasDigest::ZERO || !effective_ro)
    {
        return Err(Errno::EACCES);
    }
    let (state, pid, cred) = caller;
    let rekey_signal = RekeySignal::new();
    let transport = BrowserVolumeTransport::derive(
        state,
        pid,
        &cred,
        volume,
        effective_ro,
        opts.tenant.clone(),
        rekey_signal.clone(),
    )
    .await?;
    let vault = transport.vault_host();
    let volume_id = VolumeId(volume.into());
    let store = Rc::new(Store::new(volume_id.clone(), transport));

    let binder_slot: RefCell<Option<RemoteDirtyFlushBinder>> = RefCell::new(None);
    let (fs, rekey, encrypted) = open_remote_cowfs_with_host_pinned_root(
        store,
        vault,
        rekey_signal,
        volume_id.clone(),
        pinned,
        snapshot,
        opts,
        ro,
        expected_root,
        || {
            let cfg = CowFsConfig::remote(Rc::new(crate::cowfs_bridge::now_timespec))
                .with_subvol(&opts.subvol);
            let (cfg, binder) = bind_remote_dirty_flush_timer(cfg);
            *binder_slot.borrow_mut() = Some(binder);
            cfg
        },
    )
    .await?;

    let id = Rc::as_ptr(&fs) as usize;
    let lease = match RemoteLeaseGuard::start(&fs) {
        Ok(g) => g,
        Err(e) => {
            if encrypted {
                unregister_live_encrypted_mount(id, &volume_id.0);
                fs.lock_and_purge_plaintext_caches();
            }
            let _ = fs.close_clean().await;
            return Err(e);
        }
    };
    let dirty = binder_slot.into_inner().ok_or(Errno::EIO)?.attach(&rekey);
    let device: Rc<dyn VolumeDevice> = Rc::new(RekeyingVolumeDevice {
        inner: cowfs::CowFsVolumeDevice::from_mounted(fs.clone()),
        rekey: rekey.clone(),
    });
    let name = vblk.attach(device.clone());
    if let Err(e) = vblk.register_node(&devfs, &name, 0o660) {
        let _ = vblk.detach(&name);
        if encrypted {
            unregister_live_encrypted_mount(id, &volume_id.0);
            fs.lock_and_purge_plaintext_caches();
        }
        let _ = fs.close_clean().await;
        return Err(e);
    }
    let tag = vblk.registered_rdev(&name)?;
    let root = fs.root();
    let is_ro = fs.is_read_only();
    mounts.borrow_mut().remote_mounts.insert(
        id,
        TrackedMount {
            mount: Rc::new(RemoteMount {
                id,
                volume: volume_id.0.clone(),
                rekey: rekey.clone(),
                _dirty: dirty,
            }),
            closing: false,
            renewal: Some(lease),
        },
    );
    let wrapped_fs: Rc<dyn Filesystem> = Rc::new(RekeyingRemoteFs::new(fs, rekey));
    let backing = MountBacking::new(wrapped_fs, vfs::FsType::Cowfs)
        .with_ceilings(is_ro, false)
        .with_volume_device(device)
        .with_on_release(move || {
            if vblk.device_for_rdev(&tag).is_ok() {
                let _ = vfs::now_or_never(devfs.unlink(&Cred::root(), &devfs.root(), &name));
                let _ = vblk.detach(&name);
            }
            if let Some(track) = mounts.borrow_mut().remote_mounts.get_mut(&id) {
                track.closing = true;
                track.renewal.take();
            }
            wasm_bindgen_futures::spawn_local(async move {
                let mut delay = 1000;
                loop {
                    let mount = mounts
                        .borrow()
                        .remote_mounts
                        .get(&id)
                        .map(|t| t.mount.clone());
                    let Some(mount) = mount else { break };
                    match mount.close().await {
                        Ok(()) => {
                            mounts.borrow_mut().remote_mounts.remove(&id);
                            break;
                        }
                        Err(Errno::ENOTCONN | Errno::EIO | Errno::EAGAIN) => {
                            if crate::helper::sleep_ms(delay).await.is_err() {
                                break;
                            }
                            delay = (delay * 2).min(60_000);
                        }
                        Err(_) => break,
                    }
                }
            });
        });
    Ok(MountedFs {
        backing: Rc::new(backing),
        root,
        root_in_fs: "/".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs_engine::CowfsMountContext;
    use abi::remote_volume::{
        BlockLoc, Digest, Operation as Op, PACK_FLAG_ENC_AES256GCM, PackId, PackMeta, Receipt,
        Request as RpcRequest, Response as RpcResponse,
    };
    use cowtree::pack::{PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer_bytes};
    use cowtree::{VolumeHead, is_encrypted_envelope};

    fn encode_b64url(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
        let mut i = 0;
        while i + 3 <= input.len() {
            let a = input[i];
            let b = input[i + 1];
            let c = input[i + 2];
            out.push(TABLE[(a >> 2) as usize] as char);
            out.push(TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
            out.push(TABLE[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char);
            out.push(TABLE[(c & 0x3f) as usize] as char);
            i += 3;
        }
        match input.len() - i {
            1 => {
                let a = input[i];
                out.push(TABLE[(a >> 2) as usize] as char);
                out.push(TABLE[((a & 0x03) << 4) as usize] as char);
            }
            2 => {
                let a = input[i];
                let b = input[i + 1];
                out.push(TABLE[(a >> 2) as usize] as char);
                out.push(TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
                out.push(TABLE[((b & 0x0f) << 2) as usize] as char);
            }
            _ => {}
        }
        out
    }

    fn make_test_identity(user_id: &str, seed_byte: u8) -> PublicVolumeIdentity {
        let mut kem_pk = [0u8; ML_KEM_1024_PK_BYTES];
        for (i, b) in kem_pk.iter_mut().enumerate() {
            *b = seed_byte.wrapping_add((i % 251) as u8);
        }
        let mut dsa_pk = [0u8; ML_DSA_87_PK_BYTES];
        for (i, b) in dsa_pk.iter_mut().enumerate() {
            *b = seed_byte.wrapping_mul(3).wrapping_add((i % 241) as u8);
        }
        PublicVolumeIdentity {
            recipient_kid_hex: digest_to_hex(&sha384(&kem_pk)),
            granter_kid_hex: digest_to_hex(&sha384(&dsa_pk)),
            ml_kem_1024_pk_b64: encode_b64url(&kem_pk),
            ml_dsa_87_pk_b64: encode_b64url(&dsa_pk),
            user_id: user_id.into(),
            key_version: 1,
        }
    }

    fn member_from_identity(id: &PublicVolumeIdentity, uid: u64) -> VolumeMemberKey {
        VolumeMemberKey {
            uid: Some(uid),
            user_id: Some(id.user_id.clone()),
            principal_kind: Some("user".into()),
            key_version: Some(id.key_version),
            ml_kem_1024_pk_b64: id.ml_kem_1024_pk_b64.clone(),
            kem_kid_hex: id.recipient_kid_hex.clone(),
            ml_dsa_87_pk_b64: Some(id.ml_dsa_87_pk_b64.clone()),
            dsa_kid_hex: Some(id.granter_kid_hex.clone()),
            sa_kid: None,
        }
    }

    fn make_mock_wrap(
        lineage: LineageId,
        epoch: KeyEpoch,
        dek: &VolumeDek,
        recipient: &PublicVolumeIdentity,
        granter: &PublicVolumeIdentity,
    ) -> StoredDekWrap {
        let mut commit_in = Vec::new();
        commit_in.extend_from_slice(dek.as_slice());
        commit_in.extend_from_slice(lineage.as_slice());
        commit_in.extend_from_slice(&epoch.to_be_bytes());
        let commit_b64 = encode_b64url(sha384(&commit_in).as_slice());
        let wrap_json = serde_json::json!({
            "version": 2,
            "origin_lineage_id_hex": lineage.to_hex(),
            "key_epoch": epoch,
            "recipient_kid_hex": recipient.recipient_kid_hex,
            "granter_kid_hex": granter.granter_kid_hex,
            "dek_commit_b64": commit_b64,
            "mock_dek_b64": encode_b64url(dek.as_slice()),
            "mock_sig_vk_kid": granter.granter_kid_hex,
        })
        .to_string();
        StoredDekWrap {
            recipient_kid_hex: recipient.recipient_kid_hex.clone(),
            granter_kid_hex: granter.granter_kid_hex.clone(),
            origin_lineage_id: lineage,
            key_epoch: epoch,
            wrap_json,
        }
    }

    #[derive(Default)]
    struct MockVaultState {
        identity: Option<PublicVolumeIdentity>,
        members: Vec<VolumeMemberKey>,
        granters: Vec<VolumeGranterKey>,
        unwrap_calls: usize,
        wrap_calls: usize,
        clear_on_next_unwrap: bool,
    }

    struct MockVaultHost(Rc<RefCell<MockVaultState>>);

    impl VolumeVaultHost for MockVaultHost {
        fn identity(&self) -> vfs::Result<Option<PublicVolumeIdentity>> {
            Ok(self.0.borrow().identity.clone())
        }

        fn unwrap_dek<'a>(
            &'a self,
            wrap_json: &'a str,
            expected_granter_vk_b64: &'a str,
            expected_lineage_id_hex: &'a str,
            expected_key_epoch: KeyEpoch,
        ) -> BoxFuture<'a, VolumeDek> {
            Box::pin(async move {
                let id = {
                    let mut st = self.0.borrow_mut();
                    st.unwrap_calls += 1;
                    if st.clear_on_next_unwrap {
                        st.clear_on_next_unwrap = false;
                        clear_volume_key_material();
                    }
                    st.identity.clone().ok_or(Errno::EACCES)?
                };
                let vk = decode_b64url_exact::<ML_DSA_87_PK_BYTES>(expected_granter_vk_b64)
                    .map_err(|_| Errno::EACCES)?;
                let vk_kid = digest_to_hex(&sha384(&vk));
                let v: serde_json::Value =
                    serde_json::from_str(wrap_json).map_err(|_| Errno::EACCES)?;
                if v["version"].as_u64() != Some(2)
                    || v["origin_lineage_id_hex"].as_str() != Some(expected_lineage_id_hex)
                    || v["key_epoch"].as_u64() != Some(u64::from(expected_key_epoch))
                    || v["recipient_kid_hex"].as_str() != Some(id.recipient_kid_hex.as_str())
                    || v["granter_kid_hex"].as_str() != Some(vk_kid.as_str())
                    || v["mock_sig_vk_kid"].as_str() != Some(vk_kid.as_str())
                {
                    return Err(Errno::EACCES);
                }
                let dek_b64 = v["mock_dek_b64"].as_str().ok_or(Errno::EACCES)?;
                let dek = decode_b64url_exact::<32>(dek_b64).map_err(|_| Errno::EACCES)?;
                Ok(VolumeDek::from_bytes(dek))
            })
        }

        fn wrap_dek<'a>(
            &'a self,
            dek: &'a VolumeDek,
            origin_lineage_id_hex: &'a str,
            key_epoch: KeyEpoch,
            recipient_ek_b64: &'a str,
        ) -> BoxFuture<'a, StoredDekWrap> {
            Box::pin(async move {
                let id = {
                    let mut st = self.0.borrow_mut();
                    st.wrap_calls += 1;
                    st.identity.clone().ok_or(Errno::EACCES)?
                };
                let ek = decode_b64url_exact::<ML_KEM_1024_PK_BYTES>(recipient_ek_b64)?;
                let recip_kid = digest_to_hex(&sha384(&ek));
                let lineage = LineageId::from_hex(origin_lineage_id_hex)?;
                let fake_recip = PublicVolumeIdentity {
                    recipient_kid_hex: recip_kid,
                    granter_kid_hex: id.granter_kid_hex.clone(),
                    ml_kem_1024_pk_b64: recipient_ek_b64.into(),
                    ml_dsa_87_pk_b64: id.ml_dsa_87_pk_b64.clone(),
                    user_id: "recip".into(),
                    key_version: 1,
                };
                Ok(make_mock_wrap(lineage, key_epoch, dek, &fake_recip, &id))
            })
        }

        fn members_keys<'a>(&'a self, volume: &'a str) -> BoxFuture<'a, VolumeMembersKeysResponse> {
            Box::pin(async move {
                let st = self.0.borrow();
                Ok(VolumeMembersKeysResponse {
                    volume: Some(volume.to_owned()),
                    tenant: Some("org-acme".into()),
                    members: st.members.clone(),
                    granters: st.granters.clone(),
                })
            })
        }
    }

    #[derive(Default)]
    struct MockServerState {
        head: Option<VolumeHead>,
        meta: Option<VolumeEncryptionMeta>,
        nodes: HashMap<Digest, Vec<u8>>,
        packs: HashMap<PackId, Vec<u8>>,
        blocks: HashMap<Digest, BlockLoc>,
        wraps: Vec<StoredDekWrap>,
        sealed_keyrings: HashMap<(LineageId, KeyEpoch), Vec<u8>>,
        rotate_count: usize,
        init_mode_count: usize,
        force_persistent_rekey_on_commit: bool,
        force_rekey_on_next_pack_put: bool,
        force_rekey_on_next_commit: bool,
        force_lost_412_on_next_commit: bool,
        rekey_aborted_ops: HashMap<[u8; 16], bool>,
        lock_vault_on_next_pack_put: bool,
        commit_rpc_count: usize,
        mutate_root_on_pin_ro: Option<Digest>,
        fence_counter: u64,
        pin_counter: u64,
    }

    impl MockServerState {
        fn current_head_with_meta(&self) -> Option<VolumeHead> {
            let mut h = self.head.clone()?;
            h.encryption = self.meta.clone();
            Some(h)
        }

        fn trigger_rekey(&mut self) {
            if let Some(m) = self.meta.as_mut() {
                m.rekey_required = true;
                m.min_write_epoch = m.min_write_epoch.max(m.key_epoch + 1);
            }
        }
    }

    struct MockRemoteTransport {
        server: Rc<RefCell<MockServerState>>,
        signal: RekeySignal,
    }

    impl MockRemoteTransport {
        fn json_ok(val: &impl serde::Serialize) -> RemoteHttpReply {
            RemoteHttpReply {
                status: 200,
                body: serde_json::to_vec(val).unwrap(),
                content_length: None,
            }
        }

        fn err_reply(status: u16, err: VolumeError) -> RemoteHttpReply {
            RemoteHttpReply {
                status,
                body: serde_json::to_vec(&err).unwrap(),
                content_length: None,
            }
        }
    }

    impl RemoteVolumeTransport for MockRemoteTransport {
        fn monotonic_seconds(&self) -> u64 {
            100
        }

        fn fetch<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, RemoteHttpReply> {
            Box::pin(async move {
                let reply = if let Some(pack_hex) = path.strip_prefix("/api/volumes/packs/") {
                    let pack_id = PackId(pack_hex.to_owned());
                    let mut srv = self.server.borrow_mut();
                    match method {
                        "PUT" => {
                            if srv.lock_vault_on_next_pack_put {
                                srv.lock_vault_on_next_pack_put = false;
                                drop(srv);
                                clear_volume_key_material();
                                let pm = PackMeta {
                                    pack_id,
                                    size: body.len() as u32,
                                    entry_count: 1,
                                    created_at: abi::fs::Timespec { sec: 100, nsec: 0 },
                                };
                                Self::json_ok(&pm)
                            } else if srv.force_rekey_on_next_pack_put {
                                srv.force_rekey_on_next_pack_put = false;
                                srv.trigger_rekey();
                                Self::err_reply(412, VolumeError::rekey_required())
                            } else if srv.meta.as_ref().is_some_and(|m| m.rekey_required) {
                                Self::err_reply(412, VolumeError::rekey_required())
                            } else {
                                if let Some(meta) = srv.meta.as_ref()
                                    && meta.mode == VolumeEncryptionMode::Encrypted
                                {
                                    let footer_start = body.len() - PACK_FOOTER_BYTES;
                                    let (len, hash) =
                                        decode_pack_footer(&body[footer_start..]).unwrap();
                                    let tr = decode_pack_trailer_bytes(
                                        &body[footer_start - len as usize..footer_start],
                                        hash,
                                        (footer_start - len as usize) as u32,
                                    )
                                    .unwrap();
                                    assert_eq!(tr.key_epoch, meta.key_epoch);
                                    for e in &tr.entries {
                                        assert_ne!(e.flags & PACK_FLAG_ENC_AES256GCM, 0);
                                        assert_eq!(e.raw_len, 0);
                                    }
                                }
                                srv.packs.insert(pack_id.clone(), body.to_vec());
                                let pm = PackMeta {
                                    pack_id,
                                    size: body.len() as u32,
                                    entry_count: 1,
                                    created_at: abi::fs::Timespec { sec: 100, nsec: 0 },
                                };
                                Self::json_ok(&pm)
                            }
                        }
                        "GET" => {
                            if let Some(data) = srv.packs.get(&pack_id) {
                                let range = headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                                    .map(|(_, v)| v.as_str())
                                    .unwrap();
                                let (a, b) = range
                                    .strip_prefix("bytes=")
                                    .unwrap()
                                    .split_once('-')
                                    .unwrap();
                                let start: usize = a.parse().unwrap();
                                let end: usize = b.parse().unwrap();
                                RemoteHttpReply {
                                    status: 206,
                                    body: data[start..=end].to_vec(),
                                    content_length: Some((end - start + 1) as u64),
                                }
                            } else {
                                Self::err_reply(404, VolumeError::new(Errno::ENOENT))
                            }
                        }
                        _ => Self::err_reply(405, VolumeError::new(Errno::EINVAL)),
                    }
                } else {
                    let req: RpcRequest = serde_json::from_slice(body).unwrap();
                    let mut srv = self.server.borrow_mut();
                    match req.call {
                        Op::Hello { .. } => Self::json_ok(&RpcResponse::Version {
                            version: abi::contract::Boundary::Volume.version(),
                            tenant: "org-acme".into(),
                        }),
                        Op::FormatVersion {} => Self::json_ok(&RpcResponse::Version {
                            version: COWFS_FORMAT_VERSION,
                            tenant: "org-acme".into(),
                        }),
                        Op::ReadHead {} => match srv.current_head_with_meta() {
                            Some(h) => Self::json_ok(&RpcResponse::Head(h)),
                            None => Self::err_reply(404, VolumeError::new(Errno::ENOENT)),
                        },
                        Op::GetEncryptionMeta {} => match srv.meta.clone() {
                            Some(m) => Self::json_ok(&RpcResponse::EncryptionMeta(m)),
                            None => Self::err_reply(404, VolumeError::new(Errno::ENOENT)),
                        },
                        Op::GetDekWraps {
                            recipient_kid_hex,
                            key_epoch,
                        } => {
                            let Some(meta) = srv.meta.clone() else {
                                return Ok(Self::err_reply(404, VolumeError::new(Errno::ENOENT)));
                            };
                            let wraps: Vec<_> = srv
                                .wraps
                                .iter()
                                .filter(|w| {
                                    w.recipient_kid_hex == recipient_kid_hex
                                        && key_epoch.is_none_or(|ke| w.key_epoch == ke)
                                })
                                .cloned()
                                .collect();
                            let ep = key_epoch.unwrap_or(meta.key_epoch);
                            let sealed = srv
                                .sealed_keyrings
                                .get(&(meta.origin_lineage_id, ep))
                                .cloned();
                            Self::json_ok(&RpcResponse::DekWraps {
                                meta,
                                wraps,
                                sealed_keyring: sealed,
                            })
                        }
                        Op::InitVolumeMode {
                            mode,
                            initial_epoch,
                        } => {
                            srv.init_mode_count += 1;
                            if mode == VolumeEncryptionMode::Encrypted
                                && let Some(upd) = initial_epoch
                            {
                                let meta = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )
                                .unwrap();
                                srv.wraps.extend(upd.wraps);
                                if !upd.sealed_keyring.is_empty() {
                                    srv.sealed_keyrings.insert(
                                        (upd.origin_lineage_id, upd.new_key_epoch),
                                        upd.sealed_keyring,
                                    );
                                }
                                srv.meta = Some(meta.clone());
                                Self::json_ok(&RpcResponse::EncryptionMeta(meta))
                            } else {
                                Self::err_reply(400, VolumeError::new(Errno::EINVAL))
                            }
                        }
                        Op::RotateKeyEpoch { lease, update } => {
                            let head = srv.head.as_ref().unwrap();
                            if lease.incarnation != head.incarnation || lease.fence != head.fence {
                                return Ok(Self::err_reply(412, VolumeError::new(Errno::ESTALE)));
                            }
                            let meta = srv.meta.as_mut().unwrap();
                            assert_eq!(update.origin_lineage_id, meta.origin_lineage_id);
                            assert_eq!(update.new_key_epoch, meta.key_epoch + 1);
                            assert!(update.new_key_epoch >= meta.min_write_epoch);
                            meta.key_epoch = update.new_key_epoch;
                            meta.min_write_epoch = update.new_key_epoch;
                            meta.rekey_required = false;
                            let out_meta = meta.clone();
                            srv.wraps.extend(update.wraps);
                            if !update.sealed_keyring.is_empty() {
                                srv.sealed_keyrings.insert(
                                    (update.origin_lineage_id, update.new_key_epoch),
                                    update.sealed_keyring,
                                );
                            }
                            srv.rotate_count += 1;
                            Self::json_ok(&RpcResponse::EncryptionMeta(out_meta))
                        }
                        Op::CreateVolume {
                            mut head,
                            nodes,
                            encryption_mode,
                            initial_epoch,
                        } => {
                            let mode = encryption_mode.unwrap_or(VolumeEncryptionMode::Encrypted);
                            for (d, b) in nodes {
                                if mode == VolumeEncryptionMode::Encrypted {
                                    assert!(is_encrypted_envelope(&b));
                                }
                                srv.nodes.insert(d, b);
                            }
                            if let Some(upd) = initial_epoch {
                                let m = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )
                                .unwrap();
                                srv.wraps = upd.wraps;
                                if !upd.sealed_keyring.is_empty() {
                                    srv.sealed_keyrings.insert(
                                        (upd.origin_lineage_id, upd.new_key_epoch),
                                        upd.sealed_keyring,
                                    );
                                }
                                srv.meta = Some(m.clone());
                                head.encryption = Some(m);
                            }
                            srv.head = Some(head.clone());
                            Self::json_ok(&RpcResponse::Head(head))
                        }
                        Op::AttachRw { .. } => {
                            srv.fence_counter += 1;
                            let fence = srv.fence_counter;
                            let head = srv.head.as_mut().unwrap();
                            head.fence = fence;
                            let h = srv.current_head_with_meta().unwrap();
                            Self::json_ok(&RpcResponse::Attached {
                                head: h,
                                forked_from: None,
                                expires: 10_000,
                            })
                        }
                        Op::DetachRw { .. } | Op::UnpinRo { .. } => {
                            Self::json_ok(&RpcResponse::Done)
                        }
                        Op::PinRo { .. } => {
                            srv.pin_counter += 1;
                            let pin_id = format!("pin-{}", srv.pin_counter);
                            if let Some(alt_root) = srv.mutate_root_on_pin_ro.take()
                                && let Some(h) = srv.head.as_mut()
                            {
                                h.root = alt_root;
                            }
                            let h = srv.current_head_with_meta().unwrap();
                            Self::json_ok(&RpcResponse::Pinned {
                                head: h,
                                pin_id,
                                expires: 10_000,
                            })
                        }
                        Op::GetNode { digest } => match srv.nodes.get(&digest) {
                            Some(b) => Self::json_ok(&RpcResponse::Node(b.clone())),
                            None => Self::err_reply(404, VolumeError::new(Errno::ENOENT)),
                        },
                        Op::LookupBlock { digest } => {
                            Self::json_ok(&RpcResponse::Block(srv.blocks.get(&digest).cloned()))
                        }
                        Op::Commit { request } => {
                            srv.commit_rpc_count += 1;
                            if srv.force_lost_412_on_next_commit {
                                srv.force_lost_412_on_next_commit = false;
                                srv.trigger_rekey();
                                srv.rekey_aborted_ops.insert(request.op_id, true);
                                return Err(Errno::EIO);
                            }
                            if srv.force_persistent_rekey_on_commit {
                                srv.trigger_rekey();
                                return Ok(self.signal.process_reply(Self::err_reply(
                                    412,
                                    VolumeError::rekey_required(),
                                )));
                            }
                            if srv.force_rekey_on_next_commit {
                                srv.force_rekey_on_next_commit = false;
                                srv.trigger_rekey();
                                return Ok(self.signal.process_reply(Self::err_reply(
                                    412,
                                    VolumeError::rekey_required(),
                                )));
                            }
                            if srv.meta.as_ref().is_some_and(|m| m.rekey_required) {
                                return Ok(self.signal.process_reply(Self::err_reply(
                                    412,
                                    VolumeError::rekey_required(),
                                )));
                            }
                            let is_enc = srv
                                .meta
                                .as_ref()
                                .is_some_and(|m| m.mode == VolumeEncryptionMode::Encrypted);
                            for (d, b) in &request.put_nodes {
                                if is_enc {
                                    assert!(is_encrypted_envelope(b));
                                }
                                srv.nodes.insert(*d, b.clone());
                            }
                            for (d, loc) in &request.put_blocks {
                                srv.blocks.insert(*d, loc.clone());
                            }
                            let payload_hash = sha384(&serde_json::to_vec(&request).unwrap());
                            let head = srv.head.as_mut().unwrap();
                            head.epoch += 1;
                            head.root = request.new_root;
                            head.modified = true;
                            let committed = srv.current_head_with_meta().unwrap();
                            Self::json_ok(&RpcResponse::Receipt(Receipt {
                                op_id: request.op_id,
                                payload_hash,
                                head: committed,
                            }))
                        }
                        Op::Status { op_id, .. } => {
                            if srv.rekey_aborted_ops.get(&op_id).copied().unwrap_or(false) {
                                Self::err_reply(412, VolumeError::rekey_required())
                            } else {
                                Self::json_ok(&RpcResponse::Status(
                                    abi::remote_volume::Status::Pending,
                                ))
                            }
                        }
                        other => panic!("unexpected RPC in test: {other:?}"),
                    }
                };
                Ok(self.signal.process_reply(reply))
            })
        }
    }

    fn seed_public_unencrypted_server(vol: &str) -> Rc<RefCell<MockServerState>> {
        let (mut head, nodes) = CowFs::<
            RemoteVolumeStore<MockRemoteTransport>,
            RemoteVolumeStore<MockRemoteTransport>,
        >::build_initial_volume_nodes_with_crypto(
            VolumeId(vol.into()),
            0,
            0,
            0o755,
            abi::fs::Timespec { sec: 1, nsec: 0 },
            None,
            Some(&VolumeCryptoContext::public_unencrypted()),
        )
        .unwrap();
        let meta = VolumeEncryptionMeta::public_unencrypted();
        head.encryption = Some(meta.clone());
        let mut srv = MockServerState {
            head: Some(head),
            meta: Some(meta),
            ..Default::default()
        };
        for (d, b) in nodes {
            srv.nodes.insert(d, b);
        }
        Rc::new(RefCell::new(srv))
    }

    fn seed_encrypted_server(
        vol: &str,
        owner: &PublicVolumeIdentity,
        granter: &PublicVolumeIdentity,
        include_wrap: bool,
        rekey_required: bool,
    ) -> (Rc<RefCell<MockServerState>>, LineageId, VolumeDek) {
        let lineage = LineageId([0x42; 16]);
        let dek = VolumeDek::from_bytes([0x99; 32]);
        let mut kr = LineageKeyring::new();
        kr.insert(lineage, 1, dek.clone()).unwrap();
        let sealed = kr.seal_keyring(lineage, 1, &dek).unwrap();
        let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();
        let (mut head, nodes) = CowFs::<
            RemoteVolumeStore<MockRemoteTransport>,
            RemoteVolumeStore<MockRemoteTransport>,
        >::build_initial_volume_nodes_with_crypto(
            VolumeId(vol.into()),
            0,
            0,
            0o755,
            abi::fs::Timespec { sec: 1, nsec: 0 },
            None,
            Some(&crypto),
        )
        .unwrap();
        let mut meta = VolumeEncryptionMeta::encrypted(lineage, 1).unwrap();
        if rekey_required {
            meta.rekey_required = true;
            meta.min_write_epoch = 2;
        }
        head.encryption = Some(meta.clone());
        let mut srv = MockServerState {
            head: Some(head),
            meta: Some(meta),
            ..Default::default()
        };
        for (d, b) in nodes {
            srv.nodes.insert(d, b);
        }
        if include_wrap {
            srv.wraps
                .push(make_mock_wrap(lineage, 1, &dek, owner, granter));
            srv.sealed_keyrings.insert((lineage, 1), sealed);
        }
        (Rc::new(RefCell::new(srv)), lineage, dek)
    }

    fn make_remote_cfg() -> CowFsConfig {
        CowFsConfig::remote(Rc::new(|| abi::fs::Timespec { sec: 100, nsec: 0 }))
    }

    struct TestMount {
        dirty: Cell<bool>,
        fail: Cell<bool>,
    }
    impl DurableMount for TestMount {
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {
                if self.fail.replace(false) {
                    return Err(Errno::EIO);
                }
                self.dirty.set(false);
                Ok(())
            })
        }
    }

    #[test]
    fn shutdown_flushes_active_and_closing_mounts_and_retries_failed_close() {
        vfs::now_or_never(async {
            let ctx = Rc::new(RefCell::new(CowfsMountContext::default()));
            let track = |id, closing, fail| {
                let mount = Rc::new(TestMount {
                    dirty: Cell::new(true),
                    fail: Cell::new(fail),
                });
                ctx.borrow_mut().remote_mounts.insert(
                    id,
                    TrackedMount {
                        mount: mount.clone(),
                        closing,
                        renewal: None,
                    },
                );
                mount
            };
            let active = track(1, false, true);
            let lazy = track(2, true, true);
            assert_eq!(close_mounts(&ctx, false).await, Err(Errno::EIO));
            assert!(active.dirty.get() && lazy.dirty.get());
            let other = track(3, false, false);
            let local_root = TestMount {
                dirty: Cell::new(true),
                fail: Cell::new(false),
            };
            assert_eq!(
                close_for_shutdown(&ctx, async |finish| {
                    assert!(!finish);
                    local_root.close().await
                })
                .await,
                Err(Errno::EIO)
            );
            assert!(!local_root.dirty.get());
            assert!(!lazy.dirty.get() && !other.dirty.get());
            assert!(active.dirty.get());
            assert_eq!(ctx.borrow().remote_mounts.len(), 1);
            close_mounts(&ctx, true).await.unwrap();
            assert!(!active.dirty.get());
            assert!(ctx.borrow().remote_mounts.is_empty());
        })
        .unwrap();
    }

    #[test]
    fn remote_volume_scope_derivation_rejects_wildcards_and_excess_grants() {
        use abi::auth_v2::RemoteScope;
        let req = remote_volume_request_scope("sr_acme_prod_web", false).unwrap();
        assert!(req.volumes);
        assert!(!req.volumes_ro);
        assert_eq!(req.volume_ids, vec!["sr_acme_prod_web".to_string()]);
        assert_eq!(remote_volume_request_scope("", false), Err(Errno::EINVAL));
        assert_eq!(
            remote_volume_request_scope("bad/vol*", true),
            Err(Errno::EINVAL)
        );

        let mut exact = req.clone();
        exact.org_id = Some("org_1".into());
        exact.policy_epoch = Some(2);
        assert!(remote_volume_grant_matches(
            &exact,
            "sr_acme_prod_web",
            false
        ));

        let wildcard = RemoteScope {
            volumes: true,
            volumes_ro: false,
            volume_ids: Vec::new(),
            ..Default::default()
        };
        assert!(wildcard.allows_volume("sr_acme_prod_web", true));
        assert!(!remote_volume_grant_matches(
            &wildcard,
            "sr_acme_prod_web",
            false
        ));

        let multi = RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_acme_prod_web".into(), "sr_acme_prod_other".into()],
            ..Default::default()
        };
        assert!(!remote_volume_grant_matches(
            &multi,
            "sr_acme_prod_web",
            true
        ));
        assert!(!remote_volume_grant_matches(&req, "sr_acme_prod_web", true));

        let mut extra = req.clone();
        extra.cloud_fs = true;
        assert!(!remote_volume_grant_matches(
            &extra,
            "sr_acme_prod_web",
            false
        ));
    }

    #[test]
    fn cowfs_mount_options_public_unencrypted_requires_ro() {
        assert_eq!(
            CowfsMountOptions::parse(Some("public_unencrypted")),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            CowfsMountOptions::parse(Some("public_unencrypted,rw")),
            Err(Errno::EINVAL)
        );
        let ok = CowfsMountOptions::parse(Some("subvol=@,public_unencrypted,ro")).unwrap();
        assert!(ok.public_unencrypted);
        assert!(ok.ro);
    }

    #[test]
    fn public_unencrypted_policy_enforces_explicit_ro_opt_in() {
        vfs::now_or_never(async {
            let srv = seed_public_unencrypted_server("sr_acme_sys_base");
            let vault_st = Rc::new(RefCell::new(MockVaultState::default()));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st));

            // 1. Without explicit `public_unencrypted`, RO mount fails closed with EACCES.
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("sr_acme_sys_base".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));
            let opts_default = CowfsMountOptions::parse(Some("ro")).unwrap();
            let err = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("sr_acme_sys_base".into()),
                None,
                None,
                &opts_default,
                true,
                make_remote_cfg,
            )
            .await
            .err();
            assert_eq!(err, Some(Errno::EACCES));

            // 2. Writable mount with `public_unencrypted: true` fails closed with EACCES.
            let opts_rw = CowfsMountOptions {
                subvol: "@".into(),
                ro: false,
                public_unencrypted: true,
                ..Default::default()
            };
            let err_rw = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("sr_acme_sys_base".into()),
                None,
                None,
                &opts_rw,
                false,
                make_remote_cfg,
            )
            .await
            .err();
            assert_eq!(err_rw, Some(Errno::EACCES));

            // 3. Explicit `public_unencrypted,ro` succeeds even when vault is locked!
            let opts_pub_ro = CowfsMountOptions::parse(Some("public_unencrypted,ro")).unwrap();
            let (fs, _rekey, encrypted) = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("sr_acme_sys_base".into()),
                None,
                None,
                &opts_pub_ro,
                true,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(!encrypted);
            assert!(fs.is_read_only());
            // `clear_volume_key_material()` does not break a `PublicUnencrypted` mount.
            clear_volume_key_material();
            assert!(!fs.crypto().unwrap().is_encrypted());
            fs.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn encrypted_mount_fails_closed_when_locked_or_untrusted_granter_or_downgrade() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x11);
            let bob = make_test_identity("u_bob", 0x22);
            let (srv, _, _) = seed_encrypted_server("vol_priv", &alice, &bob, true, false);
            let vault_st = Rc::new(RefCell::new(MockVaultState::default()));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_priv".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));

            // 1. Vault locked -> EACCES.
            let opts = CowfsMountOptions::parse(None).unwrap();
            assert_eq!(
                open_remote_cowfs_with_host(
                    store.clone(),
                    vault.clone(),
                    sig.clone(),
                    VolumeId("vol_priv".into()),
                    None,
                    None,
                    &opts,
                    false,
                    make_remote_cfg,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // 2. Requesting `public_unencrypted,ro` on an `Encrypted` volume -> EACCES.
            vault_st.borrow_mut().identity = Some(alice.clone());
            let opts_pub = CowfsMountOptions::parse(Some("public_unencrypted,ro")).unwrap();
            assert_eq!(
                open_remote_cowfs_with_host(
                    store.clone(),
                    vault.clone(),
                    sig.clone(),
                    VolumeId("vol_priv".into()),
                    None,
                    None,
                    &opts_pub,
                    true,
                    make_remote_cfg,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // 3. Unlocked as Alice, but Bob's granter VK is NOT in `members` or `granters` ->
            //    fails closed with EACCES BEFORE ever calling `unwrap_dek`!
            vault_st.borrow_mut().members = vec![member_from_identity(&alice, 1000)];
            assert_eq!(
                open_remote_cowfs_with_host(
                    store.clone(),
                    vault.clone(),
                    sig.clone(),
                    VolumeId("vol_priv".into()),
                    None,
                    None,
                    &opts,
                    false,
                    make_remote_cfg,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            assert_eq!(vault_st.borrow().unwrap_calls, 0);

            // 4. Adding Bob as a historical (inactive) granter in `granters` lets Alice verify
            //    the pre-revocation `DekWrapV2` signature and mount!
            vault_st.borrow_mut().granters = vec![VolumeGranterKey {
                uid: Some(1001),
                user_id: Some(bob.user_id.clone()),
                principal_kind: Some("user".into()),
                ml_dsa_87_pk_b64: bob.ml_dsa_87_pk_b64.clone(),
                dsa_kid_hex: bob.granter_kid_hex.clone(),
                active: Some(false),
            }];
            let (fs, rekey, encrypted) = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("vol_priv".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(encrypted);
            assert_eq!(vault_st.borrow().unwrap_calls, 1);
            rekey.close_clean().await.unwrap();
            drop(fs);
        })
        .unwrap();
    }

    #[test]
    fn encrypted_rw_format_and_empty_volume_init_and_zeroize_on_lock() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x33);
            let carol = make_test_identity("u_carol", 0x44);
            let srv = Rc::new(RefCell::new(MockServerState::default()));
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: None,
                members: vec![
                    member_from_identity(&alice, 1000),
                    member_from_identity(&carol, 1002),
                ],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_new".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));

            // Locked format fails closed with EACCES.
            assert_eq!(
                format_remote_cowfs_with_host(
                    &store,
                    &*vault,
                    VolumeId("vol_new".into()),
                    &CowfsMkfsReq::default(),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // Unlocked format creates encrypted initial nodes + wraps to both Alice and Carol.
            vault_st.borrow_mut().identity = Some(alice.clone());
            let info = format_remote_cowfs_with_host(
                &store,
                &*vault,
                VolumeId("vol_new".into()),
                &CowfsMkfsReq::default(),
            )
            .await
            .unwrap();
            assert_eq!(info.volume, "vol_new");
            assert_eq!(srv.borrow().wraps.len(), 2);
            assert_eq!(
                srv.borrow().meta.as_ref().unwrap().mode,
                VolumeEncryptionMode::Encrypted
            );

            // Mount, write secret inline + 128 KiB outline file, sync, verify zero plaintext on server.
            let opts = CowfsMountOptions::parse(None).unwrap();
            let (fs, rekey, encrypted) = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("vol_new".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(encrypted);
            let rfs = RekeyingRemoteFs::new(fs.clone(), rekey.clone());
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true).create(true);
            let secret_name = "top_secret_salary_sheet.txt";
            let secret_inline = b"SUPER_SECRET_INLINE_TOKEN_987654321";
            let (_, fh) = rfs
                .create(&Cred::root(), &rfs.root(), secret_name, 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh, secret_inline, WriteAt::Offset(0))
                .await
                .unwrap();
            rfs.sync_all(&fh).await.unwrap();
            rfs.release(&fh).await.unwrap();

            for node_bytes in srv.borrow().nodes.values() {
                assert!(is_encrypted_envelope(node_bytes));
                assert!(
                    !node_bytes
                        .windows(secret_inline.len())
                        .any(|w| w == secret_inline),
                    "plaintext inline data leaked into stored node"
                );
                assert!(
                    !node_bytes
                        .windows(secret_name.len())
                        .any(|w| w == secret_name.as_bytes()),
                    "plaintext filename leaked into stored node"
                );
            }

            // `clear_volume_key_material()` wipes cache AND drops `Arc<LineageKeyring>` so
            // strong_count hits 0 immediately (triggering `ZeroizeOnDrop` on every `VolumeDek`)!
            assert!(VOLUME_CRYPTO_CACHE.with(|c| c.borrow().contains_key("vol_new")));
            let weak_keyring = Arc::downgrade(&fs.crypto().unwrap().keyring.unwrap());
            assert!(weak_keyring.strong_count() >= 2);
            clear_volume_key_material();
            assert!(VOLUME_CRYPTO_CACHE.with(|c| c.borrow().is_empty()));
            assert_eq!(
                weak_keyring.strong_count(),
                0,
                "LineageKeyring Arc must reach strong_count == 0 on clear_volume_key_material()"
            );
            let post_ctx = fs.crypto().unwrap();
            assert!(post_ctx.is_encrypted());
            assert!(post_ctx.keyring.is_none());
            assert!(post_ctx.active_write.is_none());

            // Creating/reading/writing/syncing after lock ALL fail closed immediately with EACCES.
            assert_eq!(
                rfs.lookup(&Cred::root(), &rfs.root(), secret_name).await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                rfs.create(
                    &Cred::root(),
                    &rfs.root(),
                    "after_lock.txt",
                    0o600,
                    &open_opts,
                )
                .await,
                Err(Errno::EACCES)
            );
            assert_eq!(rekey.commit_tx_group().await, Err(Errno::EACCES));
            let _ = fs.close_clean().await;

            // Medium 4: Wrap-less encrypted volume with a NON-ZERO head.root (even at epoch 0!)
            // MUST fail closed with EACCES — never register a fresh replacement DEK onto it!
            let (wrapless_srv, _, _) =
                seed_encrypted_server("vol_wrapless", &alice, &alice, false, false);
            let sig_wl = RekeySignal::new();
            let store_wl = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_wrapless".into()),
                MockRemoteTransport {
                    server: wrapless_srv.clone(),
                    signal: sig_wl,
                },
            ));
            let wrapless_head = wrapless_srv.borrow().current_head_with_meta().unwrap();
            assert_ne!(wrapless_head.root, cowtree::CasDigest::ZERO);
            assert_eq!(
                resolve_mount_crypto(
                    &store_wl,
                    &*vault,
                    &VolumeId("vol_wrapless".into()),
                    &wrapless_head,
                    false,
                    false,
                    false,
                    WriterMode::Exclusive,
                    current_volume_key_epoch(),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            assert_eq!(wrapless_srv.borrow().init_mode_count, 0);
            assert!(wrapless_srv.borrow().wraps.is_empty());

            // Freshly created genuinely empty RW Encrypted volume (`epoch == 0 && root == ZERO`)
            // with zero wraps initializes epoch 1 via InitVolumeMode.
            let (empty_srv, _, _) =
                seed_encrypted_server("vol_empty", &alice, &alice, false, false);
            empty_srv.borrow_mut().head.as_mut().unwrap().root = cowtree::CasDigest::ZERO;
            empty_srv.borrow_mut().nodes.clear();
            let sig2 = RekeySignal::new();
            let store2 = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_empty".into()),
                MockRemoteTransport {
                    server: empty_srv.clone(),
                    signal: sig2.clone(),
                },
            ));
            let empty_head = empty_srv.borrow().current_head_with_meta().unwrap();
            let resolved = resolve_mount_crypto(
                &store2,
                &*vault,
                &VolumeId("vol_empty".into()),
                &empty_head,
                false,
                false,
                false,
                WriterMode::Exclusive,
                current_volume_key_epoch(),
            )
            .await
            .unwrap();
            assert!(resolved.ctx.is_encrypted());
            assert_eq!(empty_srv.borrow().init_mode_count, 1);
            assert_eq!(empty_srv.borrow().wraps.len(), 2);
        })
        .unwrap();
    }

    #[test]
    fn rekey_required_auto_rotates_on_attach_pack_seal_and_commit_preserving_history() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x51);
            let bob = make_test_identity("u_bob", 0x62);
            // Bob was revoked; only Alice remains in `members`!
            let (srv, lineage, _) = seed_encrypted_server("vol_rekey", &alice, &alice, true, true);
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_rekey".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(None).unwrap();

            // 1. RW attach when `rekey_required == true` immediately rotates epoch 1 -> 2.
            let (fs, rekey, _) = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("vol_rekey".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 2);
            assert!(!srv.borrow().meta.as_ref().unwrap().rekey_required);
            assert_eq!(srv.borrow().rotate_count, 1);
            assert!(
                srv.borrow()
                    .wraps
                    .iter()
                    .filter(|w| w.key_epoch == 2)
                    .all(|w| w.recipient_kid_hex == alice.recipient_kid_hex
                        && w.recipient_kid_hex != bob.recipient_kid_hex)
            );

            // Write an outline (> 2 KiB) file at epoch 2.
            let rfs = RekeyingRemoteFs::new(fs.clone(), rekey.clone());
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true).create(true);
            let ep2_payload = vec![0x5au8; 8192];
            let (_, fh2) = rfs
                .create(&Cred::root(), &rfs.root(), "ep2.bin", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh2, &ep2_payload, WriteAt::Offset(0))
                .await
                .unwrap();
            rfs.sync_all(&fh2).await.unwrap();
            rfs.release(&fh2).await.unwrap();

            // 2. Pack PUT returns HTTP 412 `rekey_required` -> auto-rotates epoch 2 -> 3 and commits!
            srv.borrow_mut().force_rekey_on_next_pack_put = true;
            let ep3_payload = vec![0xa5u8; 8192];
            let (_, fh3) = rfs
                .create(&Cred::root(), &rfs.root(), "ep3.bin", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh3, &ep3_payload, WriteAt::Offset(0))
                .await
                .unwrap();
            rfs.sync_all(&fh3).await.unwrap();
            rfs.release(&fh3).await.unwrap();
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 3);
            assert_eq!(srv.borrow().rotate_count, 2);

            // 3. Commit RPC returns HTTP 412 `rekey_required` -> auto-rotates epoch 3 -> 4 and commits!
            srv.borrow_mut().force_rekey_on_next_commit = true;
            let (_, fh4) = rfs
                .create(&Cred::root(), &rfs.root(), "ep4.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh4, b"epoch-4-inline", WriteAt::Offset(0))
                .await
                .unwrap();
            rfs.sync_all(&fh4).await.unwrap();
            rfs.release(&fh4).await.unwrap();
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 4);
            assert_eq!(srv.borrow().rotate_count, 3);

            // 4. Revoked caller (excluded from `members`) cannot rotate key epoch (fails EACCES)!
            let saved_members = vault_st.borrow().members.clone();
            vault_st.borrow_mut().members = vec![member_from_identity(&bob, 1001)];
            srv.borrow_mut().force_rekey_on_next_commit = true;
            let (_, fh_rev) = rfs
                .create(&Cred::root(), &rfs.root(), "revoked.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh_rev, b"revoked-writer", WriteAt::Offset(0))
                .await
                .unwrap();
            assert_eq!(rfs.sync_all(&fh_rev).await, Err(Errno::EACCES));
            rfs.release(&fh_rev).await.unwrap();
            vault_st.borrow_mut().members = saved_members;
            // Clear pending rekey by syncing once authorized again (epoch 4 -> 5).
            rfs.sync_fs(&Cred::root()).await.unwrap();
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 5);

            // 5. Persistent `rekey_required` stops after MAX_REKEY_RETRIES (2) and returns ESTALE!
            let before_rot = srv.borrow().rotate_count;
            srv.borrow_mut().force_persistent_rekey_on_commit = true;
            let (_, fh_fail) = rfs
                .create(&Cred::root(), &rfs.root(), "fail.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh_fail, b"loop-bound", WriteAt::Offset(0))
                .await
                .unwrap();
            assert_eq!(rfs.sync_all(&fh_fail).await, Err(Errno::ESTALE));
            assert_eq!(srv.borrow().rotate_count, before_rot + MAX_REKEY_RETRIES);
            srv.borrow_mut().force_persistent_rekey_on_commit = false;
            rfs.sync_all(&fh_fail).await.unwrap();
            rfs.release(&fh_fail).await.unwrap();
            rekey.close_clean().await.unwrap();

            // 5. Re-mount fresh RO using ONLY the latest epoch wrap + sealed keyring and confirm
            //    historical epoch-2 AND epoch-3 encrypted blocks remain readable!
            let sig_ro = RekeySignal::new();
            let store_ro = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_rekey".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig_ro.clone(),
                },
            ));
            let latest_ep = srv.borrow().meta.as_ref().unwrap().key_epoch;
            srv.borrow_mut().wraps.retain(|w| w.key_epoch == latest_ep);
            let opts_ro = CowfsMountOptions::parse(Some("ro")).unwrap();
            let (fs_ro, _, _) = open_remote_cowfs_with_host(
                store_ro,
                vault,
                sig_ro,
                VolumeId("vol_rekey".into()),
                None,
                None,
                &opts_ro,
                true,
                make_remote_cfg,
            )
            .await
            .unwrap();
            let kr = fs_ro.crypto().unwrap().keyring.unwrap();
            for ep in 1..=latest_ep {
                assert!(kr.contains(&lineage, ep), "missing historical epoch {ep}");
            }
            let e2 = fs_ro
                .lookup(&Cred::root(), &fs_ro.root(), "ep2.bin")
                .await
                .unwrap();
            let mut ro_open = OpenOptions::new();
            ro_open.read(true);
            let rfh = fs_ro
                .open(&Cred::root(), &e2.handle, &ro_open)
                .await
                .unwrap();
            let mut buf = vec![0u8; ep2_payload.len()];
            let n = fs_ro.read_at(&rfh, &mut buf, 0).await.unwrap();
            assert_eq!(n, ep2_payload.len());
            assert_eq!(buf, ep2_payload);
            fs_ro.release(&rfh).await.unwrap();
            fs_ro.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn missing_encryption_meta_fails_closed_without_plaintext_fallback() {
        vfs::now_or_never(async {
            let srv = seed_public_unencrypted_server("vol_legacy");
            srv.borrow_mut().meta = None;
            srv.borrow_mut().head.as_mut().unwrap().encryption = None;
            let vault_st = Rc::new(RefCell::new(MockVaultState::default()));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_legacy".into()),
                MockRemoteTransport {
                    server: srv,
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(Some("public_unencrypted,ro")).unwrap();
            // Even with `public_unencrypted,ro`, missing authoritative encryption meta on an
            // existing volume MUST fail closed with EACCES (never ENOENT or plaintext fallback!).
            let err = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("vol_legacy".into()),
                None,
                None,
                &opts,
                true,
                make_remote_cfg,
            )
            .await
            .err();
            assert_eq!(err, Some(Errno::EACCES));
        })
        .unwrap();
    }

    #[test]
    fn mid_mount_vault_lock_aborts_and_discards_unwrapped_dek() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x77);
            let (srv, _, _) = seed_encrypted_server("vol_race", &alice, &alice, true, false);
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                clear_on_next_unwrap: true,
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_race".into()),
                MockRemoteTransport {
                    server: srv,
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(None).unwrap();
            let res = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("vol_race".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await;
            assert_eq!(res.err(), Some(Errno::EACCES));
            assert!(VOLUME_CRYPTO_CACHE.with(|c| !c.borrow().contains_key("vol_race")));
        })
        .unwrap();
    }

    #[test]
    fn h1_vault_lock_purges_caches_blocks_open_handles_dirty_reads_and_fences_inflight_commit() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x81);
            let (srv, _, _) = seed_encrypted_server("vol_h1", &alice, &alice, true, false);
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_h1".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(None).unwrap();
            let (fs, rekey, _) = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("vol_h1".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            let rfs = RekeyingRemoteFs::new(fs.clone(), rekey.clone());
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true).create(true);

            // (1) Commit an outline file and read it so decoded nodes + plaintext block are cached.
            let (_, fh_cached) = rfs
                .create(&Cred::root(), &rfs.root(), "cached.bin", 0o600, &open_opts)
                .await
                .unwrap();
            let payload = vec![0x4au8; 70 * 1024];
            rfs.write_at(&fh_cached, &payload, WriteAt::Offset(0))
                .await
                .unwrap();
            rfs.sync_all(&fh_cached).await.unwrap();
            let mut out = vec![0u8; 32];
            assert_eq!(rfs.read_at(&fh_cached, &mut out, 0).await.unwrap(), 32);

            // (2) Stage a dirty uncommitted outline write, then trigger `clear_volume_key_material`
            //     MID-FLIGHT during the pack PUT upload inside `sync_all`!
            let (_, fh_dirty) = rfs
                .create(&Cred::root(), &rfs.root(), "dirty.bin", 0o600, &open_opts)
                .await
                .unwrap();
            let dirty_payload = vec![0x5bu8; 70 * 1024];
            rfs.write_at(&fh_dirty, &dirty_payload, WriteAt::Offset(0))
                .await
                .unwrap();
            let commits_before = srv.borrow().commit_rpc_count;
            srv.borrow_mut().lock_vault_on_next_pack_put = true;
            assert_eq!(rfs.sync_all(&fh_dirty).await, Err(Errno::EACCES));
            // Commit RPC MUST NOT have been dispatched after the mid-flight vault lock!
            assert_eq!(srv.borrow().commit_rpc_count, commits_before);

            // (3) After lock: cached file lookup, existing open handle read, and dirty handle read
            //     ALL return EACCES and arena caches are empty.
            assert!(fs.crypto_is_locked());
            let stats = fs.arena_stats();
            assert_eq!(stats.tree_lru_bytes, 0);
            assert_eq!(stats.clean_data_bytes, 0);
            assert_eq!(stats.dirty_bytes, 0);
            assert_eq!(
                rfs.lookup(&Cred::root(), &rfs.root(), "cached.bin").await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                rfs.read_at(&fh_cached, &mut out, 0).await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                rfs.read_at(&fh_dirty, &mut out, 0).await,
                Err(Errno::EACCES)
            );
            assert_eq!(rfs.release(&fh_cached).await, Ok(()));
            assert_eq!(rfs.release(&fh_dirty).await, Ok(()));
            assert_eq!(rekey.close_clean().await, Ok(()));
        })
        .unwrap();
    }

    #[test]
    fn medium3_rw_open_rotates_before_orphan_reap_and_recovers_lost_412_receipt() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0x91);
            let (srv, _, _) = seed_encrypted_server("vol_m3", &alice, &alice, true, false);
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let opts = CowfsMountOptions::parse(None).unwrap();

            // 1. Mount RW, create & unlink an open file, commit (persisting ORPHAN_ITEM), simulate crash
            //    (close without releasing fd so ORPHAN_ITEM remains persisted in committed tree!).
            {
                let sig = RekeySignal::new();
                let store = Rc::new(RemoteVolumeStore::new(
                    VolumeId("vol_m3".into()),
                    MockRemoteTransport {
                        server: srv.clone(),
                        signal: sig.clone(),
                    },
                ));
                let (fs, rekey, _) = open_remote_cowfs_with_host(
                    store,
                    vault.clone(),
                    sig,
                    VolumeId("vol_m3".into()),
                    None,
                    None,
                    &opts,
                    false,
                    make_remote_cfg,
                )
                .await
                .unwrap();
                let mut open_opts = OpenOptions::new();
                open_opts.read(true).write(true).create(true);
                let (_, _leaked_fd) = fs
                    .create(&Cred::root(), &fs.root(), "orphan.bin", 0o600, &open_opts)
                    .await
                    .unwrap();
                fs.write_at(&_leaked_fd, b"crash-orphan-data", WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.unlink(&Cred::root(), &fs.root(), "orphan.bin")
                    .await
                    .unwrap();
                rekey.commit_tx_group().await.unwrap();
                // Simulate crash without calling `release(_leaked_fd)`!
                rekey.close_clean().await.unwrap();
            }

            // 2. Flag `rekey_required = true` while unmounted with persisted crash orphan.
            let epoch_before_reopen = srv.borrow().head.as_ref().unwrap().epoch;
            srv.borrow_mut().trigger_rekey();

            let sig2 = RekeySignal::new();
            let store2 = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_m3".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig2.clone(),
                },
            ));
            let (fs2, rekey2, _) = open_remote_cowfs_with_host(
                store2,
                vault.clone(),
                sig2,
                VolumeId("vol_m3".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            // Rotation MUST have succeeded (epoch 1 -> 2) AND orphan reap committed under epoch 2!
            assert_eq!(srv.borrow().rotate_count, 1);
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 2);
            assert!(!srv.borrow().meta.as_ref().unwrap().rekey_required);
            assert!(
                srv.borrow().head.as_ref().unwrap().epoch > epoch_before_reopen,
                "deferred crash orphan reap must commit after key rotation"
            );

            // 3. Lost HTTP 412 (`EIO` on `Op::Commit` -> `Op::Status` returns HTTP 412 rekey_required)
            //    must auto-rotate (epoch 2 -> 3) and commit cleanly without permanently fencing!
            let rfs2 = RekeyingRemoteFs::new(fs2.clone(), rekey2.clone());
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true).create(true);
            let (_, fh) = rfs2
                .create(&Cred::root(), &rfs2.root(), "after_412.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs2.write_at(&fh, b"recovered-commit", WriteAt::Offset(0))
                .await
                .unwrap();
            srv.borrow_mut().force_lost_412_on_next_commit = true;
            rfs2.sync_all(&fh).await.unwrap();
            assert_eq!(srv.borrow().rotate_count, 2);
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 3);
            assert!(!srv.borrow().meta.as_ref().unwrap().rekey_required);
            rfs2.release(&fh).await.unwrap();
            rekey2.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn b3_pinned_root_verifies_public_unencrypted_head_and_rejects_tampered_or_raced_head() {
        vfs::now_or_never(async {
            let srv = seed_public_unencrypted_server("sr_acme_sys_base");
            let expected = srv.borrow().head.as_ref().unwrap().root;
            let wrong = cowtree::CasDigest([0xee; 48]);
            let vault: Rc<dyn VolumeVaultHost> =
                Rc::new(MockVaultHost(Rc::new(RefCell::new(MockVaultState::default()))));
            let opts = CowfsMountOptions::parse(Some("public_unencrypted,ro")).unwrap();

            // Matching pinned root succeeds read-only.
            let sig1 = RekeySignal::new();
            let store1 = Rc::new(RemoteVolumeStore::new(
                VolumeId("sr_acme_sys_base".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig1.clone(),
                },
            ));
            let (fs_ok, _, enc) = open_remote_cowfs_with_host_pinned_root(
                store1,
                vault.clone(),
                sig1,
                VolumeId("sr_acme_sys_base".into()),
                None,
                None,
                &opts,
                true,
                Some(expected),
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(!enc);
            assert!(fs_ok.is_read_only());
            assert_eq!(fs_ok.current_head().root, expected);
            fs_ok.close_clean().await.unwrap();

            // Mismatched expected root fails closed with EACCES.
            let sig2 = RekeySignal::new();
            let store2 = Rc::new(RemoteVolumeStore::new(
                VolumeId("sr_acme_sys_base".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig2.clone(),
                },
            ));
            assert_eq!(
                open_remote_cowfs_with_host_pinned_root(
                    store2,
                    vault.clone(),
                    sig2,
                    VolumeId("sr_acme_sys_base".into()),
                    None,
                    None,
                    &opts,
                    true,
                    Some(wrong),
                    make_remote_cfg,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // Live head mutated to another valid root between `ReadHead` and `PinRo` fails closed
            // with EACCES!
            let (alt_head, alt_nodes) = CowFs::<
                RemoteVolumeStore<MockRemoteTransport>,
                RemoteVolumeStore<MockRemoteTransport>,
            >::build_initial_volume_nodes_with_crypto(
                VolumeId("sr_acme_sys_base".into()),
                0,
                0,
                0o755,
                abi::fs::Timespec { sec: 2, nsec: 0 },
                Some("tampered-head"),
                Some(&VolumeCryptoContext::public_unencrypted()),
            )
            .unwrap();
            assert_ne!(alt_head.root, expected);
            {
                let mut s = srv.borrow_mut();
                for (d, b) in alt_nodes {
                    s.nodes.insert(d, b);
                }
                s.mutate_root_on_pin_ro = Some(alt_head.root);
            }
            let sig3 = RekeySignal::new();
            let store3 = Rc::new(RemoteVolumeStore::new(
                VolumeId("sr_acme_sys_base".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig3.clone(),
                },
            ));
            assert_eq!(
                open_remote_cowfs_with_host_pinned_root(
                    store3,
                    vault,
                    sig3,
                    VolumeId("sr_acme_sys_base".into()),
                    None,
                    None,
                    &opts,
                    true,
                    Some(expected),
                    make_remote_cfg,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
        })
        .unwrap();
    }

    #[test]
    fn forked_child_with_ancestor_wrap_initializes_fresh_write_epoch_without_stranding_history() {
        vfs::now_or_never(async {
            let alice = make_test_identity("u_alice", 0xa1);
            let parent_lineage = LineageId([0x11; 16]);
            let child_lineage = LineageId([0x22; 16]);
            let parent_dek = VolumeDek::from_bytes([0x33; 32]);
            let mut pkr = LineageKeyring::new();
            pkr.insert(parent_lineage, 1, parent_dek.clone()).unwrap();
            let p_sealed = pkr.seal_keyring(parent_lineage, 1, &parent_dek).unwrap();
            let p_ctx =
                VolumeCryptoContext::encrypted_rw(parent_lineage, 1, Arc::new(pkr)).unwrap();
            let (mut head, nodes) = CowFs::<
                RemoteVolumeStore<MockRemoteTransport>,
                RemoteVolumeStore<MockRemoteTransport>,
            >::build_initial_volume_nodes_with_crypto(
                VolumeId("vol_fork_child".into()),
                0,
                0,
                0o755,
                abi::fs::Timespec { sec: 50, nsec: 0 },
                None,
                Some(&p_ctx),
            )
            .unwrap();
            // Matches `#898` H5: fresh child `origin_lineage_id`, parent in `ancestor_lineages`,
            // `key_epoch = 1`, `min_write_epoch = 2`, `rekey_required = true`, inherited parent wrap.
            let mut meta = VolumeEncryptionMeta::encrypted(child_lineage, 1).unwrap();
            meta.min_write_epoch = 2;
            meta.rekey_required = true;
            meta.ancestor_lineages = vec![parent_lineage];
            head.encryption = Some(meta.clone());
            let mut srv = MockServerState {
                head: Some(head),
                meta: Some(meta),
                ..Default::default()
            };
            for (d, b) in nodes {
                srv.nodes.insert(d, b);
            }
            srv.wraps
                .push(make_mock_wrap(parent_lineage, 1, &parent_dek, &alice, &alice));
            srv.sealed_keyrings.insert((parent_lineage, 1), p_sealed);
            let srv = Rc::new(RefCell::new(srv));

            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_fork_child".into()),
                MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(None).unwrap();
            let (fs, rekey, enc) = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("vol_fork_child".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(enc);
            assert_eq!(srv.borrow().rotate_count, 1);
            assert_eq!(srv.borrow().meta.as_ref().unwrap().key_epoch, 2);
            assert!(!srv.borrow().meta.as_ref().unwrap().rekey_required);
            let active_ctx = fs.crypto().unwrap();
            assert_eq!(active_ctx.active_write, Some((child_lineage, 2)));
            let kr = active_ctx.keyring.as_ref().unwrap();
            assert!(kr.contains(&parent_lineage, 1));
            assert!(kr.contains(&child_lineage, 2));
            rekey.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn b2_post_rotation_mount_unwraps_new_epoch_wrap_and_opens_js_cowk_v2_keyring() {
        // Exact 197-byte `COWK` v2 output emitted by `web/kernel/vault-host.js::sealLineageKeyringV2`
        // for `(linA=0x11*16, ep=5, 0xc3*32)`, `(linB=0x22*16, ep=1, 0xa1*32)`,
        // `(linB=0x22*16, ep=2, 0xb2*32)` sealed under `(linB, ep=2, 0xb2*32)` with nonce `1..=12`.
        const JS_COWK_V2_HEX: &str = "434f574b020102030405060708090a0b0c000000b05cd1bfcedc6b280d1ca787c261d2423ed1879359150b8affc16d4501ac17dc76cc6f9f5dc8b4df7fed8a30d2dd4de958f3f5109018f1e39a7703cda1a0cf82350c001b02940e947fbe2106cd71981033057ad5e2954172eab446093671fa95cdf223c47820970fb87767b8b1327ad4d0af12d5c5dab698c97615bd75cf6f0c9348e33bfeb2c4a4afe1f2f93b5ba212ec0bac53784e2e7b3dfda5a493258f6866537b6ae0217cfae9546c7d503ff24f2e";
        let js_cowk: Vec<u8> = (0..JS_COWK_V2_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&JS_COWK_V2_HEX[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(js_cowk.len(), 197);

        let lin_a = LineageId([0x11; 16]);
        let lin_b = LineageId([0x22; 16]);
        let dek_anc = VolumeDek::from_bytes([0xc3; 32]);
        let dek_e1 = VolumeDek::from_bytes([0xa1; 32]);
        let dek_e2 = VolumeDek::from_bytes([0xb2; 32]);

        // 1. Direct byte-for-byte interop check against `cowtree::LineageKeyring::open_keyring`.
        let opened = LineageKeyring::open_keyring(&js_cowk, lin_b, 2, &dek_e2)
            .expect("Rust LineageKeyring::open_keyring MUST accept JS sealLineageKeyringV2 bytes");
        assert_eq!(opened.len(), 3);
        assert_eq!(opened.get(&lin_a, 5), Some(&dek_anc));
        assert_eq!(opened.get(&lin_b, 1), Some(&dek_e1));
        assert_eq!(opened.get(&lin_b, 2), Some(&dek_e2));

        // 2. Full post-rotation mount: volume committed under epoch-1 (`dek_e1`), rotated to
        //    epoch-2 (`dek_e2`) via browser `volume_handoffs` wrapped to `alice_new` and signed
        //    by historical `alice_old` (present only in `granters` with `active: false`).
        vfs::now_or_never(async {
            let alice_old = make_test_identity("u_alice", 0xa1);
            let mut alice_new = make_test_identity("u_alice", 0xa2);
            alice_new.key_version = 2;

            let mut kr_e1 = LineageKeyring::new();
            kr_e1.insert(lin_b, 1, dek_e1.clone()).unwrap();
            let ctx_e1 = VolumeCryptoContext::encrypted_rw(lin_b, 1, Arc::new(kr_e1)).unwrap();
            let (mut head, nodes) = CowFs::<
                RemoteVolumeStore<MockRemoteTransport>,
                RemoteVolumeStore<MockRemoteTransport>,
            >::build_initial_volume_nodes_with_crypto(
                VolumeId("vol_home_rotated".into()),
                0,
                0,
                0o755,
                abi::fs::Timespec { sec: 60, nsec: 0 },
                None,
                Some(&ctx_e1),
            )
            .unwrap();
            head.epoch = 1;
            let mut meta = VolumeEncryptionMeta::encrypted(lin_b, 2).unwrap();
            meta.min_write_epoch = 2;
            meta.rekey_required = false;
            meta.ancestor_lineages = vec![lin_a];
            head.encryption = Some(meta.clone());

            let mut srv = MockServerState {
                head: Some(head),
                meta: Some(meta),
                ..Default::default()
            };
            for (d, b) in nodes {
                srv.nodes.insert(d, b);
            }
            // Only the new epoch-2 wrap targeting `alice_new` (signed by `alice_old`) remains.
            srv.wraps
                .push(make_mock_wrap(lin_b, 2, &dek_e2, &alice_new, &alice_old));
            srv.sealed_keyrings.insert((lin_b, 2), js_cowk);
            let srv = Rc::new(RefCell::new(srv));

            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice_new.clone()),
                members: vec![member_from_identity(&alice_new, 1000)],
                granters: vec![VolumeGranterKey {
                    uid: Some(1000),
                    user_id: Some("u_alice".into()),
                    principal_kind: Some("user".into()),
                    ml_dsa_87_pk_b64: alice_old.ml_dsa_87_pk_b64.clone(),
                    dsa_kid_hex: alice_old.granter_kid_hex.clone(),
                    active: Some(false),
                }],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st));
            let sig = RekeySignal::new();
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId("vol_home_rotated".into()),
                MockRemoteTransport {
                    server: srv,
                    signal: sig.clone(),
                },
            ));
            let opts = CowfsMountOptions::parse(None).unwrap();
            let (fs, rekey, enc) = open_remote_cowfs_with_host(
                store,
                vault,
                sig,
                VolumeId("vol_home_rotated".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .expect("post-rotation mount must unwrap epoch-2 wrap & decrypt epoch-1 root via JS COWK v2 keyring");
            assert!(enc);
            let active_ctx = fs.crypto().unwrap();
            assert_eq!(active_ctx.active_write, Some((lin_b, 2)));
            let kr = active_ctx.keyring.as_ref().unwrap();
            assert_eq!(kr.get(&lin_a, 5), Some(&dek_anc));
            assert_eq!(kr.get(&lin_b, 1), Some(&dek_e1));
            assert_eq!(kr.get(&lin_b, 2), Some(&dek_e2));
            rekey.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn rotate_or_refresh_epoch_drops_keyring_across_network_io_and_rejects_after_lock() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum GateOp {
            GetEncryptionMeta,
            GetDekWraps,
            RotateKeyEpoch,
        }
        struct GatedTransport {
            inner: MockRemoteTransport,
            gate_op: Rc<Cell<Option<GateOp>>>,
            gate: Rc<Cell<bool>>,
        }
        struct WaitReply {
            gate: Rc<Cell<bool>>,
            reply: Option<vfs::Result<RemoteHttpReply>>,
        }
        impl Future for WaitReply {
            type Output = vfs::Result<RemoteHttpReply>;
            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.gate.get() {
                    Poll::Ready(self.reply.take().unwrap())
                } else {
                    Poll::Pending
                }
            }
        }
        impl RemoteVolumeTransport for GatedTransport {
            fn monotonic_seconds(&self) -> u64 {
                self.inner.monotonic_seconds()
            }

            fn fetch<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, RemoteHttpReply> {
                let parsed_op = serde_json::from_slice::<RpcRequest>(body)
                    .ok()
                    .map(|r| r.call);
                let should_gate = matches!(
                    (self.gate_op.get(), parsed_op.as_ref()),
                    (Some(GateOp::GetEncryptionMeta), Some(Op::GetEncryptionMeta {}))
                        | (Some(GateOp::GetDekWraps), Some(Op::GetDekWraps { .. }))
                        | (Some(GateOp::RotateKeyEpoch), Some(Op::RotateKeyEpoch { .. }))
                );
                let fut = self.inner.fetch(method, path, headers, body);
                let gate = self.gate.clone();
                Box::pin(async move {
                    let res = fut.await;
                    if should_gate {
                        WaitReply {
                            gate,
                            reply: Some(res),
                        }
                        .await
                    } else {
                        res
                    }
                })
            }
        }

        // Case 1: Suspended during `get_encryption_meta` network `.await`.
        // Case 2: Refresh branch suspended during `get_dek_wraps` network `.await`.
        // Case 3: Rotate branch suspended during `rotate_key_epoch` network `.await`.
        for (vol_name, trigger_rekey, target_op) in [
            ("vol_h1_meta_gate", false, GateOp::GetEncryptionMeta),
            ("vol_h1_refresh_gate", false, GateOp::GetDekWraps),
            ("vol_h1_rotate_gate", true, GateOp::RotateKeyEpoch),
        ] {
            clear_volume_key_material();
            let alice = make_test_identity("u_alice_h1", 0x91);
            let srv = Rc::new(RefCell::new(MockServerState::default()));
            let vault_st = Rc::new(RefCell::new(MockVaultState {
                identity: Some(alice.clone()),
                members: vec![member_from_identity(&alice, 1000)],
                granters: vec![VolumeGranterKey {
                    uid: Some(1000),
                    user_id: Some("u_alice_h1".into()),
                    principal_kind: Some("user".into()),
                    ml_dsa_87_pk_b64: alice.ml_dsa_87_pk_b64.clone(),
                    dsa_kid_hex: alice.granter_kid_hex.clone(),
                    active: Some(true),
                }],
                ..Default::default()
            }));
            let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
            let sig = RekeySignal::new();
            let gate_op = Rc::new(Cell::new(None::<GateOp>));
            let gate = Rc::new(Cell::new(true));
            let transport = GatedTransport {
                inner: MockRemoteTransport {
                    server: srv.clone(),
                    signal: sig.clone(),
                },
                gate_op: gate_op.clone(),
                gate: gate.clone(),
            };
            let store = Rc::new(RemoteVolumeStore::new(
                VolumeId(vol_name.into()),
                transport,
            ));
            vfs::now_or_never(format_remote_cowfs_with_host(
                &store,
                &*vault,
                VolumeId(vol_name.into()),
                &CowfsMkfsReq::default(),
            ))
            .unwrap()
            .unwrap();
            let opts = CowfsMountOptions::parse(None).unwrap();
            let (fs, rekey, enc) = vfs::now_or_never(open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId(vol_name.into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            ))
            .unwrap()
            .unwrap();
            assert!(enc);

            let (lin, _) = fs.crypto().unwrap().active_write.unwrap();
            if trigger_rekey {
                let mut s = srv.borrow_mut();
                let meta = s.meta.as_mut().unwrap();
                meta.rekey_required = true;
                meta.min_write_epoch = 2;
            } else {
                let dek2 = VolumeDek::from_bytes([0x66; 32]);
                let wrap2 = vfs::now_or_never(vault.wrap_dek(
                    &dek2,
                    &lin.to_hex(),
                    2,
                    &alice.ml_kem_1024_pk_b64,
                ))
                .unwrap()
                .unwrap();
                let mut s = srv.borrow_mut();
                let meta = s.meta.as_mut().unwrap();
                meta.key_epoch = 2;
                meta.min_write_epoch = 2;
                meta.rekey_required = false;
                s.wraps.push(wrap2);
            }

            let weak_keyring = Arc::downgrade(&fs.crypto().unwrap().keyring.unwrap());
            gate_op.set(Some(target_op));
            gate.set(false);

            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut fut = Box::pin(rekey.rotate_or_refresh_epoch());
            assert!(
                matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
                "{vol_name}: expected suspension at gated RPC"
            );

            // Lock vault mid-network-I/O: `Arc<LineageKeyring>` MUST drop to strong_count == 0
            // immediately (zero cloned/retained keyrings inside the suspended future!).
            clear_volume_key_material();
            assert_eq!(
                weak_keyring.strong_count(),
                0,
                "{vol_name}: LineageKeyring Arc remained live across network .await"
            );
            assert!(fs.crypto_is_locked());

            gate.set(true);
            assert_eq!(
                fut.as_mut().poll(&mut cx),
                Poll::Ready(Err(Errno::EACCES)),
                "{vol_name}: locked epoch refresh/rotate must fail closed with EACCES"
            );
            assert!(fs.crypto_is_locked());
            assert!(VOLUME_CRYPTO_CACHE.with(|c| !c.borrow().contains_key(vol_name)));
            vfs::now_or_never(fs.close_clean()).unwrap().unwrap();
        }
    }

    #[test]
    fn h1_uncertain_commit_reconciles_via_op_status_after_vault_lock_and_unlock() {
        // Wave E Round-4 H1: When an encrypted commit is applied on the server, the vault locks
        // mid-flight (bumping `VOLUME_KEY_EPOCH` and locking `fs`), and the HTTP reply fails with
        // `EIO`, `CowFs` preserves `pending_commit_op_id`. After the SAME user unlocks (at a NEW
        // `VOLUME_KEY_EPOCH`!), read-only `Op::Status` receipt reconciliation MUST succeed even
        // though the mount's original pre-lock write-fence epoch is stale — while locked mounts,
        // mismatched user identities, and brand-new un-dispatched writes stay fenced with EACCES!
        struct UncertainCommitTransport {
            inner: MockRemoteTransport,
            vault_state: Rc<RefCell<MockVaultState>>,
            drop_next_commit_and_lock: Rc<Cell<bool>>,
            receipts: Rc<RefCell<HashMap<[u8; 16], Receipt>>>,
            status_queries: Rc<RefCell<Vec<[u8; 16]>>>,
        }

        impl RemoteVolumeTransport for UncertainCommitTransport {
            fn monotonic_seconds(&self) -> u64 {
                self.inner.monotonic_seconds()
            }

            fn fetch<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, RemoteHttpReply> {
                let parsed = serde_json::from_slice::<RpcRequest>(body)
                    .ok()
                    .map(|r| r.call);
                if let Some(Op::Status { op_id, .. }) = parsed {
                    self.status_queries.borrow_mut().push(op_id);
                    if let Some(rec) = self.receipts.borrow().get(&op_id).cloned() {
                        let reply = MockRemoteTransport::json_ok(&RpcResponse::Status(
                            abi::remote_volume::Status::Committed(rec),
                        ));
                        return Box::pin(async move { Ok(reply) });
                    }
                }
                let drop_and_lock = matches!(parsed, Some(Op::Commit { .. }))
                    && self.drop_next_commit_and_lock.replace(false);
                let fut = self.inner.fetch(method, path, headers, body);
                let receipts = Rc::clone(&self.receipts);
                let vault_state = Rc::clone(&self.vault_state);
                Box::pin(async move {
                    let res = fut.await;
                    if drop_and_lock {
                        if let Ok(ref ok_reply) = res
                            && let Ok(RpcResponse::Receipt(rec)) =
                                serde_json::from_slice::<RpcResponse>(&ok_reply.body)
                        {
                            receipts.borrow_mut().insert(rec.op_id, rec);
                        }
                        // Lock vault mid-flight (bumping VOLUME_KEY_EPOCH & clearing identity).
                        vault_state.borrow_mut().identity = None;
                        clear_volume_key_material();
                        return Err(Errno::EIO);
                    }
                    res
                })
            }
        }

        clear_volume_key_material();
        let alice = make_test_identity("u_alice_h1_rec", 0xa1);
        let bob = make_test_identity("u_bob_h1_rec", 0xb2);
        let srv = Rc::new(RefCell::new(MockServerState::default()));
        let vault_st = Rc::new(RefCell::new(MockVaultState {
            identity: Some(alice.clone()),
            members: vec![member_from_identity(&alice, 1000)],
            granters: vec![VolumeGranterKey {
                uid: Some(1000),
                user_id: Some("u_alice_h1_rec".into()),
                principal_kind: Some("user".into()),
                ml_dsa_87_pk_b64: alice.ml_dsa_87_pk_b64.clone(),
                dsa_kid_hex: alice.granter_kid_hex.clone(),
                active: Some(true),
            }],
            ..Default::default()
        }));
        let vault: Rc<dyn VolumeVaultHost> = Rc::new(MockVaultHost(vault_st.clone()));
        let sig = RekeySignal::new();
        let drop_next_commit_and_lock = Rc::new(Cell::new(false));
        let status_queries = Rc::new(RefCell::new(Vec::new()));
        let transport = UncertainCommitTransport {
            inner: MockRemoteTransport {
                server: srv.clone(),
                signal: sig.clone(),
            },
            vault_state: vault_st.clone(),
            drop_next_commit_and_lock: Rc::clone(&drop_next_commit_and_lock),
            receipts: Rc::new(RefCell::new(HashMap::new())),
            status_queries: Rc::clone(&status_queries),
        };
        let store = Rc::new(RemoteVolumeStore::new(
            VolumeId("vol_h1_lock_reconcile".into()),
            transport,
        ));

        vfs::now_or_never(async {
            format_remote_cowfs_with_host(
                &store,
                &*vault,
                VolumeId("vol_h1_lock_reconcile".into()),
                &CowfsMkfsReq::default(),
            )
            .await
            .unwrap();
            let opts = CowfsMountOptions::parse(None).unwrap();
            let epoch_at_open = current_volume_key_epoch();
            let (fs, rekey, enc) = open_remote_cowfs_with_host(
                store.clone(),
                vault.clone(),
                sig.clone(),
                VolumeId("vol_h1_lock_reconcile".into()),
                None,
                None,
                &opts,
                false,
                make_remote_cfg,
            )
            .await
            .unwrap();
            assert!(enc);
            let saved_ctx = fs.crypto().unwrap();

            let rfs = RekeyingRemoteFs::new(fs.clone(), rekey.clone());
            let mut open_opts = OpenOptions::new();
            open_opts.read(true).write(true).create(true);
            let (_, fh) = rfs
                .create(
                    &Cred::root(),
                    &rfs.root(),
                    "uncertain.txt",
                    0o600,
                    &open_opts,
                )
                .await
                .unwrap();
            rfs.write_at(&fh, b"committed-before-lock", WriteAt::Offset(0))
                .await
                .unwrap();

            // Server commits the RPC, vault locks mid-flight (advancing VOLUME_KEY_EPOCH), and
            // the HTTP reply is lost with `EIO`.
            drop_next_commit_and_lock.set(true);
            let err = fs.commit_tx_group().await.unwrap_err();
            assert_eq!(err, Errno::EIO);
            assert!(fs.crypto_is_locked());
            assert_ne!(current_volume_key_epoch(), epoch_at_open);
            let pending_op = fs
                .pending_commit_op_id()
                .expect("pending_commit_op_id must be preserved across lock");
            assert!(
                status_queries.borrow().is_empty(),
                "must NOT query Op::Status while vault is locked"
            );

            // Unlock under a DIFFERENT user (Bob): reconcile MUST stay fenced!
            vault_st.borrow_mut().identity = Some(bob.clone());
            assert_eq!(rekey.unlock_same_identity().await, Err(Errno::EACCES));
            fs.set_crypto(saved_ctx.clone());
            assert_eq!(rekey.refresh_authorized_key_epoch(), Err(Errno::EACCES));
            assert_eq!(fs.commit_tx_group().await, Err(Errno::EIO));
            assert!(
                status_queries.borrow().is_empty(),
                "must NOT query Op::Status under a different user's identity"
            );

            // Unlock under the SAME user (Alice) at the NEW `VOLUME_KEY_EPOCH` — WITHOUT even
            // refreshing `authorized_key_epoch` yet! Read-only `Op::Status` MUST resolve the
            // preserved `pending_commit_op_id` cleanly!
            vault_st.borrow_mut().identity = Some(alice.clone());
            let commit_count_before = srv.borrow().commit_rpc_count;
            let reconciled = rekey
                .commit_tx_group()
                .await
                .expect("uncertain commit must reconcile via Op::Status after same-identity unlock");
            assert_eq!(reconciled.epoch, srv.borrow().head.as_ref().unwrap().epoch);
            assert_eq!(fs.pending_commit_op_id(), None);
            assert_eq!(
                *status_queries.borrow(),
                vec![pending_op],
                "exact preserved op_id must be queried via Op::Status"
            );
            assert_eq!(
                srv.borrow().commit_rpc_count,
                commit_count_before,
                "receipt reconciliation must NOT emit a duplicate Op::Commit"
            );

            // Brand-new write BEFORE refreshing authorized_key_epoch is STILL rejected with EACCES!
            let (_, fh2) = rfs
                .create(&Cred::root(), &rfs.root(), "after.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh2, b"post-unlock", WriteAt::Offset(0))
                .await
                .unwrap();
            assert_eq!(fs.commit_tx_group().await, Err(Errno::EACCES));

            // After explicit same-identity fence refresh (or `unlock_same_identity`), new writes succeed!
            rekey.refresh_authorized_key_epoch().unwrap();
            let (_, fh3) = rfs
                .create(&Cred::root(), &rfs.root(), "after_ok.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh3, b"post-refresh", WriteAt::Offset(0))
                .await
                .unwrap();
            let next_head = rekey.commit_tx_group().await.unwrap();
            assert_eq!(next_head.epoch, reconciled.epoch + 1);

            // Full lock + `unlock_same_identity_volume_mounts()` (live browser vault-unlock hook):
            // create another uncertain commit, lock vault, verify cross-user unlock returns 0 and
            // keeps mount locked without querying Op::Status, then verify same-user unlock returns
            // 1, restores keyring, AND reconciles the preserved `pending_commit_op_id` immediately!
            let (_, fh4) = rfs
                .create(&Cred::root(), &rfs.root(), "live_unlock.txt", 0o600, &open_opts)
                .await
                .unwrap();
            rfs.write_at(&fh4, b"reconcile-on-live-unlock", WriteAt::Offset(0))
                .await
                .unwrap();
            status_queries.borrow_mut().clear();
            drop_next_commit_and_lock.set(true);
            let err2 = fs.commit_tx_group().await.unwrap_err();
            assert_eq!(err2, Errno::EIO);
            let pending_op2 = fs
                .pending_commit_op_id()
                .expect("pending_commit_op_id must be preserved for live unlock test");
            let commit_count_before_live = srv.borrow().commit_rpc_count;

            assert!(fs.crypto_is_locked());
            assert_eq!(unlock_same_identity_volume_mounts().await, 0);
            assert!(fs.crypto_is_locked());

            // Different user (Bob) unlock MUST refuse and leave mount locked without Op::Status.
            vault_st.borrow_mut().identity = Some(bob.clone());
            assert_eq!(unlock_same_identity_volume_mounts().await, 0);
            assert!(fs.crypto_is_locked());
            assert_eq!(fs.pending_commit_op_id(), Some(pending_op2));
            assert!(status_queries.borrow().is_empty());

            // Same user (Alice) unlock restores keyring AND reconciles `pending_op2` via Op::Status!
            vault_st.borrow_mut().identity = Some(alice.clone());
            assert_eq!(unlock_same_identity_volume_mounts().await, 1);
            assert!(!fs.crypto_is_locked());
            assert_eq!(fs.pending_commit_op_id(), None);
            assert_eq!(*status_queries.borrow(), vec![pending_op2]);
            assert_eq!(srv.borrow().commit_rpc_count, commit_count_before_live);
            let mut buf = [0u8; 32];
            let n = rfs.read_at(&fh, &mut buf, 0).await.unwrap();
            assert_eq!(&buf[..n], b"committed-before-lock");
            rekey.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn r5_h10_stage1_cloud_esp_ro_companion_scope_derivation_and_attenuation() {
        use os_net_policy::RemoteScopeExt;
        let esp_vol = "vol-esp-acme";
        let req = remote_volume_request_scope(esp_vol, true).expect("valid RO ESP request scope");
        assert!(req.volumes);
        assert!(req.volumes_ro);
        assert_eq!(req.volume_ids, vec![esp_vol.to_string()]);
        assert!(!req.registry_pull);
        assert!(!req.registry_push);
        assert!(req.registry_repos.is_empty());
        assert!(req.org_id.is_none());
        assert!(req.namespace_id.is_none());
        assert!(req.sysroot_id.is_none());

        // Claim-pinned digest-only OCI boot parent scopes (org-scoped and namespace-pinned,
        // authorized via `ro_volume_ids` or `volumes_ro`).
        for (ns_id, volumes_ro, ro_volume_ids) in [
            (None, false, vec![esp_vol.to_string()]),
            (Some("ns_prod".to_string()), false, vec![esp_vol.to_string()]),
            (Some("ns_prod".to_string()), true, Vec::new()),
        ] {
            let parent = abi::auth_v2::RemoteScope {
                org_id: Some("org:acme".into()),
                namespace_id: ns_id.clone(),
                sysroot_id: Some("sr_oci_digest_1".into()),
                registry_pull: true,
                registry_push: false,
                registry_repos: vec!["acme/app".into()],
                volumes: true,
                volumes_ro,
                volume_ids: vec![esp_vol.to_string()],
                ro_volume_ids: ro_volume_ids.clone(),
                policy_epoch: Some(7),
                ..Default::default()
            };
            crate::cloud_session::check_cloud_esp_ro_scope(&parent, esp_vol)
                .expect("parent digest-only OCI boot scope authorizes RO companion ESP");

            let derived = parent.attenuate(&req);
            assert!(derived.volumes);
            assert!(derived.volumes_ro);
            assert_eq!(derived.volume_ids, vec![esp_vol.to_string()]);
            assert_eq!(derived.ro_volume_ids, ro_volume_ids);
            assert_eq!(derived.org_id.as_deref(), Some("org:acme"));
            assert_eq!(derived.namespace_id, ns_id);
            assert_eq!(derived.sysroot_id.as_deref(), Some("sr_oci_digest_1"));
            assert!(!derived.registry_pull);
            assert!(!derived.registry_push);
            assert!(derived.registry_repos.is_empty());
            assert_eq!(derived.policy_epoch, Some(7));
            assert!(derived.allows_volume(esp_vol, false));
            assert!(!derived.allows_volume(esp_vol, true));
            assert!(derived.is_volume_read_only(esp_vol));
            assert!(remote_volume_grant_matches(&derived, esp_vol, true));
            assert!(!remote_volume_grant_matches(&derived, esp_vol, false));
            assert!(!remote_volume_grant_matches(&derived, "vol-other", true));
            crate::cloud_session::check_cloud_esp_ro_scope(&derived, esp_vol)
                .expect("derived companion credential passes strict RO Cloud ESP check");
        }

        // Negative: parent lacking RO enforcement on the ESP fails Stage 1 precheck.
        let rw_parent = abi::auth_v2::RemoteScope {
            org_id: Some("org:acme".into()),
            sysroot_id: Some("sr_oci_digest_1".into()),
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            volumes: true,
            volumes_ro: false,
            volume_ids: vec![esp_vol.to_string()],
            ro_volume_ids: Vec::new(),
            ..Default::default()
        };
        assert_eq!(
            crate::cloud_session::check_cloud_esp_ro_scope(&rw_parent, esp_vol)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Negative: invalid ESP volume ID fails closed with EINVAL.
        assert_eq!(remote_volume_request_scope("../bad", true), Err(Errno::EINVAL));
    }
}
