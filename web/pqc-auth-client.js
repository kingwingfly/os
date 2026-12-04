// Lazy-loaded CNSA 2.0 / pure-PQC Cloud authentication, zero-knowledge vault custody,
// split-share reload wrapping (Decision 3), and RFC 9964 Service Account key generation.
//
// Security invariants:
// - NEVER statically imports `/pqc-auth.js` or `/pqc_auth_bg.wasm`; loads on first auth/vault/SA call.
// - NEVER sends raw user passwords to `/api/cloud-auth/login`, `/register`, `/enroll-vault`,
//   `/password`, or `/recover/*` (only `bootstrap-root` sends the one-time `bootstrap_secret`).
// - Unwrapped 96-byte `UserSecretBundle` (64B ML-KEM-1024 seed || 32B ML-DSA-87 seed) is
//   transferred directly into the dedicated client-kernel Worker (`vault_set_bundle`) and
//   immediately zeroized/detached from the main GUI thread.
// - Default reload custody splits trust between a non-extractable WebCrypto HKDF key in
//   IndexedDB (`os-pqc-vault-v3`) and a per-session 32B `unlock_share` held by the Worker.
// - Strict volatile-only mode clears the server `unlock_share` and wipes IDB so seeds live
//   strictly in volatile kernel Worker memory.

export const ROOT_USER_ID = 'u-root-0000000000000000000000000000';
export const VAULT_IDB_NAME = 'os-pqc-vault-v3';
export const VAULT_IDB_STORE = 'vault';
export const STRICT_VOLATILE_STORAGE_KEY = 'os-pqc-vault-strict-volatile';
export const RELOAD_WRAP_DOMAIN = 'os.reload-wrap.v3';
export const DEFAULT_IDLE_LOCK_MS = 30 * 60 * 1000;

const HEX96 = /^[a-f0-9]{96}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const utf8 = new TextEncoder();

const PQC_AUTH_JS_V = typeof __OS_PQC_AUTH_JS_V__ === 'string' && __OS_PQC_AUTH_JS_V__
  ? `?v=${__OS_PQC_AUTH_JS_V__}` : '';
const PQC_AUTH_WASM_V = typeof __OS_PQC_AUTH_WASM_V__ === 'string' && __OS_PQC_AUTH_WASM_V__
  ? `?v=${__OS_PQC_AUTH_WASM_V__}` : '';
const PQC_AUTH_JS_SHA384 = typeof __OS_PQC_AUTH_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_AUTH_JS_SHA384__)
  ? __OS_PQC_AUTH_JS_SHA384__ : null;
const PQC_AUTH_WASM_SHA384 = typeof __OS_PQC_AUTH_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_AUTH_WASM_SHA384__)
  ? __OS_PQC_AUTH_WASM_SHA384__ : null;

let pqcAuthPromise = null;
let fallbackStrictVolatile = false;
let idleLockTimer = null;
let idleLockMsActive = DEFAULT_IDLE_LOCK_MS;
let idleLockContext = null;
let activityListenersInstalled = false;

function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node) && typeof window === 'undefined';
}

function getCrypto(override) {
  const api = override ?? globalThis.crypto;
  if (!api?.getRandomValues) throw new Error('WebCrypto CSPRNG is unavailable.');
  return api;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function sha384Hex(bytes, cryptoApi) {
  const api = getCrypto(cryptoApi);
  const digest = await api.subtle.digest('SHA-384', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function encodeBase64Url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64url');
  }
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    bin += String.fromCharCode(...u8.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64Url(str) {
  if (typeof str !== 'string' || !B64URL_RE.test(str) || (str.length % 4) === 1) {
    throw new Error('Invalid canonical unpadded base64url string.');
  }
  if (typeof Buffer !== 'undefined') {
    const out = new Uint8Array(Buffer.from(str, 'base64url'));
    if (encodeBase64Url(out) !== str) {
      throw new Error('Non-canonical base64url encoding.');
    }
    return out;
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (encodeBase64Url(out) !== str) {
    throw new Error('Non-canonical base64url encoding.');
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function u32Be(n) {
  const b = new Uint8Array(4);
  const v = new DataView(b.buffer);
  v.setUint32(0, n >>> 0, false);
  return b;
}

/**
 * Canonical length-prefixed framing matching `pqc_common::encode_fields` byte-for-byte:
 * `u32be(fields.length) || (u32be(field.length) || field)*`.
 */
export function encodeFields(fields) {
  const chunks = fields.map(f => (f instanceof Uint8Array ? f : utf8.encode(String(f))));
  let total = 4;
  for (const c of chunks) total += 4 + c.byteLength;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, chunks.length >>> 0, false);
  let off = 4;
  for (const c of chunks) {
    view.setUint32(off, c.byteLength >>> 0, false);
    off += 4;
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function generateUserId(cryptoApi) {
  const api = getCrypto(cryptoApi);
  const rand = new Uint8Array(16);
  api.getRandomValues(rand);
  return `u-${bytesToHex(rand)}`;
}

function resolveOrigin(origin) {
  if (typeof origin === 'string' && origin.trim()) {
    return origin.trim().replace(/\/+$/, '');
  }
  if (typeof globalThis.location?.origin === 'string' && globalThis.location.origin !== 'null') {
    return globalThis.location.origin;
  }
  throw new Error('Explicit origin is required for PQC authentication outside a browser window.');
}

function releaseAssetPrefix() {
  const m = globalThis.location?.pathname?.match(/^(\/boot\/releases\/[a-f0-9]{96}\/assets)(?:\/|$)/);
  return m ? m[1] : '';
}

function buildApiUrl(path, origin) {
  if (/^https?:\/\//.test(path)) return path;
  if (typeof globalThis.location?.origin === 'string' && globalThis.location.origin === origin) {
    return path;
  }
  return `${origin}${path.startsWith('/') ? path : '/' + path}`;
}

async function fetchJson(path, {
  method = 'GET',
  body = undefined,
  origin,
  fetchFn = globalThis.fetch,
  headers = undefined,
} = {}) {
  if (typeof fetchFn !== 'function') throw new Error('fetch is unavailable.');
  const resolvedOrigin = resolveOrigin(origin);
  const url = buildApiUrl(path, resolvedOrigin);
  const reqHeaders = new Headers(headers ?? {});
  if (body !== undefined && !reqHeaders.has('Content-Type')) {
    reqHeaders.set('Content-Type', 'application/json');
  }
  if (!reqHeaders.has('Origin') && isNodeRuntime()) {
    reqHeaders.set('Origin', resolvedOrigin);
  }
  const init = {
    method,
    headers: reqHeaders,
    cache: 'no-store',
  };
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetchFn(url, init);
  const parsed = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(parsed?.error || `Request ${method} ${path} failed (HTTP ${res.status})`);
    err.status = res.status;
    err.body = parsed;
    err.response = res;
    throw err;
  }
  return { res, body: parsed };
}

/**
 * Lazily load and instantiate `dist/pqc-auth.js` + `dist/pqc_auth_bg.wasm`.
 * Never statically bundled into `bridge.js`, `release.js`, or `client_kernel_bg.wasm`.
 */
export async function loadPqcAuth(options = {}) {
  if (options.wasmModule) return options.wasmModule;
  if (!pqcAuthPromise) {
    pqcAuthPromise = (async () => {
      if (isNodeRuntime()) {
        const nodeMod = (name) => `node:${name}`;
        const [{ readFile }, pathMod, urlMod] = await Promise.all([
          import(nodeMod('fs/promises')),
          import(nodeMod('path')),
          import(nodeMod('url')),
        ]);
        const here = pathMod.dirname(urlMod.fileURLToPath(import.meta.url));
        const distDir = options.distDir
          ? pathMod.resolve(options.distDir)
          : pathMod.resolve(here, '..', 'dist');
        const jsPath = pathMod.join(distDir, 'pqc-auth.js');
        const wasmPath = pathMod.join(distDir, 'pqc_auth_bg.wasm');
        const [wasmBytes, mod] = await Promise.all([
          readFile(wasmPath),
          import(urlMod.pathToFileURL(jsPath).href),
        ]);
        await mod.default({ module_or_path: wasmBytes });
        return mod;
      }

      const fetchFn = options.fetchFn ?? globalThis.fetch;
      if (typeof fetchFn !== 'function') {
        throw new Error('fetch is unavailable for loading pqc-auth WASM.');
      }
      const prefix = typeof options.assetPrefix === 'string' ? options.assetPrefix : releaseAssetPrefix();
      const jsUrl = options.jsUrl ?? `${prefix}/pqc-auth.js${prefix ? '' : PQC_AUTH_JS_V}`;
      const wasmUrl = options.wasmUrl ?? `${prefix}/pqc_auth_bg.wasm${prefix ? '' : PQC_AUTH_WASM_V}`;
      const [jsRes, wasmRes] = await Promise.all([
        fetchFn(jsUrl, { credentials: 'same-origin' }),
        fetchFn(wasmUrl, { credentials: 'same-origin' }),
      ]);
      if (!jsRes.ok) throw new Error(`Failed to fetch pqc-auth.js (HTTP ${jsRes.status})`);
      if (!wasmRes.ok) throw new Error(`Failed to fetch pqc_auth_bg.wasm (HTTP ${wasmRes.status})`);
      const [jsBytes, wasmBytes] = await Promise.all([
        jsRes.arrayBuffer().then(b => new Uint8Array(b)),
        wasmRes.arrayBuffer().then(b => new Uint8Array(b)),
      ]);
      const expectedJsPin = options.jsSha384 ?? PQC_AUTH_JS_SHA384;
      const expectedWasmPin = options.wasmSha384 ?? PQC_AUTH_WASM_SHA384;
      if (expectedJsPin) {
        const actual = await sha384Hex(jsBytes, options.cryptoApi);
        if (actual !== expectedJsPin) {
          throw new Error('pqc-auth.js SHA-384 integrity pin mismatch.');
        }
      }
      if (expectedWasmPin) {
        const actual = await sha384Hex(wasmBytes, options.cryptoApi);
        if (actual !== expectedWasmPin) {
          throw new Error('pqc_auth_bg.wasm SHA-384 integrity pin mismatch.');
        }
      }
      let mod;
      if (typeof URL?.createObjectURL === 'function' && typeof Blob === 'function') {
        const blobUrl = URL.createObjectURL(new Blob([jsBytes], { type: 'text/javascript' }));
        try {
          mod = await import(/* @vite-ignore */ blobUrl);
        } finally {
          URL.revokeObjectURL(blobUrl);
        }
      } else {
        mod = await import(/* @vite-ignore */ jsUrl);
      }
      await mod.default({ module_or_path: wasmBytes });
      return mod;
    })().catch(err => {
      pqcAuthPromise = null;
      throw err;
    });
  }
  return pqcAuthPromise;
}

export function resetPqcAuthLoaderForTests() {
  pqcAuthPromise = null;
}

// ---------------------------------------------------------------------------
// Decision 3: Strict Volatile Preference & Split-Share IDB Reload Custody
// ---------------------------------------------------------------------------

function resolveStorage(storage) {
  if (storage) return storage;
  try {
    if (typeof globalThis.localStorage !== 'undefined') return globalThis.localStorage;
  } catch { /* ignore restricted storage */ }
  return null;
}

export function isStrictVolatileMode(storage = undefined) {
  const store = resolveStorage(storage);
  if (store) {
    try {
      return store.getItem(STRICT_VOLATILE_STORAGE_KEY) === 'true';
    } catch { /* fall through */ }
  }
  return fallbackStrictVolatile;
}

function persistStrictVolatileFlag(enabled, storage = undefined) {
  const flag = Boolean(enabled);
  fallbackStrictVolatile = flag;
  const store = resolveStorage(storage);
  if (store) {
    try {
      store.setItem(STRICT_VOLATILE_STORAGE_KEY, flag ? 'true' : 'false');
    } catch { /* ignore storage restrictions */ }
  }
  return flag;
}

function resolveIdbFactory(idbFactory) {
  return idbFactory ?? globalThis.indexedDB ?? null;
}

function openVaultIdb(idbFactory) {
  const factory = resolveIdbFactory(idbFactory);
  if (!factory) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const req = factory.open(VAULT_IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(VAULT_IDB_STORE)) {
        db.createObjectStore(VAULT_IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open os-pqc-vault-v3 IndexedDB.'));
  });
}

async function idbGet(key, idbFactory) {
  const db = await openVaultIdb(idbFactory);
  if (!db) return null;
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(VAULT_IDB_STORE, 'readonly');
      const req = tx.objectStore(VAULT_IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error ?? new Error(`IDB get(${key}) failed`));
    });
  } finally {
    db.close?.();
  }
}

async function idbPutEntries(entries, idbFactory) {
  const db = await openVaultIdb(idbFactory);
  if (!db) return false;
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(VAULT_IDB_STORE, 'readwrite');
      const store = tx.objectStore(VAULT_IDB_STORE);
      for (const [k, v] of entries) store.put(v, k);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IDB vault write failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IDB vault write aborted'));
    });
    return true;
  } finally {
    db.close?.();
  }
}

export async function wipeVaultIdb(idbFactory = undefined) {
  const db = await openVaultIdb(idbFactory).catch(() => null);
  if (!db) return;
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(VAULT_IDB_STORE, 'readwrite');
      tx.objectStore(VAULT_IDB_STORE).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IDB vault clear failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IDB vault clear aborted'));
    });
  } finally {
    db.close?.();
  }
}

async function createNonExtractableLocalShare(cryptoApi) {
  const api = getCrypto(cryptoApi);
  const raw = new Uint8Array(32);
  api.getRandomValues(raw);
  try {
    return await api.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  } finally {
    raw.fill(0);
  }
}

async function deriveReloadWrappingKey(localShareKey, unlockShareBytes, userId, sessionId, cryptoApi) {
  const api = getCrypto(cryptoApi);
  const info = encodeFields([RELOAD_WRAP_DOMAIN, userId, sessionId]);
  return api.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-384',
      salt: unlockShareBytes,
      info,
    },
    localShareKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function reloadWrapAad(userId, sessionId, keyVersion) {
  return encodeFields([RELOAD_WRAP_DOMAIN, userId, sessionId, u32Be(keyVersion)]);
}

async function persistSplitShareReloadWrap(bundleBytes, meta, {
  origin,
  fetchFn = globalThis.fetch,
  idbFactory = undefined,
  cryptoApi = undefined,
  storage = undefined,
  createShare = false,
  headers = undefined,
} = {}) {
  if (isStrictVolatileMode(storage)) {
    await wipeVaultIdb(idbFactory);
    return { persisted: false, reason: 'strict_volatile' };
  }
  if (!resolveIdbFactory(idbFactory)) {
    return { persisted: false, reason: 'idb_unavailable' };
  }
  const api = getCrypto(cryptoApi);
  const { body: shareResp } = await fetchJson('/api/cloud-auth/unlock-share', {
    method: 'POST',
    body: createShare ? { create: true } : {},
    origin,
    fetchFn,
    headers,
  });
  if (!shareResp?.unlock_share_b64 || !shareResp?.session_id) {
    throw new Error('Server unlock-share response omitted unlock_share_b64 or session_id.');
  }
  const userId = shareResp.user_id ?? meta.userId;
  const sessionId = String(shareResp.session_id);
  const keyVersion = Number(shareResp.key_version ?? meta.keyVersion ?? 1);
  const unlockShare = decodeBase64Url(shareResp.unlock_share_b64);
  if (unlockShare.byteLength !== 32) {
    unlockShare.fill(0);
    throw new Error('Server unlock_share must be exactly 32 bytes.');
  }
  try {
    const localShareKey = await createNonExtractableLocalShare(api);
    const wrapKey = await deriveReloadWrappingKey(localShareKey, unlockShare, userId, sessionId, api);
    const iv = new Uint8Array(12);
    api.getRandomValues(iv);
    const aad = reloadWrapAad(userId, sessionId, keyVersion);
    const ctBuf = await api.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      wrapKey,
      bundleBytes,
    );
    const record = {
      v: 3,
      user_id: userId,
      session_id: sessionId,
      key_version: keyVersion,
      ml_kem_1024_pk_b64: shareResp.ml_kem_1024_pk_b64 ?? meta.mlKem1024PkB64,
      ml_dsa_87_pk_b64: shareResp.ml_dsa_87_pk_b64 ?? meta.mlDsa87PkB64,
      iv_b64: encodeBase64Url(iv),
      ct_b64: encodeBase64Url(new Uint8Array(ctBuf)),
      stored_at: Date.now(),
    };
    await idbPutEntries([
      ['local_share', localShareKey],
      ['wrapped_bundle', record],
    ], idbFactory);
    return { persisted: true, session_id: sessionId };
  } finally {
    unlockShare.fill(0);
  }
}

function stopIdleAutoLockTimer() {
  if (idleLockTimer != null) {
    clearTimeout(idleLockTimer);
    idleLockTimer = null;
  }
}

export function touchVaultActivity() {
  if (!idleLockContext || !idleLockMsActive || idleLockMsActive <= 0) return;
  stopIdleAutoLockTimer();
  const ctx = idleLockContext;
  idleLockTimer = setTimeout(() => {
    idleLockTimer = null;
    void pqcLockVault(ctx).catch(() => {});
  }, idleLockMsActive);
  idleLockTimer.unref?.();
}

function startIdleAutoLockTimer(ctx, idleLockMs = DEFAULT_IDLE_LOCK_MS) {
  idleLockContext = ctx;
  idleLockMsActive = typeof idleLockMs === 'number' && idleLockMs >= 0 ? idleLockMs : DEFAULT_IDLE_LOCK_MS;
  if (!activityListenersInstalled && typeof globalThis.addEventListener === 'function' && typeof document !== 'undefined') {
    activityListenersInstalled = true;
    for (const ev of ['pointerdown', 'keydown']) {
      globalThis.addEventListener(ev, () => touchVaultActivity(), { passive: true, capture: true });
    }
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') touchVaultActivity();
    });
  }
  if (idleLockMsActive > 0) touchVaultActivity();
}

async function transferBundleToKernel(bundleBytes, meta, kernelPort) {
  if (!kernelPort) {
    bundleBytes.fill(0);
    return null;
  }
  const owned = new Uint8Array(96);
  owned.set(bundleBytes);
  bundleBytes.fill(0);
  return kernelPort.request(
    'vault_set_bundle',
    {
      userId: meta.userId,
      keyVersion: meta.keyVersion,
      mlKem1024PkB64: meta.mlKem1024PkB64,
      mlDsa87PkB64: meta.mlDsa87PkB64,
      bundleBytes: owned,
    },
    [owned.buffer],
  );
}

function assembleBundleBytes(unwrapped) {
  const kemSeed = decodeBase64Url(unwrapped.ml_kem_1024_seed_b64);
  const dsaSeed = decodeBase64Url(unwrapped.ml_dsa_87_seed_b64);
  if (kemSeed.byteLength !== 64 || dsaSeed.byteLength !== 32) {
    kemSeed.fill(0);
    dsaSeed.fill(0);
    throw new Error('Invalid unwrapped UserSecretBundle seed lengths.');
  }
  const bundle = new Uint8Array(96);
  bundle.set(kemSeed, 0);
  bundle.set(dsaSeed, 64);
  kemSeed.fill(0);
  dsaSeed.fill(0);
  return bundle;
}

async function installUnwrappedBundle(unwrapped, meta, options = {}) {
  const bundleBytes = assembleBundleBytes(unwrapped);
  let reloadPersisted = false;
  try {
    if (!isStrictVolatileMode(options.storage) && options.persistReload !== false && resolveIdbFactory(options.idbFactory)) {
      const wrapRes = await persistSplitShareReloadWrap(bundleBytes, meta, {
        ...options,
        createShare: Boolean(options.createShare),
      }).catch(() => ({ persisted: false }));
      reloadPersisted = Boolean(wrapRes?.persisted);
    } else if (isStrictVolatileMode(options.storage)) {
      await wipeVaultIdb(options.idbFactory);
    }
    const kernelStatus = await transferBundleToKernel(bundleBytes, meta, options.kernelPort);
    if (options.kernelPort) {
      startIdleAutoLockTimer(
        {
          origin: options.origin,
          fetchFn: options.fetchFn,
          kernelPort: options.kernelPort,
          idbFactory: options.idbFactory,
          clearServerShare: true,
        },
        options.idleLockMs ?? DEFAULT_IDLE_LOCK_MS,
      );
    }
    return {
      unlocked: Boolean(kernelStatus?.unlocked ?? true),
      reload_persisted: reloadPersisted,
      kernel_status: kernelStatus,
    };
  } finally {
    bundleBytes.fill(0);
  }
}

/**
 * Attempt silent reload custody restore using the split-share IDB wrap (`local_share` in IDB
 * + per-session `unlock_share` from `POST /api/cloud-auth/unlock-share`).
 * On any mismatch, missing share, expired session, or strict volatile mode, fails closed and wipes IDB.
 */
export async function restoreVaultOnReload(options = {}) {
  if (isStrictVolatileMode(options.storage)) {
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, reason: 'strict_volatile' };
  }
  if (!resolveIdbFactory(options.idbFactory)) {
    return { unlocked: false, reason: 'idb_unavailable' };
  }
  const [localShareKey, wrapped] = await Promise.all([
    idbGet('local_share', options.idbFactory),
    idbGet('wrapped_bundle', options.idbFactory),
  ]);
  if (!localShareKey || !wrapped || wrapped.v !== 3) {
    return { unlocked: false, reason: 'no_local_blob' };
  }
  if (localShareKey.extractable !== false) {
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, reason: 'extractable_share_rejected' };
  }

  let shareResp;
  try {
    const res = await fetchJson('/api/cloud-auth/unlock-share', {
      method: 'POST',
      body: {},
      origin: options.origin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    shareResp = res.body;
  } catch (err) {
    if (err?.status === 401 || err?.status === 403 || err?.status === 404) {
      await wipeVaultIdb(options.idbFactory);
      return { unlocked: false, reason: 'session_or_share_invalid' };
    }
    return { unlocked: false, reason: 'network_error', error: err?.message };
  }

  if (
    !shareResp?.unlock_share_b64 ||
    shareResp.user_id !== wrapped.user_id ||
    String(shareResp.session_id) !== String(wrapped.session_id) ||
    Number(shareResp.key_version) !== Number(wrapped.key_version) ||
    shareResp.ml_kem_1024_pk_b64 !== wrapped.ml_kem_1024_pk_b64 ||
    shareResp.ml_dsa_87_pk_b64 !== wrapped.ml_dsa_87_pk_b64
  ) {
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, reason: 'binding_mismatch' };
  }

  const unlockShare = decodeBase64Url(shareResp.unlock_share_b64);
  if (unlockShare.byteLength !== 32) {
    unlockShare.fill(0);
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, reason: 'invalid_unlock_share' };
  }

  let plainBytes = null;
  try {
    const api = getCrypto(options.cryptoApi);
    const wrapKey = await deriveReloadWrappingKey(
      localShareKey,
      unlockShare,
      wrapped.user_id,
      String(wrapped.session_id),
      api,
    );
    const iv = decodeBase64Url(wrapped.iv_b64);
    const ct = decodeBase64Url(wrapped.ct_b64);
    const aad = reloadWrapAad(wrapped.user_id, String(wrapped.session_id), Number(wrapped.key_version));
    const plainBuf = await api.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      wrapKey,
      ct,
    );
    plainBytes = new Uint8Array(plainBuf);
    if (plainBytes.byteLength !== 96) {
      throw new Error('Decrypted reload bundle has invalid length.');
    }

    // Verify derived ML-KEM-1024 & ML-DSA-87 public keys match server-registered PKs (Opus X4).
    const mod = await loadPqcAuth(options);
    const derivedKemPk = mod.wasm_ml_kem_1024_public_from_seed(encodeBase64Url(plainBytes.subarray(0, 64)));
    const derivedDsaPk = mod.wasm_ml_dsa_87_public_from_seed(encodeBase64Url(plainBytes.subarray(64, 96)));
    const kemMatch = constantTimeEqual(decodeBase64Url(derivedKemPk), decodeBase64Url(shareResp.ml_kem_1024_pk_b64));
    const dsaMatch = constantTimeEqual(decodeBase64Url(derivedDsaPk), decodeBase64Url(shareResp.ml_dsa_87_pk_b64));
    if (!kemMatch || !dsaMatch) {
      throw new Error('Restored vault keys do not match server-registered public keys.');
    }

    const meta = {
      userId: shareResp.user_id,
      keyVersion: Number(shareResp.key_version),
      mlKem1024PkB64: shareResp.ml_kem_1024_pk_b64,
      mlDsa87PkB64: shareResp.ml_dsa_87_pk_b64,
    };
    const kernelStatus = await transferBundleToKernel(plainBytes, meta, options.kernelPort);
    if (options.kernelPort) {
      startIdleAutoLockTimer(
        {
          origin: options.origin,
          fetchFn: options.fetchFn,
          kernelPort: options.kernelPort,
          idbFactory: options.idbFactory,
          clearServerShare: true,
        },
        options.idleLockMs ?? DEFAULT_IDLE_LOCK_MS,
      );
    }
    return { unlocked: true, user_id: meta.userId, key_version: meta.keyVersion, kernel_status: kernelStatus };
  } catch (err) {
    if (plainBytes) plainBytes.fill(0);
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, reason: 'unwrap_failed', error: err?.message };
  } finally {
    unlockShare.fill(0);
    if (plainBytes) plainBytes.fill(0);
  }
}

export async function setStrictVolatileMode(enabled, options = {}) {
  const flag = persistStrictVolatileFlag(Boolean(enabled), options.storage);
  if (flag) {
    await wipeVaultIdb(options.idbFactory);
    try {
      await fetchJson('/api/cloud-auth/unlock-share', {
        method: 'DELETE',
        origin: options.origin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
    } catch { /* best-effort when offline or not signed in */ }
  }
  return { strict_volatile: flag };
}

export async function pqcLockVault(options = {}) {
  stopIdleAutoLockTimer();
  idleLockContext = null;
  await wipeVaultIdb(options.idbFactory);
  if (options.clearServerShare !== false) {
    try {
      await fetchJson('/api/cloud-auth/unlock-share', {
        method: 'DELETE',
        origin: options.origin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
    } catch { /* ignore when offline or signed out */ }
  }
  let kernelStatus = null;
  if (options.kernelPort) {
    try {
      kernelStatus = await options.kernelPort.request('vault_lock', {});
    } catch { /* kernel may not be started */ }
  }
  return { unlocked: false, locked: true, kernel_status: kernelStatus };
}

export async function pqcWipeVaultOnLogout(options = {}) {
  return pqcLockVault({ ...options, clearServerShare: true });
}

// ---------------------------------------------------------------------------
// Cloud PQC Authentication & Key Custody Flows
// ---------------------------------------------------------------------------

export async function pqcCloudStatus(options = {}) {
  const { body } = await fetchJson('/api/cloud-auth/status', {
    method: 'GET',
    origin: options.origin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  return body;
}

export async function pqcBootstrapRoot(bootstrapSecret, options = {}) {
  if (typeof bootstrapSecret !== 'string' || !bootstrapSecret) {
    throw new Error('Bootstrap secret is required.');
  }
  const mod = await loadPqcAuth(options);
  const enrolled = JSON.parse(mod.wasm_generate_enrollment(ROOT_USER_ID, bootstrapSecret));
  const payload = {
    bootstrap_secret: bootstrapSecret,
    user_id: ROOT_USER_ID,
    kdf: enrolled.kdf_params,
    auth_pk_b64: enrolled.auth_pk_b64,
    recovery_pk_b64: enrolled.recovery_pk_b64,
    ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
    ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
    pw_wrapped_keys: enrolled.pw_wrapped_keys,
    recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
  };
  const { res, body } = await fetchJson('/api/cloud-auth/bootstrap-root', {
    method: 'POST',
    body: payload,
    origin: options.origin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  let vault = null;
  if (options.kernelPort || (options.persistReload !== false && resolveIdbFactory(options.idbFactory))) {
    const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
      bootstrapSecret,
      ROOT_USER_ID,
      JSON.stringify(enrolled.kdf_params),
      JSON.stringify(enrolled.pw_wrapped_keys),
      'password',
      enrolled.key_version,
      enrolled.ml_kem_1024_pk_b64,
      enrolled.ml_dsa_87_pk_b64,
    ));
    vault = await installUnwrappedBundle(
      unwrapped,
      {
        userId: ROOT_USER_ID,
        keyVersion: enrolled.key_version,
        mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
        mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
      },
      options,
    );
  }
  return {
    ...body,
    response: res,
    user_id: ROOT_USER_ID,
    bootstrapped: true,
    recovery_key_display: enrolled.recovery_key_display,
    recovery_key_b64: enrolled.recovery_key_b64,
    ...(vault ? { vault } : {}),
  };
}

export async function pqcCloudRegister(username, password, options = {}) {
  if (typeof username !== 'string' || !username.trim()) throw new Error('Username is required.');
  if (typeof password !== 'string' || !password) throw new Error('Password is required.');
  const mod = await loadPqcAuth(options);
  const userId = options.userId ?? generateUserId(options.cryptoApi);
  const enrolled = JSON.parse(mod.wasm_generate_enrollment(userId, password));
  const payload = {
    username: username.trim(),
    user_id: userId,
    kdf: enrolled.kdf_params,
    auth_pk_b64: enrolled.auth_pk_b64,
    recovery_pk_b64: enrolled.recovery_pk_b64,
    ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
    ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
    pw_wrapped_keys: enrolled.pw_wrapped_keys,
    recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
    ...(options.createHome !== undefined ? { create_home: Boolean(options.createHome) } : {}),
  };
  const { res, body } = await fetchJson('/api/cloud-auth/register', {
    method: 'POST',
    body: payload,
    origin: options.origin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  let vault = null;
  if (options.kernelPort || (options.persistReload !== false && resolveIdbFactory(options.idbFactory))) {
    const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
      password,
      userId,
      JSON.stringify(enrolled.kdf_params),
      JSON.stringify(enrolled.pw_wrapped_keys),
      'password',
      enrolled.key_version,
      enrolled.ml_kem_1024_pk_b64,
      enrolled.ml_dsa_87_pk_b64,
    ));
    vault = await installUnwrappedBundle(
      unwrapped,
      {
        userId,
        keyVersion: enrolled.key_version,
        mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
        mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
      },
      options,
    );
  }
  return {
    ...body,
    response: res,
    user_id: userId,
    recovery_key_display: enrolled.recovery_key_display,
    recovery_key_b64: enrolled.recovery_key_b64,
    ...(vault ? { vault } : {}),
  };
}

export async function pqcCloudLogin(username, password, options = {}) {
  const user = typeof username === 'string' ? username.trim() : '';
  if (!user) throw new Error('Username is required.');
  if (typeof password !== 'string' || !password) throw new Error('Password is required.');
  const resolvedOrigin = resolveOrigin(options.origin);

  // One-time client-side root enrollment when `root_bootstrapped === false` (Decision 9).
  if (user === 'root' && options.autoBootstrapRoot !== false && !options.sudo && !options.switch) {
    const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin }).catch(() => null);
    if (status && status.root_bootstrapped === false) {
      return pqcBootstrapRoot(password, { ...options, origin: resolvedOrigin });
    }
  }

  const mod = await loadPqcAuth(options);
  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'login' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  if (!challenge?.user_id || !challenge?.kdf || !challenge?.challenge_id || !challenge?.nonce_b64) {
    throw new Error('Malformed login challenge response from server.');
  }

  const kdfJson = JSON.stringify(challenge.kdf);
  const signed = JSON.parse(mod.wasm_sign_login_challenge(
    password,
    challenge.user_id,
    kdfJson,
    resolvedOrigin,
    challenge.challenge_id,
    challenge.nonce_b64,
  ));

  const loginBody = {
    username: user,
    challenge_id: challenge.challenge_id,
    signature_b64: signed.signature_b64,
    ...(options.sudo ? { sudo: true } : {}),
    ...(options.switch ? { switch: true } : {}),
  };
  const { res, body } = await fetchJson('/api/cloud-auth/login', {
    method: 'POST',
    body: loginBody,
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  let vault = null;
  if (
    body?.keyless !== true &&
    body?.pw_wrapped_keys &&
    body?.ml_kem_1024_pk_b64 &&
    body?.ml_dsa_87_pk_b64
  ) {
    const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
      password,
      body.user_id ?? challenge.user_id,
      kdfJson,
      JSON.stringify(body.pw_wrapped_keys),
      'password',
      Number(body.key_version ?? challenge.key_version ?? 1),
      body.ml_kem_1024_pk_b64,
      body.ml_dsa_87_pk_b64,
    ));
    vault = await installUnwrappedBundle(
      unwrapped,
      {
        userId: body.user_id ?? challenge.user_id,
        keyVersion: Number(body.key_version ?? challenge.key_version ?? 1),
        mlKem1024PkB64: body.ml_kem_1024_pk_b64,
        mlDsa87PkB64: body.ml_dsa_87_pk_b64,
      },
      { ...options, origin: resolvedOrigin },
    );
  }

  return {
    ...body,
    response: res,
    ...(vault ? { vault } : {}),
  };
}

export async function pqcEnrollVault(userId, passphrase, options = {}) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Vault passphrase is required.');
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  let targetUserId = typeof userId === 'string' && userId.trim() ? userId.trim() : null;
  if (!targetUserId) {
    const st = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
    targetUserId = st?.user_id || null;
  }
  if (!targetUserId) {
    throw new Error('Cannot enroll vault: authenticated user_id is unavailable.');
  }

  const mod = await loadPqcAuth(options);
  const enrolled = JSON.parse(mod.wasm_generate_enrollment(targetUserId, passphrase));
  const payload = {
    kdf: enrolled.kdf_params,
    auth_pk_b64: enrolled.auth_pk_b64,
    recovery_pk_b64: enrolled.recovery_pk_b64,
    ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
    ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
    pw_wrapped_keys: enrolled.pw_wrapped_keys,
    recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
  };
  const { res, body } = await fetchJson('/api/cloud-auth/enroll-vault', {
    method: 'POST',
    body: payload,
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
    passphrase,
    targetUserId,
    JSON.stringify(enrolled.kdf_params),
    JSON.stringify(enrolled.pw_wrapped_keys),
    'password',
    enrolled.key_version,
    enrolled.ml_kem_1024_pk_b64,
    enrolled.ml_dsa_87_pk_b64,
  ));
  const vault = await installUnwrappedBundle(
    unwrapped,
    {
      userId: targetUserId,
      keyVersion: enrolled.key_version,
      mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
      mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
    },
    { ...options, origin: resolvedOrigin },
  );

  return {
    ...body,
    response: res,
    user_id: targetUserId,
    recovery_key_display: enrolled.recovery_key_display,
    recovery_key_b64: enrolled.recovery_key_b64,
    vault,
  };
}

export async function pqcUnlockVault(username, passphrase, options = {}) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Vault passphrase is required.');
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!status?.signed_in) {
    throw new Error('Sign in to Cloud before unlocking the vault.');
  }
  if (status.keyless === true) {
    throw new Error('Account has no vault keys enrolled yet. Enroll a vault passphrase first.');
  }
  const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
  if (!user) throw new Error('Cloud username is unavailable.');
  if (!status.pw_wrapped_keys || !status.ml_kem_1024_pk_b64 || !status.ml_dsa_87_pk_b64) {
    throw new Error('Server status omitted wrapped vault keys.');
  }
  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'login' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  const mod = await loadPqcAuth(options);
  const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
    passphrase,
    status.user_id ?? challenge.user_id,
    JSON.stringify(challenge.kdf),
    JSON.stringify(status.pw_wrapped_keys),
    'password',
    Number(status.key_version ?? challenge.key_version ?? 1),
    status.ml_kem_1024_pk_b64,
    status.ml_dsa_87_pk_b64,
  ));
  return installUnwrappedBundle(
    unwrapped,
    {
      userId: status.user_id ?? challenge.user_id,
      keyVersion: Number(status.key_version ?? challenge.key_version ?? 1),
      mlKem1024PkB64: status.ml_kem_1024_pk_b64,
      mlDsa87PkB64: status.ml_dsa_87_pk_b64,
    },
    { ...options, origin: resolvedOrigin, createShare: true },
  );
}

export async function pqcRecoverPassword(username, recoveryKey, newPassword, options = {}) {
  const user = typeof username === 'string' ? username.trim() : '';
  if (!user) throw new Error('Username is required.');
  if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) throw new Error('Recovery key is required.');
  if (typeof newPassword !== 'string' || !newPassword) throw new Error('New password is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const mod = await loadPqcAuth(options);

  // Step 1: request recovery challenge (returns original enrollment recovery_salt in kdf.salt_b64).
  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'recovery' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  if (!challenge?.user_id || !challenge?.kdf?.salt_b64 || !challenge?.challenge_id || !challenge?.nonce_b64) {
    throw new Error('Malformed recovery challenge response.');
  }

  // Step 2: prove possession of recovery_sign_seed via CTX_REAUTH action="recover_unlock".
  const unlockSigned = JSON.parse(mod.wasm_sign_recovery_unlock_challenge(
    recoveryKey,
    challenge.user_id,
    challenge.kdf.salt_b64,
    resolvedOrigin,
    challenge.challenge_id,
    challenge.nonce_b64,
  ));
  const { body: unlockResp } = await fetchJson('/api/cloud-auth/recover/unlock', {
    method: 'POST',
    body: {
      username: user,
      challenge_id: challenge.challenge_id,
      signature_b64: unlockSigned.signature_b64,
    },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  // Step 3: unwrap recovery_wrapped_keys (Opus X4 verified!) and re-wrap under newPassword.
  const rewrapped = JSON.parse(mod.wasm_rewrap_for_password_change(
    recoveryKey,
    'recovery',
    challenge.user_id,
    challenge.kdf.salt_b64,
    JSON.stringify(unlockResp.recovery_wrapped_keys),
    Number(unlockResp.key_version ?? challenge.key_version ?? 1),
    unlockResp.ml_kem_1024_pk_b64,
    unlockResp.ml_dsa_87_pk_b64,
    newPassword,
  ));

  // Step 4: sign commit challenge bound to SHA-384(new_auth_pk) and SHA-384(new_pw_wrapped_keys).
  const commitSigned = JSON.parse(mod.wasm_sign_recovery_challenge(
    recoveryKey,
    challenge.user_id,
    challenge.kdf.salt_b64,
    resolvedOrigin,
    unlockResp.next_challenge_id,
    unlockResp.next_nonce_b64,
    rewrapped.new_auth_pk_b64,
    JSON.stringify(rewrapped.new_pw_wrapped_keys),
  ));

  const { res, body } = await fetchJson('/api/cloud-auth/recover/commit', {
    method: 'POST',
    body: {
      username: user,
      challenge_id: unlockResp.next_challenge_id,
      signature_b64: commitSigned.signature_b64,
      new_kdf: rewrapped.new_kdf_params,
      new_auth_pk_b64: rewrapped.new_auth_pk_b64,
      new_pw_wrapped_keys: rewrapped.new_pw_wrapped_keys,
    },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  await wipeVaultIdb(options.idbFactory);
  if (options.kernelPort) {
    try { await options.kernelPort.request('vault_lock', {}); } catch { /* ignore */ }
  }
  return { ...body, response: res };
}

export async function pqcChangePassword(username, oldPassword, newPassword, options = {}) {
  if (typeof oldPassword !== 'string' || !oldPassword) throw new Error('Current password is required.');
  if (typeof newPassword !== 'string' || !newPassword) throw new Error('New password is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const mod = await loadPqcAuth(options);

  const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!status?.signed_in) throw new Error('Sign in before changing password.');
  const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
  if (!user) throw new Error('Username is required.');
  if (!status.pw_wrapped_keys || !status.ml_kem_1024_pk_b64 || !status.ml_dsa_87_pk_b64) {
    throw new Error('Account has no enrolled vault keys to re-wrap.');
  }

  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'reauth', action: 'change_password' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  const userId = status.user_id ?? challenge.user_id;
  const keyVersion = Number(status.key_version ?? challenge.key_version ?? 1);
  const oldKdfJson = JSON.stringify(challenge.kdf);

  const rewrapped = JSON.parse(mod.wasm_rewrap_for_password_change(
    oldPassword,
    'password',
    userId,
    oldKdfJson,
    JSON.stringify(status.pw_wrapped_keys),
    keyVersion,
    status.ml_kem_1024_pk_b64,
    status.ml_dsa_87_pk_b64,
    newPassword,
  ));

  const payloadBytes = encodeFields([
    decodeBase64Url(rewrapped.new_auth_pk_b64),
    decodeBase64Url(rewrapped.new_pw_wrapped_sha384_b64),
  ]);
  const reauthSigned = JSON.parse(mod.wasm_sign_reauth_challenge(
    oldPassword,
    userId,
    oldKdfJson,
    resolvedOrigin,
    'change_password',
    challenge.challenge_id,
    challenge.nonce_b64,
    payloadBytes,
  ));

  const { res, body } = await fetchJson('/api/cloud-auth/password', {
    method: 'POST',
    body: {
      challenge_id: challenge.challenge_id,
      signature_b64: reauthSigned.signature_b64,
      new_kdf: rewrapped.new_kdf_params,
      new_auth_pk_b64: rewrapped.new_auth_pk_b64,
      new_pw_wrapped_keys: rewrapped.new_pw_wrapped_keys,
    },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  return { ...body, response: res };
}

export async function pqcRotateIdentity(username, password, recoveryKey, options = {}) {
  if (typeof password !== 'string' || !password) throw new Error('Current password is required.');
  if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) throw new Error('Recovery key is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const mod = await loadPqcAuth(options);

  const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!status?.signed_in) throw new Error('Sign in before rotating identity keys.');
  const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'reauth', action: 'rotate_identity' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  const { body: recoveryChallenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'recovery' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  }).catch(() => ({ body: null }));

  const userId = status.user_id ?? challenge.user_id;
  const newKeyVersion = Number(status.key_version ?? challenge.key_version ?? 1) + 1;
  const kdfJson = JSON.stringify(challenge.kdf);
  const recoverySaltB64 = recoveryChallenge?.kdf?.salt_b64 || challenge.kdf.salt_b64;
  const rotated = JSON.parse(mod.wasm_generate_rotated_identity(
    userId,
    password,
    recoveryKey,
    kdfJson,
    recoverySaltB64,
    newKeyVersion,
  ));

  const payloadBytes = encodeFields([
    u32Be(newKeyVersion),
    decodeBase64Url(rotated.ml_kem_1024_pk_b64),
    decodeBase64Url(rotated.ml_dsa_87_pk_b64),
    decodeBase64Url(rotated.pw_wrapped_sha384_b64),
    decodeBase64Url(rotated.recovery_wrapped_sha384_b64),
  ]);
  const reauthSigned = JSON.parse(mod.wasm_sign_reauth_challenge(
    password,
    userId,
    kdfJson,
    resolvedOrigin,
    'rotate_identity',
    challenge.challenge_id,
    challenge.nonce_b64,
    payloadBytes,
  ));

  const { res, body } = await fetchJson('/api/cloud-auth/rotate-identity', {
    method: 'POST',
    body: {
      challenge_id: challenge.challenge_id,
      signature_b64: reauthSigned.signature_b64,
      new_key_version: newKeyVersion,
      ml_kem_1024_pk_b64: rotated.ml_kem_1024_pk_b64,
      ml_dsa_87_pk_b64: rotated.ml_dsa_87_pk_b64,
      pw_wrapped_keys: rotated.pw_wrapped_keys,
      recovery_wrapped_keys: rotated.recovery_wrapped_keys,
    },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  // Unwrap and install newly rotated seeds into kernel Worker + refresh reload wrap.
  const unwrapped = JSON.parse(mod.wasm_unwrap_user_keys(
    password,
    userId,
    kdfJson,
    JSON.stringify(rotated.pw_wrapped_keys),
    'password',
    newKeyVersion,
    rotated.ml_kem_1024_pk_b64,
    rotated.ml_dsa_87_pk_b64,
  ));
  const vault = await installUnwrappedBundle(
    unwrapped,
    {
      userId,
      keyVersion: newKeyVersion,
      mlKem1024PkB64: rotated.ml_kem_1024_pk_b64,
      mlDsa87PkB64: rotated.ml_dsa_87_pk_b64,
    },
    { ...options, origin: resolvedOrigin, createShare: true },
  );

  return { ...body, response: res, new_key_version: newKeyVersion, vault };
}

/**
 * Generate a fresh client-side RFC 9964 Service Account keypair (`ML-DSA-87` + `ML-KEM-1024`).
 * Private material (`private_jwk.priv`, `kem_seed_b64`) is NEVER transmitted to the server.
 */
export async function pqcGenerateSaKeypair(options = {}) {
  const mod = await loadPqcAuth(options);
  return JSON.parse(mod.wasm_generate_sa_keypair());
}

/**
 * Sign an RFC 9964 compact ML-DSA-87 JWS (empty context `b""`) for `/api/cloud/auth/sa-token`.
 */
export async function pqcSignSaJwt(privateJwk, payload, options = {}) {
  const mod = await loadPqcAuth(options);
  const jwkJson = typeof privateJwk === 'string' ? privateJwk : JSON.stringify(privateJwk);
  const payloadJson = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return mod.wasm_sign_sa_jwt(jwkJson, payloadJson);
}
