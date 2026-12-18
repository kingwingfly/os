import {
  HEX96,
  HEX64,
  RELEASE_VERSION,
  TRUST_VERSION,
  SIGNATURE_VERSION,
  DELEGATION_VERSION,
  ROTATION_VERSION,
  PROTOCOL_VERSION,
  SCHEMA_VERSION,
  HOST_ADAPTER_VERSION,
  MANIFEST_MAX,
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  ML_DSA_87_PK_LEN,
  ML_DSA_87_SIG_LEN,
  SLH_DSA_SHA2_256S_PK_LEN,
  SLH_DSA_SHA2_256S_SIG_LEN,
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_IMAGE_V3,
  SIGNING_DOMAIN_OCI_ARTIFACT_V3,
  SIGNING_DOMAIN_KERNEL_V3,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  SIGNING_DOMAIN_RELEASE_V4,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_OCI_ARTIFACT_V4,
  SIGNING_DOMAIN_KERNEL_V4,
  SIGNING_DOMAIN_CATALOG_DDI_V4,
  SIGNING_DOMAIN_DELEGATION_V4,
  KERNEL_KIND_KERNEL,
  KERNEL_KIND_INITRAMFS,
  KERNEL_KIND_UKI,
  EXPECTED_ROOT_KIND_ROOT_TEMPLATE,
  EXPECTED_ROOT_KIND_COWFS_ROOT,
  isV4SigningDomain,
  isV4ArtifactDomain,
  isLegacyV3ArtifactDomain,
  decodeBase64UrlStrict,
  encodeBase64Url,
  toHex as hex,
  sha384Hex,
  isStrictU32Field,
  isStrictU64Field,
  parseStrictJsonText,
  parseStrictJsonBytes,
  assertPlainObjectWithKeys,
  validateVersionRange,
  validateProvenance,
  legacyProfileError,
  isLegacyProfileError,
  isNodeRuntime,
  cloneOwnedBytes,
  validBootCmdline,
  resolveNowSec,
  encodeFields,
  validateDualSignatureV4Structure,
  delegationV4Transcript,
  validateTrustV4,
  validateTrustV3,
  trustsEqual,
  verifyDetachedPqcV4,
  verifyDetachedPqcV3,
  verifyColdRootDelegationV4,
  verifyDualSignatureV4With,
  checkTrustMinReleaseSeq,
  verifyTrustRotationV3With,
  selectIdempotentRotationSuffix,
  trustSnapshot,
  matchesTrustSnapshot,
  extractReleaseSeq,
} from './kernel/release-core.js';

export {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  ML_DSA_87_PK_LEN,
  ML_DSA_87_SIG_LEN,
  SLH_DSA_SHA2_256S_PK_LEN,
  SLH_DSA_SHA2_256S_SIG_LEN,
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_IMAGE_V3,
  SIGNING_DOMAIN_OCI_ARTIFACT_V3,
  SIGNING_DOMAIN_KERNEL_V3,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  SIGNING_DOMAIN_RELEASE_V4,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_OCI_ARTIFACT_V4,
  SIGNING_DOMAIN_KERNEL_V4,
  SIGNING_DOMAIN_CATALOG_DDI_V4,
  SIGNING_DOMAIN_DELEGATION_V4,
  KERNEL_KIND_KERNEL,
  KERNEL_KIND_INITRAMFS,
  KERNEL_KIND_UKI,
  EXPECTED_ROOT_KIND_ROOT_TEMPLATE,
  EXPECTED_ROOT_KIND_COWFS_ROOT,
  RELEASE_VERSION,
  TRUST_VERSION,
  SIGNATURE_VERSION,
  DELEGATION_VERSION,
  ROTATION_VERSION,
  isV4SigningDomain,
  isV4ArtifactDomain,
  isLegacyV3ArtifactDomain,
  decodeBase64UrlStrict,
  encodeBase64Url,
  parseStrictJsonText,
  parseStrictJsonBytes,
  isLegacyProfileError,
  encodeFields,
  validateDualSignatureV4Structure,
  delegationV4Transcript,
  validateTrustV4,
  validateTrustV3,
  verifyDetachedPqcV4,
  verifyDetachedPqcV3,
  verifyColdRootDelegationV4,
  checkTrustMinReleaseSeq,
};

// The document/Worker URL pins the entire generation. A digest selects an approved
// filesystem view; it never authenticates a process or grants additional authority.
export const isReleaseId = id => typeof id === 'string' && HEX96.test(id);
const match = globalThis.location?.pathname?.match(/^\/boot\/releases\/([a-f0-9]{96})\/assets(?:\/|$)/);
const legacyUrlMatch = !match
  ? globalThis.location?.pathname?.match(/^\/boot\/releases\/([a-f0-9]{64})\/assets(?:\/|$)/)
  : null;
export const releaseId = match?.[1] ?? 'legacy';
const prefix = match ? `/boot/releases/${releaseId}/assets` : '';

export function asset(path) {
  if (!prefix || typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.startsWith('/api/') || path.startsWith('/boot/')) return path;
  return prefix + (path === '/' ? '/index.html' : path);
}
export function entryPath(path) { return path.replace(/^\/boot\/releases\/[a-f0-9]{96}\/assets/, ''); }
// Recovery windows stay on the operator's fallback assets, including child windows.
// Selecting an active release in a redirect would mix generations during recovery.
export function entry(path) {
  const pinned = asset(path);
  if (prefix || new URLSearchParams(globalThis.location?.search).get('recovery') !== '1') return pinned;
  const target = new URL(pinned, location.href);
  target.searchParams.set('recovery', '1');
  return target.pathname + target.search + target.hash;
}

// Includes wasm-bindgen's HTTP calls and all browser applications. Dedicated Workers
// install this independently; process credentials remain authoritative on the server.
if (globalThis.location && globalThis.fetch && !globalThis.__osReleaseFetch) {
  const original = globalThis.fetch.bind(globalThis);
  globalThis.fetch = (input, init) => {
    const requested = new URL(input instanceof Request ? input.url : input, location.href);
    if (requested.origin !== location.origin) return original(input, init);
    if (requested.pathname.startsWith('/api/') && isReleaseId(releaseId)) {
      const request = new Request(input, init);
      const headers = new Headers(request.headers);
      if (!headers.has('X-OS-Release')) headers.set('X-OS-Release', releaseId);
      return original(new Request(request, { headers }));
    }
    const pinned = asset(requested.pathname);
    if (pinned !== requested.pathname) {
      requested.pathname = pinned;
      return original(input instanceof Request ? new Request(requested, input) : requested, init);
    }
    return original(input, init);
  };
  globalThis.__osReleaseFetch = true;
}

const OFFLINE_DB_NAME = 'os-offline-releases-v2';
const OFFLINE_DB_VERSION = 1;
const OFFLINE_STORE = 'state';
const OFFLINE_STATE_KEY = 'generations';
const OFFLINE_STATE_VERSION = 3;
const RELEASE_CACHE_PREFIX = 'os-release-v3:';
const PQC_VERIFY_CACHE_NAME = 'os-pqc-verify-v1';
const PQC_VERIFY_ASSET_MAX = 16 * 1024 * 1024;
const MAX_TRUST_CAS_RETRIES = 4;

const PQC_VERIFY_JS_V = typeof __OS_PQC_VERIFY_JS_V__ === 'string' && __OS_PQC_VERIFY_JS_V__ ? `?v=${__OS_PQC_VERIFY_JS_V__}` : '';
const PQC_VERIFY_WASM_V = typeof __OS_PQC_VERIFY_WASM_V__ === 'string' && __OS_PQC_VERIFY_WASM_V__ ? `?v=${__OS_PQC_VERIFY_WASM_V__}` : '';
const PINNED_PQC_VERIFY_JS_SHA384 = typeof __OS_PQC_VERIFY_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_JS_SHA384__)
  ? __OS_PQC_VERIFY_JS_SHA384__
  : null;
const PINNED_PQC_VERIFY_WASM_SHA384 = typeof __OS_PQC_VERIFY_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_WASM_SHA384__)
  ? __OS_PQC_VERIFY_WASM_SHA384__
  : null;
const KERNEL_ABI_VERSION = 1;

async function readResponseBytesCapped(res, maxBytes, label) {
  const cl = res.headers?.get?.('Content-Length');
  if (cl !== null && cl !== undefined && cl !== '') {
    if (!/^\d+$/.test(cl.trim()) || Number(cl) > maxBytes) {
      try { await res.body?.cancel?.('response exceeded maxBytes'); } catch {}
      throw new Error(`Response for ${label} exceeded byte limit (${maxBytes}).`);
    }
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) throw new Error(`Response for ${label} exceeded byte limit (${maxBytes}).`);
    return buf;
  }
  const reader = res.body.getReader();
  const pieces = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const piece = value instanceof Uint8Array ? value : new Uint8Array(value);
      total += piece.byteLength;
      if (total > maxBytes) {
        await reader.cancel('response exceeded maxBytes').catch(() => {});
        throw new Error(`Response for ${label} exceeded byte limit (${maxBytes}).`);
      }
      pieces.push(piece);
    }
  } finally {
    try { reader.releaseLock?.(); } catch {}
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of pieces) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function validAssetPath(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path === '/' || path.length > 4096 || path.includes('\0')) {
    return false;
  }
  if (path === '/boot' || path.startsWith('/boot/') || path === '/api' || path.startsWith('/api/')) {
    return false;
  }
  return path.slice(1).split('/').every(p => p.length > 0 && p !== '.' && p !== '..' && p.length <= 255);
}

function dynamicImport(specifier) {
  return import(/* @vite-ignore */ specifier);
}

async function readCacheBytes(hit) {
  if (!hit) return null;
  if (hit instanceof Uint8Array) return cloneOwnedBytes(hit);
  if (hit.bytes instanceof Uint8Array) return cloneOwnedBytes(hit.bytes);
  if (typeof hit.arrayBuffer === 'function') {
    return cloneOwnedBytes(await hit.arrayBuffer());
  }
  return null;
}

async function readOpfsPinnedBlob(expectedSha, cryptoApi = globalThis.crypto) {
  if (!HEX96.test(expectedSha)) return null;
  const storage = globalThis.navigator?.storage;
  if (!storage?.getDirectory) return null;
  try {
    const root = await storage.getDirectory();
    const blobsDir = await (await root.getDirectoryHandle('os-releases')).getDirectoryHandle('blobs');
    const fh = await blobsDir.getFileHandle(expectedSha);
    const bytes = cloneOwnedBytes(await (await fh.getFile()).arrayBuffer());
    if (!bytes || await sha384Hex(bytes, cryptoApi) !== expectedSha) return null;
    return bytes;
  } catch {
    return null;
  }
}

async function loadPinnedPqcArtifact({
  filename,
  mime,
  expectedSha,
  networkUrl,
  options = {},
}) {
  if (typeof expectedSha !== 'string' || !HEX96.test(expectedSha)) {
    throw new Error(`Missing compile-time SHA-384 pin for ${filename}.`);
  }
  // B1: Always use native `globalThis.crypto` for compile-time pin verification (never caller cryptoApi).
  const cryptoApi = globalThis.crypto;
  const cachesApi = options.caches ?? globalThis.caches;
  const fetchFn = options.fetch ?? globalThis.fetch;

  // 1. OPFS blob addressed directly by the compile-time SHA-384 pin (never from an unverified manifest!).
  const opfsBytes = await readOpfsPinnedBlob(expectedSha, cryptoApi);
  if (opfsBytes) return opfsBytes;

  // 2. Release cache for the pinned release URL (verified strictly against the compile-time pin).
  if (cachesApi?.open && isReleaseId(releaseId)) {
    try {
      const cache = await cachesApi.open(`${RELEASE_CACHE_PREFIX}${releaseId}`);
      const hit = await cache.match(`/boot/releases/${releaseId}/assets/${filename}`);
      const bytes = await readCacheBytes(hit);
      if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
    } catch { /* fall through */ }
  }

  // 3. Dedicated os-pqc-verify-v1 cache (verified strictly against the compile-time pin).
  if (cachesApi?.open) {
    try {
      const cache = await cachesApi.open(PQC_VERIFY_CACHE_NAME);
      for (const key of [`/${filename}?sha384=${expectedSha}`, `/${filename}`]) {
        const hit = await cache.match(key);
        const bytes = await readCacheBytes(hit);
        if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
      }
    } catch { /* fall through */ }
  }

  // 4. Network fallback: verify exact compile-time SHA-384 pin BEFORE caching or instantiating!
  if (typeof fetchFn !== 'function') {
    throw new Error(`Unable to fetch pinned ${filename}: fetch unavailable.`);
  }
  const res = await fetchFn(networkUrl, { cache: 'no-store' });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${filename} (HTTP ${res.status}).`);
  }
  const bytes = cloneOwnedBytes(await readResponseBytesCapped(res, PQC_VERIFY_ASSET_MAX, filename));
  if (!bytes || await sha384Hex(bytes, cryptoApi) !== expectedSha) {
    throw new Error(`Pinned ${filename} SHA-384 mismatch.`);
  }
  if (cachesApi?.open) {
    // W3/W4: Best-effort cache population runs non-blocking after SHA-384 verification so cold
    // boot never stalls on Cache Storage writes (durable offline installs await their own writes).
    const cacheHeaders = new Headers({
      'Content-Type': mime,
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-cache',
      ETag: `"${expectedSha}"`,
    });
    const byHashBytes = bytes.slice();
    const byNameBytes = bytes.slice();
    void Promise.resolve()
      .then(() => cachesApi.open(PQC_VERIFY_CACHE_NAME))
      .then(cache => Promise.all([
        cache.put(`/${filename}?sha384=${expectedSha}`, new Response(byHashBytes, { status: 200, headers: cacheHeaders })),
        cache.put(`/${filename}`, new Response(byNameBytes, { status: 200, headers: cacheHeaders })),
      ]))
      .catch(() => { /* best-effort cache */ });
  }
  return bytes;
}

async function importVerifiedJsBytes(jsBytes) {
  if (isNodeRuntime() && typeof Buffer !== 'undefined') {
    return dynamicImport(`data:text/javascript;base64,${Buffer.from(jsBytes).toString('base64')}`);
  }
  if (typeof URL?.createObjectURL === 'function' && typeof Blob === 'function') {
    const blobUrl = URL.createObjectURL(new Blob([jsBytes], { type: 'application/javascript' }));
    try {
      return await dynamicImport(blobUrl);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  }
  throw new Error('Verified pqc-verify.js import requires Blob URL support.');
}

let pqcVerifyPromise = null;
export async function loadPqcVerify(options = {}) {
  const bypassCache = Boolean(options.noCache);
  if (!bypassCache && pqcVerifyPromise) return pqcVerifyPromise;
  const pending = (async () => {
    const cryptoApi = globalThis.crypto;

    // B1: Production bundles ALWAYS embed unconditional compile-time SHA-384 pins.
    // Verify BOTH pqc-verify.js and pqc_verify_bg.wasm against those pins BEFORE import/instantiate!
    if (PINNED_PQC_VERIFY_JS_SHA384 && PINNED_PQC_VERIFY_WASM_SHA384) {
      const [jsBytes, wasmBytes] = await Promise.all([
        loadPinnedPqcArtifact({
          filename: 'pqc-verify.js',
          mime: 'application/javascript; charset=utf-8',
          expectedSha: PINNED_PQC_VERIFY_JS_SHA384,
          networkUrl: asset('/pqc-verify.js') + (prefix ? '' : PQC_VERIFY_JS_V),
          options,
        }),
        loadPinnedPqcArtifact({
          filename: 'pqc_verify_bg.wasm',
          mime: 'application/wasm',
          expectedSha: PINNED_PQC_VERIFY_WASM_SHA384,
          networkUrl: asset('/pqc_verify_bg.wasm') + (prefix ? '' : PQC_VERIFY_WASM_V),
          options,
        }),
      ]);
      const mod = await importVerifiedJsBytes(jsBytes);
      await mod.default({ module_or_path: wasmBytes });
      return mod;
    }

    // Node raw-source ESM tests (uncompiled source without esbuild defines):
    // load & hash-verify directly from repo dist/ (NEVER reading mutable global pins or caller fakes!).
    if (isNodeRuntime()) {
      const [fsMod, pathMod, urlMod] = await Promise.all([
        dynamicImport('node:' + 'fs/promises'),
        dynamicImport('node:' + 'path'),
        dynamicImport('node:' + 'url'),
      ]);
      const pathsMod = await dynamicImport(urlMod.pathToFileURL(pathMod.resolve(pathMod.dirname(urlMod.fileURLToPath(import.meta.url)), '../scripts/paths.mjs')).href);
      const distDir = pathsMod.defaultDistDir();
      const jsPath = pathMod.join(distDir, 'pqc-verify.js');
      const wasmPath = pathMod.join(distDir, 'pqc_verify_bg.wasm');
      const [jsBytes, wasmBytes] = await Promise.all([
        fsMod.readFile(jsPath).then(b => new Uint8Array(b)),
        fsMod.readFile(wasmPath).then(b => new Uint8Array(b)),
      ]);
      const [jsSha, wasmSha] = await Promise.all([
        sha384Hex(jsBytes, cryptoApi),
        sha384Hex(wasmBytes, cryptoApi),
      ]);
      if (!HEX96.test(jsSha) || !HEX96.test(wasmSha) || wasmBytes.byteLength < 4
        || wasmBytes[0] !== 0x00 || wasmBytes[1] !== 0x61 || wasmBytes[2] !== 0x73 || wasmBytes[3] !== 0x6d) {
        throw new Error('Invalid dist/pqc-verify artifacts.');
      }
      const mod = await dynamicImport(`data:text/javascript;base64,${Buffer.from(jsBytes).toString('base64')}`);
      mod.initSync({ module: wasmBytes });
      return mod;
    }

    throw new Error('Missing compile-time SHA-384 pins for pqc-verify.js or pqc_verify_bg.wasm.');
  })();
  if (bypassCache) return pending;
  let cached;
  cached = pending.catch(err => {
    if (pqcVerifyPromise === cached) pqcVerifyPromise = null;
    throw err;
  });
  pqcVerifyPromise = cached;
  return cached;
}

export function verifyDualSignatureV4(domain, rawPayloadBytes, sigObj, trust, pqc, options = {}) {
  return verifyDualSignatureV4With(pqc, domain, rawPayloadBytes, sigObj, trust, options);
}

export async function verifyTrustRotationV3(
  currentRawTrustBytes,
  currentTrust,
  rawRotationBytes,
  rotationSigObj,
  pqc,
  cryptoApi = globalThis.crypto,
) {
  return verifyTrustRotationV3With(
    pqc,
    currentRawTrustBytes,
    currentTrust,
    rawRotationBytes,
    rotationSigObj,
    cryptoApi,
  );
}

function normalizeRotationList(entries) {
  if (!entries || typeof entries !== 'object') return [];
  const raw = Array.isArray(entries.trust_rotations)
    ? entries.trust_rotations
    : entries.trust_rotation
      ? [entries.trust_rotation]
      : [];
  return raw.map(item => {
    if (!item || typeof item !== 'object') throw new Error('Invalid trust rotation entry.');
    const rawBytes = item.payloadBytes instanceof Uint8Array
      ? item.payloadBytes
      : typeof item.payload_b64 === 'string'
        ? decodeBase64UrlStrict(item.payload_b64)
        : null;
    if (!rawBytes || !item.signature) {
      throw new Error('Trust rotation entry must include payload_b64 and signature.');
    }
    return { rawBytes, signature: item.signature };
  });
}

function openOfflineDb(idb = globalThis.indexedDB) {
  if (!idb) {
    if (typeof window === 'undefined' && typeof WorkerGlobalScope === 'undefined') return Promise.resolve(null);
    return Promise.reject(new Error('IndexedDB is unavailable.'));
  }
  return new Promise((resolve, reject) => {
    const req = idb.open(OFFLINE_DB_NAME, OFFLINE_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(OFFLINE_STORE)) db.createObjectStore(OFFLINE_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => {
      req.onsuccess = () => req.result.close();
      reject(new Error('Opening the offline release database was blocked.'));
    };
  });
}

function localReadError(cause) {
  if (isLegacyProfileError(cause)) return cause;
  return Object.assign(
    new Error(`Local release storage failed (${cause?.message ?? cause}). Open recovery.`, { cause }),
    { errno: cause?.errno ?? 'EIO' },
  );
}

function validateOfflineState(cur) {
  if (cur === undefined) return cur;
  if (cur?.format === 'os.offline.state' && (cur.version === 1 || cur.version === 2)) {
    throw legacyProfileError(
      `offline_state_v${cur.version}`,
      `Legacy pre-PQC offline release profile detected (v${cur.version}). Open Stage 0 recovery to reset legacy profile.`,
    );
  }
  if (cur?.format !== 'os.offline.state' || cur.version !== OFFLINE_STATE_VERSION) {
    throw Object.assign(new Error('Unsupported offline release state format or version.'), { errno: 'EPROTONOSUPPORT' });
  }
  const hasGenerations = Boolean(cur.active || cur.previous || Object.keys(cur.generations ?? {}).length);
  if (cur.trustRoot === null && !hasGenerations) {
    return cur;
  }
  const tr = cur.trustRoot;
  if (tr?.trust?.format === 'os.trust' && tr.trust.version === 3) {
    throw new Error('Legacy v3 offline trust root rejected; v4 trust bundle required.');
  }
  if (
    !tr
    || typeof tr !== 'object'
    || typeof tr.rawTrustB64 !== 'string'
    || !tr.rawTrustB64
    || tr.trust?.format !== 'os.trust'
    || tr.trust?.version !== TRUST_VERSION
  ) {
    throw new Error('Invalid or missing offline trust root');
  }
  return cur;
}

async function readOfflineState(idb = globalThis.indexedDB) {
  let db;
  try {
    db = await openOfflineDb(idb);
    if (!db) return null;
    const record = await new Promise((resolve, reject) => {
      const tx = db.transaction(OFFLINE_STORE, 'readonly');
      const req = tx.objectStore(OFFLINE_STORE).get(OFFLINE_STATE_KEY);
      req.onerror = () => reject(req.error);
      tx.onerror = () => reject(tx.error ?? new Error('Failed to read offline release state'));
      tx.onabort = () => reject(tx.error ?? new Error('Offline release read aborted'));
      tx.oncomplete = () => resolve(req.result);
    });
    return validateOfflineState(record) ?? null;
  } catch (err) {
    throw localReadError(err);
  } finally {
    db?.close();
  }
}

/**
 * Explicitly clear pre-PQC legacy offline release state from IndexedDB, OPFS, and Cache Storage.
 * Only ever invoked on explicit user action ("Reset Legacy Profile" in Stage 0 recovery).
 */
export async function resetLegacyOfflineState({ idb = globalThis.indexedDB, storage = globalThis.navigator?.storage, cachesApi = globalThis.caches } = {}) {
  if (idb) {
    const db = await openOfflineDb(idb);
    try {
      await new Promise((resolve, reject) => {
        let tx;
        try {
          tx = db.transaction(OFFLINE_STORE, 'readwrite', { durability: 'strict' });
        } catch (err) {
          if (err?.name !== 'TypeError' && err?.name !== 'NotSupportedError') throw err;
          tx = db.transaction(OFFLINE_STORE, 'readwrite');
        }
        tx.objectStore(OFFLINE_STORE).delete(OFFLINE_STATE_KEY);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to clear legacy offline state.'));
        tx.onabort = () => reject(tx.error ?? new Error('Clearing legacy offline state aborted.'));
      });
    } finally {
      db.close();
    }
  }
  if (storage?.getDirectory) {
    try {
      const root = await storage.getDirectory();
      await root.removeEntry('os-releases', { recursive: true }).catch(() => {});
    } catch { /* ignore */ }
  }
  if (cachesApi?.keys && cachesApi?.delete) {
    try {
      const names = await cachesApi.keys();
      await Promise.all(
        names
          .filter(n => n.startsWith('os-release-v2:') || n.startsWith('os-release-v1:'))
          .map(n => cachesApi.delete(n).catch(() => {})),
      );
    } catch { /* ignore */ }
  }
}

/**
 * Zero-network Stage 0 offline lookup of an installed Release v3 generation (active or pinned).
 * Returns `{ releaseId, manifestBytes, signature, trust, rawTrustB64, state }` directly from OPFS + IDB
 * with ZERO outbound `fetch()` requests, or `null` if no generation is installed locally.
 */
export async function resolveOfflineInstalledRelease(preferredGeneration = null) {
  const state = await readOfflineState();
  const targetId = preferredGeneration || state?.active || null;
  if (targetId && HEX64.test(targetId)) {
    throw legacyProfileError(
      'legacy_pinned_generation',
      'Legacy pre-PQC pinned generation (SHA-256) detected. Open Stage 0 recovery to reset legacy profile.',
    );
  }
  if (!targetId || !HEX96.test(targetId)) return null;
  const local = await readLocalPinned(targetId, state);
  if (!local) return null;
  if (!state?.trustRoot?.trust) throw new Error('Local release has no trusted publisher. Open recovery.');
  return {
    releaseId: targetId,
    manifestBytes: local.bytes,
    signature: local.signature,
    trust: structuredClone(state.trustRoot.trust),
    rawTrustB64: state.trustRoot.rawTrustB64,
    state,
  };
}

async function persistRotatedTrustHead(expectedSnapshot, nextHead, idb = globalThis.indexedDB) {
  let db;
  try {
    db = await openOfflineDb(idb);
    if (!db) {
      return {
        committed: true,
        trustRoot: {
          format: 'os.trust.head',
          version: 3,
          rawTrustB64: nextHead.rawTrustB64,
          trust: nextHead.trust,
          minReleaseSeq: nextHead.trust.min_release_seq,
          requireExplicitSeq: nextHead.trust.min_release_seq > 0,
        },
      };
    }
    return await new Promise((resolve, reject) => {
      let tx;
      try {
        tx = db.transaction(OFFLINE_STORE, 'readwrite', { durability: 'strict' });
      } catch (err) {
        if (err?.name !== 'TypeError' && err?.name !== 'NotSupportedError') throw err;
        throw Object.assign(new Error('IndexedDB strict durability transactions are unsupported'), { errno: 'EOPNOTSUPP' });
      }
      if (tx.durability !== 'strict') {
        try { tx.abort(); } catch {}
        throw Object.assign(new Error('IndexedDB strict durability transactions are unsupported'), { errno: 'EOPNOTSUPP' });
      }
      const store = tx.objectStore(OFFLINE_STORE);
      let result = { committed: false, trustRoot: null };
      const getReq = store.get(OFFLINE_STATE_KEY);
      getReq.onsuccess = () => {
        try {
          const cur = validateOfflineState(getReq.result);
          const currentRoot = cur?.trustRoot ?? null;
          // B3: Strict compare-and-swap on observed (epoch, exact rawTrustB64), including absent state.
          if (!matchesTrustSnapshot(currentRoot, expectedSnapshot)) {
            result = { committed: false, trustRoot: currentRoot };
            return;
          }
          if (!cur) {
            result = { committed: false, trustRoot: null };
            return;
          }
          const updated = currentRoot
            ? {
                ...currentRoot,
                format: 'os.trust.head',
                version: 3,
                rawTrustB64: nextHead.rawTrustB64,
                trust: nextHead.trust,
                minReleaseSeq: Math.max(currentRoot.minReleaseSeq || 0, nextHead.trust.min_release_seq),
                requireExplicitSeq: Boolean(currentRoot.requireExplicitSeq) || nextHead.trust.min_release_seq > 0,
              }
            : {
                format: 'os.trust.head',
                version: 3,
                rawTrustB64: nextHead.rawTrustB64,
                trust: nextHead.trust,
                minReleaseSeq: nextHead.trust.min_release_seq,
                requireExplicitSeq: nextHead.trust.min_release_seq > 0,
              };
          cur.trustRoot = updated;
          cur.revision = (cur.revision || 0) + 1;
          result = { committed: true, trustRoot: updated };
          store.put(cur, OFFLINE_STATE_KEY);
        } catch (err) {
          reject(err);
          try { tx.abort(); } catch {}
        }
      };
      getReq.onerror = () => reject(getReq.error);
      tx.oncomplete = () => {
        if (result.committed && result.trustRoot?.rawTrustB64 && typeof BroadcastChannel === 'function') {
          try {
            const ch = new BroadcastChannel('os-trust-sync');
            ch.postMessage({
              type: 'trust-updated',
              epoch: result.trustRoot.trust?.epoch ?? null,
              rawTrustB64: result.trustRoot.rawTrustB64,
            });
            ch.close();
          } catch { /* best-effort cross-tab broadcast */ }
        }
        resolve(result);
      };
      tx.onerror = () => reject(tx.error ?? new Error('Failed to persist rotated trust head.'));
      tx.onabort = () => reject(tx.error ?? new Error('Trust rotation persistence aborted.'));
    });
  } catch (err) {
    throw localReadError(err);
  } finally {
    db?.close();
  }
}

async function reconcileAnchoredTrustOnline(
  initialProfileRoot,
  entries,
  pqc,
  cryptoApi = globalThis.crypto,
  idb = globalThis.indexedDB,
) {
  let currentRoot = initialProfileRoot;
  const rotations = normalizeRotationList(entries);

  for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
    if (!currentRoot?.rawTrustB64 || !currentRoot?.trust) {
      throw new Error('Stored offline trust root is missing or invalid.');
    }
    let headBytes = decodeBase64UrlStrict(currentRoot.rawTrustB64);
    let headTrust = validateTrustV3(parseStrictJsonBytes(headBytes, 'stored os.trust v3'), pqc);
    if (!trustsEqual(headTrust, validateTrustV3(currentRoot.trust, pqc))) {
      throw new Error('Stored offline trust root raw bytes mismatch.');
    }
    const expectedSnapshot = {
      absent: false,
      epoch: headTrust.epoch,
      rawTrustB64: currentRoot.rawTrustB64,
    };
    let headB64 = currentRoot.rawTrustB64;
    let rotated = false;

    // H5: Idempotent suffix selection over exact committed raw bytes.
    const suffix = await selectIdempotentRotationSuffix(headBytes, headTrust, rotations, cryptoApi);
    for (const rot of suffix) {
      const step = await verifyTrustRotationV3(headBytes, headTrust, rot.rawBytes, rot.signature, pqc, cryptoApi);
      headBytes = step.rawTrustBytes;
      headB64 = step.rawTrustB64;
      headTrust = step.trust;
      rotated = true;
    }

    // Strictly reject ANY unsigned trust mutation from `/boot/entries` (Opus H9 / Codex B6).
    if (entries.trust_b64 !== undefined) {
      if (typeof entries.trust_b64 !== 'string' || !entries.trust_b64) {
        throw new Error('Invalid trust_b64 in boot entries.');
      }
      const incRawBytes = decodeBase64UrlStrict(entries.trust_b64);
      const incRawTrust = validateTrustV3(parseStrictJsonBytes(incRawBytes, 'boot entries trust_b64'), pqc);
      if (!trustsEqual(incRawTrust, headTrust)) {
        throw new Error('Unsigned trust mutation rejected: trust updates require a dual-signed os.trust.rotation.v3.');
      }
    }
    if (entries.trust !== undefined) {
      const incomingTrust = validateTrustV3(entries.trust, pqc);
      if (!trustsEqual(incomingTrust, headTrust)) {
        throw new Error('Unsigned trust mutation rejected: trust updates require a dual-signed os.trust.rotation.v3.');
      }
    }
    if (entries.min_release_seq !== undefined) {
      if (!isStrictU64Field(entries, 'min_release_seq')) {
        throw new Error('Invalid min_release_seq in boot entries.');
      }
      if (entries.min_release_seq > headTrust.min_release_seq) {
        throw new Error('Unsigned min_release_seq mutation rejected: update min_release_seq via dual-signed os.trust.rotation.v3.');
      }
    }

    if (!rotated) {
      // B3: Re-read committed IDB head even on no-rotation paths so we never authorize
      // against a stale pre-await trust snapshot after a concurrent tab committed a new head!
      if (idb) {
        const latestRoot = (await readOfflineState(idb))?.trustRoot ?? null;
        if (!matchesTrustSnapshot(latestRoot, expectedSnapshot)) {
          if (!latestRoot) {
            throw new Error('Anchored offline trust root was removed concurrently during reconciliation.');
          }
          currentRoot = latestRoot;
          continue;
        }
        return { profileRoot: latestRoot ?? currentRoot, trust: headTrust, rawTrustB64: headB64, rotated: false };
      }
      return { profileRoot: currentRoot, trust: headTrust, rawTrustB64: headB64, rotated: false };
    }

    const cas = await persistRotatedTrustHead(expectedSnapshot, { rawTrustB64: headB64, trust: headTrust }, idb);
    if (cas.committed) {
      return { profileRoot: cas.trustRoot, trust: headTrust, rawTrustB64: headB64, rotated: true };
    }
    // B3: CAS conflict — reload committed root and re-verify against it; NEVER return stale candidate trust!
    if (!cas.trustRoot) {
      throw new Error('Anchored offline trust root was removed concurrently during rotation.');
    }
    currentRoot = cas.trustRoot;
  }
  throw new Error('Concurrent trust root update conflict; retry.');
}

async function readLocalPinned(id, state) {
  try {
    const storage = globalThis.navigator?.storage;
    let relDir;
    if (storage?.getDirectory) {
      const root = await storage.getDirectory();
      try {
        relDir = await (await (await root.getDirectoryHandle('os-releases')).getDirectoryHandle('releases')).getDirectoryHandle(id);
      } catch (err) {
        if (err.name !== 'NotFoundError') throw err;
      }
    }
    if (!relDir) {
      if (state?.active === id || state?.previous === id || Object.hasOwn(state?.generations ?? {}, id)) {
        throw new Error('Installed release files are missing');
      }
      return null;
    }
    const read = async name => new Uint8Array(await (await (await relDir.getFileHandle(name)).getFile()).arrayBuffer());
    const [bytes, sigBytes] = await Promise.all([read('manifest.json'), read('signature.json')]);
    return {
      bytes,
      manifest: parseStrictJsonBytes(bytes, 'local release manifest'),
      signature: parseStrictJsonBytes(sigBytes, 'local release signature'),
    };
  } catch (err) {
    throw localReadError(err);
  }
}

function validateBootEntriesHeader(entries) {
  if (
    !entries
    || typeof entries !== 'object'
    || Array.isArray(entries)
    || entries.format !== 'os.boot'
    || !isStrictU32Field(entries, 'version') || entries.version !== RELEASE_VERSION
    || !isStrictU32Field(entries, 'protocol') || entries.protocol !== PROTOCOL_VERSION
    || !isStrictU32Field(entries, 'schema') || entries.schema !== SCHEMA_VERSION
  ) {
    throw new Error('The authority is incompatible with this release.');
  }
}

function validateReleaseMetadataV4(release) {
  try {
    assertPlainObjectWithKeys(
      release,
      [
        'format', 'version', 'name', 'loader',
        'boot', 'initramfs', 'root_template', 'base', 'sysext', 'confext',
        'protocol', 'schema', 'kernel_descriptor_sha384', 'initramfs_descriptor_sha384', 'provenance',
      ],
      ['release_seq'],
      'os.release v4',
    );
    if (release.format === 'os.release' && isStrictU32Field(release, 'version') && release.version === 3) {
      throw new Error('Legacy v3 release manifest rejected; v4 required.');
    }
    if (release.format !== 'os.release' || !isStrictU32Field(release, 'version') || release.version !== RELEASE_VERSION) {
      throw new Error(`Unsupported release format/version (${release.format} v${release.version}).`);
    }
    if (typeof release.name !== 'string' || !release.name || release.name.length > 128 || release.name.includes('\0')) {
      throw new Error('Invalid release name.');
    }
    validateVersionRange(release.protocol, PROTOCOL_VERSION, 'protocol');
    validateVersionRange(release.schema, SCHEMA_VERSION, 'schema');
    validateProvenance(release.provenance, 'release provenance');
    if (typeof release.kernel_descriptor_sha384 !== 'string' || !HEX96.test(release.kernel_descriptor_sha384)) {
      throw new Error('Invalid kernel_descriptor_sha384.');
    }
    if (typeof release.initramfs_descriptor_sha384 !== 'string' || !HEX96.test(release.initramfs_descriptor_sha384)) {
      throw new Error('Invalid initramfs_descriptor_sha384.');
    }
    extractReleaseSeq(release);
    const loader = release.loader;
    assertPlainObjectWithKeys(
      loader,
      [
        'entry', 'client_kernel_js', 'client_kernel_wasm', 'client_kernel_sha384',
        'pqc_verify_js', 'pqc_verify_wasm', 'pqc_verify_sha384', 'host_adapter',
      ],
      [],
      'release loader',
    );
    for (const field of ['entry', 'client_kernel_js', 'client_kernel_wasm', 'pqc_verify_js', 'pqc_verify_wasm']) {
      if (!validAssetPath(loader[field])) {
        throw new Error(`Invalid loader.${field}.`);
      }
    }
    if (typeof loader.client_kernel_sha384 !== 'string' || !HEX96.test(loader.client_kernel_sha384)) {
      throw new Error('Invalid loader.client_kernel_sha384.');
    }
    if (typeof loader.pqc_verify_sha384 !== 'string' || !HEX96.test(loader.pqc_verify_sha384)) {
      throw new Error('Invalid loader.pqc_verify_sha384.');
    }
    validateVersionRange(loader.host_adapter, HOST_ADAPTER_VERSION, 'host_adapter');
    if (!Array.isArray(release.sysext) || !Array.isArray(release.confext) || release.sysext.length + release.confext.length > 32) {
      throw new Error('Invalid release extension lists.');
    }
    const all = [release.boot, release.initramfs, release.root_template, release.base, ...release.sysext, ...release.confext];
    const seen = new Set();
    for (const id of all) {
      if (typeof id !== 'string' || !HEX96.test(id)) throw new Error('Invalid image digest in release.');
      if (seen.has(id)) throw new Error('Duplicate image digest in release.');
      seen.add(id);
    }
  } catch (err) {
    throw new Error(`Incompatible release metadata: ${err.message}`, { cause: err });
  }
}

function validateWasmDescriptorCommon(desc, allowedKinds, label) {
  const kinds = Array.isArray(allowedKinds) ? allowedKinds : [allowedKinds];
  assertPlainObjectWithKeys(
    desc,
    ['abi_version', 'kind', 'name', 'version', 'architecture', 'wasm_path', 'sha384'],
    ['initramfs', 'initramfs_sha384', 'default_cmdline', 'expected_root_sha384', 'expected_root_kind', 'capabilities'],
    label,
  );
  if (!isStrictU32Field(desc, 'abi_version') || desc.abi_version !== KERNEL_ABI_VERSION) {
    throw new Error(`Unsupported ${label} ABI version ${desc.abi_version} (expected ${KERNEL_ABI_VERSION}).`);
  }
  if (!kinds.includes(desc.kind)) {
    throw new Error(`Unsupported ${label} kind '${desc.kind}' (expected ${kinds.map(k => `'${k}'`).join(' or ')}).`);
  }
  if (typeof desc.name !== 'string' || !desc.name.trim()) {
    throw new Error(`${label} missing name.`);
  }
  if (typeof desc.version !== 'string') {
    throw new Error(`Invalid ${label} version.`);
  }
  if (desc.architecture !== 'wasm32') {
    throw new Error(`Unsupported ${label} architecture '${desc.architecture}' (expected 'wasm32').`);
  }
  if (typeof desc.wasm_path !== 'string' || !desc.wasm_path.trim()) {
    throw new Error(`${label} missing wasm_path.`);
  }
  if (typeof desc.sha384 !== 'string' || !HEX96.test(desc.sha384)) {
    throw new Error(`${label} missing valid 96-hex sha384 digest.`);
  }
  if (desc.initramfs !== undefined && desc.initramfs !== null && typeof desc.initramfs !== 'string') {
    throw new Error(`Invalid ${label} initramfs path.`);
  }
  if ((desc.initramfs !== undefined && desc.initramfs !== null) || desc.kind === KERNEL_KIND_UKI) {
    if (typeof desc.initramfs_sha384 !== 'string' || !HEX96.test(desc.initramfs_sha384)) {
      throw new Error(`${label} with initramfs or UKI kind requires valid 96-hex initramfs_sha384.`);
    }
  } else if (desc.initramfs_sha384 !== undefined && desc.initramfs_sha384 !== null) {
    if (typeof desc.initramfs_sha384 !== 'string' || !HEX96.test(desc.initramfs_sha384)) {
      throw new Error(`${label} has invalid initramfs_sha384.`);
    }
  }
  if (desc.default_cmdline !== undefined && desc.default_cmdline !== null) {
    if (!validBootCmdline(desc.default_cmdline)) {
      throw new Error(`${label} default_cmdline contains NUL/control characters or exceeds max length.`);
    }
  }
  if (desc.expected_root_sha384 !== undefined && desc.expected_root_sha384 !== null) {
    if (typeof desc.expected_root_sha384 !== 'string' || !HEX96.test(desc.expected_root_sha384)) {
      throw new Error(`${label} expected_root_sha384 must be a 96-character lowercase hex SHA-384 digest.`);
    }
  }
  if (desc.expected_root_kind !== undefined && desc.expected_root_kind !== null) {
    if (
      desc.expected_root_kind !== EXPECTED_ROOT_KIND_ROOT_TEMPLATE
      && desc.expected_root_kind !== EXPECTED_ROOT_KIND_COWFS_ROOT
    ) {
      throw new Error(`Unsupported ${label} expected_root_kind '${desc.expected_root_kind}'.`);
    }
    if (desc.expected_root_sha384 === undefined || desc.expected_root_sha384 === null) {
      throw new Error(`${label} expected_root_kind requires expected_root_sha384.`);
    }
  }
  if (desc.capabilities !== undefined) {
    if (!Array.isArray(desc.capabilities) || !desc.capabilities.every(c => typeof c === 'string')) {
      throw new Error(`Invalid ${label} capabilities.`);
    }
  }
  return desc;
}

function rejectRawWasmDescriptor(bytes, label) {
  if (
    bytes.byteLength >= 4
    && bytes[0] === 0x00
    && bytes[1] === 0x61
    && bytes[2] === 0x73
    && bytes[3] === 0x6d
  ) {
    throw new Error(`Unsigned raw WASM ${label} binaries are rejected; provide a signed JSON descriptor.`);
  }
}

async function verifyKernelDescriptorV4Bytes(
  kernelBytes,
  kernelSigBytes,
  release,
  trust,
  pqc,
  cryptoApi = globalThis.crypto,
  options = {},
) {
  rejectRawWasmDescriptor(kernelBytes, 'kernel');
  if (await sha384Hex(kernelBytes, cryptoApi) !== release.kernel_descriptor_sha384) {
    throw new Error('Kernel descriptor SHA-384 digest does not match release.kernel_descriptor_sha384.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const kernelSigText = decoder.decode(kernelSigBytes);
  const kernelSigObj = parseStrictJsonText(kernelSigText, 'kernel.sig');
  verifyDualSignatureV4(
    SIGNING_DOMAIN_KERNEL_V4,
    kernelBytes,
    kernelSigObj,
    trust,
    pqc,
    { nowSec: resolveNowSec(options) },
  );
  const kernelText = decoder.decode(kernelBytes);
  const desc = validateWasmDescriptorCommon(
    parseStrictJsonText(kernelText, 'kernel.json'),
    [KERNEL_KIND_KERNEL, KERNEL_KIND_UKI],
    'kernel descriptor',
  );
  if (desc.sha384 !== release.loader.client_kernel_sha384) {
    throw new Error('Kernel descriptor sha384 does not match release.loader.client_kernel_sha384.');
  }
  if (typeof desc.initramfs_sha384 !== 'string' || desc.initramfs_sha384 !== release.initramfs) {
    throw new Error('Kernel descriptor initramfs_sha384 does not match release.initramfs.');
  }
  const expectedRoot = options.expectedRootSha384 ?? release.root_template;
  if (
    desc.expected_root_sha384 !== undefined
    && desc.expected_root_sha384 !== null
    && desc.expected_root_kind !== EXPECTED_ROOT_KIND_COWFS_ROOT
  ) {
    if (typeof expectedRoot !== 'string' || !HEX96.test(expectedRoot)) {
      throw new Error('Invalid expected root SHA-384 digest.');
    }
    if (desc.expected_root_sha384 !== expectedRoot) {
      throw new Error('Kernel descriptor expected_root_sha384 does not match release root image digest.');
    }
  }
  return { kernelText, kernelSigText, kernelDesc: desc };
}

async function verifyInitramfsDescriptorV4Bytes(
  initramfsBytes,
  initramfsSigBytes,
  release,
  trust,
  pqc,
  cryptoApi = globalThis.crypto,
  options = {},
) {
  rejectRawWasmDescriptor(initramfsBytes, 'initramfs');
  if (await sha384Hex(initramfsBytes, cryptoApi) !== release.initramfs_descriptor_sha384) {
    throw new Error('Initramfs descriptor SHA-384 digest does not match release.initramfs_descriptor_sha384.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const initramfsSigText = decoder.decode(initramfsSigBytes);
  const initramfsSigObj = parseStrictJsonText(initramfsSigText, 'initramfs.sig');
  verifyDualSignatureV4(
    SIGNING_DOMAIN_KERNEL_V4,
    initramfsBytes,
    initramfsSigObj,
    trust,
    pqc,
    { nowSec: resolveNowSec(options) },
  );
  const initramfsDescText = decoder.decode(initramfsBytes);
  const desc = validateWasmDescriptorCommon(
    parseStrictJsonText(initramfsDescText, 'initramfs.json'),
    KERNEL_KIND_INITRAMFS,
    'initramfs descriptor',
  );
  if (desc.sha384 !== release.initramfs) {
    throw new Error('Initramfs descriptor sha384 does not match release.initramfs.');
  }
  return { initramfsDescText, initramfsSigText, initramfsDesc: desc };
}

/**
 * Re-verify cached Release v4 artifacts (manifest, dual signature, kernel/UKI & initramfs descriptors,
 * signed min_release_seq floor, and revocations) strictly against a freshly read committed
 * Trust v4 JSON bundle (H1 warm-reboot check for online boots).
 */
export async function verifyReleaseArtifactsAgainstTrust({
  releaseId: targetReleaseId,
  releaseText,
  releaseSigText,
  kernelText = null,
  kernelSigText = null,
  initramfsDescText = null,
  initramfsSigText = null,
  trustText,
  options = {},
}) {
  if (!isReleaseId(targetReleaseId)) throw new Error('Invalid Release v4 digest identifier.');
  if (typeof trustText !== 'string' || !trustText) throw new Error('Missing committed trust bundle.');
  if (typeof releaseText !== 'string' || !releaseText || typeof releaseSigText !== 'string' || !releaseSigText) {
    throw new Error('Missing release manifest or signature for re-verification.');
  }
  const nowSec = resolveNowSec(options);
  const pqc = await loadPqcVerify(options);
  const encoder = new TextEncoder();
  const trustBytes = encoder.encode(trustText);
  const trust = validateTrustV4(parseStrictJsonBytes(trustBytes, 'committed os.trust v4'), pqc);
  const releaseBytes = encoder.encode(releaseText);
  if (await sha384Hex(releaseBytes) !== targetReleaseId) {
    throw new Error('Release digest mismatch.');
  }
  const sigObj = parseStrictJsonText(releaseSigText, 'release signature');
  verifyDualSignatureV4(
    SIGNING_DOMAIN_RELEASE_V4,
    releaseBytes,
    sigObj,
    trust,
    pqc,
    { nowSec },
  );
  const release = parseStrictJsonBytes(releaseBytes, 'release manifest');
  validateReleaseMetadataV4(release);
  const explicitSeq = extractReleaseSeq(release);
  checkTrustMinReleaseSeq(trust, explicitSeq);
  if (kernelText !== null || kernelSigText !== null) {
    if (typeof kernelText !== 'string' || typeof kernelSigText !== 'string') {
      throw new Error('Missing kernel descriptor or signature.');
    }
    await verifyKernelDescriptorV4Bytes(
      encoder.encode(kernelText),
      encoder.encode(kernelSigText),
      release,
      trust,
      pqc,
      globalThis.crypto,
      { ...options, nowSec },
    );
  }
  if (initramfsDescText !== null || initramfsSigText !== null) {
    if (typeof initramfsDescText !== 'string' || typeof initramfsSigText !== 'string') {
      throw new Error('Missing initramfs descriptor or signature.');
    }
    await verifyInitramfsDescriptorV4Bytes(
      encoder.encode(initramfsDescText),
      encoder.encode(initramfsSigText),
      release,
      trust,
      pqc,
      globalThis.crypto,
      { ...options, nowSec },
    );
  }
  return { release, trust, explicitSeq };
}

/**
 * B2 + B3 + F1: Stage 0 online Release v4 authentication BEFORE instantiating `client_kernel_bg.wasm`.
 * Fetches `/boot/entries`, `manifest.json`, `signature.json`, `kernel.{json,sig}`, and
 * `initramfs.{json,sig}` FIRST, then reconciles/CASes against the latest committed IDB trust head
 * and verifies every mandatory dual signature (ML-DSA-87 + SLH-DSA-SHA2-256s), descriptor/UKI
 * binding, and signed `min_release_seq` floor.
 */
export async function authenticateOnlineReleaseV4(targetReleaseId, options = {}) {
  if (!isReleaseId(targetReleaseId)) {
    throw new Error('Invalid Release v4 digest identifier.');
  }
  const nowSec = resolveNowSec(options);
  const fetchFn = options.fetch ?? globalThis.fetch;
  const idb = options.indexedDB !== undefined ? options.indexedDB : globalThis.indexedDB;

  const fetchCapped = async (path, label) => {
    const response = await fetchFn(path, { cache: 'no-store' });
    if (!response.ok) throw new Error(`Failed to fetch ${path} (HTTP ${response.status}).`);
    return readResponseBytesCapped(response, MANIFEST_MAX, label);
  };

  // W3/W4: Parallelize `loadPqcVerify()` alongside all 7 independent online metadata fetches
  // BEFORE reading/reconciling IDB trust so concurrent commits during network I/O are observed
  // cleanly in the post-await trust verification loop!
  const [
    pqc,
    entriesBytes,
    manifestBytes,
    sigBytes,
    kernelBytes,
    kernelSigBytes,
    initramfsDescBytes,
    initramfsSigBytes,
  ] = await Promise.all([
    loadPqcVerify(options),
    fetchCapped('/boot/entries', '/boot/entries'),
    fetchCapped(`/boot/releases/${targetReleaseId}/manifest.json`, 'release manifest'),
    fetchCapped(`/boot/releases/${targetReleaseId}/signature.json`, 'release signature'),
    fetchCapped(`/boot/releases/${targetReleaseId}/kernel.json`, 'kernel descriptor'),
    fetchCapped(`/boot/releases/${targetReleaseId}/kernel.sig`, 'kernel signature'),
    fetchCapped(`/boot/releases/${targetReleaseId}/initramfs.json`, 'initramfs descriptor'),
    fetchCapped(`/boot/releases/${targetReleaseId}/initramfs.sig`, 'initramfs signature'),
  ]);

  const entries = parseStrictJsonBytes(entriesBytes, '/boot/entries');
  validateBootEntriesHeader(entries);

  if (await sha384Hex(manifestBytes) !== targetReleaseId) {
    throw new Error('Release digest mismatch.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const releaseText = decoder.decode(manifestBytes);
  const releaseSigText = decoder.decode(sigBytes);
  const signature = parseStrictJsonText(releaseSigText, 'release signature');

  for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
    const latestState = idb ? await readOfflineState(idb) : null;
    let profileRoot = latestState?.trustRoot ?? null;
    let effectiveTrust;
    let rawTrustB64;
    let committedSnap;

    if (profileRoot) {
      const reconciled = await reconcileAnchoredTrustOnline(profileRoot, entries, pqc, globalThis.crypto, idb);
      profileRoot = reconciled.profileRoot;
      effectiveTrust = reconciled.trust;
      rawTrustB64 = reconciled.rawTrustB64;
      committedSnap = trustSnapshot(profileRoot);
    } else {
      if (!entries.trust) throw new Error('Release publisher is not trusted.');
      if (typeof entries.trust_b64 !== 'string' || !entries.trust_b64) {
        throw new Error('Boot entries missing required trust_b64.');
      }
      const rawBytes = decodeBase64UrlStrict(entries.trust_b64);
      const parsedRaw = validateTrustV4(parseStrictJsonBytes(rawBytes, 'boot entries trust_b64'), pqc);
      effectiveTrust = validateTrustV4(entries.trust, pqc);
      if (!trustsEqual(parsedRaw, effectiveTrust)) {
        throw new Error('Boot entries trust_b64 does not match trust object.');
      }
      rawTrustB64 = entries.trust_b64;
      committedSnap = { absent: true, epoch: null, rawTrustB64: null };
    }

    verifyDualSignatureV4(
      SIGNING_DOMAIN_RELEASE_V4,
      manifestBytes,
      signature,
      effectiveTrust,
      pqc,
      { nowSec },
    );
    const release = parseStrictJsonText(releaseText, 'release manifest');
    validateReleaseMetadataV4(release);
    const explicitSeq = extractReleaseSeq(release);
    checkTrustMinReleaseSeq(effectiveTrust, explicitSeq);

    const profileFloor = Number.isSafeInteger(profileRoot?.minReleaseSeq) && profileRoot.minReleaseSeq >= 0
      ? profileRoot.minReleaseSeq
      : 0;
    const requireLocalExplicitSeq = Boolean(profileRoot?.requireExplicitSeq) || profileFloor > 0;
    if (explicitSeq !== null) {
      if (explicitSeq < profileFloor) {
        throw new Error(`Release downgrade refused (seq ${explicitSeq} < minReleaseSeq ${profileFloor}).`);
      }
    } else if (requireLocalExplicitSeq) {
      throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
    }

    const { kernelText, kernelSigText, kernelDesc } = await verifyKernelDescriptorV4Bytes(
      kernelBytes,
      kernelSigBytes,
      release,
      effectiveTrust,
      pqc,
      globalThis.crypto,
      { ...options, nowSec },
    );
    const { initramfsDescText, initramfsSigText, initramfsDesc } = await verifyInitramfsDescriptorV4Bytes(
      initramfsDescBytes,
      initramfsSigBytes,
      release,
      effectiveTrust,
      pqc,
      globalThis.crypto,
      { ...options, nowSec },
    );

    let committedTrustRawB64 = null;
    if (idb) {
      const afterRoot = (await readOfflineState(idb))?.trustRoot ?? null;
      if (!matchesTrustSnapshot(afterRoot, committedSnap)) {
        continue;
      }
      committedTrustRawB64 = afterRoot?.rawTrustB64 ?? null;
    }

    const trustText = decoder.decode(decodeBase64UrlStrict(rawTrustB64));
    return {
      releaseId: targetReleaseId,
      release,
      trust: effectiveTrust,
      trustText,
      committedTrustRawB64,
      releaseText,
      releaseSigText,
      kernelText,
      kernelSigText,
      kernelDesc,
      initramfsDescText,
      initramfsSigText,
      initramfsDesc,
    };
  }
  throw new Error('Concurrent trust root update conflict; retry.');
}

export async function authenticateOnlineReleaseV3(targetReleaseId, options = {}) {
  return authenticateOnlineReleaseV4(targetReleaseId, options);
}

/**
 * Explicitly apply any dual-signed `os.trust.rotation.v3` updates published by `/boot/entries`
 * AFTER Stage 2 boot when online. NEVER mutates keys, revocations, or `min_release_seq` from
 * unsigned `/boot/entries` fields (Opus H9 / Codex B6).
 */
export async function refreshOnlineTrustRoot(options = {}) {
  if (globalThis.navigator?.onLine === false) return null;
  const res = await fetch('/boot/entries', { cache: 'no-store' });
  if (res.status === 503) {
    throw new Error('Release publisher is not trusted.');
  }
  if (!res.ok) return null;
  const entriesBytes = await readResponseBytesCapped(res, MANIFEST_MAX, '/boot/entries');
  const liveEntries = parseStrictJsonBytes(entriesBytes, '/boot/entries');
  validateBootEntriesHeader(liveEntries);
  const pqc = await loadPqcVerify(options);
  const state = await readOfflineState();
  if (!state?.trustRoot) return null;
  const { profileRoot } = await reconcileAnchoredTrustOnline(state.trustRoot, liveEntries, pqc);
  return profileRoot;
}

let checking = null;
export function verifyRelease(options = {}) {
  if (legacyUrlMatch) {
    return Promise.reject(legacyProfileError(
      'legacy_release_url',
      'Legacy pre-PQC SHA-256 release URL is unsupported. Open Stage 0 recovery to reset legacy profile.',
    ));
  }
  if (releaseId === 'legacy') return Promise.resolve();
  if (checking) return checking;
  let pending;
  pending = (async () => {
    const nowSec = resolveNowSec(options);
    // B1 + W3/W4: NEVER derive the verifier digest from an unverified manifest or mutable IDB
    // generation metadata; load compile-time-pinned `pqc-verify` concurrently with local state/OPFS probe!
    const [{ initialState, local }, pqc] = await Promise.all([
      readOfflineState().then(async state => ({
        initialState: state,
        local: await readLocalPinned(releaseId, state),
      })),
      loadPqcVerify(options),
    ]);

    if (local) {
      const { bytes, signature, manifest: release } = local;
      if (await sha384Hex(bytes) !== releaseId) {
        throw new Error('Release digest mismatch.');
      }

      // B3: Re-read IDB after loadPqcVerify so local verification ALWAYS uses the latest
      // committed trust head; if the committed IDB record disappeared, fail closed!
      const state = await readOfflineState();
      const profileRoot = state?.trustRoot ?? null;
      if (!profileRoot?.trust || !profileRoot?.rawTrustB64) {
        throw new Error('Local release has no trusted publisher. Open recovery.');
      }
      const rawTrustBytes = decodeBase64UrlStrict(profileRoot.rawTrustB64);
      const parsedRawTrust = validateTrustV4(parseStrictJsonBytes(rawTrustBytes, 'stored os.trust v4'), pqc);
      const effectiveTrust = validateTrustV4(profileRoot.trust, pqc);
      if (!trustsEqual(parsedRawTrust, effectiveTrust)) {
        throw new Error('Stored offline trust root raw bytes mismatch.');
      }
      verifyDualSignatureV4(
        SIGNING_DOMAIN_RELEASE_V4,
        bytes,
        signature,
        effectiveTrust,
        pqc,
        { nowSec },
      );
      validateReleaseMetadataV4(release);
      const explicitSeq = extractReleaseSeq(release);
      checkTrustMinReleaseSeq(effectiveTrust, explicitSeq);

      const profileFloor = Number.isSafeInteger(profileRoot?.minReleaseSeq) && profileRoot.minReleaseSeq >= 0
        ? profileRoot.minReleaseSeq
        : 0;
      const requireLocalExplicitSeq = Boolean(profileRoot?.requireExplicitSeq) || profileFloor > 0;
      const isVerifiedLocalGeneration = Boolean(
        state
        && (state.active === releaseId || state.previous === releaseId)
        && state.generations?.[releaseId]?.healthy === true,
      );
      if (!isVerifiedLocalGeneration) {
        if (explicitSeq !== null) {
          if (explicitSeq < profileFloor) {
            throw new Error(`Release downgrade refused (seq ${explicitSeq} < minReleaseSeq ${profileFloor}).`);
          }
        } else if (requireLocalExplicitSeq) {
          throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
        }
      }
      return;
    }

    // Online path: perform ALL network fetches concurrently FIRST so B3 checks against the latest
    // committed IDB trust head AFTER awaiting network I/O (never authorizing against a stale head!).
    const get = async path => {
      const response = await fetch(path, { cache: 'no-store' });
      if (!response.ok) throw new Error('The release is unavailable. Open recovery.');
      return response;
    };
    const [entriesBytes, bytes, sigBytes] = await Promise.all([
      get('/boot/entries').then(r => readResponseBytesCapped(r, MANIFEST_MAX, '/boot/entries')),
      get(`/boot/releases/${releaseId}/manifest.json`).then(r => readResponseBytesCapped(r, MANIFEST_MAX, 'release manifest')),
      get(`/boot/releases/${releaseId}/signature.json`).then(r => readResponseBytesCapped(r, MANIFEST_MAX, 'release signature')),
    ]);
    const entries = parseStrictJsonBytes(entriesBytes, '/boot/entries');
    validateBootEntriesHeader(entries);
    const signature = parseStrictJsonBytes(sigBytes, 'release signature');
    if (await sha384Hex(bytes) !== releaseId) {
      throw new Error('Release digest mismatch.');
    }

    const hasIdb = Boolean(globalThis.indexedDB);
    for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
      const latestState = hasIdb ? await readOfflineState() : initialState;
      let profileRoot = latestState?.trustRoot ?? null;
      let effectiveTrust;
      let committedSnap;

      if (profileRoot) {
        const reconciled = await reconcileAnchoredTrustOnline(profileRoot, entries, pqc);
        profileRoot = reconciled.profileRoot;
        effectiveTrust = reconciled.trust;
        committedSnap = trustSnapshot(profileRoot);
      } else {
        if (!entries.trust) throw new Error('Release publisher is not trusted.');
        if (typeof entries.trust_b64 !== 'string' || !entries.trust_b64) {
          throw new Error('Boot entries missing required trust_b64.');
        }
        const rawBytes = decodeBase64UrlStrict(entries.trust_b64);
        const parsedRaw = validateTrustV4(parseStrictJsonBytes(rawBytes, 'boot entries trust_b64'), pqc);
        effectiveTrust = validateTrustV4(entries.trust, pqc);
        if (!trustsEqual(parsedRaw, effectiveTrust)) {
          throw new Error('Boot entries trust_b64 does not match trust object.');
        }
        committedSnap = { absent: true, epoch: null, rawTrustB64: null };
      }

      verifyDualSignatureV4(
        SIGNING_DOMAIN_RELEASE_V4,
        bytes,
        signature,
        effectiveTrust,
        pqc,
        { nowSec },
      );

      const release = parseStrictJsonBytes(bytes, 'release manifest');
      validateReleaseMetadataV4(release);
      const explicitSeq = extractReleaseSeq(release);

      // H1: Unconditionally enforce the signed trust min_release_seq floor everywhere.
      checkTrustMinReleaseSeq(effectiveTrust, explicitSeq);

      const profileFloor = Number.isSafeInteger(profileRoot?.minReleaseSeq) && profileRoot.minReleaseSeq >= 0
        ? profileRoot.minReleaseSeq
        : 0;
      const requireLocalExplicitSeq = Boolean(profileRoot?.requireExplicitSeq) || profileFloor > 0;
      if (explicitSeq !== null) {
        if (explicitSeq < profileFloor) {
          throw new Error(`Release downgrade refused (seq ${explicitSeq} < minReleaseSeq ${profileFloor}).`);
        }
      } else if (requireLocalExplicitSeq) {
        throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
      }

      // B3: Re-read committed IDB head after authorization to confirm no concurrent tab committed
      // or rotated a trust head while we verified.
      if (hasIdb) {
        const afterRoot = (await readOfflineState())?.trustRoot ?? null;
        if (!matchesTrustSnapshot(afterRoot, committedSnap)) {
          continue;
        }
      }
      return;
    }
    throw new Error('Concurrent trust root update conflict; retry.');
  })().catch(err => {
    if (checking === pending) checking = null;
    throw err;
  });
  checking = pending;
  return pending;
}
