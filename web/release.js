// The document/Worker URL pins the entire generation. A digest selects an approved
// filesystem view; it never authenticates a process or grants additional authority.
const HEX96 = /^[a-f0-9]{96}$/;
const HEX64 = /^[a-f0-9]{64}$/;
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
    if (requested.pathname.startsWith('/api/') && HEX96.test(releaseId)) {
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

export const ALG_ML_DSA_87 = 'ml-dsa-87';
export const ALG_SLH_DSA_SHA2_256S = 'slh-dsa-sha2-256s';
export const ML_DSA_87_PK_LEN = 2592;
export const ML_DSA_87_SIG_LEN = 4627;
export const SLH_DSA_SHA2_256S_PK_LEN = 64;
export const SLH_DSA_SHA2_256S_SIG_LEN = 29792;
export const SIGNING_DOMAIN_RELEASE_V3 = 'os.release.v3';
export const SIGNING_DOMAIN_IMAGE_V3 = 'os.image.v3';
export const SIGNING_DOMAIN_KERNEL_V3 = 'os.kernel.v3';
export const SIGNING_DOMAIN_TRUST_ROTATION_V3 = 'os.trust.rotation.v3';

const OFFLINE_DB_NAME = 'os-offline-releases-v2';
const OFFLINE_DB_VERSION = 1;
const OFFLINE_STORE = 'state';
const OFFLINE_STATE_KEY = 'generations';
const OFFLINE_STATE_VERSION = 3;
const RELEASE_VERSION = 3;
const PROTOCOL_VERSION = 2;
const SCHEMA_VERSION = 10;
const HOST_ADAPTER_VERSION = 2;

const PQC_VERIFY_JS_V = typeof __OS_PQC_VERIFY_JS_V__ === 'string' && __OS_PQC_VERIFY_JS_V__ ? `?v=${__OS_PQC_VERIFY_JS_V__}` : '';
const PQC_VERIFY_WASM_V = typeof __OS_PQC_VERIFY_WASM_V__ === 'string' && __OS_PQC_VERIFY_WASM_V__ ? `?v=${__OS_PQC_VERIFY_WASM_V__}` : '';

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_LUT = new Int8Array(128).fill(-1);
for (let i = 0; i < B64URL_ALPHABET.length; i++) B64URL_LUT[B64URL_ALPHABET.charCodeAt(i)] = i;

function base64UrlExpectedLen(byteLen) {
  const rem = byteLen % 3;
  return ((byteLen - rem) / 3) * 4 + (rem === 0 ? 0 : rem + 1);
}

export function decodeBase64UrlStrict(str, expectedByteLen = null) {
  if (typeof str !== 'string') throw new Error('Invalid base64url string.');
  const len = str.length;
  if (expectedByteLen !== null && len !== base64UrlExpectedLen(expectedByteLen)) {
    throw new Error(`Invalid base64url length (expected ${base64UrlExpectedLen(expectedByteLen)}, got ${len}).`);
  }
  const rem = len % 4;
  if (rem === 1) throw new Error('Invalid base64url length.');
  if (len === 0) return new Uint8Array(0);
  const outLen = ((len - rem) / 4) * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);
  let j = 0;
  const fullEnd = len - rem;
  for (let i = 0; i < fullEnd; i += 4) {
    const c0 = str.charCodeAt(i);
    const c1 = str.charCodeAt(i + 1);
    const c2 = str.charCodeAt(i + 2);
    const c3 = str.charCodeAt(i + 3);
    if ((c0 | c1 | c2 | c3) > 127) throw new Error('Invalid base64url character.');
    const v0 = B64URL_LUT[c0];
    const v1 = B64URL_LUT[c1];
    const v2 = B64URL_LUT[c2];
    const v3 = B64URL_LUT[c3];
    if ((v0 | v1 | v2 | v3) < 0) throw new Error('Invalid base64url character.');
    out[j++] = (v0 << 2) | (v1 >> 4);
    out[j++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[j++] = ((v2 & 0x03) << 6) | v3;
  }
  if (rem === 2) {
    const c0 = str.charCodeAt(fullEnd);
    const c1 = str.charCodeAt(fullEnd + 1);
    if ((c0 | c1) > 127) throw new Error('Invalid base64url character.');
    const v0 = B64URL_LUT[c0];
    const v1 = B64URL_LUT[c1];
    if ((v0 | v1) < 0) throw new Error('Invalid base64url character.');
    if ((v1 & 0x0f) !== 0) throw new Error('Non-canonical base64url trailing bits.');
    out[j++] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const c0 = str.charCodeAt(fullEnd);
    const c1 = str.charCodeAt(fullEnd + 1);
    const c2 = str.charCodeAt(fullEnd + 2);
    if ((c0 | c1 | c2) > 127) throw new Error('Invalid base64url character.');
    const v0 = B64URL_LUT[c0];
    const v1 = B64URL_LUT[c1];
    const v2 = B64URL_LUT[c2];
    if ((v0 | v1 | v2) < 0) throw new Error('Invalid base64url character.');
    if ((v2 & 0x03) !== 0) throw new Error('Non-canonical base64url trailing bits.');
    out[j++] = (v0 << 2) | (v1 >> 4);
    out[j++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }
  return out;
}

export function encodeBase64Url(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  let i = 0;
  for (; i + 2 < data.length; i += 3) {
    const n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out += B64URL_ALPHABET[(n >> 18) & 63]
      + B64URL_ALPHABET[(n >> 12) & 63]
      + B64URL_ALPHABET[(n >> 6) & 63]
      + B64URL_ALPHABET[n & 63];
  }
  const rem = data.length - i;
  if (rem === 1) {
    const n = data[i];
    out += B64URL_ALPHABET[n >> 2] + B64URL_ALPHABET[(n & 3) << 4];
  } else if (rem === 2) {
    const n = (data[i] << 8) | data[i + 1];
    out += B64URL_ALPHABET[n >> 10] + B64URL_ALPHABET[(n >> 4) & 63] + B64URL_ALPHABET[(n & 15) << 2];
  }
  return out;
}

const hex = bytes => {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
  return out;
};

async function sha384Hex(bytes, cryptoApi = globalThis.crypto) {
  const subtle = cryptoApi?.subtle ?? globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SHA-384 unavailable.');
  return hex(await subtle.digest('SHA-384', bytes));
}

function assertPlainObjectWithKeys(obj, requiredKeys, optionalKeys = [], label = 'object') {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) || Object.getPrototypeOf(obj) !== Object.prototype) {
    throw new Error(`Invalid ${label}: expected JSON object.`);
  }
  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) throw new Error(`Unknown field '${k}' in ${label}.`);
  }
  for (const k of requiredKeys) {
    if (!Object.hasOwn(obj, k)) throw new Error(`Missing required field '${k}' in ${label}.`);
  }
}

function validAssetPath(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path === '/' || path.length > 4096 || path.includes('\0')) {
    return false;
  }
  return path.slice(1).split('/').every(p => p.length > 0 && p !== '.' && p !== '..' && p.length <= 255);
}

function legacyProfileError(reason, message) {
  return Object.assign(new Error(message), {
    errno: 'EPROTONOSUPPORT',
    legacyProfile: true,
    legacyReason: reason,
  });
}

export function isLegacyProfileError(err) {
  return Boolean(err && (err.legacyProfile === true || err.cause?.legacyProfile === true));
}

function dynamicImport(specifier) {
  return import(/* @vite-ignore */ specifier);
}

let pqcVerifyPromise = null;
export async function loadPqcVerify(options = {}) {
  if (options.pqcVerify) return options.pqcVerify;
  if (pqcVerifyPromise) return pqcVerifyPromise;
  const pending = (async () => {
    if (globalThis.__osPqcVerifyGlue) {
      const glue = globalThis.__osPqcVerifyGlue;
      const wasmInput = options.wasmBytes ?? (asset('/pqc_verify_bg.wasm') + (prefix ? '' : PQC_VERIFY_WASM_V));
      await glue.default({ module_or_path: wasmInput });
      return glue;
    }
    if (typeof process !== 'undefined' && process.versions?.node) {
      const [fsMod, pathMod, urlMod] = await Promise.all([
        dynamicImport('node:' + 'fs/promises'),
        dynamicImport('node:' + 'path'),
        dynamicImport('node:' + 'url'),
      ]);
      const distDir = globalThis.__osPqcVerifyDistDir || pathMod.resolve(process.cwd(), 'dist');
      const jsPath = pathMod.join(distDir, 'pqc-verify.js');
      const wasmPath = pathMod.join(distDir, 'pqc_verify_bg.wasm');
      const mod = await dynamicImport(urlMod.pathToFileURL(jsPath).href);
      const bytes = options.wasmBytes ?? new Uint8Array(await fsMod.readFile(wasmPath));
      mod.initSync({ module: bytes });
      return mod;
    }
    const jsUrl = options.jsUrl ?? (asset('/pqc-verify.js') + (prefix ? '' : PQC_VERIFY_JS_V));
    const wasmInput = options.wasmBytes ?? options.wasmUrl ?? (asset('/pqc_verify_bg.wasm') + (prefix ? '' : PQC_VERIFY_WASM_V));
    const mod = await dynamicImport(jsUrl);
    await mod.default({ module_or_path: wasmInput });
    return mod;
  })();
  pqcVerifyPromise = pending.catch(err => {
    if (pqcVerifyPromise === pending) pqcVerifyPromise = null;
    throw err;
  });
  return pqcVerifyPromise;
}

function validateKeyMap(map, expectedAlg, expectedPkLen, label, pqc) {
  if (!map || typeof map !== 'object' || Array.isArray(map) || Object.getPrototypeOf(map) !== Object.prototype) {
    throw new Error(`Invalid ${label} in trust bundle.`);
  }
  const normalized = {};
  for (const [keyId, entry] of Object.entries(map)) {
    if (!HEX96.test(keyId)) throw new Error(`Invalid key identifier in ${label}.`);
    assertPlainObjectWithKeys(entry, ['alg', 'public_key'], [], `${label} entry`);
    if (entry.alg !== expectedAlg) {
      throw new Error(`Unexpected algorithm '${entry.alg}' in ${label} (expected '${expectedAlg}').`);
    }
    const pkBytes = decodeBase64UrlStrict(entry.public_key, expectedPkLen);
    if (pqc.key_id_hex(entry.alg, pkBytes) !== keyId) {
      throw new Error('Publisher key identifier mismatch.');
    }
    normalized[keyId] = { alg: entry.alg, public_key: entry.public_key };
  }
  return normalized;
}

export function validateTrustV3(trust, pqc) {
  assertPlainObjectWithKeys(
    trust,
    ['format', 'version', 'epoch', 'min_release_seq', 'root_mldsa_keys', 'root_slh_keys', 'release_keys', 'revoked'],
    [],
    'os.trust v3',
  );
  if (trust.format !== 'os.trust' || trust.version !== 3) {
    throw new Error('Unsupported trust bundle format or version.');
  }
  if (!Number.isSafeInteger(trust.epoch) || trust.epoch < 1) {
    throw new Error('Invalid trust bundle epoch.');
  }
  if (!Number.isSafeInteger(trust.min_release_seq) || trust.min_release_seq < 0) {
    throw new Error('Invalid trust bundle min_release_seq.');
  }
  const root_mldsa_keys = validateKeyMap(trust.root_mldsa_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'root_mldsa_keys', pqc);
  const root_slh_keys = validateKeyMap(trust.root_slh_keys, ALG_SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_PK_LEN, 'root_slh_keys', pqc);
  const release_keys = validateKeyMap(trust.release_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'release_keys', pqc);
  if (!Array.isArray(trust.revoked)) throw new Error('Invalid revoked list in trust bundle.');
  const revokedSet = new Set();
  for (const r of trust.revoked) {
    if (typeof r !== 'string' || !HEX96.test(r)) {
      throw new Error('Invalid revoked key identifier in trust bundle.');
    }
    revokedSet.add(r);
  }
  return {
    format: 'os.trust',
    version: 3,
    epoch: trust.epoch,
    min_release_seq: trust.min_release_seq,
    root_mldsa_keys,
    root_slh_keys,
    release_keys,
    revoked: [...revokedSet].sort(),
  };
}

function keyMapsEqual(a, b) {
  const aKeys = Object.keys(a).sort();
  const bKeys = Object.keys(b).sort();
  if (aKeys.length !== bKeys.length) return false;
  for (let i = 0; i < aKeys.length; i++) {
    const k = aKeys[i];
    if (k !== bKeys[i]) return false;
    if (a[k].alg !== b[k].alg || a[k].public_key !== b[k].public_key) return false;
  }
  return true;
}

function trustsEqual(a, b) {
  if (a.epoch !== b.epoch || a.min_release_seq !== b.min_release_seq) return false;
  const aRev = [...new Set(a.revoked)].sort();
  const bRev = [...new Set(b.revoked)].sort();
  if (aRev.length !== bRev.length || aRev.some((v, i) => v !== bRev[i])) return false;
  return keyMapsEqual(a.root_mldsa_keys, b.root_mldsa_keys)
    && keyMapsEqual(a.root_slh_keys, b.root_slh_keys)
    && keyMapsEqual(a.release_keys, b.release_keys);
}

export function verifyDetachedPqcV3(domain, rawPayloadBytes, detached, keyMap, revokedList, requiredAlg, pqc) {
  assertPlainObjectWithKeys(detached, ['format', 'version', 'alg', 'key', 'signature'], [], 'os.signature v3');
  if (detached.format !== 'os.signature' || detached.version !== 3) {
    throw new Error('Unsupported signature format.');
  }
  if (detached.alg !== requiredAlg) {
    throw new Error(`Signature algorithm mismatch (expected '${requiredAlg}', got '${detached.alg}').`);
  }
  if (typeof detached.key !== 'string' || !HEX96.test(detached.key)) {
    throw new Error('Invalid publisher key identifier.');
  }
  const revoked = Array.isArray(revokedList) ? revokedList : [];
  if (revoked.includes(detached.key)) {
    throw new Error('Release publisher key is revoked.');
  }
  const entry = keyMap && typeof keyMap === 'object' && Object.hasOwn(keyMap, detached.key)
    ? keyMap[detached.key]
    : null;
  if (!entry) {
    throw new Error('Release publisher is not trusted.');
  }
  assertPlainObjectWithKeys(entry, ['alg', 'public_key'], [], 'trust key entry');
  if (entry.alg !== detached.alg || entry.alg !== requiredAlg) {
    throw new Error('Publisher key algorithm mismatch.');
  }
  const pkLen = requiredAlg === ALG_ML_DSA_87 ? ML_DSA_87_PK_LEN : SLH_DSA_SHA2_256S_PK_LEN;
  const sigLen = requiredAlg === ALG_ML_DSA_87 ? ML_DSA_87_SIG_LEN : SLH_DSA_SHA2_256S_SIG_LEN;
  const pkBytes = decodeBase64UrlStrict(entry.public_key, pkLen);
  if (pqc.key_id_hex(entry.alg, pkBytes) !== detached.key) {
    throw new Error('Publisher key identifier mismatch.');
  }
  const sigBytes = decodeBase64UrlStrict(detached.signature, sigLen);
  const payload = rawPayloadBytes instanceof Uint8Array ? rawPayloadBytes : new Uint8Array(rawPayloadBytes);
  const ok = requiredAlg === ALG_ML_DSA_87
    ? pqc.verify_ml_dsa_87(domain, payload, pkBytes, sigBytes)
    : pqc.verify_slh_dsa_sha2_256s(domain, payload, pkBytes, sigBytes);
  if (!ok) {
    throw new Error('Invalid release signature.');
  }
  return detached.key;
}

export async function verifyTrustRotationV3(
  currentRawTrustBytes,
  currentTrust,
  rawRotationBytes,
  rotationSigObj,
  pqc,
  cryptoApi = globalThis.crypto,
) {
  const validCurrent = validateTrustV3(currentTrust, pqc);
  assertPlainObjectWithKeys(rotationSigObj, ['format', 'version', 'mldsa', 'slh'], [], 'os.rotation-signatures v3');
  if (rotationSigObj.format !== 'os.rotation-signatures' || rotationSigObj.version !== 3) {
    throw new Error('Unsupported rotation signatures format.');
  }
  const rotBytes = rawRotationBytes instanceof Uint8Array ? rawRotationBytes : new Uint8Array(rawRotationBytes);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const payload = JSON.parse(decoder.decode(rotBytes));
  assertPlainObjectWithKeys(
    payload,
    ['format', 'version', 'epoch', 'previous_trust_sha384', 'trust_b64'],
    [],
    'os.trust.rotation v3',
  );
  if (payload.format !== 'os.trust.rotation' || payload.version !== 3) {
    throw new Error('Unsupported trust rotation format.');
  }
  if (!Number.isSafeInteger(payload.epoch) || payload.epoch !== validCurrent.epoch + 1) {
    throw new Error(`Trust rotation epoch mismatch (expected ${validCurrent.epoch + 1}, got ${payload.epoch}).`);
  }
  if (typeof payload.previous_trust_sha384 !== 'string' || !HEX96.test(payload.previous_trust_sha384)) {
    throw new Error('Invalid previous_trust_sha384 in trust rotation.');
  }
  const currentSha384 = await sha384Hex(currentRawTrustBytes, cryptoApi);
  if (payload.previous_trust_sha384 !== currentSha384) {
    throw new Error('Trust rotation previous_trust_sha384 mismatch.');
  }
  // Dual-signature requirement: BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s MUST verify over exact raw rotation bytes.
  const mldsaSigner = verifyDetachedPqcV3(
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    rotationSigObj.mldsa,
    validCurrent.root_mldsa_keys,
    validCurrent.revoked,
    ALG_ML_DSA_87,
    pqc,
  );
  const slhSigner = verifyDetachedPqcV3(
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    rotationSigObj.slh,
    validCurrent.root_slh_keys,
    validCurrent.revoked,
    ALG_SLH_DSA_SHA2_256S,
    pqc,
  );
  if (typeof payload.trust_b64 !== 'string' || payload.trust_b64.length === 0) {
    throw new Error('Invalid trust_b64 in trust rotation.');
  }
  const nextRawTrustBytes = decodeBase64UrlStrict(payload.trust_b64);
  const nextTrustRaw = JSON.parse(decoder.decode(nextRawTrustBytes));
  const nextTrust = validateTrustV3(nextTrustRaw, pqc);
  if (nextTrust.epoch !== payload.epoch) {
    throw new Error('Rotated trust bundle epoch does not match rotation payload epoch.');
  }
  if (nextTrust.min_release_seq < validCurrent.min_release_seq) {
    throw new Error('Trust rotation attempted min_release_seq downgrade.');
  }
  const nextRevoked = new Set(nextTrust.revoked);
  for (const revKey of validCurrent.revoked) {
    if (!nextRevoked.has(revKey)) {
      throw new Error(`Trust rotation dropped revoked key ${revKey}.`);
    }
  }
  return {
    rawTrustBytes: nextRawTrustBytes,
    rawTrustB64: payload.trust_b64,
    trust: nextTrust,
    mldsaSigner,
    slhSigner,
  };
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
  if (
    !tr
    || typeof tr !== 'object'
    || typeof tr.rawTrustB64 !== 'string'
    || !tr.rawTrustB64
    || tr.trust?.format !== 'os.trust'
    || tr.trust?.version !== 3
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

async function persistRotatedTrustHead(nextHead, idb = globalThis.indexedDB) {
  let db;
  try {
    db = await openOfflineDb(idb);
    if (!db) return nextHead;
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
      let committedRoot = null;
      const getReq = store.get(OFFLINE_STATE_KEY);
      getReq.onsuccess = () => {
        try {
          const cur = validateOfflineState(getReq.result);
          if (!cur?.trustRoot) {
            committedRoot = null;
            return;
          }
          if (cur.trustRoot.trust.epoch >= nextHead.trust.epoch) {
            committedRoot = cur.trustRoot;
            return;
          }
          const updated = {
            ...cur.trustRoot,
            format: 'os.trust.head',
            version: 3,
            rawTrustB64: nextHead.rawTrustB64,
            trust: nextHead.trust,
            minReleaseSeq: Math.max(cur.trustRoot.minReleaseSeq || 0, nextHead.trust.min_release_seq),
            requireExplicitSeq: Boolean(cur.trustRoot.requireExplicitSeq) || nextHead.trust.min_release_seq > 0,
          };
          cur.trustRoot = updated;
          cur.revision = (cur.revision || 0) + 1;
          committedRoot = updated;
          store.put(cur, OFFLINE_STATE_KEY);
        } catch (err) {
          reject(err);
          try { tx.abort(); } catch {}
        }
      };
      getReq.onerror = () => reject(getReq.error);
      tx.oncomplete = () => resolve(committedRoot);
      tx.onerror = () => reject(tx.error ?? new Error('Failed to persist rotated trust head.'));
      tx.onabort = () => reject(tx.error ?? new Error('Trust rotation persistence aborted.'));
    });
  } catch (err) {
    throw localReadError(err);
  } finally {
    db?.close();
  }
}

async function reconcileAnchoredTrustOnline(profileRoot, entries, pqc, cryptoApi = globalThis.crypto) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let headBytes = decodeBase64UrlStrict(profileRoot.rawTrustB64);
  let headTrust = validateTrustV3(JSON.parse(decoder.decode(headBytes)), pqc);
  if (!trustsEqual(headTrust, validateTrustV3(profileRoot.trust, pqc))) {
    throw new Error('Stored offline trust root raw bytes mismatch.');
  }
  let headB64 = profileRoot.rawTrustB64;
  let rotated = false;

  const rotations = normalizeRotationList(entries);
  for (const rot of rotations) {
    const step = await verifyTrustRotationV3(headBytes, headTrust, rot.rawBytes, rot.signature, pqc, cryptoApi);
    headBytes = step.rawTrustBytes;
    headB64 = step.rawTrustB64;
    headTrust = step.trust;
    rotated = true;
  }

  // Strictly reject ANY unsigned trust mutation from `/boot/entries` (Opus H9 / Codex B6).
  if (entries.trust !== undefined) {
    const incomingTrust = validateTrustV3(entries.trust, pqc);
    if (!trustsEqual(incomingTrust, headTrust)) {
      throw new Error('Unsigned trust mutation rejected: trust updates require a dual-signed os.trust.rotation.v3.');
    }
  }
  if (entries.min_release_seq !== undefined) {
    if (!Number.isSafeInteger(entries.min_release_seq) || entries.min_release_seq < 0) {
      throw new Error('Invalid min_release_seq in boot entries.');
    }
    if (entries.min_release_seq > headTrust.min_release_seq) {
      throw new Error('Unsigned min_release_seq mutation rejected: update min_release_seq via dual-signed os.trust.rotation.v3.');
    }
  }

  let updatedRoot = profileRoot;
  if (rotated) {
    updatedRoot = await persistRotatedTrustHead({ rawTrustB64: headB64, trust: headTrust });
  }
  return { profileRoot: updatedRoot, trust: headTrust, rawTrustB64: headB64, rotated };
}

async function readOpfsLocalBlob(sha384) {
  if (!HEX96.test(sha384)) return null;
  const storage = globalThis.navigator?.storage;
  if (!storage?.getDirectory) return null;
  try {
    const root = await storage.getDirectory();
    const blobsDir = await (await root.getDirectoryHandle('os-releases')).getDirectoryHandle('blobs');
    const fh = await blobsDir.getFileHandle(sha384);
    const bytes = new Uint8Array(await (await fh.getFile()).arrayBuffer());
    if (await sha384Hex(bytes) !== sha384) return null;
    return bytes;
  } catch {
    return null;
  }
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
    const decoder = new TextDecoder('utf-8', { fatal: true });
    return { bytes, manifest: JSON.parse(decoder.decode(bytes)), signature: JSON.parse(decoder.decode(sigBytes)) };
  } catch (err) {
    throw localReadError(err);
  }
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
  const liveEntries = await res.json();
  if (
    liveEntries.format !== 'os.boot'
    || liveEntries.version !== RELEASE_VERSION
    || liveEntries.protocol !== PROTOCOL_VERSION
    || liveEntries.schema !== SCHEMA_VERSION
  ) {
    throw new Error('The authority is incompatible with this release.');
  }
  const state = await readOfflineState();
  if (!state?.trustRoot) return null;
  const pqc = await loadPqcVerify(options);
  const { profileRoot } = await reconcileAnchoredTrustOnline(state.trustRoot, liveEntries, pqc);
  return profileRoot;
}

let checking;
export function verifyRelease(options = {}) {
  if (legacyUrlMatch) {
    return Promise.reject(legacyProfileError(
      'legacy_release_url',
      'Legacy pre-PQC SHA-256 release URL is unsupported. Open Stage 0 recovery to reset legacy profile.',
    ));
  }
  if (releaseId === 'legacy') return Promise.resolve();
  return checking ??= (async () => {
    let entries = null;
    let bytes;
    let signature;
    const state = await readOfflineState();
    let profileRoot = state?.trustRoot ?? null;
    const local = await readLocalPinned(releaseId, state);

    let localPqcWasmBytes = options.wasmBytes ?? null;
    if (!localPqcWasmBytes && local && !(typeof process !== 'undefined' && process.versions?.node)) {
      const pqcSha = local.manifest?.loader?.pqc_verify_sha384 ?? state?.generations?.[releaseId]?.loader?.pqc_verify_sha384;
      if (typeof pqcSha === 'string' && HEX96.test(pqcSha)) {
        localPqcWasmBytes = await readOpfsLocalBlob(pqcSha);
      }
    }
    const pqc = await loadPqcVerify({ ...options, wasmBytes: localPqcWasmBytes });

    let effectiveTrust;
    if (local) {
      ({ bytes, signature } = local);
      // Stage 0 verification of a locally installed Release v3 is strictly zero-network:
      // verify solely against the profile-wide anchored `trustRoot`.
      if (!profileRoot?.trust || !profileRoot?.rawTrustB64) {
        throw new Error('Local release has no trusted publisher. Open recovery.');
      }
      const decoder = new TextDecoder('utf-8', { fatal: true });
      const rawTrustBytes = decodeBase64UrlStrict(profileRoot.rawTrustB64);
      const parsedRawTrust = validateTrustV3(JSON.parse(decoder.decode(rawTrustBytes)), pqc);
      effectiveTrust = validateTrustV3(profileRoot.trust, pqc);
      if (!trustsEqual(parsedRawTrust, effectiveTrust)) {
        throw new Error('Stored offline trust root raw bytes mismatch.');
      }
    } else {
      const get = async path => {
        const response = await fetch(path, { cache: 'no-store' });
        if (!response.ok) throw new Error('The release is unavailable. Open recovery.');
        return response;
      };
      entries = await (await get('/boot/entries')).json();
      if (
        entries.format !== 'os.boot'
        || entries.version !== RELEASE_VERSION
        || entries.protocol !== PROTOCOL_VERSION
        || entries.schema !== SCHEMA_VERSION
      ) {
        throw new Error('The authority is incompatible with this release.');
      }
      if (profileRoot) {
        const reconciled = await reconcileAnchoredTrustOnline(profileRoot, entries, pqc);
        profileRoot = reconciled.profileRoot;
        effectiveTrust = reconciled.trust;
      } else {
        if (!entries.trust) throw new Error('Release publisher is not trusted.');
        effectiveTrust = validateTrustV3(entries.trust, pqc);
        if (entries.trust_b64 !== undefined) {
          const rawBytes = decodeBase64UrlStrict(entries.trust_b64);
          const parsedRaw = validateTrustV3(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBytes)), pqc);
          if (!trustsEqual(parsedRaw, effectiveTrust)) {
            throw new Error('Boot entries trust_b64 does not match trust object.');
          }
        }
      }
      bytes = new Uint8Array(await (await get(`/boot/releases/${releaseId}/manifest.json`)).arrayBuffer());
      signature = await (await get(`/boot/releases/${releaseId}/signature.json`)).json();
    }

    if (await sha384Hex(bytes) !== releaseId) {
      throw new Error('Release digest mismatch.');
    }
    verifyDetachedPqcV3(
      SIGNING_DOMAIN_RELEASE_V3,
      bytes,
      signature,
      effectiveTrust.release_keys,
      effectiveTrust.revoked,
      ALG_ML_DSA_87,
      pqc,
    );

    const release = local ? local.manifest : JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    const loader = release?.loader;
    if (
      !release
      || release.format !== 'os.release'
      || release.version !== RELEASE_VERSION
      || !release.protocol || release.protocol.min > PROTOCOL_VERSION || release.protocol.max < PROTOCOL_VERSION
      || !release.schema || release.schema.min > SCHEMA_VERSION || release.schema.max < SCHEMA_VERSION
      || !loader || typeof loader !== 'object'
      || !validAssetPath(loader.entry)
      || !validAssetPath(loader.client_kernel_js)
      || !validAssetPath(loader.client_kernel_wasm)
      || !HEX96.test(loader.client_kernel_sha384 ?? '')
      || !validAssetPath(loader.pqc_verify_js)
      || !validAssetPath(loader.pqc_verify_wasm)
      || !HEX96.test(loader.pqc_verify_sha384 ?? '')
      || !loader.host_adapter || loader.host_adapter.min > HOST_ADAPTER_VERSION || loader.host_adapter.max < HOST_ADAPTER_VERSION
      || !HEX96.test(release.boot ?? '')
      || !HEX96.test(release.initramfs ?? '')
      || !HEX96.test(release.root_template ?? '')
      || !HEX96.test(release.base ?? '')
      || !Array.isArray(release.sysext) || !release.sysext.every(id => typeof id === 'string' && HEX96.test(id))
      || !Array.isArray(release.confext) || !release.confext.every(id => typeof id === 'string' && HEX96.test(id))
    ) {
      throw new Error('Incompatible release metadata.');
    }

    let explicitSeq = null;
    if (release.release_seq !== undefined) {
      if (!Number.isSafeInteger(release.release_seq) || release.release_seq < 0) {
        throw new Error('Invalid release_seq in release manifest.');
      }
      explicitSeq = release.release_seq;
    }
    if (release.provenance?.release_seq !== undefined) {
      if (typeof release.provenance.release_seq !== 'string' || !/^\d+$/.test(release.provenance.release_seq)) {
        throw new Error('Invalid provenance.release_seq in release manifest.');
      }
      const parsed = Number(release.provenance.release_seq);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        throw new Error('Out-of-range provenance.release_seq in release manifest.');
      }
      if (explicitSeq !== null && explicitSeq !== parsed) {
        throw new Error('Conflicting release_seq and provenance.release_seq.');
      }
      explicitSeq = parsed;
    }
    const trustFloor = effectiveTrust.min_release_seq;
    const profileFloor = Number.isSafeInteger(profileRoot?.minReleaseSeq) && profileRoot.minReleaseSeq >= 0
      ? profileRoot.minReleaseSeq
      : 0;
    const seqFloor = Math.max(profileFloor, trustFloor);
    const requireExplicitSeq = Boolean(profileRoot?.requireExplicitSeq) || seqFloor > 0;
    // Authorized rollback to an already-installed, previously verified local generation stays explicit;
    // online boot and unverified generations MUST satisfy the monotonic release_seq floor.
    const isVerifiedLocalGeneration = Boolean(
      local
      && state
      && (state.active === releaseId || state.previous === releaseId)
      && state.generations?.[releaseId]?.healthy === true,
    );
    if (!isVerifiedLocalGeneration) {
      if (explicitSeq !== null) {
        if (explicitSeq < seqFloor) {
          throw new Error(`Release downgrade refused (seq ${explicitSeq} < minReleaseSeq ${seqFloor}).`);
        }
      } else if (requireExplicitSeq) {
        throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
      }
    }
  })();
}
