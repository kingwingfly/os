// The document/Worker URL pins the entire generation. A digest selects an approved
// filesystem view; it never authenticates a process or grants additional authority.
const HEX96 = /^[a-f0-9]{96}$/;
const HEX64 = /^[a-f0-9]{64}$/;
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

export const ALG_ML_DSA_87 = 'ml-dsa-87';
export const ALG_SLH_DSA_SHA2_256S = 'slh-dsa-sha2-256s';
export const ML_DSA_87_PK_LEN = 2592;
export const ML_DSA_87_SIG_LEN = 4627;
export const SLH_DSA_SHA2_256S_PK_LEN = 64;
export const SLH_DSA_SHA2_256S_SIG_LEN = 29792;
export const SIGNING_DOMAIN_RELEASE_V3 = 'os.release.v3';
export const SIGNING_DOMAIN_IMAGE_V3 = 'os.image.v3';
export const SIGNING_DOMAIN_OCI_ARTIFACT_V3 = 'os.oci.artifact.v3';
export const SIGNING_DOMAIN_KERNEL_V3 = 'os.kernel.v3';
export const SIGNING_DOMAIN_TRUST_ROTATION_V3 = 'os.trust.rotation.v3';

export const SIGNING_DOMAIN_RELEASE_V4 = 'os.release.v4';
export const SIGNING_DOMAIN_IMAGE_V4 = 'os.image.v4';
export const SIGNING_DOMAIN_OCI_ARTIFACT_V4 = 'os.oci.artifact.v4';
export const SIGNING_DOMAIN_KERNEL_V4 = 'os.kernel.v4';
export const SIGNING_DOMAIN_CATALOG_DDI_V4 = 'os.catalog.ddi.v4';
export const SIGNING_DOMAIN_DELEGATION_V4 = 'os.delegation.v4';

export const KERNEL_KIND_KERNEL = 'os.wasm.kernel';
export const KERNEL_KIND_INITRAMFS = 'os.wasm.initramfs';
export const KERNEL_KIND_UKI = 'os.wasm.uki';
export const EXPECTED_ROOT_KIND_ROOT_TEMPLATE = 'os.image.root_template.json.sha384';
export const EXPECTED_ROOT_KIND_COWFS_ROOT = 'os.cowfs.root.sha384';

export function isV4SigningDomain(domain) {
  return (
    domain === SIGNING_DOMAIN_RELEASE_V4
    || domain === SIGNING_DOMAIN_IMAGE_V4
    || domain === SIGNING_DOMAIN_OCI_ARTIFACT_V4
    || domain === SIGNING_DOMAIN_KERNEL_V4
    || domain === SIGNING_DOMAIN_CATALOG_DDI_V4
    || domain === SIGNING_DOMAIN_DELEGATION_V4
  );
}

export function isV4ArtifactDomain(domain) {
  return (
    domain === SIGNING_DOMAIN_RELEASE_V4
    || domain === SIGNING_DOMAIN_IMAGE_V4
    || domain === SIGNING_DOMAIN_OCI_ARTIFACT_V4
    || domain === SIGNING_DOMAIN_KERNEL_V4
  );
}

export function isLegacyV3ArtifactDomain(domain) {
  return (
    domain === SIGNING_DOMAIN_RELEASE_V3
    || domain === SIGNING_DOMAIN_IMAGE_V3
    || domain === SIGNING_DOMAIN_OCI_ARTIFACT_V3
    || domain === SIGNING_DOMAIN_KERNEL_V3
  );
}

const OFFLINE_DB_NAME = 'os-offline-releases-v2';
const OFFLINE_DB_VERSION = 1;
const OFFLINE_STORE = 'state';
const OFFLINE_STATE_KEY = 'generations';
const OFFLINE_STATE_VERSION = 3;
const RELEASE_CACHE_PREFIX = 'os-release-v3:';
const PQC_VERIFY_CACHE_NAME = 'os-pqc-verify-v1';
const MANIFEST_MAX = 4 * 1024 * 1024;
const PQC_VERIFY_ASSET_MAX = 16 * 1024 * 1024;
const MAX_TRUST_CAS_RETRIES = 4;
const MAX_TRUST_DELEGATIONS = 256;
const MAX_REVOKED_DELEGATIONS = 4096;
const MAX_KERNEL_CMDLINE_LEN = 4096;
const OFFICIAL_PUBLISHER = 'root';
const SCOPE_OFFICIAL_PUBLIC = 'official_public';
export const RELEASE_VERSION = 4;
export const TRUST_VERSION = 4;
export const SIGNATURE_VERSION = 4;
export const DELEGATION_VERSION = 4;
export const ROTATION_VERSION = 3;
const PROTOCOL_VERSION = 2;
const SCHEMA_VERSION = 11;
const HOST_ADAPTER_VERSION = 2;

const PQC_VERIFY_JS_V = typeof __OS_PQC_VERIFY_JS_V__ === 'string' && __OS_PQC_VERIFY_JS_V__ ? `?v=${__OS_PQC_VERIFY_JS_V__}` : '';
const PQC_VERIFY_WASM_V = typeof __OS_PQC_VERIFY_WASM_V__ === 'string' && __OS_PQC_VERIFY_WASM_V__ ? `?v=${__OS_PQC_VERIFY_WASM_V__}` : '';
const PINNED_PQC_VERIFY_JS_SHA384 = typeof __OS_PQC_VERIFY_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_JS_SHA384__)
  ? __OS_PQC_VERIFY_JS_SHA384__
  : null;
const PINNED_PQC_VERIFY_WASM_SHA384 = typeof __OS_PQC_VERIFY_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_WASM_SHA384__)
  ? __OS_PQC_VERIFY_WASM_SHA384__
  : null;
const KERNEL_ABI_VERSION = 1;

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

function bytesEqual(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

const JSON_NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const JSON_STRICT_INT_RE = /^-?(?:0|[1-9]\d*)$/;
const JSON_MAX_DEPTH = 128;
const NON_INT_JSON_KEYS = new WeakMap();

function markNonIntJsonKey(obj, key) {
  let set = NON_INT_JSON_KEYS.get(obj);
  if (!set) {
    set = new Set();
    NON_INT_JSON_KEYS.set(obj, set);
  }
  set.add(key);
}

function isStrictJsonIntField(obj, key) {
  if (!obj || typeof obj !== 'object') return false;
  const val = obj[key];
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || Object.is(val, -0)) return false;
  const bad = NON_INT_JSON_KEYS.get(obj);
  if (bad && bad.has(key)) return false;
  return true;
}

function isStrictU32Field(obj, key) {
  return isStrictJsonIntField(obj, key) && obj[key] >= 0 && obj[key] <= 0xffffffff;
}

function isStrictU64Field(obj, key) {
  return isStrictJsonIntField(obj, key) && obj[key] >= 0;
}

export function parseStrictJsonText(text, label = 'JSON') {
  if (typeof text !== 'string') throw new Error(`Invalid ${label}: expected string.`);
  const len = text.length;
  let pos = 0;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos++;
      else break;
    }
  }

  function parseString() {
    if (text.charCodeAt(pos) !== 0x22) throw new SyntaxError(`Invalid ${label}: expected string.`);
    const start = pos++;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos++;
        return JSON.parse(text.slice(start, pos));
      }
      if (c < 0x20) throw new SyntaxError(`Invalid ${label}: unescaped control character in string.`);
      if (c === 0x5c) {
        pos++;
        if (pos >= len) throw new SyntaxError(`Invalid ${label}: unterminated escape.`);
        const esc = text.charCodeAt(pos);
        if (
          esc === 0x22 || esc === 0x5c || esc === 0x2f
          || esc === 0x62 || esc === 0x66 || esc === 0x6e || esc === 0x72 || esc === 0x74
        ) {
          pos++;
        } else if (esc === 0x75) {
          pos++;
          if (pos + 4 > len) throw new SyntaxError(`Invalid ${label}: short unicode escape.`);
          for (let i = 0; i < 4; i++) {
            const h = text.charCodeAt(pos + i);
            const isHex = (h >= 0x30 && h <= 0x39) || (h >= 0x41 && h <= 0x46) || (h >= 0x61 && h <= 0x66);
            if (!isHex) throw new SyntaxError(`Invalid ${label}: invalid unicode escape.`);
          }
          pos += 4;
        } else {
          throw new SyntaxError(`Invalid ${label}: invalid escape sequence.`);
        }
      } else {
        pos++;
      }
    }
    throw new SyntaxError(`Invalid ${label}: unterminated string.`);
  }

  function parseValue(depth, ownerObj = null, ownerKey = null) {
    if (depth > JSON_MAX_DEPTH) throw new Error(`Invalid ${label}: JSON nesting exceeds limit.`);
    skipWs();
    if (pos >= len) throw new SyntaxError(`Invalid ${label}: unexpected end of JSON.`);
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      pos++;
      const obj = {};
      const seen = new Set();
      skipWs();
      if (pos < len && text.charCodeAt(pos) === 0x7d) {
        pos++;
        return obj;
      }
      while (true) {
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x22) {
          throw new SyntaxError(`Invalid ${label}: expected object key string.`);
        }
        const key = parseString();
        if (seen.has(key)) throw new Error(`Duplicate JSON key '${key}' in ${label}.`);
        seen.add(key);
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
          throw new SyntaxError(`Invalid ${label}: expected ':' after object key.`);
        }
        pos++;
        const value = parseValue(depth + 1, obj, key);
        Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
        skipWs();
        if (pos >= len) throw new SyntaxError(`Invalid ${label}: unterminated object.`);
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos++;
        } else if (next === 0x7d) {
          pos++;
          return obj;
        } else {
          throw new SyntaxError(`Invalid ${label}: expected ',' or '}' in object.`);
        }
      }
    }
    if (c === 0x5b) {
      pos++;
      const arr = [];
      skipWs();
      if (pos < len && text.charCodeAt(pos) === 0x5d) {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (pos >= len) throw new SyntaxError(`Invalid ${label}: unterminated array.`);
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos++;
        } else if (next === 0x5d) {
          pos++;
          return arr;
        } else {
          throw new SyntaxError(`Invalid ${label}: expected ',' or ']' in array.`);
        }
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x74 && text.startsWith('true', pos)) { pos += 4; return true; }
    if (c === 0x66 && text.startsWith('false', pos)) { pos += 5; return false; }
    if (c === 0x6e && text.startsWith('null', pos)) { pos += 4; return null; }
    JSON_NUMBER_RE.lastIndex = pos;
    const numMatch = JSON_NUMBER_RE.exec(text);
    if (numMatch) {
      pos = JSON_NUMBER_RE.lastIndex;
      const rawNum = numMatch[0];
      const num = Number(rawNum);
      if (!Number.isFinite(num)) throw new SyntaxError(`Invalid ${label}: non-finite number.`);
      if (ownerObj !== null && ownerKey !== null) {
        const isStrictInt = JSON_STRICT_INT_RE.test(rawNum)
          && rawNum !== '-0'
          && Number.isSafeInteger(num)
          && String(num) === rawNum;
        if (!isStrictInt) {
          markNonIntJsonKey(ownerObj, ownerKey);
        }
      }
      return num;
    }
    throw new SyntaxError(`Invalid ${label}: unexpected token at offset ${pos}.`);
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) throw new SyntaxError(`Invalid ${label}: unexpected trailing content.`);
  return result;
}

export function parseStrictJsonBytes(bytes, label = 'JSON', maxBytes = MANIFEST_MAX) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (data.byteLength > maxBytes) {
    throw new Error(`${label} exceeds byte limit (${maxBytes}).`);
  }
  const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
  return parseStrictJsonText(text, label);
}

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

function validateVersionRange(range, currentVersion, label) {
  assertPlainObjectWithKeys(range, ['min', 'max'], [], label);
  if (
    !isStrictU32Field(range, 'min')
    || !isStrictU32Field(range, 'max')
    || range.min > range.max
  ) {
    throw new Error(`Invalid ${label} version range.`);
  }
  if (range.min > currentVersion || range.max < currentVersion) {
    throw new Error(`Incompatible ${label} version range.`);
  }
}

function validateProvenance(prov, label = 'provenance') {
  if (!prov || typeof prov !== 'object' || Array.isArray(prov) || Object.getPrototypeOf(prov) !== Object.prototype) {
    throw new Error(`Invalid ${label}: expected JSON object.`);
  }
  const entries = Object.entries(prov);
  if (entries.length > 32) throw new Error(`Too many ${label} fields.`);
  for (const [k, v] of entries) {
    if (typeof k !== 'string' || !k || k.length > 128 || k.includes('\0')) {
      throw new Error(`Invalid ${label} key.`);
    }
    if (typeof v !== 'string' || !v || v.length > 4096 || v.includes('\0')) {
      throw new Error(`Invalid ${label} value.`);
    }
  }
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

function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node);
}

function cloneOwnedBytes(bytes) {
  if (!bytes) return null;
  if (bytes instanceof Uint8Array) {
    // B1: Copy into a fresh private ArrayBuffer-backed Uint8Array BEFORE SHA-384 hashing
    // so caller-supplied caches/OPFS/ArrayBuffers cannot mutate bytes between check and import.
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return copy;
  }
  if (bytes instanceof ArrayBuffer || (typeof SharedArrayBuffer !== 'undefined' && bytes instanceof SharedArrayBuffer)) {
    const view = new Uint8Array(bytes);
    const copy = new Uint8Array(view.byteLength);
    copy.set(view);
    return copy;
  }
  return null;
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
      const distDir = pathMod.resolve(pathMod.dirname(urlMod.fileURLToPath(import.meta.url)), '../dist');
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

const UTF8_ENCODER = new TextEncoder();
const PUBLISHER_ID_RE = /^[A-Za-z0-9:._-]+$/;
const DELEGATION_ID_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

function validPublisherId(id) {
  return (
    typeof id === 'string'
    && id.length > 0
    && id.length <= 128
    && id !== '.'
    && id !== '..'
    && !id.includes('..')
    && PUBLISHER_ID_RE.test(id)
  );
}

function validDelegationId(id) {
  return (
    typeof id === 'string'
    && id.length > 0
    && id.length <= 128
    && id !== '.'
    && id !== '..'
    && !id.includes('..')
    && DELEGATION_ID_RE.test(id)
  );
}

function validBootCmdline(cmdline) {
  return (
    typeof cmdline === 'string'
    && UTF8_ENCODER.encode(cmdline).byteLength <= MAX_KERNEL_CMDLINE_LEN
    && !cmdline.includes('\0')
    && !CONTROL_CHAR_RE.test(cmdline)
  );
}

function resolveNowSec(options) {
  if (options && options.nowSec !== undefined && options.nowSec !== null) {
    if (typeof options.nowSec !== 'number' || !Number.isSafeInteger(options.nowSec) || Object.is(options.nowSec, -0) || options.nowSec < 0) {
      throw new Error('Invalid nowSec timestamp.');
    }
    return options.nowSec;
  }
  return Math.floor(Date.now() / 1000);
}

export function encodeFields(fields) {
  if (!Array.isArray(fields) || fields.length > 0xffffffff) {
    throw new Error('Invalid encodeFields input.');
  }
  const normalized = fields.map(f => {
    const bytes = f instanceof Uint8Array
      ? f
      : typeof f === 'string'
        ? UTF8_ENCODER.encode(f)
        : ArrayBuffer.isView(f)
          ? new Uint8Array(f.buffer, f.byteOffset, f.byteLength)
          : new Uint8Array(f);
    if (bytes.byteLength > 0xffffffff) throw new Error('encodeFields field exceeds u32 max length.');
    return bytes;
  });
  let totalLen = 4;
  for (const field of normalized) totalLen += 4 + field.byteLength;
  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, normalized.length >>> 0, false);
  let pos = 4;
  for (const field of normalized) {
    view.setUint32(pos, field.byteLength >>> 0, false);
    pos += 4;
    out.set(field, pos);
    pos += field.byteLength;
  }
  return out;
}

function u32BeBytes(n) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n >>> 0, false);
  return buf;
}

function u64BeBytes(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

function validateDetachedHeaderV4(detached, requiredAlg, label = 'os.signature v4') {
  assertPlainObjectWithKeys(detached, ['format', 'version', 'alg', 'key', 'signature'], [], label);
  if (detached.format === 'os.signature' && isStrictU32Field(detached, 'version') && detached.version === 3) {
    throw new Error('Legacy v3 signature rejected; v4 dual signature required.');
  }
  if (detached.format !== 'os.signature' || !isStrictU32Field(detached, 'version') || detached.version !== SIGNATURE_VERSION) {
    throw new Error('Unsupported signature format or version.');
  }
  if (detached.alg !== requiredAlg) {
    throw new Error(`Signature algorithm mismatch (expected '${requiredAlg}', got '${detached.alg}').`);
  }
  if (typeof detached.key !== 'string' || !HEX96.test(detached.key)) {
    throw new Error('Invalid publisher key identifier.');
  }
  const sigLen = requiredAlg === ALG_ML_DSA_87 ? ML_DSA_87_SIG_LEN : SLH_DSA_SHA2_256S_SIG_LEN;
  return decodeBase64UrlStrict(detached.signature, sigLen);
}

export function validateDualSignatureV4Structure(sigObj, expectedDomain) {
  if (sigObj && typeof sigObj === 'object' && !Array.isArray(sigObj) && sigObj.format === 'os.signature') {
    throw new Error(
      'Legacy single-signature payload rejected; mandatory dual ML-DSA-87 + SLH-DSA-SHA2-256s v4 signature required.',
    );
  }
  assertPlainObjectWithKeys(sigObj, ['version', 'domain', 'mldsa', 'slh'], [], 'DualSignatureV4');
  if (isLegacyV3ArtifactDomain(expectedDomain) || isLegacyV3ArtifactDomain(sigObj.domain)) {
    throw new Error('Legacy v3 single-signature domain rejected; dual-signed v4 domain required.');
  }
  if (isStrictU32Field(sigObj, 'version') && sigObj.version === 3) {
    throw new Error('Legacy v3 signature version rejected; v4 dual signature required.');
  }
  if (!isStrictU32Field(sigObj, 'version') || sigObj.version !== SIGNATURE_VERSION) {
    throw new Error('Unsupported dual signature version.');
  }
  if (typeof expectedDomain !== 'string' || !isV4SigningDomain(expectedDomain)) {
    throw new Error('Unknown or disallowed v4 signing domain.');
  }
  if (typeof sigObj.domain !== 'string' || sigObj.domain !== expectedDomain) {
    throw new Error(`Signature domain mismatch (expected '${expectedDomain}', got '${sigObj.domain}').`);
  }
  const mldsaSigBytes = validateDetachedHeaderV4(sigObj.mldsa, ALG_ML_DSA_87, 'DualSignatureV4.mldsa');
  const slhSigBytes = validateDetachedHeaderV4(sigObj.slh, ALG_SLH_DSA_SHA2_256S, 'DualSignatureV4.slh');
  return { mldsaSigBytes, slhSigBytes };
}

function normalizeDetached(detached) {
  return {
    format: detached.format,
    version: detached.version,
    alg: detached.alg,
    key: detached.key,
    signature: detached.signature,
  };
}

function normalizeDualSignature(sigObj) {
  return {
    version: sigObj.version,
    domain: sigObj.domain,
    mldsa: normalizeDetached(sigObj.mldsa),
    slh: normalizeDetached(sigObj.slh),
  };
}

function validateColdRootDelegationV4(del, pqc) {
  assertPlainObjectWithKeys(
    del,
    [
      'version', 'delegation_id', 'scope', 'publisher', 'publisher_key_id', 'key_epoch',
      'ml_dsa_87_pk_b64', 'dsa_kid_hex', 'slh_dsa_sha2_256s_pk_b64', 'slh_kid_hex',
      'not_before', 'expires_at', 'revocation_seq',
    ],
    [],
    'ColdRootDelegationV4',
  );
  if (isStrictU32Field(del, 'version') && del.version === 3) {
    throw new Error('Legacy v3 delegation rejected; version 4 required.');
  }
  if (!isStrictU32Field(del, 'version') || del.version !== DELEGATION_VERSION) {
    throw new Error('Unsupported delegation version (expected 4).');
  }
  if (!validDelegationId(del.delegation_id)) {
    throw new Error('Invalid delegation_id.');
  }
  if (del.scope !== SCOPE_OFFICIAL_PUBLIC) {
    throw new Error('Delegation scope must be official_public.');
  }
  if (del.publisher !== OFFICIAL_PUBLISHER) {
    throw new Error('Delegation publisher must be root.');
  }
  if (!validPublisherId(del.publisher_key_id)) {
    throw new Error('Invalid delegation publisher_key_id.');
  }
  if (!isStrictU32Field(del, 'key_epoch') || del.key_epoch < 1) {
    throw new Error('Delegation key_epoch must be >= 1.');
  }
  if (!isStrictU64Field(del, 'not_before') || !isStrictU64Field(del, 'expires_at') || !isStrictU64Field(del, 'revocation_seq')) {
    throw new Error('Invalid delegation timestamp or revocation_seq.');
  }
  if (del.not_before >= del.expires_at) {
    throw new Error('Delegation not_before must be strictly less than expires_at.');
  }
  if (typeof del.dsa_kid_hex !== 'string' || !HEX96.test(del.dsa_kid_hex)) {
    throw new Error('Invalid delegation dsa_kid_hex.');
  }
  if (typeof del.slh_kid_hex !== 'string' || !HEX96.test(del.slh_kid_hex)) {
    throw new Error('Invalid delegation slh_kid_hex.');
  }
  const mldsaPk = decodeBase64UrlStrict(del.ml_dsa_87_pk_b64, ML_DSA_87_PK_LEN);
  const slhPk = decodeBase64UrlStrict(del.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PK_LEN);
  if (pqc.key_id_hex(ALG_ML_DSA_87, mldsaPk) !== del.dsa_kid_hex) {
    throw new Error('Delegation dsa_kid_hex does not match ml_dsa_87_pk_b64.');
  }
  if (pqc.key_id_hex(ALG_SLH_DSA_SHA2_256S, slhPk) !== del.slh_kid_hex) {
    throw new Error('Delegation slh_kid_hex does not match slh_dsa_sha2_256s_pk_b64.');
  }
  const normalized = {
    version: del.version,
    delegation_id: del.delegation_id,
    scope: del.scope,
    publisher: del.publisher,
    publisher_key_id: del.publisher_key_id,
    key_epoch: del.key_epoch,
    ml_dsa_87_pk_b64: del.ml_dsa_87_pk_b64,
    dsa_kid_hex: del.dsa_kid_hex,
    slh_dsa_sha2_256s_pk_b64: del.slh_dsa_sha2_256s_pk_b64,
    slh_kid_hex: del.slh_kid_hex,
    not_before: del.not_before,
    expires_at: del.expires_at,
    revocation_seq: del.revocation_seq,
  };
  return { normalized, mldsaPk, slhPk };
}

export function delegationV4Transcript(delegation, pqc) {
  const { normalized, mldsaPk, slhPk } = validateColdRootDelegationV4(delegation, pqc);
  return encodeFields([
    UTF8_ENCODER.encode(SIGNING_DOMAIN_DELEGATION_V4),
    UTF8_ENCODER.encode('4'),
    UTF8_ENCODER.encode(normalized.delegation_id),
    UTF8_ENCODER.encode(normalized.scope),
    UTF8_ENCODER.encode(normalized.publisher),
    UTF8_ENCODER.encode(normalized.publisher_key_id),
    u32BeBytes(normalized.key_epoch),
    UTF8_ENCODER.encode(normalized.dsa_kid_hex),
    UTF8_ENCODER.encode(normalized.slh_kid_hex),
    u64BeBytes(normalized.not_before),
    u64BeBytes(normalized.expires_at),
    u64BeBytes(normalized.revocation_seq),
    mldsaPk,
    slhPk,
  ]);
}

export function validateTrustV4(trust, pqc) {
  assertPlainObjectWithKeys(
    trust,
    ['format', 'version', 'epoch', 'min_release_seq', 'root_mldsa_keys', 'root_slh_keys', 'release_keys', 'revoked'],
    ['release_slh_keys', 'min_delegation_revocation_seq', 'revoked_delegations', 'delegations'],
    'os.trust v4',
  );
  if (trust.format === 'os.trust' && isStrictU32Field(trust, 'version') && trust.version === 3) {
    throw new Error('Legacy v3 trust bundle rejected; v4 trust bundle required.');
  }
  if (trust.format !== 'os.trust' || !isStrictU32Field(trust, 'version') || trust.version !== TRUST_VERSION) {
    throw new Error('Unsupported trust bundle format or version.');
  }
  if (!isStrictU64Field(trust, 'epoch') || trust.epoch < 1) {
    throw new Error('Invalid trust bundle epoch.');
  }
  if (!isStrictU64Field(trust, 'min_release_seq')) {
    throw new Error('Invalid trust bundle min_release_seq.');
  }
  const root_mldsa_keys = validateKeyMap(trust.root_mldsa_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'root_mldsa_keys', pqc);
  const root_slh_keys = validateKeyMap(trust.root_slh_keys, ALG_SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_PK_LEN, 'root_slh_keys', pqc);
  const release_keys = validateKeyMap(trust.release_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'release_keys', pqc);
  const release_slh_keys = trust.release_slh_keys === undefined
    ? {}
    : validateKeyMap(trust.release_slh_keys, ALG_SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_PK_LEN, 'release_slh_keys', pqc);
  if (!Array.isArray(trust.revoked)) throw new Error('Invalid revoked list in trust bundle.');
  const revokedSet = new Set();
  for (const r of trust.revoked) {
    if (typeof r !== 'string' || !HEX96.test(r)) {
      throw new Error('Invalid revoked key identifier in trust bundle.');
    }
    revokedSet.add(r);
  }
  let min_delegation_revocation_seq = 0;
  if (trust.min_delegation_revocation_seq !== undefined) {
    if (!isStrictU64Field(trust, 'min_delegation_revocation_seq')) {
      throw new Error('Invalid trust bundle min_delegation_revocation_seq.');
    }
    min_delegation_revocation_seq = trust.min_delegation_revocation_seq;
  }
  const revokedDelegationsSet = new Set();
  if (trust.revoked_delegations !== undefined) {
    if (!Array.isArray(trust.revoked_delegations) || trust.revoked_delegations.length > MAX_REVOKED_DELEGATIONS) {
      throw new Error('Invalid or oversized revoked_delegations in trust bundle.');
    }
    for (const delId of trust.revoked_delegations) {
      if (!validDelegationId(delId)) {
        throw new Error('Invalid revoked delegation_id in trust bundle.');
      }
      revokedDelegationsSet.add(delId);
    }
  }
  const delegations = [];
  if (trust.delegations !== undefined) {
    if (!Array.isArray(trust.delegations) || trust.delegations.length > MAX_TRUST_DELEGATIONS) {
      throw new Error('Invalid or oversized delegations list in trust bundle.');
    }
    const seenDelegations = new Set();
    for (const item of trust.delegations) {
      assertPlainObjectWithKeys(item, ['delegation', 'signature'], [], 'SignedColdRootDelegationV4');
      const { normalized } = validateColdRootDelegationV4(item.delegation, pqc);
      validateDualSignatureV4Structure(item.signature, SIGNING_DOMAIN_DELEGATION_V4);
      if (seenDelegations.has(normalized.delegation_id)) {
        throw new Error(`Duplicate delegation_id '${normalized.delegation_id}' in trust bundle.`);
      }
      seenDelegations.add(normalized.delegation_id);
      delegations.push({
        delegation: normalized,
        signature: normalizeDualSignature(item.signature),
      });
    }
  }
  return {
    format: 'os.trust',
    version: TRUST_VERSION,
    epoch: trust.epoch,
    min_release_seq: trust.min_release_seq,
    root_mldsa_keys,
    root_slh_keys,
    release_keys,
    release_slh_keys,
    revoked: [...revokedSet].sort(),
    min_delegation_revocation_seq,
    revoked_delegations: [...revokedDelegationsSet].sort(),
    delegations,
  };
}

export function validateTrustV3(trust, pqc) {
  return validateTrustV4(trust, pqc);
}

function keyMapsEqual(a, b) {
  const aKeys = Object.keys(a ?? {}).sort();
  const bKeys = Object.keys(b ?? {}).sort();
  if (aKeys.length !== bKeys.length) return false;
  for (let i = 0; i < aKeys.length; i++) {
    const k = aKeys[i];
    if (k !== bKeys[i]) return false;
    if (a[k].alg !== b[k].alg || a[k].public_key !== b[k].public_key) return false;
  }
  return true;
}

function detachedEqual(a, b) {
  return Boolean(
    a && b
    && a.format === b.format
    && a.version === b.version
    && a.alg === b.alg
    && a.key === b.key
    && a.signature === b.signature,
  );
}

function delegationsEqual(aList, bList) {
  const a = Array.isArray(aList) ? aList : [];
  const b = Array.isArray(bList) ? bList : [];
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const da = a[i]?.delegation;
    const db = b[i]?.delegation;
    const sa = a[i]?.signature;
    const sb = b[i]?.signature;
    if (!da || !db || !sa || !sb) return false;
    if (
      da.version !== db.version
      || da.delegation_id !== db.delegation_id
      || da.scope !== db.scope
      || da.publisher !== db.publisher
      || da.publisher_key_id !== db.publisher_key_id
      || da.key_epoch !== db.key_epoch
      || da.ml_dsa_87_pk_b64 !== db.ml_dsa_87_pk_b64
      || da.dsa_kid_hex !== db.dsa_kid_hex
      || da.slh_dsa_sha2_256s_pk_b64 !== db.slh_dsa_sha2_256s_pk_b64
      || da.slh_kid_hex !== db.slh_kid_hex
      || da.not_before !== db.not_before
      || da.expires_at !== db.expires_at
      || da.revocation_seq !== db.revocation_seq
    ) {
      return false;
    }
    if (
      sa.version !== sb.version
      || sa.domain !== sb.domain
      || !detachedEqual(sa.mldsa, sb.mldsa)
      || !detachedEqual(sa.slh, sb.slh)
    ) {
      return false;
    }
  }
  return true;
}

function trustsEqual(a, b) {
  if (
    a.version !== b.version
    || a.epoch !== b.epoch
    || a.min_release_seq !== b.min_release_seq
    || (a.min_delegation_revocation_seq ?? 0) !== (b.min_delegation_revocation_seq ?? 0)
  ) {
    return false;
  }
  const aRev = [...new Set(a.revoked ?? [])].sort();
  const bRev = [...new Set(b.revoked ?? [])].sort();
  if (aRev.length !== bRev.length || aRev.some((v, i) => v !== bRev[i])) return false;
  const aRevDel = [...new Set(a.revoked_delegations ?? [])].sort();
  const bRevDel = [...new Set(b.revoked_delegations ?? [])].sort();
  if (aRevDel.length !== bRevDel.length || aRevDel.some((v, i) => v !== bRevDel[i])) return false;
  return keyMapsEqual(a.root_mldsa_keys, b.root_mldsa_keys)
    && keyMapsEqual(a.root_slh_keys, b.root_slh_keys)
    && keyMapsEqual(a.release_keys, b.release_keys)
    && keyMapsEqual(a.release_slh_keys, b.release_slh_keys)
    && delegationsEqual(a.delegations, b.delegations);
}

export function verifyDetachedPqcV4(domain, rawPayloadBytes, detached, keyMap, revokedList, requiredAlg, pqc) {
  if (isLegacyV3ArtifactDomain(domain)) {
    throw new Error('Legacy v3 single-signature domain rejected; dual-signed v4 domain required.');
  }
  if (domain !== SIGNING_DOMAIN_TRUST_ROTATION_V3 && !isV4SigningDomain(domain)) {
    throw new Error(`Unsupported signing domain: ${domain}`);
  }
  const sigBytes = validateDetachedHeaderV4(detached, requiredAlg, 'os.signature v4');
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
  const pkBytes = decodeBase64UrlStrict(entry.public_key, pkLen);
  if (pqc.key_id_hex(entry.alg, pkBytes) !== detached.key) {
    throw new Error('Publisher key identifier mismatch.');
  }
  const payload = rawPayloadBytes instanceof Uint8Array ? rawPayloadBytes : new Uint8Array(rawPayloadBytes);
  const ok = requiredAlg === ALG_ML_DSA_87
    ? pqc.verify_ml_dsa_87(domain, payload, pkBytes, sigBytes)
    : pqc.verify_slh_dsa_sha2_256s(domain, payload, pkBytes, sigBytes);
  if (!ok) {
    throw new Error('Invalid release signature.');
  }
  return detached.key;
}

export function verifyDetachedPqcV3(domain, rawPayloadBytes, detached, keyMap, revokedList, requiredAlg, pqc) {
  return verifyDetachedPqcV4(domain, rawPayloadBytes, detached, keyMap, revokedList, requiredAlg, pqc);
}

export function verifyColdRootDelegationV4(signedDelegation, trust, pqc, nowSec = Math.floor(Date.now() / 1000)) {
  const validTrust = validateTrustV4(trust, pqc);
  if (typeof nowSec !== 'number' || !Number.isSafeInteger(nowSec) || Object.is(nowSec, -0) || nowSec < 0) {
    throw new Error('Invalid delegation verification timestamp.');
  }
  assertPlainObjectWithKeys(signedDelegation, ['delegation', 'signature'], [], 'SignedColdRootDelegationV4');
  const { normalized: del, mldsaPk, slhPk } = validateColdRootDelegationV4(signedDelegation.delegation, pqc);
  if (nowSec < del.not_before) {
    throw new Error('Cold-root delegation is not yet valid.');
  }
  if (nowSec >= del.expires_at) {
    throw new Error('Cold-root delegation has expired.');
  }
  if (del.revocation_seq < validTrust.min_delegation_revocation_seq) {
    throw new Error('Cold-root delegation revocation_seq is below trust min_delegation_revocation_seq floor.');
  }
  if (validTrust.revoked_delegations.includes(del.delegation_id)) {
    throw new Error('Cold-root delegation has been revoked.');
  }
  if (validTrust.revoked.includes(del.dsa_kid_hex)) {
    throw new Error('Cold-root delegation ML-DSA-87 key is revoked.');
  }
  if (validTrust.revoked.includes(del.slh_kid_hex)) {
    throw new Error('Cold-root delegation SLH-DSA-SHA2-256s key is revoked.');
  }
  validateDualSignatureV4Structure(signedDelegation.signature, SIGNING_DOMAIN_DELEGATION_V4);
  const transcript = encodeFields([
    UTF8_ENCODER.encode(SIGNING_DOMAIN_DELEGATION_V4),
    UTF8_ENCODER.encode('4'),
    UTF8_ENCODER.encode(del.delegation_id),
    UTF8_ENCODER.encode(del.scope),
    UTF8_ENCODER.encode(del.publisher),
    UTF8_ENCODER.encode(del.publisher_key_id),
    u32BeBytes(del.key_epoch),
    UTF8_ENCODER.encode(del.dsa_kid_hex),
    UTF8_ENCODER.encode(del.slh_kid_hex),
    u64BeBytes(del.not_before),
    u64BeBytes(del.expires_at),
    u64BeBytes(del.revocation_seq),
    mldsaPk,
    slhPk,
  ]);
  verifyDetachedPqcV4(
    SIGNING_DOMAIN_DELEGATION_V4,
    transcript,
    signedDelegation.signature.mldsa,
    validTrust.root_mldsa_keys,
    validTrust.revoked,
    ALG_ML_DSA_87,
    pqc,
  );
  verifyDetachedPqcV4(
    SIGNING_DOMAIN_DELEGATION_V4,
    transcript,
    signedDelegation.signature.slh,
    validTrust.root_slh_keys,
    validTrust.revoked,
    ALG_SLH_DSA_SHA2_256S,
    pqc,
  );
  return {
    delegation: del,
    mldsaPk,
    slhPk,
    dsaKid: del.dsa_kid_hex,
    slhKid: del.slh_kid_hex,
  };
}

function verifyDualWithRawKeys(domain, payload, sigObj, mldsaPk, slhPk, pqc) {
  if (payload.byteLength > MANIFEST_MAX) {
    throw new Error(`Payload exceeds byte limit (${MANIFEST_MAX}).`);
  }
  const { mldsaSigBytes, slhSigBytes } = validateDualSignatureV4Structure(sigObj, domain);
  if (mldsaPk.byteLength !== ML_DSA_87_PK_LEN) {
    throw new Error('Invalid ML-DSA-87 public key length.');
  }
  if (slhPk.byteLength !== SLH_DSA_SHA2_256S_PK_LEN) {
    throw new Error('Invalid SLH-DSA-SHA2-256s public key length.');
  }
  const dsaKid = pqc.key_id_hex(ALG_ML_DSA_87, mldsaPk);
  const slhKid = pqc.key_id_hex(ALG_SLH_DSA_SHA2_256S, slhPk);
  if (sigObj.mldsa.key !== dsaKid) {
    throw new Error('ML-DSA-87 key identifier mismatch.');
  }
  if (sigObj.slh.key !== slhKid) {
    throw new Error('SLH-DSA-SHA2-256s key identifier mismatch.');
  }
  if (!pqc.verify_ml_dsa_87(domain, payload, mldsaPk, mldsaSigBytes)) {
    throw new Error('Invalid ML-DSA-87 signature.');
  }
  if (!pqc.verify_slh_dsa_sha2_256s(domain, payload, slhPk, slhSigBytes)) {
    throw new Error('Invalid SLH-DSA-SHA2-256s signature.');
  }
  return { mldsaKey: dsaKid, slhKey: slhKid };
}

const CATALOG_DDI_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);

function parseOfficialCatalogDdiV4Transcript(payload) {
  if (!(payload instanceof Uint8Array) || payload.byteLength < 4) return null;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const count = view.getUint32(0, false);
  if (count !== 11) return null;
  const fields = [];
  let off = 4;
  for (let i = 0; i < count; i++) {
    if (off + 4 > payload.byteLength) return null;
    const len = view.getUint32(off, false);
    off += 4;
    if (off + len > payload.byteLength) return null;
    fields.push(payload.subarray(off, off + len));
    off += len;
  }
  if (off !== payload.byteLength) return null;
  try {
    const dec = new TextDecoder('utf-8', { fatal: true });
    const domain = dec.decode(fields[0]);
    const schemaVer = dec.decode(fields[1]);
    const publisher = dec.decode(fields[2]);
    const scope = dec.decode(fields[3]);
    const kind = dec.decode(fields[4]);
    const slug = dec.decode(fields[5]);
    const version = dec.decode(fields[6]);
    const publisherKeyId = dec.decode(fields[7]);
    const rootDigestSha384 = dec.decode(fields[9]);
    if (
      domain !== SIGNING_DOMAIN_CATALOG_DDI_V4
      || schemaVer !== '4'
      || publisher !== OFFICIAL_PUBLISHER
      || scope !== SCOPE_OFFICIAL_PUBLIC
      || !CATALOG_DDI_KINDS.has(kind)
      || !slug || !version
      || !validPublisherId(publisherKeyId)
      || fields[8].byteLength !== 4
      || !HEX96.test(rootDigestSha384)
      || fields[10].byteLength !== 48
    ) {
      return null;
    }
    const keyEpoch = new DataView(fields[8].buffer, fields[8].byteOffset, 4).getUint32(0, false);
    if (keyEpoch < 1) return null;
    return { publisher, scope, publisherKeyId, keyEpoch };
  } catch {
    return null;
  }
}

export function verifyDualSignatureV4(domain, rawPayloadBytes, sigObj, trust, pqc, options = {}) {
  const validTrust = validateTrustV4(trust, pqc);
  if (isLegacyV3ArtifactDomain(domain)) {
    throw new Error('Legacy v3 single-signature domain rejected; dual-signed v4 domain required.');
  }
  const isCatalogDdiDomain = domain === SIGNING_DOMAIN_CATALOG_DDI_V4;
  if (!isV4ArtifactDomain(domain) && !isCatalogDdiDomain) {
    throw new Error('Unknown or disallowed v4 artifact signing domain.');
  }
  const payload = rawPayloadBytes instanceof Uint8Array
    ? rawPayloadBytes
    : ArrayBuffer.isView(rawPayloadBytes)
      ? new Uint8Array(rawPayloadBytes.buffer, rawPayloadBytes.byteOffset, rawPayloadBytes.byteLength)
      : new Uint8Array(rawPayloadBytes);
  if (payload.byteLength > MANIFEST_MAX) {
    throw new Error(`Payload exceeds byte limit (${MANIFEST_MAX}).`);
  }
  validateDualSignatureV4Structure(sigObj, domain);
  if (validTrust.revoked.includes(sigObj.mldsa.key)) {
    throw new Error('Publisher ML-DSA-87 key is revoked.');
  }
  if (validTrust.revoked.includes(sigObj.slh.key)) {
    throw new Error('Publisher SLH-DSA-SHA2-256s key is revoked.');
  }

  // Source 1: active non-revoked direct release key pair (NEVER mixed across sources;
  // restricted to release/image/kernel/OCI artifact domains).
  if (
    !isCatalogDdiDomain
    && Object.hasOwn(validTrust.release_keys, sigObj.mldsa.key)
    && Object.hasOwn(validTrust.release_slh_keys, sigObj.slh.key)
  ) {
    const mldsaKey = verifyDetachedPqcV4(
      domain,
      payload,
      sigObj.mldsa,
      validTrust.release_keys,
      validTrust.revoked,
      ALG_ML_DSA_87,
      pqc,
    );
    const slhKey = verifyDetachedPqcV4(
      domain,
      payload,
      sigObj.slh,
      validTrust.release_slh_keys,
      validTrust.revoked,
      ALG_SLH_DSA_SHA2_256S,
      pqc,
    );
    return { mldsaKey, slhKey, source: 'release_keys', delegationId: null };
  }

  // Phase 3 R2 H1: Embedded `official_public` ColdRootDelegationV4 entries are restricted
  // STRICTLY to `os.catalog.ddi.v4` — never accept an official_public catalog delegation
  // over unscoped `os.release.v4`, `os.image.v4`, `os.kernel.v4`, or `os.oci.artifact.v4` bytes!
  const matchesEmbeddedDelegation = validTrust.delegations.some(
    del => del.delegation.dsa_kid_hex === sigObj.mldsa.key
      && del.delegation.slh_kid_hex === sigObj.slh.key,
  );
  if (!isCatalogDdiDomain) {
    if (matchesEmbeddedDelegation) {
      throw new Error('Cold-root official_public delegations are restricted strictly to os.catalog.ddi.v4.');
    }
    throw new Error('Release publisher key pair is not trusted.');
  }

  // Source 2: single embedded verified ColdRootDelegationV4 (`os.catalog.ddi.v4` ONLY)
  // whose paired keys match BOTH signatures and whose bound scope/publisher/keyId/epoch
  // match the canonical 11-field `os.catalog.ddi.v4` transcript.
  const hasExplicitNow = options && options.nowSec !== undefined && options.nowSec !== null;
  if (hasExplicitNow || options?.allowDelegations === true) {
    const parsedTranscript = parseOfficialCatalogDdiV4Transcript(payload);
    if (!parsedTranscript) {
      throw new Error('Cold-root official_public delegations require a canonical 11-field os.catalog.ddi.v4 transcript.');
    }
    const ts = resolveNowSec(options);
    let lastErr = null;
    for (const del of validTrust.delegations) {
      if (
        del.delegation.scope === SCOPE_OFFICIAL_PUBLIC
        && del.delegation.publisher === OFFICIAL_PUBLISHER
        && del.delegation.publisher_key_id === parsedTranscript.publisherKeyId
        && del.delegation.key_epoch === parsedTranscript.keyEpoch
        && del.delegation.dsa_kid_hex === sigObj.mldsa.key
        && del.delegation.slh_kid_hex === sigObj.slh.key
      ) {
        try {
          const { mldsaPk, slhPk } = verifyColdRootDelegationV4(del, validTrust, pqc, ts);
          const verified = verifyDualWithRawKeys(domain, payload, sigObj, mldsaPk, slhPk, pqc);
          return {
            ...verified,
            source: 'delegation',
            delegationId: del.delegation.delegation_id,
          };
        } catch (err) {
          lastErr = err;
        }
      }
    }
    if (lastErr) throw lastErr;
  }

  throw new Error('Release publisher key pair is not trusted.');
}

function validateRotationDelegationFields(rotation, nextTrust) {
  if (rotation.revoked_delegations !== undefined) {
    if (!Array.isArray(rotation.revoked_delegations) || rotation.revoked_delegations.length > MAX_REVOKED_DELEGATIONS) {
      throw new Error('Invalid or oversized revoked_delegations in rotation payload.');
    }
    const nextRevSet = new Set(nextTrust.revoked_delegations ?? []);
    const seen = new Set();
    for (const id of rotation.revoked_delegations) {
      if (!validDelegationId(id)) {
        throw new Error('Invalid revoked delegation_id in rotation payload.');
      }
      if (seen.has(id)) {
        throw new Error(`Duplicate revoked delegation_id '${id}' in rotation payload.`);
      }
      seen.add(id);
      if (!nextRevSet.has(id)) {
        throw new Error(`Rotation revoked_delegations entry '${id}' missing from next trust bundle.`);
      }
    }
  }
  if (rotation.min_delegation_revocation_seq !== undefined && rotation.min_delegation_revocation_seq !== null) {
    if (!isStrictU64Field(rotation, 'min_delegation_revocation_seq')) {
      throw new Error('Invalid min_delegation_revocation_seq in rotation payload.');
    }
    if (rotation.min_delegation_revocation_seq !== nextTrust.min_delegation_revocation_seq) {
      throw new Error('Rotation min_delegation_revocation_seq mismatch with next trust bundle.');
    }
  }
}

export function checkTrustMinReleaseSeq(trust, explicitSeq) {
  const signedFloor = trust?.min_release_seq ?? 0;
  if (!Number.isSafeInteger(signedFloor) || signedFloor < 0) {
    throw new Error('Invalid trust bundle min_release_seq.');
  }
  if (signedFloor > 0) {
    if (explicitSeq === null || explicitSeq === undefined) {
      throw new Error(`Release downgrade refused: missing release_seq (signed min_release_seq floor is ${signedFloor}).`);
    }
    if (explicitSeq < signedFloor) {
      throw new Error(`Release downgrade refused: seq ${explicitSeq} < signed min_release_seq ${signedFloor}.`);
    }
  }
}

export async function verifyTrustRotationV3(
  currentRawTrustBytes,
  currentTrust,
  rawRotationBytes,
  rotationSigObj,
  pqc,
  cryptoApi = globalThis.crypto,
) {
  if (!(currentRawTrustBytes instanceof Uint8Array) && !ArrayBuffer.isView(currentRawTrustBytes)) {
    throw new Error('Trust rotation requires exact predecessor raw trust bytes.');
  }
  const prevBytes = currentRawTrustBytes instanceof Uint8Array
    ? currentRawTrustBytes
    : new Uint8Array(currentRawTrustBytes.buffer, currentRawTrustBytes.byteOffset, currentRawTrustBytes.byteLength);
  // Derive keys, revocations, epoch, and min_release_seq strictly from the exact predecessor bytes.
  const validCurrent = validateTrustV4(parseStrictJsonBytes(prevBytes, 'predecessor os.trust v4'), pqc);
  if (currentTrust !== null && currentTrust !== undefined) {
    const suppliedCurrent = validateTrustV4(currentTrust, pqc);
    if (!trustsEqual(validCurrent, suppliedCurrent)) {
      throw new Error('Predecessor trust object does not match predecessor raw bytes.');
    }
  }
  const parsedSig = rotationSigObj instanceof Uint8Array || ArrayBuffer.isView(rotationSigObj)
    ? parseStrictJsonBytes(rotationSigObj, 'os.rotation-signatures v3')
    : typeof rotationSigObj === 'string'
      ? parseStrictJsonText(rotationSigObj, 'os.rotation-signatures v3')
      : rotationSigObj;
  assertPlainObjectWithKeys(parsedSig, ['format', 'version', 'mldsa', 'slh'], [], 'os.rotation-signatures v3');
  if (parsedSig.format !== 'os.rotation-signatures' || !isStrictU32Field(parsedSig, 'version') || parsedSig.version !== ROTATION_VERSION) {
    throw new Error('Unsupported rotation signatures format.');
  }
  const rotBytes = rawRotationBytes instanceof Uint8Array ? rawRotationBytes : new Uint8Array(rawRotationBytes);
  const payload = parseStrictJsonBytes(rotBytes, 'os.trust.rotation v3');
  assertPlainObjectWithKeys(
    payload,
    ['format', 'version', 'epoch', 'previous_trust_sha384', 'trust_b64'],
    ['min_delegation_revocation_seq', 'revoked_delegations'],
    'os.trust.rotation v3',
  );
  if (payload.format !== 'os.trust.rotation' || !isStrictU32Field(payload, 'version') || payload.version !== ROTATION_VERSION) {
    throw new Error('Unsupported trust rotation format.');
  }
  if (!isStrictU64Field(payload, 'epoch') || payload.epoch !== validCurrent.epoch + 1) {
    throw new Error(`Trust rotation epoch mismatch (expected ${validCurrent.epoch + 1}, got ${payload.epoch}).`);
  }
  if (typeof payload.previous_trust_sha384 !== 'string' || !HEX96.test(payload.previous_trust_sha384)) {
    throw new Error('Invalid previous_trust_sha384 in trust rotation.');
  }
  const currentSha384 = await sha384Hex(prevBytes, cryptoApi);
  if (payload.previous_trust_sha384 !== currentSha384) {
    throw new Error('Trust rotation previous_trust_sha384 mismatch.');
  }
  // Dual-signature requirement: BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s (v4 Detached) MUST verify over exact raw rotation bytes.
  const mldsaSigner = verifyDetachedPqcV4(
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    parsedSig.mldsa,
    validCurrent.root_mldsa_keys,
    validCurrent.revoked,
    ALG_ML_DSA_87,
    pqc,
  );
  const slhSigner = verifyDetachedPqcV4(
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    parsedSig.slh,
    validCurrent.root_slh_keys,
    validCurrent.revoked,
    ALG_SLH_DSA_SHA2_256S,
    pqc,
  );
  if (typeof payload.trust_b64 !== 'string' || payload.trust_b64.length === 0) {
    throw new Error('Invalid trust_b64 in trust rotation.');
  }
  const nextRawTrustBytes = decodeBase64UrlStrict(payload.trust_b64);
  const nextTrustRaw = parseStrictJsonBytes(nextRawTrustBytes, 'rotated os.trust v4');
  const nextTrust = validateTrustV4(nextTrustRaw, pqc);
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
  if (nextTrust.min_delegation_revocation_seq < validCurrent.min_delegation_revocation_seq) {
    throw new Error('Trust rotation attempted min_delegation_revocation_seq downgrade.');
  }
  const nextRevokedDelegations = new Set(nextTrust.revoked_delegations);
  for (const revDel of validCurrent.revoked_delegations) {
    if (!nextRevokedDelegations.has(revDel)) {
      throw new Error(`Trust rotation dropped revoked delegation ${revDel}.`);
    }
  }
  validateRotationDelegationFields(payload, nextTrust);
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

async function selectIdempotentRotationSuffix(headBytes, headTrust, rotations, cryptoApi = globalThis.crypto) {
  if (!rotations.length) return [];
  const parsed = [];
  for (let i = 0; i < rotations.length; i++) {
    const rot = rotations[i];
    const payload = parseStrictJsonBytes(rot.rawBytes, 'os.trust.rotation v3');
    assertPlainObjectWithKeys(
      payload,
      ['format', 'version', 'epoch', 'previous_trust_sha384', 'trust_b64'],
      ['min_delegation_revocation_seq', 'revoked_delegations'],
      'os.trust.rotation v3',
    );
    if (payload.format !== 'os.trust.rotation' || !isStrictU32Field(payload, 'version') || payload.version !== ROTATION_VERSION) {
      throw new Error('Unsupported trust rotation format.');
    }
    if (!isStrictU64Field(payload, 'epoch') || payload.epoch < 2) {
      throw new Error(`Invalid trust rotation epoch (${payload.epoch}).`);
    }
    if (typeof payload.previous_trust_sha384 !== 'string' || !HEX96.test(payload.previous_trust_sha384)) {
      throw new Error('Invalid previous_trust_sha384 in trust rotation.');
    }
    if (typeof payload.trust_b64 !== 'string' || payload.trust_b64.length === 0) {
      throw new Error('Invalid trust_b64 in trust rotation.');
    }
    const nextBytes = decodeBase64UrlStrict(payload.trust_b64);
    const nextSha384 = await sha384Hex(nextBytes, cryptoApi);
    if (i > 0) {
      const prev = parsed[i - 1];
      if (payload.epoch !== prev.payload.epoch + 1 || payload.previous_trust_sha384 !== prev.nextSha384) {
        throw new Error('Discontinuous trust rotation chain.');
      }
    }
    parsed.push({ rot, payload, nextBytes, nextSha384 });
  }

  const headSha384 = await sha384Hex(headBytes, cryptoApi);
  if (parsed[0].payload.previous_trust_sha384 === headSha384 && parsed[0].payload.epoch === headTrust.epoch + 1) {
    return rotations;
  }
  for (let i = 0; i < parsed.length; i++) {
    if (parsed[i].payload.epoch === headTrust.epoch && bytesEqual(parsed[i].nextBytes, headBytes)) {
      return rotations.slice(i + 1);
    }
  }
  if (parsed[0].payload.epoch !== headTrust.epoch + 1) {
    throw new Error(`Trust rotation epoch mismatch (expected ${headTrust.epoch + 1}, got ${parsed[0].payload.epoch}).`);
  }
  throw new Error('Trust rotation previous_trust_sha384 mismatch.');
}

function trustSnapshot(trustRoot) {
  if (!trustRoot) return { absent: true, epoch: null, rawTrustB64: null };
  return {
    absent: false,
    epoch: trustRoot.trust?.epoch ?? null,
    rawTrustB64: trustRoot.rawTrustB64 ?? null,
  };
}

function matchesTrustSnapshot(currentTrustRoot, expected) {
  if (expected.absent) return !currentTrustRoot;
  return Boolean(
    currentTrustRoot
    && currentTrustRoot.trust?.epoch === expected.epoch
    && currentTrustRoot.rawTrustB64 === expected.rawTrustB64,
  );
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

function extractReleaseSeq(release) {
  let explicitSeq = null;
  if (release.release_seq !== undefined) {
    if (!isStrictU64Field(release, 'release_seq')) {
      throw new Error('Invalid release_seq in release manifest.');
    }
    explicitSeq = release.release_seq;
  }
  if (release.provenance?.release_seq !== undefined) {
    if (typeof release.provenance.release_seq !== 'string' || !/^\d+$/.test(release.provenance.release_seq)) {
      throw new Error('Invalid provenance.release_seq in release manifest.');
    }
    const parsed = Number(release.provenance.release_seq);
    if (!Number.isSafeInteger(parsed) || parsed < 0 || String(parsed) !== release.provenance.release_seq.replace(/^0+(?=\d)/, '')) {
      throw new Error('Out-of-range provenance.release_seq in release manifest.');
    }
    if (explicitSeq !== null && explicitSeq !== parsed) {
      throw new Error('Conflicting release_seq and provenance.release_seq.');
    }
    explicitSeq = parsed;
  }
  return explicitSeq;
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
