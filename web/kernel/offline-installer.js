// Atomic Offline Release v3 Installer & Offline Service Worker (CNSA 2.0 / Pure-PQC).
//
// - Persists a profile-wide anchored monotonic Trust v3 head (`rawTrustB64` + parsed `os.trust` v3)
//   in IndexedDB `{ durability: "strict" }`: keys, revocations, and `min_release_seq` update ONLY
//   via a dual-signed `os.trust.rotation.v3` chain (BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s over
//   exact raw bytes chained via `previous_trust_sha384`). Unsigned `/boot/entries` mutations are
//   strictly rejected.
// - Streams & verifies every blob (full SHA-384 via `pqc-verify.wasm` `IncrementalSha384` + every
//   chunk SHA-384 via WebCrypto) in bounded `<= 1 MiB` buffers straight into OPFS staging using
//   atomic temp-file + checked write + rename.
// - Enforces full symlink-confinement and `Base + Sysext + Confext` composition rules plus
//   Cache Storage loader asset integrity checks (`client_kernel_sha384`, `pqc_verify_sha384`) on
//   both install and offline boot.
// - Holds a shared Web Lock (`os-boot-attempt:<releaseId>`) during Stage 1 boot so concurrent
//   tab/iframe navigations never prematurely auto-roll back a healthy upgrade.
// - When evaluated in a ServiceWorkerGlobalScope (`/offline-sw.js`), routes `/boot/entries`
//   network-first (applying only verified dual-signed rotations) and serves OPFS `/boot/blobs/*`
//   Range requests via bounded `file.slice(...)` + covering-chunk SHA-384 verification.

import { openStrictWriteTransaction } from './fs-store.js';

export const OFFLINE_DB_NAME = 'os-offline-releases-v2';
export const OFFLINE_DB_VERSION = 1;
export const OFFLINE_STORE = 'state';
export const OFFLINE_STATE_KEY = 'generations';
export const OFFLINE_STATE_VERSION = 3;
export const CACHE_PREFIX = 'os-release-v3:';
export const PQC_VERIFY_CACHE_NAME = 'os-pqc-verify-v1';
export const BOOT_LOCK_PREFIX = 'os-boot-attempt:';

export const RELEASE_VERSION = 4;
export const IMAGE_VERSION = 4;
export const TRUST_VERSION = 4;
export const SIGNATURE_VERSION = 4;
export const DELEGATION_VERSION = 4;
export const ROTATION_VERSION = 3;
export const IMAGE_ABI = 1;
export const IMAGE_LEVEL = 1;
export const PROTOCOL_VERSION = 2;
export const SCHEMA_VERSION = 10;
export const HOST_ADAPTER_VERSION = 2;
export const MANIFEST_MAX = 4 * 1024 * 1024;
export const CHUNK_SIZE_MIN = 64 * 1024;
export const CHUNK_SIZE_MAX = 1024 * 1024;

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

export const EMPTY_SHA384 = '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b';

const MAX_TRUST_DELEGATIONS = 256;
const MAX_REVOKED_DELEGATIONS = 4096;
const MAX_KERNEL_CMDLINE_LEN = 4096;
const OFFICIAL_PUBLISHER = 'root';
const SCOPE_OFFICIAL_PUBLIC = 'official_public';
const UTF8_ENCODER = new TextEncoder();
const PUBLISHER_ID_RE = /^[A-Za-z0-9:._-]+$/;
const DELEGATION_ID_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

const PQC_VERIFY_JS_V = typeof __OS_PQC_VERIFY_JS_V__ === 'string' && __OS_PQC_VERIFY_JS_V__ ? `?v=${__OS_PQC_VERIFY_JS_V__}` : '';
const PQC_VERIFY_WASM_V = typeof __OS_PQC_VERIFY_WASM_V__ === 'string' && __OS_PQC_VERIFY_WASM_V__ ? `?v=${__OS_PQC_VERIFY_WASM_V__}` : '';
const PQC_VERIFY_ASSET_MAX = 16 * 1024 * 1024;
const MAX_TRUST_CAS_RETRIES = 4;
const KERNEL_ABI_VERSION = 1;

const ALLOWED_IMAGE_FEATURES = new Set(['wasi-preview1', 'os-abi-1', 'wasix-fork-v4']);
const INITRAMFS_DIRS = new Set(['/dev', '/proc', '/run', '/sysroot', '/tmp']);
const ROOT_TEMPLATE_DIRS = new Set([
  '/.extra', '/.extra/sysext', '/.extra/confext', '/.extra/credentials',
  '/boot', '/dev', '/dev/pts', '/mnt', '/mnt/cloud', '/mnt/local', '/mnt/public', '/mnt/shared',
  '/mnt/sysroots', '/opt', '/opt/private', '/proc', '/run', '/srv', '/sys', '/tmp', '/usr', '/usr/lib',
  '/usr/lib/repart.d', '/usr/lib/sysupdate.d',
]);
const BASE_TOP_LINKS = new Set(['/bin', '/sbin', '/lib', '/lib64']);
const BASE_MERGE_DIRS = new Set(['/opt', '/etc']);

export const REQUIRED_INITRAMFS_BINS = [
  '/init',
  '/bin/mount',
  '/bin/switch_root',
  '/bin/cowfsck',
  '/bin/sh',
];

const PROTECTED_PATHS = [
  '/etc/passwd',
  '/etc/group',
  '/etc/shadow',
  '/etc/gshadow',
  '/etc/sudoers',
  '/etc/sudoers.d',
  '/etc/os-trust',
  '/etc/os/homed-keys',
  '/etc/os-release',
  '/usr/lib/os-release',
  '/etc/initrd-release',
  '/usr/lib/initrd-release',
];

const HEX96 = /^[a-f0-9]{96}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const DIGITS_RE = /^\d+$/;
const PINNED_PQC_VERIFY_JS_SHA384 = typeof __OS_PQC_VERIFY_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_JS_SHA384__)
  ? __OS_PQC_VERIFY_JS_SHA384__
  : null;
const PINNED_PQC_VERIFY_WASM_SHA384 = typeof __OS_PQC_VERIFY_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_VERIFY_WASM_SHA384__)
  ? __OS_PQC_VERIFY_WASM_SHA384__
  : null;
const SW_HAS_BUNDLED_PQC_GLUE = typeof __OS_SW_HAS_BUNDLED_PQC_GLUE__ === 'boolean' && __OS_SW_HAS_BUNDLED_PQC_GLUE__;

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

function toHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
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
  const data = bytes instanceof Uint8Array
    ? bytes
    : ArrayBuffer.isView(bytes)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : new Uint8Array(bytes);
  if (data.byteLength > maxBytes) {
    throw new Error(`${label} exceeds byte limit (${maxBytes}).`);
  }
  const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
  return parseStrictJsonText(text, label);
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

function randomHex(bytes = 12) {
  const buf = new Uint8Array(bytes);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < bytes; i++) buf[i] = Math.floor(Math.random() * 256);
  }
  return toHex(buf);
}

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

function below(path, root) {
  return path === root || path.startsWith(root + '/');
}

function isProtected(path) {
  return PROTECTED_PATHS.some(p => below(path, p));
}

function isProtectedAncestor(dir) {
  if (!validPath(dir)) return false;
  if (dir === '/') return true;
  return PROTECTED_PATHS.some(p => below(p, dir));
}

function hasAnyWhiteoutSegment(path) {
  if (path === '/') return false;
  return path.slice(1).split('/').some(seg => seg.startsWith('.wh.'));
}

function hasForbiddenExtensionWhiteout(path) {
  if (path === '/') return false;
  const segments = path.slice(1).split('/');
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    const isLast = idx + 1 === segments.length;
    if (seg === '.wh..wh..opq') {
      if (!isLast) return true;
      const dir = parentPath(path);
      if (isProtected(dir) || isProtectedAncestor(dir)) return true;
    } else if (seg.startsWith('.wh..wh.')) {
      return true;
    } else if (seg.startsWith('.wh.')) {
      const targetName = seg.slice(4);
      if (!isLast || !targetName || targetName === '.' || targetName === '..' || targetName.startsWith('.wh.')) {
        return true;
      }
      const dir = parentPath(path);
      const whitedOut = dir === '/' ? `/${targetName}` : `${dir}/${targetName}`;
      if (isProtected(whitedOut) || isProtectedAncestor(whitedOut)) return true;
    }
  }
  return false;
}

function resolveLexicalSymlink(linkPath, target) {
  if (typeof target !== 'string' || !target || target.length > 4096 || target.includes('\0')) return null;
  const parts = target.startsWith('/')
    ? []
    : parentPath(linkPath).split('/').filter(Boolean);
  for (const seg of target.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (parts.length === 0) return null;
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return '/' + parts.join('/');
}

function parentPath(path) {
  const idx = path.lastIndexOf('/');
  if (idx <= 0) return '/';
  return path.slice(0, idx);
}

function validPath(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path.length > 4096 || path.includes('\0')) return false;
  if (path === '/') return true;
  return path.slice(1).split('/').every(p => p.length > 0 && p !== '.' && p !== '..' && p.length <= 255);
}

function bytesEqual(a, b) {
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function mimeTypeFor(path) {
  if (path.endsWith('.html')) return 'text/html; charset=utf-8';
  if (path.endsWith('.js') || path.endsWith('.mjs')) return 'application/javascript; charset=utf-8';
  if (path.endsWith('.wasm')) return 'application/wasm';
  if (path.endsWith('.css')) return 'text/css; charset=utf-8';
  if (path.endsWith('.json')) return 'application/json; charset=utf-8';
  if (path.endsWith('.svg')) return 'image/svg+xml';
  if (path.endsWith('.png')) return 'image/png';
  return 'application/octet-stream';
}

function isolatedHeaders(contentType, etag) {
  const headers = new Headers({
    'Content-Type': contentType,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-cache',
  });
  if (etag) headers.set('ETag', etag);
  return headers;
}

async function sha384Hex(bytes, cryptoApi = globalThis.crypto) {
  const subtle = cryptoApi?.subtle ?? globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SHA-384 unavailable.');
  return toHex(await subtle.digest('SHA-384', bytes));
}

function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node);
}

let nodeDistPinsPromise = null;
async function resolveRuntimePqcPins(cryptoApi = globalThis.crypto) {
  if (PINNED_PQC_VERIFY_JS_SHA384 && PINNED_PQC_VERIFY_WASM_SHA384) {
    return {
      jsSha384: PINNED_PQC_VERIFY_JS_SHA384,
      wasmSha384: PINNED_PQC_VERIFY_WASM_SHA384,
    };
  }
  if (isNodeRuntime()) {
    nodeDistPinsPromise ??= (async () => {
      const [fsMod, pathMod, urlMod] = await Promise.all([
        dynamicImport('node:' + 'fs/promises'),
        dynamicImport('node:' + 'path'),
        dynamicImport('node:' + 'url'),
      ]);
      const distDir = pathMod.resolve(pathMod.dirname(urlMod.fileURLToPath(import.meta.url)), '../../dist');
      const [jsBytes, wasmBytes] = await Promise.all([
        fsMod.readFile(pathMod.join(distDir, 'pqc-verify.js')).then(b => new Uint8Array(b)),
        fsMod.readFile(pathMod.join(distDir, 'pqc_verify_bg.wasm')).then(b => new Uint8Array(b)),
      ]);
      const [jsSha384, wasmSha384] = await Promise.all([
        sha384Hex(jsBytes, cryptoApi),
        sha384Hex(wasmBytes, cryptoApi),
      ]);
      return { jsSha384, wasmSha384 };
    })().catch(err => {
      nodeDistPinsPromise = null;
      throw err;
    });
    return nodeDistPinsPromise;
  }
  return { jsSha384: null, wasmSha384: null };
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

async function loadPinnedPqcAsset({
  filename,
  loaderPathField,
  mime,
  versionQuery,
  expectedSha,
  opfs,
  cachesApi,
  cacheStore,
  fetchFn,
  state,
  cryptoApi,
} = {}) {
  if (typeof expectedSha !== 'string' || !HEX96.test(expectedSha)) {
    throw new Error(`Missing compile-time SHA-384 pin for ${filename}.`);
  }

  // 1. Prefer verified blob addressed directly by the compile-time SHA-384 pin in OPFS (0 network!).
  //    NEVER trust a digest read from mutable IDB generation metadata or an unverified manifest!
  if (opfs?.readFile) {
    const raw = await opfs.readFile(`os-releases/blobs/${expectedSha}`).catch(() => null);
    const bytes = cloneOwnedBytes(raw);
    if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) {
      return bytes;
    }
  }

  // 2. Check installed release caches, verifying EVERY hit strictly against the compile-time pin!
  if (state?.generations) {
    const candidateIds = [];
    if (state.active && state.generations[state.active]) candidateIds.push(state.active);
    if (state.previous && state.generations[state.previous] && !candidateIds.includes(state.previous)) {
      candidateIds.push(state.previous);
    }
    for (const id of Object.keys(state.generations)) {
      if (!candidateIds.includes(id)) candidateIds.push(id);
    }
    for (const id of candidateIds) {
      if (!HEX96.test(id)) continue;
      const candidatePaths = [`/${filename}`];
      const loaderPath = state.generations[id]?.loader?.[loaderPathField];
      if (typeof loaderPath === 'string' && validPath(loaderPath) && loaderPath !== '/' && !candidatePaths.includes(loaderPath)) {
        candidatePaths.push(loaderPath);
      }
      for (const relPath of candidatePaths) {
        const pinnedUrl = `/boot/releases/${id}/assets${encodeAssetPath(relPath)}`;
        if (cacheStore?.match) {
          const hit = await cacheStore.match(`${CACHE_PREFIX}${id}`, pinnedUrl).catch(() => null);
          const bytes = await readCacheHitBytes(hit);
          if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
        }
        if (cachesApi?.open) {
          const cache = await cachesApi.open(`${CACHE_PREFIX}${id}`).catch(() => null);
          const hit = cache ? await cache.match(pinnedUrl).catch(() => null) : null;
          const bytes = await readCacheHitBytes(hit);
          if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
        }
      }
    }
  }

  // 3. Try dedicated SW pre-cache `os-pqc-verify-v1`, strictly checking exact compile-time SHA-384!
  const cacheKeys = [`/${filename}?sha384=${expectedSha}`, `/${filename}`];
  if (cachesApi?.open) {
    try {
      const cache = await cachesApi.open(PQC_VERIFY_CACHE_NAME);
      for (const key of cacheKeys) {
        const hit = await cache.match(key);
        const bytes = await readCacheHitBytes(hit);
        if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
      }
    } catch { /* ignore */ }
  }
  if (cacheStore?.match) {
    try {
      for (const key of cacheKeys) {
        const hit = await cacheStore.match(PQC_VERIFY_CACHE_NAME, key);
        const bytes = await readCacheHitBytes(hit);
        if (bytes && await sha384Hex(bytes, cryptoApi) === expectedSha) return bytes;
      }
    } catch { /* ignore */ }
  }

  // 4. Network fallback when online: verify exact compile-time SHA-384 BEFORE caching or returning!
  const fetcher = fetchFn ?? ((...args) => globalThis.fetch(...args));
  const controller = new AbortController();
  const res = await fetcher(`/${filename}${versionQuery}`, { cache: 'no-store', signal: controller.signal });
  if (!res.ok) {
    await cancelBody(res, `HTTP ${res.status}`);
    throw new Error(`Failed to fetch /${filename} (HTTP ${res.status}).`);
  }
  const bytes = cloneOwnedBytes(await readResponseBytesCapped(res, PQC_VERIFY_ASSET_MAX, controller, `/${filename}`));
  if (!bytes || await sha384Hex(bytes, cryptoApi) !== expectedSha) {
    throw new Error(`Pinned ${filename} SHA-384 mismatch.`);
  }
  if (cachesApi?.open) {
    try {
      const cache = await cachesApi.open(PQC_VERIFY_CACHE_NAME);
      await cache.put(
        `/${filename}?sha384=${expectedSha}`,
        new Response(bytes.slice(), { status: 200, headers: isolatedHeaders(mime, `"${expectedSha}"`) }),
      );
      await cache.put(
        `/${filename}`,
        new Response(bytes.slice(), { status: 200, headers: isolatedHeaders(mime, `"${expectedSha}"`) }),
      );
    } catch { /* best-effort */ }
  }
  return bytes;
}

async function importVerifiedPqcJs(jsBytes) {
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

let cachedPqcVerifyPromise = null;
export async function ensurePqcVerify(options = {}) {
  const bypassCache = Boolean(options.noCache);
  if (!bypassCache && cachedPqcVerifyPromise) return cachedPqcVerifyPromise;
  const pending = (async () => {
    // B1: Always use native `globalThis.crypto` for compile-time verifier pin verification.
    const cryptoApi = globalThis.crypto;

    // B1: Production bundles ALWAYS embed unconditional compile-time SHA-384 pins!
    if (PINNED_PQC_VERIFY_JS_SHA384 && PINNED_PQC_VERIFY_WASM_SHA384) {
      if (SW_HAS_BUNDLED_PQC_GLUE) {
        // Classic Service Worker (`offline-sw.js`) binds PQC glue strictly via immutable lexical
        // script-scope `const __OS_BUNDLED_PQC_VERIFY_GLUE` (never mutable `globalThis`).
        const wasmBytes = await loadPinnedPqcAsset({
          filename: 'pqc_verify_bg.wasm',
          loaderPathField: 'pqc_verify_wasm',
          mime: 'application/wasm',
          versionQuery: PQC_VERIFY_WASM_V,
          expectedSha: PINNED_PQC_VERIFY_WASM_SHA384,
          opfs: options.opfs,
          cachesApi: options.cachesApi,
          cacheStore: options.cacheStore,
          fetchFn: options.fetchFn,
          state: options.state,
          cryptoApi,
        });
        await __OS_BUNDLED_PQC_VERIFY_GLUE.default({ module_or_path: wasmBytes });
        return __OS_BUNDLED_PQC_VERIFY_GLUE;
      }

      const [jsBytes, wasmBytes] = await Promise.all([
        loadPinnedPqcAsset({
          filename: 'pqc-verify.js',
          loaderPathField: 'pqc_verify_js',
          mime: 'application/javascript; charset=utf-8',
          versionQuery: PQC_VERIFY_JS_V,
          expectedSha: PINNED_PQC_VERIFY_JS_SHA384,
          opfs: options.opfs,
          cachesApi: options.cachesApi,
          cacheStore: options.cacheStore,
          fetchFn: options.fetchFn,
          state: options.state,
          cryptoApi,
        }),
        loadPinnedPqcAsset({
          filename: 'pqc_verify_bg.wasm',
          loaderPathField: 'pqc_verify_wasm',
          mime: 'application/wasm',
          versionQuery: PQC_VERIFY_WASM_V,
          expectedSha: PINNED_PQC_VERIFY_WASM_SHA384,
          opfs: options.opfs,
          cachesApi: options.cachesApi,
          cacheStore: options.cacheStore,
          fetchFn: options.fetchFn,
          state: options.state,
          cryptoApi,
        }),
      ]);
      const mod = await importVerifiedPqcJs(jsBytes);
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
      const distDir = pathMod.resolve(pathMod.dirname(urlMod.fileURLToPath(import.meta.url)), '../../dist');
      const [jsBytes, wasmBytes] = await Promise.all([
        fsMod.readFile(pathMod.join(distDir, 'pqc-verify.js')).then(b => new Uint8Array(b)),
        fsMod.readFile(pathMod.join(distDir, 'pqc_verify_bg.wasm')).then(b => new Uint8Array(b)),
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
    if (cachedPqcVerifyPromise === cached) cachedPqcVerifyPromise = null;
    throw err;
  });
  cachedPqcVerifyPromise = cached;
  return cached;
}

// --- Pure-PQC v3 trust validation, signature verification & dual-signed rotation ---

function validateTrustKeyMap(map, expectedAlg, expectedPkLen, label, pqc) {
  if (!map || typeof map !== 'object' || Array.isArray(map) || Object.getPrototypeOf(map) !== Object.prototype) {
    throw new Error(`Invalid ${label} in trust bundle.`);
  }
  const normalized = {};
  for (const [keyId, entry] of Object.entries(map)) {
    if (!HEX96.test(keyId)) {
      throw new Error(`Invalid key identifier in ${label}.`);
    }
    assertPlainObjectWithKeys(entry, ['alg', 'public_key'], [], `${label} entry`);
    if (entry.alg !== expectedAlg) {
      throw new Error(`Unexpected algorithm '${entry.alg}' in ${label} (expected '${expectedAlg}').`);
    }
    const pkBytes = decodeBase64UrlStrict(entry.public_key, expectedPkLen);
    if (pqc.key_id_hex(entry.alg, pkBytes) !== keyId) {
      throw new Error('Publisher key identifier mismatch in trust policy.');
    }
    normalized[keyId] = { alg: entry.alg, public_key: entry.public_key };
  }
  return normalized;
}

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

function validateDetachedHeaderV4(sigObj, requiredAlg, label = 'os.signature v4') {
  assertPlainObjectWithKeys(sigObj, ['format', 'version', 'alg', 'key', 'signature'], [], label);
  if (sigObj.format === 'os.signature' && isStrictU32Field(sigObj, 'version') && sigObj.version === 3) {
    throw new Error('Legacy v3 signature rejected; v4 dual signature required.');
  }
  if (sigObj.format !== 'os.signature' || !isStrictU32Field(sigObj, 'version') || sigObj.version !== SIGNATURE_VERSION) {
    throw new Error('Unsupported signature format.');
  }
  if (sigObj.alg !== requiredAlg) {
    throw new Error(`Signature algorithm mismatch (expected '${requiredAlg}', got '${sigObj.alg}').`);
  }
  if (typeof sigObj.key !== 'string' || !HEX96.test(sigObj.key)) {
    throw new Error('Invalid publisher key identifier.');
  }
  const sigLen = requiredAlg === ALG_ML_DSA_87 ? ML_DSA_87_SIG_LEN : SLH_DSA_SHA2_256S_SIG_LEN;
  return decodeBase64UrlStrict(sigObj.signature, sigLen);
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
  return {
    normalized: {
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
    },
    mldsaPk,
    slhPk,
  };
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
  const root_mldsa_keys = validateTrustKeyMap(trust.root_mldsa_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'root_mldsa_keys', pqc);
  const root_slh_keys = validateTrustKeyMap(trust.root_slh_keys, ALG_SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_PK_LEN, 'root_slh_keys', pqc);
  const release_keys = validateTrustKeyMap(trust.release_keys, ALG_ML_DSA_87, ML_DSA_87_PK_LEN, 'release_keys', pqc);
  const release_slh_keys = trust.release_slh_keys === undefined
    ? {}
    : validateTrustKeyMap(trust.release_slh_keys, ALG_SLH_DSA_SHA2_256S, SLH_DSA_SHA2_256S_PK_LEN, 'release_slh_keys', pqc);
  if (!Array.isArray(trust.revoked)) throw new Error('Invalid revoked key list in trust policy.');
  const revokedSet = new Set();
  for (const r of trust.revoked) {
    if (typeof r !== 'string' || !HEX96.test(r)) {
      throw new Error('Invalid revoked key identifier in trust policy.');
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
      throw new Error('Invalid or oversized revoked_delegations in trust policy.');
    }
    for (const delId of trust.revoked_delegations) {
      if (!validDelegationId(delId)) {
        throw new Error('Invalid revoked delegation_id in trust policy.');
      }
      revokedDelegationsSet.add(delId);
    }
  }
  const delegations = [];
  if (trust.delegations !== undefined) {
    if (!Array.isArray(trust.delegations) || trust.delegations.length > MAX_TRUST_DELEGATIONS) {
      throw new Error('Invalid or oversized delegations list in trust policy.');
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

function verifySingleDetachedV4With(pqc, domain, bytes, sigObj, trust, { requiredAlg, keyMap }) {
  if (isLegacyV3ArtifactDomain(domain)) {
    throw new Error('Legacy v3 single-signature domain rejected; dual-signed v4 domain required.');
  }
  if (domain !== SIGNING_DOMAIN_TRUST_ROTATION_V3 && !isV4SigningDomain(domain)) {
    throw new Error(`Unsupported signing domain: ${domain}`);
  }
  const sigBytes = validateDetachedHeaderV4(sigObj, requiredAlg, 'os.signature v4');
  if (!trust || typeof trust !== 'object') {
    throw new Error('Missing publisher trust configuration.');
  }
  const revoked = Array.isArray(trust.revoked) ? trust.revoked : [];
  if (revoked.includes(sigObj.key)) {
    throw new Error('Release publisher key is revoked.');
  }
  const entry = keyMap && typeof keyMap === 'object' && Object.hasOwn(keyMap, sigObj.key)
    ? keyMap[sigObj.key]
    : null;
  if (!entry) {
    throw new Error('Release publisher is not trusted.');
  }
  assertPlainObjectWithKeys(entry, ['alg', 'public_key'], [], 'trust key entry');
  if (entry.alg !== sigObj.alg || entry.alg !== requiredAlg) {
    throw new Error('Publisher key algorithm mismatch.');
  }
  const pkLen = requiredAlg === ALG_ML_DSA_87 ? ML_DSA_87_PK_LEN : SLH_DSA_SHA2_256S_PK_LEN;
  const pkBytes = decodeBase64UrlStrict(entry.public_key, pkLen);
  if (pqc.key_id_hex(entry.alg, pkBytes) !== sigObj.key) {
    throw new Error('Publisher key identifier mismatch.');
  }
  const payload = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const ok = requiredAlg === ALG_ML_DSA_87
    ? pqc.verify_ml_dsa_87(domain, payload, pkBytes, sigBytes)
    : pqc.verify_slh_dsa_sha2_256s(domain, payload, pkBytes, sigBytes);
  if (!ok) {
    throw new Error(`Invalid ${requiredAlg} signature.`);
  }
  return sigObj.key;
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
  verifySingleDetachedV4With(pqc, SIGNING_DOMAIN_DELEGATION_V4, transcript, signedDelegation.signature.mldsa, validTrust, {
    requiredAlg: ALG_ML_DSA_87,
    keyMap: validTrust.root_mldsa_keys,
  });
  verifySingleDetachedV4With(pqc, SIGNING_DOMAIN_DELEGATION_V4, transcript, signedDelegation.signature.slh, validTrust, {
    requiredAlg: ALG_SLH_DSA_SHA2_256S,
    keyMap: validTrust.root_slh_keys,
  });
  return { delegation: del, mldsaPk, slhPk, dsaKid: del.dsa_kid_hex, slhKid: del.slh_kid_hex };
}

function verifyDualWithRawKeys(pqc, domain, payload, sigObj, mldsaPk, slhPk) {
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
    throw new Error(`Invalid ${ALG_ML_DSA_87} signature.`);
  }
  if (!pqc.verify_slh_dsa_sha2_256s(domain, payload, slhPk, slhSigBytes)) {
    throw new Error(`Invalid ${ALG_SLH_DSA_SHA2_256S} signature.`);
  }
  return { mldsaKey: dsaKid, slhKey: slhKid };
}

function verifyDualSignatureV4With(pqc, domain, bytes, sigObj, trust, options = {}) {
  const validTrust = validateTrustV4(trust, pqc);
  if (isLegacyV3ArtifactDomain(domain)) {
    throw new Error('Legacy v3 single-signature domain rejected; dual-signed v4 domain required.');
  }
  const isCatalogDdiDomain = domain === SIGNING_DOMAIN_CATALOG_DDI_V4;
  if (!isV4ArtifactDomain(domain) && !isCatalogDdiDomain) {
    throw new Error(`Unsupported signing domain: ${domain}`);
  }
  const payload = bytes instanceof Uint8Array
    ? bytes
    : ArrayBuffer.isView(bytes)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : new Uint8Array(bytes);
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

  // Source 1: direct paired release keys (never mixed with delegation keys;
  // restricted to release/image/kernel/OCI artifact domains).
  if (
    !isCatalogDdiDomain
    && Object.hasOwn(validTrust.release_keys, sigObj.mldsa.key)
    && Object.hasOwn(validTrust.release_slh_keys, sigObj.slh.key)
  ) {
    const mldsaKey = verifySingleDetachedV4With(pqc, domain, payload, sigObj.mldsa, validTrust, {
      requiredAlg: ALG_ML_DSA_87,
      keyMap: validTrust.release_keys,
    });
    const slhKey = verifySingleDetachedV4With(pqc, domain, payload, sigObj.slh, validTrust, {
      requiredAlg: ALG_SLH_DSA_SHA2_256S,
      keyMap: validTrust.release_slh_keys,
    });
    return { mldsaKey, slhKey, source: 'release_keys', delegationId: null };
  }

  // Phase 3 R2 H1: Embedded `official_public` ColdRootDelegationV4 entries are restricted
  // STRICTLY to `os.catalog.ddi.v4` — never verify unscoped release/image/kernel/OCI payloads
  // with an official_public catalog delegation!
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
    const parsedTranscript = (() => {
      if (!(payload instanceof Uint8Array) || payload.byteLength < 4) return null;
      const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      if (view.getUint32(0, false) !== 11) return null;
      const fields = [];
      let off = 4;
      for (let i = 0; i < 11; i++) {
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
        const dStr = dec.decode(fields[0]);
        const sVer = dec.decode(fields[1]);
        const pub = dec.decode(fields[2]);
        const scp = dec.decode(fields[3]);
        const knd = dec.decode(fields[4]);
        const slg = dec.decode(fields[5]);
        const ver = dec.decode(fields[6]);
        const pubKeyId = dec.decode(fields[7]);
        const rootHex = dec.decode(fields[9]);
        if (
          dStr !== SIGNING_DOMAIN_CATALOG_DDI_V4
          || sVer !== '4'
          || pub !== OFFICIAL_PUBLISHER
          || scp !== SCOPE_OFFICIAL_PUBLIC
          || !['rootfs', 'boot', 'sysext', 'confext', 'home'].includes(knd)
          || !slg || !ver
          || !validPublisherId(pubKeyId)
          || fields[8].byteLength !== 4
          || !HEX96.test(rootHex)
          || fields[10].byteLength !== 48
        ) {
          return null;
        }
        const keyEpoch = new DataView(fields[8].buffer, fields[8].byteOffset, 4).getUint32(0, false);
        if (keyEpoch < 1) return null;
        return { publisherKeyId: pubKeyId, keyEpoch };
      } catch {
        return null;
      }
    })();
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
          const verified = verifyDualWithRawKeys(pqc, domain, payload, sigObj, mldsaPk, slhPk);
          return { ...verified, source: 'delegation', delegationId: del.delegation.delegation_id };
        } catch (err) {
          lastErr = err;
        }
      }
    }
    if (lastErr) throw lastErr;
  }

  throw new Error('Release publisher key pair is not trusted.');
}

export async function verifyDualSignatureV4(domain, bytes, sigObj, trust, options = {}) {
  const pqc = options.pqc ?? await ensurePqcVerify({ cryptoApi: options.cryptoApi });
  return verifyDualSignatureV4With(pqc, domain, bytes, sigObj, trust, options);
}

function verifyPqcDetachedWith(pqc, domain, bytes, sigObj, trust, { requiredAlg = null, keyMap = null, nowSec = null } = {}) {
  if (requiredAlg && keyMap) {
    return verifySingleDetachedV4With(pqc, domain, bytes, sigObj, trust, { requiredAlg, keyMap });
  }
  if (domain === SIGNING_DOMAIN_TRUST_ROTATION_V3) {
    throw new Error('Use verifyTrustRotationV3 for dual-signed os.trust.rotation.v3 verification.');
  }
  return verifyDualSignatureV4With(pqc, domain, bytes, sigObj, trust, {
    nowSec,
  }).mldsaKey;
}

export async function verifyPqcDetached(domain, bytes, sigObj, trust, options = {}) {
  const pqc = await ensurePqcVerify({ cryptoApi: options.cryptoApi });
  return verifyPqcDetachedWith(pqc, domain, bytes, sigObj, trust, {
    requiredAlg: options.requiredAlg ?? null,
    keyMap: options.keyMap ?? null,
    nowSec: options.nowSec ?? null,
  });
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

async function verifyTrustRotationV3With(
  pqc,
  currentRawTrustBytes,
  currentTrust,
  rawRotationBytes,
  rotationSigObj,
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
  // Dual-signed trust rotation: BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s (v4 Detached) MUST verify over exact raw bytes!
  const mldsaSigner = verifySingleDetachedV4With(
    pqc,
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    parsedSig.mldsa,
    validCurrent,
    { requiredAlg: ALG_ML_DSA_87, keyMap: validCurrent.root_mldsa_keys },
  );
  const slhSigner = verifySingleDetachedV4With(
    pqc,
    SIGNING_DOMAIN_TRUST_ROTATION_V3,
    rotBytes,
    parsedSig.slh,
    validCurrent,
    { requiredAlg: ALG_SLH_DSA_SHA2_256S, keyMap: validCurrent.root_slh_keys },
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

export async function verifyTrustRotationV3(
  currentRawTrustBytes,
  currentTrust,
  rawRotationBytes,
  rotationSigObj,
  options = {},
) {
  const cryptoApi = options.cryptoApi ?? globalThis.crypto;
  const pqc = await ensurePqcVerify({ cryptoApi });
  return verifyTrustRotationV3With(pqc, currentRawTrustBytes, currentTrust, rawRotationBytes, rotationSigObj, cryptoApi);
}

// --- Anchored monotonic Trust v3 head helpers ---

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

function cloneTrustRoot(root) {
  return {
    format: 'os.trust.head',
    version: 3,
    rawTrustB64: root.rawTrustB64,
    trust: structuredClone(root.trust),
    minReleaseSeq: Number.isSafeInteger(root.minReleaseSeq) ? root.minReleaseSeq : (root.trust?.min_release_seq ?? 0),
    requireExplicitSeq: Boolean(root.requireExplicitSeq) || (root.trust?.min_release_seq ?? 0) > 0,
    maxInstalledSeq: Number.isSafeInteger(root.maxInstalledSeq) ? root.maxInstalledSeq : 0,
    releaseSeqs: { ...(root.releaseSeqs ?? {}) },
  };
}

function buildTrustHeadFromBytes(rawTrustBytes, pqc) {
  const bytes = rawTrustBytes instanceof Uint8Array
    ? rawTrustBytes
    : ArrayBuffer.isView(rawTrustBytes)
      ? new Uint8Array(rawTrustBytes.buffer, rawTrustBytes.byteOffset, rawTrustBytes.byteLength)
      : new Uint8Array(rawTrustBytes);
  const parsed = parseStrictJsonBytes(bytes, 'os.trust v3');
  const trust = validateTrustV3(parsed, pqc);
  return {
    format: 'os.trust.head',
    version: 3,
    rawTrustB64: encodeBase64Url(bytes),
    trust,
    minReleaseSeq: trust.min_release_seq,
    requireExplicitSeq: trust.min_release_seq > 0,
    maxInstalledSeq: 0,
    releaseSeqs: {},
  };
}

function normalizePinnedTrustInput(pinnedTrust, pqc) {
  if (pinnedTrust instanceof Uint8Array || ArrayBuffer.isView(pinnedTrust)) {
    return buildTrustHeadFromBytes(pinnedTrust, pqc);
  }
  if (typeof pinnedTrust === 'string') {
    return buildTrustHeadFromBytes(decodeBase64UrlStrict(pinnedTrust), pqc);
  }
  if (pinnedTrust && typeof pinnedTrust === 'object') {
    if (pinnedTrust.rawBytes instanceof Uint8Array || ArrayBuffer.isView(pinnedTrust.rawBytes)) {
      const head = buildTrustHeadFromBytes(pinnedTrust.rawBytes, pqc);
      if (pinnedTrust.trust && !trustsEqual(head.trust, validateTrustV3(pinnedTrust.trust, pqc))) {
        throw new Error('Pinned trust rawBytes does not match trust object.');
      }
      return head;
    }
    if (typeof pinnedTrust.rawTrustB64 === 'string' && pinnedTrust.rawTrustB64.length > 0) {
      const head = buildTrustHeadFromBytes(decodeBase64UrlStrict(pinnedTrust.rawTrustB64), pqc);
      if (pinnedTrust.trust && !trustsEqual(head.trust, validateTrustV3(pinnedTrust.trust, pqc))) {
        throw new Error('Pinned trust rawTrustB64 does not match trust object.');
      }
      return head;
    }
    throw new Error('Trust bootstrap requires exact raw trust bytes (rawBytes or rawTrustB64); refusing to synthesize JSON.');
  }
  throw new Error('Invalid pinned trust configuration.');
}

function normalizeRotationsInput(rotations) {
  if (!rotations) return [];
  const list = Array.isArray(rotations) ? rotations : [rotations];
  return list.map(item => {
    if (!item || typeof item !== 'object') throw new Error('Invalid trust rotation entry.');
    const rawBytes = item.payloadBytes instanceof Uint8Array
      ? item.payloadBytes
      : typeof item.payload_b64 === 'string'
        ? decodeBase64UrlStrict(item.payload_b64)
        : null;
    if (!rawBytes || !item.signature) {
      throw new Error('Trust rotation entry must include payload_b64 (or payloadBytes) and signature.');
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

async function reconcileTrustRoot(existingRoot, incomingTrust, {
  pinnedTrust = null,
  incomingRawTrustBytes = null,
  rotations = null,
  incomingMinReleaseSeq = undefined,
  allowBootstrap = true,
  pqc = null,
  cryptoApi = globalThis.crypto,
} = {}) {
  const verifier = pqc ?? await ensurePqcVerify({ cryptoApi });
  let root;
  let headBytes;
  let rotated = false;

  if (existingRoot) {
    root = cloneTrustRoot(existingRoot);
    if (typeof root.rawTrustB64 !== 'string' || !root.rawTrustB64) {
      throw new Error('Anchored trust root is missing rawTrustB64.');
    }
    headBytes = decodeBase64UrlStrict(root.rawTrustB64);
    const parsedStored = validateTrustV3(parseStrictJsonBytes(headBytes, 'stored os.trust v3'), verifier);
    root.trust = validateTrustV3(root.trust, verifier);
    if (!trustsEqual(parsedStored, root.trust)) {
      throw new Error('Stored offline trust root raw bytes mismatch.');
    }
    if (pinnedTrust) {
      const pinnedHead = normalizePinnedTrustInput(pinnedTrust, verifier);
      if (pinnedHead.trust.epoch > root.trust.epoch) {
        throw new Error('Pinned trust epoch exceeds anchored trust root without signed rotation.');
      }
      if (pinnedHead.trust.epoch === root.trust.epoch && !trustsEqual(pinnedHead.trust, root.trust)) {
        throw new Error('Conflicting publisher trust bundle against anchored trust root.');
      }
    }
  } else if (pinnedTrust) {
    root = normalizePinnedTrustInput(pinnedTrust, verifier);
    headBytes = decodeBase64UrlStrict(root.rawTrustB64);
  } else if (allowBootstrap && (incomingRawTrustBytes || incomingTrust)) {
    if (!incomingRawTrustBytes) {
      throw new Error('Trust bootstrap requires exact raw trust bytes (trust_b64 or /boot/trust.json); refusing to synthesize JSON.');
    }
    root = buildTrustHeadFromBytes(incomingRawTrustBytes, verifier);
    headBytes = incomingRawTrustBytes instanceof Uint8Array
      ? incomingRawTrustBytes
      : new Uint8Array(incomingRawTrustBytes);
    if (incomingTrust && !trustsEqual(root.trust, validateTrustV3(incomingTrust, verifier))) {
      throw new Error('Boot entries trust_b64 does not match trust object.');
    }
  } else {
    throw new Error('No anchored profile trust root available.');
  }

  // Apply ONLY dual-signed `os.trust.rotation.v3` steps chained from current raw bytes & epoch!
  // H5: Idempotent suffix selection handles repeated delivery of already-committed rotations cleanly.
  const rotList = normalizeRotationsInput(rotations);
  const suffix = await selectIdempotentRotationSuffix(headBytes, root.trust, rotList, cryptoApi);
  for (const rot of suffix) {
    const step = await verifyTrustRotationV3With(
      verifier,
      headBytes,
      root.trust,
      rot.rawBytes,
      rot.signature,
      cryptoApi,
    );
    headBytes = step.rawTrustBytes;
    root.rawTrustB64 = step.rawTrustB64;
    root.trust = step.trust;
    root.minReleaseSeq = Math.max(root.minReleaseSeq, step.trust.min_release_seq);
    if (step.trust.min_release_seq > 0) root.requireExplicitSeq = true;
    rotated = true;
  }

  // CRITICAL (Opus H9 / Codex B6): NEVER adopt unsigned trust mutations from `/boot/entries`!
  // Once anchored, any mismatch between incoming unsigned trust and the anchored (or newly rotated)
  // trust head MUST be rejected without mutating stored trust!
  if (existingRoot || pinnedTrust) {
    if (incomingRawTrustBytes) {
      const parsedInc = validateTrustV3(
        parseStrictJsonBytes(incomingRawTrustBytes, 'incoming os.trust v3'),
        verifier,
      );
      if (!trustsEqual(parsedInc, root.trust)) {
        throw new Error('Unsigned trust mutation rejected: trust updates require a dual-signed os.trust.rotation.v3.');
      }
    }
    if (incomingTrust) {
      const normIncoming = validateTrustV3(incomingTrust, verifier);
      if (!trustsEqual(normIncoming, root.trust)) {
        throw new Error('Unsigned trust mutation rejected: trust updates require a dual-signed os.trust.rotation.v3.');
      }
    }
  }

  if (incomingMinReleaseSeq !== undefined) {
    if (typeof incomingMinReleaseSeq !== 'number' || !Number.isSafeInteger(incomingMinReleaseSeq) || Object.is(incomingMinReleaseSeq, -0) || incomingMinReleaseSeq < 0) {
      throw new Error('Invalid min_release_seq in boot entries.');
    }
    if (incomingMinReleaseSeq > root.trust.min_release_seq) {
      throw new Error('Unsigned min_release_seq mutation rejected: update min_release_seq via dual-signed os.trust.rotation.v3.');
    }
  }

  return { trustRoot: root, trust: structuredClone(root.trust), rawTrustBytes: headBytes, rotated };
}

function isSignerPairTrusted(mldsaKey, slhKey, trust, revoked, revokedDelegations, nowSec) {
  if (typeof mldsaKey !== 'string' || !HEX96.test(mldsaKey)) return false;
  if (typeof slhKey !== 'string' || !HEX96.test(slhKey)) return false;
  if (revoked.has(mldsaKey) || revoked.has(slhKey)) return false;
  const releaseKeys = trust.release_keys ?? {};
  const releaseSlhKeys = trust.release_slh_keys ?? {};
  if (Object.hasOwn(releaseKeys, mldsaKey) && Object.hasOwn(releaseSlhKeys, slhKey)) {
    return true;
  }
  const minDelSeq = Number.isSafeInteger(trust.min_delegation_revocation_seq) ? trust.min_delegation_revocation_seq : 0;
  const delegations = Array.isArray(trust.delegations) ? trust.delegations : [];
  for (const item of delegations) {
    const del = item?.delegation;
    if (!del || del.dsa_kid_hex !== mldsaKey || del.slh_kid_hex !== slhKey) continue;
    if (del.scope !== SCOPE_OFFICIAL_PUBLIC || del.publisher !== OFFICIAL_PUBLISHER) continue;
    if (revokedDelegations.has(del.delegation_id)) continue;
    if (!Number.isSafeInteger(del.revocation_seq) || del.revocation_seq < minDelSeq) continue;
    if (!Number.isSafeInteger(del.not_before) || !Number.isSafeInteger(del.expires_at)) continue;
    if (del.not_before < del.expires_at && nowSec >= del.not_before && nowSec < del.expires_at) {
      return true;
    }
  }
  return false;
}

function isGenerationRevoked(gen, trustRoot, nowSec = Math.floor(Date.now() / 1000)) {
  if (!gen || !hasTrustRoot(trustRoot)) return true;
  const trust = trustRoot.trust;
  const revoked = new Set(Array.isArray(trust.revoked) ? trust.revoked : []);
  const revokedDelegations = new Set(Array.isArray(trust.revoked_delegations) ? trust.revoked_delegations : []);
  // Missing or malformed dual-signer metadata is NEVER trusted; force recovery.
  if (!isSignerPairTrusted(gen.signer, gen.slhSigner, trust, revoked, revokedDelegations, nowSec)) return true;
  if (!isSignerPairTrusted(gen.kernelSigner, gen.kernelSlhSigner, trust, revoked, revokedDelegations, nowSec)) return true;
  if (!isSignerPairTrusted(gen.initramfsSigner, gen.initramfsSlhSigner, trust, revoked, revokedDelegations, nowSec)) return true;
  if (!Array.isArray(gen.imageSigners) || gen.imageSigners.length === 0) return true;
  if (!Array.isArray(gen.imageSlhSigners) || gen.imageSlhSigners.length === 0) return true;
  if (!gen.imageSigners.every(k => typeof k === 'string' && HEX96.test(k) && !revoked.has(k))) return true;
  if (!gen.imageSlhSigners.every(k => typeof k === 'string' && HEX96.test(k) && !revoked.has(k))) return true;
  if (Array.isArray(gen.imageSignerPairs) && gen.imageSignerPairs.length > 0) {
    return gen.imageSignerPairs.some(
      pair => !isSignerPairTrusted(pair?.mldsaKey, pair?.slhKey, trust, revoked, revokedDelegations, nowSec),
    );
  }
  const releaseKeys = trust.release_keys ?? {};
  const releaseSlhKeys = trust.release_slh_keys ?? {};
  if (
    gen.imageSigners.every(k => Object.hasOwn(releaseKeys, k))
    && gen.imageSlhSigners.every(k => Object.hasOwn(releaseSlhKeys, k))
  ) {
    return false;
  }
  return true;
}

function isGenerationBelowSignedFloor(gen, trustRoot) {
  if (!gen || !hasTrustRoot(trustRoot)) return true;
  const signedFloor = trustRoot.trust?.min_release_seq ?? 0;
  if (!Number.isSafeInteger(signedFloor) || signedFloor < 0) return true;
  if (signedFloor === 0) return false;
  return !Number.isSafeInteger(gen.releaseSeq) || gen.releaseSeq < signedFloor;
}

function extractReleaseSeq(release) {
  let explicit = null;
  if (release.release_seq !== undefined) {
    if (!isStrictU64Field(release, 'release_seq')) {
      throw new Error('Invalid release_seq in release manifest.');
    }
    explicit = release.release_seq;
  }
  const provSeq = release.provenance?.release_seq;
  if (provSeq !== undefined) {
    if (typeof provSeq !== 'string' || !DIGITS_RE.test(provSeq)) {
      throw new Error('Invalid provenance.release_seq in release manifest.');
    }
    const parsed = Number(provSeq);
    if (!Number.isSafeInteger(parsed) || parsed < 0 || String(parsed) !== provSeq.replace(/^0+(?=\d)/, '')) {
      throw new Error('Out-of-range provenance.release_seq in release manifest.');
    }
    if (explicit !== null && explicit !== parsed) {
      throw new Error('Conflicting release_seq and provenance.release_seq.');
    }
    explicit = parsed;
  }
  return explicit;
}

function checkAndAdvanceAntiDowngrade(root, releaseId, explicitSeq, { allowDowngrade = false } = {}) {
  const next = cloneTrustRoot(root);
  // H1: The signed trust `min_release_seq` floor is UNCONDITIONAL — `allowDowngrade` ONLY
  // relaxes the profile's local high-water mark, NEVER the signed trust floor!
  checkTrustMinReleaseSeq(next.trust, explicitSeq);

  const signedFloor = next.trust?.min_release_seq ?? 0;
  const localFloor = Math.max(next.minReleaseSeq, signedFloor);
  next.minReleaseSeq = localFloor;
  if (localFloor > 0) next.requireExplicitSeq = true;
  if (explicitSeq !== null) {
    if (!allowDowngrade && explicitSeq < localFloor) {
      throw new Error(`Release downgrade refused (seq ${explicitSeq} < minReleaseSeq ${localFloor}).`);
    }
    next.minReleaseSeq = Math.max(localFloor, explicitSeq);
    next.requireExplicitSeq = true;
    next.releaseSeqs[releaseId] = explicitSeq;
  } else {
    if (!allowDowngrade && next.requireExplicitSeq) {
      throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
    }
    const recorded = next.releaseSeqs[releaseId];
    if (!allowDowngrade && recorded !== undefined && recorded < next.maxInstalledSeq) {
      throw new Error(`Release downgrade refused (release ${releaseId} seq ${recorded} < ${next.maxInstalledSeq}).`);
    }
    if (recorded === undefined) {
      const assigned = next.maxInstalledSeq + 1;
      next.maxInstalledSeq = assigned;
      next.releaseSeqs[releaseId] = assigned;
    }
  }
  return next;
}

export function validateReleaseV4Manifest(release) {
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
  validateVersionRange(release.protocol, PROTOCOL_VERSION, 'release protocol');
  validateVersionRange(release.schema, SCHEMA_VERSION, 'release schema');
  validateProvenance(release.provenance, 'release provenance');
  if (typeof release.kernel_descriptor_sha384 !== 'string' || !HEX96.test(release.kernel_descriptor_sha384)) {
    throw new Error('Invalid release kernel_descriptor_sha384.');
  }
  if (typeof release.initramfs_descriptor_sha384 !== 'string' || !HEX96.test(release.initramfs_descriptor_sha384)) {
    throw new Error('Invalid release initramfs_descriptor_sha384.');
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
    if (!validPath(loader[field]) || loader[field] === '/' || below(loader[field], '/boot') || below(loader[field], '/api')) {
      throw new Error(`Invalid loader.${field}`);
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
  return all;
}

export function validateReleaseV3Manifest(release) {
  return validateReleaseV4Manifest(release);
}

export function validateKernelDescriptorV4(desc, release = null, expectedRootSha384 = null) {
  assertPlainObjectWithKeys(
    desc,
    ['abi_version', 'kind', 'name', 'version', 'architecture', 'wasm_path', 'sha384'],
    ['initramfs', 'initramfs_sha384', 'default_cmdline', 'expected_root_sha384', 'expected_root_kind', 'capabilities'],
    'WasmKernelDescriptor',
  );
  if (!isStrictU32Field(desc, 'abi_version') || desc.abi_version !== KERNEL_ABI_VERSION) {
    throw new Error(`Unsupported kernel boot ABI version ${desc.abi_version} (expected ${KERNEL_ABI_VERSION}).`);
  }
  if (desc.kind !== KERNEL_KIND_KERNEL && desc.kind !== KERNEL_KIND_UKI) {
    throw new Error(`Unsupported kernel descriptor kind '${desc.kind}'.`);
  }
  if (typeof desc.name !== 'string' || !desc.name.trim()) {
    throw new Error('Kernel descriptor missing name.');
  }
  if (typeof desc.version !== 'string') {
    throw new Error('Invalid kernel descriptor version.');
  }
  if (desc.architecture !== 'wasm32') {
    throw new Error(`Unsupported kernel descriptor architecture '${desc.architecture}' (expected 'wasm32').`);
  }
  if (typeof desc.wasm_path !== 'string' || !desc.wasm_path.trim()) {
    throw new Error('Kernel descriptor missing wasm_path.');
  }
  if (typeof desc.sha384 !== 'string' || !HEX96.test(desc.sha384)) {
    throw new Error('Kernel descriptor missing valid 96-hex sha384 digest.');
  }
  if (desc.initramfs !== undefined && desc.initramfs !== null && typeof desc.initramfs !== 'string') {
    throw new Error('Invalid kernel descriptor initramfs path.');
  }
  if ((desc.initramfs !== undefined && desc.initramfs !== null) || desc.kind === KERNEL_KIND_UKI) {
    if (typeof desc.initramfs_sha384 !== 'string' || !HEX96.test(desc.initramfs_sha384)) {
      throw new Error('Kernel descriptor with initramfs or UKI kind requires valid 96-hex initramfs_sha384.');
    }
  } else if (desc.initramfs_sha384 !== undefined && desc.initramfs_sha384 !== null) {
    if (typeof desc.initramfs_sha384 !== 'string' || !HEX96.test(desc.initramfs_sha384)) {
      throw new Error('Kernel descriptor has invalid initramfs_sha384.');
    }
  }
  if (desc.default_cmdline !== undefined && desc.default_cmdline !== null) {
    if (!validBootCmdline(desc.default_cmdline)) {
      throw new Error('Kernel descriptor default_cmdline contains NUL/control characters or exceeds max length.');
    }
  }
  if (desc.expected_root_sha384 !== undefined && desc.expected_root_sha384 !== null) {
    if (typeof desc.expected_root_sha384 !== 'string' || !HEX96.test(desc.expected_root_sha384)) {
      throw new Error('Kernel descriptor expected_root_sha384 must be a 96-character lowercase hex SHA-384 digest.');
    }
  }
  if (desc.expected_root_kind !== undefined && desc.expected_root_kind !== null) {
    if (
      desc.expected_root_kind !== EXPECTED_ROOT_KIND_ROOT_TEMPLATE
      && desc.expected_root_kind !== EXPECTED_ROOT_KIND_COWFS_ROOT
    ) {
      throw new Error(`Unsupported kernel descriptor expected_root_kind '${desc.expected_root_kind}'.`);
    }
    if (desc.expected_root_sha384 === undefined || desc.expected_root_sha384 === null) {
      throw new Error('Kernel descriptor expected_root_kind requires expected_root_sha384.');
    }
  }
  if (desc.capabilities !== undefined) {
    if (!Array.isArray(desc.capabilities) || !desc.capabilities.every(c => typeof c === 'string')) {
      throw new Error('Invalid kernel descriptor capabilities.');
    }
  }
  if (release) {
    if (desc.sha384 !== release.loader.client_kernel_sha384) {
      throw new Error('Kernel descriptor sha384 does not match release.loader.client_kernel_sha384.');
    }
    if (typeof desc.initramfs_sha384 !== 'string' || desc.initramfs_sha384 !== release.initramfs) {
      throw new Error('Kernel descriptor initramfs_sha384 does not match release.initramfs.');
    }
    const targetRoot = expectedRootSha384 ?? release.root_template;
    if (
      desc.expected_root_sha384 !== undefined
      && desc.expected_root_sha384 !== null
      && desc.expected_root_kind !== EXPECTED_ROOT_KIND_COWFS_ROOT
    ) {
      if (typeof targetRoot !== 'string' || !HEX96.test(targetRoot)) {
        throw new Error('Invalid expected root SHA-384 digest.');
      }
      if (desc.expected_root_sha384 !== targetRoot) {
        throw new Error('Kernel descriptor expected_root_sha384 does not match release root image digest.');
      }
    }
  }
  return desc;
}

export function validateKernelDescriptorV3(desc, release = null, expectedRootSha384 = null) {
  return validateKernelDescriptorV4(desc, release, expectedRootSha384);
}

export function validateInitramfsDescriptorV4(desc, release = null) {
  assertPlainObjectWithKeys(
    desc,
    ['abi_version', 'kind', 'name', 'version', 'architecture', 'wasm_path', 'sha384'],
    ['initramfs', 'initramfs_sha384', 'default_cmdline', 'expected_root_sha384', 'expected_root_kind', 'capabilities'],
    'InitramfsDescriptor',
  );
  if (!isStrictU32Field(desc, 'abi_version') || desc.abi_version !== KERNEL_ABI_VERSION) {
    throw new Error(`Unsupported initramfs boot ABI version ${desc.abi_version} (expected ${KERNEL_ABI_VERSION}).`);
  }
  if (desc.kind !== KERNEL_KIND_INITRAMFS) {
    throw new Error(`Unsupported initramfs descriptor kind '${desc.kind}'.`);
  }
  if (typeof desc.name !== 'string' || !desc.name.trim()) {
    throw new Error('Initramfs descriptor missing name.');
  }
  if (typeof desc.version !== 'string') {
    throw new Error('Invalid initramfs descriptor version.');
  }
  if (desc.architecture !== 'wasm32') {
    throw new Error(`Unsupported initramfs descriptor architecture '${desc.architecture}' (expected 'wasm32').`);
  }
  if (typeof desc.wasm_path !== 'string' || !desc.wasm_path.trim()) {
    throw new Error('Initramfs descriptor missing wasm_path.');
  }
  if (typeof desc.sha384 !== 'string' || !HEX96.test(desc.sha384)) {
    throw new Error('Initramfs descriptor missing valid 96-hex sha384 digest.');
  }
  if (desc.initramfs !== undefined && desc.initramfs !== null && typeof desc.initramfs !== 'string') {
    throw new Error('Invalid initramfs descriptor initramfs path.');
  }
  if (desc.initramfs_sha384 !== undefined && desc.initramfs_sha384 !== null) {
    if (typeof desc.initramfs_sha384 !== 'string' || !HEX96.test(desc.initramfs_sha384)) {
      throw new Error('Initramfs descriptor has invalid initramfs_sha384.');
    }
  }
  if (desc.default_cmdline !== undefined && desc.default_cmdline !== null) {
    if (!validBootCmdline(desc.default_cmdline)) {
      throw new Error('Initramfs descriptor default_cmdline contains NUL/control characters or exceeds max length.');
    }
  }
  if (desc.expected_root_sha384 !== undefined && desc.expected_root_sha384 !== null) {
    if (typeof desc.expected_root_sha384 !== 'string' || !HEX96.test(desc.expected_root_sha384)) {
      throw new Error('Initramfs descriptor expected_root_sha384 must be a 96-character lowercase hex SHA-384 digest.');
    }
  }
  if (desc.expected_root_kind !== undefined && desc.expected_root_kind !== null) {
    if (
      desc.expected_root_kind !== EXPECTED_ROOT_KIND_ROOT_TEMPLATE
      && desc.expected_root_kind !== EXPECTED_ROOT_KIND_COWFS_ROOT
    ) {
      throw new Error(`Unsupported initramfs descriptor expected_root_kind '${desc.expected_root_kind}'.`);
    }
    if (desc.expected_root_sha384 === undefined || desc.expected_root_sha384 === null) {
      throw new Error('Initramfs descriptor expected_root_kind requires expected_root_sha384.');
    }
  }
  if (desc.capabilities !== undefined) {
    if (!Array.isArray(desc.capabilities) || !desc.capabilities.every(c => typeof c === 'string')) {
      throw new Error('Invalid initramfs descriptor capabilities.');
    }
  }
  if (release && desc.sha384 !== release.initramfs) {
    throw new Error('Initramfs descriptor sha384 does not match release.initramfs.');
  }
  return desc;
}

export function validateInitramfsDescriptorV3(desc, release = null) {
  return validateInitramfsDescriptorV4(desc, release);
}

async function verifyKernelDescriptorBytes(kernelBytes, kernelSigBytes, release, trust, pqc, cryptoApi, options = {}) {
  if (
    kernelBytes.byteLength >= 4
    && kernelBytes[0] === 0x00
    && kernelBytes[1] === 0x61
    && kernelBytes[2] === 0x73
    && kernelBytes[3] === 0x6d
  ) {
    throw new Error('Unsigned raw WASM kernel binaries are rejected; provide a signed WasmKernelDescriptor JSON.');
  }
  if (await sha384Hex(kernelBytes, cryptoApi) !== release.kernel_descriptor_sha384) {
    throw new Error('Kernel descriptor SHA-384 digest does not match release.kernel_descriptor_sha384.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const kernelSigText = decoder.decode(kernelSigBytes);
  const kernelSigObj = parseStrictJsonText(kernelSigText, 'kernel.sig');
  const kernelSigVerified = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_KERNEL_V4, kernelBytes, kernelSigObj, trust, options);
  const kernelText = decoder.decode(kernelBytes);
  const kernelDesc = validateKernelDescriptorV4(
    parseStrictJsonText(kernelText, 'kernel.json'),
    release,
    options.expectedRootSha384 ?? null,
  );
  return {
    kernelText,
    kernelSigText,
    kernelSigObj,
    kernelDesc,
    kernelSigner: kernelSigVerified.mldsaKey,
    kernelSlhSigner: kernelSigVerified.slhKey,
  };
}

async function verifyInitramfsDescriptorBytes(initramfsDescBytes, initramfsSigBytes, release, trust, pqc, cryptoApi, options = {}) {
  if (
    initramfsDescBytes.byteLength >= 4
    && initramfsDescBytes[0] === 0x00
    && initramfsDescBytes[1] === 0x61
    && initramfsDescBytes[2] === 0x73
    && initramfsDescBytes[3] === 0x6d
  ) {
    throw new Error('Unsigned raw WASM initramfs binaries are rejected; provide a signed WasmKernelDescriptor JSON.');
  }
  if (await sha384Hex(initramfsDescBytes, cryptoApi) !== release.initramfs_descriptor_sha384) {
    throw new Error('Initramfs descriptor SHA-384 digest does not match release.initramfs_descriptor_sha384.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const initramfsSigText = decoder.decode(initramfsSigBytes);
  const initramfsSigObj = parseStrictJsonText(initramfsSigText, 'initramfs.sig');
  const initramfsSigVerified = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_KERNEL_V4, initramfsDescBytes, initramfsSigObj, trust, options);
  const initramfsDescText = decoder.decode(initramfsDescBytes);
  const initramfsDesc = validateInitramfsDescriptorV4(parseStrictJsonText(initramfsDescText, 'initramfs.json'), release);
  return {
    initramfsDescText,
    initramfsSigText,
    initramfsSigObj,
    initramfsDesc,
    initramfsSigner: initramfsSigVerified.mldsaKey,
    initramfsSlhSigner: initramfsSigVerified.slhKey,
  };
}

function resolveInMap(entriesMap, path) {
  if (!validPath(path)) throw new Error(`Invalid lookup path: ${path}`);
  const todo = path.split('/').filter(Boolean);
  const parts = [];
  let links = 0;
  while (todo.length > 0) {
    const part = todo.shift();
    if (part === '.' || part === '') continue;
    if (part === '..') {
      if (parts.length === 0) throw new Error('Symlink escapes root.');
      parts.pop();
      continue;
    }
    parts.push(part);
    const cur = '/' + parts.join('/');
    const entry = entriesMap.get(cur);
    if (!entry) throw new Error(`Dangling symlink target: ${cur}`);
    if (entry.node.type === 'symlink') {
      links++;
      if (links > 40) throw new Error('Symlink loop.');
      parts.pop();
      if (entry.node.target.startsWith('/')) parts.length = 0;
      const targetParts = entry.node.target.split('/');
      for (let i = targetParts.length - 1; i >= 0; i--) todo.unshift(targetParts[i]);
    } else if (todo.length > 0 && entry.node.type !== 'directory') {
      throw new Error('Symlink traverses non-directory.');
    }
  }
  return '/' + parts.join('/');
}

function allowsImagePath(kind, path, isDir, nodeType = null) {
  if (path === '/') return isDir;
  switch (kind) {
    case 'boot':
      return !below(path, '/boot') && !below(path, '/api');
    case 'initramfs':
      return (
        path === '/init'
        || below(path, '/bin')
        || below(path, '/sbin')
        || below(path, '/lib')
        || below(path, '/lib64')
        || below(path, '/usr')
        || (below(path, '/etc') && !isProtected(path))
        || (isDir && INITRAMFS_DIRS.has(path))
      );
    case 'roottemplate':
      return (
        !below(path, '/etc/os-trust')
        && (
          below(path, '/boot')
          || below(path, '/etc')
          || below(path, '/var')
          || below(path, '/root')
          || below(path, '/home')
          || (nodeType === 'file' && path === '/usr/lib/os-release')
          || (isDir && ROOT_TEMPLATE_DIRS.has(path))
        )
      );
    case 'base':
      if (hasAnyWhiteoutSegment(path)) return false;
      if (path === '/usr/lib/os-release') return nodeType === 'file';
      return (
        !isProtected(path)
        && (isDir || !isProtectedAncestor(path))
        && (
          below(path, '/usr')
          || below(path, '/sys')
          || BASE_TOP_LINKS.has(path)
          || (isDir && BASE_MERGE_DIRS.has(path))
        )
      );
    case 'sysext':
      return (
        (below(path, '/usr') || below(path, '/opt'))
        && !isProtected(path)
        && (isDir || !isProtectedAncestor(path))
        && !hasForbiddenExtensionWhiteout(path)
      );
    case 'confext':
      return (
        below(path, '/etc')
        && !isProtected(path)
        && (isDir || !isProtectedAncestor(path))
        && !hasForbiddenExtensionWhiteout(path)
      );
    case 'workload':
      return below(path, '/workload');
    default:
      return false;
  }
}

export function validateImageV4Manifest(image, expectedKind) {
  assertPlainObjectWithKeys(
    image,
    ['format', 'version', 'kind', 'name', 'revision', 'abi', 'features', 'level', 'provenance', 'entries'],
    [],
    'os.image v4',
  );
  if (image.format === 'os.image' && isStrictU32Field(image, 'version') && image.version === 3) {
    throw new Error('Legacy v3 image manifest rejected; v4 required.');
  }
  if (image.format !== 'os.image' || !isStrictU32Field(image, 'version') || image.version !== IMAGE_VERSION) {
    throw new Error(`Unsupported image format/version (${image.format} v${image.version}).`);
  }
  if (
    !isStrictU32Field(image, 'abi') || image.abi !== IMAGE_ABI
    || !isStrictU32Field(image, 'level') || image.level !== IMAGE_LEVEL
  ) {
    throw new Error(`Incompatible image ABI/level (abi=${image.abi}, level=${image.level}).`);
  }
  if (typeof image.name !== 'string' || !image.name || image.name.length > 128 || image.name.includes('\0')) {
    throw new Error('Invalid image name.');
  }
  if (typeof image.revision !== 'string' || !image.revision || image.revision.length > 128 || image.revision.includes('\0')) {
    throw new Error('Invalid image revision.');
  }
  validateProvenance(image.provenance, 'image provenance');
  if (!Array.isArray(image.features)) {
    throw new Error('Invalid image features.');
  }
  const seenFeatures = new Set();
  for (const feat of image.features) {
    if (typeof feat !== 'string' || !ALLOWED_IMAGE_FEATURES.has(feat) || seenFeatures.has(feat)) {
      throw new Error(`Unknown or duplicate image feature: ${feat}`);
    }
    seenFeatures.add(feat);
  }
  if (expectedKind && image.kind !== expectedKind) {
    throw new Error(`Image kind mismatch: expected ${expectedKind}, got ${image.kind}.`);
  }
  if (!Array.isArray(image.entries) || image.entries.length > 16384) {
    throw new Error('Invalid image entries.');
  }
  let prev = null;
  const byPath = new Map();
  for (const entry of image.entries) {
    assertPlainObjectWithKeys(entry, ['path', 'uid', 'gid', 'mode', 'node'], [], 'image entry');
    if (!validPath(entry.path)) throw new Error(`Invalid image path: ${entry.path}`);
    if (prev !== null && !(prev < entry.path)) throw new Error('Image entries must be sorted and unique.');
    prev = entry.path;
    if (!isStrictU32Field(entry, 'uid')) {
      throw new Error('Invalid uid in image entry.');
    }
    if (!isStrictU32Field(entry, 'gid')) {
      throw new Error('Invalid gid in image entry.');
    }
    if (!isStrictU32Field(entry, 'mode') || entry.mode > 0o1777) {
      throw new Error('Unsupported permission bits in image.');
    }
    if (!entry.node || typeof entry.node !== 'object' || Array.isArray(entry.node)) {
      throw new Error('Invalid image entry node.');
    }
    const isDir = entry.node.type === 'directory';
    if (!allowsImagePath(image.kind, entry.path, isDir, entry.node.type)) {
      throw new Error(`Image ${image.kind} entry disallowed: ${entry.path}`);
    }
    if (image.kind === 'boot' && entry.node.type === 'symlink') {
      throw new Error('Boot assets cannot contain symlinks.');
    }
    if (entry.node.type === 'file') {
      assertPlainObjectWithKeys(entry.node, ['type', 'sha384', 'size', 'chunk_size', 'chunks'], [], 'file node');
      const { sha384, size, chunk_size: chunkSize, chunks } = entry.node;
      if (typeof sha384 !== 'string' || !HEX96.test(sha384)) throw new Error('Invalid file sha384.');
      if (!isStrictU64Field(entry.node, 'size')) throw new Error('Invalid file size.');
      if (!isStrictU32Field(entry.node, 'chunk_size') || !isPowerOfTwo(chunkSize) || chunkSize < CHUNK_SIZE_MIN || chunkSize > CHUNK_SIZE_MAX) {
        throw new Error('Invalid file chunk_size.');
      }
      const expectedCount = size === 0 ? 0 : Math.ceil(size / chunkSize);
      if (!Array.isArray(chunks) || chunks.length !== expectedCount) {
        throw new Error(`Chunk digest count mismatch on ${entry.path}.`);
      }
      for (const c of chunks) {
        if (typeof c !== 'string' || !HEX96.test(c)) throw new Error('Invalid chunk digest hex.');
      }
      if (size === 0 && sha384 !== EMPTY_SHA384) throw new Error('Empty file sha384 mismatch.');
      if (chunks.length === 1 && chunks[0] !== sha384) throw new Error('Single-chunk digest mismatch.');
    } else if (entry.node.type === 'symlink') {
      assertPlainObjectWithKeys(entry.node, ['type', 'target'], [], 'symlink node');
      const target = entry.node.target;
      if (typeof target !== 'string' || !target || target.length > 4096 || target.includes('\0')) {
        throw new Error(`Invalid symlink target on ${entry.path}.`);
      }
      if (image.kind === 'base') {
        const resolved = resolveLexicalSymlink(entry.path, target);
        if (
          !resolved
          || resolved === '/'
          || below(resolved, '/etc')
          || isProtected(resolved)
          || hasAnyWhiteoutSegment(resolved)
        ) {
          throw new Error(`Base image symlink targets forbidden path: ${entry.path} -> ${target}`);
        }
      } else if (image.kind === 'sysext' || image.kind === 'confext') {
        const resolved = resolveLexicalSymlink(entry.path, target);
        const inRoots = image.kind === 'sysext'
          ? (resolved !== null && (below(resolved, '/usr') || below(resolved, '/opt')))
          : (resolved !== null && below(resolved, '/etc'));
        if (
          !resolved
          || resolved === '/'
          || !inRoots
          || isProtected(resolved)
          || isProtectedAncestor(resolved)
          || hasAnyWhiteoutSegment(resolved)
        ) {
          throw new Error(`Extension image symlink targets forbidden path: ${entry.path} -> ${target}`);
        }
      }
    } else if (isDir) {
      assertPlainObjectWithKeys(entry.node, ['type'], [], 'directory node');
    } else {
      throw new Error('Unknown image node type.');
    }
    byPath.set(entry.path, entry);
  }

  if (image.kind === 'initramfs' || image.kind === 'roottemplate') {
    if (byPath.get('/')?.node?.type !== 'directory') throw new Error('Missing root directory.');
    for (const entry of image.entries) {
      if (entry.path !== '/' && byPath.get(parentPath(entry.path))?.node?.type !== 'directory') {
        throw new Error(`Missing directory parent for ${entry.path}`);
      }
    }
    // Validate ALL symlinks in standalone Initramfs and RootTemplate images against
    // root escape (`..`), dangling/looping targets, allowed roots, and protected paths.
    for (const entry of image.entries) {
      if (entry.node.type === 'symlink') {
        const physical = resolveInMap(byPath, entry.path);
        const targetNode = byPath.get(physical)?.node;
        const targetIsDir = targetNode?.type === 'directory';
        if (!allowsImagePath(image.kind, physical, targetIsDir, targetNode?.type)) {
          throw new Error(`Image symlink escapes its roots: ${entry.path} -> ${physical}`);
        }
        if (image.kind === 'initramfs' && isProtected(physical)) {
          throw new Error(`Initramfs symlink targets protected path: ${entry.path} -> ${physical}`);
        }
      }
    }
    if (image.kind === 'initramfs') {
      for (const required of REQUIRED_INITRAMFS_BINS) {
        const resolved = resolveInMap(byPath, required);
        const target = byPath.get(resolved);
        if (!target || target.node.type !== 'file' || (target.mode & 0o111) === 0) {
          throw new Error(`Required initramfs executable missing: ${required}`);
        }
      }
    } else {
      for (const dir of ['/etc', '/var', '/root']) {
        if (byPath.get(dir)?.node?.type !== 'directory') throw new Error(`RootTemplate missing dir ${dir}`);
      }
      for (const file of ['/etc/passwd', '/etc/group']) {
        if (byPath.get(file)?.node?.type !== 'file') throw new Error(`RootTemplate missing file ${file}`);
      }
      if (image.entries.some(e => below(e.path, '/etc/os-trust'))) {
        throw new Error('RootTemplate cannot include /etc/os-trust.');
      }
    }
  }
  return byPath;
}

export function validateImageV3Manifest(image, expectedKind) {
  return validateImageV4Manifest(image, expectedKind);
}

function validateBootLoaderBinding(release, bootByPath) {
  for (const field of ['entry', 'client_kernel_js', 'client_kernel_wasm', 'pqc_verify_js', 'pqc_verify_wasm']) {
    const found = bootByPath.get(release.loader[field]);
    if (!found || found.node.type !== 'file') {
      throw new Error(`Boot image missing loader asset ${release.loader[field]}.`);
    }
  }
  if (bootByPath.get(release.loader.client_kernel_wasm).node.sha384 !== release.loader.client_kernel_sha384) {
    throw new Error('Loader client_kernel_sha384 does not match boot image.');
  }
  if (bootByPath.get(release.loader.pqc_verify_wasm).node.sha384 !== release.loader.pqc_verify_sha384) {
    throw new Error('Loader pqc_verify_sha384 does not match boot image.');
  }
}

/**
 * Enforces `Base + Sysext + Confext` composition rules matching `crates/image/src/composition.rs`:
 * - Only identical shared directories may collide across layers (closes file/symlink shadowing).
 * - Every non-root entry must have an explicit directory ancestor (closes `/usr/link/file`).
 * - Every symlink across all layers must resolve inside the composed tree without escaping its
 *   layer's allowed roots or targeting protected identity/trust paths.
 */
export function validateSystemComposition(baseImage, extensionImages = []) {
  if (!baseImage || baseImage.kind !== 'base') {
    throw new Error('Composition requires a base image.');
  }
  const layers = [baseImage, ...extensionImages];
  const composed = new Map();
  for (let i = 0; i < layers.length; i++) {
    const img = layers[i];
    if (i > 0 && img.kind !== 'sysext' && img.kind !== 'confext') {
      throw new Error(`Unsupported composition extension kind: ${img.kind}`);
    }
    for (const entry of img.entries) {
      const prev = composed.get(entry.path);
      if (prev) {
        if (
          prev.node.type !== 'directory'
          || entry.node.type !== 'directory'
          || prev.uid !== entry.uid
          || prev.gid !== entry.gid
          || prev.mode !== entry.mode
        ) {
          throw new Error(`Composition collision at ${entry.path}.`);
        }
      } else {
        composed.set(entry.path, entry);
      }
    }
  }
  if (composed.get('/')?.node?.type !== 'directory') {
    throw new Error('Composed tree missing root directory.');
  }
  for (const entry of composed.values()) {
    if (entry.path !== '/' && composed.get(parentPath(entry.path))?.node?.type !== 'directory') {
      throw new Error(`Missing/non-directory image parent for ${entry.path}`);
    }
  }
  for (const img of layers) {
    for (const entry of img.entries) {
      if (entry.node.type === 'symlink') {
        const physical = resolveInMap(composed, entry.path);
        const targetNode = composed.get(physical)?.node;
        const targetIsDir = targetNode?.type === 'directory';
        if (
          physical === '/'
          || isProtected(physical)
          || !allowsImagePath(img.kind, physical, targetIsDir, targetNode?.type ?? null)
          || (img.kind === 'base' && below(physical, '/etc'))
          || ((img.kind === 'sysext' || img.kind === 'confext') && isProtectedAncestor(physical))
        ) {
          throw new Error(`Image symlink escapes its roots: ${entry.path} -> ${physical}`);
        }
      }
    }
  }
  return composed;
}

// --- Default browser IndexedDB ({ durability: "strict" }) state adapter ---

function openBrowserDb(idbFactory = globalThis.indexedDB) {
  return new Promise((resolve, reject) => {
    const req = idbFactory.open(OFFLINE_DB_NAME, OFFLINE_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(OFFLINE_STORE)) {
        db.createObjectStore(OFFLINE_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open offline release IndexedDB.'));
  });
}

function emptyOfflineState() {
  return {
    format: 'os.offline.state',
    version: OFFLINE_STATE_VERSION,
    revision: 0,
    active: null,
    previous: null,
    activeBootVerified: false,
    bootAttempts: 0,
    trustRoot: null,
    generations: {},
  };
}

function offlineStateRecord(raw) {
  if (raw === undefined) return emptyOfflineState();
  if (raw?.format === 'os.offline.state' && (raw.version === 1 || raw.version === 2)) {
    throw legacyProfileError(
      `offline_state_v${raw.version}`,
      `Legacy pre-PQC offline release profile detected (v${raw.version}). Open Stage 0 recovery to reset legacy profile.`,
    );
  }
  if (raw?.format !== 'os.offline.state' || raw.version !== OFFLINE_STATE_VERSION) {
    throw Object.assign(new Error('Unsupported offline release state format or version.'), { errno: 'EPROTONOSUPPORT' });
  }
  return raw;
}

function advanceRevision(state) {
  state.revision = (state.revision || 0) + 1;
  return state;
}

function createBrowserStateStore(idbFactory = globalThis.indexedDB) {
  return {
    async read() {
      const db = await openBrowserDb(idbFactory);
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction(OFFLINE_STORE, 'readonly');
          const req = tx.objectStore(OFFLINE_STORE).get(OFFLINE_STATE_KEY);
          req.onsuccess = () => {
            try {
              resolve(offlineStateRecord(req.result));
            } catch (err) {
              reject(err);
              try { tx.abort(); } catch {}
            }
          };
          req.onerror = () => reject(req.error);
        });
      } finally {
        db.close();
      }
    },
    async updateStrict(mutator) {
      const db = await openBrowserDb(idbFactory);
      try {
        return await new Promise((resolve, reject) => {
          const tx = openStrictWriteTransaction(db, OFFLINE_STORE);
          const store = tx.objectStore(OFFLINE_STORE);
          let nextState;
          const getReq = store.get(OFFLINE_STATE_KEY);
          getReq.onsuccess = () => {
            try {
              const current = offlineStateRecord(getReq.result);
              nextState = mutator(structuredClone(current));
              store.put(nextState, OFFLINE_STATE_KEY);
            } catch (err) {
              reject(err);
              try { tx.abort(); } catch {}
            }
          };
          getReq.onerror = () => reject(getReq.error);
          tx.oncomplete = () => resolve(nextState);
          tx.onerror = () => reject(tx.error ?? new Error('Strict IndexedDB transaction failed.'));
          tx.onabort = () => reject(tx.error ?? new Error('Strict IndexedDB transaction aborted.'));
        });
      } finally {
        db.close();
      }
    },
    async resetStrict() {
      const db = await openBrowserDb(idbFactory);
      try {
        return await new Promise((resolve, reject) => {
          const tx = openStrictWriteTransaction(db, OFFLINE_STORE);
          const fresh = emptyOfflineState();
          tx.objectStore(OFFLINE_STORE).put(fresh, OFFLINE_STATE_KEY);
          tx.oncomplete = () => resolve(fresh);
          tx.onerror = () => reject(tx.error ?? new Error('Strict IndexedDB reset failed.'));
          tx.onabort = () => reject(tx.error ?? new Error('Strict IndexedDB reset aborted.'));
        });
      } finally {
        db.close();
      }
    },
  };
}

// --- Default browser OPFS hierarchical file adapter (atomic temp + checked write + rename) ---

async function ensureDir(root, parts) {
  let dir = root;
  for (const part of parts) {
    dir = await dir.getDirectoryHandle(part, { create: true });
  }
  return dir;
}

async function getDir(root, parts) {
  let dir = root;
  for (const part of parts) {
    dir = await dir.getDirectoryHandle(part);
  }
  return dir;
}

function writeAllSync(sync, data, atOffset, label) {
  let written = 0;
  while (written < data.byteLength) {
    const n = sync.write(data.subarray(written), { at: atOffset + written });
    if (!Number.isFinite(n) || n <= 0) {
      throw new Error(`OPFS short write on ${label} (${written}/${data.byteLength}).`);
    }
    written += n;
  }
  return written;
}

export function createBrowserOpfsStore(rootProvider) {
  const getRoot = () => (rootProvider ? rootProvider() : globalThis.navigator.storage.getDirectory());

  async function atomicMoveOrFallback(dir, tmpName, tmpHandle, finalName, fallbackData) {
    if (typeof tmpHandle.move === 'function') {
      await tmpHandle.move(dir, finalName);
      return;
    }
    // Fallback for environments lacking FileSystemFileHandle.move: write via createWritable
    // (which uses an internal atomic swap file in browsers) then delete temp file.
    const finalHandle = await dir.getFileHandle(finalName, { create: true });
    const writable = await finalHandle.createWritable();
    try {
      if (fallbackData) {
        await writable.write(fallbackData);
      } else {
        const tmpFile = await tmpHandle.getFile();
        let off = 0;
        while (off < tmpFile.size) {
          const slice = new Uint8Array(await tmpFile.slice(off, Math.min(tmpFile.size, off + CHUNK_SIZE_MAX)).arrayBuffer());
          await writable.write(slice);
          off += slice.byteLength;
        }
      }
      await writable.close();
    } catch (err) {
      await writable.abort().catch(() => {});
      throw err;
    } finally {
      await dir.removeEntry(tmpName).catch(() => {});
    }
  }

  return {
    async writeFile(relPath, bytes) {
      const parts = relPath.split('/').filter(Boolean);
      const name = parts.pop();
      const dir = await ensureDir(await getRoot(), parts);
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      const tmpName = `.${name}.tmp-${randomHex(8)}`;
      const tmpHandle = await dir.getFileHandle(tmpName, { create: true });
      try {
        if (typeof tmpHandle.createSyncAccessHandle === 'function') {
          const sync = await tmpHandle.createSyncAccessHandle();
          try {
            sync.truncate(0);
            writeAllSync(sync, data, 0, relPath);
            sync.flush();
          } finally {
            sync.close();
          }
        } else {
          const writable = await tmpHandle.createWritable();
          try {
            await writable.write(data);
            await writable.close();
          } catch (err) {
            await writable.abort().catch(() => {});
            throw err;
          }
        }
        await atomicMoveOrFallback(dir, tmpName, tmpHandle, name, data);
      } catch (err) {
        await dir.removeEntry(tmpName).catch(() => {});
        throw err;
      }
    },
    async openWriter(relPath) {
      const parts = relPath.split('/').filter(Boolean);
      const name = parts.pop();
      const dir = await ensureDir(await getRoot(), parts);
      const tmpName = `.${name}.tmp-${randomHex(8)}`;
      const tmpHandle = await dir.getFileHandle(tmpName, { create: true });
      let sync = null;
      let writable = null;
      let offset = 0;
      let closed = false;
      if (typeof tmpHandle.createSyncAccessHandle === 'function') {
        sync = await tmpHandle.createSyncAccessHandle();
        sync.truncate(0);
      } else {
        writable = await tmpHandle.createWritable();
      }
      return {
        async write(chunk) {
          const data = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
          if (data.byteLength === 0) return;
          if (sync) {
            offset += writeAllSync(sync, data, offset, relPath);
          } else {
            await writable.write(data);
            offset += data.byteLength;
          }
        },
        async commit() {
          if (closed) return;
          closed = true;
          try {
            if (sync) {
              sync.flush();
              sync.close();
              sync = null;
            } else if (writable) {
              await writable.close();
              writable = null;
            }
            await atomicMoveOrFallback(dir, tmpName, tmpHandle, name, null);
          } catch (err) {
            await dir.removeEntry(tmpName).catch(() => {});
            throw err;
          }
        },
        async abort() {
          if (closed) return;
          closed = true;
          try {
            if (sync) {
              sync.close();
              sync = null;
            } else if (writable) {
              await writable.abort().catch(() => {});
              writable = null;
            }
          } finally {
            await dir.removeEntry(tmpName).catch(() => {});
          }
        },
      };
    },
    async getFile(relPath) {
      const parts = relPath.split('/').filter(Boolean);
      const name = parts.pop();
      try {
        const dir = await getDir(await getRoot(), parts);
        const handle = await dir.getFileHandle(name);
        return await handle.getFile();
      } catch (err) {
        if (err?.name === 'NotFoundError') return null;
        throw err;
      }
    },
    async fileSize(relPath) {
      const file = await this.getFile(relPath);
      return file ? file.size : null;
    },
    async readRange(relPath, start, endExclusive) {
      const file = await this.getFile(relPath);
      if (!file) return null;
      const slice = file.slice(start, endExclusive);
      return new Uint8Array(await slice.arrayBuffer());
    },
    async readFile(relPath) {
      const file = await this.getFile(relPath);
      if (!file) return null;
      return new Uint8Array(await file.arrayBuffer());
    },
    async moveFile(fromPath, toPath) {
      const fromParts = fromPath.split('/').filter(Boolean);
      const fromName = fromParts.pop();
      const toParts = toPath.split('/').filter(Boolean);
      const toName = toParts.pop();
      const root = await getRoot();
      const fromDir = await getDir(root, fromParts);
      const fromHandle = await fromDir.getFileHandle(fromName);
      const toDir = await ensureDir(root, toParts);
      if (typeof fromHandle.move === 'function') {
        await fromHandle.move(toDir, toName);
        return;
      }
      const file = await fromHandle.getFile();
      const writer = await this.openWriter(toPath);
      try {
        let off = 0;
        while (off < file.size) {
          const piece = new Uint8Array(await file.slice(off, Math.min(file.size, off + CHUNK_SIZE_MAX)).arrayBuffer());
          await writer.write(piece);
          off += piece.byteLength;
        }
        await writer.commit();
      } catch (err) {
        await writer.abort().catch(() => {});
        throw err;
      }
    },
    async exists(relPath) {
      const parts = relPath.split('/').filter(Boolean);
      const name = parts.pop();
      try {
        const dir = await getDir(await getRoot(), parts);
        await dir.getFileHandle(name);
        return true;
      } catch {
        return false;
      }
    },
    async removeDir(relPath) {
      const parts = relPath.split('/').filter(Boolean);
      const name = parts.pop();
      if (!name) return;
      try {
        const parent = await getDir(await getRoot(), parts);
        await parent.removeEntry(name, { recursive: true });
      } catch (err) {
        if (err?.name !== 'NotFoundError') throw err;
      }
    },
  };
}

// --- Default browser Cache Storage adapter ---

function createBrowserCacheStore(cachesApi = globalThis.caches) {
  return {
    async put(cacheName, urlPath, bytes, contentType, etag) {
      const cache = await cachesApi.open(cacheName);
      const response = new Response(bytes, { status: 200, headers: isolatedHeaders(contentType, etag) });
      await cache.put(urlPath, response);
    },
    async match(cacheName, urlPath) {
      const cache = await cachesApi.open(cacheName);
      return await cache.match(urlPath);
    },
    async deleteCache(cacheName) {
      await cachesApi.delete(cacheName);
    },
  };
}

async function readCacheHitBytes(hit) {
  if (!hit) return null;
  if (hit instanceof Uint8Array) return cloneOwnedBytes(hit);
  if (hit.bytes instanceof Uint8Array) return cloneOwnedBytes(hit.bytes);
  if (typeof hit.arrayBuffer === 'function') {
    return cloneOwnedBytes(await hit.arrayBuffer());
  }
  return null;
}

// --- Web Lock boot-attempt guard (prevents concurrent-tab premature auto-rollback) ---

// Returns 'locked' | 'unlocked' | 'unavailable'.
// Missing or failing Web Locks MUST be treated as indeterminate ('unavailable') so
// automatic crash rollback is suppressed rather than racing a live booting tab.
async function probeBootAttemptLock(releaseId, locksApi = globalThis.navigator?.locks) {
  if (!releaseId || !locksApi || typeof locksApi.request !== 'function') return 'unavailable';
  try {
    const locked = await locksApi.request(
      `${BOOT_LOCK_PREFIX}${releaseId}`,
      { mode: 'exclusive', ifAvailable: true },
      lock => !lock,
    );
    return locked ? 'locked' : 'unlocked';
  } catch {
    return 'unavailable';
  }
}

async function acquireBootAttemptLock(releaseId, locksApi = globalThis.navigator?.locks) {
  if (!releaseId) return async () => {};
  if (!locksApi || typeof locksApi.request !== 'function') {
    throw Object.assign(
      new Error('Web Locks API is unavailable for boot attempt coordination.'),
      { errno: 'EOPNOTSUPP' },
    );
  }
  let releaseLock;
  const held = new Promise(resolve => { releaseLock = resolve; });
  let acquiredResolve;
  let acquiredReject;
  const acquired = new Promise((resolve, reject) => {
    acquiredResolve = resolve;
    acquiredReject = reject;
  });
  const reqPromise = locksApi.request(
    `${BOOT_LOCK_PREFIX}${releaseId}`,
    { mode: 'shared' },
    () => {
      acquiredResolve();
      return held;
    },
  );
  reqPromise.catch(err => {
    acquiredReject(err ?? new Error('Failed to acquire boot attempt Web Lock.'));
  });
  await acquired;
  return async () => {
    if (!releaseLock) return;
    const done = releaseLock;
    releaseLock = null;
    done();
    await reqPromise.catch(() => {});
  };
}

// --- Bounded streaming helpers ---

async function cancelBody(res, reason) {
  try {
    await res?.body?.cancel?.(reason);
  } catch {
    /* ignore */
  }
}

async function readResponseBytesCapped(res, maxBytes, controller, label) {
  const cl = res.headers?.get?.('Content-Length');
  if (cl !== null && cl !== undefined && cl !== '') {
    if (!DIGITS_RE.test(cl.trim()) || Number(cl) > maxBytes) {
      await cancelBody(res, 'response exceeded maxBytes');
      controller?.abort?.();
      throw new Error(`Response for ${label} exceeded byte limit (${maxBytes}).`);
    }
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`Response for ${label} exceeded byte limit (${maxBytes}).`);
    }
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
        controller?.abort?.();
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

async function verifyOpfsBlobStreaming(opfs, relPath, node, pqc, cryptoApi) {
  const expectedSize = node.size;
  const cs = node.chunk_size;
  const expectedChunks = node.chunks;

  if (typeof opfs.fileSize === 'function' && typeof opfs.readRange === 'function') {
    const actualSize = await opfs.fileSize(relPath);
    if (actualSize === null || actualSize === undefined) {
      throw new Error(`Pinned blob missing in OPFS: ${node.sha384}`);
    }
    if (actualSize !== expectedSize) {
      throw new Error(`Blob length mismatch: got ${actualSize}, expected ${expectedSize}.`);
    }
    if (expectedSize === 0) {
      if (node.sha384 !== EMPTY_SHA384 || expectedChunks.length !== 0) {
        throw new Error('Invalid empty blob metadata.');
      }
      return;
    }
    let wholeHash = new pqc.IncrementalSha384();
    try {
      let idx = 0;
      for (let off = 0; off < expectedSize; off += cs, idx++) {
        const end = Math.min(expectedSize, off + cs);
        const slice = await opfs.readRange(relPath, off, end);
        if (!slice || slice.byteLength !== end - off) {
          throw new Error(`OPFS blob short read at chunk ${idx}.`);
        }
        const chunkSha = await sha384Hex(slice, cryptoApi);
        if (chunkSha !== expectedChunks[idx]) {
          throw new Error(`Chunk ${idx} SHA-384 mismatch: got ${chunkSha}, expected ${expectedChunks[idx]}.`);
        }
        wholeHash.update(slice);
      }
      if (idx !== expectedChunks.length) {
        throw new Error('Chunk count mismatch during verification.');
      }
      const h = wholeHash;
      wholeHash = null;
      const fullSha = h.finalize_hex();
      if (fullSha !== node.sha384) {
        throw new Error(`Blob SHA-384 mismatch: got ${fullSha}, expected ${node.sha384}.`);
      }
    } finally {
      if (wholeHash) wholeHash.free();
    }
    return;
  }

  // Fallback for minimal in-memory test mocks without readRange/fileSize.
  const bytes = await opfs.readFile(relPath);
  if (!bytes) throw new Error(`Pinned blob missing in OPFS: ${node.sha384}`);
  if (bytes.byteLength !== expectedSize) {
    throw new Error(`Blob length mismatch: got ${bytes.byteLength}, expected ${expectedSize}.`);
  }
  const fullSha = await sha384Hex(bytes, cryptoApi);
  if (fullSha !== node.sha384) {
    throw new Error(`Blob SHA-384 mismatch: got ${fullSha}, expected ${node.sha384}.`);
  }
  if (bytes.byteLength === 0) {
    if (expectedChunks.length !== 0) throw new Error('Non-empty chunk list for empty blob.');
    return;
  }
  let idx = 0;
  for (let off = 0; off < bytes.byteLength; off += cs, idx++) {
    const slice = bytes.subarray(off, Math.min(bytes.byteLength, off + cs));
    const chunkSha = await sha384Hex(slice, cryptoApi);
    if (chunkSha !== expectedChunks[idx]) {
      throw new Error(`Chunk ${idx} SHA-384 mismatch: got ${chunkSha}, expected ${expectedChunks[idx]}.`);
    }
  }
  if (idx !== expectedChunks.length) {
    throw new Error('Chunk count mismatch during verification.');
  }
}

async function verifyExistingCommittedBlob(opfs, blobPath, expectedSha, expectedSize, pqc, cryptoApi) {
  if (typeof opfs.fileSize === 'function' && typeof opfs.readRange === 'function') {
    const actualSize = await opfs.fileSize(blobPath).catch(() => null);
    if (actualSize !== expectedSize) return false;
    if (expectedSize === 0) return expectedSha === EMPTY_SHA384;
    let hash = new pqc.IncrementalSha384();
    try {
      for (let off = 0; off < expectedSize; off += CHUNK_SIZE_MAX) {
        const end = Math.min(expectedSize, off + CHUNK_SIZE_MAX);
        const slice = await opfs.readRange(blobPath, off, end).catch(() => null);
        if (!slice || slice.byteLength !== end - off) return false;
        hash.update(slice);
      }
      const h = hash;
      hash = null;
      return h.finalize_hex() === expectedSha;
    } finally {
      if (hash) hash.free();
    }
  }
  const existing = await opfs.readFile(blobPath).catch(() => null);
  return existing !== null
    && existing.byteLength === expectedSize
    && (await sha384Hex(existing, cryptoApi)) === expectedSha;
}

function encodeAssetPath(path) {
  return path.split('/').map(part => encodeURIComponent(part)).join('/');
}

function decodeAssetPath(encoded) {
  if (typeof encoded !== 'string' || !encoded.startsWith('/')) return null;
  if (encoded === '/') return null;
  const parts = [];
  for (const raw of encoded.slice(1).split('/')) {
    let part;
    try {
      part = decodeURIComponent(raw);
    } catch {
      return null;
    }
    if (!part || part === '.' || part === '..' || part.includes('/') || part.includes('\0')) return null;
    parts.push(part);
  }
  const path = '/' + parts.join('/');
  return validPath(path) ? path : null;
}

async function verifyInstalledManifests(opfs, releaseId, trust, pqc, cryptoApi, options = {}) {
  const verifySigOpts = { nowSec: resolveNowSec(options) };
  const dir = `os-releases/releases/${releaseId}`;
  const manifestBytes = await opfs.readFile(`${dir}/manifest.json`);
  const sigBytes = await opfs.readFile(`${dir}/signature.json`);
  if (!manifestBytes || !sigBytes) {
    throw new Error(`Release ${releaseId} is not fully pinned in OPFS.`);
  }
  if (await sha384Hex(manifestBytes, cryptoApi) !== releaseId) {
    throw new Error('Pinned release manifest digest mismatch.');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const signatureText = decoder.decode(sigBytes);
  const manifestText = decoder.decode(manifestBytes);
  const sigObj = parseStrictJsonText(signatureText, 'pinned release signature');
  verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_RELEASE_V4, manifestBytes, sigObj, trust, verifySigOpts);
  const release = parseStrictJsonText(manifestText, 'pinned release manifest');
  const imageHashes = validateReleaseV4Manifest(release);
  // H1: Unconditionally enforce the signed trust min_release_seq floor before boot, rollback, or SW serving!
  checkTrustMinReleaseSeq(trust, extractReleaseSeq(release));

  // C2/C3: Verify persisted kernel.json + kernel.sig against release.kernel_descriptor_sha384,
  // os.kernel.v4 dual signature, and release/UKI artifact bindings!
  const kernelBytes = await opfs.readFile(`${dir}/kernel.json`);
  const kernelSigBytes = await opfs.readFile(`${dir}/kernel.sig`);
  if (!kernelBytes || !kernelSigBytes) {
    throw new Error(`Pinned kernel descriptor or signature missing in OPFS for release ${releaseId}.`);
  }
  const { kernelText, kernelSigText, kernelDesc } = await verifyKernelDescriptorBytes(
    kernelBytes,
    kernelSigBytes,
    release,
    trust,
    pqc,
    cryptoApi,
    verifySigOpts,
  );

  // F1/H2: Verify persisted initramfs.json + initramfs.sig against release.initramfs_descriptor_sha384,
  // os.kernel.v4 dual signature, and release.initramfs binding!
  const initramfsDescBytes = await opfs.readFile(`${dir}/initramfs.json`);
  const initramfsSigBytes = await opfs.readFile(`${dir}/initramfs.sig`);
  if (!initramfsDescBytes || !initramfsSigBytes) {
    throw new Error(`Pinned initramfs descriptor or signature missing in OPFS for release ${releaseId}.`);
  }
  const { initramfsDescText, initramfsSigText, initramfsDesc } = await verifyInitramfsDescriptorBytes(
    initramfsDescBytes,
    initramfsSigBytes,
    release,
    trust,
    pqc,
    cryptoApi,
    verifySigOpts,
  );

  const expectedKinds = [
    'boot',
    'initramfs',
    'roottemplate',
    'base',
    ...release.sysext.map(() => 'sysext'),
    ...release.confext.map(() => 'confext'),
  ];
  const imagesRaw = [];
  const sigsRaw = [];
  const parsedImages = [];
  const imageMaps = [];

  for (let i = 0; i < imageHashes.length; i++) {
    const hash = imageHashes[i];
    const imgBytes = await opfs.readFile(`${dir}/images/${hash}.json`);
    const imgSigBytes = await opfs.readFile(`${dir}/images/${hash}.sig`);
    if (!imgBytes || !imgSigBytes) throw new Error(`Pinned image ${hash} missing in OPFS.`);
    if (await sha384Hex(imgBytes, cryptoApi) !== hash) throw new Error(`Pinned image ${hash} digest mismatch.`);
    const sigText = decoder.decode(imgSigBytes);
    const imgSigObj = parseStrictJsonText(sigText, `pinned image ${hash} signature`);
    verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_IMAGE_V4, imgBytes, imgSigObj, trust, verifySigOpts);
    const imageText = decoder.decode(imgBytes);
    const parsed = parseStrictJsonText(imageText, `pinned image ${hash} manifest`);
    const byPath = validateImageV4Manifest(parsed, expectedKinds[i]);
    imagesRaw.push(imageText);
    sigsRaw.push(sigText);
    parsedImages.push(parsed);
    imageMaps.push(byPath);
  }

  // Enforce loader bindings and Base+Sysext+Confext composition offline as well.
  validateBootLoaderBinding(release, imageMaps[0]);
  validateSystemComposition(parsedImages[3], parsedImages.slice(4));

  return {
    release,
    manifestText,
    signatureText,
    kernelText,
    kernelSigText,
    kernelDesc,
    initramfsDescText,
    initramfsSigText,
    initramfsDesc,
    imagesRaw,
    sigsRaw,
    parsedImages,
    bootMap: imageMaps[0],
  };
}

function sameChunkMetadata(a, b) {
  return a?.size === b.size && a.chunk_size === b.chunk_size && Array.isArray(a.chunks)
    && a.chunks.length === b.chunks.length && a.chunks.every((hash, i) => hash === b.chunks[i]);
}

function referencesGeneration(state, id) {
  return state.active === id || state.previous === id || Boolean(state.generations?.[id]);
}

// Queue commits from all installer instances in this context, including when Web Locks are unavailable.
const releaseCommits = new Map();
async function withReleaseCommit(id, locks, commit) {
  const previous = releaseCommits.get(id) ?? Promise.resolve();
  const pending = previous.catch(() => {}).then(() => locks?.request
    ? locks.request(`os-release-commit:${id}`, { mode: 'exclusive' }, commit)
    : commit());
  releaseCommits.set(id, pending);
  try {
    return await pending;
  } finally {
    if (releaseCommits.get(id) === pending) releaseCommits.delete(id);
  }
}

/**
 * Creates an atomic Release v3 offline installer (Pure-PQC ML-DSA-87 + SLH-DSA-SHA2-256s + SHA-384).
 * Accepts optional injected `{ fetch, opfs, stateStore, cacheStore, crypto, locks, pinnedTrust }`
 * for deterministic unit tests; defaults to real browser OPFS, IndexedDB `{ durability: "strict" }`,
 * Web Locks, and Cache Storage.
 */
export function createOfflineInstaller(options = {}) {
  const fetchFn = options.fetch ?? ((...args) => globalThis.fetch(...args));
  const cryptoApi = options.crypto ?? globalThis.crypto;
  const opfs = options.opfs ?? createBrowserOpfsStore(options.opfsRoot);
  const stateStore = options.stateStore ?? createBrowserStateStore(options.indexedDB);
  const cacheStore = options.cacheStore ?? createBrowserCacheStore(options.caches);
  const cachesApi = options.caches ?? globalThis.caches;
  const locksApi = options.locks !== undefined ? options.locks : globalThis.navigator?.locks;
  const pinnedTrust = options.pinnedTrust ?? null;
  const getPqc = (state = null) => ensurePqcVerify({
    opfs,
    cachesApi,
    cacheStore,
    fetchFn,
    state,
    cryptoApi,
  });

  const activeBootLockReleases = new Map();

  async function releaseBootLock(releaseId) {
    if (releaseId) {
      const rel = activeBootLockReleases.get(releaseId);
      if (rel) {
        activeBootLockReleases.delete(releaseId);
        await rel();
      }
      return;
    }
    const releases = [...activeBootLockReleases.values()];
    activeBootLockReleases.clear();
    await Promise.all(releases.map(rel => rel()));
  }

  async function fetchBytesStrict(url, maxBytes = MANIFEST_MAX) {
    const controller = new AbortController();
    const res = await fetchFn(url, { cache: 'no-store', signal: controller.signal });
    if (!res.ok) {
      await cancelBody(res, `HTTP ${res.status}`);
      throw new Error(`Failed to fetch ${url} (HTTP ${res.status}).`);
    }
    return readResponseBytesCapped(res, maxBytes, controller, url);
  }

  /**
   * Streams a verified blob directly to OPFS staging using at most ONE chunk (`<= 1 MiB`)
   * of working memory plus a WASM `IncrementalSha384` hasher.
   */
  async function streamFetchAndVerifyToOpfs(url, node, destPath, pqc) {
    const expectedSize = node.size;
    const cs = node.chunk_size;
    const expectedChunks = node.chunks;
    const controller = new AbortController();
    const res = await fetchFn(url, { cache: 'no-store', signal: controller.signal });
    if (!res.ok) {
      await cancelBody(res, `HTTP ${res.status}`);
      throw new Error(`Failed to fetch ${url} (HTTP ${res.status}).`);
    }
    const cl = res.headers?.get?.('Content-Length');
    if (cl !== null && cl !== undefined && cl !== '') {
      if (!DIGITS_RE.test(cl.trim()) || Number(cl) !== expectedSize) {
        await cancelBody(res, 'Content-Length mismatch');
        controller.abort();
        throw new Error(`Blob length mismatch for ${url}: Content-Length=${cl}, expected ${expectedSize}.`);
      }
    }

    const writer = await opfs.openWriter?.(destPath);
    const fallbackBuf = writer ? null : new Uint8Array(expectedSize);

    let wholeHash = new pqc.IncrementalSha384();
    const chunkBuf = new Uint8Array(Math.min(cs, Math.max(1, expectedSize)));
    let chunkFilled = 0;
    let chunkIdx = 0;
    let totalRead = 0;

    async function flushChunk() {
      if (chunkFilled === 0) return;
      if (chunkIdx >= expectedChunks.length) {
        throw new Error('Chunk count exceeded manifest.');
      }
      const view = chunkBuf.subarray(0, chunkFilled);
      const chunkSha = await sha384Hex(view, cryptoApi);
      if (chunkSha !== expectedChunks[chunkIdx]) {
        throw new Error(`Chunk ${chunkIdx} SHA-384 mismatch: got ${chunkSha}, expected ${expectedChunks[chunkIdx]}.`);
      }
      if (writer) await writer.write(view);
      chunkFilled = 0;
      chunkIdx++;
    }

    async function ingestPiece(piece) {
      if (totalRead + piece.byteLength > expectedSize) {
        throw new Error(`Blob length exceeded manifest (${expectedSize} bytes) for ${url}.`);
      }
      wholeHash.update(piece);
      if (fallbackBuf) fallbackBuf.set(piece, totalRead);
      totalRead += piece.byteLength;

      let pos = 0;
      while (pos < piece.byteLength) {
        const take = Math.min(cs - chunkFilled, piece.byteLength - pos);
        chunkBuf.set(piece.subarray(pos, pos + take), chunkFilled);
        chunkFilled += take;
        pos += take;
        if (chunkFilled === cs) {
          await flushChunk();
        }
      }
    }

    try {
      if (res.body && typeof res.body.getReader === 'function') {
        const reader = res.body.getReader();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            const piece = value instanceof Uint8Array ? value : new Uint8Array(value);
            await ingestPiece(piece);
          }
        } catch (err) {
          await reader.cancel(err.message).catch(() => {});
          controller.abort();
          throw err;
        } finally {
          try { reader.releaseLock?.(); } catch {}
        }
      } else {
        const raw = new Uint8Array(await res.arrayBuffer());
        await ingestPiece(raw);
      }

      await flushChunk();

      if (totalRead !== expectedSize) {
        throw new Error(`Blob length mismatch: got ${totalRead}, expected ${expectedSize}.`);
      }
      if (chunkIdx !== expectedChunks.length) {
        throw new Error('Chunk count mismatch during verification.');
      }
      const h = wholeHash;
      wholeHash = null;
      const fullSha = h.finalize_hex();
      if (fullSha !== node.sha384) {
        throw new Error(`Blob SHA-384 mismatch: got ${fullSha}, expected ${node.sha384}.`);
      }

      if (writer) {
        await writer.commit();
      } else {
        await opfs.writeFile(destPath, fallbackBuf);
      }
    } catch (err) {
      if (writer) await writer.abort().catch(() => {});
      throw err;
    } finally {
      if (wholeHash) wholeHash.free();
    }
  }

  async function writeFileIfChanged(relPath, bytes) {
    const existing = await opfs.readFile(relPath).catch(() => null);
    if (existing && bytesEqual(existing, bytes)) return;
    await opfs.writeFile(relPath, bytes);
  }

  async function promoteBlobs(stagingDir, stagedBlobs, pqc) {
    for (const [sha, meta] of stagedBlobs.entries()) {
      const blobPath = `os-releases/blobs/${sha}`;
      const validExisting = await verifyExistingCommittedBlob(opfs, blobPath, sha, meta.size, pqc, cryptoApi);
      if (!validExisting) {
        if (typeof opfs.moveFile === 'function') {
          await opfs.moveFile(`${stagingDir}/blobs/${sha}`, blobPath);
        } else {
          const staged = await opfs.readFile(`${stagingDir}/blobs/${sha}`);
          if (!staged) throw new Error(`Staged blob missing during promotion: ${sha}`);
          await opfs.writeFile(blobPath, staged);
        }
      }
      // Blobs are content-addressed and immutable; chunk layouts are read strictly from
      // each generation's cryptographically verified image manifest so an interrupted install
      // with a different chunk_size can never break reads for the healthy active generation.
    }
  }

  async function persistVerifiedRotationHead(expectedSnapshot, nextHead) {
    let committed = false;
    const state = await stateStore.updateStrict(cur => {
      // B3: Single strict IDB CAS on observed (epoch, exact rawTrustB64), including absent state.
      if (!matchesTrustSnapshot(cur.trustRoot, expectedSnapshot)) {
        committed = false;
        return cur;
      }
      if (!cur.trustRoot) {
        cur.trustRoot = cloneTrustRoot(nextHead);
      } else {
        const updated = cloneTrustRoot(cur.trustRoot);
        updated.rawTrustB64 = nextHead.rawTrustB64;
        updated.trust = structuredClone(nextHead.trust);
        updated.minReleaseSeq = Math.max(updated.minReleaseSeq, nextHead.trust.min_release_seq);
        updated.requireExplicitSeq = updated.requireExplicitSeq || nextHead.trust.min_release_seq > 0;
        cur.trustRoot = updated;
      }
      committed = true;
      return advanceRevision(cur);
    });
    if (committed && state?.trustRoot?.rawTrustB64 && typeof BroadcastChannel === 'function') {
      try {
        const ch = new BroadcastChannel('os-trust-sync');
        ch.postMessage({
          type: 'trust-updated',
          epoch: state.trustRoot.trust?.epoch ?? null,
          rawTrustB64: state.trustRoot.rawTrustB64,
        });
        ch.close();
      } catch { /* best-effort cross-tab broadcast */ }
    }
    return { committed, state };
  }

  /**
   * Explicitly verify and atomically apply a dual-signed `os.trust.rotation.v3` step (or ordered chain)
   * against the anchored profile trust head in strict IDB.
   */
  async function applyTrustRotation(rotationPayloadOrList, rotationSignatures = null) {
    const rotations = Array.isArray(rotationPayloadOrList)
      ? rotationPayloadOrList
      : [{
          ...(rotationPayloadOrList instanceof Uint8Array
            ? { payloadBytes: rotationPayloadOrList }
            : typeof rotationPayloadOrList === 'string'
              ? { payload_b64: rotationPayloadOrList }
              : rotationPayloadOrList),
          ...(rotationSignatures ? { signature: rotationSignatures } : {}),
        }];

    let existingState = await stateStore.read();
    for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
      if (!hasTrustRoot(existingState?.trustRoot)) {
        throw new Error('No anchored profile trust root available for rotation.');
      }
      const pqc = await getPqc(existingState);
      const expectedSnapshot = trustSnapshot(existingState.trustRoot);
      const reconciled = await reconcileTrustRoot(existingState.trustRoot, null, {
        rotations,
        allowBootstrap: false,
        pqc,
        cryptoApi,
      });
      if (!reconciled.rotated) {
        return {
          trustRoot: existingState.trustRoot,
          trust: structuredClone(existingState.trustRoot.trust),
          state: existingState,
        };
      }
      const cas = await persistVerifiedRotationHead(expectedSnapshot, reconciled.trustRoot);
      if (cas.committed) {
        return {
          trustRoot: cas.state.trustRoot,
          trust: structuredClone(cas.state.trustRoot.trust),
          state: cas.state,
        };
      }
      existingState = cas.state;
    }
    throw new Error('Concurrent trust root update conflict during rotation; retry.');
  }

  async function install(releaseId, installOpts = {}) {
    if (typeof releaseId !== 'string' || !HEX96.test(releaseId)) {
      if (typeof releaseId === 'string' && HEX64.test(releaseId)) {
        throw legacyProfileError('legacy_release_id', 'Legacy SHA-256 release digest is unsupported; Release v3 requires SHA-384.');
      }
      throw new Error('Invalid Release v3 digest identifier.');
    }

    const attemptId = toHex(cryptoApi.getRandomValues(new Uint8Array(8)));
    const stagingDir = `os-releases/staging/${releaseId}-${attemptId}`;
    const committedDir = `os-releases/releases/${releaseId}`;
    const cacheName = `${CACHE_PREFIX}${releaseId}`;
    const existingState = await stateStore.read();
    const pqc = await getPqc(existingState);

    // Request durable browser storage persistence per Contract §2.15.
    try {
      await globalThis.navigator?.storage?.persist?.();
    } catch {
      /* optional in non-browser or denied environments */
    }

    try {
      // 1. Acquire & reconcile anchored monotonic Trust v3 policy (NEVER adopt unsigned mutations!).
      let incomingTrust = installOpts.trust ?? null;
      let incomingRawTrustBytes = installOpts.rawTrustBytes
        ?? (typeof installOpts.trustB64 === 'string' ? decodeBase64UrlStrict(installOpts.trustB64) : null);
      let incomingRotations = installOpts.trustRotations
        ?? (installOpts.trustRotation ? [installOpts.trustRotation] : null);
      let incomingMinReleaseSeq = installOpts.minReleaseSeq;

      if (!incomingTrust && !incomingRawTrustBytes) {
        const entriesBytes = await fetchBytesStrict('/boot/entries', MANIFEST_MAX);
        const entries = parseStrictJsonBytes(entriesBytes, '/boot/entries');
        if (
          entries.format !== 'os.boot'
          || !isStrictU32Field(entries, 'version') || entries.version !== RELEASE_VERSION
          || !isStrictU32Field(entries, 'protocol') || entries.protocol !== PROTOCOL_VERSION
          || !isStrictU32Field(entries, 'schema') || entries.schema !== SCHEMA_VERSION
        ) {
          throw new Error('Incompatible boot authority entries.');
        }
        incomingTrust = entries.trust ?? null;
        if (typeof entries.trust_b64 === 'string') {
          incomingRawTrustBytes = decodeBase64UrlStrict(entries.trust_b64);
        }
        if (!incomingRotations) {
          if (Array.isArray(entries.trust_rotations) && entries.trust_rotations.length > 0) {
            incomingRotations = entries.trust_rotations;
          } else if (entries.trust_rotation) {
            incomingRotations = [entries.trust_rotation];
          }
        }
        if (incomingMinReleaseSeq === undefined && entries.min_release_seq !== undefined) {
          if (!isStrictU64Field(entries, 'min_release_seq')) {
            throw new Error('Invalid min_release_seq in boot entries.');
          }
          incomingMinReleaseSeq = entries.min_release_seq;
        }
        // Optional separate `/boot/trust.json` fetch on first bootstrap when `trust_b64` is absent.
        if (!existingState.trustRoot && !incomingRawTrustBytes) {
          try {
            const trustRes = await fetchFn('/boot/trust.json', { cache: 'no-store' });
            if (trustRes.ok) {
              incomingRawTrustBytes = await readResponseBytesCapped(trustRes, MANIFEST_MAX, null, '/boot/trust.json');
            }
          } catch { /* requires raw trust bytes */ }
        }
      }

      async function reconcileAndPersistAnchoredTrust(initialState) {
        let curState = initialState;
        for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
          const observedRoot = curState?.trustRoot ?? null;
          const observedSnapshot = trustSnapshot(observedRoot);
          const reconciled = await reconcileTrustRoot(observedRoot, incomingTrust, {
            pinnedTrust: installOpts.pinnedTrust ?? pinnedTrust,
            incomingRawTrustBytes,
            rotations: incomingRotations,
            incomingMinReleaseSeq,
            allowBootstrap: true,
            pqc,
            cryptoApi,
          });
          // Immediately persist verified dual-signed trust rotations into strict IDB via CAS when already anchored,
          // even if installing the candidate subsequently fails (e.g. if the rotation revoked its signer!).
          if (observedRoot && reconciled.rotated) {
            const cas = await persistVerifiedRotationHead(observedSnapshot, reconciled.trustRoot);
            if (!cas.committed) {
              curState = cas.state;
              continue;
            }
            const committedRoot = cas.state.trustRoot;
            return {
              expectedSnapshot: trustSnapshot(committedRoot),
              trustRoot: committedRoot,
              trust: structuredClone(committedRoot.trust),
              rawTrustBytes: decodeBase64UrlStrict(committedRoot.rawTrustB64),
            };
          }
          return {
            expectedSnapshot: observedSnapshot,
            trustRoot: reconciled.trustRoot,
            trust: reconciled.trust,
            rawTrustBytes: reconciled.rawTrustBytes,
          };
        }
        throw new Error('Concurrent trust root update conflict; retry.');
      }

      let activeTrust = await reconcileAndPersistAnchoredTrust(existingState);
      const trust = activeTrust.trust;

      // 2. Fetch & cryptographically verify Release v4 manifest + mandatory dual signature (`os.release.v4`).
      const installNowSec = resolveNowSec(installOpts);
      const verifySigOpts = { nowSec: installNowSec };
      const manifestBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/manifest.json`, MANIFEST_MAX);
      if (await sha384Hex(manifestBytes, cryptoApi) !== releaseId) {
        throw new Error('Release manifest SHA-384 digest mismatch.');
      }
      const sigBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/signature.json`, MANIFEST_MAX);
      const sigObj = parseStrictJsonBytes(sigBytes, 'release signature');
      const relSigVerified = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_RELEASE_V4, manifestBytes, sigObj, trust, verifySigOpts);
      let releaseSigner = relSigVerified.mldsaKey;
      let releaseSlhSigner = relSigVerified.slhKey;
      const release = parseStrictJsonBytes(manifestBytes, 'release manifest');
      const imageHashes = validateReleaseV4Manifest(release);
      const explicitSeq = extractReleaseSeq(release);

      // Enforce monotonic anti-downgrade & unconditional signed min_release_seq policy before fetching blobs.
      const sequencePolicy = { allowDowngrade: Boolean(installOpts.allowDowngrade) };
      checkAndAdvanceAntiDowngrade(activeTrust.trustRoot, releaseId, explicitSeq, sequencePolicy);

      // 2b. C2/C3: Fetch & cryptographically verify Release kernel/UKI descriptor (`kernel.json` + `kernel.sig`).
      const kernelBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/kernel.json`, MANIFEST_MAX);
      const kernelSigBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/kernel.sig`, MANIFEST_MAX);
      const kernelVerified = await verifyKernelDescriptorBytes(
        kernelBytes,
        kernelSigBytes,
        release,
        trust,
        pqc,
        cryptoApi,
        verifySigOpts,
      );
      let kernelSigner = kernelVerified.kernelSigner;
      let kernelSlhSigner = kernelVerified.kernelSlhSigner;

      // 2c. F1/H2: Fetch & cryptographically verify Release initramfs descriptor (`initramfs.json` + `initramfs.sig`).
      const initramfsDescBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/initramfs.json`, MANIFEST_MAX);
      const initramfsSigBytes = await fetchBytesStrict(`/boot/releases/${releaseId}/initramfs.sig`, MANIFEST_MAX);
      const initramfsVerified = await verifyInitramfsDescriptorBytes(
        initramfsDescBytes,
        initramfsSigBytes,
        release,
        trust,
        pqc,
        cryptoApi,
        verifySigOpts,
      );
      let initramfsSigner = initramfsVerified.initramfsSigner;
      let initramfsSlhSigner = initramfsVerified.initramfsSlhSigner;

      // 3. Fetch & verify every image manifest (`Boot`, `Initramfs`, `RootTemplate`, `Base`, `Sysext`, `Confext`).
      const expectedKinds = [
        'boot',
        'initramfs',
        'roottemplate',
        'base',
        ...release.sysext.map(() => 'sysext'),
        ...release.confext.map(() => 'confext'),
      ];
      const imageRecords = [];
      const imageSignerSet = new Set();
      const imageSlhSignerSet = new Set();
      const imageSignerPairMap = new Map();
      for (let i = 0; i < imageHashes.length; i++) {
        const hash = imageHashes[i];
        const imgBytes = await fetchBytesStrict(`/boot/images/${hash}.json`, MANIFEST_MAX);
        if (await sha384Hex(imgBytes, cryptoApi) !== hash) {
          throw new Error(`Image ${hash} digest mismatch.`);
        }
        const imgSigBytes = await fetchBytesStrict(`/boot/images/${hash}.sig`, MANIFEST_MAX);
        const imgSigObj = parseStrictJsonBytes(imgSigBytes, `image ${hash} signature`);
        const imgSigVerified = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_IMAGE_V4, imgBytes, imgSigObj, trust, verifySigOpts);
        imageSignerSet.add(imgSigVerified.mldsaKey);
        imageSlhSignerSet.add(imgSigVerified.slhKey);
        imageSignerPairMap.set(`${imgSigVerified.mldsaKey}:${imgSigVerified.slhKey}`, {
          mldsaKey: imgSigVerified.mldsaKey,
          slhKey: imgSigVerified.slhKey,
        });
        const parsed = parseStrictJsonBytes(imgBytes, `image ${hash} manifest`);
        const byPath = validateImageV4Manifest(parsed, expectedKinds[i]);
        imageRecords.push({ hash, bytes: imgBytes, sigBytes: imgSigBytes, sigObj: imgSigObj, parsed, byPath });
      }

      // Bind ReleaseV3.loader (including pqc_verify_js/pqc_verify_wasm/pqc_verify_sha384) to Boot image
      // and enforce full Base+Sysext+Confext composition rules.
      validateBootLoaderBinding(release, imageRecords[0].byPath);
      validateSystemComposition(imageRecords[3].parsed, imageRecords.slice(4).map(r => r.parsed));

      // 4. Stream-fetch & verify ALL blobs directly to OPFS staging (`<= 1 MiB` working buffer).
      // `stagedBlobs` retains ONLY metadata (`{ size, chunk_size, chunks }`), NEVER full blob bytes!
      const stagedBlobs = new Map();
      const bootAssets = [];
      for (const { parsed } of imageRecords) {
        for (const { path, node } of parsed.entries) {
          if (node.type !== 'file') continue;
          const sha = node.sha384;
          const stagedPath = `${stagingDir}/blobs/${sha}`;
          const prior = stagedBlobs.get(sha);
          if (parsed.kind === 'boot') {
            await streamFetchAndVerifyToOpfs(`/boot/releases/${releaseId}/assets${encodeAssetPath(path)}`, node, stagedPath, pqc);
            bootAssets.push({ path, sha384: sha, mime: mimeTypeFor(path), etag: `"${sha}"` });
          } else if (!prior) {
            await streamFetchAndVerifyToOpfs(`/boot/blobs/${sha}`, node, stagedPath, pqc);
          } else if (!sameChunkMetadata(prior, node)) {
            await verifyOpfsBlobStreaming(opfs, stagedPath, node, pqc, cryptoApi);
          }
          if (!prior) {
            stagedBlobs.set(sha, { size: node.size, chunk_size: node.chunk_size, chunks: node.chunks });
          }
        }
      }

      // Write staged release metadata (including EXACT raw trust bytes + kernel/initramfs descriptors) to OPFS staging.
      await opfs.writeFile(`${stagingDir}/manifest.json`, manifestBytes);
      await opfs.writeFile(`${stagingDir}/signature.json`, sigBytes);
      await opfs.writeFile(`${stagingDir}/kernel.json`, kernelBytes);
      await opfs.writeFile(`${stagingDir}/kernel.sig`, kernelSigBytes);
      await opfs.writeFile(`${stagingDir}/initramfs.json`, initramfsDescBytes);
      await opfs.writeFile(`${stagingDir}/initramfs.sig`, initramfsSigBytes);
      await opfs.writeFile(`${stagingDir}/trust.json`, activeTrust.rawTrustBytes);
      for (const rec of imageRecords) {
        await opfs.writeFile(`${stagingDir}/images/${rec.hash}.json`, rec.bytes);
        await opfs.writeFile(`${stagingDir}/images/${rec.hash}.sig`, rec.sigBytes);
      }

      return await withReleaseCommit(releaseId, locksApi, async () => {
        const alreadyInstalled = referencesGeneration(await stateStore.read(), releaseId);
        let touchedCommittedDir = false;
        let touchedCache = false;
        try {
          await promoteBlobs(stagingDir, stagedBlobs, pqc);
          touchedCommittedDir = true;
          await writeFileIfChanged(`${committedDir}/manifest.json`, manifestBytes);
          await writeFileIfChanged(`${committedDir}/signature.json`, sigBytes);
          await writeFileIfChanged(`${committedDir}/kernel.json`, kernelBytes);
          await writeFileIfChanged(`${committedDir}/kernel.sig`, kernelSigBytes);
          await writeFileIfChanged(`${committedDir}/initramfs.json`, initramfsDescBytes);
          await writeFileIfChanged(`${committedDir}/initramfs.sig`, initramfsSigBytes);
          await writeFileIfChanged(`${committedDir}/trust.json`, activeTrust.rawTrustBytes);
          for (const rec of imageRecords) {
            await writeFileIfChanged(`${committedDir}/images/${rec.hash}.json`, rec.bytes);
            await writeFileIfChanged(`${committedDir}/images/${rec.hash}.sig`, rec.sigBytes);
          }

          touchedCache = true;
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/manifest.json`, manifestBytes, 'application/json; charset=utf-8', `"${releaseId}"`);
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/signature.json`, sigBytes, 'application/json; charset=utf-8');
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/kernel.json`, kernelBytes, 'application/json; charset=utf-8', `"${release.kernel_descriptor_sha384}"`);
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/kernel.sig`, kernelSigBytes, 'application/json; charset=utf-8');
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/initramfs.json`, initramfsDescBytes, 'application/json; charset=utf-8', `"${release.initramfs_descriptor_sha384}"`);
          await cacheStore.put(cacheName, `/boot/releases/${releaseId}/initramfs.sig`, initramfsSigBytes, 'application/json; charset=utf-8');
          for (const rec of imageRecords) {
            await cacheStore.put(cacheName, `/boot/images/${rec.hash}.json`, rec.bytes, 'application/json; charset=utf-8', `"${rec.hash}"`);
            await cacheStore.put(cacheName, `/boot/images/${rec.hash}.sig`, rec.sigBytes, 'application/json; charset=utf-8');
          }
          let verifiedPqcJsBytes = null;
          let verifiedPqcJsSha = null;
          let verifiedPqcWasmBytes = null;
          for (const { path, sha384, mime, etag } of bootAssets) {
            const bytes = await opfs.readFile(`os-releases/blobs/${sha384}`);
            if (!bytes || await sha384Hex(bytes, cryptoApi) !== sha384) {
              throw new Error(`Boot asset digest mismatch during promotion: ${path}`);
            }
            if (path === release.loader.client_kernel_wasm && sha384 !== release.loader.client_kernel_sha384) {
              throw new Error('Loader client_kernel_sha384 mismatch during promotion.');
            }
            if (path === release.loader.pqc_verify_wasm) {
              if (sha384 !== release.loader.pqc_verify_sha384) {
                throw new Error('Loader pqc_verify_sha384 mismatch during promotion.');
              }
              verifiedPqcWasmBytes = bytes;
            }
            if (path === release.loader.pqc_verify_js) {
              verifiedPqcJsBytes = bytes;
              verifiedPqcJsSha = sha384;
            }
            const encoded = encodeAssetPath(path);
            await cacheStore.put(cacheName, `/boot/releases/${releaseId}/assets${encoded}`, bytes, mime, etag);
          }
          if (!verifiedPqcJsBytes || !verifiedPqcWasmBytes) {
            throw new Error('Release Boot image missing required pqc_verify_js or pqc_verify_wasm assets.');
          }
          // Pre-cache verified pqc-verify assets in the SW verification cache keyed by SHA-384 (and default URL).
          // Readers ALWAYS verify the compile-time SHA-384 pin before loading any cached verifier bytes!
          try {
            await cacheStore.put(
              PQC_VERIFY_CACHE_NAME,
              `/pqc-verify.js?sha384=${verifiedPqcJsSha}`,
              verifiedPqcJsBytes,
              'application/javascript; charset=utf-8',
              `"${verifiedPqcJsSha}"`,
            );
            await cacheStore.put(
              PQC_VERIFY_CACHE_NAME,
              '/pqc-verify.js',
              verifiedPqcJsBytes,
              'application/javascript; charset=utf-8',
              `"${verifiedPqcJsSha}"`,
            );
            await cacheStore.put(
              PQC_VERIFY_CACHE_NAME,
              `/pqc_verify_bg.wasm?sha384=${release.loader.pqc_verify_sha384}`,
              verifiedPqcWasmBytes,
              'application/wasm',
              `"${release.loader.pqc_verify_sha384}"`,
            );
            await cacheStore.put(
              PQC_VERIFY_CACHE_NAME,
              '/pqc_verify_bg.wasm',
              verifiedPqcWasmBytes,
              'application/wasm',
              `"${release.loader.pqc_verify_sha384}"`,
            );
          } catch { /* best-effort pre-cache */ }

          // B3: Atomically swap IndexedDB `{ durability: "strict" }` generation pointer & anchored trustRoot
          // using a single strict CAS on observed (epoch, exact rawTrustB64) including the initially-absent state!
          // On conflict, reload committed root, re-reconcile (rejecting any unrotated candidate trust!),
          // and re-verify release + kernel + every image against the committed root before retrying CAS.
          const activate = installOpts.activate !== false;
          let activeImageSigners = [...imageSignerSet];
          let activeImageSlhSigners = [...imageSlhSignerSet];
          let activeImageSignerPairs = [...imageSignerPairMap.values()];
          let nextState = null;

          for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
            let casConflict = false;
            let conflictState = null;
            const candidate = await stateStore.updateStrict(state => {
              if (!matchesTrustSnapshot(state.trustRoot, activeTrust.expectedSnapshot)) {
                casConflict = true;
                conflictState = state;
                return state;
              }
              const root = state.trustRoot
                ? cloneTrustRoot(state.trustRoot)
                : cloneTrustRoot(activeTrust.trustRoot);
              const signers = {
                signer: releaseSigner,
                slhSigner: releaseSlhSigner,
                kernelSigner,
                kernelSlhSigner,
                initramfsSigner,
                initramfsSlhSigner,
                imageSigners: activeImageSigners,
                imageSlhSigners: activeImageSlhSigners,
                imageSignerPairs: activeImageSignerPairs,
              };
              if (isGenerationRevoked(signers, root, installNowSec)) {
                throw new Error('Release, kernel, initramfs, or image publisher is no longer trusted.');
              }
              state.trustRoot = checkAndAdvanceAntiDowngrade(root, releaseId, explicitSeq, sequencePolicy);

              state.generations[releaseId] = {
                id: releaseId,
                name: release.name,
                installedAt: Date.now(),
                healthy: Boolean(state.generations?.[releaseId]?.healthy && state.active === releaseId && state.activeBootVerified),
                ...signers,
                releaseSeq: explicitSeq,
                trust: structuredClone(state.trustRoot.trust),
                loader: release.loader,
                kernel_descriptor_sha384: release.kernel_descriptor_sha384,
                initramfs_descriptor_sha384: release.initramfs_descriptor_sha384,
                images: {
                  boot: release.boot,
                  initramfs: release.initramfs,
                  root_template: release.root_template,
                  base: release.base,
                  sysext: release.sysext,
                  confext: release.confext,
                },
                blobs: [...stagedBlobs.keys()],
              };
              if (activate) {
                if (state.active && state.active !== releaseId && (state.activeBootVerified || !state.previous)) {
                  state.previous = state.active;
                }
                if (state.previous === releaseId) {
                  state.previous = null;
                }
                state.active = releaseId;
                state.activeBootVerified = false;
                state.bootAttempts = 0;
              }
              return advanceRevision(state);
            });

            if (!casConflict) {
              nextState = candidate;
              break;
            }

            // CAS conflict: reload committed trust root and re-verify EVERYTHING against it!
            activeTrust = await reconcileAndPersistAnchoredTrust(conflictState);
            const recheckedRel = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_RELEASE_V4, manifestBytes, sigObj, activeTrust.trust, verifySigOpts);
            releaseSigner = recheckedRel.mldsaKey;
            releaseSlhSigner = recheckedRel.slhKey;
            const recheckedKernel = await verifyKernelDescriptorBytes(
              kernelBytes,
              kernelSigBytes,
              release,
              activeTrust.trust,
              pqc,
              cryptoApi,
              verifySigOpts,
            );
            kernelSigner = recheckedKernel.kernelSigner;
            kernelSlhSigner = recheckedKernel.kernelSlhSigner;
            const recheckedInitramfs = await verifyInitramfsDescriptorBytes(
              initramfsDescBytes,
              initramfsSigBytes,
              release,
              activeTrust.trust,
              pqc,
              cryptoApi,
              verifySigOpts,
            );
            initramfsSigner = recheckedInitramfs.initramfsSigner;
            initramfsSlhSigner = recheckedInitramfs.initramfsSlhSigner;
            const recheckedImageSigners = new Set();
            const recheckedImageSlhSigners = new Set();
            const recheckedImagePairs = new Map();
            for (const rec of imageRecords) {
              const v = verifyDualSignatureV4With(pqc, SIGNING_DOMAIN_IMAGE_V4, rec.bytes, rec.sigObj, activeTrust.trust, verifySigOpts);
              recheckedImageSigners.add(v.mldsaKey);
              recheckedImageSlhSigners.add(v.slhKey);
              recheckedImagePairs.set(`${v.mldsaKey}:${v.slhKey}`, { mldsaKey: v.mldsaKey, slhKey: v.slhKey });
            }
            activeImageSigners = [...recheckedImageSigners];
            activeImageSlhSigners = [...recheckedImageSlhSigners];
            activeImageSignerPairs = [...recheckedImagePairs.values()];
            checkAndAdvanceAntiDowngrade(activeTrust.trustRoot, releaseId, explicitSeq, sequencePolicy);
            await writeFileIfChanged(`${committedDir}/trust.json`, activeTrust.rawTrustBytes);
          }

          if (!nextState) {
            throw new Error('Concurrent trust root update conflict during release commit; retry.');
          }

          return {
            releaseId,
            release,
            state: nextState,
            pinnedBlobs: stagedBlobs.size,
            pinnedBootAssets: bootAssets.length,
          };
        } catch (error) {
          // Keep the lock through the live state check and cleanup.
          const live = await stateStore.read();
          if (!alreadyInstalled && !referencesGeneration(live, releaseId)) {
            if (touchedCommittedDir) await opfs.removeDir(committedDir).catch(() => {});
            if (touchedCache) await cacheStore.deleteCache(cacheName).catch(() => {});
          }
          throw error;
        }
      });
    } finally {
      await opfs.removeDir(stagingDir).catch(() => {});
    }
  }

  /**
   * Verifies a locally pinned Release v3 completely offline (0 network requests):
   * - Profile-wide monotonic Trust v3 head (NEVER trusts a generation's frozen `trust.json`!)
   * - ML-DSA-87 signatures (release, kernel descriptor, images), signed min_release_seq floor,
   *   manifest v3 structure, full symlink confinement, `Base+Sysext+Confext` composition
   * - Cache Storage loader asset integrity (`entry`, `client_kernel_js`, `client_kernel_wasm`, `pqc_verify_js`, `pqc_verify_wasm`)
   * - Streaming bounded full + per-chunk SHA-384 verification of every pinned OPFS blob.
   */
  async function verifyInstalledOffline(releaseId, { verifyAllBlobs = true, verifyCache = true, nowSec = null } = {}) {
    for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
      const state = await stateStore.read();
      const initialSnapshot = trustSnapshot(state?.trustRoot ?? null);
      const pqc = await getPqc(state);
      const { trust, rawTrustBytes } = await reconcileTrustRoot(state?.trustRoot ?? null, null, {
        pinnedTrust,
        allowBootstrap: false,
        pqc,
        cryptoApi,
      });
      const {
        release,
        manifestText,
        signatureText,
        kernelText,
        kernelSigText,
        initramfsDescText,
        initramfsSigText,
        imagesRaw,
        sigsRaw,
        parsedImages,
        bootMap,
      } = await verifyInstalledManifests(opfs, releaseId, trust, pqc, cryptoApi, { nowSec });
      if (verifyAllBlobs) {
        const checkedBlobs = new Set();
        for (const parsed of parsedImages) {
          for (const entry of parsed.entries) {
            if (entry.node.type !== 'file') continue;
            const cacheKey = `${entry.node.sha384}:${entry.node.chunk_size}:${entry.node.chunks.length}`;
            if (checkedBlobs.has(cacheKey)) continue;
            await verifyOpfsBlobStreaming(opfs, `os-releases/blobs/${entry.node.sha384}`, entry.node, pqc, cryptoApi);
            checkedBlobs.add(cacheKey);
          }
        }
      }

      // Verify ALL Cache Storage Boot assets (entry pages, workers, imported chunks, Wasm, pqc-verify)
      // and cached kernel/initramfs descriptor sidecars against the cryptographically verified manifests.
      if (verifyCache && cacheStore && typeof cacheStore.match === 'function') {
        const cacheName = `${CACHE_PREFIX}${releaseId}`;
        const encoder = new TextEncoder();
        const kernelHit = await cacheStore.match(cacheName, `/boot/releases/${releaseId}/kernel.json`);
        const cachedKernelBytes = await readCacheHitBytes(kernelHit);
        if (cachedKernelBytes && await sha384Hex(cachedKernelBytes, cryptoApi) !== release.kernel_descriptor_sha384) {
          throw new Error(`Cached kernel descriptor digest mismatch: /boot/releases/${releaseId}/kernel.json`);
        }
        const kernelSigHit = await cacheStore.match(cacheName, `/boot/releases/${releaseId}/kernel.sig`);
        const cachedKernelSigBytes = await readCacheHitBytes(kernelSigHit);
        if (cachedKernelSigBytes && !bytesEqual(cachedKernelSigBytes, encoder.encode(kernelSigText))) {
          throw new Error(`Cached kernel signature mismatch: /boot/releases/${releaseId}/kernel.sig`);
        }
        const initramfsHit = await cacheStore.match(cacheName, `/boot/releases/${releaseId}/initramfs.json`);
        const cachedInitramfsBytes = await readCacheHitBytes(initramfsHit);
        if (cachedInitramfsBytes && await sha384Hex(cachedInitramfsBytes, cryptoApi) !== release.initramfs_descriptor_sha384) {
          throw new Error(`Cached initramfs descriptor digest mismatch: /boot/releases/${releaseId}/initramfs.json`);
        }
        const initramfsSigHit = await cacheStore.match(cacheName, `/boot/releases/${releaseId}/initramfs.sig`);
        const cachedInitramfsSigBytes = await readCacheHitBytes(initramfsSigHit);
        if (cachedInitramfsSigBytes && !bytesEqual(cachedInitramfsSigBytes, encoder.encode(initramfsSigText))) {
          throw new Error(`Cached initramfs signature mismatch: /boot/releases/${releaseId}/initramfs.sig`);
        }
        for (const [assetPath, entry] of bootMap.entries()) {
          if (entry.node?.type !== 'file') continue;
          const expectedSha = entry.node.sha384;
          const pinnedUrl = `/boot/releases/${releaseId}/assets${encodeAssetPath(assetPath)}`;
          const hit = await cacheStore.match(cacheName, pinnedUrl);
          const cachedBytes = await readCacheHitBytes(hit);
          if (!cachedBytes) {
            throw new Error(`Cached loader asset missing: ${pinnedUrl}`);
          }
          if (cachedBytes.byteLength !== entry.node.size || await sha384Hex(cachedBytes, cryptoApi) !== expectedSha) {
            throw new Error(`Cached loader asset digest mismatch: ${pinnedUrl}`);
          }
        }
      }

      // B3/H1: Re-read committed IDB trust head AFTER async verification so a concurrent
      // rotation, revocation, or min_release_seq increase is never missed!
      const latestState = await stateStore.read();
      if (!matchesTrustSnapshot(latestState?.trustRoot ?? null, initialSnapshot)) {
        if (!latestState?.trustRoot) {
          throw new Error('Anchored trust root disappeared during offline verification.');
        }
        continue;
      }

      const trustText = new TextDecoder('utf-8', { fatal: true }).decode(rawTrustBytes);
      return {
        releaseId,
        release,
        trust,
        manifestText,
        signatureText,
        trustText,
        kernelText,
        kernelSigText,
        initramfsDescText,
        initramfsSigText,
        imagesRaw,
        sigsRaw,
        images: {
          boot: parsedImages[0],
          initramfs: parsedImages[1],
          root_template: parsedImages[2],
          base: parsedImages[3],
          sysext: parsedImages.slice(4, 4 + release.sysext.length),
          confext: parsedImages.slice(4 + release.sysext.length),
        },
      };
    }
    throw new Error('Concurrent trust root updates exceeded retry limit during offline verification.');
  }

  function matchesRollbackState(cur, expectedRev, failedId, prevId) {
    return (cur.revision ?? 0) === expectedRev && cur.active === failedId
      && cur.previous === prevId && Boolean(cur.generations?.[prevId]);
  }

  function applyRollback(cur, prevId) {
    cur.active = prevId;
    cur.previous = null;
    cur.activeBootVerified = Boolean(cur.generations[prevId].healthy);
    cur.bootAttempts = 0;
    return advanceRevision(cur);
  }

  /**
   * Begins an offline boot of the active generation.
   * - Holds a shared Web Lock `os-boot-attempt:<releaseId>` until `markBootHealthy` or `abortOfflineBoot`
   *   so concurrent tab/iframe navigations never prematurely roll back a healthy upgrade.
   * - Only triggers crash auto-rollback when `!activeBootVerified && bootAttempts >= 1` AND no tab
   *   currently holds `os-boot-attempt:<active>` AND `previous` passes monotonic trust verification.
   */
  async function beginOfflineBoot({ verifyAllBlobs = true, verifyCache = true } = {}) {
    const pre = await stateStore.read();
    if (!pre.active) {
      throw new Error('No offline Release v2 generation is installed.');
    }

    let state = pre;

    if (
      !pre.activeBootVerified
      && pre.bootAttempts >= 1
      && pre.previous
      && pre.generations?.[pre.previous]
    ) {
      // Release any prior uncompleted attempt lock held by THIS same installer instance
      // before probing whether any OTHER tab/context is currently running Stage 1 boot.
      await releaseBootLock(pre.active);
      const lockState = await probeBootAttemptLock(pre.active, locksApi);
      if (lockState === 'unlocked') {
        // Verify rollback target against profile-wide monotonic trust BEFORE switching active!
        const expectedRev = pre.revision ?? 0;
        const failedId = pre.active;
        const prevId = pre.previous;
        const prevVerified = await verifyInstalledOffline(prevId, { verifyAllBlobs, verifyCache });
        let didRollback = false;
        state = await stateStore.updateStrict(cur => {
          if (!matchesRollbackState(cur, expectedRev, failedId, prevId) || cur.activeBootVerified || cur.bootAttempts < 1) return cur;
          didRollback = true;
          return applyRollback(cur, prevId);
        });
        if (!didRollback) return beginOfflineBoot({ verifyAllBlobs, verifyCache });
        return {
          ...prevVerified,
          rolledBack: true,
          rolledBackFrom: failedId,
          state,
        };
      }
    }

    const activeId = state.active;
    if (!activeBootLockReleases.has(activeId)) {
      const release = await acquireBootAttemptLock(activeId, locksApi);
      activeBootLockReleases.set(activeId, release);
    }

    try {
      state = await stateStore.updateStrict(cur => {
        if (cur.active !== activeId || cur.activeBootVerified) return cur;
        cur.bootAttempts = (cur.bootAttempts || 0) + 1;
        return advanceRevision(cur);
      });
    } catch (err) {
      await releaseBootLock(activeId);
      throw err;
    }
    if (state.active !== activeId) {
      await releaseBootLock(activeId);
      return beginOfflineBoot({ verifyAllBlobs, verifyCache });
    }

    try {
      const verified = await verifyInstalledOffline(activeId, { verifyAllBlobs, verifyCache });
      return { ...verified, rolledBack: false, rolledBackFrom: null, state };
    } catch (primaryError) {
      await releaseBootLock(activeId);
      if (state.previous && state.generations?.[state.previous]) {
        const prevId = state.previous;
        const failedId = state.active;
        const expectedRev = state.revision ?? 0;
        // Fails closed if `previous` was signed by a now-revoked key!
        const fallbackVerified = await verifyInstalledOffline(prevId, { verifyAllBlobs, verifyCache });
        const rolledState = await stateStore.updateStrict(cur => {
          if (!matchesRollbackState(cur, expectedRev, failedId, prevId)) {
            throw new Error('Offline release state changed concurrently during rollback; retry.');
          }
          return applyRollback(cur, prevId);
        });
        return {
          ...fallbackVerified,
          rolledBack: true,
          rolledBackFrom: failedId,
          rollbackReason: primaryError.message,
          state: rolledState,
        };
      }
      throw primaryError;
    }
  }

  async function abortOfflineBoot(releaseId) {
    await releaseBootLock(releaseId);
  }

  async function markBootHealthy(releaseId) {
    try {
      return await stateStore.updateStrict(cur => {
        if (cur.active !== releaseId) {
          throw new Error(`Cannot mark ${releaseId} healthy: active generation is ${cur.active}.`);
        }
        cur.activeBootVerified = true;
        cur.bootAttempts = 0;
        if (cur.generations[releaseId]) {
          cur.generations[releaseId].healthy = true;
        }
        return advanceRevision(cur);
      });
    } finally {
      await releaseBootLock(releaseId);
    }
  }

  async function rollback() {
    const pre = await stateStore.read();
    if (!pre.previous || !pre.generations?.[pre.previous]) {
      throw new Error('No previous healthy generation available for rollback.');
    }
    const expectedRev = pre.revision ?? 0;
    const expectedActive = pre.active;
    const prevId = pre.previous;
    await verifyInstalledOffline(prevId, { verifyAllBlobs: false, verifyCache: false });
    const state = await stateStore.updateStrict(cur => {
      if (!matchesRollbackState(cur, expectedRev, expectedActive, prevId)) {
        throw new Error('Offline release state changed concurrently during rollback; retry.');
      }
      return applyRollback(cur, prevId);
    });
    await releaseBootLock(expectedActive);
    return state;
  }

  async function getState() {
    return stateStore.read();
  }

  /**
   * Zero-network Stage 0 boot resolver: selects either the BootProfile's pinned `generation`
   * (verified offline against profile-wide monotonic trust) or the active generation via
   * `beginOfflineBoot`. Makes ZERO `fetch()` calls.
   *
   * Codex Finding #33: if a pinned `generation` fails offline verification (e.g. corrupt manifest,
   * bad signature, or revoked signing key), fall back through the same trusted-generation
   * fallback decision (`previous` / `active`) and report which generation actually booted.
   */
  async function resolveInstalledForBoot({ generation = null, trackActiveBoot = false, verifyAllBlobs = true, verifyCache = true } = {}) {
    if (generation) {
      if (typeof generation === 'string' && HEX64.test(generation)) {
        throw legacyProfileError(
          'legacy_pinned_generation',
          'Legacy pre-PQC pinned generation (SHA-256) detected. Open Stage 0 recovery to reset legacy profile.',
        );
      }
      if (typeof generation !== 'string' || !HEX96.test(generation)) {
        throw new Error(`Invalid BootProfile pinned generation: ${generation}`);
      }
      const state = await stateStore.read();
      if (trackActiveBoot && state.active === generation) {
        const booted = await beginOfflineBoot({ verifyAllBlobs, verifyCache });
        return { ...booted, pinnedGeneration: false };
      }
      const tryPinned = async () => {
        if (!state.generations?.[generation]) {
          throw new Error(`Pinned Release v3 generation ${generation} is not installed locally.`);
        }
        const verified = await verifyInstalledOffline(generation, { verifyAllBlobs, verifyCache });
        return {
          ...verified,
          rolledBack: false,
          rolledBackFrom: null,
          pinnedGeneration: true,
          state,
        };
      };
      try {
        return await tryPinned();
      } catch (pinnedError) {
        // Fallback candidates: other installed generations (prefer active if distinct, then previous).
        const candidates = [];
        if (state.active && state.active !== generation && state.generations?.[state.active]) {
          candidates.push(state.active);
        }
        if (state.previous && state.previous !== generation && !candidates.includes(state.previous) && state.generations?.[state.previous]) {
          candidates.push(state.previous);
        }
        for (const candidateId of candidates) {
          try {
            const fallbackVerified = await verifyInstalledOffline(candidateId, { verifyAllBlobs, verifyCache });
            let nextState = state;
            if (state.active === generation && state.previous === candidateId) {
              nextState = await stateStore.updateStrict(cur => {
                if (!matchesRollbackState(cur, state.revision ?? 0, generation, candidateId)) {
                  throw new Error('Offline release state changed concurrently during rollback; retry.');
                }
                return applyRollback(cur, candidateId);
              });
            }
            return {
              ...fallbackVerified,
              rolledBack: true,
              rolledBackFrom: generation,
              rollbackReason: pinnedError.message,
              pinnedGeneration: false,
              state: nextState,
            };
          } catch {
            // Try next trusted candidate, or fail closed if none verify.
          }
        }
        throw pinnedError;
      }
    }
    const booted = await beginOfflineBoot({ verifyAllBlobs, verifyCache });
    return { ...booted, pinnedGeneration: false };
  }

  /**
   * Read a verified boot asset (`client_kernel.js`, `client_kernel_bg.wasm`, `pqc-verify.js`,
   * `pqc_verify_bg.wasm`, etc.) strictly from local OPFS / Cache Storage with ZERO network
   * requests, checking its exact SHA-384 digest against the signed `Boot` image manifest.
   */
  async function readVerifiedBootAsset(boot, assetPath) {
    const bootImg = boot?.images?.boot;
    if (!bootImg || !Array.isArray(bootImg.entries)) {
      throw new Error('Missing verified Boot image metadata.');
    }
    const entry = bootImg.entries.find(e => e.path === assetPath && e.node?.type === 'file');
    if (!entry) {
      throw new Error(`Boot image missing asset ${assetPath}`);
    }
    const expectedSha = entry.node.sha384;
    const opfsBytes = await opfs.readFile(`os-releases/blobs/${expectedSha}`);
    if (opfsBytes && opfsBytes.byteLength === entry.node.size) {
      if (await sha384Hex(opfsBytes, cryptoApi) !== expectedSha) {
        throw new Error(`OPFS boot asset SHA-384 mismatch for ${assetPath}`);
      }
      return opfsBytes;
    }
    if (cacheStore && typeof cacheStore.match === 'function') {
      const cacheName = `${CACHE_PREFIX}${boot.releaseId}`;
      const pinnedUrl = `/boot/releases/${boot.releaseId}/assets${encodeAssetPath(assetPath)}`;
      const hit = await cacheStore.match(cacheName, pinnedUrl);
      const bytes = await readCacheHitBytes(hit);
      if (bytes) {
        if (bytes.byteLength !== entry.node.size || await sha384Hex(bytes, cryptoApi) !== expectedSha) {
          throw new Error(`Cached boot asset SHA-384 mismatch for ${assetPath}`);
        }
        return bytes;
      }
    }
    throw new Error(`Local boot asset unavailable offline: ${assetPath}`);
  }

  /**
   * Explicitly resets a pre-PQC legacy offline profile (v1/v2) on user recovery action.
   */
  async function resetLegacyProfile() {
    await releaseBootLock();
    if (typeof stateStore.resetStrict === 'function') {
      await stateStore.resetStrict();
    } else {
      await stateStore.updateStrict(() => emptyOfflineState());
    }
    await opfs.removeDir('os-releases').catch(() => {});
    if (cachesApi?.keys && cachesApi?.delete) {
      try {
        const names = await cachesApi.keys();
        await Promise.all(
          names
            .filter(n => n.startsWith('os-release-v2:') || n.startsWith('os-release-v1:') || n.startsWith(CACHE_PREFIX))
            .map(n => cachesApi.delete(n).catch(() => {})),
        );
      } catch { /* ignore */ }
    }
    return stateStore.read();
  }

  return {
    install,
    applyTrustRotation,
    verifyInstalledOffline,
    beginOfflineBoot,
    resolveInstalledForBoot,
    readVerifiedBootAsset,
    abortOfflineBoot,
    markBootHealthy,
    rollback,
    getState,
    resetLegacyProfile,
  };
}

export async function registerOfflineServiceWorker(swUrl = '/offline-sw.js') {
  if (!globalThis.navigator?.serviceWorker) {
    throw new Error('Service Worker API is unavailable.');
  }
  const reg = await globalThis.navigator.serviceWorker.register(swUrl, { scope: '/' });
  await globalThis.navigator.serviceWorker.ready;
  if (!globalThis.navigator.serviceWorker.controller) {
    await new Promise(resolve => {
      const done = () => {
        globalThis.navigator.serviceWorker.removeEventListener('controllerchange', done);
        resolve();
      };
      globalThis.navigator.serviceWorker.addEventListener('controllerchange', done);
      setTimeout(done, 3000);
    });
  }
  return reg;
}

// --- Service Worker bounded OPFS blob server & request router (exported for unit tests too) ---

async function readOpfsBlobSlice(opfs, relPath, start, endExclusive) {
  if (typeof opfs.readRange === 'function') {
    return opfs.readRange(relPath, start, endExclusive);
  }
  if (typeof opfs.getFile === 'function') {
    const file = await opfs.getFile(relPath);
    if (!file) return null;
    return new Uint8Array(await file.slice(start, endExclusive).arrayBuffer());
  }
  const full = await opfs.readFile(relPath);
  if (!full) return null;
  return full.subarray(start, endExclusive);
}

async function getOpfsBlobSize(opfs, relPath) {
  if (typeof opfs.fileSize === 'function') return opfs.fileSize(relPath);
  if (typeof opfs.getFile === 'function') {
    const f = await opfs.getFile(relPath);
    return f ? f.size : null;
  }
  const full = await opfs.readFile(relPath);
  return full ? full.byteLength : null;
}

function hasTrustRoot(root) {
  return Boolean(
    root
    && typeof root === 'object'
    && typeof root.rawTrustB64 === 'string'
    && root.rawTrustB64.length > 0
    && root.trust
    && typeof root.trust === 'object'
    && root.trust.format === 'os.trust'
    && root.trust.version === TRUST_VERSION,
  );
}

const TOP_LEVEL_ENTRY_PAGES = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/login': 'login.html',
  '/login.html': 'login.html',
  '/shell': 'shell.html',
  '/shell.html': 'shell.html',
  '/console': 'console.html',
  '/console.html': 'console.html',
};

function recoveryHtmlResponse(reason) {
  const safeReason = String(reason ?? 'Release verification failed.')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
  const headers = isolatedHeaders('text/html; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  return new Response(
    `<!doctype html><title>OS recovery</title><h1>The selected release cannot boot</h1><p>${safeReason}</p><a href="/?recovery=1">Open recovery</a>`,
    { status: 503, headers },
  );
}

async function authenticatedGenerationIndex(state, opfs, pqc, cryptoApi) {
  const { trust } = await reconcileTrustRoot(state.trustRoot, null, { allowBootstrap: false, pqc, cryptoApi });
  const generations = new Map();
  const allBlobLayouts = new Map();
  const allImages = new Map();
  const encoder = new TextEncoder();

  // Process active generation first so default blob layout ordering prefers active.
  const entries = Object.entries(state.generations ?? {});
  entries.sort(([a], [b]) => (a === state.active ? -1 : b === state.active ? 1 : a.localeCompare(b)));

  for (const [id, gen] of entries) {
    if (!HEX96.test(id) || isGenerationRevoked(gen, state.trustRoot) || isGenerationBelowSignedFloor(gen, state.trustRoot)) {
      continue;
    }
    let manifests;
    try {
      manifests = await verifyInstalledManifests(opfs, id, trust, pqc, cryptoApi);
    } catch {
      // A damaged, retired, or untrusted generation cannot vouch for any boot asset or blob.
      continue;
    }

    const bootAssets = new Map();
    for (const [assetPath, entry] of manifests.bootMap.entries()) {
      if (entry.node?.type !== 'file') continue;
      bootAssets.set(assetPath, {
        sha384: entry.node.sha384,
        size: entry.node.size,
        mime: mimeTypeFor(assetPath),
        etag: `"${entry.node.sha384}"`,
      });
    }

    const blobLayouts = new Map();
    for (const image of manifests.parsedImages) {
      for (const { node } of image.entries) {
        if (node.type !== 'file') continue;
        const { sha384, size, chunk_size, chunks } = node;
        const layout = { size, chunk_size, chunks };
        const genList = blobLayouts.get(sha384) ?? [];
        if (!genList.some(meta => sameChunkMetadata(meta, node))) {
          genList.push(layout);
          blobLayouts.set(sha384, genList);
        }
        const globalList = allBlobLayouts.get(sha384) ?? [];
        if (!globalList.some(meta => sameChunkMetadata(meta, node))) {
          globalList.push(layout);
          allBlobLayouts.set(sha384, globalList);
        }
      }
    }

    const imageHashes = [
      manifests.release.boot,
      manifests.release.initramfs,
      manifests.release.root_template,
      manifests.release.base,
      ...manifests.release.sysext,
      ...manifests.release.confext,
    ];
    for (let i = 0; i < imageHashes.length; i++) {
      const hash = imageHashes[i];
      if (!allImages.has(hash)) {
        allImages.set(hash, {
          jsonBytes: encoder.encode(manifests.imagesRaw[i]),
          sigBytes: encoder.encode(manifests.sigsRaw[i]),
          ownerReleaseId: id,
        });
      }
    }

    generations.set(id, {
      release: manifests.release,
      manifestBytes: encoder.encode(manifests.manifestText),
      sigBytes: encoder.encode(manifests.signatureText),
      kernelBytes: encoder.encode(manifests.kernelText),
      kernelSigBytes: encoder.encode(manifests.kernelSigText),
      initramfsDescBytes: encoder.encode(manifests.initramfsDescText),
      initramfsSigBytes: encoder.encode(manifests.initramfsSigText),
      bootAssets,
      blobLayouts,
    });
  }

  return { generations, allBlobLayouts, allImages };
}

function requestReleaseContext(request) {
  const headerId = request.headers?.get?.('X-OS-Release');
  if (typeof headerId === 'string' && HEX96.test(headerId)) return headerId;
  const referrer = request.referrer ?? request.headers?.get?.('Referer') ?? '';
  if (typeof referrer === 'string') {
    const match = /\/boot\/releases\/([a-f0-9]{96})(?:\/|$)/.exec(referrer);
    if (match) return match[1];
  }
  return null;
}

export function createOfflineSwHandler({
  stateStore,
  opfs,
  cachesApi,
  fetchFn = (...args) => globalThis.fetch(...args),
  locksApi = globalThis.navigator?.locks,
  cryptoApi = globalThis.crypto,
  origin = globalThis.location?.origin ?? 'http://localhost',
} = {}) {
  let indexKey;
  let genIndex;
  const getPqc = (state = null) => ensurePqcVerify({
    opfs,
    cachesApi,
    fetchFn,
    state,
    cryptoApi,
  });

  function verifiedIndex(state) {
    const genMeta = Object.entries(state.generations ?? {})
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([id, g]) => [
        id,
        g?.signer ?? null,
        g?.slhSigner ?? null,
        g?.kernelSigner ?? null,
        g?.kernelSlhSigner ?? null,
        g?.initramfsSigner ?? null,
        g?.initramfsSlhSigner ?? null,
        g?.releaseSeq ?? null,
        Array.isArray(g?.imageSigners) ? g.imageSigners : null,
        Array.isArray(g?.imageSlhSigners) ? g.imageSlhSigners : null,
      ]);
    const key = JSON.stringify([state.revision ?? 0, state.active, state.previous, genMeta,
      state.trustRoot.rawTrustB64, state.trustRoot.trust]);
    if (key !== indexKey) {
      indexKey = key;
      const pending = (async () => {
        const pqc = await getPqc(state);
        return authenticatedGenerationIndex(state, opfs, pqc, cryptoApi);
      })().catch(err => {
        if (genIndex === pending) {
          indexKey = undefined;
          genIndex = undefined;
        }
        throw err;
      });
      genIndex = pending;
    }
    return genIndex;
  }

  async function serveOpfsBlob(request, sha, state) {
    const reqRelId = requestReleaseContext(request);
    if (reqRelId && state.generations?.[reqRelId]) {
      const reqGen = state.generations[reqRelId];
      if (isGenerationRevoked(reqGen, state.trustRoot) || isGenerationBelowSignedFloor(reqGen, state.trustRoot)) {
        return new Response('Release generation is revoked or retired.', { status: 409 });
      }
    }

    const blobPath = `os-releases/blobs/${sha}`;
    const totalSize = await getOpfsBlobSize(opfs, blobPath);
    if (totalSize === null || totalSize === undefined) return null;

    // Resolve chunk layout strictly from cryptographically verified generation manifests
    // (never from an unkeyed mutable global sidecar that an interrupted install could overwrite).
    let chunkMeta;
    try {
      const idx = await verifiedIndex(state);
      const preferredGen = (reqRelId && idx.generations.get(reqRelId))
        || (state.active && idx.generations.get(state.active))
        || null;
      chunkMeta = preferredGen?.blobLayouts.get(sha)?.[0]
        ?? idx.allBlobLayouts.get(sha)?.[0];
    } catch {
      return new Response('corrupted local blob', { status: 409 });
    }
    if (!chunkMeta) {
      // No currently-trusted (non-revoked, >= min_release_seq) generation vouches for this
      // leftover OPFS blob: never serve unvouched local bytes, but allow online upgrades to
      // fetch the blob from the origin (fails closed when offline).
      return null;
    }
    if (chunkMeta.size !== totalSize) return new Response('corrupted local blob', { status: 409 });

    const etag = `"${sha}"`;
    const headers = isolatedHeaders('application/octet-stream', etag);
    headers.set('Accept-Ranges', 'bytes');
    if (request.headers.get('If-None-Match') === etag) {
      return new Response(null, { status: 304, headers });
    }

    const range = request.headers.get('Range');
    const ifRange = request.headers.get('If-Range');
    const useRange = Boolean(range && (!ifRange || ifRange === etag));

    if (useRange) {
      const match = /^bytes=(\d+)-(\d*)$/.exec(range.trim());
      if (!match) return new Response(null, { status: 416 });
      const start = Number(match[1]);
      const end = match[2] === '' ? totalSize - 1 : Math.min(Number(match[2]), totalSize - 1);
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= totalSize) {
        return new Response(null, { status: 416 });
      }
      const sliceLen = end - start + 1;
      headers.set('Content-Range', `bytes ${start}-${end}/${totalSize}`);
      headers.set('Content-Length', String(sliceLen));
      if (request.method === 'HEAD') {
        return new Response(null, { status: 206, headers });
      }

      const cs = chunkMeta.chunk_size;
      const firstChunk = Math.floor(start / cs);
      const lastChunk = Math.floor(end / cs);
      const out = new Uint8Array(sliceLen);
      let dst = 0;
      for (let idx = firstChunk; idx <= lastChunk; idx++) {
        const cStart = idx * cs;
        const cEndExclusive = Math.min(totalSize, cStart + cs);
        const chunkBytes = await readOpfsBlobSlice(opfs, blobPath, cStart, cEndExclusive);
        if (!chunkBytes || chunkBytes.byteLength !== cEndExclusive - cStart) {
          return new Response('corrupted local blob', { status: 409 });
        }
        if (await sha384Hex(chunkBytes, cryptoApi) !== chunkMeta.chunks[idx]) {
          return new Response('corrupted local blob', { status: 409 });
        }
        const copyStart = Math.max(0, start - cStart);
        const copyEnd = Math.min(chunkBytes.byteLength, end + 1 - cStart);
        out.set(chunkBytes.subarray(copyStart, copyEnd), dst);
        dst += copyEnd - copyStart;
      }
      return new Response(out, { status: 206, headers });
    }

    headers.set('Content-Length', String(totalSize));
    if (request.method === 'HEAD') {
      return new Response(null, { status: 200, headers });
    }
    if (totalSize === 0) {
      if (sha !== EMPTY_SHA384) return new Response('corrupted local blob', { status: 409 });
      return new Response(new Uint8Array(0), { status: 200, headers });
    }
    if (totalSize <= CHUNK_SIZE_MAX) {
      const bytes = await readOpfsBlobSlice(opfs, blobPath, 0, totalSize);
      if (!bytes || bytes.byteLength !== totalSize || await sha384Hex(bytes, cryptoApi) !== sha) {
        return new Response('corrupted local blob', { status: 409 });
      }
      return new Response(bytes, { status: 200, headers });
    }
    // Stream large 200 responses chunk-by-chunk (bounded <= 1 MiB RAM) using WASM IncrementalSha384.
    const pqc = await getPqc(state);
    const step = chunkMeta.chunk_size;
    let offset = 0;
    let chunkIdx = 0;
    let wholeHash = new pqc.IncrementalSha384();
    const releaseHash = () => {
      if (wholeHash) {
        const h = wholeHash;
        wholeHash = null;
        h.free();
      }
    };
    const stream = new ReadableStream({
      async pull(controller) {
        try {
          if (offset >= totalSize) {
            const h = wholeHash;
            wholeHash = null;
            if (!h || h.finalize_hex() !== sha) {
              controller.error(new Error('corrupted local blob'));
              return;
            }
            controller.close();
            return;
          }
          const end = Math.min(totalSize, offset + step);
          const piece = await readOpfsBlobSlice(opfs, blobPath, offset, end);
          if (!piece || piece.byteLength !== end - offset) {
            releaseHash();
            controller.error(new Error('corrupted local blob'));
            return;
          }
          if (await sha384Hex(piece, cryptoApi) !== chunkMeta.chunks[chunkIdx]) {
            releaseHash();
            controller.error(new Error('corrupted local blob chunk'));
            return;
          }
          wholeHash.update(piece);
          offset = end;
          chunkIdx++;
          controller.enqueue(piece);
        } catch (err) {
          releaseHash();
          controller.error(err);
        }
      },
      cancel() {
        releaseHash();
      },
    });
    return new Response(stream, { status: 200, headers });
  }

  async function serveAuthenticatedPinnedRelease(request, url, targetId, state) {
    const isNav = request.mode === 'navigate';
    const failClosed = reason => (isNav
      ? recoveryHtmlResponse(reason)
      : new Response(reason, { status: 409, headers: isolatedHeaders('text/plain; charset=utf-8') }));

    const targetGen = state.generations?.[targetId];
    if (!targetGen) return null;
    if (isGenerationRevoked(targetGen, state.trustRoot)) {
      return failClosed('Release publisher key is revoked or missing.');
    }
    if (isGenerationBelowSignedFloor(targetGen, state.trustRoot)) {
      return failClosed('Release is retired below the signed min_release_seq floor.');
    }

    let verifiedGen;
    try {
      verifiedGen = (await verifiedIndex(state)).generations.get(targetId);
    } catch {
      return failClosed('Local release verification failed.');
    }
    if (!verifiedGen) {
      return failClosed('Installed release failed cryptographic verification.');
    }

    const prefix = `/boot/releases/${targetId}`;
    const rest = url.pathname.slice(prefix.length);
    const cache = cachesApi ? await cachesApi.open(`${CACHE_PREFIX}${targetId}`) : null;

    if (rest === '/manifest.json') {
      let bytes = null;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || await sha384Hex(bytes, cryptoApi) !== targetId) {
            return failClosed('Cached release manifest digest mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.manifestBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8', `"${targetId}"`);
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest === '/signature.json') {
      let bytes = null;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || !bytesEqual(bytes, verifiedGen.sigBytes)) {
            return failClosed('Cached release signature mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.sigBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8');
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest === '/kernel.json') {
      let bytes = null;
      const expectedKernelSha = verifiedGen.release.kernel_descriptor_sha384;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || await sha384Hex(bytes, cryptoApi) !== expectedKernelSha) {
            return failClosed('Cached kernel descriptor digest mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.kernelBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8', `"${expectedKernelSha}"`);
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest === '/kernel.sig') {
      let bytes = null;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || !bytesEqual(bytes, verifiedGen.kernelSigBytes)) {
            return failClosed('Cached kernel signature mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.kernelSigBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8');
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest === '/initramfs.json') {
      let bytes = null;
      const expectedInitramfsSha = verifiedGen.release.initramfs_descriptor_sha384;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || await sha384Hex(bytes, cryptoApi) !== expectedInitramfsSha) {
            return failClosed('Cached initramfs descriptor digest mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.initramfsDescBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8', `"${expectedInitramfsSha}"`);
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest === '/initramfs.sig') {
      let bytes = null;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || !bytesEqual(bytes, verifiedGen.initramfsSigBytes)) {
            return failClosed('Cached initramfs signature mismatch.');
          }
        }
      }
      if (!bytes) bytes = verifiedGen.initramfsSigBytes;
      const headers = isolatedHeaders('application/json; charset=utf-8');
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    if (rest.startsWith('/assets/')) {
      const encodedSuffix = rest.slice('/assets'.length);
      const decodedPath = decodeAssetPath(encodedSuffix);
      if (!decodedPath) {
        return new Response('Invalid asset path.', { status: 400, headers: isolatedHeaders('text/plain; charset=utf-8') });
      }
      const expected = verifiedGen.bootAssets.get(decodedPath);
      if (!expected) {
        return new Response('Asset not found in signed Boot image.', { status: 404, headers: isolatedHeaders('text/plain; charset=utf-8') });
      }

      let bytes = null;
      if (cache) {
        const hit = await cache.match(url.pathname);
        if (hit) {
          bytes = await readCacheHitBytes(hit);
          if (!bytes || bytes.byteLength !== expected.size || await sha384Hex(bytes, cryptoApi) !== expected.sha384) {
            return failClosed(`Cached boot asset digest mismatch: ${decodedPath}`);
          }
        }
      }
      if (!bytes) {
        const opfsBytes = await opfs.readFile(`os-releases/blobs/${expected.sha384}`);
        if (!opfsBytes || opfsBytes.byteLength !== expected.size || await sha384Hex(opfsBytes, cryptoApi) !== expected.sha384) {
          return failClosed(`Local boot asset unavailable or corrupted: ${decodedPath}`);
        }
        bytes = opfsBytes;
      }

      const headers = isolatedHeaders(expected.mime, expected.etag);
      if (request.headers?.get?.('If-None-Match') === expected.etag) {
        return new Response(null, { status: 304, headers });
      }
      return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
    }

    return new Response('Not found in release.', { status: 404, headers: isolatedHeaders('text/plain; charset=utf-8') });
  }

  async function serveAuthenticatedImageManifest(request, url, state) {
    const match = /^\/boot\/images\/([a-f0-9]{96})\.(json|sig)$/.exec(url.pathname);
    if (!match) return null;
    const [, imgHash, ext] = match;
    let imgRec;
    try {
      imgRec = (await verifiedIndex(state)).allImages.get(imgHash);
    } catch {
      return new Response('Image verification failed.', { status: 409 });
    }
    if (!imgRec) return null;

    const cache = cachesApi ? await cachesApi.open(`${CACHE_PREFIX}${imgRec.ownerReleaseId}`) : null;
    let bytes = null;
    if (cache) {
      const hit = await cache.match(url.pathname);
      if (hit) {
        bytes = await readCacheHitBytes(hit);
        const valid = ext === 'json'
          ? (bytes && await sha384Hex(bytes, cryptoApi) === imgHash)
          : (bytes && bytesEqual(bytes, imgRec.sigBytes));
        if (!valid) {
          return new Response('Cached image manifest mismatch.', { status: 409 });
        }
      }
    }
    if (!bytes) bytes = ext === 'json' ? imgRec.jsonBytes : imgRec.sigBytes;
    const headers = isolatedHeaders('application/json; charset=utf-8', ext === 'json' ? `"${imgHash}"` : undefined);
    return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
  }

  async function serveOfflinePqcVerifyAsset(request, pathname) {
    const pins = await resolveRuntimePqcPins(cryptoApi);
    const isJs = pathname === '/pqc-verify.js';
    const expectedPin = isJs ? pins.jsSha384 : pins.wasmSha384;
    const mime = isJs ? 'application/javascript; charset=utf-8' : 'application/wasm';

    // B1: Unconditional compile-time SHA-384 pin — NEVER serve unpinned verifier bytes!
    if (!expectedPin || !HEX96.test(expectedPin)) {
      return new Response('Missing compile-time SHA-384 pin for pqc-verify asset.', {
        status: 503,
        headers: isolatedHeaders('text/plain; charset=utf-8'),
      });
    }

    // Verify exact compile-time SHA-384 pin on EVERY path (network, OPFS, cache) BEFORE serving!
    try {
      const netRes = await fetchFn(request);
      if (netRes.ok) {
        const bytes = await readResponseBytesCapped(netRes, PQC_VERIFY_ASSET_MAX, null, pathname);
        if (await sha384Hex(bytes, cryptoApi) === expectedPin) {
          return new Response(request.method === 'HEAD' ? null : bytes, {
            status: 200,
            headers: isolatedHeaders(mime, `"${expectedPin}"`),
          });
        }
      }
    } catch { /* fall through to verified offline copy */ }

    if (opfs?.readFile) {
      const bytes = await opfs.readFile(`os-releases/blobs/${expectedPin}`).catch(() => null);
      if (bytes && await sha384Hex(bytes, cryptoApi) === expectedPin) {
        return new Response(request.method === 'HEAD' ? null : bytes, {
          status: 200,
          headers: isolatedHeaders(mime, `"${expectedPin}"`),
        });
      }
    }
    if (cachesApi?.open) {
      const cache = await cachesApi.open(PQC_VERIFY_CACHE_NAME).catch(() => null);
      if (cache) {
        for (const key of [`${pathname}?sha384=${expectedPin}`, pathname]) {
          const hit = await cache.match(key).catch(() => null);
          const bytes = await readCacheHitBytes(hit);
          if (bytes && await sha384Hex(bytes, cryptoApi) === expectedPin) {
            return new Response(request.method === 'HEAD' ? null : bytes, {
              status: 200,
              headers: isolatedHeaders(mime, `"${expectedPin}"`),
            });
          }
        }
      }
    }
    return new Response('pqc-verify asset unavailable offline.', {
      status: 503,
      headers: isolatedHeaders('text/plain; charset=utf-8'),
    });
  }

  async function handleBootEntries(request) {
    // ALWAYS network-first for `/boot/entries`; apply ONLY dual-signed `os.trust.rotation.v3` updates
    // via strict IDB CAS and strictly REJECT unsigned trust mutations (Opus H9 / Codex B6) without altering IDB!
    let netRes;
    let rawBytes;
    try {
      const controller = new AbortController();
      netRes = await fetchFn(request.url, { cache: 'no-store', signal: controller.signal });
      if (netRes.status === 503 || !netRes.ok) {
        return netRes;
      }
      rawBytes = await readResponseBytesCapped(netRes, MANIFEST_MAX, controller, '/boot/entries');
    } catch {
      // Offline fallback: synthesize `/boot/entries` strictly from anchored Trust v3 head.
      const state = await stateStore.read().catch(() => null);
      if (state && hasTrustRoot(state.trustRoot)) {
        const activeGen = state.active ? state.generations?.[state.active] : null;
        const activeAllowed = Boolean(
          activeGen
          && !isGenerationRevoked(activeGen, state.trustRoot)
          && !isGenerationBelowSignedFloor(activeGen, state.trustRoot),
        );
        const offlineEntries = {
          format: 'os.boot',
          version: RELEASE_VERSION,
          default: activeAllowed ? state.active : null,
          protocol: PROTOCOL_VERSION,
          schema: SCHEMA_VERSION,
          trust: state.trustRoot.trust,
          trust_b64: state.trustRoot.rawTrustB64,
        };
        const headers = isolatedHeaders('application/json; charset=utf-8');
        headers.set('Cache-Control', 'no-store');
        return new Response(JSON.stringify(offlineEntries), { status: 200, headers });
      }
      return new Response('Offline and no trusted boot entries installed.', { status: 503 });
    }

    let entries;
    try {
      entries = parseStrictJsonBytes(rawBytes, '/boot/entries');
    } catch (err) {
      const headers = isolatedHeaders('text/plain; charset=utf-8');
      headers.set('Cache-Control', 'no-store');
      return new Response(err?.message ?? 'Invalid /boot/entries JSON.', { status: 503, headers });
    }
    if (
      entries?.format === 'os.boot'
      && isStrictU32Field(entries, 'version') && entries.version === RELEASE_VERSION
      && entries.trust
    ) {
      if (
        !isStrictU32Field(entries, 'protocol') || entries.protocol !== PROTOCOL_VERSION
        || !isStrictU32Field(entries, 'schema') || entries.schema !== SCHEMA_VERSION
      ) {
        const headers = isolatedHeaders('text/plain; charset=utf-8');
        headers.set('Cache-Control', 'no-store');
        return new Response('Incompatible /boot/entries protocol or schema.', { status: 503, headers });
      }
      let curState;
      try {
        curState = await stateStore.read();
      } catch (err) {
        return new Response(err?.message ?? 'Offline release state invalid.', {
          status: 503,
          headers: isolatedHeaders('text/plain; charset=utf-8'),
        });
      }
      if (curState?.trustRoot) {
        try {
          if (entries.min_release_seq !== undefined && !isStrictU64Field(entries, 'min_release_seq')) {
            throw new Error('Invalid min_release_seq in boot entries.');
          }
          const incomingRawTrustBytes = typeof entries.trust_b64 === 'string'
            ? decodeBase64UrlStrict(entries.trust_b64)
            : null;
          const rotations = Array.isArray(entries.trust_rotations) && entries.trust_rotations.length > 0
            ? entries.trust_rotations
            : entries.trust_rotation
              ? [entries.trust_rotation]
              : null;

          let committedTrustRoot = null;
          let stateForAttempt = curState;
          for (let attempt = 0; attempt < MAX_TRUST_CAS_RETRIES; attempt++) {
            if (!stateForAttempt?.trustRoot) {
              throw new Error('Anchored trust root disappeared concurrently.');
            }
            const pqc = await getPqc(stateForAttempt);
            const expectedSnapshot = trustSnapshot(stateForAttempt.trustRoot);
            const reconciled = await reconcileTrustRoot(stateForAttempt.trustRoot, entries.trust, {
              incomingRawTrustBytes,
              rotations,
              incomingMinReleaseSeq: entries.min_release_seq,
              allowBootstrap: false,
              pqc,
              cryptoApi,
            });
            if (!reconciled.rotated) {
              committedTrustRoot = reconciled.trustRoot;
              break;
            }
            let casCommitted = false;
            const nextState = await stateStore.updateStrict(cur => {
              if (!matchesTrustSnapshot(cur.trustRoot, expectedSnapshot)) {
                casCommitted = false;
                return cur;
              }
              const updated = cloneTrustRoot(cur.trustRoot);
              updated.rawTrustB64 = reconciled.trustRoot.rawTrustB64;
              updated.trust = structuredClone(reconciled.trustRoot.trust);
              updated.minReleaseSeq = Math.max(updated.minReleaseSeq, reconciled.trustRoot.trust.min_release_seq);
              updated.requireExplicitSeq = updated.requireExplicitSeq || reconciled.trustRoot.trust.min_release_seq > 0;
              cur.trustRoot = updated;
              casCommitted = true;
              return advanceRevision(cur);
            });
            if (casCommitted) {
              committedTrustRoot = nextState.trustRoot;
              if (typeof BroadcastChannel === 'function') {
                try {
                  const ch = new BroadcastChannel('os-trust-sync');
                  ch.postMessage({
                    type: 'trust-updated',
                    epoch: committedTrustRoot?.trust?.epoch ?? null,
                    rawTrustB64: committedTrustRoot?.rawTrustB64 ?? null,
                  });
                  ch.close();
                } catch { /* best-effort cross-tab broadcast */ }
              }
              break;
            }
            // B3: CAS conflict — reload committed root and re-verify entries against it!
            stateForAttempt = nextState;
          }
          if (!committedTrustRoot) {
            throw new Error('Concurrent trust root update conflict; retry.');
          }
          const outEntries = {
            ...entries,
            trust: committedTrustRoot.trust,
            trust_b64: committedTrustRoot.rawTrustB64,
          };
          const headers = new Headers(netRes.headers);
          headers.set('Content-Type', 'application/json; charset=utf-8');
          headers.set('Cache-Control', 'no-store');
          return new Response(JSON.stringify(outEntries), { status: 200, headers });
        } catch (err) {
          // Reject tampered/unsigned trust mutations cleanly without altering stored trustRoot!
          const headers = isolatedHeaders('text/plain; charset=utf-8');
          headers.set('Cache-Control', 'no-store');
          return new Response(err?.message ?? 'Trust reconciliation failed.', { status: 503, headers });
        }
      }
    }
    const headers = new Headers(netRes.headers);
    headers.set('Cache-Control', 'no-store');
    return new Response(rawBytes, { status: 200, headers });
  }

  return async function handleFetch(request) {
    if (request.method !== 'GET' && request.method !== 'HEAD') return null;
    const url = new URL(request.url, origin);
    if (url.origin !== origin) return null;
    // Explicit recovery bypasses the installed release so a revoked or broken active
    // generation can never obstruct its own recovery route, EXCEPT root verifier URLs
    // (`/pqc-verify.js`, `/pqc_verify_bg.wasm`) which must never bypass the IDB/pin guard!
    if (
      !url.pathname.startsWith('/boot/')
      && url.pathname !== '/pqc-verify.js'
      && url.pathname !== '/pqc_verify_bg.wasm'
      && url.searchParams.get('recovery') === '1'
    ) {
      try {
        return await fetchFn(request);
      } catch {
        if (request.mode === 'navigate') {
          return recoveryHtmlResponse('Connect to the origin authority to load the recovery image.');
        }
        throw new Error('Recovery route unavailable offline.');
      }
    }
    if (url.pathname.startsWith('/api/')) return null;

    if (url.pathname === '/boot/entries') {
      return handleBootEntries(request);
    }

    let state;
    try {
      state = await stateStore.read();
    } catch (err) {
      const isProtectedRoute = url.pathname.startsWith('/boot/')
        || url.pathname === '/pqc-verify.js'
        || url.pathname === '/pqc_verify_bg.wasm'
        || (request.mode === 'navigate' && Object.hasOwn(TOP_LEVEL_ENTRY_PAGES, url.pathname));
      if (err?.errno === 'EPROTONOSUPPORT' || isProtectedRoute) {
        const msg = err?.message ?? 'Failed to read offline release trust state.';
        return request.mode === 'navigate'
          ? recoveryHtmlResponse(msg)
          : new Response(msg, { status: 409, headers: isolatedHeaders('text/plain; charset=utf-8') });
      }
      return fetchFn(request);
    }

    if (url.pathname === '/pqc-verify.js' || url.pathname === '/pqc_verify_bg.wasm') {
      return serveOfflinePqcVerifyAsset(request, url.pathname);
    }

    if (!state?.active && !Object.keys(state?.generations ?? {}).length) return fetchFn(request);
    if (!hasTrustRoot(state.trustRoot)) {
      if (request.mode === 'navigate') return recoveryHtmlResponse('No trusted release publisher is installed.');
      const message = url.pathname.startsWith('/boot/blobs/') ? 'corrupted local blob' : 'No trusted release publisher is installed.';
      return new Response(message, { status: 409 });
    }

    // Auto-rollback on navigation ONLY if prior attempt crashed AND Web Locks affirmatively
    // confirms no tab holds `os-boot-attempt:<active>` AND the rollback target is neither revoked nor below signed floor.
    if (
      request.mode === 'navigate'
      && !state.activeBootVerified
      && state.bootAttempts >= 1
      && state.previous
      && state.generations?.[state.previous]
      && !isGenerationRevoked(state.generations[state.previous], state.trustRoot)
      && !isGenerationBelowSignedFloor(state.generations[state.previous], state.trustRoot)
    ) {
      const lockState = await probeBootAttemptLock(state.active, locksApi);
      if (lockState === 'unlocked') {
        state = await stateStore.updateStrict(cur => {
          if (
            (cur.revision ?? 0) === (state.revision ?? 0) && cur.active === state.active && cur.previous === state.previous
            && !cur.activeBootVerified
            && cur.bootAttempts >= 1
            && cur.previous
            && cur.generations?.[cur.previous]
            && !isGenerationRevoked(cur.generations[cur.previous], cur.trustRoot)
            && !isGenerationBelowSignedFloor(cur.generations[cur.previous], cur.trustRoot)
          ) {
            const prevId = cur.previous;
            cur.rolledBackFrom = cur.active;
            cur.active = prevId;
            cur.previous = null;
            cur.activeBootVerified = Boolean(cur.generations[prevId]?.healthy);
            cur.bootAttempts = 0;
            return advanceRevision(cur);
          }
          return cur;
        });
      }
    }

    // Direct content-addressed blob lookup from OPFS (bounded Range slicing).
    if (url.pathname.startsWith('/boot/blobs/')) {
      const sha = url.pathname.slice('/boot/blobs/'.length);
      if (HEX96.test(sha)) {
        const local = await serveOpfsBlob(request, sha, state);
        if (local) return local;
      }
      return fetchFn(request);
    }

    // Authenticated image manifests (`/boot/images/<hash>.{json,sig}`).
    if (url.pathname.startsWith('/boot/images/')) {
      const imgRes = await serveAuthenticatedImageManifest(request, url, state);
      if (imgRes) return imgRes;
      return fetchFn(request);
    }

    // Authenticated pinned release resources (`/boot/releases/<id>/...`).
    const releaseMatch = /^\/boot\/releases\/([a-f0-9]{96})(?:\/|$)/.exec(url.pathname);
    if (releaseMatch) {
      const pinnedRes = await serveAuthenticatedPinnedRelease(request, url, releaseMatch[1], state);
      if (pinnedRes) return pinnedRes;
      return fetchFn(request);
    }

    // Top-level entry navigations select the active generation ONCE and 307-redirect to its
    // immutable `/boot/releases/<id>/assets/<page>` URL (matching the production Worker so
    // `releaseId`, `verifyRelease()`, and every module/worker URL stay pinned to one release).
    if (request.mode === 'navigate' && Object.hasOwn(TOP_LEVEL_ENTRY_PAGES, url.pathname)) {
      if (!state.active) return fetchFn(request);
      const activeGen = state.generations?.[state.active];
      if (isGenerationRevoked(activeGen, state.trustRoot)) {
        return recoveryHtmlResponse('Its publisher key was revoked or signer metadata is missing.');
      }
      if (isGenerationBelowSignedFloor(activeGen, state.trustRoot)) {
        return recoveryHtmlResponse('The installed release is retired below the signed min_release_seq floor.');
      }
      let verifiedActive;
      try {
        verifiedActive = (await verifiedIndex(state)).generations.get(state.active);
      } catch {
        return recoveryHtmlResponse('Local release verification failed.');
      }
      const page = TOP_LEVEL_ENTRY_PAGES[url.pathname];
      if (!verifiedActive || !verifiedActive.bootAssets.has('/' + page)) {
        return recoveryHtmlResponse('Installed release failed Boot manifest verification.');
      }
      const target = new URL(url.href);
      target.pathname = `/boot/releases/${state.active}/assets/${page}`;
      const headers = new Headers({
        Location: target.href,
        'Cache-Control': 'no-store',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cross-Origin-Embedder-Policy': 'require-corp',
        'Cross-Origin-Resource-Policy': 'same-origin',
      });
      return new Response(null, { status: 307, headers });
    }

    // Never serve unpinned paths out of an installed release cache; fall through to the origin
    // so recovery subresources (`/?recovery=1` -> `/app.js`) and non-release URLs stay isolated.
    return fetchFn(request);
  };
}

// --- Service Worker runtime (when bundled as `/offline-sw.js`) ---

if (typeof ServiceWorkerGlobalScope !== 'undefined' && self instanceof ServiceWorkerGlobalScope) {
  const swStateStore = createBrowserStateStore(self.indexedDB);
  const swOpfs = createBrowserOpfsStore();
  const handleSwFetch = createOfflineSwHandler({
    stateStore: swStateStore,
    opfs: swOpfs,
    cachesApi: self.caches,
    fetchFn: (...args) => self.fetch(...args),
    locksApi: self.navigator?.locks,
    cryptoApi: self.crypto,
    origin: self.location.origin,
  });

  self.addEventListener('install', event => {
    event.waitUntil((async () => {
      try {
        const cache = await self.caches.open(PQC_VERIFY_CACHE_NAME);
        for (const [path, versioned, mime, expectedPin] of [
          ['/pqc-verify.js', '/pqc-verify.js' + PQC_VERIFY_JS_V, 'application/javascript; charset=utf-8', PINNED_PQC_VERIFY_JS_SHA384],
          ['/pqc_verify_bg.wasm', '/pqc_verify_bg.wasm' + PQC_VERIFY_WASM_V, 'application/wasm', PINNED_PQC_VERIFY_WASM_SHA384],
        ]) {
          if (!expectedPin) continue;
          const res = await self.fetch(versioned, { cache: 'no-store' });
          if (res.ok) {
            const bytes = await readResponseBytesCapped(res, PQC_VERIFY_ASSET_MAX, null, path);
            if (await sha384Hex(bytes, self.crypto) === expectedPin) {
              await cache.put(`${path}?sha384=${expectedPin}`, new Response(bytes, { status: 200, headers: isolatedHeaders(mime, `"${expectedPin}"`) }));
              await cache.put(path, new Response(bytes, { status: 200, headers: isolatedHeaders(mime, `"${expectedPin}"`) }));
            }
          }
        }
      } catch { /* best-effort; release installs also populate verified OPFS + cache */ }
      await self.skipWaiting();
    })());
  });

  self.addEventListener('activate', event => {
    event.waitUntil(self.clients.claim());
  });

  self.addEventListener('fetch', event => {
    const { request } = event;
    if (request.method !== 'GET' && request.method !== 'HEAD') return;
    const url = new URL(request.url);
    if (url.origin !== self.location.origin) return;
    if (url.pathname.startsWith('/api/')) return;
    event.respondWith(handleSwFetch(request));
  });
}
