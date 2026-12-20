// Pure shared release/trust/signature validation & strict canonical codecs shared by
// `web/release.js` (page boot verifier) and `web/kernel/offline-installer.js` (installer & SW).
//
// Security boundary:
// - Holds ZERO WASM loaders, ZERO compile-time SHA-384 pins, ZERO globalThis overrides,
//   ZERO network/fetch/Cache/IDB side effects. Every verifier function accepts an explicit
//   `pqc` instance loaded and SHA-384-verified independently by the caller.

export const HEX96 = /^[a-f0-9]{96}$/;
export const HEX64 = /^[a-f0-9]{64}$/;
export const DIGITS_RE = /^\d+$/;

export const RELEASE_VERSION = 4;
export const IMAGE_VERSION = 4;
export const TRUST_VERSION = 4;
export const SIGNATURE_VERSION = 4;
export const DELEGATION_VERSION = 4;
export const ROTATION_VERSION = 3;
export const PROTOCOL_VERSION = 2;
export const SCHEMA_VERSION = 11;
export const HOST_ADAPTER_VERSION = 2;
export const MANIFEST_MAX = 4 * 1024 * 1024;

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

export const KERNEL_ABI_VERSION = 1;
export const MAX_KERNEL_WASM_BYTES = 25 * 1024 * 1024;
export const MAX_KERNEL_JS_GLUE_BYTES = 4 * 1024 * 1024;
export const WASM_MAGIC_HEADER = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
export const KERNEL_KIND_KERNEL = 'os.wasm.kernel';
export const KERNEL_KIND_INITRAMFS = 'os.wasm.initramfs';
export const KERNEL_KIND_UKI = 'os.wasm.uki';
export const EXPECTED_ROOT_KIND_ROOT_TEMPLATE = 'os.image.root_template.json.sha384';
export const EXPECTED_ROOT_KIND_COWFS_ROOT = 'os.cowfs.root.sha384';

export const MAX_TRUST_DELEGATIONS = 256;
export const MAX_REVOKED_DELEGATIONS = 4096;
export const MAX_KERNEL_CMDLINE_LEN = 4096;
export const OFFICIAL_PUBLISHER = 'root';
export const SCOPE_OFFICIAL_PUBLIC = 'official_public';
export const UTF8_ENCODER = new TextEncoder();

const PUBLISHER_ID_RE = /^[A-Za-z0-9:._-]+$/;
const DELEGATION_ID_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const CATALOG_DDI_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);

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

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_LUT = new Int8Array(128).fill(-1);
for (let i = 0; i < B64URL_ALPHABET.length; i++) B64URL_LUT[B64URL_ALPHABET.charCodeAt(i)] = i;

export function base64UrlExpectedLen(byteLen) {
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

export function toHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

export async function sha384Hex(bytes, cryptoApi = globalThis.crypto) {
  const subtle = cryptoApi?.subtle ?? globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SHA-384 unavailable.');
  return toHex(await subtle.digest('SHA-384', bytes));
}

export function bytesEqual(a, b) {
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

export function markNonIntJsonKey(obj, key) {
  let set = NON_INT_JSON_KEYS.get(obj);
  if (!set) {
    set = new Set();
    NON_INT_JSON_KEYS.set(obj, set);
  }
  set.add(key);
}

export function isStrictJsonIntField(obj, key) {
  if (!obj || typeof obj !== 'object') return false;
  const val = obj[key];
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || Object.is(val, -0)) return false;
  const bad = NON_INT_JSON_KEYS.get(obj);
  if (bad && bad.has(key)) return false;
  return true;
}

export function isStrictU32Field(obj, key) {
  return isStrictJsonIntField(obj, key) && obj[key] >= 0 && obj[key] <= 0xffffffff;
}

export function isStrictU64Field(obj, key) {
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

export function assertPlainObjectWithKeys(obj, requiredKeys, optionalKeys = [], label = 'object') {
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

export function validateVersionRange(range, currentVersion, label) {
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

export function validateProvenance(prov, label = 'provenance') {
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

export function legacyProfileError(reason, message) {
  return Object.assign(new Error(message), {
    errno: 'EPROTONOSUPPORT',
    legacyProfile: true,
    legacyReason: reason,
  });
}

export function isLegacyProfileError(err) {
  return Boolean(err && (err.legacyProfile === true || err.cause?.legacyProfile === true));
}

export function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node);
}

export function cloneOwnedBytes(bytes) {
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

export function validPublisherId(id) {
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

export function validDelegationId(id) {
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

export function validBootCmdline(cmdline) {
  return (
    typeof cmdline === 'string'
    && UTF8_ENCODER.encode(cmdline).byteLength <= MAX_KERNEL_CMDLINE_LEN
    && !cmdline.includes('\0')
    && !CONTROL_CHAR_RE.test(cmdline)
  );
}

export function resolveNowSec(options) {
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

export function u32BeBytes(n) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n >>> 0, false);
  return buf;
}

export function u64BeBytes(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

export function validateKeyMap(map, expectedAlg, expectedPkLen, label, pqc) {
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

export function validateDetachedHeaderV4(detached, requiredAlg, label = 'os.signature') {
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

export function normalizeDetached(detached) {
  return {
    format: detached.format,
    version: detached.version,
    alg: detached.alg,
    key: detached.key,
    signature: detached.signature,
  };
}

export function normalizeDualSignature(sigObj) {
  return {
    version: sigObj.version,
    domain: sigObj.domain,
    mldsa: normalizeDetached(sigObj.mldsa),
    slh: normalizeDetached(sigObj.slh),
  };
}

export function validateColdRootDelegationV4(del, pqc) {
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

export function keyMapsEqual(a, b) {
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

export function detachedEqual(a, b) {
  return Boolean(
    a && b
    && a.format === b.format
    && a.version === b.version
    && a.alg === b.alg
    && a.key === b.key
    && a.signature === b.signature,
  );
}

export function delegationsEqual(aList, bList) {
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

export function trustsEqual(a, b) {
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
    throw new Error(`Invalid release signature: Invalid ${requiredAlg} signature.`);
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

export function verifyDualWithRawKeys(domain, payload, sigObj, mldsaPk, slhPk, pqc) {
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

export function parseOfficialCatalogDdiV4Transcript(payload) {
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

export function verifyDualSignatureV4With(pqc, domain, rawPayloadBytes, sigObj, trust, options = {}) {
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

export function validateRotationDelegationFields(rotation, nextTrust) {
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

export async function verifyTrustRotationV3With(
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

export async function selectIdempotentRotationSuffix(headBytes, headTrust, rotations, cryptoApi = globalThis.crypto) {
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

export function trustSnapshot(trustRoot) {
  if (!trustRoot) return { absent: true, epoch: null, rawTrustB64: null };
  return {
    absent: false,
    epoch: trustRoot.trust?.epoch ?? null,
    rawTrustB64: trustRoot.rawTrustB64 ?? null,
  };
}

export function matchesTrustSnapshot(currentTrustRoot, expected) {
  if (expected.absent) return !currentTrustRoot;
  return Boolean(
    currentTrustRoot
    && currentTrustRoot.trust?.epoch === expected.epoch
    && currentTrustRoot.rawTrustB64 === expected.rawTrustB64,
  );
}

export function extractReleaseSeq(release) {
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

function validBootAbsPath(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path.length <= 1 || path.length > 4096) {
    return false;
  }
  if (path.includes('\0') || path.includes('\\') || CONTROL_CHAR_RE.test(path)) {
    return false;
  }
  const segs = path.slice(1).split('/');
  return segs.every(seg => seg.length > 0 && seg !== '.' && seg !== '..');
}

export const EMPTY_SHA384 = '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b';

export function isBundledKernelWasmPath(wasmPath) {
  if (typeof wasmPath !== 'string') return false;
  const trimmed = wasmPath.trim();
  return trimmed === '/pkg/client_kernel_bg.wasm' || trimmed === '/client_kernel_bg.wasm';
}

export function resolveKernelWasmLocation(wasmPath) {
  if (typeof wasmPath !== 'string') {
    throw new Error('Invalid kernel wasm_path: expected string.');
  }
  const trimmed = wasmPath.trim();
  if (!validBootAbsPath(trimmed)) {
    throw new Error(`Invalid kernel wasm_path '${trimmed}'.`);
  }
  if (trimmed === '/api' || trimmed.startsWith('/api/')) {
    throw new Error(`Disallowed kernel wasm_path '${trimmed}'.`);
  }
  if (isBundledKernelWasmPath(trimmed)) {
    return { kind: 'bundled', canonicalPath: trimmed };
  }
  if (trimmed.startsWith('/boot/releases/')) {
    const rest = trimmed.slice('/boot/releases/'.length);
    const marker = '/assets/';
    const idx = rest.indexOf(marker);
    if (idx <= 0) {
      throw new Error(`Malformed staged release wasm_path '${trimmed}'.`);
    }
    const relId = rest.slice(0, idx);
    const assetRest = rest.slice(idx + marker.length);
    if (!HEX96.test(relId)) {
      throw new Error(`Invalid staged release id in wasm_path '${trimmed}'.`);
    }
    const assetPath = `/${assetRest}`;
    if (
      !validBootAbsPath(assetPath)
      || assetPath === '/boot'
      || assetPath.startsWith('/boot/')
      || assetPath === '/api'
      || assetPath.startsWith('/api/')
    ) {
      throw new Error(`Invalid staged release asset in wasm_path '${trimmed}'.`);
    }
    return { kind: 'staged', releaseId: relId, assetPath, canonicalPath: trimmed };
  }
  const rel = trimmed.startsWith('/boot/') ? trimmed.slice('/boot/'.length) : trimmed.slice(1);
  const relParts = rel.split('/');
  if (
    relParts.length === 0
    || relParts.some(s => !s || s === '.' || s === '..' || s.length > 255)
  ) {
    throw new Error(`Invalid ESP kernel wasm_path '${trimmed}'.`);
  }
  return {
    kind: 'esp',
    relParts,
    canonicalPath: `/boot/${relParts.join('/')}`,
  };
}

export function validateWasmBinaryHeader(bytes) {
  const data = bytes instanceof Uint8Array
    ? bytes
    : ArrayBuffer.isView(bytes)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : null;
  if (!data || data.byteLength < WASM_MAGIC_HEADER.byteLength) {
    throw Object.assign(new Error('Kernel WASM payload is missing or truncated (< 8 bytes).'), { errno: 'ENOEXEC' });
  }
  if (data.byteLength > MAX_KERNEL_WASM_BYTES) {
    throw Object.assign(
      new Error(`Kernel WASM payload exceeds ${MAX_KERNEL_WASM_BYTES} byte limit.`),
      { errno: 'EFBIG' },
    );
  }
  for (let i = 0; i < WASM_MAGIC_HEADER.byteLength; i++) {
    if (data[i] !== WASM_MAGIC_HEADER[i]) {
      throw Object.assign(
        new Error('Kernel payload is not a valid WebAssembly v1 binary.'),
        { errno: 'ENOEXEC' },
      );
    }
  }
  return data;
}

export function rejectRawWasmDescriptor(bytes, label = 'kernel') {
  const data = bytes instanceof Uint8Array
    ? bytes
    : ArrayBuffer.isView(bytes)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : new Uint8Array(bytes ?? 0);
  if (
    data.byteLength >= 4
    && data[0] === 0x00
    && data[1] === 0x61
    && data[2] === 0x73
    && data[3] === 0x6d
  ) {
    throw Object.assign(
      new Error(`Unsigned raw WASM ${label} binaries are rejected; provide a dual-signed JSON descriptor.`),
      { errno: 'ENOEXEC' },
    );
  }
}

export function cmdlineParam(cmdline, key) {
  if (typeof cmdline !== 'string' || !cmdline || typeof key !== 'string' || !key) return null;
  const prefix = `${key}=`;
  let found = null;
  for (const tok of cmdline.trim().split(/\s+/)) {
    if (tok.startsWith(prefix)) found = tok.slice(prefix.length);
  }
  return found;
}

export function effectiveKernelReleaseSeq(desc) {
  if (!desc || typeof desc !== 'object') return null;
  if (typeof desc.release_seq === 'number' && Number.isSafeInteger(desc.release_seq) && desc.release_seq > 0) {
    return desc.release_seq;
  }
  if (typeof desc.default_cmdline === 'string' && desc.default_cmdline) {
    const raw = cmdlineParam(desc.default_cmdline, 'os.release_seq');
    if (raw && DIGITS_RE.test(raw)) {
      const parsed = Number(raw);
      if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
    }
  }
  return null;
}

export function validateWasmKernelDescriptor(desc, allowedKinds, label = 'WasmKernelDescriptor') {
  const kinds = Array.isArray(allowedKinds) ? allowedKinds : [allowedKinds];
  assertPlainObjectWithKeys(
    desc,
    ['abi_version', 'kind', 'name', 'version', 'architecture', 'wasm_path', 'sha384'],
    [
      'initramfs',
      'initramfs_sha384',
      'default_cmdline',
      'expected_root_sha384',
      'expected_root_kind',
      'release_seq',
      'js_glue_path',
      'js_glue_sha384',
      'capabilities',
    ],
    label,
  );
  if (!isStrictU32Field(desc, 'abi_version') || desc.abi_version !== KERNEL_ABI_VERSION) {
    throw Object.assign(
      new Error(`Unsupported ${label} ABI version ${desc.abi_version} (expected ${KERNEL_ABI_VERSION}).`),
      { errno: 'ENOEXEC', kind: 'kernel_compat_failed' },
    );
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
    throw Object.assign(
      new Error(`Unsupported ${label} architecture '${desc.architecture}' (expected 'wasm32').`),
      { errno: 'ENOEXEC', kind: 'kernel_compat_failed' },
    );
  }
  if (typeof desc.wasm_path !== 'string' || !desc.wasm_path.trim()) {
    throw new Error(`${label} missing wasm_path.`);
  }
  if (desc.kind === KERNEL_KIND_KERNEL || desc.kind === KERNEL_KIND_UKI) {
    resolveKernelWasmLocation(desc.wasm_path);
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
  if (desc.release_seq !== undefined && desc.release_seq !== null) {
    if (!isStrictU64Field(desc, 'release_seq') || desc.release_seq < 1) {
      throw new Error(`${label} release_seq must be an integer >= 1.`);
    }
    if (typeof desc.default_cmdline === 'string' && desc.default_cmdline) {
      const cmdRaw = cmdlineParam(desc.default_cmdline, 'os.release_seq');
      if (cmdRaw && DIGITS_RE.test(cmdRaw)) {
        const cmdSeq = Number(cmdRaw);
        if (Number.isSafeInteger(cmdSeq) && cmdSeq !== desc.release_seq) {
          throw new Error(`${label} release_seq ${desc.release_seq} disagrees with default_cmdline os.release_seq=${cmdSeq}.`);
        }
      }
    }
  }
  const hasGluePath = desc.js_glue_path !== undefined && desc.js_glue_path !== null;
  const hasGlueSha = desc.js_glue_sha384 !== undefined && desc.js_glue_sha384 !== null;
  if (hasGluePath && hasGlueSha) {
    resolveKernelWasmLocation(desc.js_glue_path);
    if (typeof desc.js_glue_sha384 !== 'string' || !HEX96.test(desc.js_glue_sha384)) {
      throw new Error(`${label} js_glue_sha384 must be a 96-character lowercase hex SHA-384 digest.`);
    }
  } else if (hasGluePath) {
    throw new Error(`${label} js_glue_path requires js_glue_sha384.`);
  } else if (hasGlueSha) {
    throw new Error(`${label} js_glue_sha384 requires js_glue_path.`);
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

export function applySecurityStateToTrust(trust, securityState = null) {
  if (!trust || typeof trust !== 'object') return trust;
  if (!securityState || typeof securityState !== 'object') return trust;
  const secMinRelease = Number.isSafeInteger(securityState.min_release_seq) && securityState.min_release_seq > 0
    ? securityState.min_release_seq
    : 0;
  const secMinDel = Number.isSafeInteger(securityState.min_delegation_revocation_seq)
    && securityState.min_delegation_revocation_seq > 0
    ? securityState.min_delegation_revocation_seq
    : 0;
  const mergedRevoked = new Set(Array.isArray(trust.revoked) ? trust.revoked : []);
  if (Array.isArray(securityState.revoked_keys)) {
    for (const k of securityState.revoked_keys) {
      if (typeof k === 'string' && HEX96.test(k)) mergedRevoked.add(k);
    }
  }
  const mergedRevDel = new Set(Array.isArray(trust.revoked_delegations) ? trust.revoked_delegations : []);
  if (Array.isArray(securityState.revoked_delegations)) {
    for (const d of securityState.revoked_delegations) {
      if (typeof d === 'string' && d) mergedRevDel.add(d);
    }
  }
  return {
    ...trust,
    min_release_seq: Math.max(trust.min_release_seq ?? 0, secMinRelease),
    min_delegation_revocation_seq: Math.max(trust.min_delegation_revocation_seq ?? 0, secMinDel),
    revoked: [...mergedRevoked],
    revoked_delegations: [...mergedRevDel],
  };
}
