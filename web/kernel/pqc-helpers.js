// Pure shared PQC wire/encoding helpers used by both `web/pqc-auth-client.js` (page)
// and `web/kernel/vault-host.js` (isolated Worker).
//
// Security boundary: this module holds ZERO WASM loaders, ZERO IndexedDB handles,
// and ZERO vault custody state — only deterministic pure encoding/hashing helpers.

const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const utf8 = new TextEncoder();

export function getCrypto(override) {
  const api = override ?? globalThis.crypto;
  if (!api?.getRandomValues) throw new Error('WebCrypto CSPRNG is unavailable.');
  return api;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export async function sha384Hex(bytes, cryptoApi) {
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

export function wrappedSlotsEqual(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  return (
    Number(a.v) === Number(b.v)
    && a.alg === b.alg
    && Number(a.key_version) === Number(b.key_version)
    && typeof a.nonce_b64 === 'string' && a.nonce_b64.length > 0 && a.nonce_b64 === b.nonce_b64
    && typeof a.ct_b64 === 'string' && a.ct_b64.length > 0 && a.ct_b64 === b.ct_b64
  );
}
