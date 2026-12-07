// RFC 9605 SFrame E2EE (`0x0005 AES_256_GCM_SHA512_128`), `RTCRtpScriptTransform` Worker,
// WebRTC `audio/red` stripping helpers, and CNSA 2.0 ML-KEM-1024 + ML-DSA-87 key-grant
// transcript codecs for Live Audio WebRTC.
//
// Works in BOTH roles with zero external imports (keeping the real-time audio Worker tiny):
//   1. Reusable ESM library (imported by `web/gui/media-broker.js` and `tests/sframe.test.mjs`).
//   2. Dedicated Worker script (`dist/sframe-transform.js`) handling `self.onrtctransform`
//      for W3C `RTCRtpScriptTransform` (Chrome 141+, Firefox, Safari).
//
// RFC 9605 wire & cryptographic specification implemented strictly:
//   - Cipher suite: `0x0005` (`AES_256_GCM_SHA512_128`, Nk = 32, Nn = 12, Nt = 16 / 128-bit tag).
//   - Header (§4.3): config byte `|X(1)|K(3)|Y(1)|C(3)|` followed by minimal big-endian KID
//     (when X=1, length = K+1 in 1..8) and minimal big-endian CTR (when Y=1, length = C+1 in 1..8).
//     Non-canonical encodings (leading 0x00 byte, or extended 1-byte value < 8) are rejected.
//   - Key derivation (§4.4.2): HKDF-SHA-512 with empty salt (`""`):
//       sframe_secret     = HKDF-Extract("", base_key)
//       sframe_key_label  = "SFrame 1.0 Secret key "  || uint64_be(kid) || uint16_be(0x0005)
//       sframe_salt_label = "SFrame 1.0 Secret salt " || uint64_be(kid) || uint16_be(0x0005)
//       sframe_key        = HKDF-Expand(sframe_secret, sframe_key_label, 32)
//       sframe_salt       = HKDF-Expand(sframe_secret, sframe_salt_label, 12)
//   - Nonce (§4.4.3): `sframe_salt XOR (0x00000000 || uint64_be(ctr))` (12 bytes).
//   - AEAD: `AES-256-GCM(key = sframe_key, iv = nonce, aad = header || metadata, tagLength = 128)`.
//   - Failure handling: frames failing header validation, key lookup, anti-replay, or GCM tag
//     verification are dropped cleanly (never forwarded unauthenticated) so Opus PLC covers gaps.
//
// RTP header extension note (`urn:ietf:params:rtp-hdrext:ssrc-audio-level`, RFC 6464):
//   `RTCRtpScriptTransform` encrypts the encoded Opus media payload inside RTP packets while
//   leaving RTP headers and header extensions hop-by-hop DTLS-SRTP protected between each
//   endpoint and the Cloudflare Realtime SFU. In particular, if the SDP negotiates
//   `urn:ietf:params:rtp-hdrext:ssrc-audio-level` (RFC 6464 client-to-mixer audio level / VAD),
//   the SFU can observe instantaneous speaking volume (7-bit -dBov) and the 1-bit voice-activity
//   flag for active-speaker / silence routing without gaining access to plaintext audio frames
//   or SFrame keys. Callers in high-sensitivity sessions should be aware of this metadata signal.

export const SFRAME_CIPHER_SUITE = 0x0005;
export const SFRAME_CIPHER_SUITE_HEX = '0x0005';
export const SFRAME_KEY_LEN = 32;
export const SFRAME_SALT_LEN = 12;
export const SFRAME_TAG_LEN = 16;
export const SFRAME_BASE_KEY_LEN = 32;
export const SFRAME_GRANT_DOMAIN = 'os.sframe-grant.v2';
export const SFRAME_DEFAULT_REPLAY_WINDOW = 1024;
export const SFRAME_MAX_RETAINED_KEYS = 4;
export const MAX_U64 = 0xffff_ffff_ffff_ffffn;
export const MAX_U32 = 0xffff_ffff;
export const RTP_HDREXT_SSRC_AUDIO_LEVEL = 'urn:ietf:params:rtp-hdrext:ssrc-audio-level';

export const ML_KEM_1024_PK_LEN = 1568;
export const ML_KEM_1024_CT_LEN = 1568;
export const ML_KEM_1024_DK_SEED_LEN = 64;
export const ML_KEM_1024_SS_LEN = 32;
export const ML_DSA_87_SEED_LEN = 32;
export const ML_DSA_87_PK_LEN = 2592;
export const ML_DSA_87_SIG_LEN = 4627;
export const GRANT_WRAP_IV_LEN = 12;
export const GRANT_WRAPPED_KEY_LEN = SFRAME_BASE_KEY_LEN + SFRAME_TAG_LEN; // 48
export const GRANT_NONCE_MIN_LEN = 16;
export const GRANT_NONCE_MAX_LEN = 64;

const textEncoder = new TextEncoder();
const KEY_LABEL_PREFIX = textEncoder.encode('SFrame 1.0 Secret key ');
const SALT_LABEL_PREFIX = textEncoder.encode('SFrame 1.0 Secret salt ');
const GRANT_DOMAIN_BYTES = textEncoder.encode(SFRAME_GRANT_DOMAIN);
const EMPTY_BYTES = new Uint8Array(0);
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function requireCrypto(cryptoApi) {
  const api = cryptoApi ?? globalThis.crypto;
  if (!api?.subtle || typeof api.getRandomValues !== 'function') {
    throw new Error('WebCrypto API (crypto.subtle + getRandomValues) is unavailable.');
  }
  return api;
}

function asUint8Array(value, name) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError(`${name} must be a Uint8Array or ArrayBuffer.`);
}

function exactArrayBuffer(bytes) {
  if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) {
    return bytes.buffer;
  }
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

export function toUint64BigInt(value, name = 'value') {
  if (typeof value === 'bigint') {
    if (value < 0n || value > MAX_U64) {
      throw new RangeError(`${name} must be an unsigned 64-bit integer (0..2^64-1).`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(`${name} must be a non-negative safe integer or uint64 BigInt.`);
    }
    return BigInt(value);
  }
  throw new TypeError(`${name} must be a non-negative integer or BigInt.`);
}

export function parseCanonicalDecimalU64(value, name = 'value') {
  if (typeof value === 'bigint' || typeof value === 'number') {
    return toUint64BigInt(value, name);
  }
  if (typeof value !== 'string' || !CANONICAL_DEC_RE.test(value)) {
    throw new TypeError(`${name} must be a canonical unsigned decimal uint64 string.`);
  }
  const parsed = BigInt(value);
  if (parsed > MAX_U64) {
    throw new RangeError(`${name} exceeds uint64 maximum.`);
  }
  return parsed;
}

function uint64ToBeBytes(value, name = 'value') {
  const v = toUint64BigInt(value, name);
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, v, false);
  return out;
}

function uint16ToBeBytes(value, name = 'cipherSuite') {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`${name} must be a uint16 integer.`);
  }
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

function concatBytes(parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function constantTimeEqual(a, b) {
  const left = asUint8Array(a, 'a');
  const right = asUint8Array(b, 'b');
  if (left.byteLength !== right.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < left.byteLength; i++) {
    diff |= left[i] ^ right[i];
  }
  return diff === 0;
}

/**
 * Encode bytes as canonical unpadded base64url (RFC 4648 §5).
 */
export function encodeBase64Url(input) {
  const bytes = asUint8Array(input, 'input');
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Strictly decode canonical unpadded base64url (rejects `+`, `/`, `=`, whitespace,
 * invalid length `len % 4 === 1`, and non-zero unused trailing padding bits).
 */
export function decodeBase64UrlStrict(input, label = 'base64url') {
  if (typeof input !== 'string' || !B64URL_RE.test(input)) {
    throw new Error(`Invalid canonical unpadded base64url for ${label}.`);
  }
  const rem = input.length % 4;
  if (rem === 1) {
    throw new Error(`Invalid base64url length for ${label}.`);
  }
  if (rem === 2) {
    const last = B64URL_ALPHABET.indexOf(input[input.length - 1]);
    if ((last & 0x0f) !== 0) {
      throw new Error(`Non-canonical trailing bits in base64url for ${label}.`);
    }
  } else if (rem === 3) {
    const last = B64URL_ALPHABET.indexOf(input[input.length - 1]);
    if ((last & 0x03) !== 0) {
      throw new Error(`Non-canonical trailing bits in base64url for ${label}.`);
    }
  }
  if (input.length === 0) return new Uint8Array(0);
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + (rem === 0 ? '' : '='.repeat(4 - rem));
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Canonical length-prefixed encoding matching `pqc_common::encode_fields` verbatim:
 * `u32_be(fields.len) || (u32_be(field.len) || field_bytes)*`.
 */
export function encodeCanonicalFields(fields) {
  if (!Array.isArray(fields)) {
    throw new TypeError('fields must be an Array.');
  }
  if (fields.length > MAX_U32) {
    throw new RangeError('Too many fields for canonical encoding.');
  }
  const encoded = fields.map((field, index) => {
    const bytes = typeof field === 'string'
      ? textEncoder.encode(field)
      : asUint8Array(field, `fields[${index}]`);
    if (bytes.byteLength > MAX_U32) {
      throw new RangeError(`fields[${index}] exceeds uint32 length limit.`);
    }
    return bytes;
  });
  let total = 4;
  for (const bytes of encoded) total += 4 + bytes.byteLength;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, encoded.length, false);
  let pos = 4;
  for (const bytes of encoded) {
    view.setUint32(pos, bytes.byteLength, false);
    pos += 4;
    out.set(bytes, pos);
    pos += bytes.byteLength;
  }
  return out;
}

// ---------------------------------------------------------------------------
// RFC 9605 §4.3 SFrame Header Wire Codec (Strict Canonical Minimal Encoding)
// ---------------------------------------------------------------------------

function encodeMinimalBigEndian(value) {
  const rev = [];
  let v = value;
  while (v > 0n) {
    rev.push(Number(v & 0xffn));
    v >>= 8n;
  }
  rev.reverse();
  return rev;
}

/**
 * Encode an RFC 9605 §4.3 SFrame header (`|X(1)|K(3)|Y(1)|C(3)| [KID...] [CTR...]`)
 * using strictly minimal big-endian representation for both `kid` and `ctr`.
 */
export function encodeSFrameHeader(kid, ctr) {
  const kidVal = toUint64BigInt(kid, 'kid');
  const ctrVal = toUint64BigInt(ctr, 'ctr');

  let config = 0;
  let kidBytes = null;
  if (kidVal < 8n) {
    config |= Number(kidVal) << 4;
  } else {
    kidBytes = encodeMinimalBigEndian(kidVal);
    config |= 0x80 | ((kidBytes.length - 1) << 4);
  }

  let ctrBytes = null;
  if (ctrVal < 8n) {
    config |= Number(ctrVal);
  } else {
    ctrBytes = encodeMinimalBigEndian(ctrVal);
    config |= 0x08 | (ctrBytes.length - 1);
  }

  const klen = kidBytes ? kidBytes.length : 0;
  const clen = ctrBytes ? ctrBytes.length : 0;
  const header = new Uint8Array(1 + klen + clen);
  header[0] = config;
  if (kidBytes) header.set(kidBytes, 1);
  if (ctrBytes) header.set(ctrBytes, 1 + klen);
  return header;
}

/**
 * Parse and strictly validate an RFC 9605 §4.3 SFrame header.
 *
 * Rejects truncated buffers AND any non-canonical (non-minimal) KID or CTR encoding:
 *   - Leading `0x00` byte in extended KID (`X=1`) or extended CTR (`Y=1`).
 *   - Single-byte extended value `< 8` (must be encoded inline with `X=0` / `Y=0`).
 */
export function parseSFrameHeader(input) {
  const bytes = asUint8Array(input, 'frame');
  if (bytes.byteLength < 1) {
    throw new Error('SFrame header is empty.');
  }
  const config = bytes[0];
  const extendedKid = (config & 0x80) !== 0;
  const kField = (config >> 4) & 0x07;
  const extendedCtr = (config & 0x08) !== 0;
  const cField = config & 0x07;

  let offset = 1;
  let kid;
  if (!extendedKid) {
    kid = BigInt(kField);
  } else {
    const klen = kField + 1;
    if (bytes.byteLength < offset + klen) {
      throw new Error('SFrame header truncated in extended KID.');
    }
    const first = bytes[offset];
    if (first === 0) {
      throw new Error('Non-canonical SFrame KID: leading zero byte.');
    }
    if (klen === 1 && first < 8) {
      throw new Error('Non-canonical SFrame KID: value < 8 must use inline encoding (X=0).');
    }
    kid = 0n;
    for (let i = 0; i < klen; i++) {
      kid = (kid << 8n) | BigInt(bytes[offset + i]);
    }
    offset += klen;
  }

  let ctr;
  if (!extendedCtr) {
    ctr = BigInt(cField);
  } else {
    const clen = cField + 1;
    if (bytes.byteLength < offset + clen) {
      throw new Error('SFrame header truncated in extended CTR.');
    }
    const first = bytes[offset];
    if (first === 0) {
      throw new Error('Non-canonical SFrame CTR: leading zero byte.');
    }
    if (clen === 1 && first < 8) {
      throw new Error('Non-canonical SFrame CTR: value < 8 must use inline encoding (Y=0).');
    }
    ctr = 0n;
    for (let i = 0; i < clen; i++) {
      ctr = (ctr << 8n) | BigInt(bytes[offset + i]);
    }
    offset += clen;
  }

  return {
    kid,
    ctr,
    headerLength: offset,
    header: bytes.subarray(0, offset),
    config,
    extendedKid,
    extendedCtr,
  };
}

// ---------------------------------------------------------------------------
// RFC 9605 §4.4.2 HKDF-SHA-512 Key & Salt Derivation + AES-256-GCM AEAD
// ---------------------------------------------------------------------------

/**
 * RFC 9605 §4.4.2 key label:
 * `"SFrame 1.0 Secret key " || uint64_be(kid) || uint16_be(cipherSuite)`.
 */
export function buildSFrameKeyLabel(kid, cipherSuite = SFRAME_CIPHER_SUITE) {
  return concatBytes([
    KEY_LABEL_PREFIX,
    uint64ToBeBytes(kid, 'kid'),
    uint16ToBeBytes(cipherSuite, 'cipherSuite'),
  ]);
}

/**
 * RFC 9605 §4.4.2 salt label:
 * `"SFrame 1.0 Secret salt " || uint64_be(kid) || uint16_be(cipherSuite)`.
 */
export function buildSFrameSaltLabel(kid, cipherSuite = SFRAME_CIPHER_SUITE) {
  return concatBytes([
    SALT_LABEL_PREFIX,
    uint64ToBeBytes(kid, 'kid'),
    uint16ToBeBytes(cipherSuite, 'cipherSuite'),
  ]);
}

/**
 * RFC 9605 §4.4.3 nonce construction:
 * `nonce = salt XOR zero_padded_12B_be(ctr)` (12 bytes).
 */
export function computeSFrameNonce(salt, ctr) {
  const saltBytes = asUint8Array(salt, 'salt');
  if (saltBytes.byteLength !== SFRAME_SALT_LEN) {
    throw new RangeError(`SFrame salt must be exactly ${SFRAME_SALT_LEN} bytes.`);
  }
  const ctrBe = uint64ToBeBytes(ctr, 'ctr');
  const nonce = new Uint8Array(SFRAME_SALT_LEN);
  nonce[0] = saltBytes[0];
  nonce[1] = saltBytes[1];
  nonce[2] = saltBytes[2];
  nonce[3] = saltBytes[3];
  for (let i = 0; i < 8; i++) {
    nonce[4 + i] = saltBytes[4 + i] ^ ctrBe[i];
  }
  return nonce;
}

function resolveSingleKeyDirection(options) {
  if (!options || typeof options !== 'object') {
    throw new TypeError(
      "deriveSFrameKeyMaterial requires an options object with an explicit single direction ('encrypt' or 'decrypt') per RFC 9605 §4.4.1.",
    );
  }
  const hasDirection = options.direction !== undefined;
  const hasUsages = options.usages !== undefined;
  if (!hasDirection && !hasUsages) {
    throw new TypeError(
      "deriveSFrameKeyMaterial requires an explicit single direction ('encrypt' or 'decrypt') per RFC 9605 §4.4.1.",
    );
  }
  let dir = null;
  if (hasDirection) {
    if (options.direction !== 'encrypt' && options.direction !== 'decrypt') {
      throw new TypeError(
        `Invalid SFrame key direction ${String(options.direction)}; expected 'encrypt' or 'decrypt'.`,
      );
    }
    dir = options.direction;
  }
  if (hasUsages) {
    if (
      !Array.isArray(options.usages)
      || options.usages.length !== 1
      || (options.usages[0] !== 'encrypt' && options.usages[0] !== 'decrypt')
    ) {
      throw new TypeError(
        "SFrame key usages must specify exactly one direction: ['encrypt'] or ['decrypt'] (dual-use keys are forbidden per RFC 9605 §4.4.1).",
      );
    }
    if (dir !== null && dir !== options.usages[0]) {
      throw new TypeError(
        `Conflicting SFrame key direction '${dir}' and usages ['${options.usages[0]}'].`,
      );
    }
    dir = options.usages[0];
  }
  return dir;
}

/**
 * Derive RFC 9605 `sframe_key` (AES-256-GCM CryptoKey, 32B) and `sframe_salt` (12B)
 * from `baseKey` using HKDF-SHA-512 with empty salt (`""`).
 *
 * Per RFC 9605 §4.4.1, callers MUST supply an explicit single direction (`direction: 'encrypt'`
 * or `direction: 'decrypt'`, or single-element `usages`). Omitted or dual-use keys throw
 * `TypeError`.
 *
 * Production callers MUST use 32-byte `baseKey` (enforced by `createSFrameProcessor`
 * and key-grant helpers). Low-level derivation accepts `>= 16` bytes so the official
 * RFC 9605 §6 `AES_256_GCM_SHA512_128` 16-byte `base_key` test vector is verifiable.
 */
export async function deriveSFrameKeyMaterial(kid, baseKey, options) {
  const direction = resolveSingleKeyDirection(options);
  const {
    cipherSuite = SFRAME_CIPHER_SUITE,
    cryptoApi,
    extractable = false,
    strictBaseKeyLen = false,
    zeroizeBaseKey = false,
  } = options;
  const api = requireCrypto(cryptoApi);
  const kidVal = toUint64BigInt(kid, 'kid');
  if (cipherSuite !== SFRAME_CIPHER_SUITE && !options.allowNonDefaultSuite) {
    throw new Error(`Unsupported SFrame cipher suite 0x${Number(cipherSuite).toString(16)}; only 0x0005 (AES_256_GCM_SHA512_128) is supported.`);
  }
  const baseBytes = asUint8Array(baseKey, 'baseKey');
  try {
    if (strictBaseKeyLen && baseBytes.byteLength !== SFRAME_BASE_KEY_LEN) {
      throw new RangeError(`SFrame 0x0005 base_key must be exactly ${SFRAME_BASE_KEY_LEN} bytes.`);
    }
    if (baseBytes.byteLength < 16) {
      throw new RangeError('SFrame base_key must be at least 16 bytes.');
    }

    const keyLabel = buildSFrameKeyLabel(kidVal, cipherSuite);
    const saltLabel = buildSFrameSaltLabel(kidVal, cipherSuite);
    const ikmKey = await api.subtle.importKey('raw', baseBytes, 'HKDF', false, ['deriveBits', 'deriveKey']);
    const [key, saltBuf] = await Promise.all([
      api.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-512', salt: EMPTY_BYTES, info: keyLabel },
        ikmKey,
        { name: 'AES-GCM', length: SFRAME_KEY_LEN * 8 },
        Boolean(extractable),
        [direction],
      ),
      api.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-512', salt: EMPTY_BYTES, info: saltLabel },
        ikmKey,
        SFRAME_SALT_LEN * 8,
      ),
    ]);
    const salt = new Uint8Array(saltBuf);
    if (extractable) {
      const rawKey = new Uint8Array(await api.subtle.exportKey('raw', key));
      return { kid: kidVal, cipherSuite, direction, key, salt, rawKey };
    }
    return { kid: kidVal, cipherSuite, direction, key, salt };
  } finally {
    if (zeroizeBaseKey) {
      baseBytes.fill(0);
    }
  }
}

/**
 * Encrypt one media frame under RFC 9605 `0x0005` (`AES_256_GCM_SHA512_128`).
 * Returns `header || ciphertext || tag_16B`.
 */
export async function encryptSFrameFrame(material, ctr, plaintext, options = {}) {
  const api = requireCrypto(options.cryptoApi);
  const pt = asUint8Array(plaintext, 'plaintext');
  const metadata = options.metadata ? asUint8Array(options.metadata, 'metadata') : null;
  const header = encodeSFrameHeader(material.kid, ctr);
  const aad = metadata && metadata.byteLength > 0 ? concatBytes([header, metadata]) : header;
  const nonce = computeSFrameNonce(material.salt, ctr);
  const ctBuf = await api.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: SFRAME_TAG_LEN * 8 },
    material.key,
    pt,
  );
  const ct = new Uint8Array(ctBuf);
  const out = new Uint8Array(header.byteLength + ct.byteLength);
  out.set(header, 0);
  out.set(ct, header.byteLength);
  return out;
}

/**
 * Decrypt and authenticate one RFC 9605 `0x0005` frame (`header || ciphertext || tag_16B`).
 * Rejects non-canonical headers, truncated frames, unknown KIDs, and invalid GCM tags.
 */
export async function decryptSFrameFrame(materialOrLookup, frameBytes, options = {}) {
  const api = requireCrypto(options.cryptoApi);
  const frame = asUint8Array(frameBytes, 'frameBytes');
  const parsed = parseSFrameHeader(frame);
  if (frame.byteLength < parsed.headerLength + SFRAME_TAG_LEN) {
    throw new Error('SFrame ciphertext shorter than 16-byte AES-GCM authentication tag.');
  }
  let material = null;
  if (materialOrLookup instanceof Map) {
    material = materialOrLookup.get(parsed.kid) ?? null;
  } else if (typeof materialOrLookup === 'function') {
    material = materialOrLookup(parsed.kid) ?? null;
  } else if (materialOrLookup && materialOrLookup.kid === parsed.kid) {
    material = materialOrLookup;
  }
  if (!material) {
    throw new Error(`Unknown SFrame KID ${parsed.kid.toString()}.`);
  }
  const metadata = options.metadata ? asUint8Array(options.metadata, 'metadata') : null;
  const aad = metadata && metadata.byteLength > 0 ? concatBytes([parsed.header, metadata]) : parsed.header;
  const nonce = computeSFrameNonce(material.salt, parsed.ctr);
  const ciphertext = frame.subarray(parsed.headerLength);
  const ptBuf = await api.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: SFRAME_TAG_LEN * 8 },
    material.key,
    ciphertext,
  );
  return {
    plaintext: new Uint8Array(ptBuf),
    kid: parsed.kid,
    ctr: parsed.ctr,
    headerLength: parsed.headerLength,
  };
}

// ---------------------------------------------------------------------------
// Sliding Anti-Replay Window (Updated ONLY After AES-256-GCM Verification)
// ---------------------------------------------------------------------------

export class SFrameReplayWindow {
  constructor(windowSize = SFRAME_DEFAULT_REPLAY_WINDOW) {
    if (!Number.isInteger(windowSize) || windowSize < 1 || windowSize > 65536) {
      throw new RangeError('replayWindowSize must be an integer in 1..65536.');
    }
    this.windowSize = BigInt(windowSize);
    this.windowMask = (1n << this.windowSize) - 1n;
    this.highest = null;
    this.bitmap = 0n;
  }

  check(ctr) {
    const v = toUint64BigInt(ctr, 'ctr');
    if (this.highest === null || v > this.highest) return true;
    const delta = this.highest - v;
    if (delta >= this.windowSize) return false;
    return ((this.bitmap >> delta) & 1n) === 0n;
  }

  accept(ctr) {
    const v = toUint64BigInt(ctr, 'ctr');
    if (this.highest === null) {
      this.highest = v;
      this.bitmap = 1n;
      return;
    }
    if (v > this.highest) {
      const shift = v - this.highest;
      this.bitmap = shift >= this.windowSize
        ? 1n
        : ((this.bitmap << shift) & this.windowMask) | 1n;
      this.highest = v;
      return;
    }
    const delta = this.highest - v;
    if (delta < this.windowSize) {
      this.bitmap |= 1n << delta;
    }
  }
}

// ---------------------------------------------------------------------------
// Stateful SFrame Frame Processor & Dedicated Worker (`RTCRtpScriptTransform`)
// ---------------------------------------------------------------------------

export function createSFrameProcessor({
  role,
  streamId = 'default',
  cryptoApi,
  replayWindowSize = SFRAME_DEFAULT_REPLAY_WINDOW,
  now = () => Date.now(),
} = {}) {
  if (role !== 'encrypt' && role !== 'decrypt') {
    throw new Error(`Invalid SFrame transform role: ${String(role)}.`);
  }
  let encryptEntry = null; // { epoch, material, nextCtr }
  const decryptKeys = new Map(); // kid (bigint) -> { epoch, material, replay, installedSeq }
  const seenEncryptKids = new Set();
  const seenDecryptKids = new Set();
  let installSeq = 0;
  let keyGeneration = 0;
  let activeEpoch = null;
  let activeKid = null;
  let pausedForRekey = false;
  let leaseExpiresAtMs = null; // null = unmanaged; finite timestamp = fail closed once now() >= leaseExpiresAtMs
  let keyOpQueue = Promise.resolve();

  const counters = {
    encryptedFrames: 0,
    decryptedFrames: 0,
    decryptFailures: 0,
    droppedBeforeKey: 0,
    droppedPausedForRekey: 0,
    droppedLeaseExpired: 0,
    rekeyCount: 0,
    headerFailures: 0,
    replayRejects: 0,
  };

  function isLeaseExpired() {
    return role === 'encrypt' && leaseExpiresAtMs !== null && now() >= leaseExpiresAtMs;
  }

  function zeroMaterial(material) {
    if (material?.salt) material.salt.fill(0);
    if (material?.rawKey) material.rawKey.fill(0);
  }

  function zeroEntry(entry) {
    zeroMaterial(entry?.material);
  }

  function enqueueKeyOp(fn) {
    const run = keyOpQueue.then(fn, fn);
    keyOpQueue = run.catch(() => {});
    return run;
  }

  function setPausedForRekey(paused) {
    if (role !== 'encrypt') {
      throw new Error('Cannot set pausedForRekey on a decrypt processor.');
    }
    pausedForRekey = Boolean(paused);
    return getStats();
  }

  function setLeaseDeadline(deadlineMs) {
    if (role !== 'encrypt') {
      throw new Error('Cannot set heartbeat lease on a decrypt processor.');
    }
    if (deadlineMs === null || deadlineMs === undefined) {
      leaseExpiresAtMs = null;
      return getStats();
    }
    if (typeof deadlineMs !== 'number' || !Number.isFinite(deadlineMs) || deadlineMs < 0) {
      throw new RangeError('Heartbeat lease deadlineMs must be a finite non-negative timestamp or null.');
    }
    // Never let a delayed older renewal regress an already-newer absolute lease deadline
    // (0 explicitly expires the lease immediately).
    if (deadlineMs === 0) {
      leaseExpiresAtMs = 0;
    } else if (leaseExpiresAtMs === null || deadlineMs > leaseExpiresAtMs) {
      leaseExpiresAtMs = deadlineMs;
    }
    return getStats();
  }

  function renewLease(ttlMs) {
    if (role !== 'encrypt') {
      throw new Error('Cannot set heartbeat lease on a decrypt processor.');
    }
    if (ttlMs === null || ttlMs === undefined) {
      leaseExpiresAtMs = null;
      return getStats();
    }
    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs < 0) {
      throw new RangeError('Heartbeat lease ttlMs must be a finite non-negative number or null.');
    }
    const ts = now();
    leaseExpiresAtMs = ttlMs === 0 ? ts : ts + ttlMs;
    return getStats();
  }

  function setEncryptKey({ baseKey, kid, epoch = 0, initialCtr = 0n, zeroizeInput = false }) {
    return enqueueKeyOp(async () => {
      let baseBytes = null;
      try {
        baseBytes = asUint8Array(baseKey, 'baseKey');
        if (role !== 'encrypt') {
          throw new Error('Cannot install encrypt key on a decrypt processor.');
        }
        if (!Number.isSafeInteger(epoch) || epoch < 0) {
          throw new RangeError('epoch must be a non-negative safe integer.');
        }
        const kidVal = parseCanonicalDecimalU64(kid, 'kid');
        const startCtr = parseCanonicalDecimalU64(initialCtr, 'initialCtr');
        const gen = keyGeneration;
        if ((encryptEntry && encryptEntry.material.kid === kidVal) || seenEncryptKids.has(kidVal)) {
          throw new Error('Refusing SFrame rekey with identical KID (would risk nonce reuse).');
        }
        if (encryptEntry && epoch < encryptEntry.epoch) {
          throw new Error(`Refusing SFrame encrypt epoch downgrade (${epoch} < ${encryptEntry.epoch}).`);
        }
        const material = await deriveSFrameKeyMaterial(kidVal, baseBytes, {
          cipherSuite: SFRAME_CIPHER_SUITE,
          cryptoApi,
          extractable: false,
          direction: 'encrypt',
          strictBaseKeyLen: true,
          zeroizeBaseKey: zeroizeInput,
        });
        // Re-check monotonicity, duplicate KID, and clearKeys generation AFTER async derivation.
        if (keyGeneration !== gen) {
          zeroMaterial(material);
          throw new Error('SFrame encrypt key installation aborted by clearKeys.');
        }
        if ((encryptEntry && encryptEntry.material.kid === kidVal) || seenEncryptKids.has(kidVal)) {
          zeroMaterial(material);
          throw new Error('Refusing SFrame rekey with identical KID (would risk nonce reuse).');
        }
        if (encryptEntry && epoch < encryptEntry.epoch) {
          zeroMaterial(material);
          throw new Error(`Refusing SFrame encrypt epoch downgrade (${epoch} < ${encryptEntry.epoch}).`);
        }
        const hadPrevious = encryptEntry !== null;
        if (hadPrevious) {
          zeroEntry(encryptEntry);
          counters.rekeyCount += 1;
        }
        encryptEntry = { epoch, material, nextCtr: startCtr };
        seenEncryptKids.add(kidVal);
        activeEpoch = epoch;
        activeKid = kidVal;
        return getStats();
      } finally {
        if (zeroizeInput && baseBytes) {
          baseBytes.fill(0);
        }
      }
    });
  }

  function setDecryptKey({ baseKey, kid, epoch = 0, retainPrevious = 1, zeroizeInput = false }) {
    return enqueueKeyOp(async () => {
      let baseBytes = null;
      try {
        baseBytes = asUint8Array(baseKey, 'baseKey');
        if (role !== 'decrypt') {
          throw new Error('Cannot install decrypt key on an encrypt processor.');
        }
        if (!Number.isSafeInteger(epoch) || epoch < 0) {
          throw new RangeError('epoch must be a non-negative safe integer.');
        }
        if (!Number.isInteger(retainPrevious) || retainPrevious < 0) {
          throw new RangeError('retainPrevious must be a non-negative integer.');
        }
        const kidVal = parseCanonicalDecimalU64(kid, 'kid');
        const gen = keyGeneration;
        if (activeEpoch !== null && epoch < activeEpoch) {
          throw new Error(`Refusing SFrame decrypt epoch downgrade (${epoch} < ${activeEpoch}).`);
        }
        if (decryptKeys.has(kidVal) || seenDecryptKids.has(kidVal)) {
          throw new Error(`Refusing duplicate SFrame decrypt KID ${kidVal.toString()} installation.`);
        }
        const material = await deriveSFrameKeyMaterial(kidVal, baseBytes, {
          cipherSuite: SFRAME_CIPHER_SUITE,
          cryptoApi,
          extractable: false,
          direction: 'decrypt',
          strictBaseKeyLen: true,
          zeroizeBaseKey: zeroizeInput,
        });
        // Re-check epoch monotonicity, duplicate KID, and clearKeys generation AFTER async
        // derivation so overlapping installs can never reset a replay bitmap or downgrade epoch.
        if (keyGeneration !== gen) {
          zeroMaterial(material);
          throw new Error('SFrame decrypt key installation aborted by clearKeys.');
        }
        if (activeEpoch !== null && epoch < activeEpoch) {
          zeroMaterial(material);
          throw new Error(`Refusing SFrame decrypt epoch downgrade (${epoch} < ${activeEpoch}).`);
        }
        if (decryptKeys.has(kidVal) || seenDecryptKids.has(kidVal)) {
          zeroMaterial(material);
          throw new Error(`Refusing duplicate SFrame decrypt KID ${kidVal.toString()} installation.`);
        }
        const hadPrevious = activeEpoch !== null;
        decryptKeys.set(kidVal, {
          epoch,
          material,
          replay: new SFrameReplayWindow(replayWindowSize),
          installedSeq: ++installSeq,
        });
        seenDecryptKids.add(kidVal);
        const maxKeep = Math.min(SFRAME_MAX_RETAINED_KEYS, 1 + retainPrevious);
        if (decryptKeys.size > maxKeep) {
          const sorted = [...decryptKeys.entries()].sort((a, b) => a[1].installedSeq - b[1].installedSeq);
          while (sorted.length > maxKeep) {
            const [evictKid, evictEntry] = sorted.shift();
            zeroEntry(evictEntry);
            decryptKeys.delete(evictKid);
          }
        }
        if (hadPrevious && (epoch > activeEpoch || kidVal !== activeKid)) {
          counters.rekeyCount += 1;
        }
        activeEpoch = epoch;
        activeKid = kidVal;
        return getStats();
      } finally {
        if (zeroizeInput && baseBytes) {
          baseBytes.fill(0);
        }
      }
    });
  }

  function evictKeysBeforeEpoch(minEpoch) {
    if (!Number.isSafeInteger(minEpoch) || minEpoch < 0) {
      throw new RangeError('minEpoch must be a non-negative safe integer.');
    }
    let evicted = 0;
    for (const [k, entry] of [...decryptKeys.entries()]) {
      if (entry.epoch < minEpoch) {
        zeroEntry(entry);
        decryptKeys.delete(k);
        evicted += 1;
      }
    }
    return evicted;
  }

  function clearKeys() {
    keyGeneration += 1;
    if (encryptEntry) {
      zeroEntry(encryptEntry);
      encryptEntry = null;
    }
    for (const entry of decryptKeys.values()) {
      zeroEntry(entry);
    }
    decryptKeys.clear();
    seenEncryptKids.clear();
    seenDecryptKids.clear();
    activeEpoch = null;
    activeKid = null;
  }

  async function transformFrame(encodedFrame, controller) {
    if (!encodedFrame || !(encodedFrame.data instanceof ArrayBuffer)) {
      if (role === 'decrypt') counters.decryptFailures += 1;
      return;
    }
    if (role === 'encrypt') {
      const leaseExpiredBefore = isLeaseExpired();
      if (pausedForRekey || leaseExpiredBefore) {
        // Fail closed while control socket is disconnected, epoch < requiredKeyEpoch,
        // heartbeat lease expired, or rekey failed.
        counters.droppedPausedForRekey += 1;
        if (leaseExpiredBefore) counters.droppedLeaseExpired += 1;
        return;
      }
      const entry = encryptEntry;
      if (!entry) {
        // Fail closed: drop plaintext frame until an SFrame key is installed.
        counters.droppedBeforeKey += 1;
        return;
      }
      if (entry.nextCtr > MAX_U64) {
        // Counter space exhausted: clear key and refuse further encryption.
        clearKeys();
        counters.droppedBeforeKey += 1;
        return;
      }
      const ctr = entry.nextCtr;
      entry.nextCtr += 1n;
      try {
        const pt = new Uint8Array(encodedFrame.data);
        const sealed = await encryptSFrameFrame(entry.material, ctr, pt, { cryptoApi });
        const leaseExpiredAfter = isLeaseExpired();
        // Re-check fail-closed pause / lease expiry / key rotation mid-await so a stale-epoch frame never leaks.
        if (pausedForRekey || leaseExpiredAfter || encryptEntry !== entry) {
          counters.droppedPausedForRekey += 1;
          if (leaseExpiredAfter) counters.droppedLeaseExpired += 1;
          return;
        }
        encodedFrame.data = exactArrayBuffer(sealed);
        counters.encryptedFrames += 1;
        controller.enqueue(encodedFrame);
      } catch {
        // Drop cleanly on any crypto failure; NEVER forward plaintext.
      }
      return;
    }

    // role === 'decrypt'
    if (decryptKeys.size === 0) {
      // Fail closed: drop frame cleanly before key grant completes (Opus PLC covers gap).
      counters.droppedBeforeKey += 1;
      return;
    }
    const raw = new Uint8Array(encodedFrame.data);
    let parsed;
    try {
      parsed = parseSFrameHeader(raw);
    } catch {
      counters.decryptFailures += 1;
      counters.headerFailures += 1;
      return;
    }
    if (raw.byteLength < parsed.headerLength + SFRAME_TAG_LEN) {
      counters.decryptFailures += 1;
      counters.headerFailures += 1;
      return;
    }
    const entry = decryptKeys.get(parsed.kid);
    if (!entry) {
      counters.decryptFailures += 1;
      return;
    }
    if (!entry.replay.check(parsed.ctr)) {
      counters.decryptFailures += 1;
      counters.replayRejects += 1;
      return;
    }
    try {
      const { plaintext } = await decryptSFrameFrame(entry.material, raw, { cryptoApi });
      // Re-verify key was not evicted and counter was not concurrently accepted mid-await.
      if (decryptKeys.get(parsed.kid) !== entry || !entry.replay.check(parsed.ctr)) {
        counters.decryptFailures += 1;
        counters.replayRejects += 1;
        return;
      }
      entry.replay.accept(parsed.ctr);
      encodedFrame.data = exactArrayBuffer(plaintext);
      counters.decryptedFrames += 1;
      controller.enqueue(encodedFrame);
    } catch {
      // Drop unauthenticated frame cleanly; let Opus PLC interpolate the missing packet.
      counters.decryptFailures += 1;
    }
  }

  function getStats() {
    const leaseExpired = isLeaseExpired();
    return {
      role,
      streamId,
      cipherSuite: SFRAME_CIPHER_SUITE_HEX,
      hasKey: role === 'encrypt' ? encryptEntry !== null : decryptKeys.size > 0,
      retainedKeyCount: role === 'encrypt' ? (encryptEntry ? 1 : 0) : decryptKeys.size,
      activeEpoch,
      activeKid: activeKid !== null ? activeKid.toString() : null,
      pausedForRekey: role === 'encrypt' ? (pausedForRekey || leaseExpired) : false,
      leaseExpired,
      encryptedFrames: counters.encryptedFrames,
      decryptedFrames: counters.decryptedFrames,
      decryptFailures: counters.decryptFailures,
      droppedBeforeKey: counters.droppedBeforeKey,
      droppedPausedForRekey: counters.droppedPausedForRekey,
      droppedLeaseExpired: counters.droppedLeaseExpired,
      rekeyCount: counters.rekeyCount,
      headerFailures: counters.headerFailures,
      replayRejects: counters.replayRejects,
    };
  }

  return {
    role,
    streamId,
    setEncryptKey,
    setDecryptKey,
    setPausedForRekey,
    setLeaseDeadline,
    renewLease,
    evictKeysBeforeEpoch,
    clearKeys,
    transformFrame,
    getStats,
  };
}

/**
 * Attach `onrtctransform` and `onmessage` handlers to a Dedicated Worker global scope
 * (or mock Worker scope in Node unit tests).
 */
export function installSFrameWorkerHandlers(scope, { cryptoApi, now } = {}) {
  const processors = new Map(); // `${role}:${streamId}` -> processor

  function keyOf(role, streamId) {
    return `${role}:${streamId || 'default'}`;
  }

  function getOrCreateProcessor(role, streamId, replayWindowSize) {
    const id = streamId || 'default';
    const mapKey = keyOf(role, id);
    let proc = processors.get(mapKey);
    if (!proc) {
      proc = createSFrameProcessor({ role, streamId: id, cryptoApi, replayWindowSize, now });
      processors.set(mapKey, proc);
    }
    return proc;
  }

  function findProcessor(role, streamId) {
    if (role && streamId) return processors.get(keyOf(role, streamId)) ?? null;
    if (streamId) {
      return processors.get(keyOf('encrypt', streamId))
        ?? processors.get(keyOf('decrypt', streamId))
        ?? null;
    }
    if (role) {
      for (const proc of processors.values()) {
        if (proc.role === role) return proc;
      }
      return null;
    }
    if (processors.size === 1) {
      return processors.values().next().value;
    }
    return null;
  }

  scope.onrtctransform = event => {
    const transformer = event?.transformer;
    if (!transformer?.readable || !transformer?.writable) return;
    const opts = transformer.options ?? {};
    const role = opts.role;
    const streamId = typeof opts.streamId === 'string' && opts.streamId ? opts.streamId : 'default';
    if (role !== 'encrypt' && role !== 'decrypt') {
      // Fail closed: drain and drop every frame if an invalid role was supplied.
      const dropAll = new TransformStream({ transform() {} });
      transformer.readable.pipeThrough(dropAll).pipeTo(transformer.writable).catch(() => {});
      return;
    }
    const processor = getOrCreateProcessor(
      role,
      streamId,
      opts.replayWindowSize ?? SFRAME_DEFAULT_REPLAY_WINDOW,
    );
    const stream = new TransformStream({
      transform(frame, controller) {
        return processor.transformFrame(frame, controller);
      },
    });
    transformer.readable.pipeThrough(stream).pipeTo(transformer.writable).catch(() => {});
  };

  scope.onmessage = async event => {
    const msg = event?.data;
    if (!msg || typeof msg !== 'object') return;
    const reqId = msg.reqId ?? null;
    const reply = payload => {
      try {
        scope.postMessage(reqId !== null ? { ...payload, reqId } : payload);
      } catch {}
    };
    try {
      if (msg.type === 'ping') {
        reply({ type: 'pong', ok: true });
        return;
      }
      if (msg.type === 'set_key') {
        const role = msg.role;
        const streamId = typeof msg.streamId === 'string' && msg.streamId ? msg.streamId : 'default';
        if (role !== 'encrypt' && role !== 'decrypt') {
          throw new Error(`Invalid role in set_key: ${String(role)}.`);
        }
        const rawKey = asUint8Array(msg.baseKey, 'baseKey');
        const proc = getOrCreateProcessor(
          role,
          streamId,
          msg.replayWindowSize ?? SFRAME_DEFAULT_REPLAY_WINDOW,
        );
        const stats = role === 'encrypt'
          ? await proc.setEncryptKey({
              baseKey: rawKey,
              kid: msg.kid,
              epoch: msg.epoch ?? 0,
              initialCtr: msg.initialCtr ?? 0n,
              zeroizeInput: true,
            })
          : await proc.setDecryptKey({
              baseKey: rawKey,
              kid: msg.kid,
              epoch: msg.epoch ?? 0,
              retainPrevious: msg.retainPrevious ?? 1,
              zeroizeInput: true,
            });
        reply({ type: 'ack', ok: true, stats });
        return;
      }
      if (msg.type === 'set_paused') {
        const role = msg.role ?? 'encrypt';
        const streamId = typeof msg.streamId === 'string' && msg.streamId ? msg.streamId : 'default';
        if (role !== 'encrypt') {
          throw new Error(`Invalid role in set_paused: ${String(role)}.`);
        }
        const proc = getOrCreateProcessor(
          role,
          streamId,
          msg.replayWindowSize ?? SFRAME_DEFAULT_REPLAY_WINDOW,
        );
        const stats = proc.setPausedForRekey(Boolean(msg.paused));
        reply({ type: 'ack', ok: true, stats });
        return;
      }
      if (msg.type === 'renew_lease') {
        const role = msg.role ?? 'encrypt';
        const streamId = typeof msg.streamId === 'string' && msg.streamId ? msg.streamId : 'default';
        if (role !== 'encrypt') {
          throw new Error(`Invalid role in renew_lease: ${String(role)}.`);
        }
        const proc = getOrCreateProcessor(
          role,
          streamId,
          msg.replayWindowSize ?? SFRAME_DEFAULT_REPLAY_WINDOW,
        );
        const stats = msg.deadlineMs !== undefined
          ? proc.setLeaseDeadline(msg.deadlineMs)
          : proc.renewLease(msg.ttlMs);
        reply({ type: 'ack', ok: true, stats });
        return;
      }
      if (msg.type === 'evict_before_epoch') {
        const proc = findProcessor(msg.role, msg.streamId);
        const evicted = proc ? proc.evictKeysBeforeEpoch(msg.minEpoch) : 0;
        reply({ type: 'ack', ok: true, evicted, stats: proc ? proc.getStats() : null });
        return;
      }
      if (msg.type === 'clear_keys') {
        if (msg.streamId || msg.role) {
          const proc = findProcessor(msg.role, msg.streamId);
          proc?.clearKeys();
          if (msg.remove && proc) processors.delete(keyOf(proc.role, proc.streamId));
        } else {
          for (const proc of processors.values()) proc.clearKeys();
          if (msg.remove) processors.clear();
        }
        reply({ type: 'ack', ok: true });
        return;
      }
      if (msg.type === 'get_stats') {
        if (msg.streamId || msg.role) {
          const proc = findProcessor(msg.role, msg.streamId);
          reply({ type: 'stats', ok: true, stats: proc ? proc.getStats() : null });
        } else {
          const all = {};
          for (const [k, proc] of processors.entries()) all[k] = proc.getStats();
          const single = processors.size === 1 ? processors.values().next().value.getStats() : null;
          reply({ type: 'stats', ok: true, stats: single, streams: all });
        }
        return;
      }
      reply({ type: 'ack', ok: false, error: `Unknown SFrame worker message type: ${String(msg.type)}` });
    } catch (err) {
      reply({ type: 'ack', ok: false, error: String(err?.message ?? err) });
    }
  };

  return { processors };
}

// ---------------------------------------------------------------------------
// Authenticated ML-KEM-1024 + ML-DSA-87 SFrame Key Grants (`os.sframe-grant.v2`)
// ---------------------------------------------------------------------------

function buildGrantContextInfo({ streamId, listenerId, epoch, kid, ekHash, ctHash, reqNonce }) {
  return encodeCanonicalFields([
    streamId,
    listenerId,
    uint64ToBeBytes(epoch, 'epoch'),
    uint64ToBeBytes(kid, 'kid'),
    ekHash,
    ctHash,
    reqNonce,
  ]);
}

function buildGrantTranscript({ streamId, listenerId, epoch, kid, ekHash, ctHash, reqNonce, iv, wrappedKey }) {
  return encodeCanonicalFields([
    GRANT_DOMAIN_BYTES,
    SFRAME_CIPHER_SUITE_HEX,
    streamId,
    listenerId,
    uint64ToBeBytes(epoch, 'epoch'),
    uint64ToBeBytes(kid, 'kid'),
    ekHash,
    ctHash,
    reqNonce,
    iv,
    wrappedKey,
  ]);
}

async function deriveGrantKek(sharedSecret, contextInfo, usages, api) {
  const ikm = await api.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
  return api.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-384', salt: GRANT_DOMAIN_BYTES, info: contextInfo },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

function validateNonEmptyId(value, name, maxLen = 256) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLen) {
    throw new Error(`${name} must be a non-empty string (<= ${maxLen} chars).`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`${name} must not contain control characters.`);
    }
  }
}

/**
 * Create an ML-DSA-87-signed, ML-KEM-1024-wrapped SFrame `base_key` grant for one listener.
 *
 * Uses `HKDF-SHA-384(ss, salt="os.sframe-grant.v2", info=canonical_fields(...))[..32]`
 * + `AES-256-GCM(kek, random_12B_iv, aad=canonical_fields(...))`
 * + `ML-DSA-87.Sign(publisherSeed, transcript, ctx="os.sframe-grant.v2")`.
 */
export async function createSFrameKeyGrant({
  pqc,
  publisherSeed,
  signTranscript,
  streamId,
  listenerId,
  epoch,
  kid,
  listenerEk,
  reqNonce,
  baseKey,
  cryptoApi,
}) {
  const api = requireCrypto(cryptoApi);
  if (!pqc || typeof pqc.ml_kem_1024_encaps !== 'function') {
    throw new Error('pqc-tunnel WASM module with ml_kem_1024_encaps is required.');
  }
  validateNonEmptyId(streamId, 'streamId', 256);
  validateNonEmptyId(listenerId, 'listenerId', 128);
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new RangeError('epoch must be a non-negative safe integer.');
  }
  const kidVal = parseCanonicalDecimalU64(kid, 'kid');
  const ek = asUint8Array(listenerEk, 'listenerEk');
  if (ek.byteLength !== ML_KEM_1024_PK_LEN) {
    throw new RangeError(`listenerEk must be exactly ${ML_KEM_1024_PK_LEN} bytes (ML-KEM-1024).`);
  }
  const nonce = asUint8Array(reqNonce, 'reqNonce');
  if (nonce.byteLength < GRANT_NONCE_MIN_LEN || nonce.byteLength > GRANT_NONCE_MAX_LEN) {
    throw new RangeError(`reqNonce must be ${GRANT_NONCE_MIN_LEN}..${GRANT_NONCE_MAX_LEN} bytes.`);
  }
  const rawBaseKey = asUint8Array(baseKey, 'baseKey');
  if (rawBaseKey.byteLength !== SFRAME_BASE_KEY_LEN) {
    throw new RangeError(`baseKey must be exactly ${SFRAME_BASE_KEY_LEN} bytes.`);
  }

  let seedCopy = null;
  if (typeof signTranscript !== 'function') {
    if (typeof pqc.ml_dsa_87_sign !== 'function') {
      throw new Error('pqc-tunnel WASM module with ml_dsa_87_sign is required.');
    }
    const seed = asUint8Array(publisherSeed, 'publisherSeed');
    if (seed.byteLength !== ML_DSA_87_SEED_LEN) {
      throw new RangeError(`publisherSeed must be exactly ${ML_DSA_87_SEED_LEN} bytes (ML-DSA-87).`);
    }
    seedCopy = seed.slice();
  }

  const encap = pqc.ml_kem_1024_encaps(ek);
  const kemCt = asUint8Array(encap.ct, 'kem_ct');
  const ss = asUint8Array(encap.ss, 'ss');
  try {
    if (kemCt.byteLength !== ML_KEM_1024_CT_LEN || ss.byteLength !== ML_KEM_1024_SS_LEN) {
      throw new Error('Unexpected ML-KEM-1024 encapsulation output length.');
    }
    const [ekDigest, ctDigest] = await Promise.all([
      api.subtle.digest('SHA-384', ek),
      api.subtle.digest('SHA-384', kemCt),
    ]);
    const ekHash = new Uint8Array(ekDigest);
    const ctHash = new Uint8Array(ctDigest);
    const contextInfo = buildGrantContextInfo({
      streamId,
      listenerId,
      epoch,
      kid: kidVal,
      ekHash,
      ctHash,
      reqNonce: nonce,
    });
    const kek = await deriveGrantKek(ss, contextInfo, ['encrypt'], api);
    const iv = api.getRandomValues(new Uint8Array(GRANT_WRAP_IV_LEN));
    const wrappedBuf = await api.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: contextInfo, tagLength: SFRAME_TAG_LEN * 8 },
      kek,
      rawBaseKey,
    );
    const wrappedKey = new Uint8Array(wrappedBuf);
    const transcript = buildGrantTranscript({
      streamId,
      listenerId,
      epoch,
      kid: kidVal,
      ekHash,
      ctHash,
      reqNonce: nonce,
      iv,
      wrappedKey,
    });
    const sig = typeof signTranscript === 'function'
      ? asUint8Array(await signTranscript(transcript, GRANT_DOMAIN_BYTES), 'signature')
      : asUint8Array(pqc.ml_dsa_87_sign(seedCopy, transcript, GRANT_DOMAIN_BYTES), 'signature');
    if (sig.byteLength !== ML_DSA_87_SIG_LEN) {
      throw new Error(`Unexpected ML-DSA-87 signature length: ${sig.byteLength}.`);
    }
    return {
      type: 'sframe_key_grant',
      sframe_suite: SFRAME_CIPHER_SUITE_HEX,
      stream_id: streamId,
      listener_id: listenerId,
      key_epoch: epoch,
      kid: kidVal.toString(),
      req_nonce_b64: encodeBase64Url(nonce),
      kem_ct_b64: encodeBase64Url(kemCt),
      wrap_iv_b64: encodeBase64Url(iv),
      wrapped_key_b64: encodeBase64Url(wrappedKey),
      sig_b64: encodeBase64Url(sig),
    };
  } finally {
    ss.fill(0);
    if (seedCopy) seedCopy.fill(0);
  }
}

/**
 * Verify publisher ML-DSA-87 signature FIRST (strictly BEFORE ML-KEM-1024 decapsulation!),
 * verify stream/listener/nonce bindings, decapsulate `ss`, and unwrap the 32-byte SFrame `base_key`.
 */
export async function openSFrameKeyGrant({
  pqc,
  grant,
  pinnedPublisherPk,
  expectedStreamId,
  expectedListenerId,
  expectedReqNonce,
  listenerDkSeed,
  decapsulate,
  listenerEk,
  cryptoApi,
}) {
  const api = requireCrypto(cryptoApi);
  if (!pqc || typeof pqc.ml_dsa_87_verify !== 'function') {
    throw new Error('pqc-tunnel WASM module with ml_dsa_87_verify is required.');
  }
  if (!grant || typeof grant !== 'object' || Array.isArray(grant)) {
    throw new Error('SFrame key grant must be an object.');
  }
  if (grant.type !== 'sframe_key_grant') {
    throw new Error(`Unexpected SFrame grant type: ${String(grant.type)}.`);
  }
  if (grant.sframe_suite !== SFRAME_CIPHER_SUITE_HEX) {
    throw new Error(`Unsupported SFrame suite in grant: ${String(grant.sframe_suite)}.`);
  }
  validateNonEmptyId(expectedStreamId, 'expectedStreamId', 256);
  validateNonEmptyId(expectedListenerId, 'expectedListenerId', 128);
  if (grant.stream_id !== expectedStreamId) {
    throw new Error('SFrame key grant stream_id mismatch.');
  }
  if (grant.listener_id !== expectedListenerId) {
    throw new Error('SFrame key grant listener_id mismatch.');
  }
  if (typeof grant.key_epoch !== 'number' || !Number.isSafeInteger(grant.key_epoch) || grant.key_epoch < 0) {
    throw new Error('SFrame key grant has invalid key_epoch.');
  }
  const kidVal = parseCanonicalDecimalU64(grant.kid, 'grant.kid');
  const pubPk = asUint8Array(pinnedPublisherPk, 'pinnedPublisherPk');
  if (pubPk.byteLength !== ML_DSA_87_PK_LEN) {
    throw new RangeError(`pinnedPublisherPk must be exactly ${ML_DSA_87_PK_LEN} bytes (ML-DSA-87).`);
  }
  const ek = asUint8Array(listenerEk, 'listenerEk');
  if (ek.byteLength !== ML_KEM_1024_PK_LEN) {
    throw new RangeError(`listenerEk must be exactly ${ML_KEM_1024_PK_LEN} bytes (ML-KEM-1024).`);
  }
  const wantNonce = asUint8Array(expectedReqNonce, 'expectedReqNonce');
  if (wantNonce.byteLength < GRANT_NONCE_MIN_LEN || wantNonce.byteLength > GRANT_NONCE_MAX_LEN) {
    throw new RangeError(`expectedReqNonce must be ${GRANT_NONCE_MIN_LEN}..${GRANT_NONCE_MAX_LEN} bytes.`);
  }

  const reqNonce = decodeBase64UrlStrict(grant.req_nonce_b64, 'req_nonce_b64');
  if (!constantTimeEqual(reqNonce, wantNonce)) {
    throw new Error('SFrame key grant req_nonce mismatch.');
  }
  const kemCt = decodeBase64UrlStrict(grant.kem_ct_b64, 'kem_ct_b64');
  if (kemCt.byteLength !== ML_KEM_1024_CT_LEN) {
    throw new Error(`Invalid ML-KEM-1024 ciphertext length: ${kemCt.byteLength}.`);
  }
  const iv = decodeBase64UrlStrict(grant.wrap_iv_b64, 'wrap_iv_b64');
  if (iv.byteLength !== GRANT_WRAP_IV_LEN) {
    throw new Error(`Invalid SFrame grant wrap IV length: ${iv.byteLength}.`);
  }
  const wrappedKey = decodeBase64UrlStrict(grant.wrapped_key_b64, 'wrapped_key_b64');
  if (wrappedKey.byteLength !== GRANT_WRAPPED_KEY_LEN) {
    throw new Error(`Invalid SFrame grant wrapped key length: ${wrappedKey.byteLength}.`);
  }
  const sig = decodeBase64UrlStrict(grant.sig_b64, 'sig_b64');
  if (sig.byteLength !== ML_DSA_87_SIG_LEN) {
    throw new Error(`Invalid ML-DSA-87 signature length: ${sig.byteLength}.`);
  }

  const [ekDigest, ctDigest] = await Promise.all([
    api.subtle.digest('SHA-384', ek),
    api.subtle.digest('SHA-384', kemCt),
  ]);
  const ekHash = new Uint8Array(ekDigest);
  const ctHash = new Uint8Array(ctDigest);
  const transcript = buildGrantTranscript({
    streamId: expectedStreamId,
    listenerId: expectedListenerId,
    epoch: grant.key_epoch,
    kid: kidVal,
    ekHash,
    ctHash,
    reqNonce,
    iv,
    wrappedKey,
  });

  // Security invariant: authenticate publisher signature BEFORE decapsulating!
  const sigOk = pqc.ml_dsa_87_verify(pubPk, transcript, GRANT_DOMAIN_BYTES, sig);
  if (sigOk !== true) {
    throw new Error('SFrame key grant ML-DSA-87 signature verification failed.');
  }

  let dkCopy = null;
  let ss = null;
  try {
    if (typeof decapsulate === 'function') {
      ss = asUint8Array(await decapsulate(kemCt), 'ss');
    } else {
      if (typeof pqc.ml_kem_1024_decaps !== 'function') {
        throw new Error('pqc-tunnel WASM module with ml_kem_1024_decaps is required.');
      }
      const dkSeed = asUint8Array(listenerDkSeed, 'listenerDkSeed');
      if (dkSeed.byteLength !== ML_KEM_1024_DK_SEED_LEN) {
        throw new RangeError(`listenerDkSeed must be exactly ${ML_KEM_1024_DK_SEED_LEN} bytes (ML-KEM-1024).`);
      }
      dkCopy = dkSeed.slice();
      ss = asUint8Array(pqc.ml_kem_1024_decaps(dkCopy, kemCt), 'ss');
    }
    if (ss.byteLength !== ML_KEM_1024_SS_LEN) {
      throw new Error('Unexpected ML-KEM-1024 shared secret length.');
    }
    const contextInfo = buildGrantContextInfo({
      streamId: expectedStreamId,
      listenerId: expectedListenerId,
      epoch: grant.key_epoch,
      kid: kidVal,
      ekHash,
      ctHash,
      reqNonce,
    });
    const kek = await deriveGrantKek(ss, contextInfo, ['decrypt'], api);
    const baseBuf = await api.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: contextInfo, tagLength: SFRAME_TAG_LEN * 8 },
      kek,
      wrappedKey,
    );
    const baseKey = new Uint8Array(baseBuf);
    if (baseKey.byteLength !== SFRAME_BASE_KEY_LEN) {
      baseKey.fill(0);
      throw new Error(`Invalid unwrapped SFrame base_key length: ${baseKey.byteLength}.`);
    }
    return {
      baseKey,
      epoch: grant.key_epoch,
      kid: kidVal,
      streamId: expectedStreamId,
      listenerId: expectedListenerId,
      cipherSuite: SFRAME_CIPHER_SUITE_HEX,
    };
  } finally {
    if (ss) ss.fill(0);
    if (dkCopy) dkCopy.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Fail-Closed WebRTC `RTCRtpScriptTransform` & `audio/red` Helpers
// ---------------------------------------------------------------------------

/**
 * Fail closed if W3C `RTCRtpScriptTransform` is unavailable in this browser.
 * Never fall back to unencrypted WebRTC audio.
 */
export function assertRtpScriptTransformSupported(globalObj = globalThis) {
  if (typeof globalObj?.RTCRtpScriptTransform !== 'function') {
    throw new Error(
      'Live audio E2EE requires RTCRtpScriptTransform (RFC 9605 SFrame 0x0005); refusing unencrypted WebRTC audio.',
    );
  }
}

/**
 * Strip `audio/red` (RFC 2198 redundancy) from `m=audio` sections of an SDP offer/answer
 * as defense-in-depth alongside `transceiver.setCodecPreferences(...)`.
 *
 * Redundant audio encoding breaks per-frame SFrame framing unless applied post-SFrame;
 * disabling `audio/red` guarantees clean Opus packetization inside RFC 9605 SFrame frames.
 */
export function stripAudioRedFromSdp(sdp) {
  if (typeof sdp !== 'string') {
    throw new TypeError('SDP must be a string.');
  }
  const eol = sdp.includes('\r\n') ? '\r\n' : '\n';
  const hadTrailingEol = sdp.endsWith('\n');
  const lines = sdp.split(/\r?\n/);
  if (hadTrailingEol && lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }

  // Partition into session header + per-media `m=` sections.
  const sections = [];
  let current = { isAudio: false, lines: [] };
  for (const line of lines) {
    if (line.startsWith('m=')) {
      sections.push(current);
      current = { isAudio: line.startsWith('m=audio '), lines: [line] };
    } else {
      current.lines.push(line);
    }
  }
  sections.push(current);

  const out = [];
  for (const section of sections) {
    if (!section.isAudio) {
      out.push(...section.lines);
      continue;
    }
    const redPts = new Set();
    for (const line of section.lines) {
      const match = /^a=rtpmap:(\d+)\s+red(?:\/|\s|$)/i.exec(line);
      if (match) redPts.add(match[1]);
    }
    if (redPts.size === 0) {
      out.push(...section.lines);
      continue;
    }
    for (let i = 0; i < section.lines.length; i++) {
      const line = section.lines[i];
      if (i === 0) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 4) {
          const head = parts.slice(0, 3);
          const kept = parts.slice(3).filter(pt => !redPts.has(pt));
          if (kept.length === 0) {
            throw new Error('Refusing SDP audio section that contains only audio/red codecs.');
          }
          out.push([...head, ...kept].join(' '));
        } else {
          out.push(line);
        }
        continue;
      }
      const attrMatch = /^a=(?:rtpmap|fmtp|rtcp-fb):(\d+)(?:\s|$)/i.exec(line);
      if (attrMatch && redPts.has(attrMatch[1])) {
        continue;
      }
      out.push(line);
    }
  }
  return out.join(eol) + (hadTrailingEol ? eol : '');
}

/**
 * Filter `audio/red` out of `transceiver.setCodecPreferences(...)` when supported.
 * Returns `true` if preferences were applied, `false` if the API is unsupported.
 */
export function disableAudioRedOnTransceiver(transceiver, kind = 'sender', globalObj = globalThis) {
  if (!transceiver || typeof transceiver.setCodecPreferences !== 'function') {
    return false;
  }
  const ctor = kind === 'receiver' ? globalObj?.RTCRtpReceiver : globalObj?.RTCRtpSender;
  if (typeof ctor?.getCapabilities !== 'function') {
    return false;
  }
  const caps = ctor.getCapabilities('audio');
  if (!Array.isArray(caps?.codecs) || caps.codecs.length === 0) {
    return false;
  }
  const filtered = caps.codecs.filter(
    codec => typeof codec?.mimeType === 'string' && codec.mimeType.toLowerCase() !== 'audio/red',
  );
  if (filtered.length === 0) {
    throw new Error('No non-RED audio codecs available for SFrame WebRTC transceiver.');
  }
  transceiver.setCodecPreferences(filtered);
  return true;
}

/**
 * Generate a fresh 32-byte random SFrame `base_key` and non-zero random 64-bit `kid`.
 */
export function generateSFrameEpochKey({ avoidKid = null, cryptoApi } = {}) {
  const api = requireCrypto(cryptoApi);
  const baseKey = api.getRandomValues(new Uint8Array(SFRAME_BASE_KEY_LEN));
  const kidBuf = new Uint8Array(8);
  const view = new DataView(kidBuf.buffer);
  let kid = 0n;
  do {
    api.getRandomValues(kidBuf);
    kid = view.getBigUint64(0, false);
  } while (kid === 0n || (avoidKid !== null && kid === avoidKid));
  return { baseKey, kid };
}

// Auto-register Dedicated Worker handlers when loaded as a Web Worker (`dist/sframe-transform.js`).
const isDedicatedWorker = typeof WorkerGlobalScope !== 'undefined'
  && typeof self !== 'undefined'
  && self instanceof WorkerGlobalScope
  && typeof self.postMessage === 'function';

if (isDedicatedWorker) {
  installSFrameWorkerHandlers(self);
}
