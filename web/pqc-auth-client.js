// Lazy-loaded CNSA 2.0 / pure-PQC Cloud authentication, zero-knowledge vault custody
// orchestrator, and RFC 9964 Service Account key generation.
//
// Security invariants (Wave C + Codex Remediation):
// - NEVER statically imports `/pqc-auth.js` or `/pqc_auth_bg.wasm`; loads lazily on first call.
// - NEVER sends raw user passwords to `/api/cloud-auth/login`, `/register`, `/enroll-vault`,
//   `/password`, `/sudo`, or `/recover/*` (only `bootstrap-root` sends the one-time
//   `bootstrap_secret`, strictly separate from the independent `rootPassword` used for key derivation).
// - Codex H4: Plaintext `UserSecretBundle` seeds NEVER cross to the main page (neither as base64
//   strings nor as raw typed arrays). All seed generation-for-custody, unwrap, constant-time PK
//   verification, and split-share IDB reload wrap/unwrap execute strictly inside the dedicated
//   client-kernel Worker (`web/kernel/vault-host.js`).
// - Codex H5: Monotonic custody epoch, Worker-first lock erasure with explicit `workerAck`, and
//   cross-tab revocation over `BroadcastChannel('os-vault-sync')`.
// - Codex H6: Authoritative in-memory strict volatile flag, serialized IDB persistence, read-only
//   `GET /api/cloud-auth/unlock-share` on reload, and explicit `POST { create: true }` only when
//   `!strictVolatile`.
// - Codex H3 & L1: Strictly verifies server-echoed `(user_id, key_version, pw_wrapped_keys,
//   ml_kem_1024_pk_b64, ml_dsa_87_pk_b64)` before custody installation, and NEVER reports
//   `unlocked: true` unless the dedicated Worker explicitly returned `workerAck === true`.

export const ROOT_USER_ID = 'u-root-0000000000000000000000000000';
export const VAULT_IDB_NAME = 'os-pqc-vault-v3';
export const VAULT_IDB_STORE = 'vault';
export const STRICT_VOLATILE_STORAGE_KEY = 'os-pqc-vault-strict-volatile';
export const RELOAD_WRAP_DOMAIN = 'os.reload-wrap.v3';
export const DEFAULT_IDLE_LOCK_MS = 30 * 60 * 1000;
export const VAULT_SYNC_CHANNEL = 'os-vault-sync';
export const MAX_ROTATION_HANDOFF_BATCH = 256;
export const MAX_ROTATION_HANDOFF_BATCH_BYTES = 768 * 1024;
export const ROTATE_HANDOFFS_DIGEST_PREFIX = 'os.pqc.rotate-handoffs.v1\0';
export const ROTATE_HANDOFF_ITEM_DIGEST_PREFIX = 'os.pqc.rotate-handoff-item.v1\0';
export const ROTATE_STAGED_DIGESTS_PREFIX = 'os.pqc.rotate-staged-digests.v1\0';
export const ROTATE_PAYLOAD_BOUND_PREFIX = 'os.pqc.rotate-payload-bound.v3\0';
export const RECOVERY_KEY_VERIFIED_STORAGE_PREFIX = 'os-pqc-recovery-verified:';
export const CLOUD_USERNAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
export const RESERVED_CLOUD_USERNAMES = Object.freeze([
  'root',
  'admin',
  'administrator',
  'system',
  'sysadmin',
  'operator',
  'official',
  'support',
  'security',
  'guest',
  'nobody',
]);
const RESERVED_CLOUD_USERNAMES_SET = new Set(RESERVED_CLOUD_USERNAMES);

const HEX32_LOWER = /^[0-9a-f]{32}$/;
const HEX64_ANY = /^[0-9a-fA-F]{64}$/;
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
const VAULT_WORKER_V = typeof __OS_VAULT_WORKER_V__ === 'string' && __OS_VAULT_WORKER_V__
  ? `?v=${__OS_VAULT_WORKER_V__}` : '';
const VAULT_PROTOCOL_VERSION = 2;

let pqcAuthPromise = null;
// Codex H6: Authoritative in-memory strict volatile overrides so a failed `localStorage.setItem`
// can NEVER silently revert to persistence on the next `isStrictVolatileMode()` read.
let defaultStrictVolatileOverride = null;
const storageStrictVolatileOverrides = new WeakMap();

// Codex H5: Client-side monotonic custody epoch for fencing concurrent async unlocks/restores.
let clientCustodyEpoch = 0;

let idleLockTimer = null;
let idleLockMsActive = DEFAULT_IDLE_LOCK_MS;
let idleLockContext = null;
let activityListenersInstalled = false;

function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node) && typeof window === 'undefined';
}

function isBrowserRuntime(options = {}) {
  return options?.forceBrowserMode === true || typeof window !== 'undefined';
}

function wrapRawWorkerPort(worker) {
  let nextId = 0;
  const pending = new Map();
  let closed = false;

  const failAll = err => {
    for (const entry of pending.values()) entry.reject(err);
    pending.clear();
  };

  worker.onmessage = ({ data }) => {
    if (!data || data.v !== VAULT_PROTOCOL_VERSION || data.id == null) return;
    const entry = pending.get(data.id);
    if (!entry) return;
    pending.delete(data.id);
    if (data.err) {
      const err = new Error(data.err.message ?? data.err.detail ?? data.err.errno ?? 'Vault worker RPC failed');
      Object.assign(err, data.err);
      entry.reject(err);
    } else {
      entry.resolve(data.ok);
    }
  };
  worker.onerror = event => {
    failAll(Object.assign(new Error(event?.message || 'Dedicated vault Worker failed.'), { errno: 'EIO' }));
  };

  return {
    request(type, args = {}) {
      if (closed) {
        return Promise.reject(Object.assign(new Error('Dedicated vault Worker is closed.'), { errno: 'EIO' }));
      }
      const id = ++nextId;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        try {
          worker.postMessage({ v: VAULT_PROTOCOL_VERSION, id, type, args });
        } catch (err) {
          pending.delete(id);
          reject(err);
        }
      });
    },
    async close() {
      if (closed) return;
      try {
        await Promise.race([
          this.request('vault_lock', { reason: 'lock', wipeIdb: false, broadcast: false }),
          new Promise(r => setTimeout(r, 1000)),
        ]);
      } catch { /* best-effort RAM zeroize before terminate */ }
      closed = true;
      failAll(Object.assign(new Error('Dedicated vault Worker terminated.'), { errno: 'ECANCELED' }));
      try { worker.terminate?.(); } catch {}
    },
  };
}

/**
 * Codex H4: Execute vault-secret cryptography strictly inside a dedicated Worker.
 * - Uses `options.kernelPort` when supplied (desktop / Stage 0).
 * - Otherwise, in browser contexts (`typeof window !== 'undefined'`) or when `options.createVaultWorker`
 *   is provided, spawns a short-lived dedicated `new Worker('/vault-worker.js')`, zeroizes its RAM,
 *   and terminates it in `finally`. Fails closed if no dedicated Worker is available!
 * - In Node CLI contexts (`typeof window === 'undefined'`, e.g. `scripts/seed.mjs`), passes `null`
 *   so CLI tooling continues to operate.
 */
async function withVaultWorkerPort(options, fn, { allowNodeFallback = true } = {}) {
  if (options?.kernelPort) {
    return fn(options.kernelPort, { ephemeral: false });
  }
  const hasCustomFactory = typeof options?.createVaultWorker === 'function';
  if (hasCustomFactory || isBrowserRuntime(options)) {
    let port;
    if (hasCustomFactory) {
      const created = await options.createVaultWorker(options);
      if (created && typeof created.request === 'function') {
        port = created;
      } else if (created && typeof created.postMessage === 'function') {
        port = wrapRawWorkerPort(created);
      } else {
        throw new Error('Dedicated vault Worker factory did not return a valid Worker or port.');
      }
    } else {
      const WorkerCtor = options?.Worker ?? (typeof globalThis.Worker === 'function' ? globalThis.Worker : null);
      if (typeof WorkerCtor !== 'function') {
        throw new Error(
          'Dedicated Worker is unavailable for PQC vault cryptography; refusing main-thread vault secret execution (Codex H4).',
        );
      }
      const prefix = typeof options?.assetPrefix === 'string' ? options.assetPrefix : releaseAssetPrefix();
      const workerUrl = options?.vaultWorkerUrl ?? `${prefix}/vault-worker.js${prefix ? '' : VAULT_WORKER_V}`;
      const worker = new WorkerCtor(workerUrl);
      port = wrapRawWorkerPort(worker);
    }
    try {
      return await fn(port, { ephemeral: true });
    } finally {
      if (typeof port.close === 'function') {
        await port.close().catch(() => {});
      } else if (typeof port.terminate === 'function') {
        try { port.terminate(); } catch {}
      }
    }
  }
  if (!allowNodeFallback) {
    throw new Error(
      'PQC vault operation requires an active dedicated kernel Worker port or dedicated Worker (main-thread vault unwrap is disabled).',
    );
  }
  return fn(null, { ephemeral: false });
}

async function notifySessionSync(port, eventType, userId, options = {}, meta = {}) {
  const uidStr = typeof userId === 'string' && userId ? userId : null;
  const numericUid = typeof meta?.uid === 'number' && Number.isInteger(meta.uid) && meta.uid >= 0 ? meta.uid : null;
  const cloudUser = typeof (meta?.cloud_user ?? meta?.cloudUser) === 'string'
    ? String(meta.cloud_user ?? meta.cloudUser).trim()
    : '';
  const sessionPreserved = typeof meta?.sessionPreserved === 'boolean' ? meta.sessionPreserved : undefined;
  const extra = {
    ...(numericUid !== null ? { uid: numericUid } : {}),
    ...(cloudUser ? { cloud_user: cloudUser, cloudUser } : {}),
    ...(sessionPreserved !== undefined ? { sessionPreserved } : {}),
  };
  if (port) {
    try {
      const res = await port.request('vault_notify_session_event', {
        type: eventType,
        ...(uidStr ? { userId: uidStr, user_id: uidStr } : {}),
        ...extra,
      });
      if (res?.broadcasted === true) return true;
    } catch { /* fall through to page BroadcastChannel */ }
  }
  broadcastVaultSync({
    type: eventType,
    ...(uidStr ? { user_id: uidStr, userId: uidStr } : { user_id: null, userId: null }),
    ...extra,
  }, options);
  return true;
}

/**
 * Production page handler for Worker `vault-session-invalidated` events (Codex New High 1).
 * Updates local page/UI state and ensures local kernel credentials are detached WITHOUT
 * rebroadcasting `vault-logout` back onto `BroadcastChannel('os-vault-sync')`.
 */
export function handleVaultSessionInvalidatedEvent(info, {
  purgeAllPendingSaKeys,
  dismissOneTimeSecretDialogs,
  setCloudSignedIn,
  cloudStatus,
  cloudSignOutKernel,
  dispatchCloudChanged,
  onChanged,
} = {}) {
  const isRemote = info?.remote === true || info?.suppressBroadcast === true;
  purgeAllPendingSaKeys?.();
  dismissOneTimeSecretDialogs?.();
  if (info?.type === 'vault-locked' || info?.vaultLockedOnly === true) {
    // Codex H1: Sibling vault-lock purges pending SA keys and dismisses secret dialogs
    // immediately without detaching `/mnt/cloud`!
    onChanged?.();
    return Promise.resolve({ vaultLocked: true });
  }
  setCloudSignedIn?.(false);
  const finish = detached => {
    dispatchCloudChanged?.(detached);
    onChanged?.();
    return detached;
  };
  if (isRemote && info?.kernelDetached === true) {
    return Promise.resolve()
      .then(() => cloudStatus?.())
      .catch(() => ({ signed_in: false }))
      .then(st => finish(st ?? { signed_in: false }));
  }
  return Promise.resolve()
    .then(() => cloudSignOutKernel?.(isRemote ? { remote: true, suppressBroadcast: true } : undefined))
    .catch(() => ({ signed_in: false }))
    .then(detached => finish(detached ?? { signed_in: false }));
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

function assertU32(value, label) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error(`${label} must be an unsigned 32-bit integer.`);
  }
  return value >>> 0;
}

function toValidatedByteArray(value, label) {
  if (value instanceof Uint8Array) return value;
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be a byte array or Uint8Array.`);
  }
  const out = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) {
    const b = value[i];
    if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > 255) {
      throw new Error(`${label}[${i}] must be an integer byte in 0..=255.`);
    }
    out[i] = b;
  }
  return out;
}

function createCanonicalByteWriter() {
  const parts = [];
  let total = 0;
  const pushRaw = bytes => {
    parts.push(bytes);
    total += bytes.byteLength;
  };
  const pushU32 = (n, label = 'u32') => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, assertU32(n, label), false);
    pushRaw(b);
  };
  const pushLp = (bytes, label = 'bytes') => {
    pushU32(bytes.byteLength, `${label}.length`);
    pushRaw(bytes);
  };
  const pushLpUtf8 = (str, label) => {
    if (typeof str !== 'string') {
      throw new Error(`${label} must be a string.`);
    }
    pushLp(utf8.encode(str), label);
  };
  const finish = () => {
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.byteLength;
    }
    return out;
  };
  return { pushRaw, pushU32, pushLp, pushLpUtf8, finish };
}

function appendRotateHandoffItem(writer, h, label) {
  if (!h || typeof h !== 'object') {
    throw new Error(`${label} must be an object.`);
  }
  writer.pushLpUtf8(h.tenant ?? '', `${label}.tenant`);
  writer.pushLpUtf8(h.volume_id, `${label}.volume_id`);
  const u = h.update;
  if (!u || typeof u !== 'object') {
    throw new Error(`${label}.update must be an object.`);
  }
  if (typeof u.origin_lineage_id !== 'string' || !HEX32_LOWER.test(u.origin_lineage_id)) {
    throw new Error(`${label}.update.origin_lineage_id must be a lowercase 32-hex string.`);
  }
  writer.pushLpUtf8(u.origin_lineage_id, `${label}.update.origin_lineage_id`);
  writer.pushU32(u.new_key_epoch, `${label}.update.new_key_epoch`);
  const sealed = toValidatedByteArray(u.sealed_keyring ?? [], `${label}.update.sealed_keyring`);
  writer.pushLp(sealed, `${label}.update.sealed_keyring`);
  if (!Array.isArray(u.wraps)) {
    throw new Error(`${label}.update.wraps must be an array.`);
  }
  writer.pushU32(u.wraps.length, `${label}.update.wraps.length`);
  for (let j = 0; j < u.wraps.length; j++) {
    const w = u.wraps[j];
    if (!w || typeof w !== 'object') {
      throw new Error(`${label}.update.wraps[${j}] must be an object.`);
    }
    writer.pushLpUtf8(w.recipient_kid_hex, `${label}.update.wraps[${j}].recipient_kid_hex`);
    writer.pushLpUtf8(w.granter_kid_hex, `${label}.update.wraps[${j}].granter_kid_hex`);
    if (typeof w.origin_lineage_id !== 'string' || !HEX32_LOWER.test(w.origin_lineage_id)) {
      throw new Error(`${label}.update.wraps[${j}].origin_lineage_id must be a lowercase 32-hex string.`);
    }
    writer.pushLpUtf8(w.origin_lineage_id, `${label}.update.wraps[${j}].origin_lineage_id`);
    writer.pushU32(w.key_epoch, `${label}.update.wraps[${j}].key_epoch`);
    writer.pushLpUtf8(w.wrap_json, `${label}.update.wraps[${j}].wrap_json`);
  }
}

/**
 * Encode the canonical wire preimage for `rotate-identity` `volume_handoffs` SHA-384 binding
 * (Wave E Round-3, shared byte-for-byte with `crates/worker/src/auth.rs` & `api.rs`).
 */
export function encodeRotateVolumeHandoffsPreimage(handoffs = []) {
  if (!Array.isArray(handoffs)) {
    throw new Error('handoffs must be an array.');
  }
  assertU32(handoffs.length, 'handoffs.length');
  const writer = createCanonicalByteWriter();
  writer.pushRaw(utf8.encode(ROTATE_HANDOFFS_DIGEST_PREFIX));
  writer.pushU32(handoffs.length, 'handoffs.length');
  for (let i = 0; i < handoffs.length; i++) {
    appendRotateHandoffItem(writer, handoffs[i], `handoffs[${i}]`);
  }
  return writer.finish();
}

/**
 * Compute raw 48-byte `SHA-384` digest of the canonical `volume_handoffs` array.
 */
export async function computeRotateVolumeHandoffsSha384(handoffs = [], cryptoApi = undefined) {
  const api = getCrypto(cryptoApi);
  if (typeof api?.subtle?.digest !== 'function') {
    throw new Error('WebCrypto SHA-384 digest is unavailable.');
  }
  const preimage = encodeRotateVolumeHandoffsPreimage(handoffs);
  return new Uint8Array(await api.subtle.digest('SHA-384', preimage));
}

/**
 * Compute lowercase 96-hex `SHA-384` digest of the canonical `volume_handoffs` array.
 */
export async function computeRotateVolumeHandoffsSha384Hex(handoffs = [], cryptoApi = undefined) {
  return bytesToHex(await computeRotateVolumeHandoffsSha384(handoffs, cryptoApi));
}

/**
 * Encode the canonical wire preimage for a single pre-staged rotation handoff item
 * (`os.pqc.rotate-handoff-item.v1\0`, 30-byte prefix, shared byte-for-byte with Worker/DO).
 */
export function encodeSingleRotateHandoffPreimage(h) {
  const writer = createCanonicalByteWriter();
  writer.pushRaw(utf8.encode(ROTATE_HANDOFF_ITEM_DIGEST_PREFIX));
  appendRotateHandoffItem(writer, h, 'handoff');
  return writer.finish();
}

/**
 * Compute lowercase 96-hex `SHA-384` digest of a single rotation handoff item.
 */
export async function computeSingleRotateHandoffSha384Hex(h, cryptoApi = undefined) {
  const api = getCrypto(cryptoApi);
  if (typeof api?.subtle?.digest !== 'function') {
    throw new Error('WebCrypto SHA-384 digest is unavailable.');
  }
  const preimage = encodeSingleRotateHandoffPreimage(h);
  const digest = new Uint8Array(await api.subtle.digest('SHA-384', preimage));
  return bytesToHex(digest);
}

/**
 * Encode the canonical wire preimage for `staged_handoff_digests`
 * (`os.pqc.rotate-staged-digests.v1\0`, 32-byte prefix, shared byte-for-byte with Worker/DO).
 */
export function encodeRotateStagedDigestsPreimage(digests = []) {
  if (!Array.isArray(digests)) {
    throw new Error('stagedDigests must be an array.');
  }
  assertU32(digests.length, 'stagedDigests.length');
  const writer = createCanonicalByteWriter();
  writer.pushRaw(utf8.encode(ROTATE_STAGED_DIGESTS_PREFIX));
  writer.pushU32(digests.length, 'stagedDigests.length');
  for (let i = 0; i < digests.length; i++) {
    const d = digests[i];
    if (!d || typeof d !== 'object') {
      throw new Error(`stagedDigests[${i}] must be an object.`);
    }
    writer.pushLpUtf8(d.tenant ?? '', `stagedDigests[${i}].tenant`);
    writer.pushLpUtf8(d.volume_id, `stagedDigests[${i}].volume_id`);
    if (typeof d.handoff_sha384_hex !== 'string' || !HEX96.test(d.handoff_sha384_hex)) {
      throw new Error(`stagedDigests[${i}].handoff_sha384_hex must be a lowercase 96-hex string.`);
    }
    writer.pushLpUtf8(d.handoff_sha384_hex, `stagedDigests[${i}].handoff_sha384_hex`);
  }
  return writer.finish();
}

/**
 * Compute raw 48-byte `SHA-384` digest of the canonical `staged_handoff_digests` array.
 */
export async function computeRotateStagedDigestsSha384(digests = [], cryptoApi = undefined) {
  const api = getCrypto(cryptoApi);
  if (typeof api?.subtle?.digest !== 'function') {
    throw new Error('WebCrypto SHA-384 digest is unavailable.');
  }
  const preimage = encodeRotateStagedDigestsPreimage(digests);
  return new Uint8Array(await api.subtle.digest('SHA-384', preimage));
}

/**
 * Compute lowercase 96-hex `SHA-384` digest of the canonical `staged_handoff_digests` array.
 */
export async function computeRotateStagedDigestsSha384Hex(digests = [], cryptoApi = undefined) {
  return bytesToHex(await computeRotateStagedDigestsSha384(digests, cryptoApi));
}

/**
 * Bind canonical inline `handoffs_sha384` AND `staged_digests_sha384` into the base
 * `rotate-identity` payload digest:
 * `SHA-384("os.pqc.rotate-payload-bound.v3\0" || base_payload_sha384[48] || handoffs_sha384[48] || staged_digests_sha384[48])`,
 * encoded as unpadded base64url.
 */
export async function computeBoundRotateIdentityPayloadSha384B64(
  basePayloadSha384B64,
  inlineHandoffs = [],
  stagedDigests = [],
  cryptoApi = undefined,
) {
  const api = getCrypto(cryptoApi);
  if (typeof api?.subtle?.digest !== 'function') {
    throw new Error('WebCrypto SHA-384 digest is unavailable.');
  }
  const baseBytes = decodeBase64Url(basePayloadSha384B64);
  if (baseBytes.byteLength !== 48) {
    throw new Error(`base payload_sha384 must be 48 bytes, got ${baseBytes.byteLength}.`);
  }
  const [handoffsSha384, stagedDigestsSha384] = await Promise.all([
    computeRotateVolumeHandoffsSha384(inlineHandoffs, api),
    computeRotateStagedDigestsSha384(stagedDigests, api),
  ]);
  const prefix = utf8.encode(ROTATE_PAYLOAD_BOUND_PREFIX);
  const preimage = new Uint8Array(prefix.byteLength + 48 + 48 + 48);
  preimage.set(prefix, 0);
  preimage.set(baseBytes, prefix.byteLength);
  preimage.set(handoffsSha384, prefix.byteLength + 48);
  preimage.set(stagedDigestsSha384, prefix.byteLength + 96);
  const bound = new Uint8Array(await api.subtle.digest('SHA-384', preimage));
  return encodeBase64Url(bound);
}

const ROTATION_HANDOFF_BATCH_WRAPPER_BYTES = utf8.encode('{"handoffs":[]}').byteLength;

/**
 * Partition rotation handoffs into ordered batches where EVERY batch satisfies BOTH:
 * - `chunk.length <= maxItems` (default 256)
 * - UTF-8 JSON byte length of `{ handoffs: chunk }` `<= maxBytes` (default 768 KiB)
 */
export function chunkRotationHandoffs(
  handoffs = [],
  {
    maxItems = MAX_ROTATION_HANDOFF_BATCH,
    maxBytes = MAX_ROTATION_HANDOFF_BATCH_BYTES,
  } = {},
) {
  if (!Array.isArray(handoffs)) {
    throw new Error('handoffs must be an array.');
  }
  if (!Number.isInteger(maxItems) || maxItems < 1) {
    throw new Error('maxItems must be a positive integer.');
  }
  if (!Number.isInteger(maxBytes) || maxBytes <= ROTATION_HANDOFF_BATCH_WRAPPER_BYTES) {
    throw new Error('maxBytes must exceed rotation handoff batch wrapper overhead.');
  }
  const chunks = [];
  let cur = [];
  let curBytes = ROTATION_HANDOFF_BATCH_WRAPPER_BYTES;
  for (let i = 0; i < handoffs.length; i++) {
    const h = handoffs[i];
    const itemBytes = utf8.encode(JSON.stringify(h)).byteLength;
    if (ROTATION_HANDOFF_BATCH_WRAPPER_BYTES + itemBytes > maxBytes) {
      throw Object.assign(
        new Error(
          `Single volume rotation handoff for '${h?.volume_id ?? i}' (${ROTATION_HANDOFF_BATCH_WRAPPER_BYTES + itemBytes} JSON bytes) exceeds max batch limit of ${maxBytes} bytes.`,
        ),
        { errno: 'E2BIG', code: 'handoff_item_too_large' },
      );
    }
    const nextBytes = curBytes + (cur.length > 0 ? 1 : 0) + itemBytes;
    if (cur.length > 0 && (cur.length >= maxItems || nextBytes > maxBytes)) {
      chunks.push(cur);
      cur = [h];
      curBytes = ROTATION_HANDOFF_BATCH_WRAPPER_BYTES + itemBytes;
    } else {
      cur.push(h);
      curBytes = nextBytes;
    }
  }
  if (cur.length > 0) {
    chunks.push(cur);
  }
  return chunks;
}

function verifyServerStagedHandoffDigests(batchBody, chunkDigests, { requireStage = false } = {}) {
  if (requireStage && batchBody?.mode !== undefined && batchBody.mode !== 'stage') {
    throw Object.assign(
      new Error(`Server returned mode '${String(batchBody.mode)}' while pre-staging rotation handoffs; expected 'stage'.`),
      { code: 'staged_handoff_digest_mismatch', errno: 'EIO' },
    );
  }
  if (!requireStage && batchBody?.mode === 'apply') {
    return;
  }
  const serverList = Array.isArray(batchBody?.staged_handoff_digests)
    ? batchBody.staged_handoff_digests
    : (Array.isArray(batchBody?.staged_digests)
      ? batchBody.staged_digests
      : (Array.isArray(batchBody?.staged) ? batchBody.staged : null));
  if (!serverList) {
    if (
      batchBody?.mode === 'stage'
      && typeof batchBody?.staged === 'number'
      && batchBody.staged !== chunkDigests.length
    ) {
      throw Object.assign(
        new Error(`Server staged ${batchBody.staged} rotation handoff(s), expected ${chunkDigests.length}.`),
        { code: 'staged_handoff_digest_mismatch', errno: 'EIO' },
      );
    }
    return;
  }
  if (serverList.length !== chunkDigests.length) {
    throw Object.assign(
      new Error(`Server returned ${serverList.length} staged handoff digest(s), expected ${chunkDigests.length}.`),
      { code: 'staged_handoff_digest_mismatch', errno: 'EIO' },
    );
  }
  const expectedMap = new Map();
  for (const d of chunkDigests) {
    const key = `${d.tenant ?? ''}\0${d.volume_id}`;
    if (expectedMap.has(key)) {
      throw Object.assign(
        new Error(`Duplicate volume rotation handoff target '${d.volume_id}' in pre-stage batch.`),
        { code: 'duplicate_handoff_target', errno: 'EINVAL' },
      );
    }
    expectedMap.set(key, d.handoff_sha384_hex);
  }
  const seen = new Set();
  for (const s of serverList) {
    if (
      !s
      || typeof s !== 'object'
      || typeof s.volume_id !== 'string'
      || typeof s.handoff_sha384_hex !== 'string'
      || !HEX96.test(s.handoff_sha384_hex)
    ) {
      throw Object.assign(
        new Error('Server returned malformed staged rotation handoff digest entry.'),
        { code: 'staged_handoff_digest_mismatch', errno: 'EIO' },
      );
    }
    const key = `${s.tenant ?? ''}\0${s.volume_id}`;
    if (!expectedMap.has(key) || seen.has(key) || expectedMap.get(key) !== s.handoff_sha384_hex) {
      throw Object.assign(
        new Error(`Server-returned staged handoff digest mismatch for volume '${s.volume_id}'.`),
        { code: 'staged_handoff_digest_mismatch', errno: 'EIO' },
      );
    }
    seen.add(key);
  }
}

/**
 * Submit a batch (or byte- and count-chunked list of batches of <= 256 items and <= 768 KiB JSON)
 * of signed volume rotation handoffs to `POST /api/cloud-auth/rotation-handoffs` (used for
 * pre-staging large inventories or retrying skipped handoffs under a retained prior key).
 */
export async function pqcSubmitRotationHandoffs(handoffs, options = {}) {
  if (!Array.isArray(handoffs)) {
    throw new Error('handoffs must be an array.');
  }
  const pubRewraps = options.publisherKeyRewraps ?? [];
  if (!Array.isArray(pubRewraps)) {
    throw new Error('options.publisherKeyRewraps must be an array when supplied.');
  }
  const priorKeyVersion = options.priorKeyVersion;
  if (priorKeyVersion !== undefined && (!Number.isInteger(priorKeyVersion) || priorKeyVersion < 1)) {
    throw new Error('options.priorKeyVersion must be a positive integer when supplied.');
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  const maxItems = options.maxItems ?? MAX_ROTATION_HANDOFF_BATCH;
  const maxBytes = options.maxBytes ?? MAX_ROTATION_HANDOFF_BATCH_BYTES;
  const chunks = chunkRotationHandoffs(handoffs, { maxItems, maxBytes });
  const batches = [];
  const skippedHandoffs = [];
  const stagedHandoffDigests = [];
  let priorKeyRetained = false;
  let publisherKeysRewrapped = 0;
  for (const chunk of chunks) {
    const chunkDigests = await Promise.all(
      chunk.map(async h => ({
        ...(h.tenant ? { tenant: h.tenant } : {}),
        volume_id: h.volume_id,
        handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h, options.cryptoApi),
      })),
    );
    const { body } = await fetchJson('/api/cloud-auth/rotation-handoffs', {
      method: 'POST',
      body: {
        handoffs: chunk,
        ...(priorKeyVersion !== undefined ? { prior_key_version: priorKeyVersion } : {}),
      },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    if (body && body.ok === false) {
      throw new Error(body.error || 'POST /api/cloud-auth/rotation-handoffs failed.');
    }
    if (Array.isArray(body?.skipped_handoffs)) {
      skippedHandoffs.push(...body.skipped_handoffs);
    }
    const requireStage = options.expectedMode === 'stage';
    const isApply = body?.mode === 'apply';
    if (isApply && !requireStage) {
      // Prior-key recovery `apply` mode commits wraps immediately and returns `staged: []`;
      // do not verify staged digests against `staged: []` or record them as pending staged items.
    } else {
      if (!Array.isArray(body?.skipped_handoffs) || body.skipped_handoffs.length === 0) {
        verifyServerStagedHandoffDigests(body, chunkDigests, { requireStage });
      }
      stagedHandoffDigests.push(...chunkDigests);
    }
    if (body?.prior_key_retained === true) {
      priorKeyRetained = true;
    }
    batches.push(body ?? { ok: true, count: chunk.length });
  }
  if (pubRewraps.length > 0) {
    // H14: Submit `publisher_key_rewraps` in bounded recovery batch(es) so sole-owner publisher
    // keys can be recovered even when `handoffs` is empty or volume handoffs were sent separately.
    const pubChunks = [];
    let cur = [];
    let curBytes = 48;
    const enc = new TextEncoder();
    for (const item of pubRewraps) {
      const itemBytes = enc.encode(JSON.stringify(item)).byteLength + 1;
      if (itemBytes + 48 > maxBytes) {
        throw new Error(`Single publisher_key_rewrap exceeds max rotation batch size (${maxBytes} bytes).`);
      }
      if (cur.length > 0 && (cur.length >= maxItems || curBytes + itemBytes > maxBytes)) {
        pubChunks.push(cur);
        cur = [];
        curBytes = 48;
      }
      cur.push(item);
      curBytes += itemBytes;
    }
    if (cur.length > 0) pubChunks.push(cur);
    for (const pubChunk of pubChunks) {
      const { body } = await fetchJson('/api/cloud-auth/rotation-handoffs', {
        method: 'POST',
        body: {
          handoffs: [],
          publisher_key_rewraps: pubChunk,
          ...(priorKeyVersion !== undefined ? { prior_key_version: priorKeyVersion } : {}),
        },
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
      if (body && body.ok === false) {
        throw new Error(body.error || 'POST /api/cloud-auth/rotation-handoffs publisher key recovery failed.');
      }
      if (Number.isInteger(body?.publisher_keys_rewrapped)) {
        publisherKeysRewrapped += body.publisher_keys_rewrapped;
      }
      if (body?.prior_key_retained === true) {
        priorKeyRetained = true;
      }
      batches.push(body ?? { ok: true, publisher_keys_rewrapped: pubChunk.length });
    }
  }
  return {
    ok: skippedHandoffs.length === 0,
    batches,
    staged_handoff_digests: stagedHandoffDigests,
    prior_key_retained: priorKeyRetained,
    skipped_handoffs: skippedHandoffs,
    publisher_keys_rewrapped: publisherKeysRewrapped,
  };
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

export function generateUserId(cryptoApi) {
  const api = getCrypto(cryptoApi);
  const rand = new Uint8Array(16);
  api.getRandomValues(rand);
  return `u-${bytesToHex(rand)}`;
}

/**
 * Constant-time equality over UTF-8 encoded strings (length-independent loop over max byte length).
 */
function constantTimeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const encA = utf8.encode(a);
  const encB = utf8.encode(b);
  const maxLen = Math.max(encA.byteLength, encB.byteLength);
  let diff = encA.byteLength ^ encB.byteLength;
  for (let i = 0; i < maxLen; i++) {
    diff |= (encA[i] ?? 0) ^ (encB[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Check whether a Cloud username is reserved (`root`, `admin`, `administrator`, `system`,
 * `sysadmin`, `operator`, `official`, `support`, `security`, `guest`, `nobody`, or `root-*`),
 * matching case-insensitively after trimming surrounding whitespace.
 */
export function isReservedCloudUsername(username) {
  if (typeof username !== 'string') return false;
  const norm = username.trim().toLowerCase();
  if (!norm) return false;
  return RESERVED_CLOUD_USERNAMES_SET.has(norm) || norm.startsWith('root-');
}

/**
 * Split a 256-bit recovery key (canonical `pqc-auth` 8×8 uppercase hex, ungrouped 64-hex,
 * whitespace/case-variant hex, or canonical 43-char unpadded base64url) into normalized uppercase
 * groups matching `pqc_auth::format_recovery_key` with zero loss of fidelity.
 *
 * Non-256-bit hyphen/whitespace-delimited tokens fall back to uppercased delimiter-split groups.
 */
export function splitRecoveryKeyGroups(recoveryKey) {
  if (typeof recoveryKey !== 'string') return [];
  const trimmed = recoveryKey.trim();
  if (!trimmed) return [];
  if (trimmed.length === 43 && !/\s/.test(trimmed)) {
    try {
      const decoded = decodeBase64Url(trimmed);
      if (decoded.byteLength === 32) {
        const hex = bytesToHex(decoded).toUpperCase();
        const groups = [];
        for (let i = 0; i < 64; i += 8) groups.push(hex.slice(i, i + 8));
        return groups;
      }
    } catch { /* fall through to hex / token parsing */ }
  }
  const compact = trimmed.replace(/[-\s]+/g, '');
  if (HEX64_ANY.test(compact)) {
    const upper = compact.toUpperCase();
    const groups = [];
    for (let i = 0; i < 64; i += 8) groups.push(upper.slice(i, i + 8));
    return groups;
  }
  return trimmed
    .split(/[-\s]+/)
    .map(g => g.trim().toUpperCase())
    .filter(Boolean);
}

/**
 * Format a recovery key into readable hyphen-separated uppercase groups (`XXXXXXXX-XXXXXXXX-...`
 * for canonical 256-bit keys) with zero loss of fidelity.
 */
export function formatRecoveryKeyDisplay(recoveryKey) {
  if (typeof recoveryKey !== 'string') return '';
  const groups = splitRecoveryKeyGroups(recoveryKey);
  return groups.length > 0 ? groups.join('-') : recoveryKey.trim();
}

function randomIntBelow(bound, cryptoApi) {
  const api = getCrypto(cryptoApi);
  const limit = Math.floor(0x100000000 / bound) * bound;
  const buf = new Uint32Array(1);
  while (true) {
    api.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % bound;
  }
}

/**
 * Select `count` distinct 0-based recovery-key group indices uniformly at random using CSPRNG
 * rejection sampling, returned in ascending order for natural display.
 */
export function pickSpotCheckIndices(groupCount, count = 2, cryptoApi = undefined) {
  if (!Number.isInteger(groupCount) || groupCount < 1) {
    throw new RangeError('groupCount must be a positive integer.');
  }
  if (!Number.isInteger(count) || count < 1 || count > groupCount) {
    throw new RangeError(`count (${count}) must be an integer between 1 and groupCount (${groupCount}).`);
  }
  const pool = Array.from({ length: groupCount }, (_, i) => i);
  for (let i = 0; i < count; i++) {
    const j = i + randomIntBelow(groupCount - i, cryptoApi);
    const tmp = pool[i];
    pool[i] = pool[j];
    pool[j] = tmp;
  }
  return pool.slice(0, count).sort((a, b) => a - b);
}

/**
 * Verify user-supplied spot-check entries (`Array<{ index: number, value: string }>`) against
 * `recoveryKey` using normalized uppercase comparisons without short-circuiting.
 */
export function verifyRecoveryKeySpotCheck(recoveryKey, checks) {
  const groups = splitRecoveryKeyGroups(recoveryKey);
  if (groups.length === 0 || !Array.isArray(checks) || checks.length === 0) {
    return false;
  }
  const seen = new Set();
  let allOk = true;
  for (const entry of checks) {
    const idx = entry?.index;
    const validIdx = Number.isInteger(idx) && idx >= 0 && idx < groups.length && !seen.has(idx);
    if (validIdx) seen.add(idx);
    const expected = validIdx ? groups[idx] : '';
    const entered = typeof entry?.value === 'string'
      ? entry.value.replace(/[-\s]+/g, '').toUpperCase()
      : '';
    const eq = constantTimeEqualString(expected, entered);
    if (!validIdx || entered.length === 0 || !eq) {
      allOk = false;
    }
  }
  return allOk;
}

function resolveBrowserStorage(storageOverride) {
  if (storageOverride !== undefined) return storageOverride;
  try {
    return typeof globalThis.localStorage !== 'undefined' ? globalThis.localStorage : null;
  } catch {
    return null;
  }
}

export function recoveryKeyVerifiedStorageKey(userId, keyVersion) {
  const uid = typeof userId === 'string' ? userId.trim() : '';
  const ver = Number(keyVersion);
  if (!uid || !Number.isInteger(ver) || ver < 1) return null;
  return `${RECOVERY_KEY_VERIFIED_STORAGE_PREFIX}${uid}:v${ver}`;
}

export function getRecoveryKeyVerifiedAt(userId, keyVersion, storage = undefined) {
  const key = recoveryKeyVerifiedStorageKey(userId, keyVersion);
  if (!key) return null;
  const store = resolveBrowserStorage(storage);
  if (!store || typeof store.getItem !== 'function') return null;
  try {
    const val = store.getItem(key);
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

export function markRecoveryKeyVerified(userId, keyVersion, storage = undefined, now = undefined) {
  const key = recoveryKeyVerifiedStorageKey(userId, keyVersion);
  if (!key) return null;
  const iso = typeof now === 'string' && now.trim()
    ? now.trim()
    : (now instanceof Date ? now.toISOString() : new Date().toISOString());
  const store = resolveBrowserStorage(storage);
  if (store && typeof store.setItem === 'function') {
    try { store.setItem(key, iso); } catch { /* ignore opaque/quota storage failures */ }
  }
  return iso;
}

export function clearRecoveryKeyVerified(userId, keyVersion, storage = undefined) {
  const key = recoveryKeyVerifiedStorageKey(userId, keyVersion);
  if (!key) return false;
  const store = resolveBrowserStorage(storage);
  if (!store || typeof store.removeItem !== 'function') return false;
  try {
    store.removeItem(key);
    return true;
  } catch {
    return false;
  }
}

/**
 * 100% client-side dry-run recovery-key verification.
 *
 * Fetches ONLY non-secret public metadata (`GET /api/cloud-auth/status`) when `userId`,
 * `recoverySaltB64`, and `recoveryPkB64` are not explicitly supplied, then uses `pqc-auth` WASM
 * locally to confirm `recoveryKey` derives the enrolled `recovery_pk_b64`.
 * NEVER sends `recoveryKey` over the network and NEVER issues any POST request.
 */
export async function pqcVerifyRecoveryKeyDryRun(recoveryKey, options = {}) {
  if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) {
    throw new Error('Recovery key is required.');
  }
  let userId = typeof options.userId === 'string' ? options.userId.trim() : '';
  let recoverySaltB64 = typeof options.recoverySaltB64 === 'string' ? options.recoverySaltB64.trim() : '';
  let recoveryPkB64 = typeof options.recoveryPkB64 === 'string' ? options.recoveryPkB64.trim() : '';
  let keyVersion = Number.isInteger(Number(options.keyVersion)) && Number(options.keyVersion) >= 1
    ? Number(options.keyVersion)
    : null;

  const needStatus = !userId || !recoverySaltB64 || !recoveryPkB64;
  if (needStatus) {
    const resolvedOrigin = resolveOrigin(options.origin);
    const status = await pqcCloudStatus({
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    if (!status?.signed_in) {
      throw new Error('Sign in to Cloud before verifying your recovery key.');
    }
    if (status.keyless === true) {
      throw new Error('Account has no enrolled PQC vault recovery key yet.');
    }
    if (!userId && typeof status.user_id === 'string') userId = status.user_id.trim();
    if (!recoverySaltB64 && typeof status.recovery_salt_b64 === 'string') {
      recoverySaltB64 = status.recovery_salt_b64.trim();
    }
    if (!recoveryPkB64 && typeof status.recovery_pk_b64 === 'string') {
      recoveryPkB64 = status.recovery_pk_b64.trim();
    }
    if (keyVersion === null && Number.isInteger(Number(status.key_version)) && Number(status.key_version) >= 1) {
      keyVersion = Number(status.key_version);
    }
  }

  if (!userId) {
    throw Object.assign(
      new Error('Authenticated account status omitted user_id; cannot verify recovery key.'),
      { code: 'missing_user_id' },
    );
  }
  if (!recoverySaltB64) {
    throw Object.assign(
      new Error('Authenticated account status omitted recovery_salt_b64; cannot verify recovery key.'),
      { code: 'missing_recovery_salt' },
    );
  }
  if (!recoveryPkB64) {
    throw Object.assign(
      new Error('Authenticated /api/cloud-auth/status omitted recovery_pk_b64; client-side recovery key dry-run requires server recovery_pk_b64.'),
      { code: 'missing_recovery_pk' },
    );
  }

  const mod = await loadPqcAuth(options);
  const api = getCrypto(options.cryptoApi);
  const localNonce = new Uint8Array(32);
  api.getRandomValues(localNonce);
  const localNonceB64 = encodeBase64Url(localNonce);
  const localOrigin = typeof options.origin === 'string' && options.origin.trim()
    ? options.origin.trim().replace(/\/+$/, '')
    : (typeof globalThis.location?.origin === 'string' && globalThis.location.origin !== 'null'
      ? globalThis.location.origin
      : 'https://local.dry-run');

  let derivedPkB64 = '';
  try {
    // Derive ML-DSA-87 recovery public key purely locally; discard the ephemeral dummy signature.
    const derived = JSON.parse(mod.wasm_sign_recovery_unlock_challenge(
      recoveryKey,
      userId,
      recoverySaltB64,
      localOrigin,
      'dry-run-local',
      localNonceB64,
    ));
    derivedPkB64 = typeof derived?.recovery_pk_b64 === 'string' ? derived.recovery_pk_b64 : '';
  } catch (err) {
    return {
      valid: false,
      reason: 'invalid_format',
      error: String(err?.message ?? err),
      user_id: userId,
      key_version: keyVersion,
      verified_at: null,
    };
  }

  const valid = Boolean(derivedPkB64) && constantTimeEqualString(derivedPkB64, recoveryPkB64);
  let verifiedAt = null;
  if (valid && options.recordVerified !== false && keyVersion !== null) {
    verifiedAt = markRecoveryKeyVerified(userId, keyVersion, options.storage, options.now);
  }
  return {
    valid,
    reason: valid ? 'matched' : 'mismatch',
    user_id: userId,
    key_version: keyVersion,
    verified_at: verifiedAt,
  };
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

function plainHeadersObject(headers) {
  if (!headers) return undefined;
  if (headers instanceof Headers) {
    const out = {};
    for (const [k, v] of headers.entries()) out[k] = v;
    return out;
  }
  if (typeof headers === 'object') return { ...headers };
  return undefined;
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
    credentials: 'same-origin',
    redirect: 'error',
  };
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetchFn(url, init);
  if (res.status >= 300 && res.status < 400) {
    const err = new Error(`Request ${method} ${path} unexpectedly redirected (HTTP ${res.status})`);
    err.status = res.status;
    err.response = res;
    throw err;
  }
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

function wrappedSlotsEqual(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  return (
    Number(a.v) === Number(b.v)
    && a.alg === b.alg
    && Number(a.key_version) === Number(b.key_version)
    && typeof a.nonce_b64 === 'string' && a.nonce_b64.length > 0 && a.nonce_b64 === b.nonce_b64
    && typeof a.ct_b64 === 'string' && a.ct_b64.length > 0 && a.ct_b64 === b.ct_b64
  );
}

/**
 * Codex H3: Verify authoritative server response echo against locally generated enrollment /
 * rotation / password-change metadata (never comparing local values against themselves).
 */
function assertServerEchoMatchesLocal(serverBody, expected) {
  if (!serverBody || typeof serverBody !== 'object') {
    throw new Error('Server response omitted authoritative vault metadata.');
  }
  if (serverBody.user_id !== expected.userId) {
    throw new Error(`Server echoed user_id '${serverBody.user_id}' != expected '${expected.userId}'.`);
  }
  if (Number(serverBody.key_version) !== Number(expected.keyVersion)) {
    throw new Error(`Server echoed key_version ${serverBody.key_version} != expected ${expected.keyVersion}.`);
  }
  if (serverBody.ml_kem_1024_pk_b64 !== expected.mlKem1024PkB64) {
    throw new Error('Server echoed ml_kem_1024_pk_b64 does not match locally generated public key.');
  }
  if (serverBody.ml_dsa_87_pk_b64 !== expected.mlDsa87PkB64) {
    throw new Error('Server echoed ml_dsa_87_pk_b64 does not match locally generated public key.');
  }
  if (!wrappedSlotsEqual(serverBody.pw_wrapped_keys, expected.pwWrappedKeys)) {
    throw new Error('Server echoed pw_wrapped_keys does not match locally wrapped slot.');
  }
}

/**
 * Lazily load and instantiate `dist/pqc-auth.js` + `dist/pqc_auth_bg.wasm`.
 * Used on the main page ONLY for challenge signing, public-only enrollment/rewrap when no
 * Worker is attached (e.g. Node CLI scripts), and Service Account key generation/JWT signing.
 * Vault seed unwrapping and custody NEVER execute on the main page (Codex H4).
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
        fetchFn(jsUrl, { credentials: 'same-origin', redirect: 'error' }),
        fetchFn(wasmUrl, { credentials: 'same-origin', redirect: 'error' }),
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

export function resetStrictVolatileCacheForTests() {
  defaultStrictVolatileOverride = null;
  clientCustodyEpoch = 0;
}

// ---------------------------------------------------------------------------
// Decision 3 + Codex H5/H6: Strict Volatile Mode, IDB Wipe & Cross-Tab Sync
// ---------------------------------------------------------------------------

function resolveStorage(storage) {
  if (storage) return storage;
  try {
    if (typeof globalThis.localStorage !== 'undefined') return globalThis.localStorage;
  } catch { /* ignore restricted storage */ }
  return null;
}

export function isStrictVolatileMode(storage = undefined) {
  if (storage !== undefined && storage !== null) {
    if (storageStrictVolatileOverrides.has(storage)) {
      return storageStrictVolatileOverrides.get(storage);
    }
    try {
      return storage.getItem(STRICT_VOLATILE_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  }
  if (defaultStrictVolatileOverride !== null) {
    return defaultStrictVolatileOverride;
  }
  const store = resolveStorage(undefined);
  if (store) {
    try {
      return store.getItem(STRICT_VOLATILE_STORAGE_KEY) === 'true';
    } catch { /* fall through */ }
  }
  return false;
}

function persistStrictVolatileFlag(enabled, storage = undefined) {
  const flag = Boolean(enabled);
  if (storage !== undefined && storage !== null) {
    storageStrictVolatileOverrides.set(storage, flag);
    try {
      storage.setItem(STRICT_VOLATILE_STORAGE_KEY, flag ? 'true' : 'false');
    } catch { /* authoritative in-memory override already recorded (Codex H6) */ }
    return flag;
  }
  defaultStrictVolatileOverride = flag;
  const store = resolveStorage(undefined);
  if (store) {
    try {
      store.setItem(STRICT_VOLATILE_STORAGE_KEY, flag ? 'true' : 'false');
    } catch { /* authoritative in-memory override already recorded (Codex H6) */ }
  }
  return flag;
}

function broadcastVaultSync(msg, options = {}) {
  const ChannelCtor = options.BroadcastChannel
    ?? (typeof BroadcastChannel === 'function' ? BroadcastChannel : null);
  if (!ChannelCtor) return;
  try {
    const ch = new ChannelCtor(VAULT_SYNC_CHANNEL);
    ch.postMessage({ ...msg, senderId: 'page', ts: Date.now() });
    ch.close?.();
  } catch { /* best-effort cross-tab broadcast */ }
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

export async function wipeVaultIdb(idbFactory = undefined) {
  const db = await openVaultIdb(idbFactory);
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

function armIdleLockIfUnlocked(vaultResult, options, resolvedOrigin) {
  if (vaultResult?.unlocked === true && vaultResult?.workerAck === true && options.kernelPort) {
    startIdleAutoLockTimer(
      {
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        kernelPort: options.kernelPort,
        idbFactory: options.idbFactory,
        clearServerShare: true,
      },
      options.idleLockMs ?? DEFAULT_IDLE_LOCK_MS,
    );
  }
}

async function queryWorkerEpochs(kernelPort) {
  if (!kernelPort) return { epoch: null, lockEpoch: null };
  const st = await kernelPort.request('vault_status', {});
  return {
    epoch: typeof st?.epoch === 'number' ? st.epoch : null,
    lockEpoch: typeof st?.lockEpoch === 'number' ? st.lockEpoch : null,
  };
}

function normalizeExpectedIdentity(options = {}) {
  const obj = options?.expectedIdentity && typeof options.expectedIdentity === 'object'
    ? options.expectedIdentity
    : {};
  const userId = typeof (options.expectedUserId ?? obj.userId ?? obj.user_id) === 'string'
    ? String(options.expectedUserId ?? obj.userId ?? obj.user_id).trim()
    : '';
  const cloudUser = typeof (options.expectedCloudUser ?? obj.cloudUser ?? obj.cloud_user ?? obj.username) === 'string'
    ? String(options.expectedCloudUser ?? obj.cloudUser ?? obj.cloud_user ?? obj.username).trim()
    : '';
  const rawUid = options.expectedUid ?? obj.uid ?? obj.cloud_uid;
  const uid = typeof rawUid === 'number' && Number.isInteger(rawUid) && rawUid >= 0
    ? rawUid
    : null;
  if (
    !userId
    || userId.toLowerCase() === 'guest'
    || !cloudUser
    || cloudUser.toLowerCase() === 'guest'
    || uid === null
  ) {
    return null;
  }
  return { userId, cloudUser, uid };
}

/**
 * Attempt silent reload custody restore inside the dedicated kernel Worker (Codex H4, H5, H6, H7, L1).
 * The Worker reads `local_share` + `wrapped_bundle` from IDB, calls read-only
 * `GET /api/cloud-auth/unlock-share`, verifies all bindings and ML-KEM/ML-DSA public keys,
 * and installs the 96-byte bundle strictly inside Worker memory.
 * Plaintext seeds NEVER cross to the main page.
 *
 * Codex H7: `expectedIdentity` (`expectedUserId` + `expectedCloudUser` + `expectedUid`, or
 * `expectedIdentity: { userId, cloudUser, uid }`) is MANDATORY. If missing, null, or guest,
 * restore FAILS CLOSED without touching Worker custody or skipping identity comparisons.
 */
export async function restoreVaultOnReload(options = {}) {
  const strict = isStrictVolatileMode(options.storage);
  if (strict) {
    if (options.kernelPort) {
      await options.kernelPort.request('vault_set_strict_volatile', { enabled: true, broadcast: false }).catch(() => {});
    }
    await wipeVaultIdb(options.idbFactory);
    return { unlocked: false, workerAck: false, reason: 'strict_volatile' };
  }
  if (!options.kernelPort) {
    return { unlocked: false, workerAck: false, reason: 'no_kernel_port' };
  }

  const expectedIdentity = normalizeExpectedIdentity(options);
  if (!expectedIdentity) {
    return { unlocked: false, workerAck: false, reason: 'missing_expected_identity' };
  }

  const resolvedOrigin = resolveOrigin(options.origin);
  const startClientEpoch = clientCustodyEpoch;
  const workerEpochs = await queryWorkerEpochs(options.kernelPort);
  if (clientCustodyEpoch !== startClientEpoch) {
    return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
  }

  const res = await options.kernelPort.request('vault_restore_reload', {
    expectedIdentity,
    expectedUserId: expectedIdentity.userId,
    expectedCloudUser: expectedIdentity.cloudUser,
    expectedUid: expectedIdentity.uid,
    expectedEpoch: workerEpochs.epoch ?? undefined,
    expectedLockEpoch: workerEpochs.lockEpoch ?? undefined,
    strictVolatile: strict,
    origin: resolvedOrigin,
    headers: plainHeadersObject(options.headers),
  });

  if (clientCustodyEpoch !== startClientEpoch) {
    // Lock/logout happened while Worker restore was in flight -> wipe immediately!
    await options.kernelPort.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false }).catch(() => {});
    return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
  }

  const unlocked = Boolean(res?.unlocked === true && res?.workerAck === true);
  if (!unlocked) {
    return {
      unlocked: false,
      workerAck: false,
      reason: res?.reason ?? 'worker_ack_missing',
      ...(res?.error ? { error: res.error } : {}),
    };
  }

  const out = {
    unlocked: true,
    workerAck: true,
    user_id: res.user_id ?? res.userId,
    key_version: Number(res.key_version ?? res.keyVersion ?? 1),
    kernel_status: res,
  };
  armIdleLockIfUnlocked(out, options, resolvedOrigin);
  return out;
}

let lastKnownStrictVer = null;
let pendingClearStrictVer = null;

/**
 * Toggle strict volatile-only mode (Codex H6).
 * Updates the authoritative in-memory flag immediately (never reverting on failed storage write),
 * notifies the dedicated Worker to serialize IDB wipe against any pending persistence, broadcasts
 * across tabs, and enforces monotonic `strict_volatile_ver` server-side on the session so neither
 * a sibling Worker in-flight `POST /unlock-share` nor a delayed opt-out retry can ever mint a
 * share after strict mode is enabled.
 */
export async function setStrictVolatileMode(enabled, options = {}) {
  const flag = persistStrictVolatileFlag(Boolean(enabled), options.storage);
  if (flag) {
    clientCustodyEpoch += 1;
    pendingClearStrictVer = null;
  }

  const hasKernelPort = Boolean(options.kernelPort);
  let workerAck = false;
  let workerError = null;
  let idbCleared = false;
  let idbError = null;
  let workerServerCleared = true;
  let workerServerError = null;
  if (hasKernelPort) {
    try {
      const wRes = await options.kernelPort.request('vault_set_strict_volatile', {
        enabled: flag,
        broadcast: true,
      });
      workerAck = Boolean(wRes?.workerAck === true);
      if (wRes?.idbWiped === true && wRes?.localCleared !== false) {
        idbCleared = true;
      } else if (wRes?.idbError || wRes?.localError) {
        idbError = String(wRes.idbError || wRes.localError);
      }
      if (wRes?.serverCleared === false) {
        workerServerCleared = false;
        workerServerError = String(wRes.serverError || 'Compensating unlock-share DELETE failed.');
      }
    } catch (err) {
      workerError = String(err?.message ?? err);
    }
  } else {
    broadcastVaultSync({ type: 'vault-strict-volatile', enabled: flag }, options);
  }

  let serverCleared = false;
  let serverError = null;
  let strictVolatileVer = lastKnownStrictVer;
  if (flag) {
    if (!hasKernelPort || !idbCleared) {
      try {
        await wipeVaultIdb(options.idbFactory);
        idbCleared = true;
        idbError = null;
      } catch (err) {
        idbCleared = false;
        idbError = String(err?.message ?? err);
      }
    }
    try {
      const { body: delBody } = await fetchJson('/api/cloud-auth/unlock-share?strict=1', {
        method: 'DELETE',
        body: { strict_volatile: true },
        origin: options.origin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
      if (typeof delBody?.strict_volatile_ver === 'number') {
        lastKnownStrictVer = delBody.strict_volatile_ver;
        strictVolatileVer = delBody.strict_volatile_ver;
      }
      serverCleared = true;
    } catch (err) {
      if (err?.status === 404) {
        serverCleared = true;
      } else {
        serverCleared = false;
        serverError = String(err?.message ?? err);
      }
    }
    if (!workerServerCleared) {
      serverCleared = false;
      serverError = serverError ? `${workerServerError}; ${serverError}` : workerServerError;
    }
  } else {
    // Explicitly opt the server session back out of `strict_volatile` bound to a live
    // `expected_strict_ver` (CAS), fetching `/api/cloud-auth/status` first if not already cached,
    // so a fresh tab always supplies `expected_strict_ver` and a stale opt-out can NEVER clear a
    // newer strict-mode enable!
    let clearedServerFlagRef = { cleared: false };
    let versionConflict = false;
    let optOutVer = typeof options.expectedStrictVer === 'number'
      ? options.expectedStrictVer
      : lastKnownStrictVer;
    const hasNet = Boolean(options.fetchFn || options.origin || typeof location !== 'undefined');
    if (typeof optOutVer !== 'number' && hasNet) {
      try {
        const st = await pqcCloudStatus({
          origin: options.origin,
          fetchFn: options.fetchFn,
          headers: options.headers,
        });
        if (typeof st?.strict_volatile_ver === 'number') {
          optOutVer = st.strict_volatile_ver;
          lastKnownStrictVer = st.strict_volatile_ver;
          strictVolatileVer = st.strict_volatile_ver;
        }
      } catch { /* fail closed: do not send unversioned opt-out */ }
    }
    if (hasNet && typeof optOutVer === 'number') {
      try {
        const { body: delBody } = await fetchJson('/api/cloud-auth/unlock-share?strict=0', {
          method: 'DELETE',
          body: {
            strict_volatile: false,
            expected_strict_ver: optOutVer,
          },
          origin: options.origin,
          fetchFn: options.fetchFn,
          headers: options.headers,
        });
        if (typeof delBody?.strict_volatile_ver === 'number') {
          lastKnownStrictVer = delBody.strict_volatile_ver;
          strictVolatileVer = delBody.strict_volatile_ver;
        }
        clearedServerFlagRef.cleared = true;
      } catch (err) {
        if (err?.status === 409 && typeof err?.body?.strict_volatile_ver === 'number') {
          lastKnownStrictVer = err.body.strict_volatile_ver;
          strictVolatileVer = err.body.strict_volatile_ver;
          versionConflict = true;
        }
        clearedServerFlagRef.cleared = false;
      }
    }
    pendingClearStrictVer = (!clearedServerFlagRef.cleared && !versionConflict && typeof optOutVer === 'number')
      ? optOutVer
      : null;
  }

  return {
    strict_volatile: flag,
    ...(typeof strictVolatileVer === 'number' ? { strict_volatile_ver: strictVolatileVer } : {}),
    workerAck: hasKernelPort ? workerAck : false,
    ...(hasKernelPort ? {} : { noWorkerPort: true }),
    ...(workerError ? { workerError } : {}),
    ...(flag ? {
      idbCleared,
      localCleared: idbCleared,
      ...(idbError ? { idbError, localError: idbError } : {}),
      serverCleared,
      ...(serverError ? { serverError } : {}),
    } : {}),
  };
}

/**
 * Lock vault & zeroize Worker custody (Codex H5).
 * ALWAYS erases dedicated Worker custody FIRST and awaits explicit Worker acknowledgement BEFORE
 * (and independent of) storage and network cleanup. NEVER reports `locked: true` or `workerAck: true`
 * if Worker erasure failed or if no kernel Worker port was supplied!
 */
export async function pqcLockVault(options = {}) {
  stopIdleAutoLockTimer();
  idleLockContext = null;
  clientCustodyEpoch += 1;

  const hasKernelPort = Boolean(options.kernelPort);
  const reason = options.reason === 'logout'
    ? 'logout'
    : options.reason === 'session_replaced'
      ? 'session_replaced'
      : 'lock';
  let kernelStatus = null;
  let workerErased = false;
  let workerAck = false;
  let workerError = null;
  let idbCleared = false;
  let idbError = null;

  const syncMeta = {
    ...(typeof options.userId === 'string' && options.userId ? { userId: options.userId, user_id: options.userId } : {}),
    ...(typeof options.uid === 'number' && Number.isInteger(options.uid) && options.uid >= 0 ? { uid: options.uid } : {}),
    ...(typeof (options.cloud_user ?? options.cloudUser) === 'string' && String(options.cloud_user ?? options.cloudUser).trim()
      ? { cloud_user: String(options.cloud_user ?? options.cloudUser).trim(), cloudUser: String(options.cloud_user ?? options.cloudUser).trim() }
      : {}),
    ...(typeof options.sessionPreserved === 'boolean' ? { sessionPreserved: options.sessionPreserved } : {}),
  };

  // Step 1 (H5): Erase Worker custody FIRST and await explicit acknowledgement.
  if (hasKernelPort) {
    try {
      kernelStatus = await options.kernelPort.request('vault_lock', {
        reason,
        ...syncMeta,
        wipeIdb: true,
        broadcast: true,
      });
      if (kernelStatus?.workerAck === true && kernelStatus?.workerErased === true) {
        workerAck = true;
        workerErased = true;
      } else {
        workerAck = false;
        workerErased = false;
        workerError = 'Dedicated kernel Worker did not acknowledge vault erasure.';
      }
      if (kernelStatus?.idbWiped === true) {
        idbCleared = true;
      } else if (kernelStatus?.idbError) {
        idbError = String(kernelStatus.idbError);
      }
    } catch (err) {
      workerAck = false;
      workerErased = false;
      workerError = String(err?.message ?? err);
    }
  }

  // Step 2 (H5): Always broadcast cross-tab invalidation if Worker could not do so.
  if (!hasKernelPort || !workerErased) {
    const syncType = reason === 'logout'
      ? 'vault-logout'
      : reason === 'session_replaced'
        ? 'vault-session-replaced'
        : 'vault-locked';
    broadcastVaultSync({
      type: syncType,
      ...syncMeta,
    }, options);
  }

  // Step 3: Ensure IDB is wiped even when no kernelPort was supplied or Worker lock failed.
  if (!idbCleared) {
    try {
      await wipeVaultIdb(options.idbFactory);
      idbCleared = true;
      idbError = null;
    } catch (err) {
      idbCleared = false;
      idbError = String(err?.message ?? err);
    }
  }

  // Step 4: Retryable server unlock-share cleanup (reported separately from Worker erasure).
  // R5 H6: Re-verify optional live `shouldClearServerShare()` right before issuing the
  // ambient-cookie DELETE (after `vault_lock` / `wipeVaultIdb` awaits) and attach
  // `X-OS-Expected-Uid` when provided so a mid-flight drop or account swap cannot wipe another
  // session's server share.
  let serverShareCleared = false;
  let serverShareError = null;
  let doClearServerShare = options.clearServerShare !== false;
  if (doClearServerShare && typeof options.shouldClearServerShare === 'function') {
    try {
      doClearServerShare = Boolean(await options.shouldClearServerShare());
    } catch {
      doClearServerShare = false;
    }
  }
  if (doClearServerShare) {
    const deleteHeaders = { ...(options.headers ?? {}) };
    if (Number.isInteger(options.expectedUid) && options.expectedUid >= 0) {
      deleteHeaders['X-OS-Expected-Uid'] = String(options.expectedUid);
    }
    try {
      await fetchJson('/api/cloud-auth/unlock-share', {
        method: 'DELETE',
        origin: options.origin,
        fetchFn: options.fetchFn,
        headers: deleteHeaders,
      });
      serverShareCleared = true;
    } catch (err) {
      if (err?.status === 404 || err?.status === 409) {
        serverShareCleared = err?.status === 404;
      } else {
        serverShareCleared = false;
        serverShareError = String(err?.message ?? err);
      }
    }
  }

  return {
    ok: hasKernelPort ? workerErased : idbCleared,
    locked: hasKernelPort ? workerErased : false,
    unlocked: hasKernelPort ? !workerErased : false,
    workerAck: hasKernelPort ? workerAck : false,
    workerErased: hasKernelPort ? workerErased : false,
    ...(hasKernelPort ? {} : { noWorkerPort: true }),
    ...(workerError ? { workerError } : {}),
    idbCleared,
    ...(idbError ? { idbError } : {}),
    serverShareCleared,
    ...(serverShareError ? { serverShareError } : {}),
    kernel_status: kernelStatus,
  };
}

export async function pqcWipeVaultOnLogout(options = {}) {
  const clearServerShare = options.clearServerShare !== false;
  return pqcLockVault({ ...options, clearServerShare, reason: 'logout' });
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
  if (typeof body?.strict_volatile_ver === 'number') {
    lastKnownStrictVer = body.strict_volatile_ver;
  }
  return body;
}

/**
 * One-time root bootstrap enrollment (Codex B2 + H3 + H4 + L1).
 *
 * `bootstrapSecret` is used SOLELY to authorize `POST /api/cloud-auth/bootstrap-root`.
 * Root's `auth_pk` and `key_wrap_key` are derived STRICTLY from the independent `rootPassword`
 * (`rootPassword !== bootstrapSecret`), so possession of the one-time deployment secret NEVER
 * grants ordinary root challenge-response login or vault access after bootstrap locks.
 */
export async function pqcBootstrapRoot(bootstrapSecret, rootPassword, options = {}) {
  if (typeof bootstrapSecret !== 'string' || !bootstrapSecret) {
    throw new Error('Deployment bootstrap secret is required.');
  }
  if (typeof rootPassword !== 'string' || !rootPassword) {
    throw new Error('An independent new root passphrase is required (must differ from the bootstrap secret).');
  }
  if (rootPassword === bootstrapSecret) {
    throw new Error('New root passphrase must differ from the one-time deployment bootstrap secret.');
  }

  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  const initialKernelLockEpoch = typeof options.startLockEpoch === 'number'
    ? options.startLockEpoch
    : (options.kernelPort ? (await queryWorkerEpochs(options.kernelPort)).lockEpoch : null);

  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    let enrolled;
    let stageId = null;
    let stagedEpoch = null;
    let stagedLockEpoch = initialKernelLockEpoch;
    if (port) {
      const prep = await port.request('vault_prepare_enrollment', {
        userId: ROOT_USER_ID,
        password: rootPassword,
      });
      enrolled = prep.enrollment;
      stageId = prep.stageId;
      stagedEpoch = prep.epoch;
      if (stagedLockEpoch === null && typeof prep.lockEpoch === 'number') {
        stagedLockEpoch = prep.lockEpoch;
      }
    } else {
      const mod = await loadPqcAuth(options);
      enrolled = JSON.parse(mod.wasm_generate_enrollment(ROOT_USER_ID, rootPassword));
    }

    // Codex M3: Allow callers (e.g., `scripts/seed.mjs`) to durably write & fsync the locally
    // generated recovery key BEFORE `POST /api/cloud-auth/bootstrap-root` is ever sent.
    if (typeof options.onBeforeCommit === 'function') {
      try {
        await options.onBeforeCommit({
          user_id: ROOT_USER_ID,
          recovery_key_display: enrolled.recovery_key_display,
          recovery_key_b64: enrolled.recovery_key_b64,
          enrollment: enrolled,
        });
      } catch (err) {
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }
    }

    const payload = {
      bootstrap_secret: bootstrapSecret,
      user_id: ROOT_USER_ID,
      kdf: enrolled.kdf_params,
      ...(typeof enrolled.recovery_salt_b64 === 'string' && enrolled.recovery_salt_b64
        ? { recovery_salt_b64: enrolled.recovery_salt_b64 }
        : {}),
      auth_pk_b64: enrolled.auth_pk_b64,
      recovery_pk_b64: enrolled.recovery_pk_b64,
      ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
      ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
      pw_wrapped_keys: enrolled.pw_wrapped_keys,
      recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
    };

    let res;
    let body;
    try {
      ({ res, body } = await fetchJson('/api/cloud-auth/bootstrap-root', {
        method: 'POST',
        body: payload,
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      }));
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    // Codex Additional High 3: Server committed the new root session (HTTP 200).
    // IMMEDIATELY wipe THIS tab's prior live Worker custody (preserving only `stageId` if unexpired
    // and unlocked by a real lock) AND broadcast `vault-session-replaced` to sibling tabs BEFORE echo
    // verification or `vault_commit_staged`!
    const rootSyncMeta = {
      userId: ROOT_USER_ID,
      user_id: ROOT_USER_ID,
      uid: 0,
      cloud_user: 'root',
      cloudUser: 'root',
      sessionPreserved: false,
    };
    let lockedDuringBootstrap = false;
    if (port) {
      let wipedSelf = false;
      try {
        const replaceRes = await port.request('vault_lock', {
          reason: 'session_replaced',
          ...rootSyncMeta,
          ...(stageId ? { preserveStageId: stageId } : {}),
          wipeIdb: true,
          broadcast: true,
        });
        wipedSelf = Boolean(replaceRes?.workerAck === true);
        if (stagedLockEpoch !== null && (typeof replaceRes?.lockEpoch !== 'number' || replaceRes.lockEpoch !== stagedLockEpoch)) {
          lockedDuringBootstrap = true;
        } else if (typeof replaceRes?.epoch === 'number') {
          stagedEpoch = replaceRes.epoch;
        }
      } catch {
        // Codex M3: If the post-commit Worker lock check threw, fail closed on `lockEpoch`
        // confirmation rather than displaying the recovery dialog without verifying lock state!
        if (stagedLockEpoch !== null) {
          lockedDuringBootstrap = true;
        }
      }
      if (!wipedSelf) {
        broadcastVaultSync({ type: 'vault-session-replaced', ...rootSyncMeta }, options);
        if (stagedLockEpoch !== null) {
          lockedDuringBootstrap = true;
        }
      }
    } else {
      broadcastVaultSync({ type: 'vault-session-replaced', ...rootSyncMeta }, options);
    }

    // Codex M3 + Bootstrap user-switch guard: Check `lockEpoch` & `clientCustodyEpoch` BEFORE
    // invoking `onRecoveryKeyCommitted` or returning plaintext recovery keys so a local user switch
    // / vault lock during bootstrap can NEVER display the root recovery key OR attach cloud-root
    // credentials onto the next desktop!
    if (lockedDuringBootstrap || clientCustodyEpoch !== startClientEpoch) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      return {
        ...body,
        response: res,
        user_id: ROOT_USER_ID,
        bootstrapped: true,
        recovery_key_suppressed: true,
        switchedOrLocked: true,
        vault: { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false },
      };
    }

    // Codex M3: Server enrollment is now PERMANENTLY committed (bootstrap secret disabled).
    // Hand off the one-time root recovery key IMMEDIATELY — BEFORE fallible echo check or
    // Worker commit — so browser callers ALWAYS display and acknowledge it!
    // NEVER attach plaintext recovery keys to thrown Error objects (diagnostics safety).
    if (typeof options.onRecoveryKeyCommitted === 'function') {
      try {
        await options.onRecoveryKeyCommitted({
          user_id: ROOT_USER_ID,
          recovery_key_display: enrolled.recovery_key_display,
          recovery_key_b64: enrolled.recovery_key_b64,
          response: res,
          body,
        });
      } catch (err) {
        err.bootstrapHttpCommitted = true;
        err.user_id = ROOT_USER_ID;
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }
    }

    // Codex H3: Verify server echo against locally generated enrollment values.
    const expectedMeta = {
      userId: ROOT_USER_ID,
      keyVersion: enrolled.key_version,
      mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
      mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
      pwWrappedKeys: enrolled.pw_wrapped_keys,
    };
    try {
      assertServerEchoMatchesLocal(body, expectedMeta);
    } catch (err) {
      err.bootstrapHttpCommitted = true;
      err.user_id = ROOT_USER_ID;
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
    let switchedOrLocked = false;
    lastKnownStrictVer = null;
    pendingClearStrictVer = null;
    if (port && stageId) {
      if (lockedDuringBootstrap || clientCustodyEpoch !== startClientEpoch) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
        switchedOrLocked = true;
        vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
      } else {
        // Codex M3: Catch fallible Worker commit errors after HTTP 200 so `recovery_key_display`
        // is ALWAYS returned to the caller instead of being lost to an uncaught Worker rejection!
        // Codex Bootstrap Switch/Lock Guard: If a late lock/switch happened after recovery-key
        // acknowledgement (`stale_epoch` / `lock_epoch_changed` / `clientCustodyEpoch` bump),
        // mark `switchedOrLocked: true` so Settings/Greeter/Stage0 abort kernel credential attach!
        try {
          const committed = await port.request('vault_commit_staged', {
            stageId,
            expectedEpoch: stagedEpoch,
            ...(stagedLockEpoch !== null ? { expectedLockEpoch: stagedLockEpoch } : {}),
            serverEcho: body,
            persistReload: options.persistReload !== false,
            strictVolatile: strict,
            origin: resolvedOrigin,
            headers: plainHeadersObject(options.headers),
            broadcastSessionReplaced: false,
          });
          const committedOk = Boolean(committed?.unlocked === true && committed?.workerAck === true);
          if (clientCustodyEpoch !== startClientEpoch) {
            if (committedOk) {
              await port.request('vault_lock', {
                reason: 'lock',
                userId: ROOT_USER_ID,
                wipeIdb: true,
                broadcast: false,
              }).catch(() => {});
            }
            switchedOrLocked = true;
            vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
          } else {
            if (
              !committedOk
              && (
                committed?.reason === 'stale_epoch'
                || committed?.reason === 'lock_epoch_changed'
                || committed?.reason === 'missing_or_expired_stage'
              )
            ) {
              switchedOrLocked = true;
            }
            if (ephemeral) {
              vault = {
                unlocked: false,
                workerAck: false,
                reason: committedOk ? 'ephemeral_vault_worker_terminated' : (committed?.reason ?? 'worker_ack_missing'),
                reload_persisted: Boolean(committed?.reload_persisted),
              };
            } else {
              vault = {
                unlocked: committedOk,
                workerAck: committedOk,
                reload_persisted: Boolean(committed?.reload_persisted),
                kernel_status: committed,
                ...(!committedOk && committed?.reason ? { reason: committed.reason } : {}),
              };
              armIdleLockIfUnlocked(vault, options, resolvedOrigin);
            }
          }
        } catch (commitErr) {
          if (
            commitErr?.code === 'lock_epoch_changed'
            || commitErr?.code === 'stale_epoch'
            || clientCustodyEpoch !== startClientEpoch
          ) {
            switchedOrLocked = true;
          }
          vault = {
            unlocked: false,
            workerAck: false,
            reason: commitErr?.code || 'worker_commit_failed',
            error: String(commitErr?.message ?? commitErr),
            reload_persisted: false,
          };
        }
      }
    }

    return {
      ...body,
      response: res,
      user_id: ROOT_USER_ID,
      bootstrapped: true,
      recovery_key_display: enrolled.recovery_key_display,
      recovery_key_b64: enrolled.recovery_key_b64,
      ...(switchedOrLocked ? { switchedOrLocked: true } : {}),
      vault,
    };
  });
}

export async function pqcCloudRegister(username, password, options = {}) {
  if (typeof username !== 'string' || !username.trim()) throw new Error('Username is required.');
  if (typeof password !== 'string' || !password) throw new Error('Password is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  const initialKernelLockEpoch = typeof options.startLockEpoch === 'number'
    ? options.startLockEpoch
    : (options.kernelPort ? (await queryWorkerEpochs(options.kernelPort)).lockEpoch : null);
  const userId = options.userId ?? generateUserId(options.cryptoApi);

  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    let enrolled;
    let stageId = null;
    let stagedEpoch = null;
    let stagedLockEpoch = initialKernelLockEpoch;
    if (port) {
      const prep = await port.request('vault_prepare_enrollment', {
        userId,
        password,
      });
      enrolled = prep.enrollment;
      stageId = prep.stageId;
      stagedEpoch = prep.epoch;
      if (stagedLockEpoch === null && typeof prep.lockEpoch === 'number') {
        stagedLockEpoch = prep.lockEpoch;
      }
    } else {
      const mod = await loadPqcAuth(options);
      enrolled = JSON.parse(mod.wasm_generate_enrollment(userId, password));
    }

    const payload = {
      username: username.trim(),
      user_id: userId,
      kdf: enrolled.kdf_params,
      ...(typeof enrolled.recovery_salt_b64 === 'string' && enrolled.recovery_salt_b64
        ? { recovery_salt_b64: enrolled.recovery_salt_b64 }
        : {}),
      auth_pk_b64: enrolled.auth_pk_b64,
      recovery_pk_b64: enrolled.recovery_pk_b64,
      ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
      ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
      pw_wrapped_keys: enrolled.pw_wrapped_keys,
      recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
      ...(options.createHome !== undefined ? { create_home: Boolean(options.createHome) } : {}),
    };

    let res;
    let body;
    try {
      ({ res, body } = await fetchJson('/api/cloud-auth/register', {
        method: 'POST',
        body: payload,
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      }));
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      if (err && typeof err === 'object' && err.body && typeof err.body === 'object') {
        if (typeof err.body.code === 'string' && err.body.code && !err.code) {
          err.code = err.body.code;
        }
        if (typeof err.body.registration_mode === 'string' && err.body.registration_mode) {
          err.registration_mode = err.body.registration_mode;
        }
      }
      throw err;
    }

    // Codex Additional High 3: Server committed the new registered session (HTTP 201).
    // IMMEDIATELY wipe THIS tab's prior live Worker custody (preserving only `stageId` if unexpired
    // and unlocked by a real lock) AND broadcast `vault-session-replaced` to sibling tabs BEFORE echo
    // verification or `vault_commit_staged`!
    const regUid = typeof body?.uid === 'number' && Number.isInteger(body.uid) && body.uid >= 0 ? body.uid : null;
    const regCloudUser = typeof (body?.cloud_user ?? body?.username ?? username) === 'string'
      ? String(body?.cloud_user ?? body?.username ?? username).trim()
      : '';
    const regSyncMeta = {
      userId,
      user_id: userId,
      ...(regUid !== null ? { uid: regUid } : {}),
      ...(regCloudUser ? { cloud_user: regCloudUser, cloudUser: regCloudUser } : {}),
      sessionPreserved: false,
    };
    let lockedDuringRegister = false;
    if (port) {
      let wipedSelf = false;
      try {
        const replaceRes = await port.request('vault_lock', {
          reason: 'session_replaced',
          ...regSyncMeta,
          ...(stageId ? { preserveStageId: stageId } : {}),
          wipeIdb: true,
          broadcast: true,
        });
        wipedSelf = Boolean(replaceRes?.workerAck === true);
        if (stagedLockEpoch !== null && (typeof replaceRes?.lockEpoch !== 'number' || replaceRes.lockEpoch !== stagedLockEpoch)) {
          lockedDuringRegister = true;
        } else if (typeof replaceRes?.epoch === 'number') {
          stagedEpoch = replaceRes.epoch;
        }
      } catch {
        if (stagedLockEpoch !== null) {
          lockedDuringRegister = true;
        }
      }
      if (!wipedSelf) {
        broadcastVaultSync({ type: 'vault-session-replaced', ...regSyncMeta }, options);
        if (stagedLockEpoch !== null) {
          lockedDuringRegister = true;
        }
      }
    } else {
      broadcastVaultSync({ type: 'vault-session-replaced', ...regSyncMeta }, options);
    }

    if (lockedDuringRegister || clientCustodyEpoch !== startClientEpoch) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      return {
        ...body,
        response: res,
        user_id: userId,
        recovery_key_suppressed: true,
        switchedOrLocked: true,
        vault: { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false },
      };
    }

    // Hand off the one-time recovery key (e.g. mandatory spot-check modal) immediately after the
    // server commits HTTP 201 so browser callers never lose the key if a later step fails.
    if (typeof options.onRecoveryKeyCommitted === 'function') {
      try {
        await options.onRecoveryKeyCommitted({
          user_id: userId,
          recovery_key_display: enrolled.recovery_key_display,
          recovery_key_b64: enrolled.recovery_key_b64,
          response: res,
          body,
        });
      } catch (err) {
        if (err && typeof err === 'object') {
          err.registerHttpCommitted = true;
          err.user_id = userId;
        }
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }
    }

    const expectedMeta = {
      userId,
      keyVersion: enrolled.key_version,
      mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
      mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
      pwWrappedKeys: enrolled.pw_wrapped_keys,
    };
    try {
      assertServerEchoMatchesLocal(body, expectedMeta);
    } catch (err) {
      if (err && typeof err === 'object') {
        err.registerHttpCommitted = true;
        err.user_id = userId;
      }
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
    let switchedOrLocked = false;
    if (port && stageId) {
      if (lockedDuringRegister || clientCustodyEpoch !== startClientEpoch) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
        switchedOrLocked = true;
        vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
      } else {
        try {
          const committed = await port.request('vault_commit_staged', {
            stageId,
            expectedEpoch: stagedEpoch,
            ...(stagedLockEpoch !== null ? { expectedLockEpoch: stagedLockEpoch } : {}),
            serverEcho: body,
            persistReload: options.persistReload !== false,
            strictVolatile: strict,
            origin: resolvedOrigin,
            headers: plainHeadersObject(options.headers),
            broadcastSessionReplaced: false,
          });
          const committedOk = Boolean(committed?.unlocked === true && committed?.workerAck === true);
          if (clientCustodyEpoch !== startClientEpoch) {
            if (committedOk) {
              await port.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false }).catch(() => {});
            }
            switchedOrLocked = true;
            vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
          } else if (committed?.reason === 'stale_epoch' || committed?.reason === 'lock_epoch_changed') {
            switchedOrLocked = true;
            vault = {
              unlocked: false,
              workerAck: false,
              reason: committed.reason,
              reload_persisted: false,
              kernel_status: committed,
            };
          } else if (ephemeral) {
            vault = {
              unlocked: false,
              workerAck: false,
              reason: committedOk ? 'ephemeral_vault_worker_terminated' : (committed?.reason ?? 'worker_ack_missing'),
              reload_persisted: Boolean(committed?.reload_persisted),
            };
          } else {
            vault = {
              unlocked: committedOk,
              workerAck: committedOk,
              reload_persisted: Boolean(committed?.reload_persisted),
              kernel_status: committed,
              ...(!committedOk && committed?.reason ? { reason: committed.reason } : {}),
            };
            armIdleLockIfUnlocked(vault, options, resolvedOrigin);
          }
        } catch (commitErr) {
          if (
            commitErr?.code === 'lock_epoch_changed'
            || commitErr?.code === 'stale_epoch'
            || clientCustodyEpoch !== startClientEpoch
          ) {
            switchedOrLocked = true;
            vault = {
              unlocked: false,
              workerAck: false,
              reason: commitErr?.code || 'stale_epoch',
              error: String(commitErr?.message ?? commitErr),
              reload_persisted: false,
            };
          } else {
            if (commitErr && typeof commitErr === 'object') {
              commitErr.registerHttpCommitted = true;
              commitErr.user_id = userId;
            }
            throw commitErr;
          }
        }
      }
    }

    return {
      ...body,
      response: res,
      user_id: userId,
      recovery_key_display: enrolled.recovery_key_display,
      recovery_key_b64: enrolled.recovery_key_b64,
      ...(switchedOrLocked ? { switchedOrLocked: true } : {}),
      vault,
    };
  });
}

/**
 * Self step-up re-authentication for the current signed-in Cloud account (`POST /api/cloud-auth/sudo`).
 * Available to any authenticated PQC user; signs the caller's own `reauth` challenge with
 * `action: "sudo"` (`CTX_REAUTH`) and empty payload to refresh their own `sudo_until` window
 * (never elevates to cross-tenant `root` privileges).
 */
export async function pqcSudo(password, options = {}) {
  if (typeof password !== 'string' || !password) {
    throw new Error('Password is required for step-up sudo reauthentication.');
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  let callerUser = typeof options.username === 'string' && options.username.trim()
    ? options.username.trim()
    : null;
  if (!callerUser) {
    const st = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
    if (!st?.signed_in || !st.cloud_user) {
      throw new Error('Sign in to Cloud before requesting step-up reauthentication.');
    }
    callerUser = st.cloud_user;
  }

  const mod = await loadPqcAuth(options);
  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: callerUser, purpose: 'reauth', action: 'sudo' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  if (!challenge?.user_id || !challenge?.kdf || !challenge?.challenge_id || !challenge?.nonce_b64) {
    throw new Error('Malformed sudo reauth challenge response from server.');
  }

  const signed = JSON.parse(mod.wasm_sign_reauth_challenge(
    password,
    challenge.user_id,
    JSON.stringify(challenge.kdf),
    resolvedOrigin,
    'sudo',
    challenge.challenge_id,
    challenge.nonce_b64,
    new Uint8Array(0),
  ));

  const { res, body } = await fetchJson('/api/cloud-auth/sudo', {
    method: 'POST',
    body: {
      challenge_id: challenge.challenge_id,
      signature_b64: signed.signature_b64,
    },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  return { ...body, response: res };
}

export async function pqcCloudLogin(username, password, options = {}) {
  const user = typeof username === 'string' ? username.trim() : '';
  if (!user) throw new Error('Username is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  // Codex H5: Accept caller-sampled `options.startLockEpoch` (e.g., sampled before desktop
  // root bootstrap-status read in `web/app.js`) or sample immediately BEFORE `loadPqcAuth`!
  const startEpochs = options.kernelPort ? await queryWorkerEpochs(options.kernelPort) : { epoch: null, lockEpoch: null };
  const startLockEpoch = typeof options.startLockEpoch === 'number'
    ? options.startLockEpoch
    : startEpochs.lockEpoch;

  // Codex M1: Privileged root switch (`switch: true`, `!sudo`) when the active caller is
  // ALREADY `root` (`uid === 0`) MUST NOT request or submit a `login` challenge (which the
  // server's root-switch bypass would leave unconsumed or reject under strict challenge burning).
  if (options.switch && !options.sudo) {
    const callerStatus = await pqcCloudStatus({ ...options, origin: resolvedOrigin }).catch(() => null);
    if (callerStatus?.signed_in === true && callerStatus.uid === 0) {
      const { res, body } = await fetchJson('/api/cloud-auth/login', {
        method: 'POST',
        body: {
          username: user,
          switch: true,
        },
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
      const targetUid = typeof body?.user_id === 'string' ? body.user_id : undefined;
      const targetNumericUid = typeof body?.uid === 'number' && Number.isInteger(body.uid) && body.uid >= 0 ? body.uid : undefined;
      const targetCloudUser = typeof (body?.cloud_user ?? body?.username ?? user) === 'string'
        ? String(body?.cloud_user ?? body?.username ?? user).trim()
        : undefined;
      if (options.kernelPort) {
        await pqcLockVault({
          origin: resolvedOrigin,
          fetchFn: options.fetchFn,
          kernelPort: options.kernelPort,
          idbFactory: options.idbFactory,
          clearServerShare: false,
          reason: 'session_replaced',
          userId: targetUid,
          uid: targetNumericUid,
          cloud_user: targetCloudUser,
          sessionPreserved: false,
        }).catch(() => {});
      } else {
        broadcastVaultSync({
          type: 'vault-session-replaced',
          user_id: targetUid ?? null,
          userId: targetUid ?? null,
          ...(targetNumericUid !== undefined ? { uid: targetNumericUid } : {}),
          ...(targetCloudUser ? { cloud_user: targetCloudUser, cloudUser: targetCloudUser } : {}),
          sessionPreserved: false,
        }, options);
      }
      return {
        ...body,
        response: res,
        vault: {
          unlocked: false,
          workerAck: false,
          reason: 'root_switch_requires_target_passphrase',
          reload_persisted: false,
        },
      };
    }
  }

  if (typeof password !== 'string' || !password) throw new Error('Password is required.');

  // Codex B2: NEVER silently derive root keys from `bootstrapSecret`!
  // Only bootstrap if caller explicitly supplied an independent `options.bootstrapSecret !== password`.
  if (user === 'root' && !options.sudo && !options.switch && options.checkBootstrap !== false) {
    const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin }).catch(() => null);
    if (status && status.root_bootstrapped === false) {
      if (typeof options.bootstrapSecret === 'string' && options.bootstrapSecret) {
        return pqcBootstrapRoot(options.bootstrapSecret, password, { ...options, origin: resolvedOrigin });
      }
      const err = new Error('Root account is not bootstrapped yet. Provide the one-time deployment bootstrap secret and an independent new root passphrase.');
      err.code = 'ROOT_BOOTSTRAP_REQUIRED';
      throw err;
    }
  }

  const mod = await loadPqcAuth(options);

  // Codex M1: Elevated `sudo: true` login switch MUST sign the CURRENT caller's `reauth` challenge
  // with `action: "sudo"` (`CTX_REAUTH`, empty payload) rather than a `login` challenge for target.
  if (options.sudo) {
    let callerUser = typeof options.callerUsername === 'string' && options.callerUsername.trim()
      ? options.callerUsername.trim()
      : null;
    if (!callerUser) {
      const st = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
      if (!st?.signed_in || !st.cloud_user) {
        throw new Error('Sign in to Cloud before using sudo login switch.');
      }
      callerUser = st.cloud_user;
    }
    const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
      method: 'POST',
      body: { username: callerUser, purpose: 'reauth', action: 'sudo' },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    if (!challenge?.user_id || !challenge?.kdf || !challenge?.challenge_id || !challenge?.nonce_b64) {
      throw new Error('Malformed sudo reauth challenge response from server.');
    }
    const signed = JSON.parse(mod.wasm_sign_reauth_challenge(
      password,
      challenge.user_id,
      JSON.stringify(challenge.kdf),
      resolvedOrigin,
      'sudo',
      challenge.challenge_id,
      challenge.nonce_b64,
      new Uint8Array(0),
    ));
    const { res, body } = await fetchJson('/api/cloud-auth/login', {
      method: 'POST',
      body: {
        username: user,
        challenge_id: challenge.challenge_id,
        signature_b64: signed.signature_b64,
        sudo: true,
        ...(options.switch ? { switch: true } : {}),
      },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    // Switching accounts via sudo replaces the session and does not carry target's vault passphrase ->
    // wipe previous vault and broadcast `vault-session-replaced` to sibling tabs!
    const targetUid = typeof body?.user_id === 'string' ? body.user_id : undefined;
    const targetNumericUid = typeof body?.uid === 'number' && Number.isInteger(body.uid) && body.uid >= 0 ? body.uid : undefined;
    const targetCloudUser = typeof (body?.cloud_user ?? body?.username ?? user) === 'string'
      ? String(body?.cloud_user ?? body?.username ?? user).trim()
      : undefined;
    if (options.kernelPort) {
      await pqcLockVault({
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        kernelPort: options.kernelPort,
        idbFactory: options.idbFactory,
        clearServerShare: false,
        reason: 'session_replaced',
        userId: targetUid,
        uid: targetNumericUid,
        cloud_user: targetCloudUser,
        sessionPreserved: false,
      }).catch(() => {});
    } else {
      broadcastVaultSync({
        type: 'vault-session-replaced',
        user_id: targetUid ?? null,
        userId: targetUid ?? null,
        ...(targetNumericUid !== undefined ? { uid: targetNumericUid } : {}),
        ...(targetCloudUser ? { cloud_user: targetCloudUser, cloudUser: targetCloudUser } : {}),
        sessionPreserved: false,
      }, options);
    }
    return {
      ...body,
      response: res,
      vault: { unlocked: false, workerAck: false, reason: 'sudo_switch_requires_target_passphrase' },
    };
  }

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
    ...(options.switch ? { switch: true } : {}),
  };
  const { res, body } = await fetchJson('/api/cloud-auth/login', {
    method: 'POST',
    body: loginBody,
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });

  // Codex Additional High 3 + H5 + Phase C: IMMEDIATELY after `POST /api/cloud-auth/login` commits
  // the new browser session (HTTP 200), wipe any prior Worker custody in THIS tab AND broadcast
  // `vault-session-replaced` (with numeric `uid`, `cloud_user`, and `sessionPreserved: true` since
  // `auth::renew_or_issue` preserves the cookie for same-account multi-tab sign-ins) BEFORE awaiting
  // Worker unwrap! Never overwrite `startLockEpoch`: if a real sibling/local lock bumped `lockEpoch`
  // while this login was in flight, refuse to reinstall custody (`stale_epoch`)!
  if (body?.session_preserved !== true) {
    lastKnownStrictVer = null;
    pendingClearStrictVer = null;
  }
  const authUserId = body?.user_id ?? challenge.user_id;
  const authUid = typeof body?.uid === 'number' && Number.isInteger(body.uid) && body.uid >= 0 ? body.uid : null;
  const authCloudUser = typeof (body?.cloud_user ?? body?.username ?? user) === 'string'
    ? String(body?.cloud_user ?? body?.username ?? user).trim()
    : '';
  const loginSyncMeta = {
    userId: authUserId ?? null,
    user_id: authUserId ?? null,
    ...(authUid !== null ? { uid: authUid } : {}),
    ...(authCloudUser ? { cloud_user: authCloudUser, cloudUser: authCloudUser } : {}),
    sessionPreserved: body?.session_preserved === true,
  };
  let postReplaceEpoch = startEpochs.epoch;
  let lockedDuringLogin = false;
  if (options.kernelPort) {
    let lockedOnReplace = false;
    try {
      const lockRes = await options.kernelPort.request('vault_lock', {
        reason: 'session_replaced',
        ...loginSyncMeta,
        wipeIdb: true,
        broadcast: true,
      });
      if (typeof lockRes?.epoch === 'number') {
        postReplaceEpoch = lockRes.epoch;
      }
      if (startLockEpoch !== null && typeof lockRes?.lockEpoch === 'number' && lockRes.lockEpoch !== startLockEpoch) {
        lockedDuringLogin = true;
      }
      lockedOnReplace = Boolean(lockRes?.workerAck === true);
    } catch { /* fall back to direct BroadcastChannel below */ }
    if (!lockedOnReplace) {
      broadcastVaultSync({
        type: 'vault-session-replaced',
        ...loginSyncMeta,
      }, options);
    }
  } else {
    broadcastVaultSync({
      type: 'vault-session-replaced',
      ...loginSyncMeta,
    }, options);
  }

  // Codex H4 + L1: Unwrap & verify bundle STRICTLY inside a dedicated Worker (existing `kernelPort`
  // or short-lived `vault-worker.js` in browser contexts — NEVER on the main page thread).
  let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
  if (
    body?.keyless !== true
    && body?.pw_wrapped_keys
    && body?.ml_kem_1024_pk_b64
    && body?.ml_dsa_87_pk_b64
  ) {
    const keyVersion = Number(body.key_version);
    if (!Number.isInteger(keyVersion) || keyVersion < 1) {
      throw new Error('Authenticated login response omitted valid key_version.');
    }
    if (options.kernelPort) {
      if (lockedDuringLogin || clientCustodyEpoch !== startClientEpoch) {
        vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
      } else {
        const installed = await options.kernelPort.request('vault_unwrap_and_install', {
          password,
          userId: authUserId,
          kdfParamsJson: kdfJson,
          pwWrappedJson: JSON.stringify(body.pw_wrapped_keys),
          keyVersion,
          expectedKemPkB64: body.ml_kem_1024_pk_b64,
          expectedDsaPkB64: body.ml_dsa_87_pk_b64,
          expectedEpoch: postReplaceEpoch ?? undefined,
          ...(startLockEpoch !== null ? { expectedLockEpoch: startLockEpoch } : {}),
          persistReload: options.persistReload !== false,
          strictVolatile: strict,
          origin: resolvedOrigin,
          headers: plainHeadersObject(options.headers),
          broadcastSessionReplaced: false,
        });
        if (clientCustodyEpoch !== startClientEpoch) {
          await options.kernelPort.request('vault_lock', {
            reason: 'lock',
            userId: authUserId,
            wipeIdb: true,
            broadcast: false,
          }).catch(() => {});
          vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
        } else {
          const unlocked = Boolean(installed?.unlocked === true && installed?.workerAck === true);
          vault = {
            unlocked,
            workerAck: unlocked,
            reload_persisted: Boolean(installed?.reload_persisted),
            kernel_status: installed,
            ...(!unlocked && installed?.reason ? { reason: installed.reason } : {}),
          };
          armIdleLockIfUnlocked(vault, options, resolvedOrigin);
        }
      }
    } else if (isBrowserRuntime(options) || typeof options.createVaultWorker === 'function') {
      if (clientCustodyEpoch !== startClientEpoch) {
        vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
      } else {
        vault = await withVaultWorkerPort(options, async port => {
          const installed = await port.request('vault_unwrap_and_install', {
            password,
            userId: authUserId,
            kdfParamsJson: kdfJson,
            pwWrappedJson: JSON.stringify(body.pw_wrapped_keys),
            keyVersion,
            expectedKemPkB64: body.ml_kem_1024_pk_b64,
            expectedDsaPkB64: body.ml_dsa_87_pk_b64,
            persistReload: options.persistReload !== false,
            strictVolatile: strict,
            origin: resolvedOrigin,
            headers: plainHeadersObject(options.headers),
            broadcastSessionReplaced: false,
          });
          const ok = Boolean(installed?.unlocked === true && installed?.workerAck === true);
          return {
            unlocked: false,
            workerAck: false,
            reason: ok ? 'ephemeral_vault_worker_terminated' : (installed?.reason ?? 'worker_ack_missing'),
            reload_persisted: Boolean(installed?.reload_persisted),
          };
        });
      }
    }
  } else if (body?.keyless === true) {
    vault = { unlocked: false, workerAck: false, reason: 'keyless_account', reload_persisted: false };
  }

  return {
    ...body,
    response: res,
    vault,
  };
}

/**
 * Enroll a keyless authenticated account into zero-knowledge PQC vault custody (Codex H3 + H4 + L1).
 * ALWAYS requires an explicit expected account binding (`userId` / `expectedUserId` or
 * `expectedUsername` / `expectedUid`), verifies `/api/cloud-auth/status` matches that binding,
 * includes immutable `user_id` in `POST /api/cloud-auth/enroll-vault`, and verifies server echo.
 */
export async function pqcEnrollVault(userId, passphrase, options = {}) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Vault passphrase is required.');
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;

  const explicitUserId = typeof userId === 'string' && userId.trim() ? userId.trim() : null;
  const optExpectedUserId = typeof options.expectedUserId === 'string' && options.expectedUserId.trim()
    ? options.expectedUserId.trim()
    : null;
  if (explicitUserId && optExpectedUserId && explicitUserId !== optExpectedUserId) {
    throw new Error('Conflicting userId and expectedUserId supplied to pqcEnrollVault.');
  }
  const expectedUserId = explicitUserId || optExpectedUserId;
  const expectedUsername = typeof options.expectedUsername === 'string' && options.expectedUsername.trim()
    ? options.expectedUsername.trim()
    : null;
  const expectedUid = typeof options.expectedUid === 'number' && Number.isInteger(options.expectedUid) && options.expectedUid >= 0
    ? options.expectedUid
    : null;

  // Codex H3: NEVER blindly enroll whichever account happens to hold the browser cookie!
  if (!expectedUserId && !expectedUsername && expectedUid === null) {
    throw new Error('Cannot enroll vault without an explicit expected account binding (userId/expectedUserId or expectedUsername/expectedUid).');
  }

  const st = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!st?.signed_in || typeof st.user_id !== 'string' || !st.user_id.trim()) {
    throw new Error('Cannot enroll vault: authenticated Cloud account status is unavailable.');
  }
  const statusUserId = st.user_id.trim();
  if (expectedUserId && statusUserId !== expectedUserId) {
    throw new Error(`Refusing vault enrollment: authenticated account (${statusUserId}) does not match expected user_id (${expectedUserId}).`);
  }
  if (expectedUsername && st.cloud_user !== expectedUsername) {
    throw new Error(`Refusing vault enrollment: authenticated account (${st.cloud_user || 'unknown'}) does not match expected username (${expectedUsername}).`);
  }
  if (expectedUid !== null && st.uid !== expectedUid) {
    throw new Error(`Refusing vault enrollment: authenticated account uid (${st.uid}) does not match expected uid (${expectedUid}).`);
  }
  const targetUserId = statusUserId;

  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    let enrolled;
    let stageId = null;
    let stagedEpoch = null;
    let stagedLockEpoch = null;
    if (port) {
      const prep = await port.request('vault_prepare_enrollment', {
        userId: targetUserId,
        password: passphrase,
      });
      enrolled = prep.enrollment;
      stageId = prep.stageId;
      stagedEpoch = prep.epoch;
      stagedLockEpoch = typeof prep.lockEpoch === 'number' ? prep.lockEpoch : null;
    } else {
      const mod = await loadPqcAuth(options);
      enrolled = JSON.parse(mod.wasm_generate_enrollment(targetUserId, passphrase));
    }

    // Codex H3: MUST include immutable `user_id` in enroll-vault POST body.
    const payload = {
      user_id: targetUserId,
      kdf: enrolled.kdf_params,
      ...(typeof enrolled.recovery_salt_b64 === 'string' && enrolled.recovery_salt_b64
        ? { recovery_salt_b64: enrolled.recovery_salt_b64 }
        : {}),
      auth_pk_b64: enrolled.auth_pk_b64,
      recovery_pk_b64: enrolled.recovery_pk_b64,
      ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
      ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
      pw_wrapped_keys: enrolled.pw_wrapped_keys,
      recovery_wrapped_keys: enrolled.recovery_wrapped_keys,
    };

    let res;
    let body;
    try {
      ({ res, body } = await fetchJson('/api/cloud-auth/enroll-vault', {
        method: 'POST',
        body: payload,
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      }));
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    const expectedMeta = {
      userId: targetUserId,
      keyVersion: enrolled.key_version,
      mlKem1024PkB64: enrolled.ml_kem_1024_pk_b64,
      mlDsa87PkB64: enrolled.ml_dsa_87_pk_b64,
      pwWrappedKeys: enrolled.pw_wrapped_keys,
    };
    try {
      assertServerEchoMatchesLocal(body, expectedMeta);
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
    if (port && stageId) {
      if (clientCustodyEpoch !== startClientEpoch) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
        vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
      } else {
        const committed = await port.request('vault_commit_staged', {
          stageId,
          expectedEpoch: stagedEpoch,
          ...(stagedLockEpoch !== null ? { expectedLockEpoch: stagedLockEpoch } : {}),
          serverEcho: body,
          persistReload: options.persistReload !== false,
          strictVolatile: strict,
          origin: resolvedOrigin,
          headers: plainHeadersObject(options.headers),
        });
        const committedOk = Boolean(committed?.unlocked === true && committed?.workerAck === true);
        if (ephemeral) {
          vault = {
            unlocked: false,
            workerAck: false,
            reason: committedOk ? 'ephemeral_vault_worker_terminated' : (committed?.reason ?? 'worker_ack_missing'),
            reload_persisted: Boolean(committed?.reload_persisted),
          };
        } else {
          vault = {
            unlocked: committedOk,
            workerAck: committedOk,
            reload_persisted: Boolean(committed?.reload_persisted),
            kernel_status: committed,
            ...(!committedOk && committed?.reason ? { reason: committed.reason } : {}),
          };
          armIdleLockIfUnlocked(vault, options, resolvedOrigin);
        }
      }
    }

    return {
      ...body,
      response: res,
      user_id: targetUserId,
      recovery_key_display: enrolled.recovery_key_display,
      recovery_key_b64: enrolled.recovery_key_b64,
      vault,
    };
  });
}

export async function pqcUnlockVault(username, passphrase, options = {}) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Vault passphrase is required.');
  }
  if (!options.kernelPort) {
    return { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
  }
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  const workerEpochs = await queryWorkerEpochs(options.kernelPort);

  const wipeWorkerOnRejectedUnlock = async () => {
    // Codex Additional High 1: Never leave an already-unlocked Worker resident when `/status` or
    // `/challenge` rejects unlock (signed-out, keyless, non-2xx, or malformed status)!
    await options.kernelPort.request('vault_lock', {
      reason: 'lock',
      wipeIdb: true,
      broadcast: false,
    }).catch(() => {});
  };

  let status;
  try {
    status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  } catch (err) {
    await wipeWorkerOnRejectedUnlock();
    throw err;
  }
  if (!status?.signed_in) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Sign in to Cloud before unlocking the vault.');
  }
  if (status.keyless === true) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Account has no vault keys enrolled yet. Enroll a vault passphrase first.');
  }
  const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
  if (!user) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Cloud username is unavailable.');
  }
  if (!status.user_id || !status.pw_wrapped_keys || !status.ml_kem_1024_pk_b64 || !status.ml_dsa_87_pk_b64) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Server status omitted wrapped vault keys.');
  }
  const keyVersion = Number(status.key_version);
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Server status omitted valid key_version.');
  }

  let challenge;
  try {
    ({ body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
      method: 'POST',
      body: { username: user, purpose: 'login' },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    }));
  } catch (err) {
    await wipeWorkerOnRejectedUnlock();
    throw err;
  }
  if (!challenge?.kdf) {
    await wipeWorkerOnRejectedUnlock();
    throw new Error('Challenge response omitted KDF parameters.');
  }

  if (clientCustodyEpoch !== startClientEpoch) {
    return { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
  }

  const expectedStrictVer = (!strict && typeof pendingClearStrictVer === 'number')
    ? pendingClearStrictVer
    : undefined;
  const shouldClearServerStrict = typeof expectedStrictVer === 'number';
  const installed = await options.kernelPort.request('vault_unwrap_and_install', {
    password: passphrase,
    userId: status.user_id,
    kdfParamsJson: JSON.stringify(challenge.kdf),
    pwWrappedJson: JSON.stringify(status.pw_wrapped_keys),
    keyVersion,
    expectedKemPkB64: status.ml_kem_1024_pk_b64,
    expectedDsaPkB64: status.ml_dsa_87_pk_b64,
    expectedEpoch: workerEpochs.epoch ?? undefined,
    expectedLockEpoch: workerEpochs.lockEpoch ?? undefined,
    persistReload: options.persistReload !== false,
    strictVolatile: strict,
    clearStrictVolatile: shouldClearServerStrict,
    ...(shouldClearServerStrict ? { expectedStrictVer } : {}),
    origin: resolvedOrigin,
    headers: plainHeadersObject(options.headers),
  });
  if (typeof installed?.strict_volatile_ver === 'number') {
    lastKnownStrictVer = installed.strict_volatile_ver;
  }
  if (shouldClearServerStrict && (installed?.reload_persisted === true || installed?.reload_reason === 'strict_volatile')) {
    pendingClearStrictVer = null;
  }

  if (clientCustodyEpoch !== startClientEpoch) {
    await options.kernelPort.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false }).catch(() => {});
    return {
      unlocked: false,
      workerAck: false,
      reason: 'stale_epoch',
      reload_persisted: false,
      kernel_status: installed,
      ...(installed?.serverCleared === false ? { serverCleared: false, serverError: installed.serverError } : {}),
    };
  }

  const unlocked = Boolean(installed?.unlocked === true && installed?.workerAck === true);
  const out = {
    unlocked,
    workerAck: unlocked,
    reload_persisted: Boolean(installed?.reload_persisted),
    kernel_status: installed,
    ...(!unlocked && installed?.reason ? { reason: installed.reason } : {}),
  };
  armIdleLockIfUnlocked(out, options, resolvedOrigin);
  return out;
}

export async function pqcRecoverPassword(username, recoveryKey, newPassword, options = {}) {
  const user = typeof username === 'string' ? username.trim() : '';
  if (!user) throw new Error('Username is required.');
  if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) throw new Error('Recovery key is required.');
  if (typeof newPassword !== 'string' || !newPassword) throw new Error('New password is required.');
  // Codex H4: Browser password recovery MUST execute inside a dedicated Worker (existing
  // `kernelPort` or ephemeral `/vault-worker.js`). Fail closed when no Worker is available —
  // NEVER fall back to main-thread vault unwrap!
  const resolvedOrigin = resolveOrigin(options.origin);
  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    // Step 1: request recovery challenge (returns persisted recovery_salt in kdf.salt_b64).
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

    // Step 2 (Codex H4): Sign recovery unlock challenge inside dedicated Worker (`CTX_REAUTH` action="recover_unlock").
    const unlockSigned = await port.request('vault_recover_sign_unlock', {
      recoveryKey,
      userId: challenge.user_id,
      recoverySaltB64: challenge.kdf.salt_b64,
      origin: resolvedOrigin,
      challengeId: challenge.challenge_id,
      nonceB64: challenge.nonce_b64,
    });
    if (!unlockSigned?.workerAck || !unlockSigned?.signature_b64) {
      throw new Error('Dedicated kernel Worker failed to sign recovery unlock challenge.');
    }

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
    const keyVersion = Number(unlockResp?.key_version);
    if (!Number.isInteger(keyVersion) || keyVersion < 1) {
      throw new Error('Recovery unlock response omitted valid key_version.');
    }

    // Steps 3 & 4 (Codex H4 + M2): Unwrap recovery_wrapped_keys, verify derived public keys,
    // re-wrap under newPassword, and sign commit challenge STRICTLY inside the dedicated Worker!
    // The unwrapped 96-byte UserSecretBundle NEVER crosses to the main page and is immediately zeroized.
    const prepared = await port.request('vault_recover_prepare', {
      recoveryKey,
      userId: challenge.user_id,
      recoverySaltB64: challenge.kdf.salt_b64,
      recoveryWrappedJson: JSON.stringify(unlockResp.recovery_wrapped_keys),
      keyVersion,
      expectedKemPkB64: unlockResp.ml_kem_1024_pk_b64,
      expectedDsaPkB64: unlockResp.ml_dsa_87_pk_b64,
      newPassword,
      origin: resolvedOrigin,
      nextChallengeId: unlockResp.next_challenge_id,
      nextNonceB64: unlockResp.next_nonce_b64,
    });
    if (!prepared?.workerAck || !prepared?.commitPayload?.signature_b64) {
      throw new Error('Dedicated kernel Worker failed to prepare signed recovery commit payload.');
    }

    const { res, body } = await fetchJson('/api/cloud-auth/recover/commit', {
      method: 'POST',
      body: {
        username: user,
        ...prepared.commitPayload,
      },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });

    // Codex H5 + M4: Recovery revokes ALL sessions; erase Worker custody, wipe IDB, broadcast cross-tab,
    // and notify caller so any attached kernel detaches its revoked cloud credentials.
    let lockRes;
    let lockErr = null;
    try {
      lockRes = await pqcLockVault({
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        kernelPort: ephemeral ? undefined : port,
        idbFactory: options.idbFactory,
        BroadcastChannel: options.BroadcastChannel,
        clearServerShare: false,
        reason: 'logout',
      });
    } catch (err) {
      lockErr = err;
      broadcastVaultSync({ type: 'vault-logout', user_id: challenge.user_id, userId: challenge.user_id }, options);
    } finally {
      if (typeof options.onSessionRotated === 'function') {
        if (lockErr) {
          await Promise.resolve(options.onSessionRotated({
            op: 'recover',
            detachOnly: true,
            expectedUserId: challenge.user_id,
            response: body,
          })).catch(() => {});
        } else {
          await options.onSessionRotated({
            op: 'recover',
            detachOnly: true,
            expectedUserId: challenge.user_id,
            response: body,
          });
        }
      }
    }
    if (lockErr) throw lockErr;
    return { ...body, response: res, vault: lockRes };
  }, { allowNodeFallback: false });
}

export async function pqcChangePassword(username, oldPassword, newPassword, options = {}) {
  if (typeof oldPassword !== 'string' || !oldPassword) throw new Error('Current password is required.');
  if (typeof newPassword !== 'string' || !newPassword) throw new Error('New password is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  const mod = await loadPqcAuth(options);

  const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!status?.signed_in) throw new Error('Sign in before changing password.');
  const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
  if (!user) throw new Error('Username is required.');
  if (!status.user_id || !status.pw_wrapped_keys || !status.ml_kem_1024_pk_b64 || !status.ml_dsa_87_pk_b64) {
    throw new Error('Account has no enrolled vault keys to re-wrap.');
  }
  const keyVersion = Number(status.key_version);
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw new Error('Authenticated status omitted valid key_version.');
  }

  const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
    method: 'POST',
    body: { username: user, purpose: 'reauth', action: 'change_password' },
    origin: resolvedOrigin,
    fetchFn: options.fetchFn,
    headers: options.headers,
  });
  const userId = status.user_id;
  const oldKdfJson = JSON.stringify(challenge.kdf);

  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    let rewrapped;
    let stageId = null;
    let stagedEpoch = null;
    if (port) {
      const prep = await port.request('vault_prepare_password_change', {
        oldSecret: oldPassword,
        oldSlot: 'password',
        userId,
        oldKdfParamsOrSalt: oldKdfJson,
        oldWrappedSlotJson: JSON.stringify(status.pw_wrapped_keys),
        keyVersion,
        expectedKemPkB64: status.ml_kem_1024_pk_b64,
        expectedDsaPkB64: status.ml_dsa_87_pk_b64,
        newPassword,
      });
      rewrapped = prep.rewrapped;
      stageId = prep.stageId;
      stagedEpoch = prep.epoch;
    } else {
      if (!isNodeRuntime()) {
        throw new Error('Password change requires an active dedicated kernel Worker port in browser environments (main-thread vault unwrap is disabled).');
      }
      rewrapped = JSON.parse(mod.wasm_rewrap_for_password_change(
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
    }

    // Codex M2: Sign canonical `password_change_payload_sha384` (binds new_auth_pk, new_kdf, AND new_pw_wrapped!).
    const payloadDigestB64 = rewrapped.password_change_payload_sha384_b64
      || mod.wasm_password_change_payload_sha384_b64(
        rewrapped.new_auth_pk_b64,
        JSON.stringify(rewrapped.new_kdf_params),
        JSON.stringify(rewrapped.new_pw_wrapped_keys),
      );
    const reauthSigned = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      oldPassword,
      userId,
      oldKdfJson,
      resolvedOrigin,
      'change_password',
      challenge.challenge_id,
      challenge.nonce_b64,
      payloadDigestB64,
    ));

    let res;
    let body;
    try {
      ({ res, body } = await fetchJson('/api/cloud-auth/password', {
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
      }));
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    // Codex M4: Server committed password change & rotated session (HTTP 200)!
    // IMMEDIATELY broadcast `vault-session-rotated` AND guarantee `onSessionRotated` runs in
    // `finally` so a stale/expired Worker stage or rejected Worker RPC NEVER skips sibling
    // invalidation or local kernel credential refresh!
    await notifySessionSync(port, 'vault-session-rotated', userId, options);

    let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
    let primaryErr = null;
    try {
      const expectedMeta = {
        userId,
        keyVersion,
        mlKem1024PkB64: status.ml_kem_1024_pk_b64,
        mlDsa87PkB64: status.ml_dsa_87_pk_b64,
        pwWrappedKeys: rewrapped.new_pw_wrapped_keys,
      };
      try {
        assertServerEchoMatchesLocal(body, expectedMeta);
      } catch (err) {
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }

      if (port && stageId) {
        if (clientCustodyEpoch !== startClientEpoch) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
          vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
        } else {
          const committed = await port.request('vault_commit_staged', {
            stageId,
            expectedEpoch: stagedEpoch,
            serverEcho: body,
            persistReload: options.persistReload !== false,
            strictVolatile: strict,
            origin: resolvedOrigin,
            headers: plainHeadersObject(options.headers),
            broadcastSessionRotated: false,
          });
          const committedOk = Boolean(committed?.unlocked === true && committed?.workerAck === true);
          if (ephemeral) {
            vault = {
              unlocked: false,
              workerAck: false,
              reason: committedOk ? 'ephemeral_vault_worker_terminated' : (committed?.reason ?? 'worker_ack_missing'),
              reload_persisted: Boolean(committed?.reload_persisted),
            };
          } else {
            vault = {
              unlocked: committedOk,
              workerAck: committedOk,
              reload_persisted: Boolean(committed?.reload_persisted),
              kernel_status: committed,
              ...(!committedOk && committed?.reason ? { reason: committed.reason } : {}),
            };
            armIdleLockIfUnlocked(vault, options, resolvedOrigin);
          }
        }
      }
    } catch (err) {
      primaryErr = err;
    } finally {
      if (typeof options.onSessionRotated === 'function') {
        const cbArgs = {
          op: 'change_password',
          detachOnly: false,
          expectedUserId: userId,
          response: body,
        };
        if (primaryErr) {
          await Promise.resolve(options.onSessionRotated(cbArgs)).catch(() => {});
        } else {
          await options.onSessionRotated(cbArgs);
        }
      }
    }
    if (primaryErr) throw primaryErr;

    return { ...body, response: res, vault };
  });
}

export async function pqcRotateIdentity(username, password, recoveryKey, options = {}) {
  if (typeof password !== 'string' || !password) throw new Error('Current password is required.');
  if (options.currentPassword !== undefined && options.currentPassword !== password) {
    throw Object.assign(
      new Error('options.currentPassword must match password during identity rotation so login auth_pk and vault wrap password cannot diverge.'),
      { code: 'password_mismatch', errno: 'EINVAL' },
    );
  }
  if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) throw new Error('Recovery key is required.');
  const resolvedOrigin = resolveOrigin(options.origin);
  const strict = isStrictVolatileMode(options.storage);
  const startClientEpoch = clientCustodyEpoch;
  const mod = await loadPqcAuth(options);

  const status = await pqcCloudStatus({ ...options, origin: resolvedOrigin });
  if (!status?.signed_in) throw new Error('Sign in before rotating identity keys.');
  if (status.keyless === true || !status.user_id) {
    throw new Error('Account has no enrolled vault keys to rotate.');
  }
  const curKeyVersion = Number(status.key_version);
  if (!Number.isInteger(curKeyVersion) || curKeyVersion < 1) {
    throw new Error('Authenticated status omitted valid key_version.');
  }
  // Codex H2: ALWAYS require and use the authoritative `recovery_salt_b64` from authenticated
  // server status. NEVER allow a caller override ahead of authenticated status, NEVER fall back
  // to `challenge.kdf.salt_b64`, and fail closed if missing OR if caller supplied a conflicting value!
  const authoritativeRecoverySaltB64 = typeof status.recovery_salt_b64 === 'string'
    ? status.recovery_salt_b64.trim()
    : '';
  if (!authoritativeRecoverySaltB64) {
    throw new Error('Persisted recovery_salt_b64 is missing from authenticated account status; refusing identity rotation to protect account recovery.');
  }
  const callerRecoverySaltB64 = typeof options.recoverySaltB64 === 'string'
    ? options.recoverySaltB64.trim()
    : '';
  if (callerRecoverySaltB64 && callerRecoverySaltB64 !== authoritativeRecoverySaltB64) {
    throw new Error('Caller recoverySaltB64 conflicts with authoritative recovery_salt_b64 from authenticated server status.');
  }
  const recoverySaltB64 = authoritativeRecoverySaltB64;

  const userId = status.user_id;
  const newKeyVersion = curKeyVersion + 1;
  const allowUnmigrated = options.allowUnmigratedPersonalVolumes === true;

  // Wave E B2 + Round-3: Pre-flight populated encrypted volume count BEFORE consuming
  // the single-use reauth challenge so any fetch failure or locked-vault check fails closed
  // cleanly without discarding a challenge. The vault Worker ALWAYS performs its own
  // authoritative same-origin `GET /api/cloud-auth/rotation-volumes` fetch when building wraps
  // and NEVER accepts page-supplied `volumes` or `members`.
  if (options.rotationVolumes !== undefined) {
    throw Object.assign(
      new Error('options.rotationVolumes is not permitted; the vault Worker fetches /api/cloud-auth/rotation-volumes directly.'),
      { errno: 'EINVAL' },
    );
  }
  let callerVolumeHandoffs = null;
  let callerPublisherKeyRewraps = null;
  let pendingRotationVolumeCount = 0;
  let pendingRotationPublisherKeyCount = 0;
  if (options.volumeHandoffs !== undefined) {
    if (!Array.isArray(options.volumeHandoffs)) {
      throw new Error('options.volumeHandoffs must be an array when supplied.');
    }
    callerVolumeHandoffs = options.volumeHandoffs;
  }
  if (options.publisherKeyRewraps !== undefined) {
    if (!Array.isArray(options.publisherKeyRewraps)) {
      throw new Error('options.publisherKeyRewraps must be an array when supplied.');
    }
    callerPublisherKeyRewraps = options.publisherKeyRewraps;
  }
  // H9 / H14: Validate `(owner_id, publisher_key_id, key_version)` coverage against authoritative
  // `/api/cloud-auth/rotation-volumes` inventory unless `allowUnmigrated` is explicitly set.
  const validatePublisherKeyRewrapCoverage = (rewraps, requiredInventory, sourceLabel) => {
    const provided = new Map();
    for (let i = 0; i < rewraps.length; i++) {
      const item = rewraps[i];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw Object.assign(
          new Error(`${sourceLabel}[${i}] must be a publisher key rewrap object.`),
          { code: 'invalid_publisher_key_rewrap', errno: 'EINVAL' },
        );
      }
      const pkId = typeof item.publisher_key_id === 'string' ? item.publisher_key_id.trim() : '';
      const rawOwner = typeof item.owner_id === 'string' && item.owner_id.trim()
        ? item.owner_id.trim()
        : (Array.isArray(item.wraps) && typeof item.wraps[0]?.owner_id === 'string'
            ? item.wraps[0].owner_id.trim()
            : '');
      const keyVer = Number(item.key_version);
      if (!pkId || !rawOwner || !Number.isInteger(keyVer) || keyVer < 1 || keyVer > 0xffffffff) {
        throw Object.assign(
          new Error(`${sourceLabel}[${i}] requires valid owner_id, publisher_key_id, and key_version.`),
          { code: 'invalid_publisher_key_rewrap', errno: 'EINVAL' },
        );
      }
      if (!Array.isArray(item.wraps) || item.wraps.length === 0) {
        throw Object.assign(
          new Error(`${sourceLabel}[${i}] (${rawOwner}/${pkId}) requires at least one wrap entry.`),
          { code: 'invalid_publisher_key_rewrap', errno: 'EINVAL' },
        );
      }
      if (
        item.new_key_version !== undefined
        && (!Number.isInteger(Number(item.new_key_version)) || Number(item.new_key_version) !== keyVer + 1)
      ) {
        throw Object.assign(
          new Error(`${sourceLabel}[${i}] (${rawOwner}/${pkId}) has invalid new_key_version.`),
          { code: 'invalid_publisher_key_rewrap', errno: 'EINVAL' },
        );
      }
      const composite = `${rawOwner}\0${pkId}`;
      if (provided.has(composite)) {
        throw Object.assign(
          new Error(`Duplicate publisher key rewrap for '${rawOwner}/${pkId}' in ${sourceLabel}.`),
          { code: 'duplicate_publisher_key_rewrap', errno: 'EINVAL' },
        );
      }
      provided.set(composite, keyVer);
    }
    if (!allowUnmigrated && requiredInventory.length > 0) {
      const missing = [];
      for (const req of requiredInventory) {
        const composite = `${req.owner_id}\0${req.publisher_key_id}`;
        const gotVer = provided.get(composite);
        if (gotVer === undefined) {
          missing.push(`${req.owner_id}/${req.publisher_key_id}@v${req.key_version}`);
        } else if (gotVer !== req.key_version) {
          missing.push(`${req.owner_id}/${req.publisher_key_id} (expected v${req.key_version}, got v${gotVer})`);
        }
      }
      if (missing.length > 0) {
        throw Object.assign(
          new Error(
            `Incomplete publisher_key_rewraps in ${sourceLabel}: missing or mismatched active wrapped publisher key(s): ${missing.join(', ')}.`,
          ),
          { code: 'incomplete_publisher_key_rewraps', errno: 'EINVAL' },
        );
      }
    }
  };
  const authoritativePublisherKeys = [];
  if (callerVolumeHandoffs === null || callerPublisherKeyRewraps === null || !allowUnmigrated) {
    const { body: rotVolsBody } = await fetchJson('/api/cloud-auth/rotation-volumes', {
      method: 'GET',
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    if (!rotVolsBody || rotVolsBody.ok !== true || !Array.isArray(rotVolsBody.volumes)) {
      throw new Error('Failed to load encrypted rotation inventory from /api/cloud-auth/rotation-volumes; refusing identity rotation to protect volume and publisher key access.');
    }
    if (rotVolsBody.publisher_keys !== undefined && !Array.isArray(rotVolsBody.publisher_keys)) {
      throw new Error('Malformed publisher_keys inventory returned by /api/cloud-auth/rotation-volumes; refusing identity rotation to protect publisher key access.');
    }
    if (callerVolumeHandoffs === null) {
      for (const v of rotVolsBody.volumes) {
        if (!v || typeof v !== 'object') {
          throw new Error('Malformed volume snapshot returned for identity rotation handoff.');
        }
        if (v.populated === false) continue;
        if (v.meta?.mode === 'public_unencrypted') continue;
        pendingRotationVolumeCount += 1;
      }
    }
    if (Array.isArray(rotVolsBody.publisher_keys)) {
      const seenInv = new Set();
      for (const pk of rotVolsBody.publisher_keys) {
        if (!pk || typeof pk !== 'object') {
          throw new Error('Malformed publisher key entry returned for identity rotation handoff.');
        }
        const pkId = typeof pk.id === 'string' ? pk.id.trim() : '';
        const ownerId = typeof pk.owner_id === 'string' ? pk.owner_id.trim() : '';
        const keyVer = Number(pk.key_version);
        if (!pkId || !ownerId || !Number.isInteger(keyVer) || keyVer < 1 || keyVer > 0xffffffff) {
          throw new Error('Malformed publisher key entry returned for identity rotation handoff.');
        }
        const composite = `${ownerId}\0${pkId}`;
        if (seenInv.has(composite)) {
          throw new Error(`Duplicate publisher key entry '${ownerId}/${pkId}' in rotation inventory.`);
        }
        seenInv.add(composite);
        authoritativePublisherKeys.push({ owner_id: ownerId, publisher_key_id: pkId, key_version: keyVer });
      }
    }
    if (callerPublisherKeyRewraps === null) {
      pendingRotationPublisherKeyCount = authoritativePublisherKeys.length;
    }
  }
  if (callerPublisherKeyRewraps !== null) {
    validatePublisherKeyRewrapCoverage(
      callerPublisherKeyRewraps,
      authoritativePublisherKeys,
      'options.publisherKeyRewraps',
    );
  }

  return withVaultWorkerPort(options, async (port, { ephemeral }) => {
    let skipHandoffsDueToLockedOptIn = false;
    let vaultUnlocked = false;
    const needWorkerPrep = callerVolumeHandoffs === null || callerPublisherKeyRewraps === null;
    if (needWorkerPrep) {
      if (port) {
        const curVaultStatus = await port.request('vault_status', {});
        vaultUnlocked = curVaultStatus?.unlocked === true;
      }
      const totalPending = pendingRotationVolumeCount + pendingRotationPublisherKeyCount;
      if (totalPending > 0) {
        const descParts = [];
        if (pendingRotationVolumeCount > 0) {
          descParts.push(`${pendingRotationVolumeCount} populated encrypted personal volume(s)`);
        }
        if (pendingRotationPublisherKeyCount > 0) {
          descParts.push(`${pendingRotationPublisherKeyCount} wrapped organization publisher key(s)`);
        }
        const desc = descParts.join(' and ');
        if (!port) {
          if (!allowUnmigrated) {
            throw Object.assign(
              new Error(
                `Cannot rotate identity: ${desc} require key handoff, but no unlocked vault Worker is available. Unlock your vault first (or pass allowUnmigratedPersonalVolumes: true to skip migration).`,
              ),
              { code: 'vault_locked', errno: 'EACCES' },
            );
          }
          skipHandoffsDueToLockedOptIn = true;
        } else if (!vaultUnlocked) {
          if (!allowUnmigrated) {
            throw Object.assign(
              new Error(
                `Cannot rotate identity: vault is locked and ${desc} require key handoff. Unlock your vault first (or pass allowUnmigratedPersonalVolumes: true to skip migration).`,
              ),
              { code: 'vault_locked', errno: 'EACCES' },
            );
          }
          skipHandoffsDueToLockedOptIn = true;
        }
      }
    }

    const user = (typeof username === 'string' && username.trim()) || status.cloud_user;
    const { body: challenge } = await fetchJson('/api/cloud-auth/challenge', {
      method: 'POST',
      body: { username: user, purpose: 'reauth', action: 'rotate_identity' },
      origin: resolvedOrigin,
      fetchFn: options.fetchFn,
      headers: options.headers,
    });
    const kdfJson = JSON.stringify(challenge.kdf);

    const currentPassword = password;

    let rotated;
    let stageId = null;
    let stagedEpoch = null;
    if (port) {
      const prep = await port.request('vault_prepare_rotation', {
        userId,
        password,
        currentPassword,
        recoveryKey,
        kdfParamsJson: kdfJson,
        currentKdfParamsJson: kdfJson,
        recoverySaltB64,
        newKeyVersion,
      });
      rotated = prep.rotated;
      stageId = prep.stageId;
      stagedEpoch = prep.epoch;
    } else {
      rotated = JSON.parse(mod.wasm_generate_rotated_identity(
        userId,
        password,
        recoveryKey,
        kdfJson,
        recoverySaltB64,
        newKeyVersion,
      ));
    }

    let volumeHandoffs = callerVolumeHandoffs ?? [];
    let publisherKeyRewraps = callerPublisherKeyRewraps ?? [];
    if (needWorkerPrep && port && vaultUnlocked && !skipHandoffsDueToLockedOptIn) {
      try {
        // Security invariant (Wave E Round-3 + Phase 2 #133 + H14): pass ONLY `stageId`,
        // `expectedEpoch`, and optional `expectedNewKemPkB64` assertion. Even when explicit
        // `options.volumeHandoffs` is passed, still prepare `publisher_key_rewraps` inside the
        // vault Worker unless `options.publisherKeyRewraps` was also explicitly provided!
        const handoffResp = await port.request('vault_prepare_volume_handoffs', {
          stageId,
          expectedEpoch: stagedEpoch,
          expectedNewKemPkB64: rotated.ml_kem_1024_pk_b64,
        });
        if (
          !handoffResp
          || !Array.isArray(handoffResp.volume_handoffs)
          || (handoffResp.publisher_key_rewraps !== undefined && !Array.isArray(handoffResp.publisher_key_rewraps))
        ) {
          throw new Error('vault_prepare_volume_handoffs returned an invalid response.');
        }
        if (callerVolumeHandoffs === null) {
          volumeHandoffs = handoffResp.volume_handoffs;
        }
        if (callerPublisherKeyRewraps === null) {
          if (!Array.isArray(handoffResp.publisher_key_rewraps)) {
            if (pendingRotationPublisherKeyCount > 0) {
              throw Object.assign(
                new Error(
                  `vault_prepare_volume_handoffs omitted publisher_key_rewraps while ${pendingRotationPublisherKeyCount} active wrapped publisher key(s) require rewrap.`,
                ),
                { code: 'incomplete_publisher_key_rewraps', errno: 'EIO' },
              );
            }
            publisherKeyRewraps = [];
          } else {
            validatePublisherKeyRewrapCoverage(
              handoffResp.publisher_key_rewraps,
              authoritativePublisherKeys,
              'vault_prepare_volume_handoffs.publisher_key_rewraps',
            );
            publisherKeyRewraps = handoffResp.publisher_key_rewraps;
          }
        }
      } catch (err) {
        if (err?.code === 'vault_locked' && allowUnmigrated) {
          volumeHandoffs = callerVolumeHandoffs ?? [];
          publisherKeyRewraps = callerPublisherKeyRewraps ?? [];
        } else {
          if (port && stageId) {
            await port.request('vault_discard_staged', { stageId }).catch(() => {});
          }
          throw err;
        }
      }
    }

    // Wave E Round-4: Byte- and count-aware pre-staging so EVERY `POST /api/cloud-auth/rotation-handoffs`
    // batch AND the final inline `volume_handoffs` sent to `POST /api/cloud-auth/rotate-identity` stay
    // strictly `<= 768 KiB` JSON AND `<= 256` items. Every pre-staged item's canonical SHA-384 digest
    // is verified against any server-returned staged digest and bound into BOTH PoP signatures via
    // `staged_handoff_digests` (`os.pqc.rotate-payload-bound.v3\0`).
    const preStagedBatches = [];
    const stagedHandoffDigests = [];
    let inlineHandoffs = [];
    const maxBatchItems = options.maxHandoffBatchItems ?? MAX_ROTATION_HANDOFF_BATCH;
    const maxBatchBytes = options.maxHandoffBatchBytes ?? MAX_ROTATION_HANDOFF_BATCH_BYTES;
    const preStageChunk = async chunk => {
      const chunkDigests = await Promise.all(
        chunk.map(async h => ({
          ...(h.tenant ? { tenant: h.tenant } : {}),
          volume_id: h.volume_id,
          handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h, options.cryptoApi),
        })),
      );
      const { body: batchBody } = await fetchJson('/api/cloud-auth/rotation-handoffs', {
        method: 'POST',
        body: { handoffs: chunk },
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      });
      if (batchBody && batchBody.ok === false) {
        throw new Error(batchBody.error || 'Pre-staging volume rotation handoff batch failed.');
      }
      if (Array.isArray(batchBody?.skipped_handoffs) && batchBody.skipped_handoffs.length > 0) {
        throw Object.assign(
          new Error(`Pre-staging volume rotation handoff batch skipped ${batchBody.skipped_handoffs.length} volume(s); aborting identity rotation.`),
          { code: 'handoff_batch_skipped', skipped_handoffs: batchBody.skipped_handoffs },
        );
      }
      verifyServerStagedHandoffDigests(batchBody, chunkDigests, { requireStage: true });
      stagedHandoffDigests.push(...chunkDigests);
      preStagedBatches.push(batchBody ?? { ok: true, count: chunk.length });
    };
    if (volumeHandoffs.length > 0) {
      try {
        const chunks = chunkRotationHandoffs(volumeHandoffs, {
          maxItems: maxBatchItems,
          maxBytes: maxBatchBytes,
        });
        for (let i = 0; i < chunks.length - 1; i++) {
          await preStageChunk(chunks[i]);
        }
        const tail = chunks[chunks.length - 1];
        const tailInlineBytes = stagedHandoffDigests.length > 0
          ? utf8.encode(JSON.stringify({
              volume_handoffs: tail,
              staged_handoff_digests: stagedHandoffDigests,
            })).byteLength
          : utf8.encode(JSON.stringify(tail)).byteLength;
        if (tailInlineBytes > maxBatchBytes) {
          await preStageChunk(tail);
          inlineHandoffs = [];
        } else {
          inlineHandoffs = tail;
        }
      } catch (err) {
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }
    }

    let boundPayloadSha384B64;
    try {
      const basePayloadSha384B64 = rotated.payload_sha384_b64
        || mod.wasm_rotate_identity_payload_sha384_b64(
          newKeyVersion,
          rotated.ml_kem_1024_pk_b64,
          rotated.ml_dsa_87_pk_b64,
          JSON.stringify(rotated.pw_wrapped_keys),
          JSON.stringify(rotated.recovery_wrapped_keys),
        );
      boundPayloadSha384B64 = await computeBoundRotateIdentityPayloadSha384B64(
        basePayloadSha384B64,
        inlineHandoffs,
        stagedHandoffDigests,
        options.cryptoApi,
      );
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    // Password reauth signature over canonical handoff-bound rotate-identity payload digest.
    const reauthSigned = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      currentPassword,
      userId,
      kdfJson,
      resolvedOrigin,
      'rotate_identity',
      challenge.challenge_id,
      challenge.nonce_b64,
      boundPayloadSha384B64,
    ));

    // Codex H2 + Wave E Round-3/Round-4: Proof-of-possession signature over the exact same v3 bound digest!
    const recoveryProof = JSON.parse(mod.wasm_sign_rotate_identity_recovery_proof(
      recoveryKey,
      userId,
      recoverySaltB64,
      resolvedOrigin,
      challenge.challenge_id,
      challenge.nonce_b64,
      boundPayloadSha384B64,
    ));

    let res;
    let body;
    try {
      ({ res, body } = await fetchJson('/api/cloud-auth/rotate-identity', {
        method: 'POST',
        body: {
          challenge_id: challenge.challenge_id,
          signature_b64: reauthSigned.signature_b64,
          recovery_sig_b64: recoveryProof.signature_b64,
          new_key_version: newKeyVersion,
          ml_kem_1024_pk_b64: rotated.ml_kem_1024_pk_b64,
          ml_dsa_87_pk_b64: rotated.ml_dsa_87_pk_b64,
          pw_wrapped_keys: rotated.pw_wrapped_keys,
          recovery_wrapped_keys: rotated.recovery_wrapped_keys,
          ...(inlineHandoffs.length > 0 ? { volume_handoffs: inlineHandoffs } : {}),
          ...(stagedHandoffDigests.length > 0 ? { staged_handoff_digests: stagedHandoffDigests } : {}),
          ...(publisherKeyRewraps.length > 0 ? { publisher_key_rewraps: publisherKeyRewraps } : {}),
        },
        origin: resolvedOrigin,
        fetchFn: options.fetchFn,
        headers: options.headers,
      }));
    } catch (err) {
      if (port && stageId) {
        await port.request('vault_discard_staged', { stageId }).catch(() => {});
      }
      throw err;
    }

    // Codex M4: Server committed identity rotation & rotated session (HTTP 200)!
    // IMMEDIATELY broadcast `vault-session-rotated` AND guarantee `onSessionRotated` runs in
    // `finally` so a stale/expired Worker stage or rejected Worker RPC NEVER skips sibling
    // invalidation or local kernel credential refresh!
    await notifySessionSync(port, 'vault-session-rotated', userId, options);

    let vault = { unlocked: false, workerAck: false, reason: 'no_kernel_port', reload_persisted: false };
    let primaryErr = null;
    try {
      // Codex H3: Verify authoritative server echo BEFORE installing rotated custody!
      const expectedMeta = {
        userId,
        keyVersion: newKeyVersion,
        mlKem1024PkB64: rotated.ml_kem_1024_pk_b64,
        mlDsa87PkB64: rotated.ml_dsa_87_pk_b64,
        pwWrappedKeys: rotated.pw_wrapped_keys,
      };
      try {
        assertServerEchoMatchesLocal(body, expectedMeta);
      } catch (err) {
        if (port && stageId) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
        }
        throw err;
      }

      if (port && stageId) {
        if (clientCustodyEpoch !== startClientEpoch) {
          await port.request('vault_discard_staged', { stageId }).catch(() => {});
          vault = { unlocked: false, workerAck: false, reason: 'stale_epoch', reload_persisted: false };
        } else {
          const committed = await port.request('vault_commit_staged', {
            stageId,
            expectedEpoch: stagedEpoch,
            serverEcho: body,
            persistReload: options.persistReload !== false,
            strictVolatile: strict,
            origin: resolvedOrigin,
            headers: plainHeadersObject(options.headers),
            broadcastSessionRotated: false,
          });
          const committedOk = Boolean(committed?.unlocked === true && committed?.workerAck === true);
          if (ephemeral) {
            vault = {
              unlocked: false,
              workerAck: false,
              reason: committedOk ? 'ephemeral_vault_worker_terminated' : (committed?.reason ?? 'worker_ack_missing'),
              reload_persisted: Boolean(committed?.reload_persisted),
            };
          } else {
            vault = {
              unlocked: committedOk,
              workerAck: committedOk,
              reload_persisted: Boolean(committed?.reload_persisted),
              kernel_status: committed,
              ...(!committedOk && committed?.reason ? { reason: committed.reason } : {}),
            };
            armIdleLockIfUnlocked(vault, options, resolvedOrigin);
          }
        }
      }
    } catch (err) {
      primaryErr = err;
    } finally {
      if (typeof options.onSessionRotated === 'function') {
        const cbArgs = {
          op: 'rotate_identity',
          detachOnly: false,
          expectedUserId: userId,
          response: body,
        };
        if (primaryErr) {
          await Promise.resolve(options.onSessionRotated(cbArgs)).catch(() => {});
        } else {
          await options.onSessionRotated(cbArgs);
        }
      }
    }
    if (primaryErr) throw primaryErr;

    return {
      ...body,
      prior_key_retained: Boolean(body?.prior_key_retained),
      skipped_handoffs: Array.isArray(body?.skipped_handoffs) ? body.skipped_handoffs : [],
      ...(preStagedBatches.length > 0 ? { pre_staged_handoff_batches: preStagedBatches.length } : {}),
      response: res,
      new_key_version: newKeyVersion,
      vault,
    };
  });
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

/**
 * Generate a dual `ML-DSA-87` + `SLH-DSA-SHA2-256s` Publisher Keypair via the dedicated kernel
 * Worker vault host (`vault_generate_publisher_key`, Phase 2 `#133`).
 *
 * - `custodyMode: "wrapped"`: requires an active `options.kernelPort` so `UserSecretBundle` and
 *   the plaintext 128-byte publisher seed bundle NEVER leave Worker memory.
 * - `custodyMode: "offline_ci"`: returns one-time `offline_bundle_b64` for local `0600` CI export.
 */
export async function pqcGeneratePublisherKey(
  { orgSlug, slug, publisherKeyId, custodyMode = 'wrapped', rotate } = {},
  options = {},
) {
  if (custodyMode !== 'wrapped' && custodyMode !== 'offline_ci') {
    throw new Error('custodyMode must be "wrapped" or "offline_ci".');
  }
  if (options.kernelPort?.request) {
    // B1 invariant: NEVER forward page-supplied `recipients`, `ownerId`, or `keyVersion`;
    // the vault Worker fetches active org owners and registers the key directly.
    return await options.kernelPort.request('vault_generate_publisher_key', {
      orgSlug,
      ...(slug !== undefined ? { slug } : {}),
      ...(publisherKeyId !== undefined ? { publisherKeyId } : {}),
      custodyMode,
      ...(rotate !== undefined ? { rotate } : {}),
    });
  }
  if (custodyMode === 'offline_ci') {
    const mod = await loadPqcAuth(options);
    if (typeof mod?.wasm_generate_publisher_key_offline !== 'function') {
      throw new Error('Loaded pqc-auth WASM does not export wasm_generate_publisher_key_offline.');
    }
    return JSON.parse(mod.wasm_generate_publisher_key_offline());
  }
  throw new Error('kernelPort is required to generate a wrapped publisher keypair inside the vault Worker.');
}

/**
 * Authoritatively fetch active org owner `ML-KEM-1024` keys and commit a wrapped dual Publisher
 * Key re-wrap (or fresh dual-key rotation when `rotation_required` is set) strictly inside the
 * dedicated kernel Worker (`vault_rewrap_publisher_key`).
 */
export async function pqcRewrapPublisherKey(
  {
    orgSlug,
    publisherKeyId,
    forceFreshKeys,
  } = {},
  options = {},
) {
  if (!options.kernelPort?.request) {
    throw new Error('kernelPort is required to rewrap a publisher keypair inside the vault Worker.');
  }
  return await options.kernelPort.request('vault_rewrap_publisher_key', {
    orgSlug,
    publisherKeyId,
    ...(forceFreshKeys === true ? { forceFreshKeys: true } : {}),
  });
}

/**
 * Verify a canonical `PublisherKeyWrapV1` signature against `expectedGranterVkB64` (2592 B ML-DSA-87 PK).
 */
export async function pqcVerifyPublisherKeyWrap(wrap, expectedGranterVkB64, options = {}) {
  const mod = await loadPqcAuth(options);
  if (typeof mod?.wasm_verify_publisher_key_wrap !== 'function') {
    throw new Error('Loaded pqc-auth WASM does not export wasm_verify_publisher_key_wrap.');
  }
  const wrapJson = typeof wrap === 'string' ? wrap : JSON.stringify(wrap);
  const vkBytes = expectedGranterVkB64 instanceof Uint8Array
    ? expectedGranterVkB64
    : decodeBase64Url(expectedGranterVkB64);
  return Boolean(mod.wasm_verify_publisher_key_wrap(wrapJson, vkBytes));
}

/**
 * Authoritatively fetch the pending DEK request & caller wrap inside the dedicated kernel Worker,
 * emit a signed `DekWrapV2` with identical DEK & `dek_commit_b64`, and commit approval directly
 * from inside the Worker (`vault_approve_dek_request`). Never returns raw wrap bytes to page JS.
 */
export async function pqcApproveDekRequest(
  {
    tenant,
    volumeId,
    requestId,
    expectedRequesterKemKidHex,
  } = {},
  options = {},
) {
  if (!options.kernelPort?.request) {
    throw new Error('kernelPort is required to approve a volume DEK request inside the vault Worker.');
  }
  return await options.kernelPort.request('vault_approve_dek_request', {
    ...(tenant ? { tenant } : {}),
    volumeId,
    requestId,
    ...(expectedRequesterKemKidHex ? { expectedRequesterKemKidHex } : {}),
  });
}

/**
 * Authoritatively fetch approved wrap holders + historical `COWK` v2 keyring, generate a fresh
 * 32-byte volume DEK, and commit `attach_rw` / `rotate_key_epoch` / `detach_rw` strictly inside
 * the dedicated kernel Worker (`vault_rotate_volume_dek`). Never returns raw wraps or keyrings.
 */
export async function pqcRotateVolumeDek(
  {
    tenant,
    volumeId,
  } = {},
  options = {},
) {
  if (!options.kernelPort?.request) {
    throw new Error('kernelPort is required to rotate a volume DEK inside the vault Worker.');
  }
  return await options.kernelPort.request('vault_rotate_volume_dek', {
    ...(tenant ? { tenant } : {}),
    volumeId,
  });
}

// ---------------------------------------------------------------------------
// Phase 3 (#134): v4 Dual-Sig Catalog DDI Signing, Independent Verification &
// Linux-Faithful Archive Safety Inspection
// ---------------------------------------------------------------------------

export const CATALOG_DDI_V4_DOMAIN = 'os.catalog.ddi.v4';
export const DELEGATION_V4_DOMAIN = 'os.delegation.v4';
export const CATALOG_DDI_V4_VERSION = 4;
const PQC_ML_DSA_87_ALG = 'ml-dsa-87';
const PQC_SLH_DSA_256S_ALG = 'slh-dsa-sha2-256s';
const PQC_ML_DSA_87_PK_LEN = 2592;
const PQC_ML_DSA_87_SIG_LEN = 4627;
const PQC_SLH_DSA_256S_PK_LEN = 64;
const PQC_SLH_DSA_256S_SIG_LEN = 29792;
const PQC_HEX96_RE = /^[a-f0-9]{96}$/;
const PQC_CATALOG_SCOPES = new Set(['official_public', 'private', 'org']);
const PQC_DDI_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);
const PQC_MANIFEST_ALLOWED_KEYS = new Set([
  'schema_version',
  'publisher',
  'scope',
  'kind',
  'slug',
  'version',
  'publisher_key_id',
  'key_epoch',
  'root_digest_sha384',
  'encryption_mode',
  'oci_ref',
  'volume_id',
  'tenant',
  'description',
  'architecture',
  'size_bytes',
  'created_at',
]);
const PQC_DELEGATION_ALLOWED_KEYS = new Set([
  'version',
  'delegation_id',
  'scope',
  'publisher',
  'publisher_key_id',
  'key_epoch',
  'ml_dsa_87_pk_b64',
  'dsa_kid_hex',
  'slh_dsa_sha2_256s_pk_b64',
  'slh_kid_hex',
  'not_before',
  'expires_at',
  'revocation_seq',
]);
const PQC_UTF8_ENC = new TextEncoder();

function pqcU32Be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

function pqcU64Be(n) {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw new RangeError('u64 value out of range.');
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, false);
  return b;
}

function pqcCtEqualAscii(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function pqcEncodeB64Url(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
  }
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pqcDecodeB64UrlExact(str, expectedLen) {
  if (typeof str !== 'string' || str.length === 0 || !/^[A-Za-z0-9_-]+$/.test(str)) {
    return null;
  }
  let out;
  try {
    if (typeof Buffer !== 'undefined') {
      out = new Uint8Array(Buffer.from(str, 'base64url'));
    } else {
      const pad = (4 - (str.length % 4)) % 4;
      if (pad === 3) return null;
      const std = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
      const bin = atob(std);
      out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    }
  } catch {
    return null;
  }
  if (pqcEncodeB64Url(out) !== str) return null;
  if (expectedLen != null && out.byteLength !== expectedLen) return null;
  return out;
}

/**
 * Exact byte-for-byte JS mirror of `pqc_common::encode_fields`:
 * `u32be(fields.length) || (u32be(field.length) || field)*`.
 */
export function pqcEncodeFields(fields) {
  const chunks = fields.map(f => (f instanceof Uint8Array ? f : PQC_UTF8_ENC.encode(String(f))));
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

/**
 * Canonical 11-field `CatalogDdiManifestV4` dual-signature transcript (`#1101` §1 / `#1105` §2).
 * `manifestSha384Raw` MUST be the raw 48-byte `SHA-384(manifest_json_utf8_bytes)`.
 */
export function pqcCatalogDdiV4Transcript(manifest, manifestSha384Raw) {
  if (!(manifestSha384Raw instanceof Uint8Array) || manifestSha384Raw.byteLength !== 48) {
    throw new TypeError('manifestSha384Raw must be a 48-byte Uint8Array.');
  }
  const keyEpoch = Number(manifest?.key_epoch);
  if (!Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 0xffffffff) {
    throw new RangeError('manifest.key_epoch must be a positive u32 integer.');
  }
  return pqcEncodeFields([
    CATALOG_DDI_V4_DOMAIN,
    '4',
    String(manifest.publisher),
    String(manifest.scope),
    String(manifest.kind),
    String(manifest.slug),
    String(manifest.version),
    String(manifest.publisher_key_id),
    pqcU32Be(keyEpoch),
    String(manifest.root_digest_sha384),
    manifestSha384Raw,
  ]);
}

/**
 * Canonical 14-field `ColdRootDelegationV4` dual-signature transcript (`#1101` §2 / `#1105` §3).
 */
export function pqcDelegationV4Transcript(delegation, mlDsa87PkRaw, slhDsaPkRaw) {
  if (!(mlDsa87PkRaw instanceof Uint8Array) || mlDsa87PkRaw.byteLength !== PQC_ML_DSA_87_PK_LEN) {
    throw new TypeError('mlDsa87PkRaw must be a 2592-byte Uint8Array.');
  }
  if (!(slhDsaPkRaw instanceof Uint8Array) || slhDsaPkRaw.byteLength !== PQC_SLH_DSA_256S_PK_LEN) {
    throw new TypeError('slhDsaPkRaw must be a 64-byte Uint8Array.');
  }
  return pqcEncodeFields([
    DELEGATION_V4_DOMAIN,
    '4',
    String(delegation.delegation_id),
    String(delegation.scope),
    String(delegation.publisher),
    String(delegation.publisher_key_id),
    pqcU32Be(Number(delegation.key_epoch)),
    String(delegation.dsa_kid_hex),
    String(delegation.slh_kid_hex),
    pqcU64Be(delegation.not_before),
    pqcU64Be(delegation.expires_at),
    pqcU64Be(delegation.revocation_seq),
    mlDsa87PkRaw,
    slhDsaPkRaw,
  ]);
}

/**
 * Strict RFC 8259 JSON parser rejecting duplicate object keys at every depth.
 */
function parseStrictUniqueJson(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  let pos = 0;
  const len = text.length;
  const skipWs = () => {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  };
  const parseString = () => {
    if (text.charCodeAt(pos) !== 0x22) throw new SyntaxError('Expected string');
    const start = pos;
    pos += 1;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x5c) {
        pos += 2;
      } else if (c === 0x22) {
        pos += 1;
        return JSON.parse(text.slice(start, pos));
      } else if (c < 0x20) {
        throw new SyntaxError('Control character in JSON string');
      } else {
        pos += 1;
      }
    }
    throw new SyntaxError('Unterminated JSON string');
  };
  const parseValue = depth => {
    if (depth > 32) throw new SyntaxError('JSON nesting too deep');
    skipWs();
    if (pos >= len) throw new SyntaxError('Unexpected end of JSON');
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      pos += 1;
      const obj = Object.create(null);
      const seen = new Set();
      skipWs();
      if (text.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return obj;
      }
      for (;;) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) throw new SyntaxError(`Duplicate JSON key: ${key}`);
        seen.add(key);
        skipWs();
        if (text.charCodeAt(pos) !== 0x3a) throw new SyntaxError('Expected colon');
        pos += 1;
        obj[key] = parseValue(depth + 1);
        skipWs();
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
        } else if (sep === 0x7d) {
          pos += 1;
          return obj;
        } else {
          throw new SyntaxError('Expected comma or closing brace');
        }
      }
    }
    if (c === 0x5b) {
      pos += 1;
      const arr = [];
      skipWs();
      if (text.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skipWs();
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
        } else if (sep === 0x5d) {
          pos += 1;
          return arr;
        } else {
          throw new SyntaxError('Expected comma or closing bracket');
        }
      }
    }
    if (c === 0x22) return parseString();
    const start = pos;
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x2c || ch === 0x7d || ch === 0x5d || ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        break;
      }
      pos += 1;
    }
    return JSON.parse(text.slice(start, pos));
  };
  try {
    const val = parseValue(0);
    skipWs();
    if (pos !== len) return null;
    return val;
  } catch {
    return null;
  }
}

async function resolvePqcVerifyModule(options = {}) {
  if (options?.pqcVerify) return options.pqcVerify;
  if (typeof options?.loadPqcVerify === 'function') return await options.loadPqcVerify();
  const rel = await import('./release.js');
  return await rel.loadPqcVerify();
}

/**
 * Dual-sign and publish a canonical `CatalogDdiManifestV4` strictly inside the dedicated kernel
 * Worker (`vault_sign_publisher_dual`), gated by a single-use bound `portalVaultGrants` token.
 * NEVER sends or returns raw private keys, seeds, or wrapped envelopes.
 */
export async function pqcSignCatalogDdi(
  {
    orgSlug,
    publisherKeyId,
    scope,
    kind,
    slug,
    version,
    rootDigestSha384,
    tenant,
    volumeId,
    ociRef,
    delegationId,
    description,
    architecture,
    sizeBytes,
  } = {},
  options = {},
) {
  if (!options.kernelPort?.request) {
    throw new Error('kernelPort is required to dual-sign a catalog DDI inside the vault Worker.');
  }
  return await options.kernelPort.request('vault_sign_publisher_dual', {
    orgSlug,
    publisherKeyId,
    scope,
    kind,
    slug,
    version,
    rootDigestSha384,
    ...(tenant != null && tenant !== '' ? { tenant } : {}),
    ...(volumeId != null && volumeId !== '' ? { volumeId } : {}),
    ...(ociRef != null && ociRef !== '' ? { ociRef } : {}),
    ...(delegationId != null && delegationId !== '' ? { delegationId } : {}),
    ...(description != null && description !== '' ? { description } : {}),
    ...(architecture != null && architecture !== '' ? { architecture } : {}),
    ...(sizeBytes != null ? { sizeBytes } : {}),
  });
}

/**
 * Verify a `SignedColdRootDelegationV4` strictly against a pinned `os.trust` v4 bundle using
 * `pqc_verify_bg.wasm` (both `ML-DSA-87` and `SLH-DSA-SHA2-256s` over `os.delegation.v4`).
 */
export function pqcVerifyColdRootDelegationV4(
  signed,
  trust,
  {
    minRevocationSeq = 0,
    revokedDelegations = [],
    revokedKeys = [],
    nowSec = Math.floor(Date.now() / 1000),
    pqcVerify,
  } = {},
) {
  if (!pqcVerify || typeof pqcVerify.verify_ml_dsa_87 !== 'function' || typeof pqcVerify.verify_slh_dsa_sha2_256s !== 'function') {
    return { ok: false, reason: 'pqc_verify WASM module is unavailable.' };
  }
  if (!signed || typeof signed !== 'object' || Array.isArray(signed)) {
    return { ok: false, reason: 'Malformed SignedColdRootDelegationV4 object.' };
  }
  const signedKeys = Object.keys(signed);
  if (signedKeys.length !== 2 || !('delegation' in signed) || !('signature' in signed)) {
    return { ok: false, reason: 'Cold-root delegation wrapper contains unexpected or missing fields.' };
  }
  const d = signed.delegation;
  const sig = signed.signature;
  if (!d || typeof d !== 'object' || Array.isArray(d)) {
    return { ok: false, reason: 'Missing delegation payload.' };
  }
  for (const k of Object.keys(d)) {
    if (!PQC_DELEGATION_ALLOWED_KEYS.has(k)) {
      return { ok: false, reason: `Unknown cold-root delegation field '${k}'.` };
    }
  }
  if (d.version !== CATALOG_DDI_V4_VERSION) {
    return { ok: false, reason: 'Unsupported cold-root delegation version (requires v4).' };
  }
  if (d.scope !== 'official_public' || d.publisher !== 'root') {
    return { ok: false, reason: 'Cold-root delegation is not scoped to official_public root publishing.' };
  }
  if (typeof d.delegation_id !== 'string' || !d.delegation_id || d.delegation_id.length > 128) {
    return { ok: false, reason: 'Invalid delegation_id.' };
  }
  if (typeof d.publisher_key_id !== 'string' || !d.publisher_key_id || d.publisher_key_id.length > 128) {
    return { ok: false, reason: 'Invalid delegation publisher_key_id.' };
  }
  if (!Number.isInteger(d.key_epoch) || d.key_epoch < 1 || d.key_epoch > 0xffffffff) {
    return { ok: false, reason: 'Invalid delegation key_epoch.' };
  }
  if (!PQC_HEX96_RE.test(String(d.dsa_kid_hex ?? '')) || !PQC_HEX96_RE.test(String(d.slh_kid_hex ?? ''))) {
    return { ok: false, reason: 'Invalid delegation KID hex.' };
  }
  if (!Number.isSafeInteger(d.not_before) || !Number.isSafeInteger(d.expires_at) || !Number.isSafeInteger(d.revocation_seq) || d.revocation_seq < 0) {
    return { ok: false, reason: 'Invalid delegation timestamps or revocation_seq.' };
  }
  if (d.not_before >= d.expires_at) {
    return { ok: false, reason: 'Cold-root delegation not_before >= expires_at.' };
  }
  if (nowSec < d.not_before) {
    return { ok: false, reason: 'Cold-root delegation is not yet valid.' };
  }
  if (nowSec >= d.expires_at) {
    return { ok: false, reason: 'Cold-root delegation has expired.' };
  }
  const trustMinSeq = Number.isSafeInteger(trust?.min_delegation_revocation_seq) ? trust.min_delegation_revocation_seq : 0;
  const floor = Math.max(Number.isSafeInteger(minRevocationSeq) ? minRevocationSeq : 0, trustMinSeq);
  if (d.revocation_seq < floor) {
    return { ok: false, reason: 'Cold-root delegation revocation_seq is below minimum revocation floor.' };
  }
  const revokedDelSet = new Set([
    ...(Array.isArray(revokedDelegations) ? revokedDelegations : []),
    ...(Array.isArray(trust?.revoked_delegations) ? trust.revoked_delegations : []),
  ]);
  if (revokedDelSet.has(d.delegation_id)) {
    return { ok: false, reason: 'Cold-root delegation has been revoked.' };
  }
  const revokedKids = new Set([
    ...(Array.isArray(trust?.revoked) ? trust.revoked : []),
    ...(Array.isArray(revokedKeys) ? revokedKeys : []),
  ]);
  if (revokedKids.has(d.dsa_kid_hex) || revokedKids.has(d.slh_kid_hex)) {
    return { ok: false, reason: 'Delegate key KID is revoked in active trust snapshot.' };
  }
  const delegateDsaPk = pqcDecodeB64UrlExact(d.ml_dsa_87_pk_b64, PQC_ML_DSA_87_PK_LEN);
  const delegateSlhPk = pqcDecodeB64UrlExact(d.slh_dsa_sha2_256s_pk_b64, PQC_SLH_DSA_256S_PK_LEN);
  if (!delegateDsaPk || !delegateSlhPk) {
    return { ok: false, reason: 'Delegate public key encoding or length is invalid.' };
  }
  if (
    pqcVerify.key_id_hex(PQC_ML_DSA_87_ALG, delegateDsaPk) !== d.dsa_kid_hex
    || pqcVerify.key_id_hex(PQC_SLH_DSA_256S_ALG, delegateSlhPk) !== d.slh_kid_hex
  ) {
    return { ok: false, reason: 'Delegate public key does not match declared KID.' };
  }
  if (
    !sig || typeof sig !== 'object'
    || sig.version !== CATALOG_DDI_V4_VERSION
    || sig.domain !== DELEGATION_V4_DOMAIN
    || !sig.mldsa || !sig.slh
    || sig.mldsa.format !== 'os.signature' || sig.mldsa.version !== CATALOG_DDI_V4_VERSION || sig.mldsa.alg !== PQC_ML_DSA_87_ALG
    || sig.slh.format !== 'os.signature' || sig.slh.version !== CATALOG_DDI_V4_VERSION || sig.slh.alg !== PQC_SLH_DSA_256S_ALG
  ) {
    return { ok: false, reason: 'Invalid DualSignatureV4 envelope on cold-root delegation.' };
  }
  const rootDsaKid = sig.mldsa.key;
  const rootSlhKid = sig.slh.key;
  if (!PQC_HEX96_RE.test(String(rootDsaKid ?? '')) || !PQC_HEX96_RE.test(String(rootSlhKid ?? ''))) {
    return { ok: false, reason: 'Invalid cold-root signer KID.' };
  }
  if (revokedKids.has(rootDsaKid) || revokedKids.has(rootSlhKid)) {
    return { ok: false, reason: 'Cold-root signing key is revoked.' };
  }
  const rootDsaEntry = trust?.root_mldsa_keys?.[rootDsaKid];
  const rootSlhEntry = trust?.root_slh_keys?.[rootSlhKid];
  if (!rootDsaEntry || rootDsaEntry.alg !== PQC_ML_DSA_87_ALG || !rootSlhEntry || rootSlhEntry.alg !== PQC_SLH_DSA_256S_ALG) {
    return { ok: false, reason: 'Cold-root signer key is not present in pinned os.trust bundle.' };
  }
  const rootDsaPk = pqcDecodeB64UrlExact(rootDsaEntry.public_key, PQC_ML_DSA_87_PK_LEN);
  const rootSlhPk = pqcDecodeB64UrlExact(rootSlhEntry.public_key, PQC_SLH_DSA_256S_PK_LEN);
  const rootDsaSig = pqcDecodeB64UrlExact(sig.mldsa.signature, PQC_ML_DSA_87_SIG_LEN);
  const rootSlhSig = pqcDecodeB64UrlExact(sig.slh.signature, PQC_SLH_DSA_256S_SIG_LEN);
  if (!rootDsaPk || !rootSlhPk || !rootDsaSig || !rootSlhSig) {
    return { ok: false, reason: 'Invalid cold-root key or signature bytes.' };
  }
  if (
    pqcVerify.key_id_hex(PQC_ML_DSA_87_ALG, rootDsaPk) !== rootDsaKid
    || pqcVerify.key_id_hex(PQC_SLH_DSA_256S_ALG, rootSlhPk) !== rootSlhKid
  ) {
    return { ok: false, reason: 'Cold-root public key KID parity mismatch.' };
  }
  const transcript = pqcDelegationV4Transcript(d, delegateDsaPk, delegateSlhPk);
  const dsaOk = Boolean(pqcVerify.verify_ml_dsa_87(DELEGATION_V4_DOMAIN, transcript, rootDsaPk, rootDsaSig));
  const slhOk = Boolean(pqcVerify.verify_slh_dsa_sha2_256s(DELEGATION_V4_DOMAIN, transcript, rootSlhPk, rootSlhSig));
  if (!dsaOk || !slhOk) {
    return { ok: false, reason: 'Cold-root delegation dual signature verification failed.' };
  }
  return {
    ok: true,
    delegationId: d.delegation_id,
    publisherKeyId: d.publisher_key_id,
    keyEpoch: d.key_epoch,
    delegateDsaPk,
    delegateSlhPk,
    dsaKidHex: d.dsa_kid_hex,
    slhKidHex: d.slh_kid_hex,
  };
}

/**
 * Independently verify BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` signatures on a catalog DDI row
 * via `dist/pqc_verify_bg.wasm`:
 * - `private` / `org`: verified STRICTLY against independent `/api/cloud/trust/publisher-pins`
 *   (NEVER against raw pubkeys embedded in catalog metadata!).
 * - `official_public`: verified STRICTLY against pinned `OS_IMAGE_TRUST_SHA384` `trustJson` +
 *   verified `ColdRootDelegationV4`.
 */
export async function pqcVerifyCatalogDdiItem(item, options = {}) {
  const invalid = reason => ({
    status: 'invalid',
    badge: 'Invalid Signature / Tampered',
    reason,
    algorithm: 'ml-dsa-87+slh-dsa-sha2-256s',
  });
  const unpinned = reason => ({
    status: 'unpinned',
    badge: 'Unpinned',
    reason,
    algorithm: 'ml-dsa-87+slh-dsa-sha2-256s',
  });
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return invalid('Malformed catalog item.');
  }
  if (!PQC_CATALOG_SCOPES.has(item.scope)) {
    return invalid('Forbidden or unknown catalog scope (3rd-party public images disallowed).');
  }
  if (!PQC_DDI_KINDS.has(item.kind)) {
    return invalid('Invalid DDI kind.');
  }
  if (typeof item.manifest_json !== 'string' || !item.manifest_json) {
    return invalid('Missing canonical manifest_json.');
  }
  const manifest = parseStrictUniqueJson(item.manifest_json);
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return invalid('Malformed or duplicate-key manifest_json.');
  }
  for (const k of Object.keys(manifest)) {
    if (!PQC_MANIFEST_ALLOWED_KEYS.has(k)) {
      return invalid(`Unknown manifest_json field '${k}'.`);
    }
  }
  if (manifest.schema_version !== CATALOG_DDI_V4_VERSION) {
    return invalid('Unsupported manifest schema_version (v4 dual-signature required; v3 rejected).');
  }
  const parseOptLocator = v => {
    if (v === undefined || v === null) return { ok: true, value: null };
    if (typeof v !== 'string' || v.length === 0) return { ok: false, value: null };
    return { ok: true, value: v };
  };
  const canonicalId = (() => {
    if (typeof manifest.slug !== 'string' || !manifest.slug || typeof manifest.version !== 'string' || !manifest.version) {
      return null;
    }
    if (manifest.scope === 'official_public') {
      return manifest.publisher === 'root' ? `ddi:official_public:${manifest.slug}:${manifest.version}` : null;
    }
    if ((manifest.scope === 'private' || manifest.scope === 'org') && typeof manifest.publisher === 'string' && manifest.publisher.startsWith('org:')) {
      const seg = manifest.publisher.slice(4);
      return /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(seg) ? `ddi:${seg}:${manifest.slug}:${manifest.version}` : null;
    }
    return null;
  })();
  const expectedPubOrgId = manifest.scope === 'official_public' ? 'official:root' : manifest.publisher;
  const expectedEnc = manifest.scope === 'official_public' ? 'public_unencrypted' : 'encrypted';
  const mTenant = parseOptLocator(manifest.tenant);
  const iTenant = parseOptLocator(item.tenant);
  const mVol = parseOptLocator(manifest.volume_id);
  const iVol = parseOptLocator(item.volume_id);
  const mOci = parseOptLocator(manifest.oci_ref);
  const iOci = parseOptLocator(item.oci_ref);
  const outerDelId = parseOptLocator(item.delegation_id);
  if (
    canonicalId === null
    || item.id !== canonicalId
    || item.publisher !== manifest.publisher
    || item.publisher_org_id !== expectedPubOrgId
    || manifest.scope !== item.scope
    || manifest.kind !== item.kind
    || manifest.slug !== item.slug
    || manifest.version !== item.version
    || typeof manifest.publisher_key_id !== 'string' || !manifest.publisher_key_id
    || manifest.publisher_key_id !== item.publisher_key_id
    || !Number.isInteger(manifest.key_epoch) || manifest.key_epoch < 1 || manifest.key_epoch > 0xffffffff
    || !Number.isInteger(item.key_epoch) || manifest.key_epoch !== item.key_epoch
    || !PQC_HEX96_RE.test(String(manifest.root_digest_sha384 ?? ''))
    || manifest.root_digest_sha384 !== item.root_digest_sha384
    || item.encryption_mode !== expectedEnc
    || (manifest.encryption_mode !== undefined && manifest.encryption_mode !== expectedEnc)
    || !mTenant.ok || !iTenant.ok || mTenant.value !== iTenant.value
    || !mVol.ok || !iVol.ok || mVol.value !== iVol.value
    || Boolean(mTenant.value) !== Boolean(mVol.value)
    || !mOci.ok || !iOci.ok || mOci.value !== iOci.value
    || !outerDelId.ok
    || (manifest.scope === 'official_public'
      ? (outerDelId.value === null || outerDelId.value.length > 128)
      : outerDelId.value !== null)
  ) {
    return invalid('Catalog metadata does not match canonical manifest_json bindings.');
  }
  const mldsaSig = pqcDecodeB64UrlExact(item.mldsa_sig_b64, PQC_ML_DSA_87_SIG_LEN);
  const slhSig = pqcDecodeB64UrlExact(item.slh_sig_b64, PQC_SLH_DSA_256S_SIG_LEN);
  if (!mldsaSig || !slhSig) {
    return invalid('Missing, padded, or wrong-length ML-DSA-87 / SLH-DSA-SHA2-256s signature.');
  }
  const api = getCrypto(options.crypto);
  const manifestBytes = PQC_UTF8_ENC.encode(item.manifest_json);
  const manifestShaRaw = new Uint8Array(await api.subtle.digest('SHA-384', manifestBytes));
  if (typeof item.manifest_sha384 === 'string' && item.manifest_sha384) {
    if (!pqcCtEqualAscii(bytesToHex(manifestShaRaw), item.manifest_sha384)) {
      return invalid('manifest_sha384 does not match SHA-384(manifest_json).');
    }
  }
  const transcript = pqcCatalogDdiV4Transcript(manifest, manifestShaRaw);
  let pqcVerify;
  try {
    pqcVerify = await resolvePqcVerifyModule(options);
  } catch (err) {
    return unpinned(`Dual-signature verifier unavailable: ${String(err?.message ?? err)}`);
  }

  let baseResult;
  if (manifest.scope === 'official_public') {
    if (options.delegationsError) {
      baseResult = unpinned(String(options.delegationsError));
    } else if (options.delegationsFetchFailed === true) {
      baseResult = unpinned('Cold-root delegation revocation lookup failed.');
    } else if (!options.trustJson || !PQC_HEX96_RE.test(String(options.pinnedTrustSha384 ?? ''))) {
      baseResult = unpinned('No local pinned OS_IMAGE_TRUST_SHA384 trust bundle loaded to verify cold-root delegation.');
    } else {
      const actualTrustBytes = PQC_UTF8_ENC.encode(options.trustJson);
      const actualTrustSha = await sha384Hex(actualTrustBytes, api);
      if (!pqcCtEqualAscii(actualTrustSha, options.pinnedTrustSha384)) {
        baseResult = invalid('Trust bundle SHA-384 does not match pinned OS_IMAGE_TRUST_SHA384.');
      } else {
        const trust = parseStrictUniqueJson(options.trustJson);
        const isValidRotationEntry = r => Boolean(
          r && typeof r === 'object' && !Array.isArray(r)
          && typeof r.payload_b64 === 'string' && r.payload_b64.length > 0
          && r.signature && typeof r.signature === 'object' && !Array.isArray(r.signature),
        );
        const badRevokedKeys = options.revokedKeys !== undefined && (
          !Array.isArray(options.revokedKeys)
          || !options.revokedKeys.every(k => typeof k === 'string' && PQC_HEX96_RE.test(k))
        );
        const badRevokedDelegations = options.revokedDelegations !== undefined && (
          !Array.isArray(options.revokedDelegations)
          || !options.revokedDelegations.every(id => typeof id === 'string' && id.length > 0 && id.length <= 128)
        );
        const badRotations = options.rotations !== undefined && (
          !Array.isArray(options.rotations)
          || !options.rotations.every(isValidRotationEntry)
        );
        const hasActiveTrustSha = options.trustSha384 !== undefined && options.trustSha384 !== null;
        const badActiveTrustSha = hasActiveTrustSha && (typeof options.trustSha384 !== 'string' || !PQC_HEX96_RE.test(options.trustSha384));
        const hasActiveTrustEpoch = options.trustEpoch !== undefined && options.trustEpoch !== null;
        const badActiveTrustEpoch = hasActiveTrustEpoch && (!Number.isSafeInteger(options.trustEpoch) || options.trustEpoch < 1);
        const hasAnchorSha = options.anchorTrustSha384 !== undefined && options.anchorTrustSha384 !== null;
        const badAnchorSha = hasAnchorSha && (typeof options.anchorTrustSha384 !== 'string' || !PQC_HEX96_RE.test(options.anchorTrustSha384));
        const hasServerPinSha = options.serverPinnedTrustSha384 !== undefined && options.serverPinnedTrustSha384 !== null;
        const badServerPinSha = hasServerPinSha && (typeof options.serverPinnedTrustSha384 !== 'string' || !PQC_HEX96_RE.test(options.serverPinnedTrustSha384));
        if (!trust || trust.format !== 'os.trust' || trust.version !== CATALOG_DDI_V4_VERSION || !Number.isSafeInteger(trust.epoch) || trust.epoch < 1) {
          baseResult = invalid('Pinned trust bundle is not a valid os.trust v4 document.');
        } else if (
          badRevokedKeys
          || badRevokedDelegations
          || badRotations
          || badActiveTrustSha
          || badActiveTrustEpoch
          || badAnchorSha
          || badServerPinSha
        ) {
          baseResult = invalid('Malformed remote cold-root active trust snapshot fields.');
        } else if (
          options.requireRemoteRevocations === true
          && (!Array.isArray(options.delegations)
            || !Array.isArray(options.revokedDelegations)
            || !Number.isSafeInteger(options.minDelegationRevocationSeq)
            || options.minDelegationRevocationSeq < 0
            || !Array.isArray(options.revokedKeys)
            || !hasActiveTrustSha
            || !hasActiveTrustEpoch
            || !Array.isArray(options.rotations)
            || !hasAnchorSha
            || !hasServerPinSha)
        ) {
          baseResult = unpinned('Missing complete remote cold-root active trust and delegation revocation snapshot.');
        } else {
          // Phase 3 R3 H17: Verify active `trustSha384` / `trustEpoch` continuity against local
          // anchored trust bundle (stepping strictly via dual-signed `os.trust.rotation.v3` chain
          // when rotated ahead), and merge active `revokedKeys` across anchor + rotated + server.
          let activeTrust = trust;
          let activeTrustSha = actualTrustSha;
          let trustContinuityErr = null;
          const acceptedTrustShas = new Set([actualTrustSha]);
          if (hasAnchorSha) acceptedTrustShas.add(options.anchorTrustSha384);
          if (hasServerPinSha) acceptedTrustShas.add(options.serverPinnedTrustSha384);
          if (hasActiveTrustSha) {
            if (pqcCtEqualAscii(actualTrustSha, options.trustSha384)) {
              if (hasActiveTrustEpoch && trust.epoch !== options.trustEpoch) {
                trustContinuityErr = 'Server trust_epoch disagrees with local authenticated trust bundle.';
              } else if (
                hasServerPinSha
                && (!Array.isArray(options.rotations) || options.rotations.length === 0)
                && !pqcCtEqualAscii(options.trustSha384, options.serverPinnedTrustSha384)
              ) {
                trustContinuityErr = 'Server pinned_trust_sha384 disagrees with unrotated active trust_sha384.';
              } else if (Array.isArray(options.rotations) && options.rotations.length > 0) {
                try {
                  const dec = new TextDecoder('utf-8', { fatal: true });
                  const last = options.rotations[options.rotations.length - 1];
                  const lastPayload = parseStrictUniqueJson(dec.decode(decodeBase64Url(last.payload_b64)));
                  if (
                    !lastPayload || typeof lastPayload !== 'object' || Array.isArray(lastPayload)
                    || lastPayload.format !== 'os.trust.rotation' || lastPayload.version !== 3
                    || !Number.isSafeInteger(lastPayload.epoch) || lastPayload.epoch < 2
                    || lastPayload.epoch !== trust.epoch
                    || typeof lastPayload.previous_trust_sha384 !== 'string' || !PQC_HEX96_RE.test(lastPayload.previous_trust_sha384)
                    || typeof lastPayload.trust_b64 !== 'string' || !lastPayload.trust_b64
                  ) {
                    throw new Error('Server trust rotation chain tip disagrees with active trust_sha384.');
                  }
                  const tipSha = await sha384Hex(decodeBase64Url(lastPayload.trust_b64), api);
                  if (!pqcCtEqualAscii(tipSha, options.trustSha384)) {
                    throw new Error('Server trust rotation chain tip disagrees with active trust_sha384.');
                  }
                  acceptedTrustShas.add(options.trustSha384);
                } catch (err) {
                  trustContinuityErr = `Active trust rotation verification failed: ${String(err?.message ?? err)}`;
                }
              } else {
                acceptedTrustShas.add(options.trustSha384);
              }
            } else if (hasActiveTrustEpoch && options.trustEpoch <= trust.epoch) {
              trustContinuityErr = 'Server active trust_sha384/trust_epoch lags behind or diverges from local trust bundle.';
            } else if (!Array.isArray(options.rotations) || options.rotations.length === 0) {
              trustContinuityErr = 'Server active trust_sha384 differs from local trust bundle without a verified os.trust.rotation.v3 chain.';
            } else {
              try {
                const dec = new TextDecoder('utf-8', { fatal: true });
                const parsedRots = [];
                for (let i = 0; i < options.rotations.length; i++) {
                  const r = options.rotations[i];
                  if (!r || typeof r !== 'object' || Array.isArray(r) || typeof r.payload_b64 !== 'string' || !r.payload_b64 || !r.signature || typeof r.signature !== 'object' || Array.isArray(r.signature)) {
                    throw new Error('Malformed trust rotation entry.');
                  }
                  const rotBytes = decodeBase64Url(r.payload_b64);
                  const payload = parseStrictUniqueJson(dec.decode(rotBytes));
                  if (
                    !payload || typeof payload !== 'object' || Array.isArray(payload)
                    || payload.format !== 'os.trust.rotation' || payload.version !== 3
                    || !Number.isSafeInteger(payload.epoch) || payload.epoch < 2
                    || typeof payload.previous_trust_sha384 !== 'string' || !PQC_HEX96_RE.test(payload.previous_trust_sha384)
                    || typeof payload.trust_b64 !== 'string' || !payload.trust_b64
                  ) {
                    throw new Error('Malformed os.trust.rotation v3 payload.');
                  }
                  const nextBytes = decodeBase64Url(payload.trust_b64);
                  const nextSha = await sha384Hex(nextBytes, api);
                  if (i > 0) {
                    const prev = parsedRots[i - 1];
                    if (payload.epoch !== prev.payload.epoch + 1 || !pqcCtEqualAscii(payload.previous_trust_sha384, prev.nextSha)) {
                      throw new Error('Discontinuous trust rotation chain.');
                    }
                  }
                  parsedRots.push({ rotBytes, signature: r.signature, payload, nextBytes, nextSha });
                }
                let startIdx = -1;
                if (
                  pqcCtEqualAscii(parsedRots[0].payload.previous_trust_sha384, actualTrustSha)
                  && parsedRots[0].payload.epoch === trust.epoch + 1
                ) {
                  startIdx = 0;
                } else {
                  for (let i = 0; i < parsedRots.length; i++) {
                    if (parsedRots[i].payload.epoch === trust.epoch && pqcCtEqualAscii(parsedRots[i].nextSha, actualTrustSha)) {
                      startIdx = i + 1;
                      break;
                    }
                  }
                }
                if (startIdx < 0 || startIdx >= parsedRots.length) {
                  throw new Error('Trust rotation chain does not connect to local trust bundle.');
                }
                let curTrust = trust;
                let curSha = actualTrustSha;
                for (let i = startIdx; i < parsedRots.length; i++) {
                  const step = parsedRots[i];
                  if (step.payload.epoch !== curTrust.epoch + 1 || !pqcCtEqualAscii(step.payload.previous_trust_sha384, curSha)) {
                    throw new Error('Trust rotation link mismatch.');
                  }
                  const rs = step.signature;
                  if (
                    rs.format !== 'os.rotation-signatures' || rs.version !== 3
                    || !rs.mldsa || !rs.slh
                    || rs.mldsa.format !== 'os.signature' || rs.mldsa.version !== 4 || rs.mldsa.alg !== PQC_ML_DSA_87_ALG
                    || rs.slh.format !== 'os.signature' || rs.slh.version !== 4 || rs.slh.alg !== PQC_SLH_DSA_256S_ALG
                  ) {
                    throw new Error('Invalid os.rotation-signatures v3 envelope.');
                  }
                  const curRev = new Set(Array.isArray(curTrust.revoked) ? curTrust.revoked : []);
                  if (curRev.has(rs.mldsa.key) || curRev.has(rs.slh.key)) {
                    throw new Error('Rotation signer key is revoked.');
                  }
                  const rDsa = curTrust.root_mldsa_keys?.[rs.mldsa.key];
                  const rSlh = curTrust.root_slh_keys?.[rs.slh.key];
                  if (!rDsa || rDsa.alg !== PQC_ML_DSA_87_ALG || !rSlh || rSlh.alg !== PQC_SLH_DSA_256S_ALG) {
                    throw new Error('Rotation signer key not present in predecessor trust bundle.');
                  }
                  const rDsaPk = pqcDecodeB64UrlExact(rDsa.public_key, PQC_ML_DSA_87_PK_LEN);
                  const rSlhPk = pqcDecodeB64UrlExact(rSlh.public_key, PQC_SLH_DSA_256S_PK_LEN);
                  const rDsaSig = pqcDecodeB64UrlExact(rs.mldsa.signature, PQC_ML_DSA_87_SIG_LEN);
                  const rSlhSig = pqcDecodeB64UrlExact(rs.slh.signature, PQC_SLH_DSA_256S_SIG_LEN);
                  if (
                    !rDsaPk || !rSlhPk || !rDsaSig || !rSlhSig
                    || pqcVerify.key_id_hex(PQC_ML_DSA_87_ALG, rDsaPk) !== rs.mldsa.key
                    || pqcVerify.key_id_hex(PQC_SLH_DSA_256S_ALG, rSlhPk) !== rs.slh.key
                    || !pqcVerify.verify_ml_dsa_87('os.trust.rotation.v3', step.rotBytes, rDsaPk, rDsaSig)
                    || !pqcVerify.verify_slh_dsa_sha2_256s('os.trust.rotation.v3', step.rotBytes, rSlhPk, rSlhSig)
                  ) {
                    throw new Error('Dual signature verification failed on os.trust.rotation.v3.');
                  }
                  const nextTrust = parseStrictUniqueJson(dec.decode(step.nextBytes));
                  if (
                    !nextTrust || nextTrust.format !== 'os.trust' || nextTrust.version !== CATALOG_DDI_V4_VERSION
                    || nextTrust.epoch !== step.payload.epoch
                    || !Array.isArray(nextTrust.revoked)
                    || !nextTrust.revoked.every(k => typeof k === 'string' && PQC_HEX96_RE.test(k))
                  ) {
                    throw new Error('Invalid rotated os.trust v4 bundle.');
                  }
                  const nextRev = new Set(nextTrust.revoked);
                  for (const rk of curRev) {
                    if (!nextRev.has(rk)) throw new Error(`Trust rotation dropped revoked key ${rk}.`);
                  }
                  const curMinRel = Number.isSafeInteger(curTrust.min_release_seq) ? curTrust.min_release_seq : 0;
                  const nextMinRel = Number.isSafeInteger(nextTrust.min_release_seq) ? nextTrust.min_release_seq : -1;
                  if (nextMinRel < curMinRel) throw new Error('Trust rotation downgraded min_release_seq.');
                  const curMinDel = Number.isSafeInteger(curTrust.min_delegation_revocation_seq) ? curTrust.min_delegation_revocation_seq : 0;
                  const nextMinDel = nextTrust.min_delegation_revocation_seq === undefined ? 0 : nextTrust.min_delegation_revocation_seq;
                  if (!Number.isSafeInteger(nextMinDel) || nextMinDel < curMinDel) {
                    throw new Error('Trust rotation downgraded min_delegation_revocation_seq.');
                  }
                  const curRevDels = new Set(Array.isArray(curTrust.revoked_delegations) ? curTrust.revoked_delegations : []);
                  const nextRevDels = new Set(Array.isArray(nextTrust.revoked_delegations) ? nextTrust.revoked_delegations : []);
                  for (const rd of curRevDels) {
                    if (!nextRevDels.has(rd)) throw new Error(`Trust rotation dropped revoked delegation ${rd}.`);
                  }
                  curTrust = nextTrust;
                  curSha = step.nextSha;
                  acceptedTrustShas.add(curSha);
                }
                if (!pqcCtEqualAscii(curSha, options.trustSha384) || (hasActiveTrustEpoch && curTrust.epoch !== options.trustEpoch)) {
                  throw new Error('Verified trust rotation chain tip disagrees with server trust_sha384/trust_epoch.');
                }
                activeTrust = curTrust;
                activeTrustSha = curSha;
              } catch (err) {
                trustContinuityErr = `Active trust rotation verification failed: ${String(err?.message ?? err)}`;
              }
            }
          }
          if (trustContinuityErr) {
            baseResult = invalid(trustContinuityErr);
          } else {
          // Search ONLY independent `/api/cloud/trust/delegations` + active `trust.delegations`
          // and enforce exact non-empty `delegation_id` + inner signed ColdRootDelegationV4 parity
          // (Phase 3 R2 H15 + R3 H16/H17).
          const expectedDelId = outerDelId.value;
          const mergedRevokedKeys = [
            ...(Array.isArray(trust.revoked) ? trust.revoked : []),
            ...(Array.isArray(activeTrust.revoked) ? activeTrust.revoked : []),
            ...(Array.isArray(options.revokedKeys) ? options.revokedKeys : []),
          ];
          const mergedRevokedDelegations = [
            ...(Array.isArray(trust.revoked_delegations) ? trust.revoked_delegations : []),
            ...(Array.isArray(options.revokedDelegations) ? options.revokedDelegations : []),
          ];
          const baseMinSeq = Math.max(
            Number.isSafeInteger(options.minDelegationRevocationSeq) ? options.minDelegationRevocationSeq : 0,
            Number.isSafeInteger(trust.min_delegation_revocation_seq) ? trust.min_delegation_revocation_seq : 0,
          );
          const candidates = [];
          const extDelegations = Array.isArray(options.delegations) ? options.delegations : [];
          for (const row of extDelegations) {
            if (!row || typeof row !== 'object' || row.revoked_at != null) continue;
            if (
              typeof row.trust_sha384 === 'string'
              && (!PQC_HEX96_RE.test(row.trust_sha384)
                || ![...acceptedTrustShas].some(s => pqcCtEqualAscii(row.trust_sha384, s)))
            ) {
              continue;
            }
            const outerMatch = (
              row.delegation_id === expectedDelId
              && row.publisher_key_id === manifest.publisher_key_id
              && row.key_epoch === manifest.key_epoch
            );
            const parsedDel = typeof row.delegation_json === 'string'
              ? parseStrictUniqueJson(row.delegation_json)
              : row.signed;
            const innerD = parsedDel?.delegation;
            const innerMatch = Boolean(
              innerD && typeof innerD === 'object'
              && innerD.delegation_id === expectedDelId
              && innerD.publisher_key_id === manifest.publisher_key_id
              && innerD.key_epoch === manifest.key_epoch,
            );
            if (!outerMatch && !innerMatch) continue;
            if (!parsedDel) {
              candidates.push({ invalidReason: 'Malformed remote delegation_json.' });
            } else {
              candidates.push({ signed: parsedDel, outerRow: row });
            }
          }
          if (Array.isArray(activeTrust.delegations)) {
            for (const signed of activeTrust.delegations) {
              const d = signed?.delegation;
              if (!d || typeof d !== 'object') continue;
              if (d.delegation_id !== expectedDelId) continue;
              if (d.publisher_key_id !== manifest.publisher_key_id || d.key_epoch !== manifest.key_epoch) {
                continue;
              }
              candidates.push({ signed, outerRow: null });
            }
          }
          if (candidates.length === 0) {
            baseResult = unpinned('No matching active cold-root delegation found in independent trust store.');
          } else {
            let verifiedDel = null;
            let lastReason = 'Cold-root delegation verification failed.';
            for (const cand of candidates) {
              if (cand.invalidReason) {
                lastReason = cand.invalidReason;
                continue;
              }
              const innerD = cand.signed?.delegation;
              if (cand.outerRow && innerD && typeof innerD === 'object') {
                const r = cand.outerRow;
                if (
                  r.delegation_id !== innerD.delegation_id
                  || r.publisher_key_id !== innerD.publisher_key_id
                  || !Number.isInteger(r.key_epoch) || r.key_epoch !== innerD.key_epoch
                  || (r.scope !== undefined && r.scope !== innerD.scope)
                  || (r.publisher !== undefined && r.publisher !== innerD.publisher)
                  || (r.dsa_kid_hex !== undefined && r.dsa_kid_hex !== innerD.dsa_kid_hex)
                  || (r.slh_kid_hex !== undefined && r.slh_kid_hex !== innerD.slh_kid_hex)
                  || (r.ml_dsa_87_pk_b64 !== undefined && r.ml_dsa_87_pk_b64 !== innerD.ml_dsa_87_pk_b64)
                  || (r.slh_dsa_sha2_256s_pk_b64 !== undefined && r.slh_dsa_sha2_256s_pk_b64 !== innerD.slh_dsa_sha2_256s_pk_b64)
                  || (r.not_before !== undefined && r.not_before !== innerD.not_before)
                  || (r.expires_at !== undefined && r.expires_at !== innerD.expires_at)
                  || (r.revocation_seq !== undefined && r.revocation_seq !== innerD.revocation_seq)
                ) {
                  lastReason = 'Remote delegation outer row metadata does not match inner signed ColdRootDelegationV4.';
                  continue;
                }
              }
              const delCheck = pqcVerifyColdRootDelegationV4(cand.signed, activeTrust, {
                minRevocationSeq: baseMinSeq,
                revokedDelegations: mergedRevokedDelegations,
                revokedKeys: mergedRevokedKeys,
                nowSec: options.nowSec ?? Math.floor(Date.now() / 1000),
                pqcVerify,
              });
              if (!delCheck.ok) {
                lastReason = delCheck.reason;
                continue;
              }
              if (
                delCheck.publisherKeyId !== manifest.publisher_key_id
                || delCheck.keyEpoch !== manifest.key_epoch
                || delCheck.delegationId !== expectedDelId
              ) {
                lastReason = 'Inner signed ColdRootDelegationV4 does not match manifest publisher_key_id, key_epoch, or delegation_id.';
                continue;
              }
              const dsaOk = Boolean(pqcVerify.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, delCheck.delegateDsaPk, mldsaSig));
              const slhOk = Boolean(pqcVerify.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, delCheck.delegateSlhPk, slhSig));
              if (dsaOk && slhOk) {
                verifiedDel = delCheck;
                break;
              }
              lastReason = 'Dual ML-DSA-87 + SLH-DSA-SHA2-256s signature failed against verified cold-root delegate key.';
            }
            baseResult = verifiedDel
              ? {
                  status: 'verified',
                  badge: 'Verified (Pinned Dual-Sig)',
                  reason: `Verified via cold-root delegation ${verifiedDel.delegationId} anchored to OS_IMAGE_TRUST_SHA384.`,
                  delegation_id: verifiedDel.delegationId,
                  trust_sha384: activeTrustSha,
                  dsa_kid_hex: verifiedDel.dsaKidHex,
                  slh_kid_hex: verifiedDel.slhKidHex,
                  algorithm: 'ml-dsa-87+slh-dsa-sha2-256s',
                }
              : invalid(lastReason);
          }
          }
        }
      }
    }
  } else {
    // Private / Org: verify STRICTLY against independent `/api/cloud/trust/publisher-pins`
    // scoped to `scope_org_id` AND `subject_org_id` (Phase 3 R2 H14 — zero cross-scope pooling!).
    const targetScopeOrgId = typeof options.scopeOrgId === 'string' && options.scopeOrgId.trim()
      ? options.scopeOrgId.trim()
      : manifest.publisher;
    const allPins = Array.isArray(options.pins) ? options.pins : [];
    const matchingPins = allPins.filter(pin => (
      pin
      && typeof pin === 'object'
      && pin.revoked_at == null
      && pin.scope_org_id === targetScopeOrgId
      && pin.subject_org_id === manifest.publisher
      && pin.publisher_key_id === manifest.publisher_key_id
    ));
    if (matchingPins.length === 0) {
      baseResult = unpinned(`Publisher key '${manifest.publisher_key_id}' is not pinned in trust scope '${targetScopeOrgId}'.`);
    } else {
      let matched = null;
      let lastReason = 'Dual ML-DSA-87 + SLH-DSA-SHA2-256s signature failed against pinned publisher key.';
      for (const pin of matchingPins) {
        const dsaPk = pqcDecodeB64UrlExact(pin.ml_dsa_87_pk_b64, PQC_ML_DSA_87_PK_LEN);
        const slhPk = pqcDecodeB64UrlExact(pin.slh_dsa_sha2_256s_pk_b64, PQC_SLH_DSA_256S_PK_LEN);
        if (!dsaPk || !slhPk) {
          lastReason = 'Pinned publisher key bytes are malformed.';
          continue;
        }
        const computedDsaKid = pqcVerify.key_id_hex(PQC_ML_DSA_87_ALG, dsaPk);
        const computedSlhKid = pqcVerify.key_id_hex(PQC_SLH_DSA_256S_ALG, slhPk);
        if (computedDsaKid !== pin.dsa_kid_hex || computedSlhKid !== pin.slh_kid_hex) {
          lastReason = 'Pinned publisher key KID parity check failed.';
          continue;
        }
        const dsaOk = Boolean(pqcVerify.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, dsaPk, mldsaSig));
        const slhOk = Boolean(pqcVerify.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, slhPk, slhSig));
        if (dsaOk && slhOk) {
          matched = {
            pinId: pin.id,
            scopeOrgId: targetScopeOrgId,
            dsaKidHex: computedDsaKid,
            slhKidHex: computedSlhKid,
          };
          break;
        }
        lastReason = !dsaOk && !slhOk
          ? 'Both ML-DSA-87 and SLH-DSA-SHA2-256s signatures failed against pinned key.'
          : (!dsaOk ? 'ML-DSA-87 signature failed against pinned key.' : 'SLH-DSA-SHA2-256s signature failed against pinned key.');
      }
      baseResult = matched
        ? {
            status: 'verified',
            badge: 'Verified (Pinned Dual-Sig)',
            reason: `Verified against independent publisher pin ${matched.pinId} (${matched.scopeOrgId}).`,
            pin_id: matched.pinId,
            scope_org_id: matched.scopeOrgId,
            dsa_kid_hex: matched.dsaKidHex,
            slh_kid_hex: matched.slhKidHex,
            algorithm: 'ml-dsa-87+slh-dsa-sha2-256s',
          }
        : invalid(lastReason);
    }
  }

  if (item.revoked === true || item.revoked_at != null) {
    return {
      ...baseResult,
      signature_status: baseResult.status,
      status: 'revoked',
      badge: 'Revoked',
      reason: `Catalog entry has been revoked (${baseResult.badge}).`,
    };
  }
  return baseResult;
}

/**
 * Verify a batch of catalog items and emit compact summaries (omitting raw 40 KiB signature blobs
 * so large catalogs cross the sealed Settings iframe portal safely under 512 KiB).
 */
export async function pqcVerifyCatalogDdiList(items, options = {}) {
  const list = Array.isArray(items) ? items : [];
  let pqcVerify = options.pqcVerify ?? null;
  if (!pqcVerify && list.length > 0) {
    try {
      pqcVerify = await resolvePqcVerifyModule(options);
    } catch {
      pqcVerify = null;
    }
  }
  const api = getCrypto(options.crypto);
  const out = [];
  for (const item of list) {
    const verification = await pqcVerifyCatalogDdiItem(item, { ...options, pqcVerify });
    const isSigVerified = verification.status === 'verified' || verification.signature_status === 'verified';
    let manifestMeta = null;
    if (typeof item?.manifest_json === 'string') {
      manifestMeta = parseStrictUniqueJson(item.manifest_json);
    }
    if (isSigVerified && manifestMeta && typeof manifestMeta === 'object') {
      const idSeg = manifestMeta.scope === 'official_public'
        ? 'official_public'
        : String(manifestMeta.publisher).slice(4);
      const computedSha = await sha384Hex(PQC_UTF8_ENC.encode(item.manifest_json), api);
      const encMode = manifestMeta.encryption_mode
        ?? (manifestMeta.scope === 'official_public' ? 'public_unencrypted' : 'encrypted');
      out.push({
        id: `ddi:${idSeg}:${manifestMeta.slug}:${manifestMeta.version}`,
        slug: manifestMeta.slug,
        version: manifestMeta.version,
        kind: manifestMeta.kind,
        scope: manifestMeta.scope,
        publisher: manifestMeta.publisher,
        publisher_org_id: manifestMeta.scope === 'official_public' ? 'official:root' : manifestMeta.publisher,
        publisher_key_id: manifestMeta.publisher_key_id,
        key_epoch: manifestMeta.key_epoch,
        tenant: typeof manifestMeta.tenant === 'string' && manifestMeta.tenant ? manifestMeta.tenant : null,
        volume_id: typeof manifestMeta.volume_id === 'string' && manifestMeta.volume_id ? manifestMeta.volume_id : null,
        oci_ref: typeof manifestMeta.oci_ref === 'string' && manifestMeta.oci_ref ? manifestMeta.oci_ref : null,
        root_digest_sha384: manifestMeta.root_digest_sha384,
        manifest_sha384: computedSha,
        delegation_id: verification.delegation_id ?? null,
        encryption_mode: encMode,
        description: typeof manifestMeta.description === 'string' ? manifestMeta.description : null,
        architecture: typeof manifestMeta.architecture === 'string' ? manifestMeta.architecture : null,
        size_bytes: Number.isSafeInteger(manifestMeta.size_bytes) ? manifestMeta.size_bytes : null,
        created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
        created_at: Number.isSafeInteger(manifestMeta.created_at)
          ? manifestMeta.created_at
          : (Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null),
        revoked_at: item?.revoked_at ?? null,
        revoked: Boolean(item?.revoked || item?.revoked_at != null),
        verification,
      });
    } else {
      out.push({
        id: String(item?.id ?? ''),
        slug: String(item?.slug ?? ''),
        version: String(item?.version ?? ''),
        kind: String(item?.kind ?? ''),
        scope: String(item?.scope ?? ''),
        publisher: String(item?.publisher ?? ''),
        publisher_org_id: String(item?.publisher_org_id ?? ''),
        publisher_key_id: String(item?.publisher_key_id ?? ''),
        key_epoch: Number.isInteger(item?.key_epoch) ? item.key_epoch : 0,
        tenant: null,
        volume_id: null,
        oci_ref: null,
        root_digest_sha384: String(item?.root_digest_sha384 ?? ''),
        manifest_sha384: '',
        delegation_id: null,
        encryption_mode: String(item?.encryption_mode ?? ''),
        description: typeof manifestMeta?.description === 'string' ? manifestMeta.description : null,
        architecture: typeof manifestMeta?.architecture === 'string' ? manifestMeta.architecture : null,
        size_bytes: Number.isSafeInteger(manifestMeta?.size_bytes) ? manifestMeta.size_bytes : null,
        created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
        created_at: Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null,
        revoked_at: item?.revoked_at ?? null,
        revoked: Boolean(item?.revoked || item?.revoked_at != null),
        verification,
      });
    }
  }
  return out;
}
