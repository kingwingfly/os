// Dedicated kernel-Worker PQC vault custody host (Codex H3, H4, H5, H6, H7, L1).
//
// Security invariants:
// - Lazily loads `/pqc-auth.js` + `/pqc_auth_bg.wasm` inside the dedicated kernel Worker
//   (NEVER statically bundled into `client-kernel.js`).
// - Holds the unwrapped 96-byte UserSecretBundle (`64B ML-KEM-1024 seed || 32B ML-DSA-87 seed`)
//   STRICTLY as a raw `Uint8Array(96)` inside Worker memory — NEVER converts seeds to base64
//   strings and NEVER returns raw seeds over RPC to the main page.
// - Zeroizes (`fill(0)`) all active and staged seed buffers immediately on overwrite, discard,
//   lock, logout, poweroff, cross-tab revocation, or failed server-echo verification.
// - Tracks a monotonic `custodyEpoch` and serializes IndexedDB persistence/wipes so in-flight
//   unwrap/restore/persist operations started before lock, logout, or strict-volatile toggle
//   are discarded cleanly and can never reinstall keys or write to IndexedDB.
// - Enforces strict server-echo verification (H3) and strict `/unlock-share` identity/key
//   binding verification (H7). Only calls `POST /api/cloud-auth/unlock-share { create: true }`
//   when `!strictVolatile`; reload restore calls strictly read-only `GET /api/cloud-auth/unlock-share`.

export const VAULT_BUNDLE_BYTES = 96;
export const VOLUME_DEK_BYTES = 32;
export const ML_KEM_1024_SEED_BYTES = 64;
export const ML_DSA_87_SEED_BYTES = 32;
export const ML_KEM_1024_PK_BYTES = 1568;
export const ML_DSA_87_PK_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;
export const SLH_DSA_SHA2_256S_PK_BYTES = 64;
export const SLH_DSA_SHA2_256S_SIG_BYTES = 29792;
export const PUBLISHER_BUNDLE_BYTES = 128;
export const CATALOG_DDI_V4_DOMAIN = 'os.catalog.ddi.v4';
export const CATALOG_DDI_V4_SCHEMA_VERSION = 4;
export const MAX_DEK_WRAP_JSON_BYTES = 16 * 1024;
export const MAX_PUBLISHER_WRAP_JSON_BYTES = 32 * 1024;
export const MAX_PUBLISHER_WRAP_RECIPIENTS = 256;
export const MAX_PUBLISHER_ID_BYTES = 256;
export const COWK_MAGIC = new Uint8Array([0x43, 0x4f, 0x57, 0x4b]); // "COWK"
export const COWK_VERSION = 2;
export const COWK_NONCE_BYTES = 12;
export const COWK_TAG_BYTES = 16;
export const COWK_HEADER_BYTES = 4 + 1 + COWK_NONCE_BYTES + 4; // 21
export const COWK_ENTRY_BYTES = 16 + 4 + VOLUME_DEK_BYTES; // 52
export const COWK_MAX_ENTRIES = 4096;
export const COWK_MAX_BYTES = COWK_HEADER_BYTES + 4 + COWK_MAX_ENTRIES * COWK_ENTRY_BYTES + COWK_TAG_BYTES;
export const COWK_HKDF_SALT = 'os.cowfs.keyring-key.v2';
export const COWK_HKDF_INFO = 'os.cowfs.keyring-enc.v2';
export const COWK_AAD_DOMAIN = 'os.cowfs.keyring.v2';
export const MAX_ROTATION_VOLUME_HANDOFFS = 256;
export const MAX_ROTATION_VOLUME_INVENTORY = 16384;
export const VAULT_IDB_NAME = 'os-pqc-vault-v3';
export const VAULT_IDB_STORE = 'vault';
export const RELOAD_WRAP_DOMAIN = 'os.reload-wrap.v3';
export const VAULT_SYNC_CHANNEL = 'os-vault-sync';
export const BROWSER_VAULT_ATTESTATION = Object.freeze({
  has_tpm2: false,
  backend: 'software-vault',
});

export const VAULT_HOST_RPCS = new Set([
  'vault_status',
  'vault_lock',
  'vault_set_strict_volatile',
  'vault_notify_session_event',
  'vault_prepare_enrollment',
  'vault_prepare_rotation',
  'vault_prepare_volume_handoffs',
  'vault_prepare_password_change',
  'vault_recover_sign_unlock',
  'vault_recover_prepare',
  'vault_recover_commit',
  'vault_discard_staged',
  'vault_commit_staged',
  'vault_unwrap_and_install',
  'vault_restore_reload',
  'vault_rebind_reload',
  'vault_generate_publisher_key',
  'vault_rewrap_publisher_key',
  'vault_sign_publisher_dual',
  'vault_approve_dek_request',
  'vault_rotate_volume_dek',
]);

/**
 * Production kernel-Worker handler for remote `BroadcastChannel('os-vault-sync')` session events
 * (Codex New High 1 + `@tester` #800 + M4 + Additional High 3).
 *
 * - Checks kernel Cloud sign-in state synchronously when the remote broadcast arrives so a
 *   signed-out kernel (e.g. a fresh `/login` Worker right before `cloud_sign_in`) NEVER calls
 *   `driveCloudOnlineTarget('stop')` / `kernel.cloud_sign_out()` and NEVER races a fresh
 *   `cloud_sign_in` RPC (`ESTALE`).
 * - When signed in, serializes teardown through the kernel's `serially` queue (never racing
 *   `cloud_sign_in`) and detaches local kernel credentials WITHOUT rebroadcasting `vault-logout`.
 * - Notifies the page with `{ remote: true, suppressBroadcast: true, kernelDetached }` so the
 *   page updates UI without triggering a cross-tab logout feedback loop.
 */
export function createKernelRemoteSyncHandler({
  getCloudStatus,
  serially = task => Promise.resolve().then(task),
  driveCloudOnlineTarget = async () => {},
  cloudSignOut = async () => {},
  notifyPage = () => {},
} = {}) {
  return msg => {
    if (!msg) return Promise.resolve({ detached: false });
    if (msg.type === 'vault-locked') {
      // Codex H1: Propagate sibling vault-lock to the page immediately so any pending SA private
      // keys are purged and secret dialogs are dismissed without detaching `/mnt/cloud`!
      notifyPage({
        type: 'vault-locked',
        user_id: msg.user_id ?? msg.userId ?? null,
        remote: true,
        suppressBroadcast: true,
        kernelDetached: false,
        vaultLockedOnly: true,
      });
      return Promise.resolve({ detached: false, vaultLocked: true });
    }
    if (
      msg.type !== 'vault-session-rotated'
      && msg.type !== 'vault-session-replaced'
      && msg.type !== 'vault-logout'
    ) {
      return Promise.resolve({ detached: false });
    }
    const readCloudStatusSafe = () => {
      try {
        return { ok: true, status: getCloudStatus?.() ?? null, error: null };
      } catch (err) {
        return { ok: false, status: null, error: String(err?.message ?? err) };
      }
    };
    const msgUid = typeof msg.uid === 'number' && Number.isInteger(msg.uid) && msg.uid >= 0
      ? msg.uid
      : null;
    const msgCloudUser = typeof (msg.cloud_user ?? msg.cloudUser) === 'string'
      ? String(msg.cloud_user ?? msg.cloudUser).trim()
      : '';
    // Only preserve `/mnt/cloud` when a sibling tab performed a session-preserving same-account
    // login (`auth::renew_or_issue`), NEVER on cross-user replacement, session revocation
    // (`sessionPreserved === false`), `vault-session-rotated`, or `vault-logout`!
    const isSameAccountPreserved = st => Boolean(
      msg.type === 'vault-session-replaced'
      && msg.sessionPreserved === true
      && st?.signed_in === true
      && msgUid !== null
      && msgCloudUser
      && st.cloud_uid === msgUid
      && st.cloud_user === msgCloudUser,
    );
    const userId = msg.user_id ?? msg.userId ?? null;
    const initial = readCloudStatusSafe();
    if (initial.ok && isSameAccountPreserved(initial.status)) {
      return Promise.resolve({ detached: false, sameAccount: true });
    }
    if (initial.ok && initial.status?.signed_in !== true) {
      notifyPage({
        type: msg.type,
        user_id: userId,
        remote: true,
        suppressBroadcast: true,
        kernelDetached: false,
      });
      return Promise.resolve({ detached: false });
    }
    return (async () => {
      let detached = false;
      let detachError = null;
      let sameAccount = false;
      let result = { detached: false };
      try {
        result = await serially(async () => {
          const cur = readCloudStatusSafe();
          if (cur.ok && isSameAccountPreserved(cur.status)) {
            sameAccount = true;
            return { detached: false, sameAccount: true };
          }
          // Codex M4: ONLY treat the kernel as already detached when `getCloudStatus()`
          // succeeded AND explicitly reported `signed_in === false`. If `getCloudStatus()`
          // threw, defensively proceed to `cloudSignOut()` (never report `kernelDetached: true`
          // without actually confirming sign-out)!
          if (cur.ok && cur.status?.signed_in === false) {
            detached = true;
            return { detached: false };
          }
          try { await driveCloudOnlineTarget('stop'); } catch {}
          try {
            await cloudSignOut();
            detached = true;
            return { detached: true };
          } catch (err) {
            // Codex M4: NEVER report `kernelDetached: true` when `cloudSignOut()` throws!
            detached = false;
            detachError = String(err?.message ?? err);
            return { detached: false, error: detachError };
          }
        });
      } catch (err) {
        detached = false;
        detachError = String(err?.message ?? err);
        result = { detached: false, error: detachError };
      }
      if (!sameAccount) {
        notifyPage({
          type: msg.type,
          user_id: userId,
          remote: true,
          suppressBroadcast: true,
          kernelDetached: detached,
          ...(detachError ? { detachError } : {}),
        });
      }
      return result;
    })();
  };
}

/**
 * Production kernel-Worker handler for the `cloud_sign_out` RPC (Codex New High 1).
 * Suppresses `vault-logout` BroadcastChannel emission when invoked in response to a remote
 * invalidation (`remote: true` / `suppressBroadcast: true`), and avoids redundant teardown when
 * a remote sign-out arrives for an already signed-out kernel.
 */
export async function executeKernelCloudSignOut({
  args = {},
  zeroizeVaultCustody,
  getCloudStatus,
  driveCloudOnlineTarget,
  cloudSignOut,
}) {
  const isRemote = args?.remote === true || args?.suppressBroadcast === true;
  zeroizeVaultCustody?.({ broadcastType: isRemote ? null : 'vault-logout' });
  let curStatus = null;
  try { curStatus = getCloudStatus?.() ?? null; } catch {}
  if (isRemote && curStatus && curStatus.signed_in !== true) {
    return curStatus;
  }
  await driveCloudOnlineTarget?.('stop');
  return await cloudSignOut();
}

const HEX32 = /^[a-f0-9]{32}$/;
const HEX32_ZERO = '00000000000000000000000000000000';
const HEX96 = /^[a-f0-9]{96}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const MAX_STAGED_BUNDLES = 8;
const STAGED_TTL_MS = 5 * 60 * 1000;
const utf8 = new TextEncoder();

const PQC_AUTH_JS_V = typeof __OS_PQC_AUTH_JS_V__ === 'string' && __OS_PQC_AUTH_JS_V__
  ? `?v=${__OS_PQC_AUTH_JS_V__}` : '';
const PQC_AUTH_WASM_V = typeof __OS_PQC_AUTH_WASM_V__ === 'string' && __OS_PQC_AUTH_WASM_V__
  ? `?v=${__OS_PQC_AUTH_WASM_V__}` : '';
const PQC_AUTH_JS_SHA384 = typeof __OS_PQC_AUTH_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_AUTH_JS_SHA384__)
  ? __OS_PQC_AUTH_JS_SHA384__ : null;
const PQC_AUTH_WASM_SHA384 = typeof __OS_PQC_AUTH_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_AUTH_WASM_SHA384__)
  ? __OS_PQC_AUTH_WASM_SHA384__ : null;

const dynamicImport = spec => import(/* @vite-ignore */ spec);

function isNodeRuntime() {
  return typeof process !== 'undefined' && Boolean(process.versions?.node) && typeof self === 'undefined';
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

function hexToBytes(hex, expectedLen = null) {
  if (typeof hex !== 'string' || (hex.length % 2) !== 0 || !/^[a-f0-9]*$/.test(hex)) {
    throw new Error('Invalid canonical lowercase hex string.');
  }
  const len = hex.length / 2;
  if (expectedLen !== null && len !== expectedLen) {
    throw new Error(`Expected ${expectedLen} hex-encoded bytes, got ${len}.`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function compareBytesLex(a, b) {
  const n = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.byteLength - b.byteLength;
}

async function deriveCowkKey(wrappingDekBytes, wrappingLineageBytes, wrappingEpoch, cryptoApi) {
  const api = getCrypto(cryptoApi);
  const ikm = await api.subtle.importKey('raw', wrappingDekBytes, 'HKDF', false, ['deriveKey']);
  const info = encodeFields([COWK_HKDF_INFO, wrappingLineageBytes, u32Be(wrappingEpoch)]);
  return api.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-384',
      salt: utf8.encode(COWK_HKDF_SALT),
      info,
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function cowkAad(wrappingLineageBytes, wrappingEpoch) {
  return encodeFields([COWK_AAD_DOMAIN, wrappingLineageBytes, u32Be(wrappingEpoch)]);
}

/**
 * Serialize and encrypt canonical binary `COWK` v2 `LineageKeyring` bytes matching
 * `cowtree::LineageKeyring::seal_keyring` byte-for-byte (pure WebCrypto HKDF-SHA-384 + AES-256-GCM).
 *
 * `entries`: array of `{ lineageHex, epoch, dekBytes }`.
 * Zeroizes intermediate plaintext buffers before returning.
 */
export async function sealLineageKeyringV2(
  entries,
  wrappingLineageHex,
  wrappingEpoch,
  wrappingDekBytes,
  cryptoApi,
  { nonceOverride = null } = {},
) {
  if (typeof wrappingLineageHex !== 'string' || !HEX32.test(wrappingLineageHex) || wrappingLineageHex === HEX32_ZERO) {
    throw Object.assign(new Error('sealLineageKeyringV2 requires a non-zero 32-hex wrappingLineageHex.'), { errno: 'EINVAL' });
  }
  if (!Number.isInteger(wrappingEpoch) || wrappingEpoch < 1 || wrappingEpoch > 0xffffffff) {
    throw Object.assign(new Error('sealLineageKeyringV2 requires an integer wrappingEpoch >= 1.'), { errno: 'EINVAL' });
  }
  if (!(wrappingDekBytes instanceof Uint8Array) || wrappingDekBytes.byteLength !== VOLUME_DEK_BYTES) {
    throw Object.assign(new Error('sealLineageKeyringV2 requires a 32-byte Uint8Array wrappingDekBytes.'), { errno: 'EINVAL' });
  }
  if (!Array.isArray(entries) || entries.length > COWK_MAX_ENTRIES) {
    throw Object.assign(new Error(`sealLineageKeyringV2 entries must be an array of at most ${COWK_MAX_ENTRIES} items.`), { errno: 'E2BIG' });
  }
  const normalized = entries.map(item => {
    const lineageHex = item?.lineageHex;
    const epoch = item?.epoch;
    const dekBytes = item?.dekBytes;
    if (typeof lineageHex !== 'string' || !HEX32.test(lineageHex) || lineageHex === HEX32_ZERO) {
      throw Object.assign(new Error('Invalid non-zero 32-hex lineageHex in keyring entry.'), { errno: 'EINVAL' });
    }
    if (!Number.isInteger(epoch) || epoch < 1 || epoch > 0xffffffff) {
      throw Object.assign(new Error('Invalid key_epoch in keyring entry.'), { errno: 'EINVAL' });
    }
    if (!(dekBytes instanceof Uint8Array) || dekBytes.byteLength !== VOLUME_DEK_BYTES) {
      throw Object.assign(new Error('Invalid 32-byte DEK in keyring entry.'), { errno: 'EINVAL' });
    }
    return { lineageBytes: hexToBytes(lineageHex, 16), epoch, dekBytes };
  });
  normalized.sort((a, b) => {
    const cmp = compareBytesLex(a.lineageBytes, b.lineageBytes);
    return cmp !== 0 ? cmp : a.epoch - b.epoch;
  });
  for (let i = 1; i < normalized.length; i++) {
    if (
      compareBytesLex(normalized[i - 1].lineageBytes, normalized[i].lineageBytes) === 0
      && normalized[i - 1].epoch === normalized[i].epoch
    ) {
      throw Object.assign(new Error('Duplicate (lineage, epoch) entry in keyring.'), { errno: 'EINVAL' });
    }
  }

  const pt = new Uint8Array(4 + normalized.length * COWK_ENTRY_BYTES);
  const ptView = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);
  try {
    ptView.setUint32(0, normalized.length >>> 0, false);
    let cursor = 4;
    for (const item of normalized) {
      pt.set(item.lineageBytes, cursor);
      cursor += 16;
      ptView.setUint32(cursor, item.epoch >>> 0, false);
      cursor += 4;
      pt.set(item.dekBytes, cursor);
      cursor += VOLUME_DEK_BYTES;
    }
    const api = getCrypto(cryptoApi);
    const wrapLineageBytes = hexToBytes(wrappingLineageHex, 16);
    const key = await deriveCowkKey(wrappingDekBytes, wrapLineageBytes, wrappingEpoch, api);
    const aad = cowkAad(wrapLineageBytes, wrappingEpoch);
    let nonce;
    if (nonceOverride !== null) {
      if (!(nonceOverride instanceof Uint8Array) || nonceOverride.byteLength !== COWK_NONCE_BYTES) {
        throw Object.assign(new Error('nonceOverride must be a 12-byte Uint8Array.'), { errno: 'EINVAL' });
      }
      nonce = new Uint8Array(nonceOverride);
    } else {
      nonce = new Uint8Array(COWK_NONCE_BYTES);
      api.getRandomValues(nonce);
    }
    const encBuf = await api.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad },
      key,
      pt,
    );
    const encPayload = new Uint8Array(encBuf);
    const out = new Uint8Array(COWK_HEADER_BYTES + encPayload.byteLength);
    out.set(COWK_MAGIC, 0);
    out[4] = COWK_VERSION;
    out.set(nonce, 5);
    new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(17, encPayload.byteLength >>> 0, false);
    out.set(encPayload, COWK_HEADER_BYTES);
    return out;
  } finally {
    pt.fill(0);
  }
}

/**
 * Decrypt and strictly validate canonical binary `COWK` v2 `LineageKeyring` bytes matching
 * `cowtree::LineageKeyring::open_keyring`. Caller owns and MUST zeroize returned `dekBytes`.
 */
export async function openLineageKeyringV2(
  bytes,
  wrappingLineageHex,
  wrappingEpoch,
  wrappingDekBytes,
  cryptoApi,
) {
  if (typeof wrappingLineageHex !== 'string' || !HEX32.test(wrappingLineageHex) || wrappingLineageHex === HEX32_ZERO) {
    throw Object.assign(new Error('openLineageKeyringV2 requires a non-zero 32-hex wrappingLineageHex.'), { errno: 'EINVAL' });
  }
  if (!Number.isInteger(wrappingEpoch) || wrappingEpoch < 1 || wrappingEpoch > 0xffffffff) {
    throw Object.assign(new Error('openLineageKeyringV2 requires an integer wrappingEpoch >= 1.'), { errno: 'EINVAL' });
  }
  if (!(wrappingDekBytes instanceof Uint8Array) || wrappingDekBytes.byteLength !== VOLUME_DEK_BYTES) {
    throw Object.assign(new Error('openLineageKeyringV2 requires a 32-byte Uint8Array wrappingDekBytes.'), { errno: 'EINVAL' });
  }
  if (
    !(bytes instanceof Uint8Array)
    || bytes.byteLength < COWK_HEADER_BYTES + 4 + COWK_TAG_BYTES
    || bytes.byteLength > COWK_MAX_BYTES
  ) {
    throw Object.assign(new Error('Invalid COWK v2 sealed_keyring byte length.'), { errno: 'EIO' });
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== COWK_MAGIC[i]) {
      throw Object.assign(new Error('Invalid COWK sealed_keyring magic.'), { errno: 'EIO' });
    }
  }
  if (bytes[4] !== COWK_VERSION) {
    throw Object.assign(new Error(`Unsupported COWK sealed_keyring version ${bytes[4]}.`), { errno: 'EPROTONOSUPPORT' });
  }
  const nonce = bytes.subarray(5, 17);
  const encLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(17, false);
  if (COWK_HEADER_BYTES + encLen !== bytes.byteLength) {
    throw Object.assign(new Error('COWK v2 sealed_keyring length header mismatch.'), { errno: 'EIO' });
  }
  const api = getCrypto(cryptoApi);
  const wrapLineageBytes = hexToBytes(wrappingLineageHex, 16);
  const key = await deriveCowkKey(wrappingDekBytes, wrapLineageBytes, wrappingEpoch, api);
  const aad = cowkAad(wrapLineageBytes, wrappingEpoch);
  let ptBuf;
  try {
    ptBuf = await api.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad },
      key,
      bytes.subarray(COWK_HEADER_BYTES),
    );
  } catch {
    throw Object.assign(new Error('COWK v2 sealed_keyring authentication failed.'), { errno: 'EIO' });
  }
  const pt = new Uint8Array(ptBuf);
  const entries = [];
  try {
    if (pt.byteLength < 4) {
      throw Object.assign(new Error('COWK v2 plaintext truncated.'), { errno: 'EIO' });
    }
    const view = new DataView(pt.buffer, pt.byteOffset, pt.byteLength);
    const count = view.getUint32(0, false);
    if (count > COWK_MAX_ENTRIES || 4 + count * COWK_ENTRY_BYTES !== pt.byteLength) {
      throw Object.assign(new Error('COWK v2 plaintext entry count/size mismatch.'), { errno: 'EIO' });
    }
    let cursor = 4;
    let prevLineage = null;
    let prevEpoch = 0;
    for (let i = 0; i < count; i++) {
      const linBytes = pt.subarray(cursor, cursor + 16);
      cursor += 16;
      const lineageHex = bytesToHex(linBytes);
      if (lineageHex === HEX32_ZERO) {
        throw Object.assign(new Error('COWK v2 contains zero lineage ID.'), { errno: 'EIO' });
      }
      const epoch = view.getUint32(cursor, false);
      cursor += 4;
      if (epoch < 1) {
        throw Object.assign(new Error('COWK v2 contains epoch 0.'), { errno: 'EIO' });
      }
      if (prevLineage !== null) {
        const cmp = compareBytesLex(linBytes, prevLineage);
        if (cmp < 0 || (cmp === 0 && epoch <= prevEpoch)) {
          throw Object.assign(new Error('COWK v2 entries are not strictly sorted ascending.'), { errno: 'EIO' });
        }
      }
      prevLineage = new Uint8Array(linBytes);
      prevEpoch = epoch;
      const dekBytes = new Uint8Array(VOLUME_DEK_BYTES);
      dekBytes.set(pt.subarray(cursor, cursor + VOLUME_DEK_BYTES));
      cursor += VOLUME_DEK_BYTES;
      entries.push({ lineageHex, epoch, dekBytes });
    }
    return entries;
  } catch (err) {
    for (const item of entries) {
      try { item.dekBytes.fill(0); } catch {}
    }
    throw err;
  } finally {
    pt.fill(0);
  }
}

function parseOptionalSealedKeyringBytes(vol) {
  const hasB64 = typeof vol?.sealed_keyring_b64 === 'string' && vol.sealed_keyring_b64.length > 0;
  const rawField = vol?.sealed_keyring;
  const hasRaw = rawField instanceof Uint8Array
    ? rawField.byteLength > 0
    : (Array.isArray(rawField) && rawField.length > 0);
  if (!hasB64 && !hasRaw) {
    if (vol?.sealed_keyring_b64 != null && typeof vol.sealed_keyring_b64 !== 'string') {
      throw Object.assign(new Error('sealed_keyring_b64 must be a base64url string or null.'), { errno: 'EINVAL' });
    }
    if (rawField != null && !(rawField instanceof Uint8Array) && !Array.isArray(rawField)) {
      throw Object.assign(new Error('sealed_keyring must be a byte array, Uint8Array, or null.'), { errno: 'EINVAL' });
    }
    return null;
  }
  let fromB64 = null;
  if (hasB64) {
    fromB64 = decodeBase64Url(vol.sealed_keyring_b64);
  }
  let fromRaw = null;
  if (hasRaw) {
    if (rawField instanceof Uint8Array) {
      fromRaw = new Uint8Array(rawField);
    } else {
      if (rawField.length > COWK_MAX_BYTES) {
        throw Object.assign(new Error('sealed_keyring exceeds maximum COWK v2 size.'), { errno: 'EINVAL' });
      }
      fromRaw = new Uint8Array(rawField.length);
      for (let i = 0; i < rawField.length; i++) {
        const b = rawField[i];
        if (!Number.isInteger(b) || b < 0 || b > 255) {
          throw Object.assign(new Error('sealed_keyring contains invalid byte value.'), { errno: 'EINVAL' });
        }
        fromRaw[i] = b;
      }
    }
  }
  if (fromB64 && fromRaw && !constantTimeEqual(fromB64, fromRaw)) {
    throw Object.assign(new Error('Conflicting sealed_keyring and sealed_keyring_b64 fields.'), { errno: 'EINVAL' });
  }
  const out = fromB64 ?? fromRaw;
  if (out.byteLength > COWK_MAX_BYTES) {
    throw Object.assign(new Error('sealed_keyring exceeds maximum COWK v2 size.'), { errno: 'EINVAL' });
  }
  return out;
}

async function sha384Hex(bytes, cryptoApi) {
  const api = getCrypto(cryptoApi);
  const digest = await api.subtle.digest('SHA-384', bytes);
  return bytesToHex(new Uint8Array(digest));
}

function encodeBase64Url(bytes) {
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

function decodeBase64Url(str) {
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

function u32Be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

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

function reloadWrapAad(userId, sessionId, keyVersion) {
  return encodeFields([RELOAD_WRAP_DOMAIN, userId, sessionId, u32Be(keyVersion)]);
}

/**
 * Canonical 11-field `CatalogDdiManifestV4` dual-signature transcript (`#1101` §1 / `#1105` §2):
 * `encode_fields(&[b"os.catalog.ddi.v4", b"4", publisher, scope, kind, slug, version,
 *   publisher_key_id, &key_epoch.to_be_bytes(), root_digest_sha384, &sha384_raw_48(manifest_json)])`.
 */
export function buildCatalogDdiV4Transcript(manifest, manifestSha384Raw) {
  if (!(manifestSha384Raw instanceof Uint8Array) || manifestSha384Raw.byteLength !== 48) {
    throw new TypeError('manifestSha384Raw must be a 48-byte Uint8Array SHA-384 digest.');
  }
  const keyEpoch = Number(manifest?.key_epoch);
  if (!Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 0xffffffff) {
    throw new TypeError('manifest.key_epoch must be a positive u32 integer.');
  }
  return encodeFields([
    CATALOG_DDI_V4_DOMAIN,
    String(CATALOG_DDI_V4_SCHEMA_VERSION),
    String(manifest.publisher),
    String(manifest.scope),
    String(manifest.kind),
    String(manifest.slug),
    String(manifest.version),
    String(manifest.publisher_key_id),
    u32Be(keyEpoch),
    String(manifest.root_digest_sha384),
    manifestSha384Raw,
  ]);
}

/**
 * Pure Worker-side Stage 1 interactive `crypttab` passphrase prompt broker (`#134` §5).
 * Never logs or stringifies passphrases; always zeroizes (`fill(0)`) incoming `Uint8Array`
 * buffers in `finally` (including on cancel, timeout, lock, disconnect, or stale requestId).
 */
export function createStage1CrypttabBroker({
  broadcast = () => {},
  randomId = () => `crypttab-${globalThis.crypto?.randomUUID?.() ?? Math.random().toString(36).slice(2)}`,
  timeoutMs = 5 * 60 * 1000,
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = id => clearTimeout(id),
} = {}) {
  const pending = new Map();

  function toRawBytes(val) {
    if (val instanceof Uint8Array) return val;
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    return null;
  }

  function closeEvent(requestId, reason) {
    try {
      broadcast('stage1-crypttab-prompt-closed', { requestId, reason });
    } catch { /* ignore listener errors */ }
  }

  function prompt(reqJson) {
    let parsed = {};
    try {
      parsed = typeof reqJson === 'string' ? JSON.parse(reqJson) : (reqJson && typeof reqJson === 'object' ? reqJson : {});
    } catch {
      parsed = {};
    }
    const requestId = String(randomId());
    const payload = {
      requestId,
      qualifiedEntryId: String(parsed?.qualifiedEntryId ?? parsed?.qualified_entry_id ?? ''),
      mapperName: String(parsed?.mapperName ?? parsed?.mapper_name ?? ''),
      device: String(parsed?.device ?? ''),
      attempt: Number.isInteger(Number(parsed?.attempt)) && Number(parsed.attempt) >= 1 ? Number(parsed.attempt) : 1,
      maxTries: Number.isInteger(Number(parsed?.maxTries ?? parsed?.max_tries)) && Number(parsed?.maxTries ?? parsed?.max_tries) >= 1
        ? Number(parsed?.maxTries ?? parsed?.max_tries)
        : 1,
      readonly: Boolean(parsed?.readonly),
      error: typeof parsed?.error === 'string' && parsed.error ? parsed.error : null,
    };
    return new Promise(resolve => {
      const boundedTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 5 * 60 * 1000;
      const timer = setTimer(() => {
        if (!pending.has(requestId)) return;
        pending.delete(requestId);
        closeEvent(requestId, 'timeout');
        resolve(null);
      }, boundedTimeout);
      pending.set(requestId, { resolve, timer });
      try {
        broadcast('stage1-crypttab-prompt', payload);
      } catch {
        clearTimer(timer);
        pending.delete(requestId);
        resolve(null);
      }
    });
  }

  function reply(args = {}) {
    const rawBuf = toRawBytes(args?.passphrase);
    try {
      const requestId = typeof args?.requestId === 'string' ? args.requestId : '';
      const entry = requestId ? pending.get(requestId) : null;
      if (requestId) pending.delete(requestId);
      const isCancelled = args?.cancelled === true || rawBuf === null;
      if (!entry) {
        return { ok: true, accepted: false, cancelled: true };
      }
      clearTimer(entry.timer);
      if (isCancelled) {
        closeEvent(requestId, 'cancelled');
        entry.resolve(null);
        return { ok: true, accepted: true, cancelled: true };
      }
      const handoff = new Uint8Array(rawBuf.byteLength);
      handoff.set(rawBuf);
      closeEvent(requestId, 'replied');
      try {
        entry.resolve(handoff);
      } catch {
        try { handoff.fill(0); } catch {}
      }
      return { ok: true, accepted: true, cancelled: false };
    } finally {
      if (rawBuf) {
        try { rawBuf.fill(0); } catch {}
      }
    }
  }

  function cancelAll(reason = 'cancelled') {
    for (const [requestId, entry] of [...pending.entries()]) {
      pending.delete(requestId);
      clearTimer(entry.timer);
      closeEvent(requestId, reason);
      try { entry.resolve(null); } catch {}
    }
  }

  return {
    prompt,
    reply,
    cancelAll,
    pendingCount: () => pending.size,
  };
}

const CATALOG_SCOPES = new Set(['official_public', 'private', 'org']);
const DDI_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);
const DDI_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const DDI_VERSION_RE = /^[A-Za-z0-9_+-][A-Za-z0-9._+-]{0,127}$/;
const CATALOG_PUBLISHER_KEY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const CATALOG_TENANT_RE = /^[a-z0-9-]{1,64}$/;
const CATALOG_OCI_REF_RE = /^[\x21-\x5b\x5d-\x7e]{1,256}$/;
const CATALOG_SIMPLE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const CATALOG_PUBLISH_RPC_KEYS = new Set([
  'orgSlug',
  'publisherKeyId',
  'scope',
  'kind',
  'slug',
  'version',
  'rootDigestSha384',
  'tenant',
  'volumeId',
  'ociRef',
  'delegationId',
  'description',
  'architecture',
  'sizeBytes',
]);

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

function resolveWorkerAssetPrefix() {
  const path = globalThis.location?.pathname ?? '';
  const m = path.match(/^(\/boot\/releases\/[a-f0-9]{96}\/assets)(?:\/|$)/);
  return m ? m[1] : '';
}

function resolveOrigin(explicitOrigin) {
  if (typeof explicitOrigin === 'string' && explicitOrigin.trim()) {
    return explicitOrigin.trim().replace(/\/+$/, '');
  }
  if (typeof globalThis.location?.origin === 'string' && globalThis.location.origin !== 'null') {
    return globalThis.location.origin;
  }
  return '';
}

function buildApiUrl(path, origin) {
  if (/^https?:\/\//.test(path)) return path;
  if (typeof globalThis.location?.origin === 'string' && (!origin || globalThis.location.origin === origin)) {
    return path;
  }
  return origin ? `${origin}${path.startsWith('/') ? path : '/' + path}` : path;
}

function openVaultIdb(idbFactory) {
  if (!idbFactory) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const req = idbFactory.open(VAULT_IDB_NAME, 1);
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

async function idbClearAll(idbFactory) {
  const db = await openVaultIdb(idbFactory);
  if (!db) return true;
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(VAULT_IDB_STORE, 'readwrite');
      tx.objectStore(VAULT_IDB_STORE).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IDB vault clear failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IDB vault clear aborted'));
    });
    return true;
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

export const PORTAL_BOUND_VAULT_RPCS = new Set([
  'vault_generate_publisher_key',
  'vault_rewrap_publisher_key',
  'vault_sign_publisher_dual',
  'vault_approve_dek_request',
  'vault_rotate_volume_dek',
]);

export const PORTAL_VAULT_GRANT_TTL_MS = 5 * 60 * 1000;

export function normalizePortalPublisherSlug(rawLabel, cryptoApi = undefined) {
  const base = String(rawLabel || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/, '');
  if (base) return base;
  const api = getCrypto(cryptoApi);
  const rand = (api?.randomUUID?.() ?? bytesToHex(api.getRandomValues(new Uint8Array(6))))
    .replace(/[^a-z0-9]/g, '')
    .slice(0, 8);
  return `pub-${rand || 'key'}`;
}

export function makePortalPublisherKeyId(cryptoApi = undefined) {
  const api = getCrypto(cryptoApi);
  const raw = (api?.randomUUID?.() ?? bytesToHex(api.getRandomValues(new Uint8Array(12))))
    .replace(/[^a-zA-Z0-9]/g, '')
    .slice(0, 24);
  return `pk-${raw}`;
}

/**
 * H17: Session-generation-scoped coalescer for `cloud_mint_portal_auth` bursts.
 * Keys in-flight promises and last-minted tokens by `${sessionGen}:${kind}:${pid}:${expectedUid}`,
 * clears both maps on sign-out / revocation / account switch, and fences late completions
 * from prior generations so post-logout responses never poison fresh sessions.
 */
export function createPortalCloudMintCoalescer({ mintFn }) {
  const inFlight = new Map();
  const lastMintedToken = new Map();
  let sessionGen = 0;

  function invalidate() {
    sessionGen += 1;
    inFlight.clear();
    lastMintedToken.clear();
    return sessionGen;
  }

  async function coalesce(
    pid,
    expectedUid,
    forceRefresh,
    failedToken,
    expectedGen = sessionGen,
    kind = 'cloud_control',
  ) {
    if (expectedGen !== sessionGen) {
      return { ok: false, status: 409, error: 'cloud_session_changed' };
    }
    const mintKind = typeof kind === 'string' && kind ? kind : 'cloud_control';
    const key = `${expectedGen}:${mintKind}:${pid}:${expectedUid ?? ''}`;
    while (inFlight.has(key)) {
      const res = await inFlight.get(key);
      if (expectedGen !== sessionGen) {
        return { ok: false, status: 409, error: 'cloud_session_changed' };
      }
      if (!forceRefresh) return res;
      if (res?.ok === true && res.token && res.token !== failedToken) return res;
    }
    if (expectedGen !== sessionGen) {
      return { ok: false, status: 409, error: 'cloud_session_changed' };
    }
    let effectiveForce = Boolean(forceRefresh);
    if (effectiveForce) {
      const latest = lastMintedToken.get(key);
      if (latest && latest !== failedToken) {
        effectiveForce = false;
      }
    }
    const run = (async () => {
      const parsed = await mintFn({
        pid,
        expectedUid,
        forceRefresh: effectiveForce,
        kind: mintKind,
      });
      if (expectedGen !== sessionGen) {
        lastMintedToken.delete(key);
        return { ok: false, status: 409, error: 'cloud_session_changed' };
      }
      if (parsed?.ok === true && typeof parsed.token === 'string' && parsed.token) {
        lastMintedToken.set(key, parsed.token);
      } else {
        lastMintedToken.delete(key);
      }
      return parsed;
    })();
    inFlight.set(key, run);
    try {
      return await run;
    } finally {
      if (inFlight.get(key) === run) {
        inFlight.delete(key);
      }
    }
  }

  return {
    coalesce,
    invalidate,
    getSessionGen: () => sessionGen,
    _debugSizes: () => ({ inFlight: inFlight.size, lastMinted: lastMintedToken.size }),
  };
}

export function createVaultHost(options = {}) {
  const getIdb = () => options.idbFactory ?? globalThis.indexedDB ?? null;
  const getFetch = () => options.fetchFn ?? globalThis.fetch;
  // Security invariant (Wave E Round-3): in production browser Workers, authoritative
  // same-origin directory fetches MUST always invoke `globalThis.fetch.bind(globalThis)`
  // directly (injection via `options.api.fetch` / `options.fetchFn` is Node-test-only).
  const getAuthoritativeFetch = () => {
    if (isNodeRuntime()) {
      if (typeof options.api?.fetch === 'function') return options.api.fetch;
      if (typeof options.fetchFn === 'function') return options.fetchFn;
      if (typeof options.cryptoApi?.fetch === 'function') return options.cryptoApi.fetch;
    }
    return typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null;
  };
  const getCryptoApi = () => getCrypto(options.cryptoApi);
  const getKernelCloudIdentity = typeof options.getKernelCloudIdentity === 'function'
    ? options.getKernelCloudIdentity
    : null;
  const getCloudAuthHeaders = typeof options.getCloudAuthHeaders === 'function'
    ? options.getCloudAuthHeaders
    : null;
  const onVaultLocked = typeof options.onVaultLocked === 'function'
    ? options.onVaultLocked
    : null;
  const onVaultUnlocked = typeof options.onVaultUnlocked === 'function'
    ? options.onVaultUnlocked
    : null;
  const resolveAsset = typeof options.asset === 'function'
    ? options.asset
    : (p => `${resolveWorkerAssetPrefix()}${p}`);
  const getNow = typeof options.now === 'function' ? options.now : () => Date.now();
  const stagedTtlMs = typeof options.stagedTtlMs === 'number' && options.stagedTtlMs > 0
    ? options.stagedTtlMs
    : STAGED_TTL_MS;
  // Phase 3 R2 H12: Fail closed by default — every portal-bound vault RPC (including
  // `vault_sign_publisher_dual`) requires a valid single-use bound portal grant. Only isolated
  // Node unit tests may explicitly pass `requirePortalGrant: false`.
  const requirePortalGrant = !(isNodeRuntime() && options.requirePortalGrant === false);
  const portalVaultGrants = new Map();

  const instanceId = getCryptoApi().randomUUID?.()
    ?? `vh-${bytesToHex(getCryptoApi().getRandomValues(new Uint8Array(12)))}`;

  let pqcAuthPromise = null;
  let custodyEpoch = 0;
  // Codex H5: Monotonic epoch bumped ONLY on real lock/logout/poweroff/remote-invalidation
  // (NEVER on a tab's own `session_replaced` pre-install wipe), so an in-flight login can NEVER
  // bypass an acknowledged lock by reading a post-replace `custodyEpoch`.
  let lockEpoch = 0;
  let persistEpoch = 0;
  let strictVolatile = Boolean(options.initialStrictVolatile);
  let custody = null;
  const staged = new Map();
  // Codex H5: Track EVERY transient plaintext buffer (including in-flight reload persistence
  // snapshots, decrypted reload arrays, and unlock shares) so `zeroizeCustody()` synchronously
  // zeroes ALL live copies BEFORE returning `workerErased: true`!
  const activeTransientBuffers = new Set();
  // Codex H6: Track all active `persistReloadWrap` promises so `vault_set_strict_volatile(true)`
  // awaits any pending `POST /unlock-share` and its compensating `DELETE` before returning!
  const inFlightSharePersists = new Set();
  // Codex H6: Record any failed compensating `DELETE /unlock-share` from a late in-flight POST
  // so `vault_status` and `vault_set_strict_volatile` report it honestly instead of swallowing it.
  let lastCompensatingDeleteError = null;
  let idbQueue = Promise.resolve();
  // Codex Additional High 2: Serialize mutating vault custody operations (install, commit, restore,
  // rebind) while keeping `vault_lock` and `vault_set_strict_volatile` immediately preemptive.
  let vaultOpQueue = Promise.resolve();
  let syncChannel = null;

  function serializeIdb(task) {
    const run = idbQueue.then(task, task);
    idbQueue = run.catch(() => {});
    return run;
  }

  function serializeVaultMutation(task) {
    const run = vaultOpQueue.then(task, task);
    vaultOpQueue = run.catch(() => {});
    return run;
  }

  function trackTransientBuffer(buf) {
    if (buf instanceof Uint8Array) activeTransientBuffers.add(buf);
    return buf;
  }

  function releaseTransientBuffer(buf) {
    if (buf instanceof Uint8Array) {
      try { buf.fill(0); } catch {}
      activeTransientBuffers.delete(buf);
    }
  }

  function detachTransientBuffer(buf) {
    if (buf instanceof Uint8Array) activeTransientBuffers.delete(buf);
    return buf;
  }

  function zeroizeAllTransientBuffers() {
    for (const buf of activeTransientBuffers) {
      try { buf.fill(0); } catch {}
    }
    activeTransientBuffers.clear();
  }

  async function loadPqcAuth() {
    if (options.wasmModule) return options.wasmModule;
    if (typeof options.loadPqcAuth === 'function') return options.loadPqcAuth();
    if (!pqcAuthPromise) {
      pqcAuthPromise = (async () => {
        if (isNodeRuntime()) {
          const nodeMod = name => `node:${name}`;
          const [{ readFile }, pathMod, urlMod] = await Promise.all([
            dynamicImport(nodeMod('fs/promises')),
            dynamicImport(nodeMod('path')),
            dynamicImport(nodeMod('url')),
          ]);
          const here = pathMod.dirname(urlMod.fileURLToPath(import.meta.url));
          const distDir = options.distDir
            ? pathMod.resolve(options.distDir)
            : pathMod.resolve(here, '..', '..', 'dist');
          const jsPath = pathMod.join(distDir, 'pqc-auth.js');
          const wasmPath = pathMod.join(distDir, 'pqc_auth_bg.wasm');
          const [wasmBytes, mod] = await Promise.all([
            readFile(wasmPath),
            dynamicImport(urlMod.pathToFileURL(jsPath).href),
          ]);
          await mod.default({ module_or_path: wasmBytes });
          return mod;
        }
        const fetchFn = getFetch();
        if (typeof fetchFn !== 'function') {
          throw new Error('fetch is unavailable inside kernel Worker for loading pqc-auth WASM.');
        }
        const prefix = resolveWorkerAssetPrefix();
        const jsUrl = options.jsUrl ?? `${resolveAsset('/pqc-auth.js')}${prefix ? '' : PQC_AUTH_JS_V}`;
        const wasmUrl = options.wasmUrl ?? `${resolveAsset('/pqc_auth_bg.wasm')}${prefix ? '' : PQC_AUTH_WASM_V}`;
        const [jsRes, wasmRes] = await Promise.all([
          fetchFn(jsUrl, { credentials: 'same-origin' }),
          fetchFn(wasmUrl, { credentials: 'same-origin' }),
        ]);
        if (!jsRes.ok) throw new Error(`Worker failed to fetch pqc-auth.js (HTTP ${jsRes.status})`);
        if (!wasmRes.ok) throw new Error(`Worker failed to fetch pqc_auth_bg.wasm (HTTP ${wasmRes.status})`);
        const [jsBytes, wasmBytes] = await Promise.all([
          jsRes.arrayBuffer().then(b => new Uint8Array(b)),
          wasmRes.arrayBuffer().then(b => new Uint8Array(b)),
        ]);
        const expectedJsPin = options.jsSha384 ?? PQC_AUTH_JS_SHA384;
        const expectedWasmPin = options.wasmSha384 ?? PQC_AUTH_WASM_SHA384;
        if (expectedJsPin) {
          const actual = await sha384Hex(jsBytes, options.cryptoApi);
          if (actual !== expectedJsPin) throw new Error('Worker pqc-auth.js SHA-384 integrity pin mismatch.');
        }
        if (expectedWasmPin) {
          const actual = await sha384Hex(wasmBytes, options.cryptoApi);
          if (actual !== expectedWasmPin) throw new Error('Worker pqc_auth_bg.wasm SHA-384 integrity pin mismatch.');
        }
        let mod;
        if (typeof URL?.createObjectURL === 'function' && typeof Blob === 'function') {
          const blobUrl = URL.createObjectURL(new Blob([jsBytes], { type: 'application/javascript' }));
          try {
            mod = await dynamicImport(blobUrl);
          } finally {
            URL.revokeObjectURL(blobUrl);
          }
        } else {
          mod = await dynamicImport(jsUrl);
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

  function zeroizeEntry(entry) {
    if (!entry) return;
    if (entry.timer != null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
    if (entry.bundleBytes instanceof Uint8Array) {
      entry.bundleBytes.fill(0);
    }
  }

  function zeroizeAllStaged() {
    for (const entry of staged.values()) zeroizeEntry(entry);
    staged.clear();
  }

  function pruneExpiredStaged({ enforceCap = false } = {}) {
    const now = getNow();
    for (const [id, entry] of staged) {
      if (now - entry.createdAt > stagedTtlMs || entry.epoch !== custodyEpoch) {
        zeroizeEntry(entry);
        staged.delete(id);
      }
    }
    if (enforceCap) {
      while (staged.size >= MAX_STAGED_BUNDLES) {
        const oldestKey = staged.keys().next().value;
        if (oldestKey === undefined) break;
        zeroizeEntry(staged.get(oldestKey));
        staged.delete(oldestKey);
      }
    }
  }

  function stageBundle(entryData) {
    pruneExpiredStaged({ enforceCap: true });
    const stageId = `stg-${bytesToHex(getCryptoApi().getRandomValues(new Uint8Array(16)))}`;
    const entry = {
      ...entryData,
      stageId,
      createdAt: getNow(),
      timer: null,
    };
    entry.timer = setTimeout(() => {
      const cur = staged.get(stageId);
      if (cur === entry) {
        zeroizeEntry(entry);
        staged.delete(stageId);
      }
    }, stagedTtlMs);
    entry.timer?.unref?.();
    staged.set(stageId, entry);
    return stageId;
  }

  function postSync(msg) {
    if (!syncChannel) return;
    try {
      syncChannel.postMessage({ ...msg, senderId: instanceId, ts: getNow() });
    } catch { /* ignore closed/unavailable channel */ }
  }

  function notifyVaultLocked(reason) {
    if (!onVaultLocked) return;
    try {
      onVaultLocked({
        reason: reason ?? 'zeroize',
        epoch: custodyEpoch,
        lockEpoch,
      });
    } catch { /* never interrupt custody zeroization */ }
  }

  function notifyVaultUnlocked(meta, installedEpoch) {
    if (!onVaultUnlocked) return;
    try {
      onVaultUnlocked({
        userId: meta?.userId ?? null,
        keyVersion: Number(meta?.keyVersion ?? 0),
        epoch: installedEpoch,
        lockEpoch,
      });
    } catch { /* never interrupt custody unlock */ }
  }

  async function computeVolumeKeyIds(mlKem1024PkB64, mlDsa87PkB64) {
    try {
      const api = getCryptoApi();
      if (typeof api?.subtle?.digest !== 'function') {
        return { recipientKidHex: null, granterKidHex: null };
      }
      const ek = decodeBase64Url(mlKem1024PkB64);
      const vk = decodeBase64Url(mlDsa87PkB64);
      if (ek.byteLength !== ML_KEM_1024_PK_BYTES || vk.byteLength !== ML_DSA_87_PK_BYTES) {
        return { recipientKidHex: null, granterKidHex: null };
      }
      const [recipientKidHex, granterKidHex] = await Promise.all([
        sha384Hex(ek, api),
        sha384Hex(vk, api),
      ]);
      if (!HEX96.test(recipientKidHex) || !HEX96.test(granterKidHex)) {
        return { recipientKidHex: null, granterKidHex: null };
      }
      return { recipientKidHex, granterKidHex };
    } catch {
      return { recipientKidHex: null, granterKidHex: null };
    }
  }

  function zeroizeCustody({
    bumpEpoch = true,
    bumpLockEpoch = true,
    broadcastType = null,
    broadcastMeta = null,
    preserveStageId = null,
  } = {}) {
    if (bumpEpoch) {
      custodyEpoch += 1;
      persistEpoch += 1;
    }
    if (bumpLockEpoch) {
      lockEpoch += 1;
    }
    zeroizeEntry(custody);
    custody = null;
    let preserved = null;
    if (typeof preserveStageId === 'string' && preserveStageId) {
      const candidate = staged.get(preserveStageId);
      if (
        candidate
        && getNow() - candidate.createdAt <= stagedTtlMs
        && (typeof candidate.lockEpoch !== 'number' || candidate.lockEpoch === lockEpoch)
      ) {
        preserved = candidate;
        staged.delete(preserveStageId);
      }
    }
    zeroizeAllStaged();
    // B1: Drop all pending single-use portal vault authorizations on lock, sign-out, or reset.
    portalVaultGrants.clear();
    if (preserved) {
      preserved.epoch = custodyEpoch;
      staged.set(preserveStageId, preserved);
    }
    // Codex H5: Synchronously wipe every in-flight transient plaintext buffer BEFORE returning!
    zeroizeAllTransientBuffers();
    // Wave E: Synchronously drop/zeroize cached kernel volume DEKs & keyrings on every lock/logout/switch/poweroff!
    notifyVaultLocked(broadcastType ?? 'zeroize');
    if (broadcastType) {
      postSync({ ...(broadcastMeta && typeof broadcastMeta === 'object' ? broadcastMeta : {}), type: broadcastType });
    }
    return { stagePreserved: Boolean(preserved) };
  }

  async function wipeIdbSerialized() {
    return serializeIdb(async () => {
      const idb = getIdb();
      if (!idb) return { idbWiped: true };
      await idbClearAll(idb);
      return { idbWiped: true };
    });
  }

  function installSyncChannel() {
    const ChannelCtor = options.BroadcastChannel ?? (typeof BroadcastChannel === 'function' ? BroadcastChannel : null);
    if (!ChannelCtor) return;
    try {
      syncChannel = new ChannelCtor(VAULT_SYNC_CHANNEL);
      syncChannel.onmessage = event => {
        const msg = event?.data;
        if (!msg || typeof msg !== 'object' || msg.senderId === instanceId) return;
        if (
          msg.type === 'vault-locked'
          || msg.type === 'vault-logout'
          || msg.type === 'vault-session-rotated'
          || msg.type === 'vault-session-replaced'
        ) {
          zeroizeCustody({ bumpEpoch: true, bumpLockEpoch: true, broadcastType: null });
          if (msg.type === 'vault-locked' || msg.type === 'vault-logout') {
            void wipeIdbSerialized().catch(() => {});
          }
          if (typeof options.onRemoteSync === 'function') {
            try { options.onRemoteSync(msg); } catch {}
          }
        } else if (msg.type === 'vault-strict-volatile') {
          // H3: BroadcastChannel is reachable from main-page JS; only allow monotonic
          // `false -> true` transitions over cross-tab broadcasts (never disable strictVolatile).
          if (msg.enabled === true) {
            strictVolatile = true;
            persistEpoch += 1;
            void wipeIdbSerialized().catch(() => {});
          }
          if (typeof options.onRemoteSync === 'function') {
            try { options.onRemoteSync(msg); } catch {}
          }
        }
      };
    } catch {
      syncChannel = null;
    }
  }
  installSyncChannel();

  function publicStatus() {
    const attestation = {
      has_tpm2: BROWSER_VAULT_ATTESTATION.has_tpm2,
      backend: BROWSER_VAULT_ATTESTATION.backend,
    };
    const compErr = lastCompensatingDeleteError
      ? { serverCleared: false, serverError: lastCompensatingDeleteError }
      : {};
    if (!custody) {
      return {
        unlocked: false,
        workerAck: true,
        epoch: custodyEpoch,
        lockEpoch,
        persistEpoch,
        strictVolatile,
        userId: null,
        keyVersion: null,
        mlKem1024PkB64: null,
        mlDsa87PkB64: null,
        unlockedAt: null,
        attestation,
        ...compErr,
      };
    }
    return {
      unlocked: true,
      workerAck: true,
      epoch: custodyEpoch,
      lockEpoch,
      persistEpoch,
      strictVolatile,
      userId: custody.userId,
      keyVersion: custody.keyVersion,
      mlKem1024PkB64: custody.mlKem1024PkB64,
      mlDsa87PkB64: custody.mlDsa87PkB64,
      unlockedAt: custody.unlockedAt,
      attestation,
      ...compErr,
    };
  }

  function shouldVerifyServerPkPin(args = {}) {
    // M4: In production browser Workers (`!isNodeRuntime()`), ALWAYS enforce authoritative
    // server PK pinning on `vault_commit_staged` and `vault_unwrap_and_install`, even when
    // `persistReload: false`, `strictVolatile` is active, or `/unlock-share` fails.
    if (!isNodeRuntime()) return true;
    if (options.requireServerPkPin === false) return false;
    const hasTestFetch = typeof options.fetchFn === 'function'
      || typeof options.api?.fetch === 'function'
      || typeof options.cryptoApi?.fetch === 'function';
    if (!hasTestFetch) return false;
    if (options.requireServerPkPin === true) return true;
    const hasOrigin = typeof args?.origin === 'string' && args.origin.trim().length > 0;
    return hasOrigin || args?.persistReload !== false;
  }

  async function workerFetchJson(path, { method = 'GET', body = undefined, origin = undefined, headers = undefined } = {}) {
    if (typeof path !== 'string' || !path.startsWith('/api/')) {
      throw makeVaultError('invalid_argument', 'Worker vault API path must start with /api/.', { errno: 'EINVAL' });
    }
    const isNode = isNodeRuntime();
    const hasNodeTestFetch = isNode && (
      typeof options.fetchFn === 'function'
      || typeof options.api?.fetch === 'function'
      || typeof options.cryptoApi?.fetch === 'function'
    );
    const workerOrigin = (
      typeof self !== 'undefined'
      && typeof self.location?.origin === 'string'
      && self.location.origin !== 'null'
    )
      ? self.location.origin.replace(/\/+$/, '')
      : (
          typeof globalThis.location?.origin === 'string'
          && globalThis.location.origin !== 'null'
            ? globalThis.location.origin.replace(/\/+$/, '')
            : ''
        );
    const pinToWorkerOrigin = !isNode || (typeof self !== 'undefined' && Boolean(self.location?.origin) && !hasNodeTestFetch);

    let fetchFn;
    let url;
    let reqHeaders;
    if (pinToWorkerOrigin) {
      // H3: In browser Workers, pin all vault API requests strictly to `self.location.origin`,
      // reject cross-origin `args.origin`, and ignore untrusted caller `args.headers` overrides.
      if (!workerOrigin) {
        throw makeVaultError('forbidden_origin', 'Worker origin is unavailable or opaque (H3).', { errno: 'EACCES' });
      }
      if (typeof origin === 'string' && origin.trim()) {
        const requestedOrigin = origin.trim().replace(/\/+$/, '');
        if (requestedOrigin !== workerOrigin) {
          throw makeVaultError(
            'forbidden_origin',
            `Cross-origin vault API request '${requestedOrigin}' rejected inside browser Worker (pinned to '${workerOrigin}').`,
            { errno: 'EACCES' },
          );
        }
      }
      fetchFn = getAuthoritativeFetch();
      url = `${workerOrigin}${path}`;
      reqHeaders = new Headers({ Accept: 'application/json' });
      if (body !== undefined) {
        reqHeaders.set('Content-Type', 'application/json');
      }
    } else {
      fetchFn = getFetch();
      const resolvedOrigin = resolveOrigin(origin);
      url = buildApiUrl(path, resolvedOrigin);
      reqHeaders = new Headers(headers ?? {});
      if (body !== undefined && !reqHeaders.has('Content-Type')) {
        reqHeaders.set('Content-Type', 'application/json');
      }
      if (resolvedOrigin && !reqHeaders.has('Origin') && isNode) {
        reqHeaders.set('Origin', resolvedOrigin);
      }
    }
    if (typeof fetchFn !== 'function') throw new Error('fetch is unavailable inside kernel Worker.');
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
      throw makeVaultError(
        'unexpected_redirect',
        `Worker request ${method} ${path} unexpectedly redirected (HTTP ${res.status}).`,
        { errno: 'EACCES', status: res.status },
      );
    }
    const parsed = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(parsed?.error || `Worker request ${method} ${path} failed (HTTP ${res.status})`);
      err.status = res.status;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  async function verifyServerStatusMatchesMeta(meta, { origin, headers } = {}) {
    let statusResp;
    try {
      statusResp = await workerFetchJson('/api/cloud-auth/status', {
        method: 'GET',
        origin,
        headers,
      });
    } catch (err) {
      if (
        err?.code === 'forbidden_origin'
        || err?.code === 'invalid_argument'
        || err?.code === 'unexpected_redirect'
      ) {
        throw err;
      }
      throw makeVaultError(
        'share_auth_rejected',
        err?.message || 'Authoritative /api/cloud-auth/status PK verification failed (M4).',
        { errno: 'EACCES', status: err?.status, body: err?.body, cause: err },
      );
    }
    if (
      !statusResp
      || typeof statusResp !== 'object'
      || statusResp.signed_in !== true
      || statusResp.user_id !== meta.userId
      || Number(statusResp.key_version) !== Number(meta.keyVersion)
      || statusResp.ml_kem_1024_pk_b64 !== meta.mlKem1024PkB64
      || statusResp.ml_dsa_87_pk_b64 !== meta.mlDsa87PkB64
    ) {
      throw makeVaultError(
        'share_metadata_mismatch',
        'Authoritative /api/cloud-auth/status metadata does not match vault bundle (M4 PK pinning mismatch).',
        { errno: 'EACCES' },
      );
    }
    return statusResp;
  }

  function makeVaultError(code, message, extra = {}) {
    const err = new Error(message);
    err.code = code;
    Object.assign(err, extra);
    return err;
  }

  function assertUnlockShareMatchesMeta(shareResp, meta) {
    if (!shareResp || typeof shareResp !== 'object') {
      throw makeVaultError('share_metadata_mismatch', 'Malformed server unlock-share response.');
    }
    if (!shareResp.unlock_share_b64 || !shareResp.session_id) {
      throw makeVaultError(
        'share_metadata_mismatch',
        'Server unlock-share response omitted unlock_share_b64 or session_id.',
      );
    }
    // H7: strictly reject any mismatch between the verified bundle metadata and server unlock-share response.
    if (
      shareResp.user_id !== meta.userId
      || Number(shareResp.key_version) !== Number(meta.keyVersion)
      || shareResp.ml_kem_1024_pk_b64 !== meta.mlKem1024PkB64
      || shareResp.ml_dsa_87_pk_b64 !== meta.mlDsa87PkB64
    ) {
      throw makeVaultError(
        'share_metadata_mismatch',
        'Server unlock-share metadata does not match verified vault bundle (H7 binding mismatch).',
      );
    }
    let unlockShare;
    try {
      unlockShare = trackTransientBuffer(decodeBase64Url(shareResp.unlock_share_b64));
    } catch (err) {
      throw makeVaultError('share_metadata_mismatch', `Invalid server unlock_share_b64: ${err?.message ?? err}`);
    }
    if (unlockShare.byteLength !== 32) {
      releaseTransientBuffer(unlockShare);
      throw makeVaultError('share_metadata_mismatch', 'Server unlock_share must be exactly 32 bytes.');
    }
    return {
      sessionId: String(shareResp.session_id),
      unlockShare,
    };
  }

  async function compensatingDeleteUnlockShare({ origin, headers } = {}) {
    try {
      await workerFetchJson('/api/cloud-auth/unlock-share', {
        method: 'DELETE',
        origin,
        headers,
      });
      lastCompensatingDeleteError = null;
      return { serverCleared: true, serverError: null };
    } catch (err) {
      if (err?.status === 404) {
        lastCompensatingDeleteError = null;
        return { serverCleared: true, serverError: null };
      }
      const msg = String(err?.message ?? err);
      lastCompensatingDeleteError = msg;
      return {
        serverCleared: false,
        serverError: msg,
      };
    }
  }

  async function wipeIdbResult() {
    try {
      await wipeIdbSerialized();
      return { localCleared: true, localError: null };
    } catch (err) {
      return { localCleared: false, localError: String(err?.message ?? err) };
    }
  }

  async function persistReloadWrap(bundleSnapshot, meta, opCustodyEpoch, opPersistEpoch, { origin, headers, callerStrict, clearStrictVolatile = false, expectedStrictVer = undefined } = {}) {
    const runOp = (async () => {
      if (strictVolatile || Boolean(callerStrict)) {
        const wipe = await wipeIdbResult();
        return {
          persisted: false,
          reason: 'strict_volatile',
          localCleared: wipe.localCleared,
          ...(wipe.localError ? { localError: wipe.localError } : {}),
        };
      }
      if (opCustodyEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch) {
        return { persisted: false, reason: 'stale_epoch' };
      }
      const idb = getIdb();
      if (!idb) {
        return { persisted: false, reason: 'idb_unavailable' };
      }

      // H6 + Additional High 1: Explicitly mint a session-bound unlock_share ONLY when `!strictVolatile`.
      // If the server enforces session-level strict volatile mode (`409` + `code: 'strict_volatile_enabled'`),
      // FIRST verify authoritative `(user_id, key_version, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64)` against
      // `meta` (rejecting mismatched cookies as `share_metadata_mismatch`!), then sync `strictVolatile = true`,
      // wipe IDB, and keep the volatile RAM unlock without minting a share.
      // Classify all other authoritative HTTP 4xx rejections explicitly as `share_auth_rejected` so unlock aborts!
      let shareResp;
      try {
        const postBody = clearStrictVolatile && typeof expectedStrictVer === 'number'
          ? { create: true, clear_strict_volatile: true, expected_strict_ver: expectedStrictVer }
          : { create: true };
        shareResp = await workerFetchJson('/api/cloud-auth/unlock-share', {
          method: 'POST',
          body: postBody,
          origin,
          headers,
        });
      } catch (err) {
        if (err?.status === 409 && err?.body?.code === 'strict_volatile_enabled') {
          const b = err.body;
          if (
            b.user_id !== meta.userId
            || Number(b.key_version) !== Number(meta.keyVersion)
            || b.ml_kem_1024_pk_b64 !== meta.mlKem1024PkB64
            || b.ml_dsa_87_pk_b64 !== meta.mlDsa87PkB64
          ) {
            throw makeVaultError(
              'share_metadata_mismatch',
              'Server strict-volatile 409 identity does not match vault bundle (Additional High 1).',
              { status: err.status, body: err.body },
            );
          }
          strictVolatile = true;
          persistEpoch += 1;
          const wipe = await wipeIdbResult();
          return {
            persisted: false,
            reason: 'strict_volatile',
            serverIdentityVerified: true,
            ...(typeof b.strict_volatile_ver === 'number' ? { strict_volatile_ver: b.strict_volatile_ver } : {}),
            localCleared: wipe.localCleared,
            ...(wipe.localError ? { localError: wipe.localError } : {}),
          };
        }
        if (err?.code === 'forbidden_origin' || err?.code === 'invalid_argument' || err?.code === 'unexpected_redirect') {
          throw err;
        }
        if (typeof err?.status === 'number' && [401, 403, 404, 409, 422].includes(err.status)) {
          throw makeVaultError(
            'share_auth_rejected',
            err.message || `Server rejected unlock-share creation (HTTP ${err.status}).`,
            { status: err.status, body: err.body },
          );
        }
        throw makeVaultError(
          'share_network_error',
          err?.message || 'Transient error creating server unlock share.',
          { status: err?.status, cause: err },
        );
      }

      if (opCustodyEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(callerStrict)) {
        // Codex H6: A newly minted server unlock share resolved AFTER strictVolatile or epoch invalidation!
        // Issue a compensating DELETE and NEVER swallow deletion or IDB wipe failures.
        const delRes = await compensatingDeleteUnlockShare({ origin, headers });
        const wipe = await wipeIdbResult();
        return {
          persisted: false,
          reason: (strictVolatile || Boolean(callerStrict)) ? 'strict_volatile' : 'stale_epoch',
          compensatingDelete: true,
          serverCleared: delRes.serverCleared,
          ...(delRes.serverError ? { serverError: delRes.serverError } : {}),
          localCleared: wipe.localCleared,
          ...(wipe.localError ? { localError: wipe.localError } : {}),
        };
      }

      const { sessionId, unlockShare } = assertUnlockShareMatchesMeta(shareResp, meta);
      const api = getCryptoApi();
      try {
        const localShareKey = await createNonExtractableLocalShare(api);
        const wrapKey = await deriveReloadWrappingKey(localShareKey, unlockShare, meta.userId, sessionId, api);
        if (opCustodyEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(callerStrict)) {
          const delRes = await compensatingDeleteUnlockShare({ origin, headers });
          const wipe = await wipeIdbResult();
          return {
            persisted: false,
            reason: (strictVolatile || Boolean(callerStrict)) ? 'strict_volatile' : 'stale_epoch',
            serverIdentityVerified: true,
            compensatingDelete: true,
            serverCleared: delRes.serverCleared,
            ...(delRes.serverError ? { serverError: delRes.serverError } : {}),
            localCleared: wipe.localCleared,
            ...(wipe.localError ? { localError: wipe.localError } : {}),
          };
        }
        const iv = new Uint8Array(12);
        api.getRandomValues(iv);
        const aad = reloadWrapAad(meta.userId, sessionId, meta.keyVersion);
        const ctBuf = await api.subtle.encrypt(
          { name: 'AES-GCM', iv, additionalData: aad },
          wrapKey,
          bundleSnapshot,
        );
        const record = {
          v: 3,
          user_id: meta.userId,
          session_id: sessionId,
          key_version: meta.keyVersion,
          ml_kem_1024_pk_b64: meta.mlKem1024PkB64,
          ml_dsa_87_pk_b64: meta.mlDsa87PkB64,
          iv_b64: encodeBase64Url(iv),
          ct_b64: encodeBase64Url(new Uint8Array(ctBuf)),
          stored_at: getNow(),
        };

        // H5/H6: Serialize IDB write against strict-volatile & lock wipes and re-check epoch INSIDE queue.
        const idbRes = await serializeIdb(async () => {
          if (opCustodyEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(callerStrict)) {
            let localCleared = true;
            let localError = null;
            try {
              await idbClearAll(idb);
            } catch (err) {
              localCleared = false;
              localError = String(err?.message ?? err);
            }
            return {
              persisted: false,
              reason: (strictVolatile || Boolean(callerStrict)) ? 'strict_volatile' : 'stale_epoch',
              needsCompensatingDelete: true,
              localCleared,
              ...(localError ? { localError } : {}),
            };
          }
          try {
            await idbPutEntries([
              ['local_share', localShareKey],
              ['wrapped_bundle', record],
            ], idb);
          } catch (err) {
            throw makeVaultError('persist_local_error', err?.message || 'IDB vault write failed', {
              cause: err,
              serverIdentityVerified: true,
            });
          }
          return { persisted: true, session_id: sessionId, serverIdentityVerified: true };
        });
        if (idbRes.needsCompensatingDelete) {
          const delRes = await compensatingDeleteUnlockShare({ origin, headers });
          return {
            persisted: false,
            reason: idbRes.reason,
            serverIdentityVerified: true,
            compensatingDelete: true,
            serverCleared: delRes.serverCleared,
            ...(delRes.serverError ? { serverError: delRes.serverError } : {}),
            localCleared: idbRes.localCleared,
            ...(idbRes.localError ? { localError: idbRes.localError } : {}),
          };
        }
        return idbRes;
      } catch (err) {
        if (strictVolatile || Boolean(callerStrict) || opCustodyEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch) {
          await compensatingDeleteUnlockShare({ origin, headers }).catch(() => {});
        }
        throw err;
      } finally {
        releaseTransientBuffer(unlockShare);
      }
    })();

    const tracked = runOp.then(
      res => ({
        serverCleared: res?.serverCleared !== false,
        serverError: res?.serverError ?? null,
        localCleared: res?.localCleared !== false,
        localError: res?.localError ?? null,
      }),
      () => ({
        serverCleared: !lastCompensatingDeleteError,
        serverError: lastCompensatingDeleteError,
        localCleared: true,
        localError: null,
      }),
    );
    inFlightSharePersists.add(tracked);
    tracked.finally(() => inFlightSharePersists.delete(tracked));

    return await runOp;
  }

  function verifyServerEchoAgainstBundle(mod, bundleBytes, expected, serverEcho) {
    if (!serverEcho || typeof serverEcho !== 'object') {
      throw new Error('Server response omitted authoritative vault echo metadata.');
    }
    if (serverEcho.user_id !== expected.userId) {
      throw new Error(`Server echoed user_id '${serverEcho.user_id}' != expected '${expected.userId}'.`);
    }
    if (Number(serverEcho.key_version) !== Number(expected.keyVersion)) {
      throw new Error(`Server echoed key_version ${serverEcho.key_version} != expected ${expected.keyVersion}.`);
    }
    if (serverEcho.ml_kem_1024_pk_b64 !== expected.mlKem1024PkB64) {
      throw new Error('Server echoed ml_kem_1024_pk_b64 does not match locally generated key.');
    }
    if (serverEcho.ml_dsa_87_pk_b64 !== expected.mlDsa87PkB64) {
      throw new Error('Server echoed ml_dsa_87_pk_b64 does not match locally generated key.');
    }
    if (!wrappedSlotsEqual(serverEcho.pw_wrapped_keys, expected.expectedPwWrapped)) {
      throw new Error('Server echoed pw_wrapped_keys does not match locally wrapped slot.');
    }
    const pkOk = mod.wasm_verify_bundle_bytes_against_public_keys(
      bundleBytes,
      serverEcho.ml_kem_1024_pk_b64,
      serverEcho.ml_dsa_87_pk_b64,
    );
    if (!pkOk) {
      throw new Error('Staged UserSecretBundle bytes failed constant-time public key verification against server echo.');
    }
  }

  function installOwnedBundle(ownedBytes, meta, expectedEpoch) {
    if (!(ownedBytes instanceof Uint8Array) || ownedBytes.byteLength !== VAULT_BUNDLE_BYTES) {
      releaseTransientBuffer(ownedBytes);
      throw new Error('Invalid UserSecretBundle byte length.');
    }
    if (expectedEpoch !== custodyEpoch) {
      releaseTransientBuffer(ownedBytes);
      return null;
    }
    // Additional High 2: Advance `custodyEpoch` on EVERY install/replace so concurrent installs
    // can NEVER acknowledge another operation's bundle or overwrite a newer reload record!
    custodyEpoch += 1;
    const installedEpoch = custodyEpoch;
    detachTransientBuffer(ownedBytes);
    const identityChanged = Boolean(
      custody
      && (
        custody.userId !== meta.userId
        || Number(custody.keyVersion) !== Number(meta.keyVersion)
        || custody.mlKem1024PkB64 !== meta.mlKem1024PkB64
        || custody.mlDsa87PkB64 !== meta.mlDsa87PkB64
      ),
    );
    zeroizeEntry(custody);
    custody = {
      userId: meta.userId,
      keyVersion: Number(meta.keyVersion),
      mlKem1024PkB64: meta.mlKem1024PkB64,
      mlDsa87PkB64: meta.mlDsa87PkB64,
      recipientKidHex: typeof meta.recipientKidHex === 'string' && HEX96.test(meta.recipientKidHex)
        ? meta.recipientKidHex
        : null,
      granterKidHex: typeof meta.granterKidHex === 'string' && HEX96.test(meta.granterKidHex)
        ? meta.granterKidHex
        : null,
      pwWrappedKeysJson: typeof meta.pwWrappedKeysJson === 'string' && meta.pwWrappedKeysJson
        ? meta.pwWrappedKeysJson
        : null,
      kdfParamsJson: typeof meta.kdfParamsJson === 'string' && meta.kdfParamsJson
        ? meta.kdfParamsJson
        : null,
      bundleBytes: ownedBytes,
      unlockedAt: getNow(),
      epoch: installedEpoch,
    };
    if (identityChanged) {
      notifyVaultLocked('identity_replaced');
    }
    notifyVaultUnlocked(meta, installedEpoch);
    return installedEpoch;
  }

  function extractSessionSyncMeta(args) {
    const userId = typeof args.userId === 'string' && args.userId
      ? args.userId
      : (typeof args.user_id === 'string' && args.user_id ? args.user_id : null);
    const uid = typeof args.uid === 'number' && Number.isInteger(args.uid) && args.uid >= 0
      ? args.uid
      : null;
    const cloudUser = typeof (args.cloud_user ?? args.cloudUser) === 'string'
      ? String(args.cloud_user ?? args.cloudUser).trim()
      : '';
    const sessionPreserved = typeof args.sessionPreserved === 'boolean' ? args.sessionPreserved : undefined;
    const meta = {};
    if (userId) {
      meta.userId = userId;
      meta.user_id = userId;
    }
    if (uid !== null) meta.uid = uid;
    if (cloudUser) {
      meta.cloud_user = cloudUser;
      meta.cloudUser = cloudUser;
    }
    if (sessionPreserved !== undefined) meta.sessionPreserved = sessionPreserved;
    return Object.keys(meta).length > 0 ? meta : null;
  }

  function pruneExpiredPortalVaultGrants(now = getNow()) {
    for (const [tok, grant] of portalVaultGrants.entries()) {
      if (grant.expiresAt <= now || grant.lockEpoch !== lockEpoch) {
        portalVaultGrants.delete(tok);
      }
    }
  }

  function clearPortalVaultGrants() {
    portalVaultGrants.clear();
  }

  function revokePortalVaultGrant(token) {
    if (typeof token === 'string' && token) {
      portalVaultGrants.delete(token);
    }
  }

  /**
   * B1: Issue a single-use Worker-internal authorization grant strictly bound to canonical
   * `portal.action` fields (including Worker-generated `publisherKeyId` & normalized `slug`).
   * The returned opaque token stays strictly inside Worker memory (`client.js` <-> `vault-host.js`).
   */
  function issuePortalVaultGrant(action, {
    pid,
    expectedUid = null,
    cloudSessionGen = 0,
    ttlMs = PORTAL_VAULT_GRANT_TTL_MS,
  } = {}) {
    if (!action || typeof action !== 'object' || Array.isArray(action)) return null;
    const actionName = action.action;
    if (
      actionName !== 'generate_publisher_key'
      && actionName !== 'rewrap_publisher_key'
      && actionName !== 'publish_catalog_ddi'
      && actionName !== 'approve_dek_request'
      && actionName !== 'rotate_volume_dek'
    ) {
      return null;
    }
    if (!Number.isInteger(pid) || pid < 0) {
      throw makeVaultError('unauthorized_portal', 'Portal vault grant requires a valid initiating PID.', { errno: 'EACCES' });
    }
    const boundUid = Number.isInteger(expectedUid) && expectedUid >= 0 ? expectedUid : null;
    const api = getCryptoApi();
    let canonical;
    if (actionName === 'generate_publisher_key') {
      const custodyMode = typeof action.custody_mode === 'string' ? action.custody_mode.trim() : '';
      if (custodyMode !== 'wrapped' && custodyMode !== 'offline_ci') {
        throw makeVaultError('invalid_argument', 'Portal generate_publisher_key requires custody_mode "wrapped" or "offline_ci".', { errno: 'EINVAL' });
      }
      const orgSlug = validateSafePathSegment(String(action.org_slug ?? '').trim(), 'orgSlug', 64);
      const slug = validatePublisherSlug(normalizePortalPublisherSlug(action.label, api), 'slug');
      const publisherKeyId = validatePublisherId(makePortalPublisherKeyId(api), 'publisherKeyId');
      canonical = {
        action: actionName,
        orgSlug,
        custodyMode,
        slug,
        publisherKeyId,
        rotate: false,
      };
    } else if (actionName === 'rewrap_publisher_key') {
      const orgSlug = validateSafePathSegment(String(action.org_slug ?? '').trim(), 'orgSlug', 64);
      const publisherKeyId = validatePublisherId(String(action.publisher_key_id ?? '').trim(), 'publisherKeyId');
      canonical = {
        action: actionName,
        orgSlug,
        publisherKeyId,
      };
    } else if (actionName === 'publish_catalog_ddi') {
      const normalized = validateCatalogPublishArgs({
        orgSlug: typeof action.org_slug === 'string' ? action.org_slug.trim() : action.org_slug,
        publisherKeyId: typeof action.publisher_key_id === 'string' ? action.publisher_key_id.trim() : action.publisher_key_id,
        scope: typeof action.scope === 'string' ? action.scope.trim() : action.scope,
        kind: typeof action.kind === 'string' ? action.kind.trim() : action.kind,
        slug: typeof action.slug === 'string' ? action.slug.trim() : action.slug,
        version: typeof action.version === 'string' ? action.version.trim() : action.version,
        rootDigestSha384: typeof action.root_digest_sha384 === 'string' ? action.root_digest_sha384.trim().toLowerCase() : action.root_digest_sha384,
        tenant: typeof action.tenant === 'string' && action.tenant.trim() ? action.tenant.trim() : null,
        volumeId: typeof action.volume_id === 'string' && action.volume_id.trim() ? action.volume_id.trim() : null,
        ociRef: typeof action.oci_ref === 'string' && action.oci_ref.trim() ? action.oci_ref.trim() : null,
        delegationId: typeof action.delegation_id === 'string' && action.delegation_id.trim() ? action.delegation_id.trim() : null,
        description: typeof action.description === 'string' && action.description.trim() ? action.description.trim() : null,
        architecture: typeof action.architecture === 'string' && action.architecture.trim() ? action.architecture.trim() : null,
        sizeBytes: action.size_bytes ?? null,
      });
      canonical = {
        action: actionName,
        ...normalized,
      };
    } else if (actionName === 'approve_dek_request') {
      const volumeId = validateSafePathSegment(String(action.volume_id ?? '').trim(), 'volumeId', 128);
      const requestId = validateSafePathSegment(String(action.request_id ?? '').trim(), 'requestId', 128);
      const tenant = normalizeOptionalTenantArg(
        typeof action.tenant === 'string' && action.tenant.trim() ? action.tenant.trim() : null,
      );
      const rawKid = typeof action.requester_kem_kid_hex === 'string' ? action.requester_kem_kid_hex.trim().toLowerCase() : '';
      const expectedRequesterKemKidHex = rawKid ? rawKid : null;
      if (expectedRequesterKemKidHex !== null && !HEX96.test(expectedRequesterKemKidHex)) {
        throw makeVaultError('invalid_argument', 'Portal approve_dek_request has invalid requester_kem_kid_hex.', { errno: 'EINVAL' });
      }
      canonical = {
        action: actionName,
        volumeId,
        requestId,
        tenant,
        expectedRequesterKemKidHex,
      };
    } else {
      const volumeId = validateSafePathSegment(String(action.volume_id ?? '').trim(), 'volumeId', 128);
      const tenant = normalizeOptionalTenantArg(
        typeof action.tenant === 'string' && action.tenant.trim() ? action.tenant.trim() : null,
      );
      canonical = {
        action: actionName,
        volumeId,
        tenant,
      };
    }
    const now = getNow();
    pruneExpiredPortalVaultGrants(now);
    const token = `pvg-${bytesToHex(api.getRandomValues(new Uint8Array(24)))}`;
    const boundedTtl = Number.isFinite(ttlMs) && ttlMs > 0 ? Math.min(ttlMs, PORTAL_VAULT_GRANT_TTL_MS) : PORTAL_VAULT_GRANT_TTL_MS;
    portalVaultGrants.set(token, {
      ...canonical,
      pid,
      expectedUid: boundUid,
      cloudSessionGen: Number.isInteger(cloudSessionGen) ? cloudSessionGen : 0,
      lockEpoch,
      expiresAt: now + boundedTtl,
    });
    return token;
  }

  function consumeAndBindPortalVaultGrant(rpcType, pageArgs, internalCtx) {
    const token = typeof internalCtx?.portalGrantToken === 'string' ? internalCtx.portalGrantToken : '';
    const grant = token ? portalVaultGrants.get(token) : null;
    // Strictly single-use: consume immediately on lookup before ANY validation or await!
    if (token) portalVaultGrants.delete(token);
    if (!grant) {
      throw makeVaultError('unauthorized_portal', 'Account portal vault authorization is missing, expired, or already consumed.', { errno: 'EACCES' });
    }
    if (getNow() > grant.expiresAt) {
      throw makeVaultError('unauthorized_portal', 'Account portal vault authorization expired.', { errno: 'EACCES' });
    }
    if (grant.lockEpoch !== lockEpoch) {
      throw makeVaultError('vault_locked', 'Vault locked after account portal authorization was issued.', { errno: 'EACCES' });
    }
    if (!Number.isInteger(internalCtx?.pid) || internalCtx.pid !== grant.pid) {
      throw makeVaultError('unauthorized_portal', 'Account portal vault authorization PID mismatch.', { errno: 'EACCES' });
    }
    if (
      internalCtx?.cloudSessionGen !== undefined
      && internalCtx.cloudSessionGen !== grant.cloudSessionGen
    ) {
      throw makeVaultError('cloud_session_changed', 'Cloud session changed after portal authorization was issued.', { errno: 'ESTALE', status: 409 });
    }
    if (
      internalCtx?.expectedUid !== undefined
      && internalCtx.expectedUid !== grant.expectedUid
    ) {
      throw makeVaultError('cloud_session_changed', 'Cloud account UID changed after portal authorization was issued.', { errno: 'ESTALE', status: 409 });
    }
    if (grant.expectedUid !== null && getKernelCloudIdentity) {
      let live = null;
      try { live = getKernelCloudIdentity(); } catch { live = null; }
      if (!live || live.signed_in !== true || live.cloud_uid !== grant.expectedUid) {
        throw makeVaultError('cloud_session_changed', 'Cloud account session changed before portal vault dispatch.', { errno: 'ESTALE', status: 409 });
      }
    }
    const raw = pageArgs && typeof pageArgs === 'object' && !Array.isArray(pageArgs) ? pageArgs : null;
    if (!raw) {
      throw makeVaultError('unauthorized_portal', 'Portal vault RPC arguments must be a plain object.', { errno: 'EACCES' });
    }
    const assertOptionalEq = (key, expected, normalize = v => v) => {
      if (raw[key] === undefined) return;
      if (normalize(raw[key]) !== expected) {
        throw makeVaultError('unauthorized_portal', `Portal vault authorization mismatch for '${key}'.`, { errno: 'EACCES' });
      }
    };
    const assertKeysSubset = allowed => {
      for (const k of Object.keys(raw)) {
        if (!allowed.has(k)) {
          throw makeVaultError('unauthorized_portal', `Unexpected portal vault argument '${k}'.`, { errno: 'EACCES' });
        }
      }
    };
    let boundArgs;
    if (grant.action === 'generate_publisher_key') {
      if (rpcType !== 'vault_generate_publisher_key') {
        throw makeVaultError('unauthorized_portal', 'Portal vault action does not authorize this RPC.', { errno: 'EACCES' });
      }
      assertKeysSubset(new Set(['orgSlug', 'slug', 'publisherKeyId', 'custodyMode', 'rotate']));
      assertOptionalEq('orgSlug', grant.orgSlug);
      assertOptionalEq('custodyMode', grant.custodyMode);
      assertOptionalEq('rotate', false);
      assertOptionalEq('slug', grant.slug);
      assertOptionalEq('publisherKeyId', grant.publisherKeyId);
      boundArgs = {
        orgSlug: grant.orgSlug,
        slug: grant.slug,
        publisherKeyId: grant.publisherKeyId,
        custodyMode: grant.custodyMode,
        rotate: false,
      };
    } else if (grant.action === 'rewrap_publisher_key') {
      if (rpcType === 'vault_rewrap_publisher_key') {
        assertKeysSubset(new Set(['orgSlug', 'publisherKeyId']));
        assertOptionalEq('orgSlug', grant.orgSlug);
        assertOptionalEq('publisherKeyId', grant.publisherKeyId);
        boundArgs = {
          orgSlug: grant.orgSlug,
          publisherKeyId: grant.publisherKeyId,
        };
      } else if (rpcType === 'vault_generate_publisher_key') {
        assertKeysSubset(new Set(['orgSlug', 'publisherKeyId', 'custodyMode', 'rotate']));
        if (raw.custodyMode !== 'offline_ci' || raw.rotate !== true) {
          throw makeVaultError('unauthorized_portal', 'rewrap_publisher_key only permits offline_ci rotation on vault_generate_publisher_key.', { errno: 'EACCES' });
        }
        assertOptionalEq('orgSlug', grant.orgSlug);
        assertOptionalEq('publisherKeyId', grant.publisherKeyId);
        boundArgs = {
          orgSlug: grant.orgSlug,
          publisherKeyId: grant.publisherKeyId,
          custodyMode: 'offline_ci',
          rotate: true,
        };
      } else {
        throw makeVaultError('unauthorized_portal', 'Portal vault action does not authorize this RPC.', { errno: 'EACCES' });
      }
    } else if (grant.action === 'publish_catalog_ddi') {
      if (rpcType !== 'vault_sign_publisher_dual') {
        throw makeVaultError('unauthorized_portal', 'Portal vault action does not authorize this RPC.', { errno: 'EACCES' });
      }
      assertKeysSubset(CATALOG_PUBLISH_RPC_KEYS);
      const normOptStr = v => (v === null || v === '' ? null : v);
      assertOptionalEq('orgSlug', grant.orgSlug);
      assertOptionalEq('publisherKeyId', grant.publisherKeyId);
      assertOptionalEq('scope', grant.scope);
      assertOptionalEq('kind', grant.kind);
      assertOptionalEq('slug', grant.slug);
      assertOptionalEq('version', grant.version);
      assertOptionalEq('rootDigestSha384', grant.rootDigestSha384, v => (typeof v === 'string' ? v.toLowerCase() : v));
      assertOptionalEq('tenant', grant.tenant, normOptStr);
      assertOptionalEq('volumeId', grant.volumeId, normOptStr);
      assertOptionalEq('ociRef', grant.ociRef, normOptStr);
      assertOptionalEq('delegationId', grant.delegationId, normOptStr);
      assertOptionalEq('description', grant.description, normOptStr);
      assertOptionalEq('architecture', grant.architecture, normOptStr);
      assertOptionalEq('sizeBytes', grant.sizeBytes, v => (v === null ? null : v));
      boundArgs = {
        orgSlug: grant.orgSlug,
        publisherKeyId: grant.publisherKeyId,
        scope: grant.scope,
        kind: grant.kind,
        slug: grant.slug,
        version: grant.version,
        rootDigestSha384: grant.rootDigestSha384,
        ...(grant.tenant !== null ? { tenant: grant.tenant } : {}),
        ...(grant.volumeId !== null ? { volumeId: grant.volumeId } : {}),
        ...(grant.ociRef !== null ? { ociRef: grant.ociRef } : {}),
        ...(grant.delegationId !== null ? { delegationId: grant.delegationId } : {}),
        ...(grant.description !== null ? { description: grant.description } : {}),
        ...(grant.architecture !== null ? { architecture: grant.architecture } : {}),
        ...(grant.sizeBytes !== null ? { sizeBytes: grant.sizeBytes } : {}),
      };
    } else if (grant.action === 'approve_dek_request') {
      if (rpcType !== 'vault_approve_dek_request') {
        throw makeVaultError('unauthorized_portal', 'Portal vault action does not authorize this RPC.', { errno: 'EACCES' });
      }
      assertKeysSubset(new Set(['tenant', 'volumeId', 'requestId', 'expectedRequesterKemKidHex']));
      assertOptionalEq('volumeId', grant.volumeId);
      assertOptionalEq('requestId', grant.requestId);
      assertOptionalEq('tenant', grant.tenant, v => (v === null || v === '' ? null : v));
      assertOptionalEq(
        'expectedRequesterKemKidHex',
        grant.expectedRequesterKemKidHex,
        v => (v === null || v === '' ? null : (typeof v === 'string' ? v.toLowerCase() : v)),
      );
      boundArgs = {
        volumeId: grant.volumeId,
        requestId: grant.requestId,
        ...(grant.tenant !== null ? { tenant: grant.tenant } : {}),
        ...(grant.expectedRequesterKemKidHex !== null
          ? { expectedRequesterKemKidHex: grant.expectedRequesterKemKidHex }
          : {}),
      };
    } else if (grant.action === 'rotate_volume_dek') {
      if (rpcType !== 'vault_rotate_volume_dek') {
        throw makeVaultError('unauthorized_portal', 'Portal vault action does not authorize this RPC.', { errno: 'EACCES' });
      }
      assertKeysSubset(new Set(['tenant', 'volumeId']));
      assertOptionalEq('volumeId', grant.volumeId);
      assertOptionalEq('tenant', grant.tenant, v => (v === null || v === '' ? null : v));
      boundArgs = {
        volumeId: grant.volumeId,
        ...(grant.tenant !== null ? { tenant: grant.tenant } : {}),
      };
    } else {
      throw makeVaultError('unauthorized_portal', 'Unsupported portal vault authorization grant.', { errno: 'EACCES' });
    }
    return {
      boundArgs,
      boundCtx: {
        pid: grant.pid,
        ...(grant.expectedUid !== null ? { expectedUid: grant.expectedUid } : {}),
      },
    };
  }

  async function handleRpc(type, args = {}, internalCtx = null) {
    if (PORTAL_BOUND_VAULT_RPCS.has(type) && (requirePortalGrant || (internalCtx && 'portalGrantToken' in internalCtx))) {
      const bound = consumeAndBindPortalVaultGrant(type, args, internalCtx);
      args = bound.boundArgs;
      internalCtx = bound.boundCtx;
    }
    if (type === 'vault_status') {
      return publicStatus();
    }

    if (type === 'vault_lock') {
      const isSessionReplace = args.reason === 'session_replaced';
      const reason = args.reason === 'logout'
        ? 'vault-logout'
        : isSessionReplace
          ? 'vault-session-replaced'
          : 'vault-locked';
      const broadcastMeta = extractSessionSyncMeta(args);
      const preserveStageId = isSessionReplace && typeof args.preserveStageId === 'string' && args.preserveStageId
        ? args.preserveStageId
        : null;
      const { stagePreserved } = zeroizeCustody({
        bumpEpoch: true,
        // Codex H5: Local `session_replaced` wipe MUST NOT bump `lockEpoch`, so a real sibling/local
        // lock during an in-flight login remains detectable via `lockEpoch !== startLockEpoch`!
        bumpLockEpoch: !isSessionReplace,
        broadcastType: args.broadcast === false ? null : reason,
        broadcastMeta,
        preserveStageId,
      });
      let idbWiped = false;
      let idbError = null;
      if (args.wipeIdb !== false) {
        try {
          await wipeIdbSerialized();
          idbWiped = true;
        } catch (err) {
          idbError = String(err?.message ?? err);
        }
      }
      return {
        ...publicStatus(),
        locked: true,
        workerAck: true,
        workerErased: true,
        idbWiped,
        ...(preserveStageId ? { stagePreserved } : {}),
        ...(idbError ? { idbError } : {}),
      };
    }

    if (type === 'vault_notify_session_event') {
      const eventType = args.type;
      if (
        eventType !== 'vault-session-rotated'
        && eventType !== 'vault-session-replaced'
        && eventType !== 'vault-logout'
        && eventType !== 'vault-locked'
      ) {
        throw Object.assign(new Error(`Unsupported vault sync event type: ${String(eventType)}`), { errno: 'EINVAL' });
      }
      const meta = extractSessionSyncMeta(args);
      postSync({
        ...(meta ?? {}),
        type: eventType,
      });
      return { broadcasted: true, workerAck: true, type: eventType };
    }

    if (type === 'vault_set_strict_volatile') {
      const next = Boolean(args.enabled);
      strictVolatile = next;
      if (next) {
        // Bump persistEpoch so any in-flight persist or reload restore started before strict-mode toggle aborts!
        persistEpoch += 1;
      }
      if (args.broadcast !== false) {
        postSync({ type: 'vault-strict-volatile', enabled: next });
      }
      let compServerCleared = true;
      const compServerErrors = [];
      let idbWiped = false;
      let idbError = null;
      if (next) {
        // Codex H6: Await ALL in-flight `persistReloadWrap` operations (including any pending
        // `POST /unlock-share` AND its compensating `DELETE`) before reporting strict-mode ready!
        while (inFlightSharePersists.size > 0) {
          const batch = [...inFlightSharePersists];
          const results = await Promise.all(batch);
          for (const r of results) {
            if (r && r.serverCleared === false) {
              compServerCleared = false;
              if (r.serverError && !compServerErrors.includes(r.serverError)) {
                compServerErrors.push(r.serverError);
              }
            }
          }
        }
        if (lastCompensatingDeleteError) {
          compServerCleared = false;
          if (!compServerErrors.includes(lastCompensatingDeleteError)) {
            compServerErrors.push(lastCompensatingDeleteError);
          }
        }
        try {
          await wipeIdbSerialized();
          idbWiped = true;
        } catch (err) {
          idbError = String(err?.message ?? err);
        }
      }
      const serverErrMsg = compServerErrors.length > 0 ? compServerErrors.join('; ') : null;
      return {
        strictVolatile,
        workerAck: true,
        epoch: custodyEpoch,
        lockEpoch,
        persistEpoch,
        idbWiped,
        localCleared: next ? idbWiped : true,
        ...(idbError ? { idbError, localError: idbError } : {}),
        ...(next && !compServerCleared
          ? { serverCleared: false, serverError: serverErrMsg || 'Compensating unlock-share DELETE failed.' }
          : {}),
      };
    }

    if (type === 'vault_prepare_enrollment') {
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const password = typeof args.password === 'string' ? args.password : '';
      if (!userId || !password) {
        throw Object.assign(new Error('vault_prepare_enrollment requires userId and password.'), { errno: 'EINVAL' });
      }
      const opEpoch = custodyEpoch;
      const opLockEpoch = lockEpoch;
      const mod = await loadPqcAuth();
      const generated = mod.wasm_generate_user_enrollment_with_bundle_bytes(userId, password);
      const bundleBytes = generated?.bundle_bytes instanceof Uint8Array
        ? trackTransientBuffer(new Uint8Array(generated.bundle_bytes))
        : null;
      if (generated?.bundle_bytes instanceof Uint8Array) generated.bundle_bytes.fill(0);
      if (!bundleBytes || bundleBytes.byteLength !== VAULT_BUNDLE_BYTES) {
        releaseTransientBuffer(bundleBytes);
        throw new Error('WASM enrollment did not produce a 96-byte UserSecretBundle.');
      }
      if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
        releaseTransientBuffer(bundleBytes);
        throw Object.assign(new Error('Vault custody epoch changed during enrollment.'), { errno: 'ESTALE' });
      }
      const pub = JSON.parse(generated.public_json);
      detachTransientBuffer(bundleBytes);
      const stageId = stageBundle({
        userId: pub.user_id,
        keyVersion: Number(pub.key_version),
        mlKem1024PkB64: pub.ml_kem_1024_pk_b64,
        mlDsa87PkB64: pub.ml_dsa_87_pk_b64,
        expectedPwWrapped: pub.pw_wrapped_keys,
        kdfParamsJson: pub.kdf_params ? JSON.stringify(pub.kdf_params) : null,
        bundleBytes,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
      });
      return {
        stageId,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
        workerAck: true,
        enrollment: pub,
      };
    }

    if (type === 'vault_prepare_rotation') {
      if (args.pwWrappedKeys !== undefined || args.pwWrappedJson !== undefined) {
        throw makeVaultError(
          'invalid_argument',
          'vault_prepare_rotation refuses caller-supplied pwWrappedKeys; the authoritative wrapped key slot is sourced strictly inside the vault Worker.',
          { errno: 'EINVAL' },
        );
      }
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const password = typeof args.password === 'string' ? args.password : '';
      const currentPassword = typeof args.currentPassword === 'string' ? args.currentPassword : '';
      const recoveryKey = typeof args.recoveryKey === 'string' ? args.recoveryKey : '';
      const kdfParamsJson = typeof args.kdfParamsJson === 'string' ? args.kdfParamsJson : '';
      const currentKdfParamsJson = typeof args.currentKdfParamsJson === 'string' ? args.currentKdfParamsJson : '';
      const recoverySaltB64 = typeof args.recoverySaltB64 === 'string' ? args.recoverySaltB64.trim() : '';
      const newKeyVersion = Number(args.newKeyVersion);
      if (!userId || !password || !recoveryKey || !kdfParamsJson || !recoverySaltB64 || !Number.isInteger(newKeyVersion) || newKeyVersion < 2) {
        throw Object.assign(new Error('vault_prepare_rotation requires valid userId, password, recoveryKey, kdfParamsJson, persisted recoverySaltB64, and newKeyVersion >= 2.'), { errno: 'EINVAL' });
      }
      const opEpoch = custodyEpoch;
      const opLockEpoch = lockEpoch;
      const mod = await loadPqcAuth();
      if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
        throw Object.assign(new Error('Vault custody epoch changed during rotation.'), { errno: 'ESTALE' });
      }

      // Wave E Round-4 Blocker: When the vault is currently unlocked, cryptographically verify
      // `currentPassword` against the Worker's own authoritative `pw_wrapped_keys` slot and
      // confirm constant-time equality with the active unlocked 96-byte `UserSecretBundle` BEFORE
      // staging a replacement identity or marking `currentAuthVerified = true`. This prevents an
      // XSS caller on an already-unlocked vault from staging an attacker-chosen replacement key
      // and calling `vault_prepare_volume_handoffs` to exfiltrate historical volume DEKs.
      let currentAuthVerified = false;
      let authVerifiedMeta = null;
      const activeUnlocked = Boolean(
        custody
        && custody.bundleBytes instanceof Uint8Array
        && custody.bundleBytes.byteLength === VAULT_BUNDLE_BYTES,
      );
      if (activeUnlocked) {
        if (userId !== custody.userId) {
          throw makeVaultError(
            'current_auth_required',
            'vault_prepare_rotation userId does not match the active unlocked vault identity.',
            { errno: 'EACCES' },
          );
        }
        if (newKeyVersion <= custody.keyVersion) {
          throw makeVaultError(
            'invalid_argument',
            `vault_prepare_rotation newKeyVersion (${newKeyVersion}) must exceed active keyVersion (${custody.keyVersion}).`,
            { errno: 'EINVAL' },
          );
        }
        if (!currentPassword) {
          throw makeVaultError(
            'current_auth_required',
            'vault_prepare_rotation requires currentPassword matching the active unlocked vault.',
            { errno: 'EACCES' },
          );
        }
        let pwWrappedKeysJson = typeof custody.pwWrappedKeysJson === 'string' && custody.pwWrappedKeysJson
          ? custody.pwWrappedKeysJson
          : null;
        if (!pwWrappedKeysJson) {
          const authFetch = getAuthoritativeFetch();
          if (typeof authFetch === 'function') {
            let stRes;
            try {
              stRes = await authFetch('/api/cloud-auth/status', {
                method: 'GET',
                credentials: 'same-origin',
                headers: { Accept: 'application/json' },
                cache: 'no-store',
              });
            } catch {
              stRes = null;
            }
            if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
              throw Object.assign(new Error('Vault custody epoch changed during rotation.'), { errno: 'ESTALE' });
            }
            if (stRes && stRes.ok === true && stRes.status === 200) {
              const stBody = await stRes.json().catch(() => null);
              if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
                throw Object.assign(new Error('Vault custody epoch changed during rotation.'), { errno: 'ESTALE' });
              }
              if (
                stBody
                && stBody.signed_in === true
                && stBody.keyless !== true
                && stBody.user_id === custody.userId
                && Number(stBody.key_version) === custody.keyVersion
                && stBody.ml_kem_1024_pk_b64 === custody.mlKem1024PkB64
                && stBody.ml_dsa_87_pk_b64 === custody.mlDsa87PkB64
                && stBody.pw_wrapped_keys
                && typeof stBody.pw_wrapped_keys === 'object'
              ) {
                pwWrappedKeysJson = JSON.stringify(stBody.pw_wrapped_keys);
              }
            }
          }
        }
        if (!pwWrappedKeysJson) {
          throw makeVaultError(
            'current_auth_required',
            'Active unlocked vault lacks authoritative password-wrapped key slot to verify currentPassword.',
            { errno: 'EACCES' },
          );
        }
        const verifyKdfJson = custody.kdfParamsJson || currentKdfParamsJson || kdfParamsJson;
        let rawVerified;
        try {
          rawVerified = mod.wasm_unwrap_and_verify_user_bundle_bytes(
            currentPassword,
            custody.userId,
            verifyKdfJson,
            pwWrappedKeysJson,
            custody.keyVersion,
            custody.mlKem1024PkB64,
            custody.mlDsa87PkB64,
          );
        } catch {
          throw makeVaultError(
            'invalid_current_password',
            'Current password verification failed against active unlocked vault.',
            { errno: 'EACCES' },
          );
        }
        const verifiedBytes = rawVerified instanceof Uint8Array
          ? trackTransientBuffer(new Uint8Array(rawVerified))
          : null;
        if (rawVerified instanceof Uint8Array) rawVerified.fill(0);
        try {
          if (
            opEpoch !== custodyEpoch
            || opLockEpoch !== lockEpoch
            || !custody
            || !(custody.bundleBytes instanceof Uint8Array)
            || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
          ) {
            throw Object.assign(new Error('Vault custody epoch changed during rotation.'), { errno: 'ESTALE' });
          }
          if (
            !verifiedBytes
            || verifiedBytes.byteLength !== VAULT_BUNDLE_BYTES
            || !constantTimeEqual(verifiedBytes, custody.bundleBytes)
          ) {
            throw makeVaultError(
              'invalid_current_password',
              'Current password unwrapped bundle does not match active unlocked vault.',
              { errno: 'EACCES' },
            );
          }
          currentAuthVerified = true;
          authVerifiedMeta = {
            authVerifiedEpoch: opEpoch,
            authVerifiedUserId: custody.userId,
            authVerifiedKeyVersion: custody.keyVersion,
            authVerifiedKemPkB64: custody.mlKem1024PkB64,
            authVerifiedDsaPkB64: custody.mlDsa87PkB64,
          };
        } finally {
          releaseTransientBuffer(verifiedBytes);
        }
      }

      const generated = mod.wasm_generate_rotated_identity_with_bundle_bytes(
        userId,
        password,
        recoveryKey,
        kdfParamsJson,
        recoverySaltB64,
        newKeyVersion,
      );
      const bundleBytes = generated?.bundle_bytes instanceof Uint8Array
        ? trackTransientBuffer(new Uint8Array(generated.bundle_bytes))
        : null;
      if (generated?.bundle_bytes instanceof Uint8Array) generated.bundle_bytes.fill(0);
      if (!bundleBytes || bundleBytes.byteLength !== VAULT_BUNDLE_BYTES) {
        releaseTransientBuffer(bundleBytes);
        throw new Error('WASM identity rotation did not produce a 96-byte UserSecretBundle.');
      }
      if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
        releaseTransientBuffer(bundleBytes);
        throw Object.assign(new Error('Vault custody epoch changed during rotation.'), { errno: 'ESTALE' });
      }
      const pub = JSON.parse(generated.public_json);
      detachTransientBuffer(bundleBytes);
      const stageId = stageBundle({
        kind: 'rotation',
        userId: pub.user_id,
        keyVersion: Number(pub.new_key_version),
        mlKem1024PkB64: pub.ml_kem_1024_pk_b64,
        mlDsa87PkB64: pub.ml_dsa_87_pk_b64,
        expectedPwWrapped: pub.pw_wrapped_keys,
        kdfParamsJson,
        currentAuthVerified,
        ...(authVerifiedMeta ?? {}),
        bundleBytes,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
      });
      return {
        stageId,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
        currentAuthVerified,
        workerAck: true,
        rotated: pub,
      };
    }

    if (type === 'vault_prepare_volume_handoffs') {
      // Wave E B2: Strictly Worker-local volume DEK rotation handoff builder!
      // While the Worker holds BOTH the old unlocked identity bundle (`custody`) AND the staged
      // replacement identity (`stageId`), unwraps each populated encrypted volume's current DEK,
      // mints a fresh CSPRNG 32B `new_dek` for `new_key_epoch = max(key_epoch + 1, min_write_epoch)`,
      // re-seals all historical + ancestor + new DEKs in canonical `COWK` v2 format, wraps `new_dek`
      // to `new_ml_kem_1024_pk` + active non-revoked members (NEVER `old_kem_kid`!) signed by the
      // old `ml_dsa_87_seed`, zeroizes every raw DEK/seed in `finally`, and returns ONLY the public
      // signed `volume_handoffs` payload (zero plaintext DEKs or seeds ever cross to the page!).
      pruneExpiredStaged();
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      ) {
        throw makeVaultError(
          'vault_locked',
          'Vault is locked; unlock current identity before preparing volume rotation handoffs.',
          { errno: 'EACCES' },
        );
      }
      const startEpoch = custodyEpoch;
      const startLockEpoch = lockEpoch;
      const assertActiveRotationState = stageId => {
        if (
          !custody
          || !(custody.bundleBytes instanceof Uint8Array)
          || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
          || custodyEpoch !== startEpoch
          || lockEpoch !== startLockEpoch
        ) {
          throw makeVaultError(
            'vault_locked',
            'Vault locked or custody epoch changed while preparing volume rotation handoffs.',
            { errno: 'EACCES' },
          );
        }
        const curStage = staged.get(stageId);
        if (
          !curStage
          || curStage.kind !== 'rotation'
          || getNow() - curStage.createdAt > stagedTtlMs
          || curStage.epoch !== startEpoch
          || (typeof curStage.lockEpoch === 'number' && curStage.lockEpoch !== startLockEpoch)
          || curStage.userId !== custody.userId
        ) {
          throw makeVaultError(
            'missing_or_expired_stage',
            'Missing, expired, or mismatched staged identity rotation for volume handoffs.',
            { errno: 'ESTALE' },
          );
        }
        if (
          curStage.currentAuthVerified !== true
          || curStage.authVerifiedEpoch !== startEpoch
          || curStage.authVerifiedUserId !== custody.userId
          || curStage.authVerifiedKeyVersion !== custody.keyVersion
          || curStage.authVerifiedKemPkB64 !== custody.mlKem1024PkB64
          || curStage.authVerifiedDsaPkB64 !== custody.mlDsa87PkB64
        ) {
          throw makeVaultError(
            'current_auth_required',
            'Staged identity rotation lacks verified current-password authorization; refusing volume rotation handoffs.',
            { errno: 'EACCES' },
          );
        }
        return curStage;
      };

      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        throw makeVaultError('invalid_argument', 'vault_prepare_volume_handoffs requires an arguments object.', { errno: 'EINVAL' });
      }
      const allowedHandoffArgs = new Set(['stageId', 'expectedEpoch', 'expectedNewKemPkB64']);
      for (const key of Object.keys(args)) {
        if (args[key] !== undefined && !allowedHandoffArgs.has(key)) {
          throw makeVaultError(
            'invalid_argument',
            `vault_prepare_volume_handoffs refuses untrusted caller-supplied parameter '${key}'; volume directory and replacement key are sourced strictly inside the vault Worker.`,
            { errno: 'EINVAL' },
          );
        }
      }

      const stageId = typeof args.stageId === 'string' ? args.stageId.trim() : '';
      if (!stageId) {
        throw makeVaultError('invalid_argument', 'vault_prepare_volume_handoffs requires stageId.', { errno: 'EINVAL' });
      }
      if (args.expectedEpoch !== undefined && (!Number.isInteger(args.expectedEpoch) || args.expectedEpoch !== startEpoch)) {
        throw makeVaultError('stale_epoch', 'Vault custody epoch changed before preparing volume handoffs.', { errno: 'ESTALE' });
      }
      const stagedEntry = assertActiveRotationState(stageId);
      // Derive replacement ML-KEM-1024 public key strictly from the vault's own active staged
      // rotation state (`stageId`). Optional `expectedNewKemPkB64` is verified only, never authority.
      const newKemPkB64 = typeof stagedEntry.mlKem1024PkB64 === 'string' ? stagedEntry.mlKem1024PkB64 : '';
      if (args.expectedNewKemPkB64 !== undefined) {
        const expectedNewKem = typeof args.expectedNewKemPkB64 === 'string'
          ? args.expectedNewKemPkB64.trim()
          : '';
        if (!expectedNewKem || expectedNewKem !== newKemPkB64) {
          throw makeVaultError(
            'invalid_argument',
            'expectedNewKemPkB64 does not match staged replacement identity ML-KEM-1024 public key.',
            { errno: 'EINVAL' },
          );
        }
      }
      let newKemBytes;
      try {
        newKemBytes = decodeBase64Url(newKemPkB64);
      } catch {
        throw makeVaultError('invalid_argument', 'Staged replacement ML-KEM-1024 public key is invalid base64url.', { errno: 'EINVAL' });
      }
      if (newKemBytes.byteLength !== ML_KEM_1024_PK_BYTES) {
        throw makeVaultError('invalid_argument', 'Staged replacement ML-KEM-1024 public key has invalid length.', { errno: 'EINVAL' });
      }
      const oldKemKidHex = typeof custody.recipientKidHex === 'string' && HEX96.test(custody.recipientKidHex)
        ? custody.recipientKidHex
        : null;
      const oldGranterKidHex = typeof custody.granterKidHex === 'string' && HEX96.test(custody.granterKidHex)
        ? custody.granterKidHex
        : null;
      const oldDsaPkB64 = typeof custody.mlDsa87PkB64 === 'string' ? custody.mlDsa87PkB64 : '';
      if (!oldKemKidHex || !oldGranterKidHex || !oldDsaPkB64) {
        throw makeVaultError('vault_locked', 'Active vault custody lacks verified volume key identifiers.', { errno: 'EACCES' });
      }
      const api = getCryptoApi();
      const newKemKidHex = await sha384Hex(newKemBytes, api);
      assertActiveRotationState(stageId);
      if (newKemKidHex === oldKemKidHex) {
        throw makeVaultError(
          'invalid_argument',
          'Replacement ML-KEM-1024 public key must differ from rotated-out ML-KEM-1024 key.',
          { errno: 'EINVAL' },
        );
      }

      // Fetch the authoritative volume & recipient directory DIRECTLY from the Worker via
      // same-origin GET (never trusting page-supplied `volumes`, `members`, `wraps`, or `granters`).
      const authFetch = getAuthoritativeFetch();
      if (typeof authFetch !== 'function') {
        throw makeVaultError(
          'fetch_unavailable',
          'Same-origin fetch is unavailable inside vault Worker for /api/cloud-auth/rotation-volumes.',
          { errno: 'EIO' },
        );
      }
      let dirRes;
      try {
        dirRes = await authFetch('/api/cloud-auth/rotation-volumes', {
          method: 'GET',
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        });
      } catch (err) {
        assertActiveRotationState(stageId);
        throw makeVaultError(
          'rotation_volumes_fetch_failed',
          `Failed to fetch authoritative /api/cloud-auth/rotation-volumes: ${String(err?.message ?? err)}`,
          { errno: 'EIO' },
        );
      }
      assertActiveRotationState(stageId);
      if (!dirRes || dirRes.status !== 200 || dirRes.ok !== true) {
        const status = typeof dirRes?.status === 'number' ? dirRes.status : 0;
        throw makeVaultError(
          'rotation_volumes_fetch_failed',
          `Authoritative /api/cloud-auth/rotation-volumes returned HTTP ${status || 'error'}.`,
          { errno: status === 401 || status === 403 ? 'EACCES' : 'EIO', status },
        );
      }
      let data;
      try {
        data = await dirRes.json();
      } catch {
        throw makeVaultError(
          'rotation_volumes_invalid',
          'Authoritative /api/cloud-auth/rotation-volumes response is not valid JSON.',
          { errno: 'EIO' },
        );
      }
      assertActiveRotationState(stageId);
      if (!data || typeof data !== 'object' || data.ok !== true || !Array.isArray(data.volumes)) {
        throw makeVaultError(
          'rotation_volumes_invalid',
          'Authoritative /api/cloud-auth/rotation-volumes response must be { ok: true, volumes: [...] }.',
          { errno: 'EIO' },
        );
      }
      const volumes = data.volumes;
      if (volumes.length > MAX_ROTATION_VOLUME_INVENTORY) {
        throw makeVaultError(
          'invalid_argument',
          `Too many volumes for identity rotation handoff (max ${MAX_ROTATION_VOLUME_INVENTORY}).`,
          { errno: 'EINVAL' },
        );
      }
      const rawPublisherKeys = data.publisher_keys === undefined || data.publisher_keys === null
        ? []
        : data.publisher_keys;
      if (!Array.isArray(rawPublisherKeys)) {
        throw makeVaultError(
          'rotation_volumes_invalid',
          'Authoritative /api/cloud-auth/rotation-volumes publisher_keys must be an array.',
          { errno: 'EIO' },
        );
      }
      if (rawPublisherKeys.length > MAX_PUBLISHER_WRAP_RECIPIENTS) {
        throw makeVaultError(
          'invalid_argument',
          `Too many publisher keys for identity rotation handoff (max ${MAX_PUBLISHER_WRAP_RECIPIENTS}).`,
          { errno: 'EINVAL' },
        );
      }
      if (volumes.length === 0 && rawPublisherKeys.length === 0) {
        return { workerAck: true, volume_handoffs: [], publisher_key_rewraps: [] };
      }

      const handoffs = [];
      const seenTargets = new Set();

      for (const vol of volumes) {
        assertActiveRotationState(stageId);
        if (!vol || typeof vol !== 'object') {
          throw makeVaultError('invalid_argument', 'Each volume entry must be an object.', { errno: 'EINVAL' });
        }
        if (vol.populated === false) {
          continue;
        }
        const tenant = typeof vol.tenant === 'string' ? vol.tenant.trim() : '';
        const volumeId = typeof vol.volume_id === 'string' ? vol.volume_id.trim() : '';
        if (!tenant || !volumeId) {
          throw makeVaultError('invalid_argument', 'Volume rotation handoff entry requires non-empty tenant and volume_id.', { errno: 'EINVAL' });
        }
        const targetKey = `${tenant}\0${volumeId}`;
        if (seenTargets.has(targetKey)) {
          throw makeVaultError('invalid_argument', `Duplicate volume rotation handoff target '${volumeId}'.`, { errno: 'EINVAL' });
        }
        seenTargets.add(targetKey);

        const meta = vol.meta;
        if (!meta || typeof meta !== 'object') {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' is missing encryption meta.`, { errno: 'EINVAL' });
        }
        if (meta.mode === 'public_unencrypted') {
          continue;
        }
        if (meta.mode !== 'encrypted') {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' has unsupported encryption mode '${String(meta.mode)}'.`, { errno: 'EINVAL' });
        }
        const originLineageHex = typeof meta.origin_lineage_id === 'string' ? meta.origin_lineage_id : '';
        if (!HEX32.test(originLineageHex) || originLineageHex === HEX32_ZERO) {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' has invalid origin_lineage_id.`, { errno: 'EINVAL' });
        }
        const curKeyEpoch = Number(meta.key_epoch);
        const minWriteEpoch = meta.min_write_epoch == null ? curKeyEpoch : Number(meta.min_write_epoch);
        if (
          !Number.isInteger(curKeyEpoch) || curKeyEpoch < 1 || curKeyEpoch > 0xffffffff
          || !Number.isInteger(minWriteEpoch) || minWriteEpoch < 1 || minWriteEpoch > 0xffffffff
        ) {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' has invalid key_epoch / min_write_epoch.`, { errno: 'EINVAL' });
        }
        const ancestorLineages = Array.isArray(meta.ancestor_lineages) ? meta.ancestor_lineages : [];
        const allowedLineages = new Set([originLineageHex]);
        for (const anc of ancestorLineages) {
          if (typeof anc !== 'string' || !HEX32.test(anc) || anc === HEX32_ZERO || anc === originLineageHex) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains invalid ancestor_lineage.`, { errno: 'EINVAL' });
          }
          allowedLineages.add(anc);
        }
        const newKeyEpoch = Math.max(curKeyEpoch + 1, minWriteEpoch);
        if (!Number.isInteger(newKeyEpoch) || newKeyEpoch < 2 || newKeyEpoch > 0xffffffff) {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' new_key_epoch overflow.`, { errno: 'ENOSPC' });
        }

        // Require canonical `wraps[]` from the Worker-fetched `/api/cloud-auth/rotation-volumes` response.
        if (!Array.isArray(vol.wraps)) {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' is missing authoritative wraps array.`, { errno: 'EINVAL' });
        }
        const rawWraps = vol.wraps;
        const myWraps = [];
        for (const w of rawWraps) {
          if (!w || typeof w !== 'object') {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains malformed wrap entry.`, { errno: 'EINVAL' });
          }
          const rKid = w.recipient_kid_hex;
          const gKid = w.granter_kid_hex;
          const wLin = w.origin_lineage_id;
          const wEp = Number(w.key_epoch);
          const wJson = w.wrap_json;
          if (
            typeof rKid !== 'string' || !HEX96.test(rKid)
            || typeof gKid !== 'string' || !HEX96.test(gKid)
            || typeof wLin !== 'string' || !HEX32.test(wLin) || wLin === HEX32_ZERO
            || !Number.isInteger(wEp) || wEp < 1 || wEp > 0xffffffff
            || typeof wJson !== 'string' || !wJson || utf8.encode(wJson).byteLength > MAX_DEK_WRAP_JSON_BYTES
          ) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains invalid StoredDekWrap metadata.`, { errno: 'EINVAL' });
          }
          if (rKid === oldKemKidHex && allowedLineages.has(wLin)) {
            myWraps.push({
              recipient_kid_hex: rKid,
              granter_kid_hex: gKid,
              origin_lineage_id: wLin,
              key_epoch: wEp,
              wrap_json: wJson,
            });
          }
        }
        if (myWraps.length === 0) {
          throw makeVaultError(
            'missing_volume_wrap',
            `Volume '${volumeId}' has no active wrap matching the current unlocked ML-KEM-1024 key.`,
            { errno: 'EACCES' },
          );
        }

        // Build verified `dsa_kid_hex -> ml_dsa_87_pk_b64` lookup map STRICTLY from `vol.granters`
        // returned by the Worker-fetched `/api/cloud-auth/rotation-volumes` server directory.
        if (!Array.isArray(vol.granters)) {
          throw makeVaultError('invalid_argument', `Volume '${volumeId}' is missing authoritative granters directory.`, { errno: 'EINVAL' });
        }
        const granterVkMap = new Map();
        for (const g of vol.granters) {
          if (!g || typeof g !== 'object') {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains malformed granter entry.`, { errno: 'EINVAL' });
          }
          const declaredKid = g.dsa_kid_hex;
          const vkB64 = g.ml_dsa_87_pk_b64;
          if (typeof declaredKid !== 'string' || !HEX96.test(declaredKid) || typeof vkB64 !== 'string' || !vkB64) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains invalid granter entry metadata.`, { errno: 'EINVAL' });
          }
          let vkBytes;
          try {
            vkBytes = decodeBase64Url(vkB64);
          } catch {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains non-canonical granter ML-DSA-87 key.`, { errno: 'EINVAL' });
          }
          if (vkBytes.byteLength !== ML_DSA_87_PK_BYTES) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains invalid-length granter ML-DSA-87 key.`, { errno: 'EINVAL' });
          }
          const actualKid = await sha384Hex(vkBytes, api);
          assertActiveRotationState(stageId);
          if (declaredKid !== actualKid) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' granter dsa_kid_hex does not match ML-DSA-87 public key.`, { errno: 'EACCES' });
          }
          const existingVk = granterVkMap.get(actualKid);
          if (existingVk !== undefined && existingVk !== vkB64) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' has conflicting granter keys for ${actualKid.slice(0, 16)}....`, { errno: 'EACCES' });
          }
          if (existingVk === undefined) {
            granterVkMap.set(actualKid, vkB64);
          }
        }
        assertActiveRotationState(stageId);

        // Sort candidate wraps: exact active `(origin, curKeyEpoch)` first, then own-lineage DESC, then ancestor DESC.
        myWraps.sort((a, b) => {
          const aExact = a.origin_lineage_id === originLineageHex && a.key_epoch === curKeyEpoch ? 1 : 0;
          const bExact = b.origin_lineage_id === originLineageHex && b.key_epoch === curKeyEpoch ? 1 : 0;
          if (aExact !== bExact) return bExact - aExact;
          const aOwn = a.origin_lineage_id === originLineageHex ? 1 : 0;
          const bOwn = b.origin_lineage_id === originLineageHex ? 1 : 0;
          if (aOwn !== bOwn) return bOwn - aOwn;
          return b.key_epoch - a.key_epoch;
        });

        const existingSealed = parseOptionalSealedKeyringBytes(vol);
        // Track EVERY raw DEK buffer allocated for this volume so both `finally` and concurrent
        // `vault_lock` (`zeroizeAllTransientBuffers`) zeroize all secrets unconditionally!
        const localSecrets = [];
        const trackLocalSecret = buf => {
          trackTransientBuffer(buf);
          localSecrets.push(buf);
          return buf;
        };
        const keyringMap = new Map();
        const insertKeyringEntry = (lineageHex, epoch, dekBytes) => {
          const k = `${lineageHex}:${epoch}`;
          const prev = keyringMap.get(k);
          if (prev) {
            if (!constantTimeEqual(prev.dekBytes, dekBytes)) {
              throw makeVaultError(
                'keyring_conflict',
                `Volume '${volumeId}' has conflicting DEKs for (${lineageHex}, epoch ${epoch}).`,
                { errno: 'EIO' },
              );
            }
            return;
          }
          if (keyringMap.size >= COWK_MAX_ENTRIES) {
            throw makeVaultError('keyring_full', `Volume '${volumeId}' keyring exceeds ${COWK_MAX_ENTRIES} entries.`, { errno: 'ENOSPC' });
          }
          const copy = trackLocalSecret(new Uint8Array(VOLUME_DEK_BYTES));
          copy.set(dekBytes);
          keyringMap.set(k, { lineageHex, epoch, dekBytes: copy });
        };

        const unwrapStoredWrap = async w => {
          const expectedGranterVkB64 = granterVkMap.get(w.granter_kid_hex);
          if (!expectedGranterVkB64) {
            throw makeVaultError(
              'unknown_granter',
              `Volume '${volumeId}' wrap granter ${w.granter_kid_hex.slice(0, 16)}... is not in verified granter directory.`,
              { errno: 'EACCES' },
            );
          }
          const dek = await unwrapVolumeDek({
            wrapJson: w.wrap_json,
            expectedGranterVkB64,
            expectedLineageIdHex: w.origin_lineage_id,
            expectedKeyEpoch: w.key_epoch,
          });
          trackLocalSecret(dek);
          assertActiveRotationState(stageId);
          return dek;
        };

        try {
          const primaryWrap = myWraps[0];
          const primaryDek = await unwrapStoredWrap(primaryWrap);

          if (existingSealed && existingSealed.byteLength > 0) {
            let openedEntries = null;
            try {
              openedEntries = await openLineageKeyringV2(
                existingSealed,
                primaryWrap.origin_lineage_id,
                primaryWrap.key_epoch,
                primaryDek,
                api,
              );
            } catch {
              for (let i = 1; i < myWraps.length; i++) {
                const cand = myWraps[i];
                const candDek = await unwrapStoredWrap(cand);
                try {
                  openedEntries = await openLineageKeyringV2(
                    existingSealed,
                    cand.origin_lineage_id,
                    cand.key_epoch,
                    candDek,
                    api,
                  );
                  insertKeyringEntry(cand.origin_lineage_id, cand.key_epoch, candDek);
                  break;
                } catch {
                  // Try next candidate wrap.
                }
              }
            }
            if (!openedEntries) {
              throw makeVaultError(
                'keyring_open_failed',
                `Failed to decrypt existing COWK v2 sealed_keyring for volume '${volumeId}'.`,
                { errno: 'EIO' },
              );
            }
            for (const entry of openedEntries) {
              trackLocalSecret(entry.dekBytes);
            }
            assertActiveRotationState(stageId);
            for (const entry of openedEntries) {
              insertKeyringEntry(entry.lineageHex, entry.epoch, entry.dekBytes);
            }
          }

          insertKeyringEntry(primaryWrap.origin_lineage_id, primaryWrap.key_epoch, primaryDek);

          if (!existingSealed || existingSealed.byteLength === 0) {
            for (let i = 1; i < myWraps.length; i++) {
              const w = myWraps[i];
              if (!keyringMap.has(`${w.origin_lineage_id}:${w.key_epoch}`)) {
                const dek = await unwrapStoredWrap(w);
                insertKeyringEntry(w.origin_lineage_id, w.key_epoch, dek);
              }
            }
          }

          // Generate fresh CSPRNG 32-byte replacement DEK for `(originLineageHex, newKeyEpoch)`.
          const newDek = trackLocalSecret(new Uint8Array(VOLUME_DEK_BYTES));
          api.getRandomValues(newDek);
          assertActiveRotationState(stageId);
          insertKeyringEntry(originLineageHex, newKeyEpoch, newDek);

          // Seal full historical + ancestor + new DEK keyring under `(originLineageHex, newKeyEpoch, newDek)`.
          const sealedBytes = await sealLineageKeyringV2(
            Array.from(keyringMap.values()),
            originLineageHex,
            newKeyEpoch,
            newDek,
            api,
          );
          assertActiveRotationState(stageId);

          // Deduplicated active recipients strictly from the vault's staged `newKemPkB64` plus
          // non-revoked active members in the Worker-fetched server directory (NEVER `oldKemKidHex`!).
          // Phase 2 (#133): when server supplies `other_active_wrap_kids`, cross-check every
          // member so the client ALSO refuses to auto-wrap to unapproved org members!
          if (!Array.isArray(vol.members)) {
            throw makeVaultError('invalid_argument', `Volume '${volumeId}' is missing authoritative members directory.`, { errno: 'EINVAL' });
          }
          let approvedOtherWrapKids = null;
          if (vol.other_active_wrap_kids !== undefined && vol.other_active_wrap_kids !== null) {
            if (!Array.isArray(vol.other_active_wrap_kids)) {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' has malformed other_active_wrap_kids list.`, { errno: 'EINVAL' });
            }
            approvedOtherWrapKids = new Set();
            for (const kid of vol.other_active_wrap_kids) {
              if (typeof kid !== 'string' || !HEX96.test(kid)) {
                throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains invalid kid in other_active_wrap_kids.`, { errno: 'EINVAL' });
              }
              approvedOtherWrapKids.add(kid);
            }
          }
          const recipients = new Map();
          recipients.set(newKemKidHex, newKemPkB64);
          for (const m of vol.members) {
            if (!m || typeof m !== 'object') {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' contains malformed member entry.`, { errno: 'EINVAL' });
            }
            if (m.revoked === true || m.pending_rotation_handoff === true) continue;
            const declaredKemKid = m.kem_kid_hex;
            const ekB64 = typeof m.ml_kem_1024_pk_b64 === 'string' ? m.ml_kem_1024_pk_b64 : '';
            if (typeof declaredKemKid !== 'string' || !HEX96.test(declaredKemKid) || !ekB64) {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' member is missing valid kem_kid_hex or ml_kem_1024_pk_b64.`, { errno: 'EINVAL' });
            }
            let ekBytes;
            try {
              ekBytes = decodeBase64Url(ekB64);
            } catch {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' member ML-KEM-1024 key is invalid base64url.`, { errno: 'EINVAL' });
            }
            if (ekBytes.byteLength !== ML_KEM_1024_PK_BYTES) {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' member ML-KEM-1024 key has invalid length.`, { errno: 'EINVAL' });
            }
            const actualKid = await sha384Hex(ekBytes, api);
            assertActiveRotationState(stageId);
            if (declaredKemKid !== actualKid) {
              throw makeVaultError('invalid_argument', `Volume '${volumeId}' member kem_kid_hex mismatch.`, { errno: 'EACCES' });
            }
            if (actualKid === oldKemKidHex) {
              continue;
            }
            if (actualKid !== newKemKidHex) {
              // Phase 2 (#133): FAIL CLOSED if `other_active_wrap_kids` is absent when non-caller
              // members exist — never silently fall back to wrapping every org member!
              if (approvedOtherWrapKids === null) {
                throw makeVaultError(
                  'invalid_argument',
                  `Volume '${volumeId}' is missing authoritative other_active_wrap_kids for non-caller member.`,
                  { errno: 'EINVAL' },
                );
              }
              if (!approvedOtherWrapKids.has(actualKid)) {
                continue;
              }
            }
            if (!recipients.has(actualKid)) {
              recipients.set(actualKid, ekB64);
            }
          }

          const wraps = [];
          let expectedCommit = null;
          for (const [kidHex, ekB64] of recipients.entries()) {
            if (kidHex === oldKemKidHex) continue;
            const wrapped = await wrapVolumeDek({
              dekBytes: newDek,
              originLineageIdHex: originLineageHex,
              keyEpoch: newKeyEpoch,
              recipientEkB64: ekB64,
            });
            assertActiveRotationState(stageId);
            if (wrapped.recipient_kid_hex === oldKemKidHex || wrapped.recipient_kid_hex !== kidHex) {
              throw makeVaultError('dek_wrap_failed', `Volume '${volumeId}' emitted wrap for unexpected recipient key.`, { errno: 'EIO' });
            }
            const parsedWrap = JSON.parse(wrapped.wrap_json);
            if (typeof parsedWrap?.dek_commit_b64 !== 'string' || !parsedWrap.dek_commit_b64) {
              throw makeVaultError('dek_wrap_failed', `Volume '${volumeId}' emitted wrap without dek_commit_b64.`, { errno: 'EIO' });
            }
            if (expectedCommit === null) {
              expectedCommit = parsedWrap.dek_commit_b64;
            } else if (expectedCommit !== parsedWrap.dek_commit_b64) {
              throw makeVaultError('dek_wrap_failed', `Volume '${volumeId}' emitted inconsistent dek_commit_b64 across wraps.`, { errno: 'EIO' });
            }
            wraps.push({
              recipient_kid_hex: wrapped.recipient_kid_hex,
              granter_kid_hex: wrapped.granter_kid_hex,
              origin_lineage_id: wrapped.origin_lineage_id,
              key_epoch: wrapped.key_epoch,
              wrap_json: wrapped.wrap_json,
            });
          }

          handoffs.push({
            ...(tenant ? { tenant } : {}),
            volume_id: volumeId,
            update: {
              origin_lineage_id: originLineageHex,
              new_key_epoch: newKeyEpoch,
              wraps,
              sealed_keyring: Array.from(sealedBytes),
            },
          });
        } finally {
          keyringMap.clear();
          for (const buf of localSecrets) {
            releaseTransientBuffer(buf);
          }
          localSecrets.length = 0;
        }
      }

      // Phase 2 (#133): re-wrap any active `wrapped` publisher keys where caller holds a wrap
      // matching the outgoing `oldKemKidHex` so rotating a sole owner's login identity never
      // strands org publisher keys. Signed with caller's outgoing `custody` ML-DSA-87 key
      // (matching `volume_handoffs`); preserves existing dual pubkeys & `rotation_required`.
      const publisherKeyRewraps = [];
      if (rawPublisherKeys.length > 0) {
        let oldRecipientEk;
        try {
          oldRecipientEk = decodeBase64Url(custody.mlKem1024PkB64);
        } catch {
          throw makeVaultError('vault_locked', 'Active vault custody lacks a valid ML-KEM-1024 public key.', { errno: 'EACCES' });
        }
        if (oldRecipientEk.byteLength !== ML_KEM_1024_PK_BYTES) {
          throw makeVaultError('vault_locked', 'Active vault custody ML-KEM-1024 public key has invalid length.', { errno: 'EACCES' });
        }
        const mod = await loadPqcAuth();
        assertActiveRotationState(stageId);
        if (typeof mod?.wasm_rewrap_publisher_key !== 'function') {
          throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_rewrap_publisher_key.', { errno: 'ENOSYS' });
        }
        const oldKemSeed = trackTransientBuffer(new Uint8Array(ML_KEM_1024_SEED_BYTES));
        const oldDsaSeed = trackTransientBuffer(new Uint8Array(ML_DSA_87_SEED_BYTES));
        oldKemSeed.set(custody.bundleBytes.subarray(0, ML_KEM_1024_SEED_BYTES));
        oldDsaSeed.set(custody.bundleBytes.subarray(ML_KEM_1024_SEED_BYTES, VAULT_BUNDLE_BYTES));
        const seenPubKeyIds = new Set();
        try {
          for (const pk of rawPublisherKeys) {
            assertActiveRotationState(stageId);
            if (!pk || typeof pk !== 'object') {
              throw makeVaultError('invalid_argument', 'Each publisher_keys entry must be an object.', { errno: 'EINVAL' });
            }
            const pkId = validatePublisherId(pk.id, 'publisher_keys[].id');
            const ownerId = validatePublisherId(pk.owner_id, 'publisher_keys[].owner_id');
            const compositePubKey = `${ownerId}\0${pkId}`;
            if (seenPubKeyIds.has(compositePubKey)) {
              throw makeVaultError('invalid_argument', `Duplicate publisher key handoff target '${ownerId}/${pkId}'.`, { errno: 'EINVAL' });
            }
            seenPubKeyIds.add(compositePubKey);
            const curVer = Number(pk.key_version);
            if (!Number.isInteger(curVer) || curVer < 1 || curVer >= 0xffffffff) {
              throw makeVaultError('invalid_argument', `Publisher key '${pkId}' has invalid key_version.`, { errno: 'EINVAL' });
            }
            const newVer = curVer + 1;
            const curDsaKid = pk.dsa_kid_hex;
            const curSlhKid = pk.slh_kid_hex;
            if (typeof curDsaKid !== 'string' || !HEX96.test(curDsaKid) || typeof curSlhKid !== 'string' || !HEX96.test(curSlhKid)) {
              throw makeVaultError('invalid_argument', `Publisher key '${pkId}' is missing valid dual key IDs.`, { errno: 'EINVAL' });
            }
            const { wrapJson: curWrapJson, parsed: curWrap } = normalizePublisherWrapArg(pk.my_wrap);
            if (curWrap.recipient_kem_kid_hex && curWrap.recipient_kem_kid_hex !== oldKemKidHex) {
              throw makeVaultError(
                'missing_publisher_wrap',
                `Publisher key '${pkId}' wrap recipient does not match outgoing unlocked ML-KEM-1024 key.`,
                { errno: 'EACCES' },
              );
            }
            const expectedGranterVk = await resolveAuthoritativePublisherGranterVk(
              curWrap.granter_dsa_kid_hex,
              pk.granters,
              pk.owners,
              api,
            );
            assertActiveRotationState(stageId);
            if (!Array.isArray(pk.owners) || pk.owners.length === 0 || pk.owners.length > MAX_PUBLISHER_WRAP_RECIPIENTS) {
              throw makeVaultError(
                'invalid_argument',
                `Publisher key '${pkId}' requires 1..=${MAX_PUBLISHER_WRAP_RECIPIENTS} authoritative owners.`,
                { errno: 'EINVAL' },
              );
            }
            const ownerRecipMap = new Map();
            let replacedCaller = false;
            for (const o of pk.owners) {
              if (!o || typeof o !== 'object') {
                throw makeVaultError('invalid_argument', `Publisher key '${pkId}' contains malformed owner entry.`, { errno: 'EINVAL' });
              }
              const ekB64 = typeof o.kem_pk_b64 === 'string' && o.kem_pk_b64
                ? o.kem_pk_b64
                : (typeof o.ml_kem_1024_pk_b64 === 'string' ? o.ml_kem_1024_pk_b64 : '');
              const declaredKid = o.kem_kid_hex;
              if (typeof declaredKid !== 'string' || !HEX96.test(declaredKid) || !ekB64) {
                throw makeVaultError('invalid_argument', `Publisher key '${pkId}' owner is missing valid kem_kid_hex or kem_pk_b64.`, { errno: 'EINVAL' });
              }
              let ekBytes;
              try {
                ekBytes = decodeBase64Url(ekB64);
              } catch {
                throw makeVaultError('invalid_argument', `Publisher key '${pkId}' owner ML-KEM-1024 key is invalid base64url.`, { errno: 'EINVAL' });
              }
              if (ekBytes.byteLength !== ML_KEM_1024_PK_BYTES) {
                throw makeVaultError('invalid_argument', `Publisher key '${pkId}' owner ML-KEM-1024 key has invalid length.`, { errno: 'EINVAL' });
              }
              const actualKid = await sha384Hex(ekBytes, api);
              assertActiveRotationState(stageId);
              if (declaredKid !== actualKid) {
                throw makeVaultError('invalid_argument', `Publisher key '${pkId}' owner kem_kid_hex mismatch.`, { errno: 'EACCES' });
              }
              const uidOpt = Number.isInteger(o.uid) && o.uid >= 0 ? { uid: o.uid } : {};
              if (actualKid === oldKemKidHex) {
                replacedCaller = true;
                ownerRecipMap.set(newKemKidHex, { kem_kid_hex: newKemKidHex, kem_pk_b64: newKemPkB64, ...uidOpt });
              } else if (!ownerRecipMap.has(actualKid)) {
                ownerRecipMap.set(actualKid, { kem_kid_hex: actualKid, kem_pk_b64: ekB64, ...uidOpt });
              }
            }
            if (!replacedCaller && !ownerRecipMap.has(newKemKidHex)) {
              ownerRecipMap.set(newKemKidHex, { kem_kid_hex: newKemKidHex, kem_pk_b64: newKemPkB64 });
            }
            if (ownerRecipMap.has(oldKemKidHex)) {
              throw makeVaultError('invalid_argument', `Publisher key '${pkId}' handoff must never include outgoing ML-KEM key.`, { errno: 'EACCES' });
            }
            const pubRecipients = Array.from(ownerRecipMap.values());
            if (pubRecipients.length === 0 || pubRecipients.length > MAX_PUBLISHER_WRAP_RECIPIENTS) {
              throw makeVaultError('invalid_argument', `Publisher key '${pkId}' recipient count out of bounds.`, { errno: 'EINVAL' });
            }
            let rawOut;
            try {
              rawOut = mod.wasm_rewrap_publisher_key(
                curWrapJson,
                pkId,
                ownerId,
                curVer,
                newVer,
                JSON.stringify(pubRecipients),
                oldKemSeed,
                oldRecipientEk,
                expectedGranterVk,
                oldDsaSeed,
              );
            } catch (err) {
              assertActiveRotationState(stageId);
              throw makeVaultError(
                'publisher_key_rewrap_failed',
                `Publisher key '${pkId}' handoff rewrap failed: ${String(err?.message ?? err)}`,
                { errno: 'EACCES' },
              );
            }
            assertActiveRotationState(stageId);
            const parsed = parseAndValidateWrappedPublisherOutput(rawOut, pubRecipients.length, 'wasm_rewrap_publisher_key');
            if (parsed.dsa_kid_hex !== curDsaKid || parsed.slh_kid_hex !== curSlhKid) {
              throw makeVaultError(
                'publisher_key_rewrap_failed',
                `Publisher key '${pkId}' handoff emitted mismatched dual key IDs.`,
                { errno: 'EIO' },
              );
            }
            for (const w of parsed.wraps) {
              if (w.recipient_kem_kid_hex === oldKemKidHex) {
                throw makeVaultError(
                  'publisher_key_rewrap_failed',
                  `Publisher key '${pkId}' handoff emitted wrap targeting outgoing ML-KEM key.`,
                  { errno: 'EIO' },
                );
              }
            }
            publisherKeyRewraps.push({
              owner_id: ownerId,
              publisher_key_id: pkId,
              key_version: curVer,
              new_key_version: newVer,
              wraps: parsed.wraps,
            });
          }
        } finally {
          releaseTransientBuffer(oldKemSeed);
          releaseTransientBuffer(oldDsaSeed);
        }
      }

      return {
        workerAck: true,
        volume_handoffs: handoffs,
        publisher_key_rewraps: publisherKeyRewraps,
      };
    }

    if (type === 'vault_prepare_password_change') {
      const oldSecret = typeof args.oldSecret === 'string' ? args.oldSecret : '';
      const oldSlot = typeof args.oldSlot === 'string' ? args.oldSlot : 'password';
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const oldKdfParamsOrSalt = typeof args.oldKdfParamsOrSalt === 'string' ? args.oldKdfParamsOrSalt : '';
      const oldWrappedSlotJson = typeof args.oldWrappedSlotJson === 'string' ? args.oldWrappedSlotJson : '';
      const keyVersion = Number(args.keyVersion);
      const expectedKemPkB64 = typeof args.expectedKemPkB64 === 'string' ? args.expectedKemPkB64 : '';
      const expectedDsaPkB64 = typeof args.expectedDsaPkB64 === 'string' ? args.expectedDsaPkB64 : '';
      const newPassword = typeof args.newPassword === 'string' ? args.newPassword : '';
      if (!oldSecret || !userId || !oldKdfParamsOrSalt || !oldWrappedSlotJson || !expectedKemPkB64 || !expectedDsaPkB64 || !newPassword || !Number.isInteger(keyVersion) || keyVersion < 1) {
        throw Object.assign(new Error('vault_prepare_password_change missing required parameters.'), { errno: 'EINVAL' });
      }
      const opEpoch = custodyEpoch;
      const opLockEpoch = lockEpoch;
      const mod = await loadPqcAuth();
      const generated = mod.wasm_rewrap_for_password_change_with_bundle_bytes(
        oldSecret,
        oldSlot,
        userId,
        oldKdfParamsOrSalt,
        oldWrappedSlotJson,
        keyVersion,
        expectedKemPkB64,
        expectedDsaPkB64,
        newPassword,
      );
      const bundleBytes = generated?.bundle_bytes instanceof Uint8Array
        ? trackTransientBuffer(new Uint8Array(generated.bundle_bytes))
        : null;
      if (generated?.bundle_bytes instanceof Uint8Array) generated.bundle_bytes.fill(0);
      if (!bundleBytes || bundleBytes.byteLength !== VAULT_BUNDLE_BYTES) {
        releaseTransientBuffer(bundleBytes);
        throw new Error('WASM password-change rewrap did not produce a 96-byte UserSecretBundle.');
      }
      if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
        releaseTransientBuffer(bundleBytes);
        throw Object.assign(new Error('Vault custody epoch changed during password rewrap.'), { errno: 'ESTALE' });
      }
      const pub = JSON.parse(generated.public_json);
      detachTransientBuffer(bundleBytes);
      const stageId = stageBundle({
        userId,
        keyVersion: Number(pub.key_version),
        mlKem1024PkB64: expectedKemPkB64,
        mlDsa87PkB64: expectedDsaPkB64,
        expectedPwWrapped: pub.new_pw_wrapped_keys,
        kdfParamsJson: pub.new_kdf_params ? JSON.stringify(pub.new_kdf_params) : null,
        bundleBytes,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
      });
      return {
        stageId,
        epoch: opEpoch,
        lockEpoch: opLockEpoch,
        workerAck: true,
        rewrapped: pub,
      };
    }

    // Codex H4: Execute recovery unlock challenge signing inside dedicated Worker.
    if (type === 'vault_recover_sign_unlock') {
      const recoveryKey = typeof args.recoveryKey === 'string' ? args.recoveryKey : '';
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const recoverySaltB64 = typeof args.recoverySaltB64 === 'string' ? args.recoverySaltB64.trim() : '';
      const origin = typeof args.origin === 'string' ? args.origin.trim() : '';
      const challengeId = typeof args.challengeId === 'string' ? args.challengeId.trim() : '';
      const nonceB64 = typeof args.nonceB64 === 'string' ? args.nonceB64.trim() : '';
      if (!recoveryKey || !userId || !recoverySaltB64 || !origin || !challengeId || !nonceB64) {
        throw Object.assign(new Error('vault_recover_sign_unlock missing required parameters.'), { errno: 'EINVAL' });
      }
      const mod = await loadPqcAuth();
      const signed = JSON.parse(mod.wasm_sign_recovery_unlock_challenge(
        recoveryKey,
        userId,
        recoverySaltB64,
        origin,
        challengeId,
        nonceB64,
      ));
      return {
        workerAck: true,
        signature_b64: signed.signature_b64,
      };
    }

    // Codex H4: Unwrap recovery slot, verify derived public keys, re-wrap under newPassword,
    // and sign the M2 recovery commit challenge STRICTLY inside the dedicated kernel Worker.
    // The 96-byte UserSecretBundle NEVER crosses to the main page and is immediately zeroized.
    if (type === 'vault_recover_prepare' || type === 'vault_recover_commit') {
      const recoveryKey = typeof args.recoveryKey === 'string' ? args.recoveryKey : '';
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const recoverySaltB64 = typeof args.recoverySaltB64 === 'string' ? args.recoverySaltB64.trim() : '';
      const recoveryWrappedJson = typeof args.recoveryWrappedJson === 'string' ? args.recoveryWrappedJson : '';
      const keyVersion = Number(args.keyVersion);
      const expectedKemPkB64 = typeof args.expectedKemPkB64 === 'string' ? args.expectedKemPkB64 : '';
      const expectedDsaPkB64 = typeof args.expectedDsaPkB64 === 'string' ? args.expectedDsaPkB64 : '';
      const newPassword = typeof args.newPassword === 'string' ? args.newPassword : '';
      const origin = typeof args.origin === 'string' ? args.origin.trim() : '';
      const nextChallengeId = typeof args.nextChallengeId === 'string' ? args.nextChallengeId.trim() : '';
      const nextNonceB64 = typeof args.nextNonceB64 === 'string' ? args.nextNonceB64.trim() : '';
      if (
        !recoveryKey || !userId || !recoverySaltB64 || !recoveryWrappedJson
        || !expectedKemPkB64 || !expectedDsaPkB64 || !newPassword || !origin
        || !nextChallengeId || !nextNonceB64 || !Number.isInteger(keyVersion) || keyVersion < 1
      ) {
        throw Object.assign(new Error(`${type} missing required parameters.`), { errno: 'EINVAL' });
      }
      const mod = await loadPqcAuth();
      const generated = mod.wasm_rewrap_for_password_change_with_bundle_bytes(
        recoveryKey,
        'recovery',
        userId,
        recoverySaltB64,
        recoveryWrappedJson,
        keyVersion,
        expectedKemPkB64,
        expectedDsaPkB64,
        newPassword,
      );
      const bundleBytes = generated?.bundle_bytes instanceof Uint8Array
        ? trackTransientBuffer(new Uint8Array(generated.bundle_bytes))
        : null;
      if (generated?.bundle_bytes instanceof Uint8Array) generated.bundle_bytes.fill(0);
      if (!bundleBytes || bundleBytes.byteLength !== VAULT_BUNDLE_BYTES) {
        releaseTransientBuffer(bundleBytes);
        throw new Error('WASM recovery rewrap did not produce a 96-byte UserSecretBundle.');
      }
      let rewrapped;
      let commitSigned;
      try {
        const pkOk = mod.wasm_verify_bundle_bytes_against_public_keys(
          bundleBytes,
          expectedKemPkB64,
          expectedDsaPkB64,
        );
        if (!pkOk) {
          throw new Error('Recovered UserSecretBundle failed constant-time public key verification.');
        }
        rewrapped = JSON.parse(generated.public_json);
        commitSigned = JSON.parse(mod.wasm_sign_recovery_challenge(
          recoveryKey,
          userId,
          recoverySaltB64,
          origin,
          nextChallengeId,
          nextNonceB64,
          rewrapped.new_auth_pk_b64,
          JSON.stringify(rewrapped.new_pw_wrapped_keys),
          JSON.stringify(rewrapped.new_kdf_params),
        ));
      } finally {
        // Immediately zeroize the 96-byte bundle inside Worker memory; recovery revokes all
        // sessions so the user re-authenticates with their new password afterwards.
        releaseTransientBuffer(bundleBytes);
      }
      const commitPayload = {
        ...(typeof args.username === 'string' && args.username.trim() ? { username: args.username.trim() } : {}),
        challenge_id: nextChallengeId,
        signature_b64: commitSigned.signature_b64,
        new_kdf: rewrapped.new_kdf_params,
        new_auth_pk_b64: rewrapped.new_auth_pk_b64,
        new_pw_wrapped_keys: rewrapped.new_pw_wrapped_keys,
      };
      if (type === 'vault_recover_commit') {
        if (!commitPayload.username) {
          throw Object.assign(new Error('vault_recover_commit requires username.'), { errno: 'EINVAL' });
        }
        const commitResp = await workerFetchJson('/api/cloud-auth/recover/commit', {
          method: 'POST',
          body: commitPayload,
          origin,
          headers: args.headers,
        });
        zeroizeCustody({ bumpEpoch: true, broadcastType: 'vault-logout' });
        await wipeIdbSerialized().catch(() => {});
        return {
          ok: true,
          workerAck: true,
          workerErased: true,
          responseBody: commitResp,
          custody: publicStatus(),
        };
      }
      return {
        workerAck: true,
        epoch: custodyEpoch,
        signature_b64: commitSigned.signature_b64,
        rewrapped,
        commitPayload,
        custody: publicStatus(),
      };
    }

    if (type === 'vault_discard_staged') {
      pruneExpiredStaged();
      const entry = staged.get(args.stageId);
      if (entry) {
        zeroizeEntry(entry);
        staged.delete(args.stageId);
      }
      return { discarded: true, workerAck: true };
    }

    if (type === 'vault_commit_staged') {
      return serializeVaultMutation(async () => {
        // Codex Additional Medium 3: Prune expired staged bundles on EVERY commit AND check TTL!
        pruneExpiredStaged();
        const entry = staged.get(args.stageId);
        staged.delete(args.stageId);
        if (!entry) {
          return { unlocked: false, workerAck: false, reason: 'missing_or_expired_stage' };
        }
        if (getNow() - entry.createdAt > stagedTtlMs) {
          zeroizeEntry(entry);
          return { unlocked: false, workerAck: false, reason: 'missing_or_expired_stage' };
        }
        const expectedEpoch = typeof args.expectedEpoch === 'number' ? args.expectedEpoch : entry.epoch;
        const expectedLockEpoch = typeof args.expectedLockEpoch === 'number'
          ? args.expectedLockEpoch
          : (typeof entry.lockEpoch === 'number' ? entry.lockEpoch : lockEpoch);
        if (
          entry.epoch !== custodyEpoch
          || expectedEpoch !== custodyEpoch
          || (typeof entry.lockEpoch === 'number' && entry.lockEpoch !== lockEpoch)
          || expectedLockEpoch !== lockEpoch
        ) {
          zeroizeEntry(entry);
          return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
        }
        const [mod, volumeKeyIds] = await Promise.all([
          loadPqcAuth(),
          computeVolumeKeyIds(entry.mlKem1024PkB64, entry.mlDsa87PkB64),
        ]);
        try {
          // H3: Strictly verify server echo against locally generated metadata AND bundle-derived PKs.
          verifyServerEchoAgainstBundle(mod, entry.bundleBytes, entry, args.serverEcho);
        } catch (err) {
          zeroizeEntry(entry);
          zeroizeCustody({ bumpEpoch: true, broadcastType: null });
          await wipeIdbSerialized().catch(() => {});
          throw err;
        }

        if (
          entry.epoch !== custodyEpoch
          || expectedEpoch !== custodyEpoch
          || (typeof entry.lockEpoch === 'number' && entry.lockEpoch !== lockEpoch)
          || expectedLockEpoch !== lockEpoch
        ) {
          zeroizeEntry(entry);
          return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
        }
        const owned = trackTransientBuffer(new Uint8Array(VAULT_BUNDLE_BYTES));
        owned.set(entry.bundleBytes);
        zeroizeEntry(entry);

        const meta = {
          userId: entry.userId,
          keyVersion: entry.keyVersion,
          mlKem1024PkB64: entry.mlKem1024PkB64,
          mlDsa87PkB64: entry.mlDsa87PkB64,
          recipientKidHex: volumeKeyIds.recipientKidHex,
          granterKidHex: volumeKeyIds.granterKidHex,
          pwWrappedKeysJson: entry.expectedPwWrapped ? JSON.stringify(entry.expectedPwWrapped) : null,
          kdfParamsJson: typeof entry.kdfParamsJson === 'string' ? entry.kdfParamsJson : null,
        };

        let reloadPersisted = false;
        let reloadReason = null;
        let wrapMeta = null;
        let serverIdentityVerified = false;
        const opPersistEpoch = persistEpoch;
        try {
          // Codex Additional High 1: Verify server unlock-share & persist BEFORE installing live
          // custody so a binding mismatch or authoritative HTTP 4xx rejection NEVER leaves Worker unlocked!
          if (args.persistReload !== false) {
            try {
              const wrapRes = await persistReloadWrap(owned, meta, entry.epoch, opPersistEpoch, {
                origin: args.origin,
                headers: args.headers,
                callerStrict: args.strictVolatile,
                clearStrictVolatile: Boolean(args.clearStrictVolatile),
                expectedStrictVer: typeof args.expectedStrictVer === 'number' ? args.expectedStrictVer : undefined,
              });
              wrapMeta = wrapRes;
              reloadPersisted = Boolean(wrapRes?.persisted);
              reloadReason = wrapRes?.reason ?? null;
              serverIdentityVerified = Boolean(wrapRes?.serverIdentityVerified);
            } catch (err) {
              if (
                err?.code === 'share_auth_rejected'
                || err?.code === 'share_metadata_mismatch'
                || err?.code === 'forbidden_origin'
                || err?.code === 'unexpected_redirect'
              ) {
                zeroizeCustody({ bumpEpoch: true, broadcastType: null });
                await wipeIdbSerialized().catch(() => {});
                throw err;
              }
              if (err?.serverIdentityVerified === true) {
                serverIdentityVerified = true;
              }
              reloadPersisted = false;
              reloadReason = err?.code === 'persist_local_error' ? 'persist_local_error' : 'persist_failed';
            }
          } else if (strictVolatile || Boolean(args.strictVolatile)) {
            await wipeIdbSerialized().catch(() => {});
          }

          // M4: Verify server PK pinning via `/api/cloud-auth/status` even when `persistReload: false`,
          // `strictVolatile` is active, or `/unlock-share` did not complete verification!
          if (
            !serverIdentityVerified
            && shouldVerifyServerPkPin(args)
            && entry.epoch === custodyEpoch
            && (typeof entry.lockEpoch !== 'number' || entry.lockEpoch === lockEpoch)
            && expectedLockEpoch === lockEpoch
          ) {
            try {
              await verifyServerStatusMatchesMeta(meta, {
                origin: args.origin,
                headers: args.headers,
              });
              serverIdentityVerified = true;
            } catch (err) {
              zeroizeCustody({ bumpEpoch: true, broadcastType: null });
              await wipeIdbSerialized().catch(() => {});
              throw err;
            }
          }

          if (
            entry.epoch !== custodyEpoch
            || (typeof entry.lockEpoch === 'number' && entry.lockEpoch !== lockEpoch)
            || expectedLockEpoch !== lockEpoch
          ) {
            releaseTransientBuffer(owned);
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          const installedEpoch = installOwnedBundle(owned, meta, entry.epoch);
          if (installedEpoch === null || !custody || custody.epoch !== installedEpoch || custody.userId !== meta.userId) {
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          if (args.broadcastSessionRotated) {
            postSync({ type: 'vault-session-rotated', userId: meta.userId, user_id: meta.userId });
          } else if (args.broadcastSessionReplaced) {
            postSync({ type: 'vault-session-replaced', userId: meta.userId, user_id: meta.userId });
          }
          return {
            ...publicStatus(),
            unlocked: true,
            workerAck: true,
            reload_persisted: reloadPersisted,
            ...(reloadReason ? { reload_reason: reloadReason } : {}),
            ...(typeof wrapMeta?.strict_volatile_ver === 'number' ? { strict_volatile_ver: wrapMeta.strict_volatile_ver } : {}),
            ...(wrapMeta?.serverCleared === false ? { serverCleared: false, serverError: wrapMeta.serverError } : {}),
            ...(wrapMeta?.localCleared === false ? { localCleared: false, localError: wrapMeta.localError } : {}),
          };
        } finally {
          // If `owned` was NOT transferred into `custody`, wipe it unconditionally!
          if (activeTransientBuffers.has(owned)) {
            releaseTransientBuffer(owned);
          }
        }
      });
    }

    if (type === 'vault_unwrap_and_install') {
      const password = typeof args.password === 'string' ? args.password : '';
      const userId = typeof args.userId === 'string' ? args.userId.trim() : '';
      const kdfParamsJson = typeof args.kdfParamsJson === 'string' ? args.kdfParamsJson : '';
      const pwWrappedJson = typeof args.pwWrappedJson === 'string' ? args.pwWrappedJson : '';
      const keyVersion = Number(args.keyVersion);
      const expectedKemPkB64 = typeof args.expectedKemPkB64 === 'string' ? args.expectedKemPkB64 : '';
      const expectedDsaPkB64 = typeof args.expectedDsaPkB64 === 'string' ? args.expectedDsaPkB64 : '';
      if (!password || !userId || !kdfParamsJson || !pwWrappedJson || !expectedKemPkB64 || !expectedDsaPkB64 || !Number.isInteger(keyVersion) || keyVersion < 1) {
        throw Object.assign(new Error('vault_unwrap_and_install missing required parameters.'), { errno: 'EINVAL' });
      }
      return serializeVaultMutation(async () => {
        const opEpoch = typeof args.expectedEpoch === 'number' ? args.expectedEpoch : custodyEpoch;
        const opLockEpoch = typeof args.expectedLockEpoch === 'number' ? args.expectedLockEpoch : lockEpoch;
        if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
          return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
        }

        const [mod, volumeKeyIds] = await Promise.all([
          loadPqcAuth(),
          computeVolumeKeyIds(expectedKemPkB64, expectedDsaPkB64),
        ]);
        let raw;
        try {
          raw = mod.wasm_unwrap_and_verify_user_bundle_bytes(
            password,
            userId,
            kdfParamsJson,
            pwWrappedJson,
            keyVersion,
            expectedKemPkB64,
            expectedDsaPkB64,
          );
        } catch (err) {
          // Codex Additional High 1: Never leave previously installed custody resident in Worker
          // memory when WASM unwrap or public-key verification throws!
          zeroizeCustody({ bumpEpoch: true, broadcastType: null });
          await wipeIdbSerialized().catch(() => {});
          throw err;
        }
        const owned = raw instanceof Uint8Array ? trackTransientBuffer(new Uint8Array(raw)) : null;
        if (raw instanceof Uint8Array) raw.fill(0);
        if (!owned || owned.byteLength !== VAULT_BUNDLE_BYTES) {
          releaseTransientBuffer(owned);
          zeroizeCustody({ bumpEpoch: true, broadcastType: null });
          await wipeIdbSerialized().catch(() => {});
          throw new Error('WASM unwrap did not return a 96-byte UserSecretBundle.');
        }

        const meta = {
          userId,
          keyVersion,
          mlKem1024PkB64: expectedKemPkB64,
          mlDsa87PkB64: expectedDsaPkB64,
          recipientKidHex: volumeKeyIds.recipientKidHex,
          granterKidHex: volumeKeyIds.granterKidHex,
          pwWrappedKeysJson: pwWrappedJson,
          kdfParamsJson,
        };

        let reloadPersisted = false;
        let reloadReason = null;
        let wrapMeta = null;
        let serverIdentityVerified = false;
        const opPersistEpoch = persistEpoch;
        try {
          // H5: Discard unwrapped bundle if lock/logout/strict-toggle bumped epoch while KDF ran.
          if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
            releaseTransientBuffer(owned);
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          // Codex Additional High 1: Verify server unlock-share & persist BEFORE installing live
          // custody so a binding mismatch or authoritative HTTP 4xx rejection NEVER leaves Worker unlocked!
          if (args.persistReload !== false) {
            try {
              const wrapRes = await persistReloadWrap(owned, meta, opEpoch, opPersistEpoch, {
                origin: args.origin,
                headers: args.headers,
                callerStrict: args.strictVolatile,
                clearStrictVolatile: Boolean(args.clearStrictVolatile),
                expectedStrictVer: typeof args.expectedStrictVer === 'number' ? args.expectedStrictVer : undefined,
              });
              wrapMeta = wrapRes;
              reloadPersisted = Boolean(wrapRes?.persisted);
              reloadReason = wrapRes?.reason ?? null;
              serverIdentityVerified = Boolean(wrapRes?.serverIdentityVerified);
            } catch (err) {
              if (
                err?.code === 'share_auth_rejected'
                || err?.code === 'share_metadata_mismatch'
                || err?.code === 'forbidden_origin'
                || err?.code === 'unexpected_redirect'
              ) {
                zeroizeCustody({ bumpEpoch: true, broadcastType: null });
                await wipeIdbSerialized().catch(() => {});
                throw err;
              }
              if (err?.serverIdentityVerified === true) {
                serverIdentityVerified = true;
              }
              reloadPersisted = false;
              reloadReason = err?.code === 'persist_local_error' ? 'persist_local_error' : 'persist_failed';
            }
          } else if (strictVolatile || Boolean(args.strictVolatile)) {
            await wipeIdbSerialized().catch(() => {});
          }

          // M4: Verify server PK pinning via `/api/cloud-auth/status` even when `persistReload: false`,
          // `strictVolatile` is active, or `/unlock-share` did not complete verification!
          if (!serverIdentityVerified && shouldVerifyServerPkPin(args) && opEpoch === custodyEpoch && opLockEpoch === lockEpoch) {
            try {
              await verifyServerStatusMatchesMeta(meta, {
                origin: args.origin,
                headers: args.headers,
              });
              serverIdentityVerified = true;
            } catch (err) {
              zeroizeCustody({ bumpEpoch: true, broadcastType: null });
              await wipeIdbSerialized().catch(() => {});
              throw err;
            }
          }

          if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
            releaseTransientBuffer(owned);
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          const installedEpoch = installOwnedBundle(owned, meta, opEpoch);
          if (installedEpoch === null || !custody || custody.epoch !== installedEpoch || custody.userId !== meta.userId) {
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          if (args.broadcastSessionReplaced) {
            postSync({ type: 'vault-session-replaced', userId: meta.userId, user_id: meta.userId });
          }
          return {
            ...publicStatus(),
            unlocked: true,
            workerAck: true,
            reload_persisted: reloadPersisted,
            ...(reloadReason ? { reload_reason: reloadReason } : {}),
            ...(typeof wrapMeta?.strict_volatile_ver === 'number' ? { strict_volatile_ver: wrapMeta.strict_volatile_ver } : {}),
            ...(wrapMeta?.serverCleared === false ? { serverCleared: false, serverError: wrapMeta.serverError } : {}),
            ...(wrapMeta?.localCleared === false ? { localCleared: false, localError: wrapMeta.localError } : {}),
          };
        } finally {
          if (activeTransientBuffers.has(owned)) {
            releaseTransientBuffer(owned);
          }
        }
      });
    }

    if (type === 'vault_restore_reload') {
      return serializeVaultMutation(async () => {
        const opEpoch = typeof args.expectedEpoch === 'number' ? args.expectedEpoch : custodyEpoch;
        const opLockEpoch = typeof args.expectedLockEpoch === 'number' ? args.expectedLockEpoch : lockEpoch;
        const opPersistEpoch = persistEpoch;
        if (strictVolatile || Boolean(args.strictVolatile)) {
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'strict_volatile' };
        }
        if (opEpoch !== custodyEpoch || opLockEpoch !== lockEpoch) {
          return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
        }

        // Codex H7: `expectedIdentity` (user_id + cloud_user + uid) is MANDATORY; NEVER skip
        // identity checks when omitted, null, empty, or guest!
        const expObj = args.expectedIdentity && typeof args.expectedIdentity === 'object' ? args.expectedIdentity : {};
        const expectedUserId = typeof (args.expectedUserId ?? expObj.userId ?? expObj.user_id) === 'string'
          ? String(args.expectedUserId ?? expObj.userId ?? expObj.user_id).trim()
          : '';
        const expectedCloudUser = typeof (args.expectedCloudUser ?? expObj.cloudUser ?? expObj.cloud_user ?? expObj.username) === 'string'
          ? String(args.expectedCloudUser ?? expObj.cloudUser ?? expObj.cloud_user ?? expObj.username).trim()
          : '';
        const rawExpectedUid = args.expectedUid ?? expObj.uid ?? expObj.cloud_uid;
        const expectedUid = typeof rawExpectedUid === 'number' && Number.isInteger(rawExpectedUid) && rawExpectedUid >= 0
          ? rawExpectedUid
          : null;
        if (
          !expectedUserId
          || expectedUserId.toLowerCase() === 'guest'
          || !expectedCloudUser
          || expectedCloudUser.toLowerCase() === 'guest'
          || expectedUid === null
        ) {
          return { unlocked: false, workerAck: false, reason: 'missing_expected_identity' };
        }

        // H7: Gate reload restore on an explicitly attached, matching kernel cloud identity.
        // Standalone Workers (`vault-worker.js`) supply no `getKernelCloudIdentity` and MUST fail closed!
        const checkKernelIdentity = (requiredUser = expectedCloudUser, requiredUid = expectedUid) => {
          if (!getKernelCloudIdentity) return { ok: false, reason: 'no_kernel_identity_provider' };
          const st = getKernelCloudIdentity();
          if (!st?.signed_in) {
            return { ok: false, reason: 'kernel_not_cloud_signed_in' };
          }
          const stUser = typeof st.cloud_user === 'string' ? st.cloud_user.trim() : '';
          const stUid = typeof st.cloud_uid === 'number' && Number.isInteger(st.cloud_uid) ? st.cloud_uid : null;
          if (!stUser || stUser.toLowerCase() === 'guest' || stUid === null) {
            return { ok: false, reason: 'kernel_not_cloud_signed_in' };
          }
          if (stUser !== requiredUser || stUid !== requiredUid) {
            return { ok: false, reason: 'kernel_identity_mismatch' };
          }
          return { ok: true, cloudStatus: { cloud_user: stUser, cloud_uid: stUid } };
        };
        const preCheck = checkKernelIdentity();
        if (!preCheck.ok) {
          return { unlocked: false, workerAck: false, reason: preCheck.reason };
        }

        // Codex H7: Authoritatively correlate kernel `(uid, cloudUser)` with `/api/cloud-auth/status`
        // DIRECTLY inside `vault-host.js`! Never trust a caller-supplied `expectedIdentity.userId`
        // independently of the attached kernel `(uid, cloudUser)`.
        let authStatus;
        try {
          authStatus = await workerFetchJson('/api/cloud-auth/status', {
            method: 'GET',
            origin: args.origin,
            headers: args.headers,
          });
        } catch (err) {
          if (err?.code === 'forbidden_origin' || err?.code === 'unexpected_redirect') {
            throw err;
          }
          if (err?.status === 401 || err?.status === 403 || err?.status === 404) {
            await wipeIdbSerialized().catch(() => {});
            return { unlocked: false, workerAck: false, reason: 'session_or_share_invalid' };
          }
          return { unlocked: false, workerAck: false, reason: 'network_error', error: err?.message };
        }
        if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
          return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
        }
        const statusUserId = typeof authStatus?.user_id === 'string' ? authStatus.user_id.trim() : '';
        const statusUser = typeof (authStatus?.cloud_user ?? authStatus?.username) === 'string'
          ? String(authStatus.cloud_user ?? authStatus.username).trim()
          : '';
        const statusUid = typeof authStatus?.uid === 'number' && Number.isInteger(authStatus.uid) && authStatus.uid >= 0
          ? authStatus.uid
          : null;
        if (
          authStatus?.signed_in !== true
          || authStatus.keyless === true
          || !statusUserId
          || statusUserId.toLowerCase() === 'guest'
          || !statusUser
          || statusUser.toLowerCase() === 'guest'
          || statusUid === null
        ) {
          return { unlocked: false, workerAck: false, reason: 'status_not_cloud_signed_in' };
        }
        if (preCheck.cloudStatus) {
          if (statusUid !== preCheck.cloudStatus.cloud_uid || statusUser !== preCheck.cloudStatus.cloud_user) {
            return { unlocked: false, workerAck: false, reason: 'kernel_status_identity_mismatch' };
          }
        }
        if (statusUserId !== expectedUserId || statusUser !== expectedCloudUser || statusUid !== expectedUid) {
          return { unlocked: false, workerAck: false, reason: 'identity_mismatch' };
        }
        const authoritativeUserId = statusUserId;

        const idb = getIdb();
        if (!idb) {
          return { unlocked: false, workerAck: false, reason: 'idb_unavailable' };
        }

        const [localShareKey, wrapped] = await serializeIdb(async () => Promise.all([
          idbGet('local_share', idb),
          idbGet('wrapped_bundle', idb),
        ]));
        if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
          return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
        }
        if (!localShareKey || !wrapped || wrapped.v !== 3) {
          return { unlocked: false, workerAck: false, reason: 'no_local_blob' };
        }
        if (localShareKey.extractable !== false) {
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'extractable_share_rejected' };
        }
        if (wrapped.user_id !== authoritativeUserId) {
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'identity_mismatch' };
        }

        // H6: Reload restore MUST use strictly read-only GET /api/cloud-auth/unlock-share (never POST!).
        let shareResp;
        try {
          shareResp = await workerFetchJson('/api/cloud-auth/unlock-share', {
            method: 'GET',
            origin: args.origin,
            headers: args.headers,
          });
        } catch (err) {
          if (err?.code === 'forbidden_origin' || err?.code === 'unexpected_redirect') {
            throw err;
          }
          if (err?.status === 401 || err?.status === 403 || err?.status === 404) {
            await wipeIdbSerialized().catch(() => {});
            return { unlocked: false, workerAck: false, reason: 'session_or_share_invalid' };
          }
          return { unlocked: false, workerAck: false, reason: 'network_error', error: err?.message };
        }

        if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
          return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
        }

        if (
          !shareResp?.unlock_share_b64
          || shareResp.user_id !== wrapped.user_id
          || shareResp.user_id !== authoritativeUserId
          || String(shareResp.session_id) !== String(wrapped.session_id)
          || Number(shareResp.key_version) !== Number(wrapped.key_version)
          || shareResp.ml_kem_1024_pk_b64 !== wrapped.ml_kem_1024_pk_b64
          || shareResp.ml_dsa_87_pk_b64 !== wrapped.ml_dsa_87_pk_b64
        ) {
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'binding_mismatch' };
        }

        const unlockShare = trackTransientBuffer(decodeBase64Url(shareResp.unlock_share_b64));
        if (unlockShare.byteLength !== 32) {
          releaseTransientBuffer(unlockShare);
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'invalid_unlock_share' };
        }

        let plainBytes = null;
        let owned = null;
        try {
          // Codex H5: Pre-load `pqc-auth` WASM and public-key SHA-384 KIDs FIRST — BEFORE calling
          // `crypto.subtle.decrypt` — so decrypted plaintext is NEVER held across an async await!
          const [mod, volumeKeyIds] = await Promise.all([
            loadPqcAuth(),
            computeVolumeKeyIds(wrapped.ml_kem_1024_pk_b64, wrapped.ml_dsa_87_pk_b64),
          ]);
          if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
            return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
          }
          const preDecryptCheck = checkKernelIdentity(statusUser, statusUid);
          if (!preDecryptCheck.ok) {
            return { unlocked: false, workerAck: false, reason: preDecryptCheck.reason };
          }

          const api = getCryptoApi();
          const wrapKey = await deriveReloadWrappingKey(
            localShareKey,
            unlockShare,
            wrapped.user_id,
            String(wrapped.session_id),
            api,
          );
          if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
            return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
          }
          const iv = decodeBase64Url(wrapped.iv_b64);
          const ct = decodeBase64Url(wrapped.ct_b64);
          const aad = reloadWrapAad(wrapped.user_id, String(wrapped.session_id), Number(wrapped.key_version));

          // Codex H5: Check custodyEpoch IMMEDIATELY before decrypt AND synchronously IMMEDIATELY
          // after decrypt (zero awaits in between), tracking the decrypted buffer in the same tick!
          if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
            return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
          }
          const plainBuf = await api.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: aad },
            wrapKey,
            ct,
          );
          plainBytes = trackTransientBuffer(new Uint8Array(plainBuf));
          if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
            releaseTransientBuffer(plainBytes);
            plainBytes = null;
            return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
          }
          if (plainBytes.byteLength !== VAULT_BUNDLE_BYTES) {
            throw new Error('Decrypted reload bundle has invalid length.');
          }

          // H4 + Opus X4: Verify derived ML-KEM-1024 & ML-DSA-87 public keys synchronously using
          // pre-loaded raw-byte WASM API inside the dedicated Worker — ZERO base64 seed strings!
          const pkOk = mod.wasm_verify_bundle_bytes_against_public_keys(
            plainBytes,
            wrapped.ml_kem_1024_pk_b64,
            wrapped.ml_dsa_87_pk_b64,
          );
          if (!pkOk) {
            throw new Error('Restored vault keys do not match server-registered public keys.');
          }

          const postCheck = checkKernelIdentity(statusUser, statusUid);
          if (!postCheck.ok) {
            releaseTransientBuffer(plainBytes);
            plainBytes = null;
            return { unlocked: false, workerAck: false, reason: postCheck.reason };
          }
          if (opEpoch !== custodyEpoch || opPersistEpoch !== persistEpoch || strictVolatile || Boolean(args.strictVolatile)) {
            releaseTransientBuffer(plainBytes);
            plainBytes = null;
            return { unlocked: false, workerAck: false, reason: (strictVolatile || Boolean(args.strictVolatile)) ? 'strict_volatile' : 'stale_epoch' };
          }

          owned = trackTransientBuffer(new Uint8Array(VAULT_BUNDLE_BYTES));
          owned.set(plainBytes);
          releaseTransientBuffer(plainBytes);
          plainBytes = null;

          const meta = {
            userId: wrapped.user_id,
            keyVersion: Number(wrapped.key_version),
            mlKem1024PkB64: wrapped.ml_kem_1024_pk_b64,
            mlDsa87PkB64: wrapped.ml_dsa_87_pk_b64,
            recipientKidHex: volumeKeyIds.recipientKidHex,
            granterKidHex: volumeKeyIds.granterKidHex,
            pwWrappedKeysJson: authStatus?.pw_wrapped_keys && typeof authStatus.pw_wrapped_keys === 'object'
              ? JSON.stringify(authStatus.pw_wrapped_keys)
              : null,
            kdfParamsJson: null,
          };
          const installedEpoch = installOwnedBundle(owned, meta, opEpoch);
          if (installedEpoch === null || !custody || custody.epoch !== installedEpoch) {
            return { unlocked: false, workerAck: false, reason: 'stale_epoch' };
          }
          return {
            ...publicStatus(),
            unlocked: true,
            workerAck: true,
            user_id: meta.userId,
            key_version: meta.keyVersion,
          };
        } catch (err) {
          releaseTransientBuffer(plainBytes);
          plainBytes = null;
          if (owned && activeTransientBuffers.has(owned)) releaseTransientBuffer(owned);
          await wipeIdbSerialized().catch(() => {});
          return { unlocked: false, workerAck: false, reason: 'unwrap_failed', error: err?.message };
        } finally {
          releaseTransientBuffer(unlockShare);
          releaseTransientBuffer(plainBytes);
          if (owned && activeTransientBuffers.has(owned)) releaseTransientBuffer(owned);
        }
      });
    }

    if (type === 'vault_rebind_reload') {
      return serializeVaultMutation(async () => {
        const opEpoch = typeof args.expectedEpoch === 'number' ? args.expectedEpoch : custodyEpoch;
        if (!custody || opEpoch !== custodyEpoch) {
          return { persisted: false, workerAck: true, reason: !custody ? 'vault_locked' : 'stale_epoch' };
        }
        postSync({ type: 'vault-session-rotated', userId: custody.userId, user_id: custody.userId });
        if (strictVolatile || Boolean(args.strictVolatile)) {
          await wipeIdbSerialized().catch(() => {});
          return { persisted: false, workerAck: true, reason: 'strict_volatile' };
        }
        const snap = trackTransientBuffer(new Uint8Array(VAULT_BUNDLE_BYTES));
        snap.set(custody.bundleBytes);
        const meta = {
          userId: custody.userId,
          keyVersion: custody.keyVersion,
          mlKem1024PkB64: custody.mlKem1024PkB64,
          mlDsa87PkB64: custody.mlDsa87PkB64,
        };
        const opPersistEpoch = persistEpoch;
        try {
          const res = await persistReloadWrap(snap, meta, opEpoch, opPersistEpoch, {
            origin: args.origin,
            headers: args.headers,
            callerStrict: args.strictVolatile,
          });
          return { ...res, workerAck: true };
        } finally {
          releaseTransientBuffer(snap);
        }
      });
    }

    if (type === 'vault_generate_publisher_key') {
      // H15: Capture lock & custody epochs synchronously at RPC entry BEFORE awaiting
      // `resolveScopedAuthHeaders`, so a vault lock during credential mint can NEVER become
      // the baseline epoch or leak `offline_bundle_b64` across the MessagePort.
      const startLockEpoch = lockEpoch;
      const startEpoch = custodyEpoch;
      assertAllowedRpcKeys(
        args,
        new Set(['orgSlug', 'slug', 'publisherKeyId', 'custodyMode', 'rotate']),
        'vault_generate_publisher_key',
      );
      const custodyMode = args.custodyMode;
      if (custodyMode !== 'wrapped' && custodyMode !== 'offline_ci') {
        throw makeVaultError('invalid_argument', 'vault_generate_publisher_key requires custodyMode "wrapped" or "offline_ci".', { errno: 'EINVAL' });
      }
      if (args.rotate !== undefined && typeof args.rotate !== 'boolean') {
        throw makeVaultError('invalid_argument', 'vault_generate_publisher_key rotate must be a boolean.', { errno: 'EINVAL' });
      }
      const isRotate = args.rotate === true;
      if (custodyMode === 'wrapped') {
        if (isRotate) {
          throw makeVaultError('invalid_argument', 'Use vault_rewrap_publisher_key to rotate wrapped publisher keys.', { errno: 'EINVAL' });
        }
        if (
          !custody
          || !(custody.bundleBytes instanceof Uint8Array)
          || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
        ) {
          throw makeVaultError('vault_locked', 'Vault is locked; cannot generate wrapped publisher key.', { errno: 'EACCES' });
        }
      }
      const orgSlug = validateSafePathSegment(args.orgSlug, 'orgSlug', 64);
      const listPath = `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`;
      const requireProcTok = Number.isInteger(internalCtx?.pid);
      const authCtx = await resolveScopedAuthHeaders({
        kind: 'cloud_control',
        internalCtx,
        requireProcessToken: requireProcTok,
      });
      try {
        if (custodyMode === 'offline_ci') {
          if (lockEpoch !== startLockEpoch) {
            throw makeVaultError('vault_locked', 'Vault locked during offline publisher key generation.', { errno: 'EACCES' });
          }
          let targetKeyId = null;
          let slug = null;
          let ownerId = `org:${orgSlug}`;
          let newKeyVersion = 1;
          if (isRotate) {
            targetKeyId = validatePublisherId(args.publisherKeyId, 'publisherKeyId');
            const listData = await authoritativeJsonFetch(listPath, {
              method: 'GET',
              headers: authCtx.headers,
              refreshHeaders: authCtx.refreshHeaders,
              errorCode: 'publisher_keys_fetch_failed',
              label: 'publisher keys listing',
            });
            if (lockEpoch !== startLockEpoch) {
              throw makeVaultError('vault_locked', 'Vault locked during offline publisher key generation.', { errno: 'EACCES' });
            }
            const keys = Array.isArray(listData?.publisher_keys) ? listData.publisher_keys : null;
            if (!keys) {
              throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher keys response is missing publisher_keys[].', { errno: 'EIO' });
            }
            const target = keys.find(k => k?.id === targetKeyId);
            if (!target || typeof target !== 'object') {
              throw makeVaultError('publisher_key_not_found', 'Publisher key not found in this organization.', { errno: 'ENOENT', status: 404 });
            }
            if (target.status !== 'active' || target.revoked_at) {
              throw makeVaultError('publisher_key_revoked', 'Cannot rotate a revoked publisher key.', { errno: 'ESTALE', status: 409 });
            }
            if (target.custody_mode !== 'offline_ci') {
              throw makeVaultError('invalid_argument', 'Target publisher key is not offline_ci custody; use vault_rewrap_publisher_key.', { errno: 'EINVAL' });
            }
            ownerId = validatePublisherId(target.owner_id, 'owner_id');
            const currentVersion = Number(target.key_version);
            if (!Number.isInteger(currentVersion) || currentVersion < 1 || currentVersion >= 0xffffffff) {
              throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher key has invalid key_version.', { errno: 'EIO' });
            }
            newKeyVersion = currentVersion + 1;
            slug = typeof target.slug === 'string' && target.slug ? target.slug : targetKeyId;
          } else {
            slug = validatePublisherSlug(args.slug, 'slug');
            targetKeyId = args.publisherKeyId !== undefined && args.publisherKeyId !== null && args.publisherKeyId !== ''
              ? validatePublisherId(args.publisherKeyId, 'publisherKeyId')
              : `pk:${orgSlug}:${slug}`;
          }
          const mod = await loadPqcAuth();
          if (lockEpoch !== startLockEpoch) {
            throw makeVaultError('vault_locked', 'Vault locked during offline publisher key generation.', { errno: 'EACCES' });
          }
          if (typeof mod?.wasm_generate_publisher_key_offline !== 'function') {
            throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_generate_publisher_key_offline.', { errno: 'ENOSYS' });
          }
          let parsed;
          try {
            parsed = JSON.parse(mod.wasm_generate_publisher_key_offline());
          } catch (err) {
            throw makeVaultError('publisher_key_failed', `Offline publisher key generation failed: ${String(err?.message ?? err)}`, { errno: 'EIO' });
          }
          if (
            !parsed || typeof parsed !== 'object'
            || typeof parsed.ml_dsa_87_pk_b64 !== 'string' || !parsed.ml_dsa_87_pk_b64
            || typeof parsed.dsa_kid_hex !== 'string' || !HEX96.test(parsed.dsa_kid_hex)
            || typeof parsed.slh_dsa_sha2_256s_pk_b64 !== 'string' || !parsed.slh_dsa_sha2_256s_pk_b64
            || typeof parsed.slh_kid_hex !== 'string' || !HEX96.test(parsed.slh_kid_hex)
            || typeof parsed.offline_bundle_b64 !== 'string' || !parsed.offline_bundle_b64
          ) {
            throw makeVaultError('publisher_key_failed', 'wasm_generate_publisher_key_offline returned malformed output.', { errno: 'EIO' });
          }
          let offlineBytes;
          try {
            offlineBytes = decodeBase64Url(parsed.offline_bundle_b64);
          } catch {
            throw makeVaultError('publisher_key_failed', 'offline_bundle_b64 is not canonical base64url.', { errno: 'EIO' });
          }
          const validLen = offlineBytes.byteLength === PUBLISHER_BUNDLE_BYTES;
          offlineBytes.fill(0);
          if (!validLen) {
            throw makeVaultError('publisher_key_failed', `offline_bundle_b64 must decode to ${PUBLISHER_BUNDLE_BYTES} bytes.`, { errno: 'EIO' });
          }
          if (lockEpoch !== startLockEpoch) {
            parsed.offline_bundle_b64 = '';
            throw makeVaultError('vault_locked', 'Vault locked during offline publisher key generation.', { errno: 'EACCES' });
          }
          const postPath = isRotate
            ? `${listPath}/${encodeURIComponent(targetKeyId)}/rotate`
            : listPath;
          const postBody = isRotate
            ? {
                key_version: newKeyVersion,
                ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
                slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
                dsa_kid_hex: parsed.dsa_kid_hex,
                slh_kid_hex: parsed.slh_kid_hex,
              }
            : {
                publisher_key_id: targetKeyId,
                slug,
                custody_mode: 'offline_ci',
                ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
                slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
                dsa_kid_hex: parsed.dsa_kid_hex,
                slh_kid_hex: parsed.slh_kid_hex,
                key_version: 1,
              };
          let commitResp;
          try {
            commitResp = await authoritativeJsonFetch(postPath, {
              method: 'POST',
              headers: authCtx.headers,
              refreshHeaders: authCtx.refreshHeaders,
              body: postBody,
              errorCode: isRotate ? 'publisher_key_rotate_failed' : 'publisher_key_create_failed',
              label: isRotate ? 'offline publisher key rotation commit' : 'offline publisher key registration',
            });
          } catch (err) {
            parsed.offline_bundle_b64 = '';
            throw err;
          }
          const pubMeta = validateAndSanitizePublisherKeyResponse(
            commitResp?.publisher_key,
            {
              expectedId: targetKeyId,
              expectedOwnerId: ownerId,
              expectedSlug: slug,
              expectedCustodyMode: 'offline_ci',
              expectedKeyVersion: newKeyVersion,
              expectedDsaKid: parsed.dsa_kid_hex,
              expectedSlhKid: parsed.slh_kid_hex,
              mlDsaPkB64: parsed.ml_dsa_87_pk_b64,
              slhDsaPkB64: parsed.slh_dsa_sha2_256s_pk_b64,
            },
          );
          const bundleAllowed = lockEpoch === startLockEpoch;
          const bundleOut = bundleAllowed ? parsed.offline_bundle_b64 : '';
          parsed.offline_bundle_b64 = '';
          return {
            workerAck: true,
            committed: true,
            org_slug: orgSlug,
            publisher_key: pubMeta,
            ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
            dsa_kid_hex: parsed.dsa_kid_hex,
            slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
            slh_kid_hex: parsed.slh_kid_hex,
            key_version: newKeyVersion,
            ...(bundleAllowed ? { offline_bundle_b64: bundleOut } : { bundle_suppressed: true }),
          };
        }

        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
        const slug = validatePublisherSlug(args.slug, 'slug');
        const publisherKeyId = args.publisherKeyId !== undefined && args.publisherKeyId !== null && args.publisherKeyId !== ''
          ? validatePublisherId(args.publisherKeyId, 'publisherKeyId')
          : `pk:${orgSlug}:${slug}`;
        const api = getCryptoApi();
        const listData = await authoritativeJsonFetch(listPath, {
          method: 'GET',
          headers: authCtx.headers,
          refreshHeaders: authCtx.refreshHeaders,
          errorCode: 'publisher_keys_fetch_failed',
          label: 'authoritative organization owners listing',
        });
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
        if (!Array.isArray(listData?.owners) || listData.owners.length === 0) {
          throw makeVaultError('no_eligible_owners', 'No active unlocked organization owners with ML-KEM-1024 public keys found.', { errno: 'EACCES', status: 409 });
        }
        const ownerId = typeof listData.owner_id === 'string' && listData.owner_id.trim()
          ? validatePublisherId(listData.owner_id, 'owner_id')
          : `org:${orgSlug}`;
        const rawOwnerRecipients = listData.owners.map(o => ({
          ...(Number.isInteger(o?.uid) && o.uid >= 0 ? { uid: o.uid } : {}),
          kem_kid_hex: o?.kem_kid_hex,
          kem_pk_b64: (typeof o?.kem_pk_b64 === 'string' && o.kem_pk_b64) ? o.kem_pk_b64 : o?.ml_kem_1024_pk_b64,
        }));
        const normalizedRecipients = await validateKemRecipients(
          rawOwnerRecipients,
          api,
          'vault_generate_publisher_key',
          { requireDeclaredKid: true },
        );
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
        const mod = await loadPqcAuth();
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
        if (typeof mod?.wasm_generate_publisher_key_wrapped !== 'function') {
          throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_generate_publisher_key_wrapped.', { errno: 'ENOSYS' });
        }
        const dsaSeed = trackTransientBuffer(new Uint8Array(ML_DSA_87_SEED_BYTES));
        dsaSeed.set(custody.bundleBytes.subarray(ML_KEM_1024_SEED_BYTES, VAULT_BUNDLE_BYTES));
        try {
          let rawOut;
          try {
            rawOut = mod.wasm_generate_publisher_key_wrapped(
              publisherKeyId,
              ownerId,
              1,
              JSON.stringify(normalizedRecipients),
              dsaSeed,
            );
          } catch (err) {
            assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
            throw makeVaultError('publisher_key_failed', `Wrapped publisher key generation failed: ${String(err?.message ?? err)}`, { errno: 'EIO' });
          }
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
          const parsed = parseAndValidateWrappedPublisherOutput(rawOut, normalizedRecipients.length, 'wasm_generate_publisher_key_wrapped');
          const createResp = await authoritativeJsonFetch(listPath, {
            method: 'POST',
            headers: authCtx.headers,
            refreshHeaders: authCtx.refreshHeaders,
            body: {
              publisher_key_id: publisherKeyId,
              slug,
              custody_mode: 'wrapped',
              ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
              slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
              dsa_kid_hex: parsed.dsa_kid_hex,
              slh_kid_hex: parsed.slh_kid_hex,
              key_version: 1,
              wraps: parsed.wraps,
            },
            errorCode: 'publisher_key_create_failed',
            label: 'wrapped publisher key registration',
          });
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key generation');
          const pubMeta = validateAndSanitizePublisherKeyResponse(
            createResp?.publisher_key,
            {
              expectedId: publisherKeyId,
              expectedOwnerId: ownerId,
              expectedSlug: slug,
              expectedCustodyMode: 'wrapped',
              expectedKeyVersion: 1,
              expectedDsaKid: parsed.dsa_kid_hex,
              expectedSlhKid: parsed.slh_kid_hex,
              mlDsaPkB64: parsed.ml_dsa_87_pk_b64,
              slhDsaPkB64: parsed.slh_dsa_sha2_256s_pk_b64,
            },
          );
          // B1 invariant: NEVER return raw signed envelopes (`wraps` / `my_wrap`) to page JS!
          return {
            workerAck: true,
            committed: true,
            org_slug: orgSlug,
            publisher_key: pubMeta,
            recipient_count: parsed.wraps.length,
            ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
            dsa_kid_hex: parsed.dsa_kid_hex,
            slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
            slh_kid_hex: parsed.slh_kid_hex,
          };
        } finally {
          releaseTransientBuffer(dsaSeed);
        }
      } finally {
        await authCtx.release();
      }
    }

    if (type === 'vault_rewrap_publisher_key') {
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      ) {
        throw makeVaultError('vault_locked', 'Vault is locked; cannot rewrap publisher key.', { errno: 'EACCES' });
      }
      assertAllowedRpcKeys(
        args,
        new Set(['orgSlug', 'publisherKeyId', 'forceFreshKeys']),
        'vault_rewrap_publisher_key',
      );
      const orgSlug = validateSafePathSegment(args.orgSlug, 'orgSlug', 64);
      const publisherKeyId = validatePublisherId(args.publisherKeyId, 'publisherKeyId');
      const forceFreshKeys = args.forceFreshKeys === true;
      if (args.forceFreshKeys !== undefined && typeof args.forceFreshKeys !== 'boolean') {
        throw makeVaultError('invalid_argument', 'vault_rewrap_publisher_key forceFreshKeys must be a boolean.', { errno: 'EINVAL' });
      }
      const api = getCryptoApi();
      const startEpoch = custodyEpoch;
      const startLockEpoch = lockEpoch;
      const authCtx = await resolveScopedAuthHeaders({
        kind: 'cloud_control',
        internalCtx,
        requireProcessToken: Number.isInteger(internalCtx?.pid),
      });
      const listPath = `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`;
      try {
      const listData = await authoritativeJsonFetch(listPath, {
        method: 'GET',
        headers: authCtx.headers,
        refreshHeaders: authCtx.refreshHeaders,
        errorCode: 'publisher_keys_fetch_failed',
        label: 'publisher keys listing',
      });
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
      const keys = Array.isArray(listData?.publisher_keys) ? listData.publisher_keys : null;
      if (!keys) {
        throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher keys response is missing publisher_keys[].', { errno: 'EIO' });
      }
      const target = keys.find(k => k?.id === publisherKeyId);
      if (!target || typeof target !== 'object') {
        throw makeVaultError('publisher_key_not_found', 'Publisher key not found in this organization.', { errno: 'ENOENT', status: 404 });
      }
      if (target.status !== 'active' || target.revoked_at) {
        throw makeVaultError('publisher_key_revoked', 'Cannot rotate a revoked publisher key.', { errno: 'ESTALE', status: 409 });
      }
      if (target.custody_mode !== 'wrapped') {
        throw makeVaultError('invalid_argument', 'vault_rewrap_publisher_key only supports wrapped publisher keys.', { errno: 'EINVAL' });
      }
      const ownerId = validatePublisherId(target.owner_id, 'owner_id');
      const currentVersion = Number(target.key_version);
      if (!Number.isInteger(currentVersion) || currentVersion < 1 || currentVersion >= 0xffffffff) {
        throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher key has invalid key_version.', { errno: 'EIO' });
      }
      const newKeyVersion = currentVersion + 1;
      if (typeof target.dsa_kid_hex !== 'string' || !HEX96.test(target.dsa_kid_hex) || typeof target.slh_kid_hex !== 'string' || !HEX96.test(target.slh_kid_hex)) {
        throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher key is missing valid dual key IDs.', { errno: 'EIO' });
      }
      if (!Array.isArray(listData.owners) || listData.owners.length === 0) {
        throw makeVaultError('no_eligible_owners', 'No active unlocked organization owners with ML-KEM-1024 public keys found.', { errno: 'EACCES', status: 409 });
      }
      const rawOwnerRecipients = listData.owners.map(o => ({
        ...(Number.isInteger(o?.uid) && o.uid >= 0 ? { uid: o.uid } : {}),
        kem_kid_hex: o?.kem_kid_hex,
        kem_pk_b64: (typeof o?.kem_pk_b64 === 'string' && o.kem_pk_b64) ? o.kem_pk_b64 : o?.ml_kem_1024_pk_b64,
      }));
      const normalizedRecipients = await validateKemRecipients(
        rawOwnerRecipients,
        api,
        'vault_rewrap_publisher_key',
        { requireDeclaredKid: true },
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');

      const needsFreshKeys = Boolean(target.rotation_required) || forceFreshKeys;
      const mod = await loadPqcAuth();
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
      const dsaSeed = trackTransientBuffer(new Uint8Array(ML_DSA_87_SEED_BYTES));
      dsaSeed.set(custody.bundleBytes.subarray(ML_KEM_1024_SEED_BYTES, VAULT_BUNDLE_BYTES));
      let kemSeed = null;
      try {
        let parsed;
        let postBody;
        if (needsFreshKeys) {
          // Phase 2 (#133): when `rotation_required` is set (e.g. after owner removal), generate
          // FRESH dual `ML-DSA-87 + SLH-DSA-SHA2-256s` keys so removed owners cannot keep signing!
          if (typeof mod?.wasm_generate_publisher_key_wrapped !== 'function') {
            throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_generate_publisher_key_wrapped.', { errno: 'ENOSYS' });
          }
          let rawOut;
          try {
            rawOut = mod.wasm_generate_publisher_key_wrapped(
              publisherKeyId,
              ownerId,
              newKeyVersion,
              JSON.stringify(normalizedRecipients),
              dsaSeed,
            );
          } catch (err) {
            assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rotation');
            throw makeVaultError('publisher_key_failed', `Fresh wrapped publisher key rotation failed: ${String(err?.message ?? err)}`, { errno: 'EIO' });
          }
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rotation');
          parsed = parseAndValidateWrappedPublisherOutput(rawOut, normalizedRecipients.length, 'wasm_generate_publisher_key_wrapped');
          if (parsed.dsa_kid_hex === target.dsa_kid_hex || parsed.slh_kid_hex === target.slh_kid_hex) {
            throw makeVaultError('publisher_key_failed', 'Fresh publisher key rotation failed to replace both dual signing keys.', { errno: 'EIO' });
          }
          postBody = {
            key_version: newKeyVersion,
            ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
            slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
            dsa_kid_hex: parsed.dsa_kid_hex,
            slh_kid_hex: parsed.slh_kid_hex,
            wraps: parsed.wraps,
          };
        } else {
          if (!target.my_wrap) {
            throw makeVaultError('missing_publisher_wrap', 'You do not hold an active owner wrap for this publisher key.', { errno: 'EACCES', status: 403 });
          }
          const { wrapJson: currentWrapJson, parsed: currentWrap } = normalizePublisherWrapArg(target.my_wrap);
          if (currentWrap.recipient_kem_kid_hex && currentWrap.recipient_kem_kid_hex !== custody.recipientKidHex) {
            throw makeVaultError('missing_publisher_wrap', 'Publisher key wrap does not match active unlocked ML-KEM-1024 key.', { errno: 'EACCES', status: 403 });
          }
          let recipientEk;
          try {
            recipientEk = decodeBase64Url(custody.mlKem1024PkB64);
          } catch {
            throw makeVaultError('vault_locked', 'Active vault custody lacks a valid ML-KEM-1024 public key.', { errno: 'EACCES' });
          }
          if (recipientEk.byteLength !== ML_KEM_1024_PK_BYTES) {
            throw makeVaultError('vault_locked', 'Active vault custody ML-KEM-1024 public key has invalid length.', { errno: 'EACCES' });
          }
          const expectedGranterVk = await resolveAuthoritativePublisherGranterVk(
            currentWrap.granter_dsa_kid_hex,
            listData.granters,
            listData.owners,
            api,
          );
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
          if (typeof mod?.wasm_rewrap_publisher_key !== 'function') {
            throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_rewrap_publisher_key.', { errno: 'ENOSYS' });
          }
          kemSeed = trackTransientBuffer(new Uint8Array(ML_KEM_1024_SEED_BYTES));
          kemSeed.set(custody.bundleBytes.subarray(0, ML_KEM_1024_SEED_BYTES));
          let rawOut;
          try {
            rawOut = mod.wasm_rewrap_publisher_key(
              currentWrapJson,
              publisherKeyId,
              ownerId,
              currentVersion,
              newKeyVersion,
              JSON.stringify(normalizedRecipients),
              kemSeed,
              recipientEk,
              expectedGranterVk,
              dsaSeed,
            );
          } catch (err) {
            assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
            throw makeVaultError('publisher_key_rewrap_failed', `Publisher key rewrap failed: ${String(err?.message ?? err)}`, { errno: 'EACCES' });
          }
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
          parsed = parseAndValidateWrappedPublisherOutput(rawOut, normalizedRecipients.length, 'wasm_rewrap_publisher_key');
          if (parsed.dsa_kid_hex !== target.dsa_kid_hex || parsed.slh_kid_hex !== target.slh_kid_hex) {
            throw makeVaultError('publisher_key_rewrap_failed', 'Re-wrapped publisher key dual KIDs do not match authoritative record.', { errno: 'EIO' });
          }
          postBody = {
            key_version: newKeyVersion,
            wraps: parsed.wraps,
          };
        }

        const rotatePath = `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys/${encodeURIComponent(publisherKeyId)}/rotate`;
        const rotResp = await authoritativeJsonFetch(rotatePath, {
          method: 'POST',
          headers: authCtx.headers,
          refreshHeaders: authCtx.refreshHeaders,
          body: postBody,
          errorCode: 'publisher_key_rotate_failed',
          label: 'publisher key rotation commit',
        });
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'publisher key rewrap');
        if (rotResp?.publisher_key !== undefined) {
          validateAndSanitizePublisherKeyResponse(rotResp.publisher_key, {
            expectedId: publisherKeyId,
            expectedOwnerId: ownerId,
            expectedSlug: typeof target.slug === 'string' && target.slug ? target.slug : publisherKeyId,
            expectedCustodyMode: 'wrapped',
            expectedKeyVersion: newKeyVersion,
            expectedDsaKid: parsed.dsa_kid_hex,
            expectedSlhKid: parsed.slh_kid_hex,
            mlDsaPkB64: parsed.ml_dsa_87_pk_b64,
            slhDsaPkB64: parsed.slh_dsa_sha2_256s_pk_b64,
          });
        }
        // Never return raw wrapped envelopes (`wraps`) to page JS!
        return {
          workerAck: true,
          committed: true,
          org_slug: orgSlug,
          publisher_key_id: publisherKeyId,
          slug: typeof target.slug === 'string' && target.slug ? target.slug : publisherKeyId,
          owner_id: ownerId,
          ml_dsa_87_pk_b64: parsed.ml_dsa_87_pk_b64,
          dsa_kid_hex: parsed.dsa_kid_hex,
          slh_dsa_sha2_256s_pk_b64: parsed.slh_dsa_sha2_256s_pk_b64,
          slh_kid_hex: parsed.slh_kid_hex,
          key_version: newKeyVersion,
          replaced_pubkeys: needsFreshKeys,
          recipient_count: parsed.wraps.length,
        };
      } finally {
        releaseTransientBuffer(kemSeed);
        releaseTransientBuffer(dsaSeed);
      }
      } finally {
        await authCtx.release();
      }
    }

    if (type === 'vault_sign_publisher_dual') {
      // Phase 3 (#134): Capture lock & custody epochs synchronously at RPC entry BEFORE any `await`,
      // mirroring `vault_generate_publisher_key` (H15).
      const startLockEpoch = lockEpoch;
      const startEpoch = custodyEpoch;
      assertAllowedRpcKeys(args, CATALOG_PUBLISH_RPC_KEYS, 'vault_sign_publisher_dual');
      const params = validateCatalogPublishArgs(args);
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      ) {
        throw makeVaultError('vault_locked', 'Vault is locked; cannot dual-sign catalog DDI.', { errno: 'EACCES' });
      }
      const api = getCryptoApi();
      const authCtx = await resolveScopedAuthHeaders({
        kind: 'cloud_control',
        internalCtx,
        requireProcessToken: Number.isInteger(internalCtx?.pid),
      });
      try {
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
        const listPath = `/api/cloud/orgs/${encodeURIComponent(params.orgSlug)}/publisher-keys`;
        const listData = await authoritativeJsonFetch(listPath, {
          method: 'GET',
          headers: authCtx.headers,
          refreshHeaders: authCtx.refreshHeaders,
          errorCode: 'publisher_keys_fetch_failed',
          label: 'publisher keys listing',
        });
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
        const keys = Array.isArray(listData?.publisher_keys) ? listData.publisher_keys : null;
        if (!keys) {
          throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher keys response is missing publisher_keys[].', { errno: 'EIO' });
        }
        const target = keys.find(k => k?.id === params.publisherKeyId);
        if (!target || typeof target !== 'object') {
          throw makeVaultError('publisher_key_not_found', 'Publisher key not found in this organization.', { errno: 'ENOENT', status: 404 });
        }
        if (target.status !== 'active' || target.revoked_at) {
          throw makeVaultError('publisher_key_revoked', 'Cannot sign with a revoked or inactive publisher key.', { errno: 'EACCES', status: 403 });
        }
        if (target.rotation_required) {
          throw makeVaultError('publisher_key_rotation_required', 'Publisher key requires rotation before publishing new artifacts.', { errno: 'ESTALE', status: 409 });
        }
        if (target.custody_mode !== 'wrapped') {
          throw makeVaultError('invalid_argument', 'Browser vault signing only supports wrapped publisher keys; use importctl --sign-key for offline_ci keys.', { errno: 'EINVAL' });
        }
        const ownerId = validatePublisherId(target.owner_id, 'owner_id');
        const keyEpoch = Number(target.key_version);
        if (!Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 0xffffffff) {
          throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher key has invalid key_version.', { errno: 'EIO' });
        }
        if (typeof target.dsa_kid_hex !== 'string' || !HEX96.test(target.dsa_kid_hex) || typeof target.slh_kid_hex !== 'string' || !HEX96.test(target.slh_kid_hex)) {
          throw makeVaultError('publisher_keys_invalid', 'Authoritative publisher key is missing valid dual key IDs.', { errno: 'EIO' });
        }
        if (params.scope === 'private' && !ownerId.startsWith('org:personal-')) {
          throw makeVaultError('invalid_argument', 'Private DDIs must be signed by a publisher key belonging to your personal workspace.', { errno: 'EACCES', status: 403 });
        }
        if (params.scope === 'org' && (ownerId.startsWith('org:personal-') || ownerId !== `org:${params.orgSlug}`)) {
          throw makeVaultError('invalid_argument', 'Organization DDIs must be signed by an active publisher key belonging to that organization.', { errno: 'EACCES', status: 403 });
        }
        if (!target.my_wrap) {
          throw makeVaultError('missing_publisher_wrap', 'You do not hold an active owner wrap for this publisher key.', { errno: 'EACCES', status: 403 });
        }
        const { wrapJson: currentWrapJson, parsed: currentWrap } = normalizePublisherWrapArg(target.my_wrap);
        if (currentWrap.recipient_kem_kid_hex && currentWrap.recipient_kem_kid_hex !== custody.recipientKidHex) {
          throw makeVaultError('missing_publisher_wrap', 'Publisher key wrap does not match active unlocked ML-KEM-1024 key.', { errno: 'EACCES', status: 403 });
        }
        const expectedGranterVk = await resolveAuthoritativePublisherGranterVk(
          currentWrap.granter_dsa_kid_hex,
          listData.granters,
          listData.owners,
          api,
        );
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');

        const publisher = params.scope === 'official_public' ? 'root' : ownerId;
        const encryptionMode = params.scope === 'official_public' ? 'public_unencrypted' : 'encrypted';
        const manifest = {
          schema_version: CATALOG_DDI_V4_SCHEMA_VERSION,
          publisher,
          scope: params.scope,
          kind: params.kind,
          slug: params.slug,
          version: params.version,
          publisher_key_id: params.publisherKeyId,
          key_epoch: keyEpoch,
          root_digest_sha384: params.rootDigestSha384,
          encryption_mode: encryptionMode,
          ...(params.ociRef !== null ? { oci_ref: params.ociRef } : {}),
          ...(params.volumeId !== null ? { volume_id: params.volumeId } : {}),
          ...(params.tenant !== null ? { tenant: params.tenant } : {}),
          ...(params.description !== null ? { description: params.description } : {}),
          ...(params.architecture !== null ? { architecture: params.architecture } : {}),
          ...(params.sizeBytes !== null ? { size_bytes: params.sizeBytes } : {}),
          created_at: Math.floor(getNow() / 1000),
        };
        const manifestJson = JSON.stringify(manifest);
        const manifestBytes = trackTransientBuffer(utf8.encode(manifestJson));
        let manifestDigest = null;
        let transcript = null;
        let kemSeed = null;
        let recipientEk = null;
        try {
          const digestBuf = await api.subtle.digest('SHA-384', manifestBytes);
          manifestDigest = trackTransientBuffer(new Uint8Array(digestBuf));
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
          transcript = trackTransientBuffer(buildCatalogDdiV4Transcript(manifest, manifestDigest));

          const mod = await loadPqcAuth();
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
          if (typeof mod?.wasm_sign_wrapped_publisher_dual !== 'function') {
            throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_sign_wrapped_publisher_dual.', { errno: 'ENOSYS' });
          }
          try {
            recipientEk = trackTransientBuffer(decodeBase64Url(custody.mlKem1024PkB64));
          } catch {
            throw makeVaultError('vault_locked', 'Active vault custody lacks a valid ML-KEM-1024 public key.', { errno: 'EACCES' });
          }
          if (recipientEk.byteLength !== ML_KEM_1024_PK_BYTES) {
            throw makeVaultError('vault_locked', 'Active vault custody ML-KEM-1024 public key has invalid length.', { errno: 'EACCES' });
          }
          kemSeed = trackTransientBuffer(new Uint8Array(ML_KEM_1024_SEED_BYTES));
          kemSeed.set(custody.bundleBytes.subarray(0, ML_KEM_1024_SEED_BYTES));

          let rawSigOut;
          try {
            rawSigOut = mod.wasm_sign_wrapped_publisher_dual(
              currentWrapJson,
              params.publisherKeyId,
              ownerId,
              keyEpoch,
              kemSeed,
              recipientEk,
              expectedGranterVk,
              transcript,
              CATALOG_DDI_V4_DOMAIN,
            );
          } catch (err) {
            assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
            throw makeVaultError('catalog_sign_failed', `Dual-signature catalog signing failed: ${String(err?.message ?? err)}`, { errno: 'EACCES' });
          }
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
          let sigOut;
          try {
            sigOut = typeof rawSigOut === 'string' ? JSON.parse(rawSigOut) : rawSigOut;
          } catch {
            throw makeVaultError('catalog_sign_failed', 'wasm_sign_wrapped_publisher_dual returned invalid JSON.', { errno: 'EIO' });
          }
          if (
            !sigOut || typeof sigOut !== 'object'
            || sigOut.dsa_kid_hex !== target.dsa_kid_hex
            || sigOut.slh_kid_hex !== target.slh_kid_hex
            || typeof sigOut.ml_dsa_87_sig_b64 !== 'string'
            || typeof sigOut.slh_dsa_sha2_256s_sig_b64 !== 'string'
          ) {
            throw makeVaultError('catalog_sign_failed', 'Dual-signature output failed publisher key ID parity check.', { errno: 'EIO' });
          }
          const mlSigRaw = decodeBase64Url(sigOut.ml_dsa_87_sig_b64);
          const slhSigRaw = decodeBase64Url(sigOut.slh_dsa_sha2_256s_sig_b64);
          if (mlSigRaw.byteLength !== ML_DSA_87_SIG_BYTES || slhSigRaw.byteLength !== SLH_DSA_SHA2_256S_SIG_BYTES) {
            throw makeVaultError('catalog_sign_failed', 'Dual-signature output has invalid ML-DSA-87 or SLH-DSA-SHA2-256s length.', { errno: 'EIO' });
          }

          const postBody = {
            publisher,
            scope: params.scope,
            kind: params.kind,
            slug: params.slug,
            version: params.version,
            publisher_key_id: params.publisherKeyId,
            key_epoch: keyEpoch,
            root_digest_sha384: params.rootDigestSha384,
            manifest_json: manifestJson,
            mldsa_sig_b64: sigOut.ml_dsa_87_sig_b64,
            slh_sig_b64: sigOut.slh_dsa_sha2_256s_sig_b64,
            ...(params.scope !== 'official_public' ? { org: params.orgSlug } : {}),
            ...(params.tenant !== null ? { tenant: params.tenant } : {}),
            ...(params.volumeId !== null ? { volume_id: params.volumeId } : {}),
            ...(params.ociRef !== null ? { oci_ref: params.ociRef } : {}),
            ...(params.delegationId !== null ? { delegation_id: params.delegationId } : {}),
            encryption_mode: encryptionMode,
          };
          const pubResp = await authoritativeJsonFetch('/api/cloud/catalog', {
            method: 'POST',
            headers: authCtx.headers,
            refreshHeaders: authCtx.refreshHeaders,
            body: postBody,
            errorCode: 'catalog_publish_failed',
            label: 'catalog DDI publish',
          });
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'catalog DDI dual-sign');
          const rawItem = pubResp?.item;
          if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
            throw makeVaultError('catalog_publish_failed', 'Authoritative catalog publish response is missing item.', { errno: 'EIO' });
          }
          if (
            rawItem.slug !== params.slug
            || rawItem.version !== params.version
            || rawItem.kind !== params.kind
            || rawItem.scope !== params.scope
            || rawItem.publisher_key_id !== params.publisherKeyId
            || Number(rawItem.key_epoch) !== keyEpoch
            || rawItem.root_digest_sha384 !== params.rootDigestSha384
            || rawItem.encryption_mode !== encryptionMode
          ) {
            throw makeVaultError('catalog_publish_failed', 'Catalog publish response failed server-echo binding verification.', { errno: 'EIO' });
          }
          // Return ONLY non-secret public metadata (NEVER raw private keys, seeds, or wraps).
          return {
            workerAck: true,
            committed: true,
            item: {
              id: typeof rawItem.id === 'string' ? rawItem.id : '',
              slug: rawItem.slug,
              version: rawItem.version,
              kind: rawItem.kind,
              scope: rawItem.scope,
              publisher: typeof rawItem.publisher === 'string' ? rawItem.publisher : publisher,
              publisher_org_id: typeof rawItem.publisher_org_id === 'string' ? rawItem.publisher_org_id : ownerId,
              publisher_key_id: rawItem.publisher_key_id,
              key_epoch: keyEpoch,
              root_digest_sha384: rawItem.root_digest_sha384,
              manifest_sha384: typeof rawItem.manifest_sha384 === 'string' ? rawItem.manifest_sha384 : '',
              encryption_mode: encryptionMode,
              tenant: typeof rawItem.tenant === 'string' ? rawItem.tenant : params.tenant,
              volume_id: typeof rawItem.volume_id === 'string' ? rawItem.volume_id : params.volumeId,
              oci_ref: typeof rawItem.oci_ref === 'string' ? rawItem.oci_ref : params.ociRef,
              delegation_id: typeof rawItem.delegation_id === 'string' ? rawItem.delegation_id : params.delegationId,
              created_at: Number.isFinite(Number(rawItem.created_at)) ? Number(rawItem.created_at) : null,
              revoked: Boolean(rawItem.revoked),
              dsa_kid_hex: target.dsa_kid_hex,
              slh_kid_hex: target.slh_kid_hex,
            },
          };
        } finally {
          releaseTransientBuffer(kemSeed);
          releaseTransientBuffer(recipientEk);
          releaseTransientBuffer(transcript);
          releaseTransientBuffer(manifestDigest);
          releaseTransientBuffer(manifestBytes);
        }
      } finally {
        await authCtx.release();
      }
    }

    if (type === 'vault_approve_dek_request') {
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      ) {
        throw makeVaultError('vault_locked', 'Vault is locked; cannot approve volume DEK request.', { errno: 'EACCES' });
      }
      assertAllowedRpcKeys(
        args,
        new Set(['tenant', 'volumeId', 'requestId', 'expectedRequesterKemKidHex']),
        'vault_approve_dek_request',
      );
      const tenant = normalizeOptionalTenantArg(args.tenant);
      const volumeId = validateSafePathSegment(args.volumeId, 'volumeId', 128);
      const requestId = validateSafePathSegment(args.requestId, 'requestId', 128);
      const expectedReqKid = args.expectedRequesterKemKidHex === undefined || args.expectedRequesterKemKidHex === null || args.expectedRequesterKemKidHex === ''
        ? null
        : args.expectedRequesterKemKidHex;
      if (expectedReqKid !== null && (typeof expectedReqKid !== 'string' || !HEX96.test(expectedReqKid))) {
        throw makeVaultError('invalid_argument', 'expectedRequesterKemKidHex must be 96 lowercase hex chars.', { errno: 'EINVAL' });
      }

      const api = getCryptoApi();
      const startEpoch = custodyEpoch;
      const startLockEpoch = lockEpoch;
      // Phase 3 R3-H19: DEK-request listing, granter members-keys, and approval commit all hit
      // `/api/volumes/*`, which require an unstripped `volumes` scope credential (`ServiceMintKind::Volumes`).
      const authCtx = await resolveScopedAuthHeaders({
        kind: 'volumes',
        internalCtx,
        volumeId,
        tenant,
        requireProcessToken: Number.isInteger(internalCtx?.pid),
      });
      const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : '';
      try {
      const dekData = await authoritativeJsonFetch(
        `/api/volumes/${encodeURIComponent(volumeId)}/dek-requests${qs}`,
        {
          method: 'GET',
          headers: { ...authCtx.headers, 'X-OS-Volume': volumeId, ...(tenant ? { 'X-OS-Tenant': tenant } : {}) },
          refreshHeaders: authCtx.refreshHeaders,
          errorCode: 'dek_requests_fetch_failed',
          label: 'DEK requests listing',
        },
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');
      if (!dekData || typeof dekData !== 'object') {
        throw makeVaultError('dek_requests_invalid', 'Authoritative DEK requests response is invalid.', { errno: 'EIO' });
      }
      if (dekData.rekey_required === true) {
        throw makeVaultError(
          'rekey_required',
          'Volume requires DEK rotation before approving new access requests (rekey_required).',
          { errno: 'ESTALE', status: 412 },
        );
      }
      if (dekData.caller_can_approve === false) {
        throw makeVaultError(
          'forbidden',
          'Caller is not authorized to approve DEK requests for this volume.',
          { errno: 'EACCES', status: 403 },
        );
      }
      if (!dekData.caller_active_wrap) {
        throw makeVaultError(
          'missing_volume_wrap',
          'You do not hold an active DEK wrap for this volume at the current epoch.',
          { errno: 'EACCES', status: 403 },
        );
      }
      const { wrapJson, parsed: currentWrap } = normalizeDekWrapArg(dekData.caller_active_wrap, 'vault_approve_dek_request');
      if (currentWrap.recipient_kid_hex !== custody.recipientKidHex) {
        throw makeVaultError(
          'missing_volume_wrap',
          'Authoritative caller_active_wrap does not match the active unlocked ML-KEM-1024 key.',
          { errno: 'EACCES', status: 403 },
        );
      }
      if (dekData.key_epoch !== undefined && dekData.key_epoch !== null && Number(dekData.key_epoch) !== currentWrap.key_epoch) {
        throw makeVaultError('stale_wrap_epoch', 'caller_active_wrap epoch does not match authoritative volume key_epoch.', { errno: 'ESTALE' });
      }
      if (typeof dekData.origin_lineage_id_hex === 'string' && dekData.origin_lineage_id_hex && dekData.origin_lineage_id_hex !== currentWrap.origin_lineage_id_hex) {
        throw makeVaultError('stale_wrap_lineage', 'caller_active_wrap lineage does not match authoritative volume lineage.', { errno: 'ESTALE' });
      }
      const effectiveTenant = normalizeOptionalTenantArg(dekData.tenant ?? tenant);
      const rows = Array.isArray(dekData.requests) ? dekData.requests : [];
      const row = rows.find(r => r?.id === requestId);
      if (!row || typeof row !== 'object') {
        throw makeVaultError('dek_request_not_found', `Pending DEK request '${requestId}' was not found on volume '${volumeId}'.`, { errno: 'ENOENT', status: 404 });
      }
      if (row.status !== undefined && row.status !== 'pending') {
        throw makeVaultError('dek_request_not_pending', `DEK request '${requestId}' is already '${String(row.status)}'.`, { errno: 'ESTALE', status: 409 });
      }
      if (row.key_stale === true) {
        throw makeVaultError(
          'requester_key_stale',
          'Requester rotated identity keys after applying; ask them to submit a new DEK request.',
          { errno: 'ESTALE', status: 409 },
        );
      }
      const requesterKemKidHex = row.requester_kem_kid_hex;
      const requesterKemPkB64 = row.requester_kem_pk_b64;
      if (typeof requesterKemKidHex !== 'string' || !HEX96.test(requesterKemKidHex) || typeof requesterKemPkB64 !== 'string' || !requesterKemPkB64) {
        throw makeVaultError('invalid_requester_key', 'Authoritative DEK request lacks valid requester active ML-KEM-1024 public key.', { errno: 'EIO' });
      }
      if (expectedReqKid !== null && requesterKemKidHex !== expectedReqKid) {
        throw makeVaultError('requester_key_changed', 'Requester KEM key ID changed; refresh DEK requests and retry.', { errno: 'ESTALE', status: 409 });
      }
      let requesterEk;
      try {
        requesterEk = decodeBase64Url(requesterKemPkB64);
      } catch {
        throw makeVaultError('invalid_requester_key', 'Authoritative requester_kem_pk_b64 is not canonical base64url.', { errno: 'EIO' });
      }
      if (requesterEk.byteLength !== ML_KEM_1024_PK_BYTES) {
        throw makeVaultError('invalid_requester_key', `Authoritative requester_kem_pk_b64 must decode to ${ML_KEM_1024_PK_BYTES} bytes.`, { errno: 'EIO' });
      }
      const actualReqKid = await sha384Hex(requesterEk, api);
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');
      if (actualReqKid !== requesterKemKidHex) {
        throw makeVaultError('invalid_requester_key', 'Authoritative requester_kem_kid_hex does not match SHA-384(requester_kem_pk_b64).', { errno: 'EACCES' });
      }
      const expectedGranterVkB64 = await resolveAuthoritativeVolumeGranterVkB64(
        currentWrap.granter_kid_hex,
        volumeId,
        effectiveTenant,
        null,
        api,
        authCtx,
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');

      let dekBytes = null;
      let parsedNewWrap = null;
      let wrappedMeta = null;
      try {
        dekBytes = trackTransientBuffer(await unwrapVolumeDek({
          wrapJson,
          expectedGranterVkB64,
          expectedLineageIdHex: currentWrap.origin_lineage_id_hex,
          expectedKeyEpoch: currentWrap.key_epoch,
        }));
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');
        const wrapped = await wrapVolumeDek({
          dekBytes,
          originLineageIdHex: currentWrap.origin_lineage_id_hex,
          keyEpoch: currentWrap.key_epoch,
          recipientEkB64: requesterKemPkB64,
        });
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');
        parsedNewWrap = JSON.parse(wrapped.wrap_json);
        if (
          wrapped.recipient_kid_hex !== requesterKemKidHex
          || parsedNewWrap.dek_commit_b64 !== currentWrap.dek_commit_b64
        ) {
          throw makeVaultError('dek_wrap_failed', 'Approved DekWrapV2 failed recipient or dek_commit_b64 consistency check.', { errno: 'EIO' });
        }
        wrappedMeta = {
          recipient_kid_hex: wrapped.recipient_kid_hex,
          granter_kid_hex: wrapped.granter_kid_hex,
          origin_lineage_id: wrapped.origin_lineage_id,
          key_epoch: wrapped.key_epoch,
        };
      } finally {
        releaseTransientBuffer(dekBytes);
      }

      // Commit approval directly inside the vault Worker so raw `DekWrapV2` never crosses to page JS!
      const approveResp = await authoritativeJsonFetch(
        `/api/volumes/${encodeURIComponent(volumeId)}/dek-requests/${encodeURIComponent(requestId)}/approve`,
        {
          method: 'POST',
          headers: { ...authCtx.headers, 'X-OS-Volume': volumeId, ...(effectiveTenant ? { 'X-OS-Tenant': effectiveTenant } : {}) },
          refreshHeaders: authCtx.refreshHeaders,
          body: {
            ...(effectiveTenant ? { tenant: effectiveTenant } : {}),
            wrap: parsedNewWrap,
          },
          errorCode: 'dek_approve_failed',
          label: 'DEK request approval commit',
        },
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'DEK request approval');
      return {
        workerAck: true,
        committed: true,
        ...(effectiveTenant ? { tenant: effectiveTenant } : {}),
        volume_id: volumeId,
        request_id: requestId,
        ...(typeof row.username === 'string' && row.username ? { requester_username: row.username } : {}),
        recipient_kid_hex: wrappedMeta.recipient_kid_hex,
        granter_kid_hex: wrappedMeta.granter_kid_hex,
        origin_lineage_id: wrappedMeta.origin_lineage_id,
        key_epoch: wrappedMeta.key_epoch,
        request: sanitizeDekRequestMeta(approveResp?.request),
      };
      } finally {
        await authCtx.release();
      }
    }

    if (type === 'vault_rotate_volume_dek') {
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      ) {
        throw makeVaultError('vault_locked', 'Vault is locked; cannot rotate volume DEK.', { errno: 'EACCES' });
      }
      assertAllowedRpcKeys(
        args,
        new Set(['tenant', 'volumeId']),
        'vault_rotate_volume_dek',
      );
      const tenant = normalizeOptionalTenantArg(args.tenant);
      const volumeId = validateSafePathSegment(args.volumeId, 'volumeId', 128);
      const api = getCryptoApi();
      const startEpoch = custodyEpoch;
      const startLockEpoch = lockEpoch;
      // H13: `/api/volumes/rpc` unconditionally requires `X-Process-Token` + `X-OS-Instance`
      // (and `X-OS-Expected-Uid` when bound to a cloud UID). Obtain a volume-scoped kernel
      // credential before making any directory or RPC requests and release it in `finally`.
      const volAuthCtx = await resolveScopedAuthHeaders({
        kind: 'volumes',
        internalCtx,
        volumeId,
        tenant,
        requireProcessToken: true,
      });
      const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : '';
      const mkQ = new URLSearchParams({ volume: volumeId });
      if (tenant) mkQ.set('tenant', tenant);
      try {
      const [dekData, mkData] = await Promise.all([
        authoritativeJsonFetch(
          `/api/volumes/${encodeURIComponent(volumeId)}/dek-requests${qs}`,
          {
            method: 'GET',
            headers: { ...volAuthCtx.headers, 'X-OS-Volume': volumeId, ...(tenant ? { 'X-OS-Tenant': tenant } : {}) },
            refreshHeaders: volAuthCtx.refreshHeaders,
            errorCode: 'dek_requests_fetch_failed',
            label: 'DEK requests listing',
          },
        ),
        authoritativeJsonFetch(
          `/api/volumes/members-keys?${mkQ.toString()}`,
          {
            method: 'GET',
            headers: { ...volAuthCtx.headers, 'X-OS-Volume': volumeId, ...(tenant ? { 'X-OS-Tenant': tenant } : {}) },
            refreshHeaders: volAuthCtx.refreshHeaders,
            errorCode: 'members_keys_fetch_failed',
            label: 'approved volume members-keys directory',
          },
        ),
      ]);
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
      if (!dekData?.caller_active_wrap) {
        throw makeVaultError(
          'missing_volume_wrap',
          'You do not hold an active DEK wrap for this volume at the current epoch.',
          { errno: 'EACCES', status: 403 },
        );
      }
      const dekTenant = normalizeOptionalTenantArg(dekData.tenant);
      const mkTenant = normalizeOptionalTenantArg(mkData?.tenant);
      if (dekTenant && mkTenant && dekTenant !== mkTenant) {
        throw makeVaultError('tenant_mismatch', 'Authoritative tenant mismatch between dek-requests and members-keys.', { errno: 'EIO' });
      }
      const effectiveTenant = dekTenant ?? mkTenant ?? tenant;
      const { wrapJson, parsed: currentWrap } = normalizeDekWrapArg(dekData.caller_active_wrap, 'vault_rotate_volume_dek');
      if (currentWrap.recipient_kid_hex !== custody.recipientKidHex) {
        throw makeVaultError(
          'missing_volume_wrap',
          'Authoritative caller_active_wrap does not match active unlocked ML-KEM-1024 key.',
          { errno: 'EACCES', status: 403 },
        );
      }
      const dekEpoch = dekData.key_epoch !== undefined && dekData.key_epoch !== null
        ? Number(dekData.key_epoch)
        : currentWrap.key_epoch;
      if (!Number.isInteger(dekEpoch) || dekEpoch !== currentWrap.key_epoch) {
        throw makeVaultError('stale_wrap_epoch', 'caller_active_wrap epoch does not match authoritative volume key_epoch.', { errno: 'ESTALE' });
      }
      if (typeof dekData.origin_lineage_id_hex === 'string' && dekData.origin_lineage_id_hex && dekData.origin_lineage_id_hex !== currentWrap.origin_lineage_id_hex) {
        throw makeVaultError('stale_wrap_lineage', 'caller_active_wrap lineage does not match authoritative volume lineage.', { errno: 'ESTALE' });
      }
      if (!Array.isArray(mkData?.members) || mkData.members.length === 0) {
        throw makeVaultError('no_approved_holders', 'Server returned zero approved active wrap holders for DEK rotation.', { errno: 'EACCES', status: 409 });
      }
      const eligibleMembers = [];
      for (const m of mkData.members) {
        if (!m || typeof m !== 'object') {
          throw makeVaultError('members_keys_invalid', 'Authoritative members-keys contains malformed entry.', { errno: 'EIO' });
        }
        if (m.revoked === true || m.pending_rotation_handoff === true) continue;
        eligibleMembers.push({
          ...(Number.isInteger(m.uid) && m.uid >= 0 ? { uid: m.uid } : {}),
          kem_kid_hex: m.kem_kid_hex,
          kem_pk_b64: (typeof m.kem_pk_b64 === 'string' && m.kem_pk_b64) ? m.kem_pk_b64 : m.ml_kem_1024_pk_b64,
        });
      }
      if (eligibleMembers.length === 0) {
        throw makeVaultError('no_approved_holders', 'Server returned zero non-revoked approved wrap holders for DEK rotation.', { errno: 'EACCES', status: 409 });
      }
      const normalizedRecipients = await validateKemRecipients(
        eligibleMembers,
        api,
        'vault_rotate_volume_dek',
        { requireDeclaredKid: true },
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
      if (!normalizedRecipients.some(r => r.kem_kid_hex === custody.recipientKidHex)) {
        throw makeVaultError(
          'caller_not_approved_holder',
          'Active unlocked identity is not present in authoritative approved wrap holders for this volume.',
          { errno: 'EACCES', status: 403 },
        );
      }

      const callVolumeRpc = (call, label) => authoritativeJsonFetch('/api/volumes/rpc', {
        method: 'POST',
        headers: {
          ...volAuthCtx.headers,
          'X-OS-Volume': volumeId,
          ...(effectiveTenant ? { 'X-OS-Tenant': effectiveTenant } : {}),
        },
        refreshHeaders: volAuthCtx.refreshHeaders,
        body: { version: 2, volume: volumeId, call },
        errorCode: 'volume_rpc_failed',
        label,
      });

      // Phase 2 (#133): FAIL LOUDLY if `get_dek_wraps` fails or returns an unrecognized shape
      // so we NEVER advance `key_epoch` while silently dropping historical `COWK` v2 epochs!
      const wrapsResp = await callVolumeRpc(
        { op: 'get_dek_wraps', recipient_kid_hex: custody.recipientKidHex },
        'get_dek_wraps historical keyring fetch',
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
      const dekWrapsPayload = wrapsResp?.dek_wraps;
      if (
        !dekWrapsPayload || typeof dekWrapsPayload !== 'object'
        || !dekWrapsPayload.meta || typeof dekWrapsPayload.meta !== 'object'
        || !Array.isArray(dekWrapsPayload.wraps)
      ) {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Unrecognized get_dek_wraps response shape for volume '${volumeId}'; aborting DEK rotation to preserve historical keyring.`,
          { errno: 'EIO' },
        );
      }
      const rawKeyring = dekWrapsPayload.sealed_keyring;
      let existingSealed = null;
      if (rawKeyring !== undefined && rawKeyring !== null) {
        if (!Array.isArray(rawKeyring)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Malformed sealed_keyring in get_dek_wraps response for volume '${volumeId}'.`,
            { errno: 'EIO' },
          );
        }
        if (rawKeyring.length > COWK_MAX_BYTES) {
          throw makeVaultError(
            'keyring_too_large',
            `Existing sealed_keyring for volume '${volumeId}' exceeds limit.`,
            { errno: 'E2BIG' },
          );
        }
        const buf = new Uint8Array(rawKeyring.length);
        for (let i = 0; i < rawKeyring.length; i++) {
          const b = rawKeyring[i];
          if (!Number.isInteger(b) || b < 0 || b > 255) {
            throw makeVaultError(
              'keyring_fetch_invalid',
              `Invalid byte in sealed_keyring for volume '${volumeId}'.`,
              { errno: 'EIO' },
            );
          }
          buf[i] = b;
        }
        if (buf.byteLength > 0) existingSealed = buf;
      }
      // H16: Fail closed on ANY missing/malformed encryption metadata or lineage fields —
      // NEVER default missing `meta.key_epoch` or `meta.min_write_epoch`!
      const rawMeta = dekWrapsPayload.meta;
      if (Array.isArray(rawMeta)) {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Malformed get_dek_wraps meta for volume '${volumeId}'.`,
          { errno: 'EIO' },
        );
      }
      if (rawMeta.mode !== 'encrypted') {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Volume '${volumeId}' get_dek_wraps meta.mode must be 'encrypted' (got '${String(rawMeta.mode)}').`,
          { errno: 'EIO' },
        );
      }
      if (typeof rawMeta.origin_lineage_id !== 'string' || !HEX32.test(rawMeta.origin_lineage_id) || rawMeta.origin_lineage_id === HEX32_ZERO) {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Volume '${volumeId}' get_dek_wraps meta.origin_lineage_id is missing or malformed.`,
          { errno: 'EIO' },
        );
      }
      if (rawMeta.origin_lineage_id !== currentWrap.origin_lineage_id_hex) {
        throw makeVaultError(
          'stale_wrap_lineage',
          `Volume '${volumeId}' origin_lineage_id changed concurrently during DEK rotation preparation.`,
          { errno: 'ESTALE' },
        );
      }
      if (
        typeof rawMeta.key_epoch !== 'number'
        || !Number.isInteger(rawMeta.key_epoch)
        || rawMeta.key_epoch < 1
        || rawMeta.key_epoch > 0xffffffff
      ) {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Volume '${volumeId}' get_dek_wraps meta.key_epoch is missing or invalid; aborting DEK rotation.`,
          { errno: 'EIO' },
        );
      }
      if (
        typeof rawMeta.min_write_epoch !== 'number'
        || !Number.isInteger(rawMeta.min_write_epoch)
        || rawMeta.min_write_epoch < 1
        || rawMeta.min_write_epoch > 0xffffffff
      ) {
        throw makeVaultError(
          'keyring_fetch_invalid',
          `Volume '${volumeId}' get_dek_wraps meta.min_write_epoch is missing or invalid; aborting DEK rotation.`,
          { errno: 'EIO' },
        );
      }
      const metaEpoch = rawMeta.key_epoch;
      const minWriteEpoch = rawMeta.min_write_epoch;
      if (metaEpoch !== currentWrap.key_epoch) {
        throw makeVaultError(
          'stale_wrap_epoch',
          `Volume '${volumeId}' key_epoch changed concurrently during DEK rotation preparation.`,
          { errno: 'ESTALE' },
        );
      }
      const newKeyEpoch = Math.max(currentWrap.key_epoch + 1, minWriteEpoch);
      if (!Number.isInteger(newKeyEpoch) || newKeyEpoch <= currentWrap.key_epoch || newKeyEpoch > 0xffffffff) {
        throw makeVaultError('invalid_argument', `Volume '${volumeId}' new_key_epoch overflow.`, { errno: 'ENOSPC' });
      }
      const allowedLineages = new Set([currentWrap.origin_lineage_id_hex]);
      if (rawMeta.ancestor_lineages !== undefined) {
        if (!Array.isArray(rawMeta.ancestor_lineages)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps meta.ancestor_lineages must be an array when present.`,
            { errno: 'EIO' },
          );
        }
        for (const anc of rawMeta.ancestor_lineages) {
          if (typeof anc !== 'string' || !HEX32.test(anc) || anc === HEX32_ZERO) {
            throw makeVaultError(
              'keyring_fetch_invalid',
              `Volume '${volumeId}' get_dek_wraps meta.ancestor_lineages contains a malformed lineage ID.`,
              { errno: 'EIO' },
            );
          }
          allowedLineages.add(anc);
        }
      }
      // H16: Validate EVERY returned wrap row up front — NEVER silently skip malformed or
      // unexpected historical wrap rows (which would risk dropping snapshot keys).
      const validatedHistWraps = [];
      for (let i = 0; i < dekWrapsPayload.wraps.length; i++) {
        const w = dekWrapsPayload.wraps[i];
        if (!w || typeof w !== 'object' || Array.isArray(w)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] is not an object; aborting DEK rotation.`,
            { errno: 'EIO' },
          );
        }
        if (typeof w.recipient_kid_hex !== 'string' || !HEX96.test(w.recipient_kid_hex)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has invalid recipient_kid_hex.`,
            { errno: 'EIO' },
          );
        }
        if (w.recipient_kid_hex !== custody.recipientKidHex) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] targets unexpected recipient '${w.recipient_kid_hex.slice(0, 16)}...'.`,
            { errno: 'EIO' },
          );
        }
        if (typeof w.origin_lineage_id !== 'string' || !HEX32.test(w.origin_lineage_id) || w.origin_lineage_id === HEX32_ZERO) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has invalid origin_lineage_id.`,
            { errno: 'EIO' },
          );
        }
        if (!allowedLineages.has(w.origin_lineage_id)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] references lineage '${w.origin_lineage_id}' outside declared meta lineage history.`,
            { errno: 'EIO' },
          );
        }
        if (
          typeof w.key_epoch !== 'number'
          || !Number.isInteger(w.key_epoch)
          || w.key_epoch < 1
          || w.key_epoch > 0xffffffff
        ) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has invalid key_epoch.`,
            { errno: 'EIO' },
          );
        }
        if (w.origin_lineage_id === currentWrap.origin_lineage_id_hex && w.key_epoch > currentWrap.key_epoch) {
          throw makeVaultError(
            'stale_wrap_epoch',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has key_epoch ${w.key_epoch} ahead of current epoch ${currentWrap.key_epoch}.`,
            { errno: 'ESTALE' },
          );
        }
        if (typeof w.granter_kid_hex !== 'string' || !HEX96.test(w.granter_kid_hex)) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has invalid granter_kid_hex.`,
            { errno: 'EIO' },
          );
        }
        if (typeof w.wrap_json !== 'string' || !w.wrap_json) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] is missing wrap_json.`,
            { errno: 'EIO' },
          );
        }
        // H10: Validate every historical wrap envelope structurally against its row metadata up front.
        let parsedHistWrap;
        try {
          parsedHistWrap = normalizeDekWrapArg(w.wrap_json, `vault_rotate_volume_dek wraps[${i}]`).parsed;
        } catch (err) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] has malformed wrap_json: ${String(err?.message ?? err)}`,
            { errno: 'EIO' },
          );
        }
        if (
          parsedHistWrap.origin_lineage_id_hex !== w.origin_lineage_id
          || parsedHistWrap.key_epoch !== w.key_epoch
          || parsedHistWrap.granter_kid_hex !== w.granter_kid_hex
          || parsedHistWrap.recipient_kid_hex !== w.recipient_kid_hex
        ) {
          throw makeVaultError(
            'keyring_fetch_invalid',
            `Volume '${volumeId}' get_dek_wraps wraps[${i}] envelope metadata disagrees with row metadata.`,
            { errno: 'EIO' },
          );
        }
        validatedHistWraps.push(w);
      }

      const expectedGranterVkB64 = await resolveAuthoritativeVolumeGranterVkB64(
        currentWrap.granter_kid_hex,
        volumeId,
        effectiveTenant,
        mkData,
        api,
      );
      assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');

      const localSecrets = [];
      const trackLocal = buf => {
        trackTransientBuffer(buf);
        localSecrets.push(buf);
        return buf;
      };
      let storedWraps = [];
      let sealedKeyringArray = [];
      let keyringEntryCount = 0;
      try {
        const curDek = trackLocal(await unwrapVolumeDek({
          wrapJson,
          expectedGranterVkB64,
          expectedLineageIdHex: currentWrap.origin_lineage_id_hex,
          expectedKeyEpoch: currentWrap.key_epoch,
        }));
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');

        const keyringMap = new Map();
        const addEntry = (lineageHex, epoch, dek) => {
          const k = `${lineageHex}:${epoch}`;
          const prev = keyringMap.get(k);
          if (prev) {
            if (!constantTimeEqual(prev.dekBytes, dek)) {
              throw makeVaultError('keyring_conflict', `Volume '${volumeId}' has conflicting DEKs for (${lineageHex}, epoch ${epoch}).`, { errno: 'EIO' });
            }
            return;
          }
          if (keyringMap.size >= COWK_MAX_ENTRIES) {
            throw makeVaultError('keyring_full', `Volume '${volumeId}' keyring exceeds ${COWK_MAX_ENTRIES} entries.`, { errno: 'ENOSPC' });
          }
          const copy = trackLocal(new Uint8Array(VOLUME_DEK_BYTES));
          copy.set(dek);
          keyringMap.set(k, { lineageHex, epoch, dekBytes: copy });
        };

        if (existingSealed && existingSealed.byteLength > 0) {
          let opened;
          try {
            opened = await openLineageKeyringV2(
              existingSealed,
              currentWrap.origin_lineage_id_hex,
              currentWrap.key_epoch,
              curDek,
              api,
            );
          } catch {
            throw makeVaultError('keyring_open_failed', `Failed to open existing COWK v2 sealed_keyring for volume '${volumeId}'.`, { errno: 'EIO' });
          }
          for (const entry of opened) trackLocal(entry.dekBytes);
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
          for (const entry of opened) addEntry(entry.lineageHex, entry.epoch, entry.dekBytes);
        }
        addEntry(currentWrap.origin_lineage_id_hex, currentWrap.key_epoch, curDek);

        // H10: Always validate, unwrap, and reconcile EVERY caller-owned historical wrap row
        // against `keyringMap` even when `existingSealed` is nonempty, aborting on malformed/forged
        // envelopes or DEK conflicts and preserving any missing historical `(lineage, epoch)` key.
        for (const w of validatedHistWraps) {
          const wLin = w.origin_lineage_id;
          const wEp = w.key_epoch;
          const wGranterVk = await resolveAuthoritativeVolumeGranterVkB64(
            w.granter_kid_hex,
            volumeId,
            effectiveTenant,
            mkData,
            api,
            volAuthCtx,
          );
          const histDek = trackLocal(await unwrapVolumeDek({
            wrapJson: w.wrap_json,
            expectedGranterVkB64: wGranterVk,
            expectedLineageIdHex: wLin,
            expectedKeyEpoch: wEp,
          }));
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
          addEntry(wLin, wEp, histDek);
        }

        const newDek = trackLocal(new Uint8Array(VOLUME_DEK_BYTES));
        api.getRandomValues(newDek);
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
        addEntry(currentWrap.origin_lineage_id_hex, newKeyEpoch, newDek);

        const sealedBytes = await sealLineageKeyringV2(
          Array.from(keyringMap.values()),
          currentWrap.origin_lineage_id_hex,
          newKeyEpoch,
          newDek,
          api,
        );
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
        keyringEntryCount = keyringMap.size;
        sealedKeyringArray = Array.from(sealedBytes);
        sealedBytes.fill(0);

        let expectedCommit = null;
        for (const r of normalizedRecipients) {
          const wrapped = await wrapVolumeDek({
            dekBytes: newDek,
            originLineageIdHex: currentWrap.origin_lineage_id_hex,
            keyEpoch: newKeyEpoch,
            recipientEkB64: r.kem_pk_b64,
          });
          assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
          if (wrapped.recipient_kid_hex !== r.kem_kid_hex) {
            throw makeVaultError('dek_wrap_failed', 'wrapVolumeDek emitted wrap for mismatched recipient.', { errno: 'EIO' });
          }
          const parsedWrap = JSON.parse(wrapped.wrap_json);
          if (typeof parsedWrap?.dek_commit_b64 !== 'string' || !parsedWrap.dek_commit_b64) {
            throw makeVaultError('dek_wrap_failed', 'wrapVolumeDek emitted wrap without dek_commit_b64.', { errno: 'EIO' });
          }
          if (expectedCommit === null) {
            expectedCommit = parsedWrap.dek_commit_b64;
          } else if (expectedCommit !== parsedWrap.dek_commit_b64) {
            throw makeVaultError('dek_wrap_failed', 'Inconsistent dek_commit_b64 across rotated wraps.', { errno: 'EIO' });
          }
          storedWraps.push({
            recipient_kid_hex: wrapped.recipient_kid_hex,
            granter_kid_hex: wrapped.granter_kid_hex,
            origin_lineage_id: wrapped.origin_lineage_id,
            key_epoch: wrapped.key_epoch,
            wrap_json: wrapped.wrap_json,
          });
        }
      } finally {
        for (const buf of localSecrets) {
          releaseTransientBuffer(buf);
        }
        localSecrets.length = 0;
      }

      // Commit `attach_rw` -> `rotate_key_epoch` -> `detach_rw` strictly inside the vault Worker
      // so raw wrapped keys and the `COWK` v2 sealed keyring NEVER leak back to page JS!
      let lease = null;
      try {
        const attached = await callVolumeRpc({ op: 'attach_rw', mode: 'exclusive' }, 'volume attach_rw');
        const head = attached?.attached?.head;
        if (!head || typeof head.incarnation !== 'number' || typeof head.fence !== 'number') {
          throw makeVaultError('attach_failed', 'Volume attach_rw returned no writer fence.', { errno: 'EIO' });
        }
        lease = { incarnation: head.incarnation, fence: head.fence };
        assertUnlockedSameEpoch(startEpoch, startLockEpoch, 'volume DEK rotation');
        const rotResp = await callVolumeRpc(
          {
            op: 'rotate_key_epoch',
            lease,
            update: {
              origin_lineage_id: currentWrap.origin_lineage_id_hex,
              new_key_epoch: newKeyEpoch,
              wraps: storedWraps,
              sealed_keyring: sealedKeyringArray,
            },
          },
          'volume rotate_key_epoch',
        );
        const committedMeta = rotResp?.encryption_meta;
        if (
          !committedMeta || typeof committedMeta !== 'object' || Array.isArray(committedMeta)
          || committedMeta.mode !== 'encrypted'
          || committedMeta.origin_lineage_id !== currentWrap.origin_lineage_id_hex
          || committedMeta.key_epoch !== newKeyEpoch
        ) {
          throw makeVaultError(
            'dek_rotate_commit_invalid',
            `Volume '${volumeId}' rotate_key_epoch did not return confirmed encryption_meta for epoch ${newKeyEpoch}.`,
            { errno: 'EIO' },
          );
        }
      } catch (err) {
        const detail = String(err?.message ?? err);
        if (err?.status === 409 && /cloud_session_changed/i.test(detail)) {
          throw makeVaultError('cloud_session_changed', 'cloud_session_changed', { errno: 'ESTALE', status: 409 });
        }
        if (err?.status === 409 || err?.errno === 'EBUSY' || /EBUSY/i.test(detail)) {
          throw makeVaultError(
            'volume_busy',
            `Volume ${volumeId} has an active writer lease elsewhere; unmount or let the writer commit epoch ${newKeyEpoch}.`,
            { errno: 'EBUSY', status: 409 },
          );
        }
        if (err?.code === 'vault_locked') throw err;
        throw makeVaultError(
          err?.code || 'dek_rotate_commit_failed',
          `Failed committing rotated DEK epoch ${newKeyEpoch} for ${volumeId}: ${detail}`,
          { errno: err?.errno || 'EIO', ...(err?.status ? { status: err.status } : {}) },
        );
      } finally {
        sealedKeyringArray.fill(0);
        if (lease) {
          await callVolumeRpc({ op: 'detach_rw', lease }, 'volume detach_rw').catch(() => {});
        }
      }

      return {
        workerAck: true,
        committed: true,
        ...(effectiveTenant ? { tenant: effectiveTenant } : {}),
        volume_id: volumeId,
        origin_lineage_id: currentWrap.origin_lineage_id_hex,
        newKeyEpoch,
        new_key_epoch: newKeyEpoch,
        recipient_count: storedWraps.length,
        keyring_entries: keyringEntryCount,
      };
      } finally {
        await volAuthCtx.release();
      }
    }

    throw Object.assign(new Error(`Unsupported vault RPC: ${type}`), { errno: 'ENOSYS' });
  }

  function assertUnlockedSameEpoch(startEpoch, startLockEpoch, label) {
    if (
      !custody
      || !(custody.bundleBytes instanceof Uint8Array)
      || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      || custodyEpoch !== startEpoch
      || lockEpoch !== startLockEpoch
    ) {
      throw makeVaultError('vault_locked', `Vault locked or custody epoch changed during ${label}.`, { errno: 'EACCES' });
    }
  }

  function validateCatalogPublishArgs(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw makeVaultError('invalid_argument', 'Catalog publish arguments must be an object.', { errno: 'EINVAL' });
    }
    const orgSlug = validateSafePathSegment(raw.orgSlug, 'orgSlug', 64);
    const publisherKeyId = typeof raw.publisherKeyId === 'string' ? raw.publisherKeyId : '';
    if (!CATALOG_PUBLISHER_KEY_ID_RE.test(publisherKeyId) || publisherKeyId === '.' || publisherKeyId === '..') {
      throw makeVaultError('invalid_argument', 'Invalid publisherKeyId for catalog dual-sign.', { errno: 'EINVAL' });
    }
    const scope = typeof raw.scope === 'string' ? raw.scope : '';
    if (!CATALOG_SCOPES.has(scope)) {
      throw makeVaultError('forbidden_scope', 'Only official_public, private, and org scopes are allowed (3rd-party public images are disabled).', { errno: 'EACCES', status: 403 });
    }
    const kind = typeof raw.kind === 'string' ? raw.kind : '';
    if (!DDI_KINDS.has(kind)) {
      throw makeVaultError('invalid_argument', 'kind must be one of rootfs, boot, sysext, confext, home.', { errno: 'EINVAL' });
    }
    const slug = typeof raw.slug === 'string' ? raw.slug : '';
    if (!DDI_SLUG_RE.test(slug)) {
      throw makeVaultError('invalid_argument', 'slug must be 1..=64 lowercase ASCII letters, digits, and hyphens.', { errno: 'EINVAL' });
    }
    const version = typeof raw.version === 'string' ? raw.version : '';
    if (!DDI_VERSION_RE.test(version) || version.includes('..')) {
      throw makeVaultError('invalid_argument', 'Invalid DDI version string.', { errno: 'EINVAL' });
    }
    const rootDigestSha384 = typeof raw.rootDigestSha384 === 'string' ? raw.rootDigestSha384.toLowerCase() : '';
    if (!HEX96.test(rootDigestSha384)) {
      throw makeVaultError('invalid_argument', 'rootDigestSha384 must be 96 lowercase hex characters.', { errno: 'EINVAL' });
    }
    const optStr = (val, label) => {
      if (val === undefined || val === null || val === '') return null;
      if (typeof val !== 'string') {
        throw makeVaultError('invalid_argument', `${label} must be a string.`, { errno: 'EINVAL' });
      }
      return val;
    };
    const tenant = optStr(raw.tenant, 'tenant');
    const volumeId = optStr(raw.volumeId, 'volumeId');
    if ((tenant === null) !== (volumeId === null)) {
      throw makeVaultError('invalid_argument', 'tenant and volumeId must both be specified or both omitted.', { errno: 'EINVAL' });
    }
    if (tenant !== null && !CATALOG_TENANT_RE.test(tenant)) {
      throw makeVaultError('invalid_argument', 'Invalid tenant identifier.', { errno: 'EINVAL' });
    }
    if (volumeId !== null && (!CATALOG_SIMPLE_ID_RE.test(volumeId) || volumeId === '.' || volumeId === '..')) {
      throw makeVaultError('invalid_argument', 'Invalid volumeId.', { errno: 'EINVAL' });
    }
    const ociRef = optStr(raw.ociRef, 'ociRef');
    if (ociRef !== null && (!CATALOG_OCI_REF_RE.test(ociRef) || ociRef.includes('..'))) {
      throw makeVaultError('invalid_argument', 'Invalid ociRef.', { errno: 'EINVAL' });
    }
    const delegationId = optStr(raw.delegationId, 'delegationId');
    if (delegationId !== null) {
      if (scope !== 'official_public') {
        throw makeVaultError('invalid_argument', 'delegationId is restricted strictly to official_public scope.', { errno: 'EACCES', status: 403 });
      }
      if (!CATALOG_SIMPLE_ID_RE.test(delegationId) || delegationId === '.' || delegationId === '..') {
        throw makeVaultError('invalid_argument', 'Invalid delegationId.', { errno: 'EINVAL' });
      }
    }
    const description = optStr(raw.description, 'description');
    if (description !== null && (description.length > 512 || /[\x00-\x1f\x7f]/.test(description))) {
      throw makeVaultError('invalid_argument', 'description must be at most 512 printable characters.', { errno: 'EINVAL' });
    }
    const architecture = optStr(raw.architecture, 'architecture');
    if (architecture !== null && (!CATALOG_SIMPLE_ID_RE.test(architecture) || architecture.length > 64)) {
      throw makeVaultError('invalid_argument', 'Invalid architecture.', { errno: 'EINVAL' });
    }
    let sizeBytes = null;
    if (raw.sizeBytes !== undefined && raw.sizeBytes !== null) {
      if (typeof raw.sizeBytes !== 'number' || !Number.isSafeInteger(raw.sizeBytes) || raw.sizeBytes < 0) {
        throw makeVaultError('invalid_argument', 'sizeBytes must be a non-negative integer.', { errno: 'EINVAL' });
      }
      sizeBytes = raw.sizeBytes;
    }
    return {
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
    };
  }

  function validatePublisherId(raw, label) {
    if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_PUBLISHER_ID_BYTES) {
      throw makeVaultError('invalid_argument', `${label} must be 1..=${MAX_PUBLISHER_ID_BYTES} printable ASCII chars.`, { errno: 'EINVAL' });
    }
    for (let i = 0; i < raw.length; i++) {
      const c = raw.charCodeAt(i);
      if (c < 0x21 || c > 0x7e) {
        throw makeVaultError('invalid_argument', `${label} contains invalid control or whitespace character.`, { errno: 'EINVAL' });
      }
    }
    return raw;
  }

  async function validateKemRecipients(rawRecipients, api, rpcName, { requireDeclaredKid = false } = {}) {
    if (!Array.isArray(rawRecipients) || rawRecipients.length === 0 || rawRecipients.length > MAX_PUBLISHER_WRAP_RECIPIENTS) {
      throw makeVaultError(
        'invalid_argument',
        `${rpcName} requires 1..=${MAX_PUBLISHER_WRAP_RECIPIENTS} recipients.`,
        { errno: 'EINVAL' },
      );
    }
    const seen = new Set();
    const out = [];
    for (const r of rawRecipients) {
      if (!r || typeof r !== 'object') {
        throw makeVaultError('invalid_argument', `${rpcName} contains malformed recipient entry.`, { errno: 'EINVAL' });
      }
      const ekB64 = typeof r.kem_pk_b64 === 'string' ? r.kem_pk_b64 : '';
      if (!ekB64) {
        throw makeVaultError('invalid_argument', `${rpcName} recipient is missing kem_pk_b64.`, { errno: 'EINVAL' });
      }
      let ekBytes;
      try {
        ekBytes = decodeBase64Url(ekB64);
      } catch {
        throw makeVaultError('invalid_argument', `${rpcName} recipient kem_pk_b64 must be canonical base64url.`, { errno: 'EINVAL' });
      }
      if (ekBytes.byteLength !== ML_KEM_1024_PK_BYTES) {
        throw makeVaultError('invalid_argument', `${rpcName} recipient kem_pk_b64 must decode to ${ML_KEM_1024_PK_BYTES} bytes.`, { errno: 'EINVAL' });
      }
      const actualKid = await sha384Hex(ekBytes, api);
      if (r.kem_kid_hex !== undefined && r.kem_kid_hex !== null) {
        if (typeof r.kem_kid_hex !== 'string' || !HEX96.test(r.kem_kid_hex)) {
          throw makeVaultError('invalid_argument', `${rpcName} recipient has invalid kem_kid_hex.`, { errno: 'EINVAL' });
        }
        if (r.kem_kid_hex !== actualKid) {
          throw makeVaultError('invalid_argument', `${rpcName} recipient kem_kid_hex mismatch.`, { errno: 'EACCES' });
        }
      } else if (requireDeclaredKid) {
        throw makeVaultError('invalid_argument', `${rpcName} recipient requires kem_kid_hex.`, { errno: 'EINVAL' });
      }
      if (seen.has(actualKid)) {
        throw makeVaultError('invalid_argument', `${rpcName} contains duplicate recipient kem_kid_hex.`, { errno: 'EINVAL' });
      }
      seen.add(actualKid);
      const entry = { kem_kid_hex: actualKid, kem_pk_b64: ekB64 };
      if (Number.isInteger(r.uid) && r.uid >= 0) entry.uid = r.uid;
      out.push(entry);
    }
    return out;
  }

  function normalizePublisherWrapArg(raw) {
    let wrapJson;
    let parsed;
    if (typeof raw === 'string') {
      wrapJson = raw;
      if (!wrapJson || utf8.encode(wrapJson).byteLength > MAX_PUBLISHER_WRAP_JSON_BYTES) {
        throw makeVaultError('invalid_argument', 'currentWrap JSON is empty or exceeds size limit.', { errno: 'EINVAL' });
      }
      try {
        parsed = JSON.parse(wrapJson);
      } catch {
        throw makeVaultError('invalid_argument', 'currentWrap is not valid JSON.', { errno: 'EINVAL' });
      }
    } else if (raw && typeof raw === 'object') {
      parsed = raw;
      wrapJson = JSON.stringify(raw);
      if (utf8.encode(wrapJson).byteLength > MAX_PUBLISHER_WRAP_JSON_BYTES) {
        throw makeVaultError('invalid_argument', 'currentWrap exceeds size limit.', { errno: 'EINVAL' });
      }
    } else {
      throw makeVaultError('invalid_argument', 'currentWrap PublisherKeyWrapV1 is required.', { errno: 'EINVAL' });
    }
    if (!parsed || typeof parsed !== 'object' || parsed.version !== 1 || typeof parsed.granter_dsa_kid_hex !== 'string' || !HEX96.test(parsed.granter_dsa_kid_hex)) {
      throw makeVaultError('invalid_argument', 'currentWrap is not a valid PublisherKeyWrapV1 object.', { errno: 'EINVAL' });
    }
    return { wrapJson, parsed };
  }

  function assertAllowedRpcKeys(rawArgs, allowedKeys, rpcName) {
    if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
      throw makeVaultError('invalid_argument', `${rpcName} requires an arguments object.`, { errno: 'EINVAL' });
    }
    for (const key of Object.keys(rawArgs)) {
      if (!allowedKeys.has(key)) {
        throw makeVaultError(
          'invalid_argument',
          `${rpcName} refuses untrusted caller-supplied parameter '${key}'; authoritative keys and wraps are fetched inside the vault Worker.`,
          { errno: 'EINVAL' },
        );
      }
    }
  }

  function validateSafePathSegment(raw, label, maxLen = 128) {
    const s = typeof raw === 'string' ? raw.trim() : '';
    if (!s || s.length > maxLen || s === '.' || s === '..' || !/^[A-Za-z0-9._-]+$/.test(s)) {
      throw makeVaultError('invalid_argument', `${label} must be 1..=${maxLen} safe identifier characters.`, { errno: 'EINVAL' });
    }
    return s;
  }

  function normalizeOptionalTenantArg(raw) {
    if (raw === undefined || raw === null) return null;
    if (typeof raw !== 'string') {
      throw makeVaultError('invalid_argument', 'tenant must be a string.', { errno: 'EINVAL' });
    }
    const s = raw.trim();
    if (!s) return null;
    if (s.length > 128 || !/^[A-Za-z0-9._:-]+$/.test(s)) {
      throw makeVaultError('invalid_argument', 'tenant contains invalid characters.', { errno: 'EINVAL' });
    }
    return s;
  }

  function mapHttpStatusToErrno(status) {
    if (status === 400) return 'EINVAL';
    if (status === 401 || status === 403) return 'EACCES';
    if (status === 404) return 'ENOENT';
    if (status === 409 || status === 412) return 'ESTALE';
    if (status === 413) return 'E2BIG';
    return 'EIO';
  }

  function sanitizeDekRequestMeta(raw) {
    if (!raw || typeof raw !== 'object') return null;
    return {
      ...(typeof raw.id === 'string' ? { id: raw.id } : {}),
      ...(typeof raw.status === 'string' ? { status: raw.status } : {}),
      ...(typeof raw.username === 'string' ? { username: raw.username } : {}),
      ...(typeof raw.requested_role === 'string' ? { requested_role: raw.requested_role } : {}),
      ...(raw.decided_at != null ? { decided_at: raw.decided_at } : {}),
    };
  }

  function validatePublisherSlug(raw, label = 'slug') {
    const s = typeof raw === 'string' ? raw.trim() : '';
    if (!s || s.length > 32 || !/^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/.test(s)) {
      throw makeVaultError('invalid_argument', `${label} must be 1..=32 lowercase alphanumeric or hyphen characters.`, { errno: 'EINVAL' });
    }
    return s;
  }

  function validateAndSanitizePublisherKeyResponse(
    raw,
    {
      expectedId,
      expectedOwnerId,
      expectedSlug,
      expectedCustodyMode,
      expectedKeyVersion,
      expectedDsaKid,
      expectedSlhKid,
      mlDsaPkB64,
      slhDsaPkB64,
    },
  ) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server did not return a valid publisher_key metadata record.', { errno: 'EIO' });
    }
    if (typeof raw.id !== 'string' || !raw.id || (expectedId && raw.id !== expectedId)) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server returned mismatched publisher_key.id.', { errno: 'EIO' });
    }
    if (raw.owner_id !== undefined && raw.owner_id !== expectedOwnerId) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server returned mismatched publisher_key.owner_id.', { errno: 'EIO' });
    }
    if (raw.custody_mode !== undefined && raw.custody_mode !== expectedCustodyMode) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server returned mismatched publisher_key.custody_mode.', { errno: 'EIO' });
    }
    if (raw.key_version !== undefined && Number(raw.key_version) !== expectedKeyVersion) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server returned mismatched publisher_key.key_version.', { errno: 'EIO' });
    }
    if (raw.dsa_kid_hex !== expectedDsaKid || raw.slh_kid_hex !== expectedSlhKid) {
      throw makeVaultError('publisher_key_commit_invalid', 'Server returned mismatched publisher_key dual key IDs.', { errno: 'EIO' });
    }
    return {
      id: raw.id,
      ...(typeof raw.owner_kind === 'string' ? { owner_kind: raw.owner_kind } : {}),
      owner_id: typeof raw.owner_id === 'string' ? raw.owner_id : expectedOwnerId,
      slug: typeof raw.slug === 'string' && raw.slug ? raw.slug : expectedSlug,
      custody_mode: expectedCustodyMode,
      ml_dsa_87_pk_b64: typeof raw.ml_dsa_87_pk_b64 === 'string' && raw.ml_dsa_87_pk_b64 ? raw.ml_dsa_87_pk_b64 : mlDsaPkB64,
      dsa_kid_hex: expectedDsaKid,
      slh_dsa_sha2_256s_pk_b64: typeof raw.slh_dsa_sha2_256s_pk_b64 === 'string' && raw.slh_dsa_sha2_256s_pk_b64 ? raw.slh_dsa_sha2_256s_pk_b64 : slhDsaPkB64,
      slh_kid_hex: expectedSlhKid,
      key_version: expectedKeyVersion,
      ...(typeof raw.status === 'string' ? { status: raw.status } : {}),
      ...(typeof raw.rotation_required === 'boolean' ? { rotation_required: raw.rotation_required } : {}),
      ...(raw.created_by !== undefined ? { created_by: raw.created_by } : {}),
      ...(raw.created_at !== undefined ? { created_at: raw.created_at } : {}),
      ...(raw.revoked_at !== undefined ? { revoked_at: raw.revoked_at } : {}),
      ...(typeof raw.wrap_count === 'number' ? { wrap_count: raw.wrap_count } : {}),
    };
  }

  async function resolveScopedAuthHeaders({
    kind,
    internalCtx = null,
    volumeId = null,
    tenant = null,
    requireProcessToken = false,
  } = {}) {
    let expectedUid = null;
    if (Number.isInteger(internalCtx?.expectedUid) && internalCtx.expectedUid >= 0) {
      expectedUid = internalCtx.expectedUid;
    } else if (getKernelCloudIdentity) {
      try {
        const kid = getKernelCloudIdentity();
        if (kid?.signed_in === true && Number.isInteger(kid.cloud_uid) && kid.cloud_uid >= 0) {
          expectedUid = kid.cloud_uid;
        }
      } catch { /* ignore */ }
    }
    const headers = {};
    const releases = [];
    const populate = async (forceRefresh = false) => {
      if (!getCloudAuthHeaders) {
        if (requireProcessToken) {
          throw makeVaultError(
            'missing_process_token',
            'Authenticated kernel process credential provider (X-Process-Token + X-OS-Instance) is unavailable.',
            { errno: 'EACCES', status: 401 },
          );
        }
        return;
      }
      const res = await getCloudAuthHeaders({
        kind,
        pid: Number.isInteger(internalCtx?.pid) ? internalCtx.pid : null,
        expectedUid,
        volumeId,
        tenant,
        forceRefresh,
      });
      if (typeof res?.release === 'function') releases.push(res.release);
      const raw = res?.headers && typeof res.headers === 'object' ? res.headers : res;
      const tok = typeof raw?.['X-Process-Token'] === 'string' ? raw['X-Process-Token'].trim() : '';
      const inst = typeof raw?.['X-OS-Instance'] === 'string' ? raw['X-OS-Instance'].trim() : '';
      if (requireProcessToken && (!tok || !inst)) {
        throw makeVaultError(
          'missing_process_token',
          'Missing required X-Process-Token or X-OS-Instance process credential for authoritative request.',
          { errno: 'EACCES', status: 401 },
        );
      }
      if (tok) headers['X-Process-Token'] = tok;
      if (inst) headers['X-OS-Instance'] = inst;
      const hdrUid = typeof raw?.['X-OS-Expected-Uid'] === 'string' ? raw['X-OS-Expected-Uid'].trim() : '';
      if (hdrUid) {
        headers['X-OS-Expected-Uid'] = hdrUid;
      } else if (expectedUid !== null) {
        headers['X-OS-Expected-Uid'] = String(expectedUid);
      }
    };
    await populate(false);
    if (expectedUid !== null && !headers['X-OS-Expected-Uid']) {
      headers['X-OS-Expected-Uid'] = String(expectedUid);
    }
    return {
      headers,
      refreshHeaders: getCloudAuthHeaders
        ? async () => {
            await populate(true);
            return { ...headers };
          }
        : null,
      release: async () => {
        while (releases.length > 0) {
          const fn = releases.pop();
          try { await fn(); } catch { /* ignore */ }
        }
      },
    };
  }

  async function authoritativeJsonFetch(path, { method = 'GET', headers = {}, refreshHeaders = null, body = undefined, errorCode = 'fetch_failed', label = path } = {}) {
    if (typeof path !== 'string' || !path.startsWith('/api/')) {
      throw makeVaultError('invalid_argument', 'Authoritative vault fetch path must start with /api/.', { errno: 'EINVAL' });
    }
    const authFetch = getAuthoritativeFetch();
    if (typeof authFetch !== 'function') {
      throw makeVaultError('fetch_unavailable', `Same-origin fetch is unavailable inside vault Worker for ${label}.`, { errno: 'EIO' });
    }
    let activeHeaders = { ...headers };
    for (let attempt = 0; attempt < 2; attempt++) {
      const reqHeaders = { Accept: 'application/json', ...activeHeaders };
      const init = {
        method,
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        headers: reqHeaders,
      };
      if (body !== undefined) {
        reqHeaders['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      let res;
      try {
        res = await authFetch(path, init);
      } catch (err) {
        throw makeVaultError(errorCode, `Failed authoritative ${label}: ${String(err?.message ?? err)}`, { errno: 'EIO' });
      }
      const status = typeof res?.status === 'number' ? res.status : 0;
      if (status >= 300 && status < 400) {
        throw makeVaultError(errorCode, `Authoritative ${label} unexpectedly redirected (HTTP ${status}).`, { errno: 'EACCES', status });
      }
      let parsed = null;
      try {
        if (typeof res?.json === 'function') {
          parsed = await res.json();
        } else if (typeof res?.text === 'function') {
          const txt = await res.text();
          parsed = txt.trim() ? JSON.parse(txt) : {};
        }
      } catch {
        if (res?.ok) {
          throw makeVaultError(errorCode, `Authoritative ${label} returned malformed JSON.`, { errno: 'EIO', status });
        }
      }
      if (
        attempt === 0
        && status === 401
        && typeof refreshHeaders === 'function'
        && typeof parsed?.error === 'string'
        && /policy epoch is stale/i.test(parsed.error)
      ) {
        const refreshed = await refreshHeaders();
        activeHeaders = { ...activeHeaders, ...refreshed };
        continue;
      }
      if (!res || res.ok !== true || status < 200 || status >= 300) {
        const detail = (parsed && typeof parsed === 'object' && (parsed.error || parsed.message || parsed.errno))
          ? String(parsed.error || parsed.message || parsed.errno)
          : `HTTP ${status || 'error'}`;
        const errno = parsed?.errno === 'EBUSY' ? 'EBUSY' : mapHttpStatusToErrno(status);
        throw makeVaultError(
          (parsed && typeof parsed.code === 'string' && parsed.code) ? parsed.code : errorCode,
          detail,
          { errno, status },
        );
      }
      return parsed;
    }
    throw makeVaultError(errorCode, `Authoritative ${label} failed after credential refresh.`, { errno: 'EACCES', status: 401 });
  }

  async function resolveAuthoritativePublisherGranterVk(granterDsaKidHex, serverGranters, serverOwners, api) {
    if (custody?.mlDsa87PkB64) {
      try {
        const selfVk = decodeBase64Url(custody.mlDsa87PkB64);
        if (selfVk.byteLength === ML_DSA_87_PK_BYTES) {
          const selfKid = await sha384Hex(encodeFields(['ml-dsa-87', selfVk]), api);
          if (selfKid === granterDsaKidHex) return selfVk;
        }
      } catch { /* fall through */ }
    }
    const lists = [
      ...(Array.isArray(serverGranters) ? serverGranters : []),
      ...(Array.isArray(serverOwners) ? serverOwners : []),
    ];
    for (const entry of lists) {
      const vkB64 = entry?.ml_dsa_87_pk_b64 ?? entry?.dsa_pk_b64;
      if (typeof vkB64 !== 'string' || !vkB64) continue;
      try {
        const vkBytes = decodeBase64Url(vkB64);
        if (vkBytes.byteLength !== ML_DSA_87_PK_BYTES) continue;
        const computedKid = await sha384Hex(encodeFields(['ml-dsa-87', vkBytes]), api);
        if (entry?.dsa_kid_hex && entry.dsa_kid_hex !== computedKid) continue;
        if (computedKid === granterDsaKidHex) return vkBytes;
      } catch { /* ignore invalid candidate */ }
    }
    throw makeVaultError(
      'unknown_granter',
      `Publisher wrap granter key ${granterDsaKidHex.slice(0, 16)}... was not found in authoritative server granter directory.`,
      { errno: 'EACCES' },
    );
  }

  function parseAndValidateWrappedPublisherOutput(rawOut, expectedCount, fnName) {
    if (typeof rawOut !== 'string' || !rawOut) {
      throw makeVaultError('publisher_key_failed', `${fnName} returned empty output.`, { errno: 'EIO' });
    }
    let parsed;
    try {
      parsed = JSON.parse(rawOut);
    } catch {
      throw makeVaultError('publisher_key_failed', `${fnName} returned invalid JSON.`, { errno: 'EIO' });
    }
    if (
      !parsed || typeof parsed !== 'object'
      || 'offline_bundle_b64' in parsed
      || typeof parsed.ml_dsa_87_pk_b64 !== 'string' || !parsed.ml_dsa_87_pk_b64
      || typeof parsed.dsa_kid_hex !== 'string' || !HEX96.test(parsed.dsa_kid_hex)
      || typeof parsed.slh_dsa_sha2_256s_pk_b64 !== 'string' || !parsed.slh_dsa_sha2_256s_pk_b64
      || typeof parsed.slh_kid_hex !== 'string' || !HEX96.test(parsed.slh_kid_hex)
      || !Array.isArray(parsed.wraps) || parsed.wraps.length !== expectedCount
    ) {
      throw makeVaultError('publisher_key_failed', `${fnName} output failed canonical validation.`, { errno: 'EIO' });
    }
    let commit = null;
    for (const w of parsed.wraps) {
      if (!w || typeof w !== 'object' || w.version !== 1 || typeof w.bundle_commit_b64 !== 'string' || !w.bundle_commit_b64) {
        throw makeVaultError('publisher_key_failed', `${fnName} emitted malformed PublisherKeyWrapV1.`, { errno: 'EIO' });
      }
      if (commit === null) commit = w.bundle_commit_b64;
      else if (commit !== w.bundle_commit_b64) {
        throw makeVaultError('publisher_key_failed', `${fnName} emitted inconsistent bundle_commit_b64 across wraps.`, { errno: 'EIO' });
      }
    }
    return parsed;
  }

  function normalizeDekWrapArg(raw, rpcName) {
    let wrapJson;
    if (typeof raw === 'string') {
      wrapJson = raw;
    } else if (raw && typeof raw === 'object' && typeof raw.wrap_json === 'string') {
      wrapJson = raw.wrap_json;
    } else if (raw && typeof raw === 'object') {
      wrapJson = JSON.stringify(raw);
    } else {
      throw makeVaultError('invalid_argument', `${rpcName} requires currentWrap (DekWrapV2 object, StoredDekWrap, or JSON string).`, { errno: 'EINVAL' });
    }
    if (!wrapJson || utf8.encode(wrapJson).byteLength > MAX_DEK_WRAP_JSON_BYTES) {
      throw makeVaultError('invalid_argument', `${rpcName} currentWrap exceeds ${MAX_DEK_WRAP_JSON_BYTES} bytes.`, { errno: 'EINVAL' });
    }
    let parsed;
    try {
      parsed = JSON.parse(wrapJson);
    } catch {
      throw makeVaultError('invalid_argument', `${rpcName} currentWrap is not valid JSON.`, { errno: 'EINVAL' });
    }
    if (
      !parsed || typeof parsed !== 'object'
      || parsed.version !== 2
      || typeof parsed.origin_lineage_id_hex !== 'string' || !HEX32.test(parsed.origin_lineage_id_hex) || parsed.origin_lineage_id_hex === HEX32_ZERO
      || !Number.isInteger(parsed.key_epoch) || parsed.key_epoch < 1 || parsed.key_epoch > 0xffffffff
      || typeof parsed.granter_kid_hex !== 'string' || !HEX96.test(parsed.granter_kid_hex)
      || typeof parsed.recipient_kid_hex !== 'string' || !HEX96.test(parsed.recipient_kid_hex)
      || typeof parsed.dek_commit_b64 !== 'string' || !parsed.dek_commit_b64
    ) {
      throw makeVaultError('invalid_argument', `${rpcName} currentWrap failed DekWrapV2 structural validation.`, { errno: 'EINVAL' });
    }
    return { wrapJson, parsed };
  }

  async function resolveAuthoritativeVolumeGranterVkB64(granterKidHex, volumeId, tenant, preFetchedDir, api, authCtx = null) {
    const checkCandidate = async entry => {
      const vkB64 = typeof entry === 'string' ? entry : entry?.ml_dsa_87_pk_b64;
      if (typeof vkB64 !== 'string' || !vkB64) return null;
      let vkBytes;
      try {
        vkBytes = decodeBase64Url(vkB64);
      } catch {
        return null;
      }
      if (vkBytes.byteLength !== ML_DSA_87_PK_BYTES) return null;
      const computed = await sha384Hex(vkBytes, api);
      if (typeof entry === 'object' && entry?.dsa_kid_hex && entry.dsa_kid_hex !== computed) {
        return null;
      }
      return computed === granterKidHex ? vkB64 : null;
    };
    if (custody?.granterKidHex === granterKidHex && custody?.mlDsa87PkB64) {
      const ok = await checkCandidate(custody.mlDsa87PkB64);
      if (ok) return ok;
    }
    const scanDir = async dir => {
      const lists = [
        ...(Array.isArray(dir?.granters) ? dir.granters : []),
        ...(Array.isArray(dir?.members) ? dir.members : []),
      ];
      for (const entry of lists) {
        const ok = await checkCandidate(entry);
        if (ok) return ok;
      }
      return null;
    };
    if (preFetchedDir) {
      const ok = await scanDir(preFetchedDir);
      if (ok) return ok;
    } else {
      const q = new URLSearchParams({ volume: volumeId });
      if (tenant) q.set('tenant', tenant);
      const dir = await authoritativeJsonFetch(`/api/volumes/members-keys?${q.toString()}`, {
        method: 'GET',
        headers: { ...(authCtx?.headers || {}), 'X-OS-Volume': volumeId, ...(tenant ? { 'X-OS-Tenant': tenant } : {}) },
        refreshHeaders: authCtx?.refreshHeaders ?? null,
        errorCode: 'granter_directory_fetch_failed',
        label: 'volume granter directory',
      });
      const ok = await scanDir(dir);
      if (ok) return ok;
    }
    throw makeVaultError(
      'unknown_granter',
      `Granter key ${granterKidHex.slice(0, 16)}... for volume '${volumeId}' was not found in authoritative granter directory.`,
      { errno: 'EACCES' },
    );
  }

  // ---------------------------------------------------------------------------
  // Worker-local Wave E `DekWrapV2` API (STRICTLY internal to `web/kernel/client.js`;
  // NEVER registered in `VAULT_HOST_RPCS` or callable from the main GUI page via `handleRpc`!).
  // ---------------------------------------------------------------------------

  function getPublicVolumeIdentity() {
    if (
      !custody
      || !(custody.bundleBytes instanceof Uint8Array)
      || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      || typeof custody.recipientKidHex !== 'string'
      || !HEX96.test(custody.recipientKidHex)
      || typeof custody.granterKidHex !== 'string'
      || !HEX96.test(custody.granterKidHex)
    ) {
      return null;
    }
    return {
      recipient_kid_hex: custody.recipientKidHex,
      granter_kid_hex: custody.granterKidHex,
      ml_kem_1024_pk_b64: custody.mlKem1024PkB64,
      ml_dsa_87_pk_b64: custody.mlDsa87PkB64,
      user_id: custody.userId,
      key_version: custody.keyVersion,
    };
  }

  async function unwrapVolumeDek({
    wrapJson,
    expectedGranterVkB64,
    expectedLineageIdHex,
    expectedKeyEpoch,
  } = {}) {
    if (
      !custody
      || !(custody.bundleBytes instanceof Uint8Array)
      || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
    ) {
      throw makeVaultError('vault_locked', 'Vault is locked; cannot unwrap volume DEK.', { errno: 'EACCES' });
    }
    if (typeof wrapJson !== 'string' || !wrapJson || utf8.encode(wrapJson).byteLength > MAX_DEK_WRAP_JSON_BYTES) {
      throw makeVaultError('invalid_argument', 'unwrapVolumeDek requires a valid wrapJson string (<= 16 KiB).', { errno: 'EINVAL' });
    }
    if (typeof expectedLineageIdHex !== 'string' || !HEX32.test(expectedLineageIdHex) || expectedLineageIdHex === HEX32_ZERO) {
      throw makeVaultError('invalid_argument', 'unwrapVolumeDek requires a non-zero 32-hex expectedLineageIdHex.', { errno: 'EINVAL' });
    }
    if (!Number.isInteger(expectedKeyEpoch) || expectedKeyEpoch < 1 || expectedKeyEpoch > 0xffffffff) {
      throw makeVaultError('invalid_argument', 'unwrapVolumeDek requires an integer expectedKeyEpoch >= 1.', { errno: 'EINVAL' });
    }
    let expectedGranterVk;
    try {
      expectedGranterVk = decodeBase64Url(expectedGranterVkB64);
    } catch {
      throw makeVaultError('invalid_argument', 'unwrapVolumeDek expectedGranterVkB64 must be canonical base64url.', { errno: 'EINVAL' });
    }
    if (expectedGranterVk.byteLength !== ML_DSA_87_PK_BYTES) {
      throw makeVaultError('invalid_argument', `unwrapVolumeDek expectedGranterVk must be ${ML_DSA_87_PK_BYTES} bytes.`, { errno: 'EINVAL' });
    }
    let recipientEk;
    try {
      recipientEk = decodeBase64Url(custody.mlKem1024PkB64);
    } catch {
      throw makeVaultError('vault_locked', 'Active vault custody lacks a valid ML-KEM-1024 public key.', { errno: 'EACCES' });
    }
    if (recipientEk.byteLength !== ML_KEM_1024_PK_BYTES) {
      throw makeVaultError('vault_locked', 'Active vault custody ML-KEM-1024 public key has invalid length.', { errno: 'EACCES' });
    }

    const startEpoch = custodyEpoch;
    const startLockEpoch = lockEpoch;
    // Pre-load `pqc-auth` WASM strictly BEFORE copying `ml_kem_1024_seed` from `custody.bundleBytes`.
    const mod = await loadPqcAuth();
    if (
      !custody
      || !(custody.bundleBytes instanceof Uint8Array)
      || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
      || custodyEpoch !== startEpoch
      || lockEpoch !== startLockEpoch
    ) {
      throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK unwrap.', { errno: 'EACCES' });
    }
    if (typeof mod?.wasm_unwrap_volume_dek_v2 !== 'function') {
      throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_unwrap_volume_dek_v2.', { errno: 'ENOSYS' });
    }

    const kemSeed = trackTransientBuffer(new Uint8Array(ML_KEM_1024_SEED_BYTES));
    kemSeed.set(custody.bundleBytes.subarray(0, ML_KEM_1024_SEED_BYTES));
    let rawDek = null;
    let outDek = null;
    try {
      let unwrapped;
      try {
        unwrapped = mod.wasm_unwrap_volume_dek_v2(
          wrapJson,
          expectedLineageIdHex,
          expectedKeyEpoch,
          kemSeed,
          recipientEk,
          expectedGranterVk,
        );
      } catch (err) {
        if (!custody || custodyEpoch !== startEpoch || lockEpoch !== startLockEpoch) {
          throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK unwrap.', { errno: 'EACCES' });
        }
        throw makeVaultError(
          'dek_unwrap_failed',
          `Volume DEK unwrap failed: ${String(err?.message ?? err)}`,
          { errno: 'EACCES' },
        );
      }
      if (unwrapped instanceof Uint8Array) {
        rawDek = trackTransientBuffer(unwrapped);
      }
      if (!custody || custodyEpoch !== startEpoch || lockEpoch !== startLockEpoch) {
        throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK unwrap.', { errno: 'EACCES' });
      }
      if (!rawDek || rawDek.byteLength !== VOLUME_DEK_BYTES) {
        throw makeVaultError('dek_unwrap_failed', 'wasm_unwrap_volume_dek_v2 did not return exactly 32 bytes.', { errno: 'EIO' });
      }
      outDek = trackTransientBuffer(new Uint8Array(VOLUME_DEK_BYTES));
      outDek.set(rawDek);
      releaseTransientBuffer(rawDek);
      rawDek = null;
      if (!custody || custodyEpoch !== startEpoch || lockEpoch !== startLockEpoch) {
        throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK unwrap.', { errno: 'EACCES' });
      }
      const result = detachTransientBuffer(outDek);
      outDek = null;
      return result;
    } finally {
      releaseTransientBuffer(kemSeed);
      releaseTransientBuffer(rawDek);
      releaseTransientBuffer(outDek);
    }
  }

  async function wrapVolumeDek({
    dekBytes,
    originLineageIdHex,
    keyEpoch,
    recipientEkB64,
  } = {}) {
    if (
      !custody
      || !(custody.bundleBytes instanceof Uint8Array)
      || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
    ) {
      throw makeVaultError('vault_locked', 'Vault is locked; cannot wrap volume DEK.', { errno: 'EACCES' });
    }
    if (!(dekBytes instanceof Uint8Array) || dekBytes.byteLength !== VOLUME_DEK_BYTES) {
      throw makeVaultError('invalid_argument', `wrapVolumeDek requires a ${VOLUME_DEK_BYTES}-byte Uint8Array dekBytes.`, { errno: 'EINVAL' });
    }
    if (typeof originLineageIdHex !== 'string' || !HEX32.test(originLineageIdHex) || originLineageIdHex === HEX32_ZERO) {
      throw makeVaultError('invalid_argument', 'wrapVolumeDek requires a non-zero 32-hex originLineageIdHex.', { errno: 'EINVAL' });
    }
    if (!Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 0xffffffff) {
      throw makeVaultError('invalid_argument', 'wrapVolumeDek requires an integer keyEpoch >= 1.', { errno: 'EINVAL' });
    }
    let recipientEk;
    try {
      recipientEk = decodeBase64Url(recipientEkB64);
    } catch {
      throw makeVaultError('invalid_argument', 'wrapVolumeDek recipientEkB64 must be canonical base64url.', { errno: 'EINVAL' });
    }
    if (recipientEk.byteLength !== ML_KEM_1024_PK_BYTES) {
      throw makeVaultError('invalid_argument', `wrapVolumeDek recipientEk must be ${ML_KEM_1024_PK_BYTES} bytes.`, { errno: 'EINVAL' });
    }

    const startEpoch = custodyEpoch;
    const startLockEpoch = lockEpoch;
    // Snapshot and track `dekBytes` immediately so `zeroizeCustody()` wipes it synchronously if locked mid-await.
    const dekCopy = trackTransientBuffer(new Uint8Array(VOLUME_DEK_BYTES));
    dekCopy.set(dekBytes);
    let dsaSeed = null;
    try {
      const api = getCryptoApi();
      const [mod, expectedRecipientKid] = await Promise.all([
        loadPqcAuth(),
        typeof api?.subtle?.digest === 'function' ? sha384Hex(recipientEk, api) : Promise.resolve(null),
      ]);
      if (
        !custody
        || !(custody.bundleBytes instanceof Uint8Array)
        || custody.bundleBytes.byteLength !== VAULT_BUNDLE_BYTES
        || custodyEpoch !== startEpoch
        || lockEpoch !== startLockEpoch
      ) {
        throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK wrap.', { errno: 'EACCES' });
      }
      if (typeof mod?.wasm_wrap_volume_dek_v2 !== 'function') {
        throw makeVaultError('wasm_export_missing', 'Loaded pqc-auth WASM does not export wasm_wrap_volume_dek_v2.', { errno: 'ENOSYS' });
      }
      const expectedGranterKid = custody.granterKidHex;
      dsaSeed = trackTransientBuffer(new Uint8Array(ML_DSA_87_SEED_BYTES));
      dsaSeed.set(custody.bundleBytes.subarray(ML_KEM_1024_SEED_BYTES, VAULT_BUNDLE_BYTES));

      let wrapJson;
      try {
        wrapJson = mod.wasm_wrap_volume_dek_v2(
          originLineageIdHex,
          keyEpoch,
          dekCopy,
          recipientEk,
          dsaSeed,
        );
      } catch (err) {
        if (!custody || custodyEpoch !== startEpoch || lockEpoch !== startLockEpoch) {
          throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK wrap.', { errno: 'EACCES' });
        }
        throw makeVaultError(
          'dek_wrap_failed',
          `Volume DEK wrap failed: ${String(err?.message ?? err)}`,
          { errno: 'EIO' },
        );
      }
      if (!custody || custodyEpoch !== startEpoch || lockEpoch !== startLockEpoch) {
        throw makeVaultError('vault_locked', 'Vault locked or custody epoch changed during volume DEK wrap.', { errno: 'EACCES' });
      }
      if (typeof wrapJson !== 'string' || !wrapJson || utf8.encode(wrapJson).byteLength > MAX_DEK_WRAP_JSON_BYTES) {
        throw makeVaultError('dek_wrap_failed', 'wasm_wrap_volume_dek_v2 returned invalid wrap JSON.', { errno: 'EIO' });
      }
      let parsed;
      try {
        parsed = JSON.parse(wrapJson);
      } catch {
        throw makeVaultError('dek_wrap_failed', 'wasm_wrap_volume_dek_v2 returned unparseable JSON.', { errno: 'EIO' });
      }
      if (
        !parsed
        || typeof parsed !== 'object'
        || parsed.version !== 2
        || parsed.origin_lineage_id_hex !== originLineageIdHex
        || parsed.key_epoch !== keyEpoch
        || typeof parsed.recipient_kid_hex !== 'string'
        || !HEX96.test(parsed.recipient_kid_hex)
        || typeof parsed.granter_kid_hex !== 'string'
        || !HEX96.test(parsed.granter_kid_hex)
        || (expectedRecipientKid && parsed.recipient_kid_hex !== expectedRecipientKid)
        || (expectedGranterKid && parsed.granter_kid_hex !== expectedGranterKid)
      ) {
        throw makeVaultError('dek_wrap_failed', 'DekWrapV2 output failed canonical metadata verification.', { errno: 'EIO' });
      }
      return {
        wrap_json: wrapJson,
        recipient_kid_hex: parsed.recipient_kid_hex,
        granter_kid_hex: parsed.granter_kid_hex,
        origin_lineage_id: parsed.origin_lineage_id_hex,
        key_epoch: parsed.key_epoch,
      };
    } finally {
      releaseTransientBuffer(dsaSeed);
      releaseTransientBuffer(dekCopy);
    }
  }

  return {
    instanceId,
    handleRpc,
    zeroizeCustody,
    publicStatus,
    // Strictly Worker-local single-use AccountPortal vault authorization grants (B1).
    issuePortalVaultGrant,
    revokePortalVaultGrant,
    clearPortalVaultGrants,
    // Strictly Worker-local Wave E `DekWrapV2` API (NEVER exposed over `MessagePort` RPC).
    unwrapVolumeDek,
    wrapVolumeDek,
    getPublicVolumeIdentity,
    getEpoch: () => custodyEpoch,
    getLockEpoch: () => lockEpoch,
    isStrictVolatile: () => strictVolatile,
    // Test-only inspection helpers (never exposed over Worker RPC).
    _debugGetBundleCopyForTests: () => (custody?.bundleBytes ? new Uint8Array(custody.bundleBytes) : null),
    _debugActiveTransientBufferCountForTests: () => activeTransientBuffers.size,
    _debugStagedCountForTests: () => staged.size,
    close: () => {
      zeroizeCustody({ bumpEpoch: true, broadcastType: null });
      try { syncChannel?.close?.(); } catch {}
      syncChannel = null;
    },
  };
}
