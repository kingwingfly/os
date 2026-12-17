import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ROOT_USER_ID,
  VAULT_IDB_NAME,
  VAULT_IDB_STORE,
  loadPqcAuth,
  encodeBase64Url,
  decodeBase64Url,
  encodeFields,
  pqcBootstrapRoot,
  pqcCloudRegister,
  pqcCloudLogin,
  pqcSudo,
  pqcEnrollVault,
  pqcUnlockVault,
  pqcLockVault,
  pqcWipeVaultOnLogout,
  pqcRecoverPassword,
  pqcChangePassword,
  pqcRotateIdentity,
  pqcSubmitRotationHandoffs,
  chunkRotationHandoffs,
  computeRotateVolumeHandoffsSha384,
  computeRotateVolumeHandoffsSha384Hex,
  computeSingleRotateHandoffSha384Hex,
  computeRotateStagedDigestsSha384,
  computeRotateStagedDigestsSha384Hex,
  computeBoundRotateIdentityPayloadSha384B64,
  encodeRotateVolumeHandoffsPreimage,
  encodeSingleRotateHandoffPreimage,
  encodeRotateStagedDigestsPreimage,
  MAX_ROTATION_HANDOFF_BATCH,
  MAX_ROTATION_HANDOFF_BATCH_BYTES,
  ROTATE_HANDOFF_ITEM_DIGEST_PREFIX,
  ROTATE_STAGED_DIGESTS_PREFIX,
  ROTATE_PAYLOAD_BOUND_PREFIX,
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  pqcGeneratePublisherKey,
  pqcRewrapPublisherKey,
  pqcVerifyPublisherKeyWrap,
  pqcApproveDekRequest,
  pqcRotateVolumeDek,
  pqcSignCatalogDdi,
  pqcCatalogDdiV4Transcript,
  pqcDelegationV4Transcript,
  pqcVerifyCatalogDdiItem,
  pqcVerifyCatalogDdiList,
  CATALOG_DDI_V4_DOMAIN,
  DELEGATION_V4_DOMAIN,
  restoreVaultOnReload,
  setStrictVolatileMode,
  isStrictVolatileMode,
  handleVaultSessionInvalidatedEvent,
  RESERVED_CLOUD_USERNAMES,
  isReservedCloudUsername,
  splitRecoveryKeyGroups,
  formatRecoveryKeyDisplay,
  pickSpotCheckIndices,
  verifyRecoveryKeySpotCheck,
  pqcVerifyRecoveryKeyDryRun,
  getRecoveryKeyVerifiedAt,
  markRecoveryKeyVerified,
  clearRecoveryKeyVerified,
} from '../web/pqc-auth-client.js';
import {
  createVaultHost,
  createKernelRemoteSyncHandler,
  executeKernelCloudSignOut,
  openLineageKeyringV2,
  sealLineageKeyringV2,
} from '../web/kernel/vault-host.js';
import {
  buildEmergencyKitHtml,
  showOneTimeSecretDialog,
  dismissOneTimeSecretDialogs,
} from '../web/pqc-bootstrap-modal.js';
import {
  maskRecoveryKey,
  resolveSeedCredentials,
  resolveSeedSysroot,
  seedAuthenticate,
} from '../scripts/seed.mjs';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(HERE, '..');

// Minimal spec-faithful in-memory IndexedDB mock supporting CryptoKey structured storage.
function createMockIdbFactory() {
  const dbs = new Map();
  return {
    _dbs: dbs,
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let stores = dbs.get(name);
        const isNew = !stores;
        if (!stores) {
          stores = new Map();
          dbs.set(name, stores);
        }
        const db = {
          objectStoreNames: {
            contains: storeName => stores.has(storeName),
          },
          createObjectStore(storeName) {
            if (!stores.has(storeName)) stores.set(storeName, new Map());
          },
          transaction(storeName) {
            const storeMap = stores.get(storeName);
            const tx = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              objectStore() {
                return {
                  get(key) {
                    const gReq = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      gReq.result = storeMap.get(key);
                      gReq.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return gReq;
                  },
                  put(val, key) {
                    storeMap.set(key, val);
                  },
                  clear() {
                    storeMap.clear();
                  },
                };
              },
            };
            queueMicrotask(() => tx.oncomplete?.());
            return tx;
          },
          close() {},
        };
        req.result = db;
        if (isNew) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
    dump(name = VAULT_IDB_NAME, store = VAULT_IDB_STORE) {
      return dbs.get(name)?.get(store) ?? new Map();
    },
  };
}

function createMockStorage({ failWrites = false } = {}) {
  const map = new Map();
  return {
    getItem: k => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => {
      if (failWrites) {
        const err = new Error('QuotaExceededError: storage write disabled');
        err.name = 'QuotaExceededError';
        throw err;
      }
      map.set(k, String(v));
    },
    removeItem: k => {
      if (failWrites) {
        const err = new Error('SecurityError: storage remove disabled');
        err.name = 'SecurityError';
        throw err;
      }
      map.delete(k);
    },
  };
}

// Simulated in-memory BroadcastChannel hub for cross-tab vault sync tests (Codex H5).
function createMockBroadcastHub() {
  const channelsByName = new Map();
  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      this.closed = false;
      if (!channelsByName.has(name)) channelsByName.set(name, new Set());
      channelsByName.get(name).add(this);
    }
    postMessage(data) {
      if (this.closed) return;
      const peers = channelsByName.get(this.name);
      if (!peers) return;
      const cloned = structuredClone(data);
      for (const peer of peers) {
        if (peer === this || peer.closed) continue;
        peer.onmessage?.({ data: structuredClone(cloned) });
      }
    }
    close() {
      this.closed = true;
      channelsByName.get(this.name)?.delete(this);
    }
  }
  return { BroadcastChannel: MockBroadcastChannel };
}

// Recursively assert that NO plaintext 96B seed, 64B KEM seed, 32B DSA seed, or base64url
// representation of them EVER crosses the Worker RPC boundary or appears in main-page returns!
function assertNoSeedMaterial(value, forbiddenSeedBuffers, label = 'value') {
  const forbiddenStrings = [];
  for (const buf of forbiddenSeedBuffers) {
    if (!(buf instanceof Uint8Array) || buf.byteLength !== 96) continue;
    forbiddenStrings.push(encodeBase64Url(buf));
    forbiddenStrings.push(encodeBase64Url(buf.subarray(0, 64)));
    forbiddenStrings.push(encodeBase64Url(buf.subarray(64, 96)));
    forbiddenStrings.push(Buffer.from(buf).toString('base64'));
    forbiddenStrings.push(Buffer.from(buf).toString('hex'));
  }

  const seen = new Set();
  const walk = (node, path) => {
    if (node == null) return;
    if (typeof node === 'string') {
      for (const bad of forbiddenStrings) {
        if (bad.length >= 32 && node.includes(bad)) {
          assert.fail(`Plaintext vault seed leaked in ${label} at ${path}`);
        }
      }
      return;
    }
    if (node instanceof Uint8Array) {
      for (const buf of forbiddenSeedBuffers) {
        if (!(buf instanceof Uint8Array) || buf.byteLength !== 96) continue;
        const asHex = Buffer.from(node).toString('hex');
        const kemHex = Buffer.from(buf.subarray(0, 64)).toString('hex');
        const dsaHex = Buffer.from(buf.subarray(64, 96)).toString('hex');
        if (asHex.includes(kemHex) || asHex.includes(dsaHex)) {
          assert.fail(`Raw plaintext vault seed bytes leaked in ${label} at ${path}`);
        }
      }
      return;
    }
    if (typeof node === 'object') {
      if (seen.has(node)) return;
      seen.add(node);
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) walk(node[i], `${path}[${i}]`);
      } else {
        for (const [k, v] of Object.entries(node)) {
          if (k === 'response') continue;
          walk(v, `${path}.${k}`);
        }
      }
    }
  };
  walk(value, '$');
}

// Wraps the real Worker `createVaultHost` behind a `kernelPort` interface while recording every
// RPC request & response so tests can assert Codex H4 (zero seeds cross RPC) and inspect custody.
function createRealVaultKernelPort({
  wasmModule,
  fetchFn,
  idbFactory,
  BroadcastChannel = createMockBroadcastHub().BroadcastChannel,
  getKernelCloudIdentity = () => ({ signed_in: true }),
  initialStrictVolatile = false,
  onRemoteSync = null,
  now = null,
  stagedTtlMs = null,
  onRpc = null,
} = {}) {
  const host = createVaultHost({
    wasmModule,
    fetchFn,
    idbFactory,
    BroadcastChannel,
    getKernelCloudIdentity,
    initialStrictVolatile,
    ...(typeof onRemoteSync === 'function' ? { onRemoteSync } : {}),
    ...(typeof now === 'function' ? { now } : {}),
    ...(typeof stagedTtlMs === 'number' ? { stagedTtlMs } : {}),
  });
  const calls = [];
  return {
    host,
    calls,
    getBundleSnapshot: () => host._debugGetBundleCopyForTests(),
    close: () => host.close(),
    async request(type, args = {}, transfer = []) {
      assert.notEqual(type, 'vault_set_bundle', 'Codex H4: vault_set_bundle RPC must never exist or be called');
      assert.equal(transfer.length, 0, 'Codex H4: no raw seed buffers may be transferred from main page');
      if (typeof onRpc === 'function') {
        const override = await onRpc(type, args, () => host.handleRpc(type, args));
        if (override !== undefined) {
          calls.push({ type, args: structuredClone(args), response: structuredClone(override) });
          return override;
        }
      }
      const response = await host.handleRpc(type, args);
      calls.push({ type, args: structuredClone(args), response: structuredClone(response) });
      return response;
    },
  };
}

function makeResponse(status, bodyObj, headers = {}) {
  const h = new Headers(headers);
  if (!h.has('set-cookie') && headers['set-cookie']) {
    h.set('set-cookie', headers['set-cookie']);
  }
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: h,
    async json() {
      return bodyObj;
    },
    async text() {
      return JSON.stringify(bodyObj);
    },
  };
}

// Faithful in-memory mock Worker implementing the Wave C remediation `/api/cloud-auth/*` wire contract:
// - B2: bootstrap-root checks `bootstrap_secret === expectedBootstrapSecret` (NEVER used as password!)
// - M8: `/challenge` omits `key_version`
// - H6: `GET /unlock-share` is strictly read-only (404 when absent); `POST /unlock-share { create: true }`
//       explicitly mints; login/register/bootstrap/enroll/password/rotate NEVER pre-mint unlock shares
// - H3: `/enroll-vault` requires `user_id`; bootstrap/register/enroll/rotate/password echo authoritative metadata
// - H2: `/rotate-identity` requires both `signature_b64` AND `recovery_sig_b64` (4627B each)
// - M1: `/sudo` and `/login { sudo: true }` require caller's `reauth` challenge with `action: "sudo"`
// - M4: `/password` and `/rotate-identity` rotate the active session ID!
function createMockCloudAuthServer(wasmMod, {
  origin = 'https://os.test.local',
  expectedBootstrapSecret = 'Bootstrap-Deploy-Secret-OneTime-2026!',
  mutateEcho = null,
  mutateUnlockShare = null,
  onUnlockSharePost = null,
  failDeleteUnlockShare = false,
  omitStatusRecoverySalt = false,
  omitStatusRecoveryPk = false,
  registrationMode = 'open',
} = {}) {
  const users = new Map();
  const challenges = new Map();
  let rootBootstrapped = false;
  let currentSession = null;
  let seq = 0;
  const requests = [];

  const mintSession = (user, authMethod = 'pqc') => {
    const sid = `sess_${++seq}`;
    // H6: Sessions NEVER pre-mint unlock_share! Client explicitly POSTs { create: true } iff !strictVolatile.
    currentSession = {
      session_id: sid,
      username: user.username,
      unlock_share_b64: null,
      strict_volatile: false,
      strict_volatile_ver: 0,
      auth_method: authMethod,
    };
    return currentSession;
  };

  const applyEcho = (route, payload) => (typeof mutateEcho === 'function' ? mutateEcho(route, { ...payload }) : payload);
  const rotationVolumesByUser = new Map();
  let rotationVolumesStatusOverride = null;
  let lastSubmittedVolumeHandoffs = null;
  let lastRotateIdentitySubmission = null;
  let rotateIdentityExtraResponse = {};
  const preStagedHandoffBatches = [];
  let rotationHandoffsHandler = null;

  const fetchFn = async (url, init = {}) => {
    const path = new URL(url, origin).pathname;
    const method = (init.method || 'GET').toUpperCase();
    const parsedBody = init.body ? JSON.parse(init.body) : null;
    requests.push({ method, path, body: parsedBody });

    if (method === 'GET' && path === '/api/cloud-auth/status') {
      const user = currentSession ? users.get(currentSession.username) : null;
      return makeResponse(200, {
        signed_in: Boolean(user),
        cloud_user: user?.username ?? null,
        uid: user?.uid ?? null,
        gid: user?.gid ?? null,
        groups: user ? [user.gid] : [],
        root_bootstrapped: rootBootstrapped,
        user_id: user?.user_id ?? null,
        key_version: user?.key_version ?? null,
        keyless: user?.keyless ?? false,
        ml_kem_1024_pk_b64: user?.ml_kem_1024_pk_b64 ?? null,
        ml_dsa_87_pk_b64: user?.ml_dsa_87_pk_b64 ?? null,
        pw_wrapped_keys: user && !user.keyless ? user.pw_wrapped_keys : null,
        strict_volatile: Boolean(currentSession?.strict_volatile),
        strict_volatile_ver: currentSession?.strict_volatile_ver ?? 0,
        registration_mode: registrationMode,
        registration_enabled: registrationMode === 'open',
        ...(user && !user.keyless && !omitStatusRecoverySalt
          ? { recovery_salt_b64: user.recovery_salt_b64 }
          : {}),
        ...(user && !user.keyless && !omitStatusRecoveryPk
          ? { recovery_pk_b64: user.recovery_pk_b64 }
          : {}),
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/bootstrap-root') {
      if (rootBootstrapped) return makeResponse(409, { error: 'Root already bootstrapped' });
      if (parsedBody.bootstrap_secret !== expectedBootstrapSecret) {
        return makeResponse(401, { error: 'Invalid deployment bootstrap secret' });
      }
      assert.equal(parsedBody.user_id, ROOT_USER_ID);
      assert.equal(parsedBody.recovery_key_b64, undefined, 'recovery_key_b64 MUST NEVER be sent');
      assert.equal(parsedBody.recovery_key_display, undefined, 'recovery_key_display MUST NEVER be sent');
      const user = {
        username: 'root',
        uid: 0,
        gid: 0,
        user_id: ROOT_USER_ID,
        key_version: 1,
        keyless: false,
        kdf: parsedBody.kdf,
        recovery_salt_b64: parsedBody.recovery_salt_b64 || parsedBody.kdf.salt_b64,
        auth_pk_b64: parsedBody.auth_pk_b64,
        recovery_pk_b64: parsedBody.recovery_pk_b64,
        ml_kem_1024_pk_b64: parsedBody.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: parsedBody.ml_dsa_87_pk_b64,
        pw_wrapped_keys: parsedBody.pw_wrapped_keys,
        recovery_wrapped_keys: parsedBody.recovery_wrapped_keys,
      };
      users.set('root', user);
      rootBootstrapped = true;
      const sess = mintSession(user);
      return makeResponse(200, applyEcho('bootstrap-root', {
        username: 'root',
        uid: 0,
        gid: 0,
        groups: [0],
        user_id: user.user_id,
        key_version: 1,
        keyless: false,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
      }), { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
    }

    if (method === 'POST' && path === '/api/cloud-auth/register') {
      if (registrationMode !== 'open') {
        const msg = registrationMode === 'invite'
          ? 'Account registration requires an invitation.'
          : 'Account registration is currently disabled by server policy.';
        return makeResponse(403, {
          error: msg,
          code: registrationMode === 'invite' ? 'registration_invite_required' : 'registration_closed',
          registration_mode: registrationMode,
        });
      }
      assert.equal(parsedBody.password, undefined, 'raw password MUST NEVER be sent on register');
      assert.equal(parsedBody.recovery_key_b64, undefined, 'recovery_key MUST NEVER be sent on register');
      assert.match(parsedBody.user_id, /^u-[0-9a-f]{32}$/);
      assert.equal(decodeBase64Url(parsedBody.auth_pk_b64).byteLength, 2592);
      assert.equal(decodeBase64Url(parsedBody.recovery_pk_b64).byteLength, 2592);
      assert.equal(decodeBase64Url(parsedBody.ml_kem_1024_pk_b64).byteLength, 1568);
      assert.equal(decodeBase64Url(parsedBody.ml_dsa_87_pk_b64).byteLength, 2592);
      const uid = 1000 + users.size;
      const user = {
        username: parsedBody.username,
        uid,
        gid: uid,
        user_id: parsedBody.user_id,
        key_version: 1,
        keyless: false,
        kdf: parsedBody.kdf,
        recovery_salt_b64: parsedBody.recovery_salt_b64 || parsedBody.kdf.salt_b64,
        auth_pk_b64: parsedBody.auth_pk_b64,
        recovery_pk_b64: parsedBody.recovery_pk_b64,
        ml_kem_1024_pk_b64: parsedBody.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: parsedBody.ml_dsa_87_pk_b64,
        pw_wrapped_keys: parsedBody.pw_wrapped_keys,
        recovery_wrapped_keys: parsedBody.recovery_wrapped_keys,
      };
      users.set(user.username, user);
      const sess = mintSession(user);
      return makeResponse(201, applyEcho('register', {
        username: user.username,
        uid,
        gid: uid,
        groups: [uid],
        user_id: user.user_id,
        key_version: 1,
        keyless: false,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
      }), { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
    }

    if (method === 'POST' && path === '/api/cloud-auth/enroll-vault') {
      const user = currentSession ? users.get(currentSession.username) : null;
      if (!user || !user.keyless) return makeResponse(409, { error: 'Not a keyless session' });
      // H3: Server strictly requires `user_id` matching the authenticated keyless user!
      if (parsedBody.user_id !== user.user_id) {
        return makeResponse(400, { error: 'enroll-vault user_id missing or mismatched' });
      }
      user.keyless = false;
      user.key_version = 1;
      user.kdf = parsedBody.kdf;
      user.recovery_salt_b64 = parsedBody.recovery_salt_b64 || parsedBody.kdf.salt_b64;
      user.auth_pk_b64 = parsedBody.auth_pk_b64;
      user.recovery_pk_b64 = parsedBody.recovery_pk_b64;
      user.ml_kem_1024_pk_b64 = parsedBody.ml_kem_1024_pk_b64;
      user.ml_dsa_87_pk_b64 = parsedBody.ml_dsa_87_pk_b64;
      user.pw_wrapped_keys = parsedBody.pw_wrapped_keys;
      user.recovery_wrapped_keys = parsedBody.recovery_wrapped_keys;
      return makeResponse(200, applyEcho('enroll-vault', {
        ok: true,
        user_id: user.user_id,
        key_version: 1,
        keyless: false,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
      }));
    }

    if (method === 'POST' && path === '/api/cloud-auth/challenge') {
      const user = users.get(parsedBody.username);
      if (!user) return makeResponse(404, { error: 'unknown user' });
      const cid = `ch_${++seq}`;
      const nonce_b64 = encodeBase64Url(randomBytes(32));
      const purpose = parsedBody.purpose || 'login';
      const kdf = purpose === 'recovery'
        ? { ...user.kdf, salt_b64: user.recovery_salt_b64 }
        : user.kdf;
      challenges.set(cid, {
        username: user.username,
        user_id: user.user_id,
        purpose,
        action: parsedBody.action ?? null,
        nonce_b64,
      });
      // M8: `/challenge` does NOT expose `key_version`!
      return makeResponse(200, {
        user_id: user.user_id,
        kdf,
        challenge_id: cid,
        nonce_b64,
        expires_at: Math.floor(Date.now() / 1000) + 120,
        keyless: user.keyless,
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/sudo') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (!ch || ch.purpose !== 'reauth' || ch.action !== 'sudo' || ch.username !== currentSession.username) {
        return makeResponse(401, { error: 'invalid sudo reauth challenge' });
      }
      assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
      return makeResponse(200, { ok: true, sudo_verified: true, username: currentSession.username });
    }

    if (method === 'POST' && path === '/api/cloud-auth/login') {
      assert.equal(parsedBody.password, undefined, 'raw password MUST NEVER be sent on login');
      const caller = currentSession ? users.get(currentSession.username) : null;
      // M1: Privileged root switch (`switch: true`, `!sudo`) when caller is root (uid === 0)
      // MUST NOT submit a login challenge!
      if (parsedBody.switch === true && !parsedBody.sudo && caller?.uid === 0) {
        assert.equal(
          parsedBody.challenge_id,
          undefined,
          'M1: privileged root switch MUST NOT submit an unconsumed challenge_id',
        );
        assert.equal(
          parsedBody.signature_b64,
          undefined,
          'M1: privileged root switch MUST NOT submit signature_b64',
        );
        const target = users.get(parsedBody.username);
        if (!target) return makeResponse(404, { error: 'unknown target user' });
        const sess = mintSession(target);
        return makeResponse(200, {
          username: target.username,
          uid: target.uid,
          gid: target.gid,
          groups: [target.gid],
          user_id: target.user_id,
          key_version: target.key_version,
          keyless: target.keyless,
          root_switched: true,
        }, { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
      }
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (parsedBody.sudo === true) {
        // M1: sudo login switch MUST verify the CURRENT caller's `reauth` `sudo` challenge!
        if (!currentSession || !ch || ch.purpose !== 'reauth' || ch.action !== 'sudo' || ch.username !== currentSession.username) {
          return makeResponse(401, { error: 'invalid sudo reauth challenge for login switch' });
        }
        assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
        const target = users.get(parsedBody.username);
        if (!target) return makeResponse(404, { error: 'unknown target user' });
        const sess = mintSession(target);
        return makeResponse(200, {
          username: target.username,
          uid: target.uid,
          gid: target.gid,
          groups: [target.gid],
          user_id: target.user_id,
          key_version: target.key_version,
          keyless: target.keyless,
          sudo_switched: true,
        }, { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
      }
      if (!ch || ch.purpose !== 'login' || ch.username !== parsedBody.username) {
        return makeResponse(401, { error: 'invalid or replayed challenge' });
      }
      const user = users.get(parsedBody.username);
      const okSig = wasmMod.wasm_verify_login_challenge(
        user.auth_pk_b64,
        origin,
        user.user_id,
        parsedBody.challenge_id,
        ch.nonce_b64,
        parsedBody.signature_b64,
      );
      if (!okSig) return makeResponse(401, { error: 'invalid ML-DSA-87 signature' });
      const canReuse = Boolean(
        currentSession
        && currentSession.username === user.username
        && currentSession.auth_method === 'pqc',
      );
      const sess = canReuse ? currentSession : mintSession(user);
      return makeResponse(200, {
        username: user.username,
        uid: user.uid,
        gid: user.gid,
        groups: [user.gid],
        user_id: user.user_id,
        key_version: user.key_version,
        keyless: false,
        session_preserved: canReuse,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
      }, { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
    }

    if (method === 'GET' && path === '/api/cloud-auth/unlock-share') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      if (!currentSession.unlock_share_b64) {
        return makeResponse(404, { error: 'unlock share not minted' });
      }
      const user = users.get(currentSession.username);
      const resp = {
        unlock_share_b64: currentSession.unlock_share_b64,
        session_id: currentSession.session_id,
        user_id: user.user_id,
        key_version: user.key_version,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
      };
      return makeResponse(200, typeof mutateUnlockShare === 'function' ? mutateUnlockShare('GET', resp) : resp);
    }

    if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      if (typeof onUnlockSharePost === 'function') {
        await onUnlockSharePost();
      }
      // Agreed server contract from wcr2-server: POST /unlock-share strictly requires {"create": true}.
      if (parsedBody?.create !== true) {
        return makeResponse(400, { error: 'POST /unlock-share requires explicit {"create": true}' });
      }
      const user = users.get(currentSession.username);
      if (currentSession.strict_volatile) {
        if (
          parsedBody?.clear_strict_volatile === true
          && parsedBody?.expected_strict_ver === currentSession.strict_volatile_ver
        ) {
          currentSession.strict_volatile = false;
          currentSession.strict_volatile_ver += 1;
        } else {
          return makeResponse(409, {
            error: 'Strict volatile-only mode is enabled for this session',
            code: 'strict_volatile_enabled',
            strict_volatile: true,
            strict_volatile_ver: currentSession.strict_volatile_ver,
            user_id: user.user_id,
            key_version: user.key_version,
            ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
          });
        }
      }
      currentSession.unlock_share_b64 = encodeBase64Url(randomBytes(32));
      const resp = {
        unlock_share_b64: currentSession.unlock_share_b64,
        session_id: currentSession.session_id,
        user_id: user.user_id,
        key_version: user.key_version,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        strict_volatile_ver: currentSession.strict_volatile_ver,
      };
      return makeResponse(200, typeof mutateUnlockShare === 'function' ? mutateUnlockShare('POST', resp) : resp);
    }

    if (method === 'DELETE' && path === '/api/cloud-auth/unlock-share') {
      if (failDeleteUnlockShare) return makeResponse(503, { error: 'offline' });
      const strictParam = new URL(url, origin).searchParams.get('strict');
      const strictFlag = typeof parsedBody?.strict_volatile === 'boolean'
        ? parsedBody.strict_volatile
        : (strictParam === '1' || strictParam === 'true'
            ? true
            : (strictParam === '0' || strictParam === 'false' ? false : null));
      if (currentSession) {
        if (strictFlag === true) {
          currentSession.unlock_share_b64 = null;
          currentSession.strict_volatile = true;
          currentSession.strict_volatile_ver += 1;
        } else if (strictFlag === false) {
          if (typeof parsedBody?.expected_strict_ver !== 'number') {
            return makeResponse(400, {
              error: 'strict_volatile=false requires explicit expected_strict_ver',
            });
          }
          if (parsedBody.expected_strict_ver !== currentSession.strict_volatile_ver) {
            return makeResponse(409, {
              error: 'Strict volatile version mismatch',
              code: 'strict_volatile_version_mismatch',
              strict_volatile: currentSession.strict_volatile,
              strict_volatile_ver: currentSession.strict_volatile_ver,
            });
          }
          currentSession.strict_volatile = false;
          currentSession.strict_volatile_ver += 1;
        } else {
          currentSession.unlock_share_b64 = null;
        }
      }
      return makeResponse(200, {
        ok: true,
        cleared: strictFlag !== false,
        strict_volatile: Boolean(currentSession?.strict_volatile),
        strict_volatile_ver: currentSession?.strict_volatile_ver ?? 0,
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/password') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (!ch || ch.purpose !== 'reauth' || ch.action !== 'change_password') {
        return makeResponse(401, { error: 'invalid reauth challenge' });
      }
      assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
      assert.ok(parsedBody.new_kdf && parsedBody.new_kdf.salt_b64, 'M2: new_kdf required');
      const user = users.get(currentSession.username);
      user.kdf = parsedBody.new_kdf;
      user.auth_pk_b64 = parsedBody.new_auth_pk_b64;
      user.pw_wrapped_keys = parsedBody.new_pw_wrapped_keys;
      // M4: password change rotates active session!
      const sess = mintSession(user);
      return makeResponse(200, applyEcho('password', {
        ok: true,
        user_id: user.user_id,
        key_version: user.key_version,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
      }), { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
    }

    if (method === 'POST' && path === '/api/cloud-auth/recover/unlock') {
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (!ch || ch.purpose !== 'recovery' || ch.username !== parsedBody.username) {
        return makeResponse(401, { error: 'invalid recovery challenge' });
      }
      assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
      const user = users.get(parsedBody.username);
      const nextCid = `ch_commit_${++seq}`;
      const nextNonce = encodeBase64Url(randomBytes(32));
      challenges.set(nextCid, {
        username: user.username,
        user_id: user.user_id,
        purpose: 'recovery_commit',
        nonce_b64: nextNonce,
      });
      return makeResponse(200, {
        recovery_wrapped_keys: user.recovery_wrapped_keys,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        key_version: user.key_version,
        next_challenge_id: nextCid,
        next_nonce_b64: nextNonce,
        expires_at: Math.floor(Date.now() / 1000) + 120,
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/recover/commit') {
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (!ch || ch.purpose !== 'recovery_commit' || ch.username !== parsedBody.username) {
        return makeResponse(401, { error: 'invalid recovery commit challenge' });
      }
      assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
      assert.ok(parsedBody.new_kdf && parsedBody.new_kdf.salt_b64, 'M2: new_kdf required on recover/commit');
      const user = users.get(parsedBody.username);
      user.kdf = parsedBody.new_kdf;
      user.auth_pk_b64 = parsedBody.new_auth_pk_b64;
      user.pw_wrapped_keys = parsedBody.new_pw_wrapped_keys;
      currentSession = null;
      return makeResponse(200, { ok: true });
    }

    if (method === 'GET' && path === '/api/cloud-auth/rotation-volumes') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      if (rotationVolumesStatusOverride !== null) {
        return makeResponse(rotationVolumesStatusOverride, { error: 'rotation volumes unavailable' });
      }
      const user = users.get(currentSession.username);
      if (!user || user.keyless) return makeResponse(200, { ok: true, volumes: [] });
      const vols = rotationVolumesByUser.get(user.username) ?? [];
      return makeResponse(200, { ok: true, volumes: structuredClone(vols) });
    }

    if (method === 'POST' && path === '/api/cloud-auth/rotation-handoffs') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      const handoffs = parsedBody?.handoffs;
      if (!Array.isArray(handoffs) || handoffs.length > 256) {
        return makeResponse(400, { error: 'invalid or oversized rotation handoffs batch (max 256)' });
      }
      if (typeof rotationHandoffsHandler === 'function') {
        const custom = rotationHandoffsHandler(handoffs, preStagedHandoffBatches.length);
        if (custom) return custom;
      }
      preStagedHandoffBatches.push(structuredClone(handoffs));
      return makeResponse(200, { ok: true, applied: handoffs.length, skipped_handoffs: [] });
    }

    if (method === 'POST' && path === '/api/cloud-auth/rotate-identity') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
      if (!ch || ch.purpose !== 'reauth' || ch.action !== 'rotate_identity') {
        return makeResponse(401, { error: 'invalid rotate challenge' });
      }
      assert.equal(decodeBase64Url(parsedBody.signature_b64).byteLength, 4627);
      // H2: Server requires recovery proof-of-possession signature alongside password reauth signature!
      assert.equal(
        typeof parsedBody.recovery_sig_b64,
        'string',
        'H2: rotate-identity MUST include recovery_sig_b64',
      );
      assert.equal(decodeBase64Url(parsedBody.recovery_sig_b64).byteLength, 4627);
      if (Array.isArray(parsedBody.volume_handoffs) && parsedBody.volume_handoffs.length > 256) {
        return makeResponse(400, { error: 'Too many volume_handoffs in identity rotation request' });
      }
      const user = users.get(currentSession.username);
      user.key_version = parsedBody.new_key_version;
      user.ml_kem_1024_pk_b64 = parsedBody.ml_kem_1024_pk_b64;
      user.ml_dsa_87_pk_b64 = parsedBody.ml_dsa_87_pk_b64;
      user.pw_wrapped_keys = parsedBody.pw_wrapped_keys;
      user.recovery_wrapped_keys = parsedBody.recovery_wrapped_keys;
      lastSubmittedVolumeHandoffs = parsedBody.volume_handoffs ?? [];
      lastRotateIdentitySubmission = {
        challenge: structuredClone(ch),
        body: structuredClone(parsedBody),
      };
      // M4: rotate-identity rotates active session!
      const sess = mintSession(user);
      return makeResponse(200, applyEcho('rotate-identity', {
        ok: true,
        user_id: user.user_id,
        key_version: user.key_version,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
        recovery_salt_b64: user.recovery_salt_b64,
        ...rotateIdentityExtraResponse,
      }), { 'set-cookie': `os_session=${sess.session_id}; HttpOnly; Path=/` });
    }

    return makeResponse(404, { error: `Unhandled route ${method} ${path}` });
  };

  return {
    origin,
    expectedBootstrapSecret,
    users,
    requests,
    fetchFn,
    getSessionId: () => currentSession?.session_id ?? null,
    getUnlockShare: () => currentSession?.unlock_share_b64 ?? null,
    getPendingChallengeCount: () => challenges.size,
    seedKeylessUser(username, userId) {
      const user = {
        username,
        uid: 1000 + users.size,
        gid: 1000 + users.size,
        user_id: userId,
        key_version: 0,
        keyless: true,
      };
      users.set(username, user);
      mintSession(user);
      return user;
    },
    getStrictVolatile() {
      return Boolean(currentSession?.strict_volatile);
    },
    clearSession() {
      currentSession = null;
    },
    setRotationVolumes(username, volumes) {
      rotationVolumesByUser.set(username, volumes);
    },
    setRotationVolumesStatus(statusCode) {
      rotationVolumesStatusOverride = statusCode;
    },
    getLastVolumeHandoffs() {
      return lastSubmittedVolumeHandoffs;
    },
    getLastRotateIdentitySubmission() {
      return lastRotateIdentitySubmission;
    },
    setRotateIdentityExtraResponse(extra) {
      rotateIdentityExtraResponse = extra ?? {};
    },
    getPreStagedHandoffBatches() {
      return preStagedHandoffBatches;
    },
    clearPreStagedHandoffBatches() {
      preStagedHandoffBatches.length = 0;
    },
    setRotationHandoffsHandler(fn) {
      rotationHandoffsHandler = fn;
    },
  };
}

// ---------------------------------------------------------------------------
// 1. B2 Independent Root Passphrase + M8 Challenge + Argon2id Floor + Opus X4
// ---------------------------------------------------------------------------
test('B2 independent root passphrase, Argon2id floor, M8 challenge, and Opus X4 verification', async () => {
  const mod = await loadPqcAuth();
  assert.equal(typeof mod.wasm_generate_user_enrollment_with_bundle_bytes, 'function');
  assert.equal(typeof mod.wasm_unwrap_and_verify_user_bundle_bytes, 'function');
  assert.equal(typeof mod.wasm_verify_bundle_bytes_against_public_keys, 'function');
  assert.equal(typeof mod.wasm_sign_rotate_identity_recovery_proof, 'function');
  assert.equal(mod.wasm_unwrap_user_keys, undefined, 'Legacy base64 seed unwrap export must remain removed');

  // Verify KDF anti-downgrade floor (< 49152 KiB) & OOM cap (> 262144 KiB) rejected before allocation.
  const downgradedKdf = JSON.stringify({
    alg: 'argon2id',
    m_kib: 16384,
    t: 3,
    p: 1,
    salt_b64: encodeBase64Url(randomBytes(32)),
  });
  assert.throws(
    () => mod.wasm_sign_login_challenge('pw', 'u-0123456789abcdef0123456789abcdef', downgradedKdf, 'https://os.test', 'ch_1', encodeBase64Url(randomBytes(32))),
    /out of allowed range/i,
  );
  const oversizedKdf = JSON.stringify({
    alg: 'argon2id',
    m_kib: 524288,
    t: 1,
    p: 1,
    salt_b64: encodeBase64Url(randomBytes(32)),
  });
  assert.throws(
    () => mod.wasm_sign_login_challenge('pw', 'u-0123456789abcdef0123456789abcdef', oversizedKdf, 'https://os.test', 'ch_1', encodeBase64Url(randomBytes(32))),
    /out of allowed range/i,
  );

  const server = createMockCloudAuthServer(mod);
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });

  try {
    // B2: Using the same value for bootstrapSecret and rootPassword MUST reject!
    await assert.rejects(
      () => pqcBootstrapRoot(server.expectedBootstrapSecret, server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /must differ/i,
    );

    // B2: Ordinary pqcCloudLogin('root', ...) before bootstrap MUST reject (never silently reuse bootstrap secret!).
    await assert.rejects(
      () => pqcCloudLogin('root', server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      err => err.code === 'ROOT_BOOTSTRAP_REQUIRED',
    );

    // B2: Bootstrap root with independent rootPassword !== bootstrapSecret.
    const rootPass = 'Independent-Root-Passphrase-CNSA2!';
    const boot = await pqcBootstrapRoot(server.expectedBootstrapSecret, rootPass, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(boot.bootstrapped, true);
    assert.equal(boot.user_id, ROOT_USER_ID);
    assert.equal(boot.vault.unlocked, true);
    assert.equal(boot.vault.workerAck, true);
    assert.match(boot.recovery_key_display, /^[0-9A-F]{8}(-[0-9A-F]{8}){7}$/);
    const rootSeeds = kernel.getBundleSnapshot();
    assert.equal(rootSeeds?.byteLength, 96);

    // H4: Verify ZERO plaintext seeds crossed Worker RPC or appeared in pqcBootstrapRoot return!
    assertNoSeedMaterial(boot, [rootSeeds], 'pqcBootstrapRoot return');
    assertNoSeedMaterial(kernel.calls, [rootSeeds], 'pqcBootstrapRoot RPC trace');

    // B2: Deployment bootstrapSecret MUST fail 401 on ordinary root login afterwards!
    await assert.rejects(
      () => pqcCloudLogin('root', server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /invalid ML-DSA-87 signature/,
    );

    // Subsequent root login with independent rootPass succeeds (even though /challenge omits key_version per M8).
    const relogin = await pqcCloudLogin('root', rootPass, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(relogin.bootstrapped, undefined);
    assert.equal(relogin.vault.unlocked, true);
    assert.equal(relogin.vault.workerAck, true);
    assert.deepEqual(kernel.getBundleSnapshot(), rootSeeds);
    assertNoSeedMaterial(relogin, [rootSeeds], 'pqcCloudLogin return');
    assertNoSeedMaterial(kernel.calls, [rootSeeds], 'pqcCloudLogin RPC trace');

    // Opus X4: Tampered server public key MUST fail Worker constant-time unwrap verification!
    const rootUser = server.users.get('root');
    const origKem = rootUser.ml_kem_1024_pk_b64;
    const tampered = decodeBase64Url(origKem);
    tampered[0] ^= 0xff;
    rootUser.ml_kem_1024_pk_b64 = encodeBase64Url(tampered);
    await assert.rejects(
      () => pqcCloudLogin('root', rootPass, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /public key/i,
    );
    rootUser.ml_kem_1024_pk_b64 = origKem;
  } finally {
    kernel.close();
  }
});


// ---------------------------------------------------------------------------
// 2. H3 Keyless Enrollment (`user_id` required) & Server Echo Verification + L1 Worker Ack
// ---------------------------------------------------------------------------
test('H3 server echo verification across enrollment/register/bootstrap/rotate/password & L1 workerAck gate', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();

  // Tampering server echo on register -> rejects, discards staged bundle, NEVER installs custody!
  for (const field of ['user_id', 'key_version', 'ml_kem_1024_pk_b64', 'ml_dsa_87_pk_b64', 'pw_wrapped_keys']) {
    const server = createMockCloudAuthServer(mod, {
      mutateEcho: (route, body) => {
        if (route !== 'register') return body;
        if (field === 'user_id') body.user_id = 'u-ffffffffffffffffffffffffffffffff';
        if (field === 'key_version') body.key_version = 99;
        if (field === 'ml_kem_1024_pk_b64') body.ml_kem_1024_pk_b64 = 'tampered';
        if (field === 'ml_dsa_87_pk_b64') body.ml_dsa_87_pk_b64 = 'tampered';
        if (field === 'pw_wrapped_keys') body.pw_wrapped_keys = { ...body.pw_wrapped_keys, ct_b64: 'tampered' };
        return body;
      },
    });
    const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
    try {
      await assert.rejects(
        () => pqcCloudRegister(`tamper_${field}`, 'Pass-1234!', {
          origin: server.origin,
          fetchFn: server.fetchFn,
          kernelPort: kernel,
          storage,
          idleLockMs: 0,
        }),
        /echoed/i,
      );
      assert.equal(kernel.getBundleSnapshot(), null, `Custody MUST NOT install when ${field} echo is tampered`);
    } finally {
      kernel.close();
    }
  }

  // H3: Keyless enrollment REQUIRES explicit expected account binding, sends `user_id`, and rejects tampered echo.
  const serverOk = createMockCloudAuthServer(mod);
  const kernelOk = createRealVaultKernelPort({ wasmModule: mod, fetchFn: serverOk.fetchFn, idbFactory: idb });
  try {
    const keylessId = 'u-11111111111111111111111111111111';
    const eve = serverOk.seedKeylessUser('oidc_eve', keylessId);
    // H3: Calling pqcEnrollVault(null, ...) with NO expected binding MUST fail closed!
    await assert.rejects(
      () => pqcEnrollVault(null, 'Eve-Vault-Pass-1!', {
        origin: serverOk.origin,
        fetchFn: serverOk.fetchFn,
        kernelPort: kernelOk,
        storage,
        idleLockMs: 0,
      }),
      /expected account binding/i,
    );
    const enrolled = await pqcEnrollVault(keylessId, 'Eve-Vault-Pass-1!', {
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: kernelOk,
      expectedUsername: 'oidc_eve',
      expectedUid: eve.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(enrolled.vault.unlocked, true);
    assert.equal(enrolled.vault.workerAck, true);
    const enrollReq = serverOk.requests.find(r => r.path === '/api/cloud-auth/enroll-vault');
    assert.equal(enrollReq?.body?.user_id, keylessId, 'H3: enroll-vault body MUST include user_id');
    const seeds = kernelOk.getBundleSnapshot();
    assert.equal(seeds?.byteLength, 96);
    assertNoSeedMaterial(enrolled, [seeds], 'pqcEnrollVault return');
    assertNoSeedMaterial(kernelOk.calls, [seeds], 'pqcEnrollVault RPC trace');

    // L1: A Worker returning `{ unlocked: true }` WITHOUT `workerAck: true` MUST NOT report unlocked!
    const badAckKernel = {
      async request(type) {
        if (type === 'vault_status') return { unlocked: false, epoch: 0 };
        if (type === 'vault_unwrap_and_install') return { unlocked: true }; // missing workerAck: true!
        if (type === 'vault_restore_reload') return { unlocked: true }; // missing workerAck: true!
        throw new Error(`unexpected ${type}`);
      },
    };
    const badUnlock = await pqcUnlockVault('oidc_eve', 'Eve-Vault-Pass-1!', {
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: badAckKernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(badUnlock.unlocked, false, 'L1: unlocked MUST be false without explicit workerAck === true');
    assert.equal(badUnlock.workerAck, false);

    const badRestore = await restoreVaultOnReload({
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: badAckKernel,
      expectedUserId: keylessId,
      expectedCloudUser: 'oidc_eve',
      expectedUid: eve.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(badRestore.unlocked, false, 'L1: restoreVaultOnReload MUST be false without explicit workerAck === true');
    assert.equal(badRestore.workerAck, false);
  } finally {
    kernelOk.close();
  }
});

// ---------------------------------------------------------------------------
// 3. H6 Strict Volatile Hardening, Read-Only GET /unlock-share & Epoch Serialization
// ---------------------------------------------------------------------------
test('H6 strict volatile mode: authoritative in-memory flag, read-only GET /unlock-share, and serialized IDB race fence', async () => {
  const mod = await loadPqcAuth();
  let releasePostShare = null;
  let postShareStarted = null;
  const server = createMockCloudAuthServer(mod, {
    onUnlockSharePost: async () => {
      if (postShareStarted) {
        postShareStarted();
        await new Promise(resolve => { releasePostShare = resolve; });
      }
    },
  });
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const kernel1 = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });

  try {
    const reg = await pqcCloudRegister('alice', 'Alice-PQC-Vault-Secret!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel1,
      storage,
      idleLockMs: 0,
    });
    assert.equal(reg.vault.unlocked, true);
    assert.equal(reg.vault.reload_persisted, true);
    const originalSeeds = kernel1.getBundleSnapshot();
    assert.equal(originalSeeds?.byteLength, 96);

    // Non-strict register MUST have explicitly called POST /unlock-share { create: true }.
    const postMint = server.requests.find(r => r.method === 'POST' && r.path === '/api/cloud-auth/unlock-share');
    assert.deepEqual(postMint?.body, { create: true });

    // IDB holds ONLY non-extractable HKDF CryptoKey + AES-256-GCM ciphertext (never plaintext seeds).
    const dump = idb.dump();
    const localShare = dump.get('local_share');
    const wrappedRecord = dump.get('wrapped_bundle');
    assert.equal(localShare?.extractable, false, 'local_share MUST be non-extractable');
    assert.equal(wrappedRecord?.v, 3);
    assert.equal(wrappedRecord?.user_id, reg.user_id);
    const ctBytes = decodeBase64Url(wrappedRecord.ct_b64);
    assert.equal(ctBytes.byteLength, 96 + 16);
    assert.notDeepEqual(ctBytes.subarray(0, 96), originalSeeds);

    // Reload restore uses STRICTLY read-only GET /unlock-share (NEVER POST!).
    const reqCountBeforeRestore = server.requests.length;
    const kernel2 = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: reg.uid }),
    });
    try {
      const restored = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'alice',
        expectedUid: reg.uid,
        storage,
        idleLockMs: 0,
      });
      assert.equal(restored.unlocked, true);
      assert.equal(restored.workerAck, true);
      assert.deepEqual(kernel2.getBundleSnapshot(), originalSeeds);
      assertNoSeedMaterial(restored, [originalSeeds], 'restoreVaultOnReload return');
      assertNoSeedMaterial(kernel2.calls, [originalSeeds], 'restoreVaultOnReload RPC trace');

      const restoreReqs = server.requests.slice(reqCountBeforeRestore);
      assert.ok(restoreReqs.some(r => r.method === 'GET' && r.path === '/api/cloud-auth/unlock-share'));
      assert.ok(!restoreReqs.some(r => r.method === 'POST' && r.path === '/api/cloud-auth/unlock-share'));

      // H6: Authoritative in-memory strict volatile flag survives throwing localStorage.setItem!
      const brokenStorage = createMockStorage({ failWrites: true });
      assert.equal(isStrictVolatileMode(brokenStorage), false);
      const strictRes = await setStrictVolatileMode(true, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        idbFactory: idb,
        storage: brokenStorage,
      });
      assert.equal(strictRes.strict_volatile, true);
      assert.equal(isStrictVolatileMode(brokenStorage), true, 'Failed localStorage write MUST NOT silently revert strictVolatile');
      assert.equal(idb.dump().size, 0, 'Enabling strict volatile must wipe IDB');
      assert.ok(server.requests.some(r => r.method === 'DELETE' && r.path === '/api/cloud-auth/unlock-share'));

      // Strict volatile unlock MUST NOT call POST /unlock-share or write IDB!
      const reqCountBeforeStrictUnlock = server.requests.length;
      const strictUnlock = await pqcUnlockVault('alice', 'Alice-PQC-Vault-Secret!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        storage: brokenStorage,
        idleLockMs: 0,
      });
      assert.equal(strictUnlock.unlocked, true);
      assert.equal(strictUnlock.reload_persisted, false);
      assert.equal(idb.dump().size, 0);
      assert.ok(
        !server.requests.slice(reqCountBeforeStrictUnlock).some(r => r.method === 'POST' && r.path === '/api/cloud-auth/unlock-share'),
        'H6: Strict volatile mode MUST NOT mint server unlock share',
      );

      // Disable strict volatile on normal storage and test mid-flight race: toggle strict=true WHILE
      // POST /unlock-share is in flight -> serialized IDB queue MUST abort persist and leave IDB empty!
      await setStrictVolatileMode(false, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        idbFactory: idb,
        storage,
      });
      const postReached = new Promise(resolve => { postShareStarted = resolve; });
      const racingUnlockPromise = pqcUnlockVault('alice', 'Alice-PQC-Vault-Secret!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        storage,
        idleLockMs: 0,
      });
      await postReached;
      postShareStarted = null;

      let strictSettledBeforePost = false;
      const strictTogglePromise = setStrictVolatileMode(true, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        idbFactory: idb,
        storage,
      }).then(res => {
        strictSettledBeforePost = true;
        return res;
      });
      await new Promise(r => setTimeout(r, 15));
      assert.equal(
        strictSettledBeforePost,
        false,
        'H6: setStrictVolatileMode(true) MUST wait for any in-flight POST /unlock-share & compensating DELETE before resolving',
      );
      releasePostShare?.();
      releasePostShare = null;

      const [strictRaceRes, raceResult] = await Promise.all([strictTogglePromise, racingUnlockPromise]);
      assert.equal(strictRaceRes.strict_volatile, true);
      assert.equal(strictRaceRes.serverCleared, true);
      assert.equal(raceResult.reload_persisted, false, 'H6: in-flight persist MUST abort after strict-volatile toggle');
      assert.equal(idb.dump().size, 0, 'H6: IDB MUST remain empty after strict-volatile race');
      assert.equal(
        server.getUnlockShare(),
        null,
        'H6: compensating DELETE /unlock-share MUST clear the newly minted server share after strict-volatile race',
      );

      // H6: If DELETE /unlock-share fails while enabling strict volatile mode, report serverCleared: false!
      const offlineStrictServer = createMockCloudAuthServer(mod, { failDeleteUnlockShare: true });
      const failedDeleteStrict = await setStrictVolatileMode(true, {
        origin: offlineStrictServer.origin,
        fetchFn: offlineStrictServer.fetchFn,
        kernelPort: kernel2,
        idbFactory: idb,
        storage,
      });
      assert.equal(failedDeleteStrict.strict_volatile, true);
      assert.equal(failedDeleteStrict.serverCleared, false, 'H6: MUST report serverCleared: false when DELETE fails');
      assert.ok(failedDeleteStrict.serverError);
    } finally {
      kernel2.close();
    }
  } finally {
    kernel1.close();
  }
});

// ---------------------------------------------------------------------------
// 4. H5 Lock/Logout Ordering, Custody Epoch Race, Cross-Tab Sync & PID 1 Poweroff
// ---------------------------------------------------------------------------
test('H5 lock/logout ordering, Worker-failure honesty, epoch race fencing, BroadcastChannel cross-tab sync, and poweroff wipe', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  const tabA = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
  });
  const tabB = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'bob', cloud_uid: 1000 }),
  });

  try {
    const bobReg = await pqcCloudRegister('bob', 'Bob-Secret-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    const bobSeeds = tabA.getBundleSnapshot();
    assert.equal(bobSeeds?.byteLength, 96);

    // Tab B restores from split-share IDB so BOTH tabs hold custody.
    const restB = await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB,
      expectedUserId: bobReg.user_id,
      expectedCloudUser: 'bob',
      expectedUid: bobReg.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(restB.unlocked, true);
    assert.deepEqual(tabB.getBundleSnapshot(), bobSeeds);

    // H5 Cross-tab sync: locking Tab A immediately wipes Tab B's Worker custody too!
    const lockA = await pqcLockVault({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      idbFactory: idb,
      BroadcastChannel: hub.BroadcastChannel,
    });
    assert.equal(lockA.ok, true);
    assert.equal(lockA.locked, true);
    assert.equal(lockA.workerErased, true);
    assert.equal(lockA.idbCleared, true);
    assert.equal(lockA.serverShareCleared, true);
    assert.equal(tabA.getBundleSnapshot(), null, 'Tab A custody must be erased');
    assert.equal(tabB.getBundleSnapshot(), null, 'H5: Tab B custody must be wiped via BroadcastChannel');
    assert.equal(idb.dump().size, 0);

    // H5 Honest failure reporting: if Worker lock RPC fails, pqcLockVault MUST report locked: false!
    const failingWorker = {
      async request(type) {
        if (type === 'vault_lock') throw new Error('Worker terminated unexpectedly');
        throw new Error(`unexpected ${type}`);
      },
    };
    const failLock = await pqcLockVault({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: failingWorker,
      idbFactory: idb,
      BroadcastChannel: hub.BroadcastChannel,
    });
    assert.equal(failLock.ok, false);
    assert.equal(failLock.locked, false, 'H5: MUST NEVER report locked: true when Worker erasure failed');
    assert.equal(failLock.workerErased, false);
    assert.match(failLock.workerError, /Worker terminated/);

    // H5 Network failure on DELETE /unlock-share still reports workerErased: true cleanly!
    await pqcUnlockVault('bob', 'Bob-Secret-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    const offlineServer = createMockCloudAuthServer(mod, { failDeleteUnlockShare: true });
    const offlineLock = await pqcLockVault({
      origin: offlineServer.origin,
      fetchFn: offlineServer.fetchFn,
      kernelPort: tabA,
      idbFactory: idb,
      BroadcastChannel: hub.BroadcastChannel,
    });
    assert.equal(offlineLock.workerErased, true, 'Worker erasure succeeds even when network DELETE fails');
    assert.equal(offlineLock.locked, true);
    assert.equal(offlineLock.serverShareCleared, false);
    assert.ok(offlineLock.serverShareError);
    assert.equal(tabA.getBundleSnapshot(), null);

    // H5 Epoch race fencing: an in-flight unlock started BEFORE vault_lock MUST be discarded!
    const epochBeforeLock = tabA.host.getEpoch();
    await pqcUnlockVault('bob', 'Bob-Secret-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    assert.ok(tabA.getBundleSnapshot());
    // Lock bumps epoch; passing stale expectedEpoch MUST refuse to install!
    await tabA.request('vault_lock', { reason: 'lock', wipeIdb: false, broadcast: false });
    const chResp = await server.fetchFn(`${server.origin}/api/cloud-auth/challenge`, {
      method: 'POST',
      body: JSON.stringify({ username: 'bob', purpose: 'login' }),
    }).then(r => r.json());
    const stResp = await server.fetchFn(`${server.origin}/api/cloud-auth/status`).then(r => r.json());
    const staleInstall = await tabA.request('vault_unwrap_and_install', {
      password: 'Bob-Secret-Pass-2026!',
      userId: stResp.user_id,
      kdfParamsJson: JSON.stringify(chResp.kdf),
      pwWrappedJson: JSON.stringify(stResp.pw_wrapped_keys),
      keyVersion: stResp.key_version,
      expectedKemPkB64: stResp.ml_kem_1024_pk_b64,
      expectedDsaPkB64: stResp.ml_dsa_87_pk_b64,
      expectedEpoch: epochBeforeLock,
      persistReload: false,
      strictVolatile: true,
    });
    assert.equal(staleInstall.unlocked, false);
    assert.equal(staleInstall.reason, 'stale_epoch');
    assert.equal(tabA.getBundleSnapshot(), null);

    // H5 PID 1 poweroff wipes Worker custody and broadcasts vault-locked to sibling tabs.
    await pqcUnlockVault('bob', 'Bob-Secret-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB,
      expectedUserId: bobReg.user_id,
      expectedCloudUser: 'bob',
      expectedUid: bobReg.uid,
      storage,
      idleLockMs: 0,
    });
    assert.ok(tabA.getBundleSnapshot());
    assert.ok(tabB.getBundleSnapshot());
    tabA.host.zeroizeCustody({ broadcastType: 'vault-locked' });
    assert.equal(tabA.getBundleSnapshot(), null, 'Poweroff must zeroize Tab A custody');
    assert.equal(tabB.getBundleSnapshot(), null, 'Poweroff broadcast must zeroize sibling Tab B custody');
  } finally {
    tabA.close();
    tabB.close();
  }
});

// ---------------------------------------------------------------------------
// 5. H7 Reload Restore Kernel Identity Binding & `/unlock-share` Metadata Binding
// ---------------------------------------------------------------------------
test('H7 reload restore rejects local-only / mismatched kernel identity and mismatched /unlock-share metadata', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  const kernelReg = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'carol', cloud_uid: 1000 }),
  });

  try {
    const reg = await pqcCloudRegister('carol', 'Carol-Vault-Secret-77!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernelReg,
      storage,
      idleLockMs: 0,
    });
    assert.equal(reg.vault.unlocked, true);
    assert.equal(reg.vault.reload_persisted, true);

    // H7a: Local-only (signed_in: false) kernel MUST reject reload restore!
    const localOnlyKernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: false, cloud_user: null, cloud_uid: null }),
    });
    try {
      const resLocal = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: localOnlyKernel,
        storage,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'carol',
        expectedUid: 1000,
      });
      assert.equal(resLocal.unlocked, false);
      assert.equal(resLocal.reason, 'kernel_not_cloud_signed_in');
      assert.equal(localOnlyKernel.getBundleSnapshot(), null);
    } finally {
      localOnlyKernel.close();
    }

    // H7b: Kernel signed in as a DIFFERENT cloud user MUST reject reload restore!
    const wrongUserKernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'mallory', cloud_uid: 2026 }),
    });
    try {
      const resWrong = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: wrongUserKernel,
        storage,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'carol',
        expectedUid: 1000,
      });
      assert.equal(resWrong.unlocked, false);
      assert.equal(resWrong.reason, 'kernel_identity_mismatch');
      assert.equal(wrongUserKernel.getBundleSnapshot(), null);
    } finally {
      wrongUserKernel.close();
    }

    // H7c + Additional High 1: POST /unlock-share returning mismatched user_id / key_version / PK
    // MUST be rejected AND MUST leave the Worker LOCKED (never unlocked!) on BOTH staged commit
    // (register) AND password unwrap (login)!
    const badShareServer = createMockCloudAuthServer(mod, {
      mutateUnlockShare: (method, body) => {
        if (method === 'POST') return { ...body, key_version: body.key_version + 5 };
        return body;
      },
    });
    const badShareIdb = createMockIdbFactory();
    const badShareKernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: badShareServer.fetchFn,
      idbFactory: badShareIdb,
    });
    try {
      await assert.rejects(
        () => pqcCloudRegister('carol_bad_share', 'Carol-Bad-Share-1!', {
          origin: badShareServer.origin,
          fetchFn: badShareServer.fetchFn,
          kernelPort: badShareKernel,
          storage,
          idleLockMs: 0,
        }),
        /binding mismatch/i,
      );
      assert.equal(badShareIdb.dump().size, 0, 'H7: mismatched /unlock-share metadata MUST NEVER be persisted to IDB');
      assert.equal(
        (await badShareKernel.request('vault_status', {})).unlocked,
        false,
        'Additional High 1: rejected staged unlock MUST leave Worker custody locked (unlocked === false)',
      );
      assert.equal(badShareKernel.getBundleSnapshot(), null, 'Additional High 1: Worker bundle MUST be empty after staged rejection');

      // Also verify password unwrap (`vault_unwrap_and_install`) leaves Worker locked on share mismatch!
      await assert.rejects(
        () => pqcCloudLogin('carol_bad_share', 'Carol-Bad-Share-1!', {
          origin: badShareServer.origin,
          fetchFn: badShareServer.fetchFn,
          kernelPort: badShareKernel,
          storage,
          idleLockMs: 0,
        }),
        /binding mismatch/i,
      );
      assert.equal(badShareIdb.dump().size, 0);
      assert.equal(
        (await badShareKernel.request('vault_status', {})).unlocked,
        false,
        'Additional High 1: rejected login unwrap MUST leave Worker custody locked (unlocked === false)',
      );
      assert.equal(badShareKernel.getBundleSnapshot(), null);
    } finally {
      badShareKernel.close();
    }

    // H7e: Omitting `expectedIdentity` (or passing null/guest) MUST fail closed on BOTH
    // `restoreVaultOnReload()` AND direct `vault_restore_reload` RPC!
    const missingIdKernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'carol', cloud_uid: 1000 }),
    });
    try {
      const noIdClient = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: missingIdKernel,
        storage,
      });
      assert.equal(noIdClient.unlocked, false);
      assert.equal(noIdClient.reason, 'missing_expected_identity');
      assert.equal(missingIdKernel.getBundleSnapshot(), null);

      const guestIdClient = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: missingIdKernel,
        expectedUserId: 'guest',
        expectedCloudUser: 'guest',
        expectedUid: 65534,
        storage,
      });
      assert.equal(guestIdClient.unlocked, false);
      assert.equal(guestIdClient.reason, 'missing_expected_identity');

      const directMissingRpc = await missingIdKernel.request('vault_restore_reload', {
        origin: server.origin,
      });
      assert.equal(directMissingRpc.unlocked, false);
      assert.equal(directMissingRpc.reason, 'missing_expected_identity');
      assert.equal(missingIdKernel.getBundleSnapshot(), null);
    } finally {
      missingIdKernel.close();
    }

    // H7d: GET /unlock-share returning mismatched session_id/PK during restore wipes IDB & fails closed!
    const tamperedGetServer = createMockCloudAuthServer(mod, {
      mutateUnlockShare: (method, body) => (method === 'GET' ? { ...body, session_id: 'sess_hijacked' } : body),
    });
    const kernelTampered = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: async (url, init) => {
        // Delegate GET /unlock-share to return hijacked session_id from original server's user!
        const res = await server.fetchFn(url, init);
        const path = new URL(url, server.origin).pathname;
        if ((init?.method || 'GET').toUpperCase() === 'GET' && path === '/api/cloud-auth/unlock-share') {
          const orig = await res.json();
          return makeResponse(200, { ...orig, session_id: 'sess_hijacked' });
        }
        return res;
      },
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'carol', cloud_uid: 1000 }),
    });
    try {
      const resMismatch = await restoreVaultOnReload({
        origin: tamperedGetServer.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernelTampered,
        storage,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'carol',
        expectedUid: 1000,
      });
      assert.equal(resMismatch.unlocked, false);
      assert.equal(resMismatch.reason, 'binding_mismatch');
      assert.equal(kernelTampered.getBundleSnapshot(), null);
      assert.equal(idb.dump().size, 0, 'H7: binding mismatch on restore must wipe IDB');
    } finally {
      kernelTampered.close();
    }
  } finally {
    kernelReg.close();
  }
});

// ---------------------------------------------------------------------------
// 6. M1 Sudo Reauth + M2 new_kdf Binding + H2 Rotate Recovery PoP + M4 Session Rotation
// ---------------------------------------------------------------------------
test('M1 sudo reauth, M2 new_kdf binding, H2 rotate-identity recovery proof & persisted salt, and M4 session rotation refresh', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);
  const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
  const rotationEvents = [];
  const onSessionRotated = ev => rotationEvents.push(ev);

  try {
    // 1. Register user + seed a second user for sudo switch testing.
    const reg = await pqcCloudRegister('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const originalSeeds = kernel.getBundleSnapshot();
    const recoveryKey = reg.recovery_key_display;
    const origRecoverySalt = server.users.get('dana').recovery_salt_b64;

    // 2. M1: pqcSudo signs caller's `reauth` challenge with `action: "sudo"` (`CTX_REAUTH`).
    const sudoRes = await pqcSudo('Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      username: 'dana',
    });
    assert.equal(sudoRes.sudo_verified, true);
    const sudoChallenge = [...server.requests].reverse().find(r => r.path === '/api/cloud-auth/challenge');
    assert.deepEqual(sudoChallenge?.body, { username: 'dana', purpose: 'reauth', action: 'sudo' });

    // M1: pqcCloudLogin(target, callerPw, { sudo: true }) also uses caller's `reauth` `sudo` challenge!
    server.seedKeylessUser('target_user', 'u-22222222222222222222222222222222');
    // Re-login as dana first so dana is current caller.
    await pqcCloudLogin('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const sudoSwitch = await pqcCloudLogin('target_user', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      storage,
      sudo: true,
      switch: true,
    });
    assert.equal(sudoSwitch.sudo_switched, true);
    assert.equal(sudoSwitch.username, 'target_user');
    assert.equal(kernel.getBundleSnapshot(), null, 'Switching account via sudo locks previous user vault');

    // Log back in as dana for password change + rotation + recovery.
    await pqcCloudLogin('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const sessBeforePwChange = server.getSessionId();

    // 3. M2 + M4: Password change binds new_kdf, preserves exact 96B bundle, rebinds reload wrap
    //    to the NEW session ID, and invokes onSessionRotated({ reason: 'password_change', detachOnly: false })!
    const pwRes = await pqcChangePassword('dana', 'Dana-Pass-1!', 'Dana-Pass-2!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      onSessionRotated,
    });
    assert.equal(pwRes.vault.unlocked, true);
    assert.equal(pwRes.vault.reload_persisted, true);
    assert.deepEqual(kernel.getBundleSnapshot(), originalSeeds, 'Password change preserves exact UserSecretBundle');
    assertNoSeedMaterial(pwRes, [originalSeeds], 'pqcChangePassword return');
    const sessAfterPwChange = server.getSessionId();
    assert.notEqual(sessAfterPwChange, sessBeforePwChange, 'M4: password change rotated session');
    assert.equal(idb.dump().get('wrapped_bundle')?.session_id, sessAfterPwChange, 'M4: reload wrap rebound to new session');
    assert.equal(rotationEvents.at(-1)?.op, 'change_password');
    assert.equal(rotationEvents.at(-1)?.detachOnly, false);

    // Verify new password KDF salt differs from original recovery_salt_b64 (critical precondition for H2!).
    assert.notEqual(server.users.get('dana').kdf.salt_b64, origRecoverySalt);

    // Verify reload restore works IMMEDIATELY with the rebound reload record!
    const kernelReload1 = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'dana', cloud_uid: reg.uid }),
    });
    try {
      const restoredAfterPw = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernelReload1,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'dana',
        expectedUid: reg.uid,
        storage,
        idleLockMs: 0,
      });
      assert.equal(restoredAfterPw.unlocked, true);
      assert.deepEqual(kernelReload1.getBundleSnapshot(), originalSeeds);
    } finally {
      kernelReload1.close();
    }

    // 4. H2 fail-closed: if server status omits `recovery_salt_b64`, pqcRotateIdentity MUST FAIL CLOSED
    //    (NEVER fall back to kdf.salt_b64!).
    const missingSaltServer = createMockCloudAuthServer(mod, { omitStatusRecoverySalt: true });
    const kMissing = createRealVaultKernelPort({ wasmModule: mod, fetchFn: missingSaltServer.fetchFn, idbFactory: createMockIdbFactory() });
    try {
      const mReg = await pqcCloudRegister('no_salt_user', 'Pass-NoSalt-1!', {
        origin: missingSaltServer.origin,
        fetchFn: missingSaltServer.fetchFn,
        kernelPort: kMissing,
        storage,
        idleLockMs: 0,
      });
      await assert.rejects(
        () => pqcRotateIdentity('no_salt_user', 'Pass-NoSalt-1!', mReg.recovery_key_display, {
          origin: missingSaltServer.origin,
          fetchFn: missingSaltServer.fetchFn,
          kernelPort: kMissing,
          storage,
          idleLockMs: 0,
        }),
        /recovery_salt_b64/i,
      );
    } finally {
      kMissing.close();
    }

    // 5. H2 + M4: Identity rotation uses persisted `recovery_salt_b64` (even AFTER password change!),
    //    submits `recovery_sig_b64`, bumps key_version to 2, replaces 96B bundle, rebinds reload wrap
    //    to the NEW rotated session, and fires onSessionRotated({ reason: 'rotate_identity', detachOnly: false })!
    const sessBeforeRotate = server.getSessionId();
    const rotRes = await pqcRotateIdentity('dana', 'Dana-Pass-2!', recoveryKey, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      onSessionRotated,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.vault.unlocked, true);
    assert.equal(rotRes.vault.reload_persisted, true);
    const rotatedSeeds = kernel.getBundleSnapshot();
    assert.equal(rotatedSeeds?.byteLength, 96);
    assert.notDeepEqual(rotatedSeeds, originalSeeds, 'Identity rotation generates fresh ML-KEM + ML-DSA seeds');
    assertNoSeedMaterial(rotRes, [originalSeeds, rotatedSeeds], 'pqcRotateIdentity return');
    assertNoSeedMaterial(kernel.calls, [originalSeeds, rotatedSeeds], 'pqcRotateIdentity RPC trace');
    const sessAfterRotate = server.getSessionId();
    assert.notEqual(sessAfterRotate, sessBeforeRotate);
    assert.equal(idb.dump().get('wrapped_bundle')?.session_id, sessAfterRotate);
    assert.equal(idb.dump().get('wrapped_bundle')?.key_version, 2);
    assert.equal(rotationEvents.at(-1)?.op, 'rotate_identity');
    assert.equal(rotationEvents.at(-1)?.detachOnly, false);

    // 6. M2 + M4: 2-step signed recovery works AFTER BOTH password change AND identity rotation,
    //    preserves the rotated 96B bundle, locks custody, and fires onSessionRotated({ detachOnly: true })!
    await pqcRecoverPassword('dana', recoveryKey, 'Dana-Pass-3-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      onSessionRotated,
    });
    assert.equal(kernel.getBundleSnapshot(), null, 'Recovery wipes current volatile custody');
    assert.equal(rotationEvents.at(-1)?.op, 'recover');
    assert.equal(rotationEvents.at(-1)?.detachOnly, true);

    await pqcCloudLogin('dana', 'Dana-Pass-3-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.deepEqual(kernel.getBundleSnapshot(), rotatedSeeds, '2-step recovery preserves exact post-rotation bundle');
  } finally {
    kernel.close();
  }
});


// ---------------------------------------------------------------------------
// 7. B2 & M3 scripts/seed.mjs Independent Root Passphrase + `--recovery-out` (0600, O_EXCL)
// ---------------------------------------------------------------------------
test('B2 & M3 seed.mjs enforces independent root passphrase, exclusive 0600 --recovery-out, and masks stdout', async () => {
  const mod = await loadPqcAuth();

  // Never fall back to .dev.vars ADMIN_PASSWORD for rootPassword!
  const credsOnlyDevVars = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=deploy-secret-only\nSESSION_SECRET=abc\n',
    localPasswordText: '',
  });
  assert.equal(credsOnlyDevVars.bootstrapSecret, 'deploy-secret-only');
  assert.equal(credsOnlyDevVars.rootPassword, '');

  // If .local-password mistakenly equals ADMIN_PASSWORD, reject reuse!
  const credsSame = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=same-secret\n',
    localPasswordText: 'same-secret\n',
  });
  assert.equal(credsSame.rootPassword, '');

  // Distinct .local-password is accepted.
  const credsDistinct = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=deploy-secret\n',
    localPasswordText: 'independent-root-pass\n',
  });
  assert.equal(credsDistinct.bootstrapSecret, 'deploy-secret');
  assert.equal(credsDistinct.rootPassword, 'independent-root-pass');

  // Test `--recovery-out` exclusive 0600 write & stdout redaction!
  const tmpDir = await mkdtemp(join(tmpdir(), 'os-seed-test-'));
  try {
    const existingPath = join(tmpDir, 'already-exists.txt');
    await writeFile(existingPath, 'do-not-overwrite\n', { mode: 0o600 });

    const server1 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-1' });
    // Pre-existing `--recovery-out` MUST fail EEXIST BEFORE bootstrapping root!
    await assert.rejects(
      () => seedAuthenticate({
        origin: server1.origin,
        bootstrapSecret: 'bs-seed-1',
        rootPassword: 'root-seed-independent-1',
        recoveryOut: existingPath,
        fetchFn: server1.fetchFn,
        log: () => {},
      }),
      err => err.code === 'EEXIST',
    );
    assert.equal(
      server1.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'EEXIST on --recovery-out must fail BEFORE sending /bootstrap-root',
    );

    // Explicit cloudfs claim resolution: rejects retired default, reuses existing claim, or creates personal seed claim.
    await assert.rejects(
      () => resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: {},
        requestedSysroot: 'sr:default:default:default',
        fetchFn: async () => { throw new Error('must not fetch for retired default'); },
      }),
      /retired/i,
    );
    const createdCalls = [];
    const mockClaimFetch = async (url, init = {}) => {
      const p = new URL(url).pathname;
      if (p === '/api/cloud/context') {
        return new Response(JSON.stringify({
          default_org_id: 'org:personal-0',
          default_namespace_id: 'ns:personal-0:default',
          sysroots: [
            { id: 'sr:acme:default:docs', backing: 'cloudfs', claim_generation: 3 },
            { id: 'sr:acme:default:vol', backing: 'cowfs', claim_generation: 0 },
          ],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (p === '/api/cloud/orgs/personal-0/namespaces/default/sysroots' && init.method === 'POST') {
        createdCalls.push(JSON.parse(init.body));
        return new Response(JSON.stringify({
          sysroot: { id: 'sr:personal-0:default:seed', backing: 'cloudfs', claim_generation: 1 },
        }), { status: 201, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('not found', { status: 404 });
    };
    assert.deepEqual(
      await resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: { Origin: 'http://127.0.0.1:8787' },
        requestedSysroot: 'sr:acme:default:docs',
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      { sysrootId: 'sr:acme:default:docs', claimGeneration: 3 },
    );
    await assert.rejects(
      () => resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: {},
        requestedSysroot: 'sr:acme:default:vol',
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      /not an active cloudfs claim/i,
    );
    assert.deepEqual(
      await resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: { Origin: 'http://127.0.0.1:8787' },
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      { sysrootId: 'sr:personal-0:default:seed', claimGeneration: 1 },
    );
    assert.equal(createdCalls.length, 1);
    assert.equal(createdCalls[0].backing, 'cloudfs');
    assert.equal(createdCalls[0].slug, 'seed');

    // Fresh `--recovery-out` writes & fsyncs exact recovery key with mode 0600 BEFORE
    // sending `POST /api/cloud-auth/bootstrap-root`, and redacts stdout!
    const outPath = join(tmpDir, 'root-recovery.txt');
    const logs = [];
    let filePresentBeforePost = false;
    let fileContentBeforePost = '';
    const wrappedFetch1 = async (url, init = {}) => {
      const p = new URL(url, server1.origin).pathname;
      if ((init.method || 'GET').toUpperCase() === 'POST' && p === '/api/cloud-auth/bootstrap-root') {
        try {
          fileContentBeforePost = (await readFile(outPath, 'utf8')).trim();
          filePresentBeforePost = fileContentBeforePost.length > 0;
        } catch {
          filePresentBeforePost = false;
        }
      }
      return server1.fetchFn(url, init);
    };
    const auth = await seedAuthenticate({
      origin: server1.origin,
      bootstrapSecret: 'bs-seed-1',
      rootPassword: 'root-seed-independent-1',
      recoveryOut: outPath,
      fetchFn: wrappedFetch1,
      log: msg => logs.push(msg),
    });
    assert.equal(filePresentBeforePost, true, 'M3: recovery key MUST be written & fsynced BEFORE POST /bootstrap-root');
    assert.equal(fileContentBeforePost, auth.recovery_key_display);
    const st = await stat(outPath);
    assert.equal(st.mode & 0o777, 0o600, '--recovery-out file MUST have mode 0600');
    const writtenKey = (await readFile(outPath, 'utf8')).trim();
    assert.equal(writtenKey, auth.recovery_key_display);
    assert.ok(logs.join('\n').includes('[redacted from stdout]'));
    assert.ok(!logs.join('\n').includes(writtenKey), 'Raw recovery key MUST NEVER be printed to stdout');

    // M3: Without `--recovery-out` / `OS_RECOVERY_OUT` AND without `--allow-stdout-recovery-key`,
    // first root bootstrap MUST FAIL CLOSED before calling `/bootstrap-root`!
    const server2 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-2' });
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: '',
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
      }),
      /--recovery-out|OS_RECOVERY_OUT|--allow-stdout-recovery-key/i,
    );
    assert.equal(
      server2.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'M3: missing recovery handoff MUST abort BEFORE calling /bootstrap-root',
    );

    // M3: Write/fsync error BEFORE POST aborts bootstrap (POST never sent!) and removes partial file.
    const fsyncFailPath = join(tmpDir, 'fsync-fail.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: fsyncFailPath,
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
        openFile: async (p, flags, mode) => {
          const { open } = await import('node:fs/promises');
          const fh = await open(p, flags, mode);
          return {
            chmod: m => fh.chmod(m),
            writeFile: (d, enc) => fh.writeFile(d, enc),
            sync: async () => { throw new Error('simulated EIO on fsync'); },
            close: () => fh.close(),
          };
        },
      }),
      /simulated EIO on fsync/,
    );
    assert.equal(
      server2.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'M3: fsync failure MUST abort BEFORE sending POST /bootstrap-root',
    );
    await assert.rejects(() => stat(fsyncFailPath), err => err.code === 'ENOENT');

    // M3: If POST /bootstrap-root fails (e.g. wrong bootstrap secret -> 401), file IS cleaned up!
    const failedPostPath = join(tmpDir, 'failed-post.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'WRONG-BOOTSTRAP-SECRET',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: failedPostPath,
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
      }),
      /Invalid deployment bootstrap secret/i,
    );
    await assert.rejects(() => stat(failedPostPath), err => err.code === 'ENOENT');

    // M3: Once server commits root enrollment (HTTP 200), a post-commit error MUST NEVER delete the file!
    const keepAfterCommitPath = join(tmpDir, 'keep-after-commit.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: '',
        env: { OS_RECOVERY_OUT: keepAfterCommitPath },
        fetchFn: server2.fetchFn,
        log: () => { throw new Error('simulated stdout pipe closed after commit'); },
      }),
      /simulated stdout pipe closed/,
    );
    const preservedKey = (await readFile(keepAfterCommitPath, 'utf8')).trim();
    assert.match(preservedKey, /^[0-9A-F]{8}(-[0-9A-F]{8}){7}$/, 'M3: committed recovery key file MUST NEVER be deleted');

    // M3: Explicit `--allow-stdout-recovery-key` allows interactive local dev bootstrap and prints full key.
    const server3 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-3' });
    const interactiveLogs = [];
    const auth3 = await seedAuthenticate({
      origin: server3.origin,
      bootstrapSecret: 'bs-seed-3',
      rootPassword: 'root-seed-independent-3',
      recoveryOut: '',
      allowStdoutRecoveryKey: true,
      env: {},
      fetchFn: server3.fetchFn,
      log: msg => interactiveLogs.push(msg),
    });
    assert.ok(interactiveLogs.join('\n').includes(auth3.recovery_key_display));
    assert.match(maskRecoveryKey(auth3.recovery_key_display), /\*\*\*\*/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 8. RFC 9964 SA Keypair / JWS + Static Guardrails for H1 (no ambient fetch) & M7 (OIDC jwks_url / PATCH)
// ---------------------------------------------------------------------------
test('RFC 9964 SA keypair & JWS signing, plus H1 (scoped cloud-ctl) and M7 (OIDC jwks_url + PATCH) contract checks', async () => {
  const mod = await loadPqcAuth();
  const kp = await pqcGenerateSaKeypair();

  assert.equal(kp.public_jwk.kty, 'AKP');
  assert.equal(kp.public_jwk.alg, 'ML-DSA-87');
  assert.match(kp.kid, /^[0-9a-f]{96}$/);
  assert.equal(kp.public_jwk.kid, kp.kid);
  assert.equal(kp.public_jwk.priv, undefined, 'public_jwk MUST NOT contain priv');
  assert.equal(decodeBase64Url(kp.public_jwk.pub).byteLength, 2592);
  assert.equal(decodeBase64Url(kp.private_jwk.priv).byteLength, 32);
  assert.equal(decodeBase64Url(kp.kem_public_key_b64).byteLength, 1568);
  assert.equal(decodeBase64Url(kp.kem_seed_b64).byteLength, 64);

  const now = Math.floor(Date.now() / 1000);
  const jwt = await pqcSignSaJwt(kp.private_jwk, {
    iss: 'ci-bot@acme.sa.os',
    sub: 'ci-bot@acme.sa.os',
    aud: 'https://os.test.local',
    iat: now,
    exp: now + 300,
    jti: 'jti-test-1',
  });
  const parts = jwt.split('.');
  assert.equal(parts.length, 3);
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  assert.equal(header.alg, 'ML-DSA-87');
  assert.equal(header.typ, 'JWT');
  assert.equal(header.kid, kp.kid);
  assert.equal(decodeBase64Url(parts[2]).byteLength, 4627);

  const signingInput = `${parts[0]}.${parts[1]}`;
  assert.equal(mod.wasm_verify_jws_ml_dsa_87(kp.public_jwk.pub, signingInput, parts[2]), true);
  assert.equal(mod.wasm_verify_jws_ml_dsa_87(kp.public_jwk.pub, `${signingInput}x`, parts[2]), false);

  // Verify encodeFields wire format matches pqc_common::encode_fields exactly.
  assert.deepEqual(
    Array.from(encodeFields(['a:b', 'c'])),
    [0, 0, 0, 2, 0, 0, 0, 3, 97, 58, 98, 0, 0, 0, 1, 99],
  );

  // Static contract guardrails for H1, H4, M7 across browser host modules:
  const [appSrc, settingsJsSrc, protocolSrc] = await Promise.all([
    readFile(join(REPO_ROOT, 'web/app.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/kernel/protocol.js'), 'utf8'),
  ]);
  assert.equal(
    /fetch\([^)]*service-accounts[^)]*\/keys/.test(appSrc),
    false,
    'H1: web/app.js MUST NOT register SA keys via direct ambient-cookie fetch',
  );
  assert.equal(
    protocolSrc.includes('vault_set_bundle'),
    false,
    'H4: web/kernel/protocol.js MUST NOT expose vault_set_bundle',
  );
  assert.equal(
    /\bjwks_uri\b/.test(settingsJsSrc),
    false,
    'M7: settings.js MUST use jwks_url instead of jwks_uri',
  );
  assert.ok(
    settingsJsSrc.includes("'PATCH'") && settingsJsSrc.includes('/oidc/providers/${encodeURIComponent(slug)}'),
    'M7: settings.js RSA toggle MUST use field-specific PATCH /oidc/providers/:slug',
  );
});

// ---------------------------------------------------------------------------
// 9. Wave C Re-Review: H2 Salt Override Rejection, H3 Account Binding, & H4 Worker-Only Recovery
// ---------------------------------------------------------------------------
test('H2 rejects recoverySaltB64 caller override, H3 enforces account binding on enroll, H4 runs recovery strictly in Worker', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();

  // H2a: Even if caller passes `options.recoverySaltB64`, missing status.recovery_salt_b64 MUST fail closed!
  const missingSaltServer = createMockCloudAuthServer(mod, { omitStatusRecoverySalt: true });
  const kNoSalt = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: missingSaltServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('h2_missing', 'Pass-H2-Missing!', {
      origin: missingSaltServer.origin,
      fetchFn: missingSaltServer.fetchFn,
      kernelPort: kNoSalt,
      storage,
      idleLockMs: 0,
    });
    await assert.rejects(
      () => pqcRotateIdentity('h2_missing', 'Pass-H2-Missing!', reg.recovery_key_display, {
        origin: missingSaltServer.origin,
        fetchFn: missingSaltServer.fetchFn,
        kernelPort: kNoSalt,
        recoverySaltB64: encodeBase64Url(randomBytes(32)),
        storage,
        idleLockMs: 0,
      }),
      /recovery_salt_b64 is missing/i,
    );
  } finally {
    kNoSalt.close();
  }

  // H2b: Passing a conflicting caller `options.recoverySaltB64` MUST fail closed!
  const server = createMockCloudAuthServer(mod);
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('h2_user', 'Pass-H2-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    await assert.rejects(
      () => pqcRotateIdentity('h2_user', 'Pass-H2-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        recoverySaltB64: encodeBase64Url(randomBytes(32)),
        storage,
        idleLockMs: 0,
      }),
      /conflicts with authoritative recovery_salt_b64/i,
    );

    // H3: Cookie switches to another keyless account before pqcEnrollVault -> MUST reject!
    const idA = 'u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const idB = 'u-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const userA = server.seedKeylessUser('keyless_a', idA);
    server.seedKeylessUser('keyless_b', idB); // cookie is now keyless_b!
    await assert.rejects(
      () => pqcEnrollVault(idA, 'Vault-Pass-A!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        expectedUsername: 'keyless_a',
        expectedUid: userA.uid,
        storage,
        idleLockMs: 0,
      }),
      /does not match expected/i,
    );

    // H4a: pqcRecoverPassword WITHOUT kernelPort MUST fail closed (never main-thread unwrap!).
    await assert.rejects(
      () => pqcRecoverPassword('h2_user', reg.recovery_key_display, 'Pass-H2-Recovered!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
      }),
      /dedicated kernel Worker port/i,
    );

    // H4b: pqcRecoverPassword WITH kernelPort executes unwrap/rewrap/sign strictly inside Worker,
    // NEVER calling main-thread WASM even if options.wasmModule throws on every export!
    const forbiddenMainThreadWasm = new Proxy({}, {
      get(_target, prop) {
        return () => {
          throw new Error(`H4 violation: main-thread WASM ${String(prop)} must NEVER be called during recovery!`);
        };
      },
    });
    const recRes = await pqcRecoverPassword('h2_user', reg.recovery_key_display, 'Pass-H2-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      wasmModule: forbiddenMainThreadWasm,
      idbFactory: createMockIdbFactory(),
    });
    assert.equal(recRes.ok, true);
    assert.ok(kernel.calls.some(c => c.type === 'vault_recover_sign_unlock'));
    assert.ok(kernel.calls.some(c => c.type === 'vault_recover_prepare'));
    assert.equal(kernel.getBundleSnapshot(), null);
    assert.equal(kernel.host._debugActiveTransientBufferCountForTests(), 0);
  } finally {
    kernel.close();
  }
});


// ---------------------------------------------------------------------------
// 10. Wave C Re-Review: H5 No-Port Honesty, Transient Buffer Wipe, Concurrent Serialization, & Staged TTL
// ---------------------------------------------------------------------------
test('H5 no-port honesty & in-flight transient buffer zeroization, Additional High 2 serialization/epoch bump, and Additional Medium 3 staged TTL', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();

  // H5: No-port client path MUST NEVER report workerAck: true or workerErased: true!
  const noPortServer = createMockCloudAuthServer(mod);
  const noPortLock = await pqcLockVault({
    origin: noPortServer.origin,
    fetchFn: noPortServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  assert.equal(noPortLock.workerAck, false);
  assert.equal(noPortLock.workerErased, false);
  assert.equal(noPortLock.noWorkerPort, true);
  assert.equal(noPortLock.locked, false);

  const noPortStrict = await setStrictVolatileMode(true, {
    origin: noPortServer.origin,
    fetchFn: noPortServer.fetchFn,
    idbFactory: createMockIdbFactory(),
    storage: createMockStorage(),
  });
  assert.equal(noPortStrict.workerAck, false);
  assert.equal(noPortStrict.noWorkerPort, true);

  // H5: Zero dangling plaintext snapshots synchronously during lock while POST /unlock-share is paused!
  let signalPaused = null;
  let releasePaused = null;
  const pauseServer = createMockCloudAuthServer(mod, {
    onUnlockSharePost: async () => {
      if (signalPaused) {
        signalPaused();
        await new Promise(resolve => { releasePaused = resolve; });
      }
    },
  });
  const pauseIdb = createMockIdbFactory();
  const pauseKernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: pauseServer.fetchFn,
    idbFactory: pauseIdb,
  });
  try {
    // Register once normally to create user, then lock.
    await pqcCloudRegister('pause_user', 'Pause-Pass-1!', {
      origin: pauseServer.origin,
      fetchFn: pauseServer.fetchFn,
      kernelPort: pauseKernel,
      storage,
      idleLockMs: 0,
    });
    await pqcLockVault({
      origin: pauseServer.origin,
      fetchFn: pauseServer.fetchFn,
      kernelPort: pauseKernel,
      idbFactory: pauseIdb,
    });

    // Now start login that pauses mid-flight inside POST /unlock-share while holding plaintext `owned`!
    const paused = new Promise(resolve => { signalPaused = resolve; });
    const inflightLogin = pqcCloudLogin('pause_user', 'Pause-Pass-1!', {
      origin: pauseServer.origin,
      fetchFn: pauseServer.fetchFn,
      kernelPort: pauseKernel,
      storage,
      idleLockMs: 0,
    });
    await paused;
    signalPaused = null;

    assert.ok(
      pauseKernel.host._debugActiveTransientBufferCountForTests() >= 1,
      'In-flight unlock must register plaintext transient buffer in activeTransientBuffers',
    );
    // Lock BEFORE the paused fetch finishes -> MUST synchronously wipe all active transient buffers!
    const lockDuringFlight = await pauseKernel.request('vault_lock', {
      reason: 'lock',
      wipeIdb: true,
      broadcast: false,
    });
    assert.equal(lockDuringFlight.workerErased, true);
    assert.equal(
      pauseKernel.host._debugActiveTransientBufferCountForTests(),
      0,
      'H5: vault_lock MUST synchronously zeroize all in-flight transient plaintext buffers BEFORE returning workerErased: true',
    );

    releasePaused?.();
    releasePaused = null;
    const loginAfterLock = await inflightLogin;
    assert.equal(loginAfterLock.vault.unlocked, false);
    assert.equal(pauseKernel.getBundleSnapshot(), null);
    assert.equal(pauseIdb.dump().size, 0);
    assert.equal(pauseServer.getUnlockShare(), null, 'H6: compensating DELETE clears share minted during locked op');
  } finally {
    pauseKernel.close();
  }

  // Additional High 2: Concurrent installs serialize AND advance custodyEpoch on EVERY install!
  const concServer = createMockCloudAuthServer(mod);
  const concIdb = createMockIdbFactory();
  const concKernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: concServer.fetchFn,
    idbFactory: concIdb,
  });
  try {
    const regA = await pqcCloudRegister('conc_a', 'Conc-A-Pass-1!', {
      origin: concServer.origin,
      fetchFn: concServer.fetchFn,
      kernelPort: concKernel,
      storage,
      idleLockMs: 0,
    });
    const epochAfterA = concKernel.host.getEpoch();
    assert.ok(epochAfterA >= 1, 'Install MUST advance custodyEpoch');

    await pqcCloudRegister('conc_b', 'Conc-B-Pass-1!', {
      origin: concServer.origin,
      fetchFn: concServer.fetchFn,
      kernelPort: concKernel,
      storage,
      idleLockMs: 0,
    });
    const epochAfterB = concKernel.host.getEpoch();
    assert.ok(epochAfterB > epochAfterA, 'Replacement install MUST advance custodyEpoch');

    // Launch two concurrent vault_unwrap_and_install calls sharing the same expectedEpoch:
    // ONLY the first serialized call may succeed; the second MUST reject with `stale_epoch`!
    const userA = concServer.users.get('conc_a');
    const userB = concServer.users.get('conc_b');
    const sharedEpoch = concKernel.host.getEpoch();
    const [r1, r2] = await Promise.all([
      concKernel.request('vault_unwrap_and_install', {
        password: 'Conc-A-Pass-1!',
        userId: userA.user_id,
        kdfParamsJson: JSON.stringify(userA.kdf),
        pwWrappedJson: JSON.stringify(userA.pw_wrapped_keys),
        keyVersion: userA.key_version,
        expectedKemPkB64: userA.ml_kem_1024_pk_b64,
        expectedDsaPkB64: userA.ml_dsa_87_pk_b64,
        expectedEpoch: sharedEpoch,
        persistReload: false,
      }),
      concKernel.request('vault_unwrap_and_install', {
        password: 'Conc-B-Pass-1!',
        userId: userB.user_id,
        kdfParamsJson: JSON.stringify(userB.kdf),
        pwWrappedJson: JSON.stringify(userB.pw_wrapped_keys),
        keyVersion: userB.key_version,
        expectedKemPkB64: userB.ml_kem_1024_pk_b64,
        expectedDsaPkB64: userB.ml_dsa_87_pk_b64,
        expectedEpoch: sharedEpoch,
        persistReload: false,
      }),
    ]);
    assert.equal(r1.unlocked, true);
    assert.equal(r1.userId, regA.user_id);
    assert.equal(r2.unlocked, false, 'Second concurrent install with same expectedEpoch MUST NOT acknowledge first bundle');
    assert.equal(r2.reason, 'stale_epoch');
    assert.equal((await concKernel.request('vault_status', {})).userId, regA.user_id);
  } finally {
    concKernel.close();
  }

  // Additional Medium 3: Enforce 5-minute staged TTL on vault_commit_staged!
  let fakeNow = 1_700_000_000_000;
  const ttlKernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: noPortServer.fetchFn,
    idbFactory: createMockIdbFactory(),
    now: () => fakeNow,
    stagedTtlMs: 5 * 60 * 1000,
  });
  try {
    const prep = await ttlKernel.request('vault_prepare_enrollment', {
      userId: 'u-1234567890abcdef1234567890abcdef',
      password: 'Staged-TTL-Pass-1!',
    });
    assert.equal(ttlKernel.host._debugStagedCountForTests(), 1);
    // Advance clock past 5 minutes + 1 ms
    fakeNow += 5 * 60 * 1000 + 1;
    const expiredCommit = await ttlKernel.request('vault_commit_staged', {
      stageId: prep.stageId,
      expectedEpoch: prep.epoch,
      serverEcho: prep.enrollment,
      persistReload: false,
    });
    assert.equal(expiredCommit.unlocked, false);
    assert.equal(expiredCommit.workerAck, false);
    assert.equal(expiredCommit.reason, 'missing_or_expired_stage');
    assert.equal(ttlKernel.host._debugStagedCountForTests(), 0);
    assert.equal(ttlKernel.getBundleSnapshot(), null);
  } finally {
    ttlKernel.close();
  }
});

// ---------------------------------------------------------------------------
// 11. Wave C Re-Review: Additional High 3 Session Replacement Broadcast, M4 Sibling Detach, & M1 Root Switch
// ---------------------------------------------------------------------------
test('Additional High 3 login broadcasts vault-session-replaced, M4 notifies sibling detach, and M1 root switch submits no challenge', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);
  const tabBSyncEvents = [];

  const tabA = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
  });
  const tabB = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
    onRemoteSync: msg => tabBSyncEvents.push(msg),
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'user_a', cloud_uid: 1000 }),
  });

  try {
    const regA = await pqcCloudRegister('user_a', 'UserA-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    const restB = await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB,
      expectedUserId: regA.user_id,
      expectedCloudUser: 'user_a',
      expectedUid: regA.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(restB.unlocked, true);
    assert.ok(tabB.getBundleSnapshot());

    // Register user_b on a throwaway port (not on hub), then perform an ORDINARY cloud login to user_b on Tab A!
    const tmpRegPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
    const regB = await pqcCloudRegister('user_b', 'UserB-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tmpRegPort,
      storage,
      idleLockMs: 0,
    });
    tmpRegPort.close();

    assert.ok(tabB.getBundleSnapshot(), 'Tab B holds user_a custody before Tab A ordinary login');
    tabBSyncEvents.length = 0;

    // Ordinary cloud login to user_b on Tab A MUST broadcast `vault-session-replaced` ->
    // Tab B MUST wipe user_a's vault custody AND invoke `onRemoteSync` to detach Tab B's kernel creds!
    await pqcCloudLogin('user_b', 'UserB-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    assert.equal(tabB.getBundleSnapshot(), null, 'Additional High 3: sibling Tab B MUST wipe prior user vault on login');
    assert.ok(
      tabBSyncEvents.some(e => e.type === 'vault-session-replaced' && e.user_id === regB.user_id),
      'Additional High 3: ordinary cloud login MUST broadcast vault-session-replaced with user_id',
    );

    // M4: Password change passes `expectedUserId` + `response.user_id` to `onSessionRotated` AND broadcasts `vault-session-rotated`!
    const rotEvs = [];
    tabBSyncEvents.length = 0;
    await pqcChangePassword('user_b', 'UserB-Pass-1!', 'UserB-Pass-2!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
      onSessionRotated: ev => rotEvs.push(ev),
    });
    assert.equal(rotEvs[0]?.expectedUserId, regB.user_id);
    assert.equal(rotEvs[0]?.response?.user_id, regB.user_id);
    assert.ok(
      tabBSyncEvents.some(e => e.type === 'vault-session-rotated'),
      'M4: password change MUST broadcast vault-session-rotated to sibling tabs for kernel detach',
    );

    // M1: Privileged root switch (`switch: true`, `!sudo`) when signed in as root (`uid === 0`)
    // MUST NOT request or submit a login challenge (zero unconsumed challenges)!
    await pqcBootstrapRoot(server.expectedBootstrapSecret, 'Root-Switch-Independent-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    const reqsBeforeSwitch = server.requests.length;
    const pendingBeforeSwitch = server.getPendingChallengeCount();
    const switchRes = await pqcCloudLogin('user_b', '', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      idbFactory: idb,
      storage,
      switch: true,
    });
    assert.equal(switchRes.root_switched, true);
    assert.equal(switchRes.username, 'user_b');
    assert.equal(tabA.getBundleSnapshot(), null, 'Root switch wipes root vault custody');
    const switchReqs = server.requests.slice(reqsBeforeSwitch);
    assert.equal(
      switchReqs.some(r => r.path === '/api/cloud-auth/challenge'),
      false,
      'M1: privileged root switch MUST NOT request a login challenge',
    );
    const loginPost = switchReqs.find(r => r.path === '/api/cloud-auth/login');
    assert.deepEqual(loginPost?.body, { username: 'user_b', switch: true });
    assert.equal(server.getPendingChallengeCount(), pendingBeforeSwitch, 'M1: zero unconsumed challenges left');
  } finally {
    tabA.close();
    tabB.close();
  }
});

// ---------------------------------------------------------------------------
// 12. Wave C Re-Review: H1 SA Dialog Teardown, L1 Status Integrity Propagation, & Additional Low 2 OIDC Form
// ---------------------------------------------------------------------------
test('H1 SA secret dialog dismiss/blob revoke on account change, L1 Settings integrity banner, and Additional Low 2 OIDC Static JWKS validation', async () => {
  // H1 DOM unit test: showOneTimeSecretDialog -> download creates blob URL -> dismissOneTimeSecretDialogs
  // clears DOM text, revokes blob URL, removes dialog, and prevents subsequent copy/download!
  const removed = [];
  const revokedUrls = [];
  const createdElements = [];
  const origDocument = globalThis.document;
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setMockNavigator = value => {
    Object.defineProperty(globalThis, 'navigator', {
      value,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  };
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  const makeMockEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      textContent: '',
      open: false,
      closed: false,
      attrs: {},
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); return k; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      querySelectorAll(sel) {
        const res = [];
        const walk = node => {
          if (sel === '[data-pqc-secret-modal]' && node.dataset?.pqcSecretModal) res.push(node);
          if (sel === '[data-pqc-secret-value]' && node.dataset?.pqcSecretValue) res.push(node);
          for (const c of node.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() { this.open = false; this.closed = true; },
      click() {},
      remove() {
        removed.push(this);
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    createdElements.push(el);
    return el;
  };
  const body = makeMockEl('body');
  globalThis.document = {
    body,
    createElement: makeMockEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  URL.createObjectURL = () => 'blob:mock-sa-key-1';
  URL.revokeObjectURL = u => revokedUrls.push(u);

  try {
    await showOneTimeSecretDialog({
      kind: 'sa-key',
      title: 'SA Key',
      subtitle: 'Save once',
      secretText: '{"private_jwk":{"priv":"SUPER-SECRET-SA-KEY"}}',
      filename: 'sa.json',
      requireAck: false,
    });
    const dialog = body.children[0];
    assert.ok(dialog);
    const pre = dialog.querySelectorAll('[data-pqc-secret-value]')[0];
    assert.ok(pre.textContent.includes('SUPER-SECRET-SA-KEY'));
    const dlBtn = createdElements.find(e => e.dataset.pqcSecretDownload === '1');
    dlBtn.onclick();

    // Account switch / lock / logout / poweroff triggers dismissOneTimeSecretDialogs!
    dismissOneTimeSecretDialogs({ kinds: ['sa-key'] });
    assert.equal(pre.textContent, '', 'H1: DOM secret text MUST be cleared');
    assert.equal(dialog.closed, true, 'H1: dialog MUST be closed');
    assert.equal(body.children.length, 0, 'H1: dialog MUST be removed from DOM');
    assert.ok(revokedUrls.includes('blob:mock-sa-key-1'), 'H1: download blob URL MUST be revoked immediately');
  } finally {
    globalThis.document = origDocument;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  }

  // Static contract checks for app.js, client.js, compat-bridge.js, and settings.js:
  const [appSrc, clientSrc, bridgeSrc, settingsJsSrc] = await Promise.all([
    readFile(join(REPO_ROOT, 'web/app.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/kernel/client.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/gui/compat-bridge.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8'),
  ]);

  assert.ok(
    appSrc.includes('dismissOneTimeSecretDialogs') && !/pqcEnrollVault\(\s*null/.test(appSrc),
    'H1 + H3: app.js must dismiss secret dialogs on account change and NEVER call pqcEnrollVault(null, ...)',
  );
  assert.ok(
    appSrc.includes('res.serverCleared === false') && appSrc.includes('authSt.user_id.trim() !== targetUserId'),
    'H6 + M4: app.js must check serverCleared on strict volatile toggle and verify user_id on handleSessionRotated',
  );
  assert.ok(
    clientSrc.includes("vaultHost.handleRpc('vault_lock'") && clientSrc.includes('onRemoteSync'),
    'Additional High 3 + M4: kernel client must wipe vault before gui_local_switch_user and detach on remote sync',
  );
  assert.ok(
    bridgeSrc.includes('vault_status_error') && bridgeSrc.includes('vault_storage_integrity_error'),
    'L1: compat-bridge.js must propagate non-2xx /api/cloud-auth/status errors including vault_storage_integrity_error',
  );
  assert.ok(
    settingsJsSrc.includes('data-vault-status-error') || settingsJsSrc.includes('vaultStatusError'),
    'L1: settings.js must render an explicit vault status / storage-integrity error banner',
  );
  assert.ok(
    settingsJsSrc.includes('Storage Integrity Error'),
    'L1: settings.js must show Storage Integrity Error badge rather than silently showing Unlocked in Kernel',
  );
  assert.ok(
    settingsJsSrc.includes('iamOidcStaticJwks') && settingsJsSrc.includes('!jwks_url && !staticJwksRaw'),
    'Additional Low 2: settings.js must provide Static JWKS JSON input and validate at least one JWKS source',
  );
  assert.ok(
    settingsJsSrc.includes('findDuplicateJsonObjectKey'),
    'M6: settings.js must reject duplicate JSON object keys before JSON.parse on Static JWKS',
  );
  assert.ok(
    bridgeSrc.includes('dismissOneTimeSecretDialogs') && appSrc.includes('res.localCleared === false'),
    'H1 + H6: compat-bridge.js must dismiss secret dialogs on local UID switch and app.js must check localCleared',
  );
});

// ---------------------------------------------------------------------------
// 13. Wave C Round 3: New High 1 Two-Tab Production Handler (Zero Feedback Loop) & #800 ESTALE Race
// ---------------------------------------------------------------------------
test('New High 1 & #800: two-tab production handlers have zero logout feedback loop and signed-out kernel never races cloud_sign_in', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  const allBroadcasts = [];
  const TrackingChannel = class extends hub.BroadcastChannel {
    postMessage(msg) {
      allBroadcasts.push(msg);
      return super.postMessage(msg);
    }
  };

  // Wire a realistic tab instance running the EXACT production handlers from vault-host.js & pqc-auth-client.js!
  function createRealisticTab(initialCloud) {
    let cloudState = initialCloud
      ? { signed_in: true, ...initialCloud }
      : { signed_in: false, cloud_user: null, cloud_uid: null };
    let cloudSessionGen = 0;
    let queue = Promise.resolve();
    const serially = task => {
      const done = queue.then(task);
      queue = done.catch(() => {});
      return done;
    };
    const log = {
      stopCalls: 0,
      signOutCalls: 0,
      signInCalls: 0,
      pageInvalidations: [],
      purgedSa: 0,
      dismissedDialogs: 0,
    };

    const kernelObj = {
      cloud_status: () => JSON.stringify(cloudState),
      async cloud_sign_in(user, uid, { delayMs = 0 } = {}) {
        log.signInCalls += 1;
        cloudSessionGen += 1;
        const myGen = cloudSessionGen;
        if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
        if (cloudSessionGen !== myGen) {
          throw Object.assign(new Error('cloud session changed mid-flight'), { errno: 'ESTALE' });
        }
        cloudState = { signed_in: true, cloud_user: user, cloud_uid: uid };
        return JSON.stringify(cloudState);
      },
      async cloud_sign_out() {
        log.signOutCalls += 1;
        cloudSessionGen += 1;
        cloudState = { signed_in: false, cloud_user: null, cloud_uid: null };
        return JSON.stringify(cloudState);
      },
    };
    const driveCloudOnlineTarget = async action => {
      if (action === 'stop') {
        log.stopCalls += 1;
        await new Promise(r => setTimeout(r, 10));
      }
    };

    let host;
    const pageOnVaultInvalidated = info => {
      log.pageInvalidations.push(info);
      return handleVaultSessionInvalidatedEvent(info, {
        purgeAllPendingSaKeys: () => { log.purgedSa += 1; },
        dismissOneTimeSecretDialogs: () => { log.dismissedDialogs += 1; },
        setCloudSignedIn: () => {},
        cloudStatus: async () => JSON.parse(kernelObj.cloud_status()),
        cloudSignOutKernel: async args => serially(() => executeKernelCloudSignOut({
          args,
          zeroizeVaultCustody: opts => host.zeroizeCustody(opts),
          getCloudStatus: () => JSON.parse(kernelObj.cloud_status()),
          driveCloudOnlineTarget,
          cloudSignOut: async () => JSON.parse(await kernelObj.cloud_sign_out()),
        })),
        dispatchCloudChanged: () => {},
        onChanged: () => {},
      });
    };

    const remoteSync = createKernelRemoteSyncHandler({
      getCloudStatus: () => JSON.parse(kernelObj.cloud_status()),
      serially,
      driveCloudOnlineTarget,
      cloudSignOut: () => kernelObj.cloud_sign_out(),
      notifyPage: value => { void pageOnVaultInvalidated(value); },
    });

    host = createVaultHost({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      BroadcastChannel: TrackingChannel,
      getKernelCloudIdentity: () => JSON.parse(kernelObj.cloud_status()),
      onRemoteSync: msg => { void remoteSync(msg); },
    });

    return {
      host,
      log,
      getCloudState: () => cloudState,
      kernelPort: {
        request: (type, args) => host.handleRpc(type, args),
      },
      cloudSignInRpc: (user, uid, opts) => serially(async () => JSON.parse(await kernelObj.cloud_sign_in(user, uid, opts))),
      close: () => host.close(),
    };
  }

  // Subtest A: Two open signed-in desktops — Tab A replaces session -> ZERO broadcast feedback loop!
  const tabA = createRealisticTab({ cloud_user: 'loop_a', cloud_uid: 1000 });
  let tabB = null;
  try {
    const regA = await pqcCloudRegister('loop_a', 'LoopA-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA.kernelPort,
      storage,
      idleLockMs: 0,
    });
    // Open Tab B after `loop_a` registers so it doesn't race Tab A's registration
    // `vault-session-replaced` (sessionPreserved: false) teardown before reload restore.
    tabB = createRealisticTab({ cloud_user: 'loop_a', cloud_uid: 1000 });
    const restB = await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB.kernelPort,
      expectedUserId: regA.user_id,
      expectedCloudUser: 'loop_a',
      expectedUid: regA.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(restB.unlocked, true);

    const tmpReg = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
    const regB = await pqcCloudRegister('loop_b', 'LoopB-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tmpReg,
      storage,
      idleLockMs: 0,
    });
    tmpReg.close();

    allBroadcasts.length = 0;
    tabB.log.purgedSa = 0;
    tabB.log.dismissedDialogs = 0;
    await pqcCloudLogin('loop_b', 'LoopB-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA.kernelPort,
      BroadcastChannel: TrackingChannel,
      storage,
      idleLockMs: 0,
    });
    // Wait for Tab B's async teardown + page handler to settle completely.
    await new Promise(r => setTimeout(r, 40));

    assert.equal(tabB.host.publicStatus().unlocked, false, 'Tab B vault must be wiped');
    assert.equal(tabB.getCloudState().signed_in, false, 'Tab B kernel must be detached');
    assert.equal(tabB.log.purgedSa, 1, 'Tab B page handler must purge pending SA keys');
    assert.equal(tabB.log.dismissedDialogs, 1, 'Tab B page handler must dismiss secret dialogs');
    assert.equal(
      allBroadcasts.filter(m => m.type === 'vault-logout').length,
      0,
      'New High 1: Tab B MUST NOT rebroadcast vault-logout back onto BroadcastChannel!',
    );
    assert.equal(
      allBroadcasts.filter(m => m.type === 'vault-session-replaced').length,
      1,
      'New High 1: Exactly one vault-session-replaced broadcast should occur',
    );
    assert.equal(
      tabA.host.publicStatus().unlocked,
      true,
      'New High 1: Tab A newly installed loop_b vault MUST remain intact!',
    );
    assert.equal(tabA.host.publicStatus().userId, regB.user_id);
  } finally {
    tabA.close();
    tabB?.close();
  }

  // Subtest B (@tester #800): Signed-out dedicated kernel receiving `vault-session-replaced`
  // right before `cloud_sign_in` MUST NOT run `cloud_sign_out()` or cause `ESTALE`!
  const loginKernelTab = createRealisticTab(null);
  try {
    assert.equal(loginKernelTab.getCloudState().signed_in, false);
    allBroadcasts.length = 0;
    // Simulate `/login` `window.osGreeter.pqcCloudLogin` broadcasting `vault-session-replaced`
    // immediately followed by `cloud_sign_in` RPC on the dedicated kernel Worker.
    const ch = new TrackingChannel('os-vault-sync');
    ch.postMessage({ type: 'vault-session-replaced', user_id: 'u-root-0000000000000000000000000000', senderId: 'page' });
    ch.close();

    const signedIn = await loginKernelTab.cloudSignInRpc('root', 0, { delayMs: 25 });
    assert.equal(signedIn.signed_in, true, '#800: immediate cloud_sign_in must succeed without ESTALE');
    assert.equal(signedIn.cloud_user, 'root');
    assert.equal(loginKernelTab.log.stopCalls, 0, '#800: signed-out kernel must not call driveCloudOnlineTarget("stop")');
    assert.equal(loginKernelTab.log.signOutCalls, 0, '#800: signed-out kernel must not call kernel.cloud_sign_out()');
  } finally {
    loginKernelTab.close();
  }
});

// ---------------------------------------------------------------------------
// 14. Wave C Round 3: H4 Dedicated Worker Custody in Browser Mode & M8 recovery_salt_b64 Forwarding
// ---------------------------------------------------------------------------
test('H4 browser bootstrap/register/enroll/rotate/login use dedicated Worker (never main-thread WASM) and forward recovery_salt_b64', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  // Poison WASM module: throws if any vault-secret generation/unwrap/rotation function runs on main thread!
  const poisonMainThreadMod = new Proxy(mod, {
    get(target, prop) {
      if (
        prop === 'wasm_generate_enrollment'
        || prop === 'wasm_generate_user_enrollment_with_bundle_bytes'
        || prop === 'wasm_unwrap_and_verify_user_bundle_bytes'
        || prop === 'wasm_rewrap_for_password_change'
        || prop === 'wasm_rewrap_for_password_change_with_bundle_bytes'
        || prop === 'wasm_generate_rotated_identity'
        || prop === 'wasm_generate_rotated_identity_with_bundle_bytes'
      ) {
        return () => {
          throw new Error(`H4 VIOLATION: ${String(prop)} executed on main page thread!`);
        };
      }
      return Reflect.get(target, prop);
    },
  });

  // H4a: In browser mode without `kernelPort` AND without `Worker`, MUST fail closed (never main-thread WASM)!
  await assert.rejects(
    () => pqcBootstrapRoot(server.expectedBootstrapSecret, 'H4-Root-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      wasmModule: poisonMainThreadMod,
      forceBrowserMode: true,
      Worker: undefined,
      storage,
    }),
    /Dedicated Worker is unavailable|refusing main-thread/i,
  );
  await assert.rejects(
    () => pqcCloudRegister('h4_no_worker', 'H4-Reg-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      wasmModule: poisonMainThreadMod,
      forceBrowserMode: true,
      Worker: undefined,
      storage,
    }),
    /Dedicated Worker is unavailable|refusing main-thread/i,
  );

  // H4b: With a dedicated ephemeral Worker factory (simulating `/vault-worker.js`), ALL vault-secret
  // operations run strictly inside the Worker, zeroize & terminate it, and NEVER touch main-thread WASM!
  let workerSpawns = 0;
  let workerCloses = 0;
  const mockRecoverySalt = encodeBase64Url(randomBytes(32));
  const workerWasmWithRecoverySalt = new Proxy(mod, {
    get(target, prop) {
      if (prop === 'wasm_generate_user_enrollment_with_bundle_bytes') {
        return (...args) => {
          const out = target.wasm_generate_user_enrollment_with_bundle_bytes(...args);
          const pub = JSON.parse(out.public_json);
          pub.recovery_salt_b64 = mockRecoverySalt;
          return { public_json: JSON.stringify(pub), bundle_bytes: out.bundle_bytes };
        };
      }
      return Reflect.get(target, prop);
    },
  });
  const createVaultWorker = () => {
    workerSpawns += 1;
    const host = createVaultHost({
      wasmModule: workerWasmWithRecoverySalt,
      fetchFn: server.fetchFn,
      idbFactory: createMockIdbFactory(),
    });
    return {
      request: (type, args) => host.handleRpc(type, args),
      close: async () => {
        host.close();
        workerCloses += 1;
      },
    };
  };

  // Bootstrap root in browser mode without `kernelPort` (like `window.osGreeter.pqcBootstrapRoot`):
  const bootRes = await pqcBootstrapRoot(server.expectedBootstrapSecret, 'H4-Browser-Root-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(bootRes.bootstrapped, true);
  assert.equal(bootRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 1);
  assert.equal(workerCloses, 1);
  const bootReq = server.requests.find(r => r.path === '/api/cloud-auth/bootstrap-root');
  assert.equal(
    bootReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: bootstrap-root POST MUST forward enrollment.recovery_salt_b64',
  );

  // Register user in browser mode without `kernelPort`:
  const regRes = await pqcCloudRegister('h4_browser_user', 'H4-Browser-User-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(regRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 2);
  assert.equal(workerCloses, 2);
  const regReq = server.requests.find(r => r.path === '/api/cloud-auth/register');
  assert.equal(
    regReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: register POST MUST forward enrollment.recovery_salt_b64',
  );

  // Enroll keyless user in browser mode without `kernelPort` (like `window.osGreeter.pqcEnrollVault`):
  const keylessUser = server.seedKeylessUser('h4_keyless', 'u-44444444444444444444444444444444');
  const enrollRes = await pqcEnrollVault(keylessUser.user_id, 'H4-Keyless-Pass-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    expectedUsername: 'h4_keyless',
    expectedUid: keylessUser.uid,
    storage,
  });
  assert.equal(enrollRes.user_id, keylessUser.user_id);
  assert.equal(workerSpawns, 3);
  assert.equal(workerCloses, 3);
  const enrollReq = server.requests.find(r => r.path === '/api/cloud-auth/enroll-vault');
  assert.equal(
    enrollReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: enroll-vault POST MUST forward enrollment.recovery_salt_b64',
  );

  // Login in browser mode without `kernelPort` (like `window.osGreeter.pqcCloudLogin`):
  const loginRes = await pqcCloudLogin('h4_browser_user', 'H4-Browser-User-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(loginRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 4);
  assert.equal(workerCloses, 4);
});

// ---------------------------------------------------------------------------
// 15. Wave C Round 3: H5 Reload Decrypt Lock-Epoch Fencing & H7 Authoritative Kernel<->Status Correlation
// ---------------------------------------------------------------------------
test('H5 preloads WASM before decrypt and synchronously fences custodyEpoch; H7 rejects mixed kernel/status identity tuples', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  // Seed user alice with persisted reload wrap in IDB.
  const seedPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
  });
  let aliceReg;
  try {
    aliceReg = await pqcCloudRegister('h5_alice', 'H5-Alice-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: seedPort,
      storage,
      idleLockMs: 0,
    });
    assert.equal(aliceReg.vault.reload_persisted, true);
  } finally {
    seedPort.close();
  }

  // H5: Intercept `loadPqcAuth` and `crypto.subtle.decrypt` to verify:
  // (a) `loadPqcAuth` runs BEFORE `crypto.subtle.decrypt`
  // (b) locking mid-decrypt immediately zeroizes the decrypted buffer synchronously in the same tick!
  const eventOrder = [];
  let releaseDecrypt = null;
  let capturedPlainView = null;
  let markDecryptStarted = null;
  const decryptStarted = new Promise(resolve => { markDecryptStarted = resolve; });
  const origCrypto = globalThis.crypto;
  const delayedCrypto = {
    getRandomValues: arr => origCrypto.getRandomValues(arr),
    randomUUID: () => origCrypto.randomUUID(),
    subtle: {
      digest: (...a) => origCrypto.subtle.digest(...a),
      importKey: (...a) => origCrypto.subtle.importKey(...a),
      deriveKey: (...a) => origCrypto.subtle.deriveKey(...a),
      encrypt: (...a) => origCrypto.subtle.encrypt(...a),
      decrypt: async (...a) => {
        eventOrder.push('decrypt_start');
        const buf = await origCrypto.subtle.decrypt(...a);
        capturedPlainView = new Uint8Array(buf);
        markDecryptStarted();
        await new Promise(r => { releaseDecrypt = r; });
        eventOrder.push('decrypt_resolve');
        return buf;
      },
    },
  };
  const h5Host = createVaultHost({
    loadPqcAuth: async () => {
      eventOrder.push('loadPqcAuth');
      return mod;
    },
    cryptoApi: delayedCrypto,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'h5_alice', cloud_uid: aliceReg.uid }),
  });
  try {
    const restorePromise = h5Host.handleRpc('vault_restore_reload', {
      origin: server.origin,
      expectedUserId: aliceReg.user_id,
      expectedCloudUser: 'h5_alice',
      expectedUid: aliceReg.uid,
    });
    await decryptStarted;
    assert.deepEqual(
      eventOrder,
      ['loadPqcAuth', 'decrypt_start'],
      'H5: pqc-auth WASM MUST be pre-loaded BEFORE crypto.subtle.decrypt starts!',
    );
    assert.ok(capturedPlainView && capturedPlainView.some(b => b !== 0), 'Decrypted plaintext is non-zero before lock');

    // Lock vault while decrypt is in flight!
    await h5Host.handleRpc('vault_lock', { reason: 'lock', wipeIdb: false, broadcast: false });
    releaseDecrypt();
    const restoreRes = await restorePromise;
    assert.equal(restoreRes.unlocked, false);
    assert.equal(restoreRes.reason, 'stale_epoch');
    assert.equal(h5Host.publicStatus().unlocked, false);
    assert.equal(h5Host._debugGetBundleCopyForTests(), null);
    assert.equal(h5Host._debugActiveTransientBufferCountForTests(), 0);
    assert.ok(
      capturedPlainView.every(b => b === 0),
      'H5: decrypted plaintext buffer MUST be zeroized synchronously immediately after decrypt if custodyEpoch changed!',
    );
  } finally {
    h5Host.close();
  }

  // H7: Authoritative kernel <-> /api/cloud-auth/status correlation inside vault-host.js!
  // Register bob (uid 1001) so active cookie + IDB belong to bob, while kernel is attached to alice (uid 1000).
  const bobIdb = createMockIdbFactory();
  const bobPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: bobIdb,
  });
  let bobReg;
  try {
    bobReg = await pqcCloudRegister('h7_bob', 'H7-Bob-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: bobPort,
      storage,
      idleLockMs: 0,
    });
    assert.equal(bobReg.vault.reload_persisted, true);
  } finally {
    bobPort.close();
  }

  // Kernel is attached to `h5_alice` (uid 1000), browser cookie & IDB are `h7_bob` (uid 1001).
  // Caller passes a MIXED tuple `{ expectedCloudUser: 'h5_alice', expectedUid: aliceReg.uid, expectedUserId: bobReg.user_id }`!
  const mixedHost = createVaultHost({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: bobIdb,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'h5_alice', cloud_uid: aliceReg.uid }),
  });
  try {
    const mixedRes = await mixedHost.handleRpc('vault_restore_reload', {
      origin: server.origin,
      expectedCloudUser: 'h5_alice',
      expectedUid: aliceReg.uid,
      expectedUserId: bobReg.user_id,
    });
    assert.equal(mixedRes.unlocked, false, 'H7: mixed (kernel uid/user, other userId) tuple MUST NEVER restore!');
    assert.equal(mixedRes.reason, 'kernel_status_identity_mismatch');
    assert.equal(mixedHost._debugGetBundleCopyForTests(), null);
  } finally {
    mixedHost.close();
  }
});

// ---------------------------------------------------------------------------
// 16. Wave C Round 3: H6 Strict Volatile Honesty & Additional High 1 Authoritative HTTP 4xx Abort
// ---------------------------------------------------------------------------
test('H6 reports failed compensating DELETE & failed IDB wipe honestly; Additional High 1 aborts unlock on HTTP 401/409', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);
  const idb = createMockIdbFactory();

  // Register user normally first.
  const initPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
  const reg = await pqcCloudRegister('h6_user', 'H6-User-Pass-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: initPort,
    storage,
    idleLockMs: 0,
  });
  initPort.close();

  // H6a: Late POST /unlock-share followed by failing compensating DELETE (HTTP 500) MUST report serverCleared: false!
  let releasePost = null;
  let markPostEntered = null;
  const postEntered = new Promise(resolve => { markPostEntered = resolve; });
  const delayedDeleteFailFetch = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const path = new URL(url, server.origin).pathname;
    if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
      markPostEntered();
      await new Promise(r => { releasePost = r; });
      return server.fetchFn(url, init);
    }
    if (method === 'DELETE' && path === '/api/cloud-auth/unlock-share') {
      return makeResponse(500, { error: 'R2/DO transient delete failure' });
    }
    return server.fetchFn(url, init);
  };
  const h6Port = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: delayedDeleteFailFetch,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const unlockPromise = pqcUnlockVault('h6_user', 'H6-User-Pass-1!', {
      origin: server.origin,
      fetchFn: delayedDeleteFailFetch,
      kernelPort: h6Port,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    await postEntered;
    const strictPromise = setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: delayedDeleteFailFetch,
      kernelPort: h6Port,
      storage: createMockStorage(),
    });
    releasePost();
    const [unlockRes, strictRes] = await Promise.all([unlockPromise, strictPromise]);
    assert.equal(strictRes.strict_volatile, true);
    assert.equal(strictRes.serverCleared, false, 'H6: failed compensating DELETE MUST report serverCleared: false');
    assert.ok(strictRes.serverError, 'H6: serverError must explain compensating DELETE failure');
    assert.equal(unlockRes.kernel_status?.serverCleared, false, 'H6: late POST result must also report serverCleared: false');
    const stAfter = await h6Port.request('vault_status', {});
    assert.equal(stAfter.serverCleared, false, 'H6: vault_status must surface failed compensating DELETE');
    assert.ok(stAfter.serverError);
  } finally {
    h6Port.close();
  }

  // H6b: Failed IndexedDB wipe MUST report localCleared: false & idbCleared: false!
  const failingIdb = {
    open() {
      const req = { result: null, error: new Error('IDB quota/IO failure'), onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => req.onerror?.());
      return req;
    },
  };
  const failIdbPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: failingIdb,
  });
  try {
    const res = await setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: failIdbPort,
      idbFactory: failingIdb,
      storage: createMockStorage(),
    });
    assert.equal(res.strict_volatile, true);
    assert.equal(res.idbCleared, false, 'H6: failed IDB wipe MUST report idbCleared: false');
    assert.equal(res.localCleared, false, 'H6: failed IDB wipe MUST report localCleared: false');
    assert.ok(res.localError && res.idbError);
  } finally {
    failIdbPort.close();
  }

  // Additional High 1: Authoritative HTTP 401 and 409 from POST /unlock-share (even with generic
  // error messages that do NOT mention "unlock-share"!) MUST abort unlock and leave Worker LOCKED!
  for (const [status, msg] of [[401, 'Unauthorized'], [409, 'Keyless account']]) {
    const rejectShareFetch = async (url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      const path = new URL(url, server.origin).pathname;
      if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
        return makeResponse(status, { error: msg });
      }
      return server.fetchFn(url, init);
    };
    const rejectPort = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: rejectShareFetch,
      idbFactory: createMockIdbFactory(),
    });
    try {
      await assert.rejects(
        () => pqcCloudLogin('h6_user', 'H6-User-Pass-1!', {
          origin: server.origin,
          fetchFn: rejectShareFetch,
          kernelPort: rejectPort,
          storage: createMockStorage(),
          idleLockMs: 0,
        }),
        err => err?.code === 'share_auth_rejected' && err?.status === status,
      );
      assert.equal(
        (await rejectPort.request('vault_status', {})).unlocked,
        false,
        `Additional High 1: HTTP ${status} from POST /unlock-share MUST leave Worker locked!`,
      );
      assert.equal(rejectPort.getBundleSnapshot(), null);
    } finally {
      rejectPort.close();
    }
  }
  void reg;
});

// ---------------------------------------------------------------------------
// 17. Wave C Round 3: Additional High 3 & M4 Immediate Post-HTTP-200 Broadcast + Guaranteed onSessionRotated
// ---------------------------------------------------------------------------
test('Additional High 3 & M4: broadcast immediately after HTTP 200 and always run onSessionRotated even on Worker commit failure', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);
  const tabBSync = [];

  const tabA = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
  });
  const tabB = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
    onRemoteSync: msg => tabBSync.push(msg),
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'h3_a', cloud_uid: 1000 }),
  });

  try {
    const regA = await pqcCloudRegister('h3_a', 'H3A-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB,
      expectedUserId: regA.user_id,
      expectedCloudUser: 'h3_a',
      expectedUid: regA.uid,
      storage,
      idleLockMs: 0,
    });

    const tmpPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
    const regB = await pqcCloudRegister('h3_b', 'H3B-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tmpPort,
      storage,
      idleLockMs: 0,
    });
    tmpPort.close();

    // Re-login tabA as h3_a so both tabs hold h3_a custody.
    await pqcCloudLogin('h3_a', 'H3A-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    await restoreVaultOnReload({
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabB,
      expectedUserId: regA.user_id,
      expectedCloudUser: 'h3_a',
      expectedUid: regA.uid,
      storage,
      idleLockMs: 0,
    });
    assert.ok(tabA.getBundleSnapshot());
    assert.ok(tabB.getBundleSnapshot());
    tabBSync.length = 0;

    // Additional High 3: Login as h3_b where POST /login returns 200, but Worker `vault_unwrap_and_install` THROWS!
    const failingUnwrapPort = {
      request: async (type, args) => {
        if (type === 'vault_unwrap_and_install') {
          throw new Error('simulated worker unwrap failure');
        }
        return tabA.request(type, args);
      },
    };
    await assert.rejects(
      () => pqcCloudLogin('h3_b', 'H3B-Pass-1!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: failingUnwrapPort,
        BroadcastChannel: hub.BroadcastChannel,
        storage,
        idleLockMs: 0,
      }),
      /simulated worker unwrap failure/,
    );
    assert.equal(tabA.getBundleSnapshot(), null, 'Additional High 3: Tab A prior h3_a custody MUST be wiped even when unwrap throws!');
    assert.equal(tabB.getBundleSnapshot(), null, 'Additional High 3: Tab B prior h3_a custody MUST be wiped even when unwrap throws!');
    assert.ok(
      tabBSync.some(e => e.type === 'vault-session-replaced' && e.user_id === regB.user_id),
      'Additional High 3: vault-session-replaced MUST be broadcast immediately after HTTP 200!',
    );

    // M4: Password change where Worker `vault_commit_staged` REJECTS -> MUST STILL broadcast
    // `vault-session-rotated` AND invoke `onSessionRotated`!
    const rotCallbacks = [];
    tabBSync.length = 0;
    const failingCommitPort = {
      request: async (type, args) => {
        if (type === 'vault_commit_staged') {
          throw new Error('simulated worker commit rejection');
        }
        return tabA.request(type, args);
      },
    };
    await assert.rejects(
      () => pqcChangePassword('h3_b', 'H3B-Pass-1!', 'H3B-Pass-2!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: failingCommitPort,
        BroadcastChannel: hub.BroadcastChannel,
        storage,
        idleLockMs: 0,
        onSessionRotated: ev => rotCallbacks.push(ev),
      }),
      /simulated worker commit rejection/,
    );
    assert.ok(
      tabBSync.some(e => e.type === 'vault-session-rotated' && e.user_id === regB.user_id),
      'M4: change_password MUST broadcast vault-session-rotated even when Worker commit rejects!',
    );
    assert.equal(rotCallbacks.length, 1, 'M4: onSessionRotated MUST still run when Worker commit rejects!');
    assert.equal(rotCallbacks[0].op, 'change_password');

    // M4: Identity rotation where Worker stage expired (`missing_or_expired_stage`) -> MUST STILL
    // broadcast `vault-session-rotated` AND invoke `onSessionRotated`!
    rotCallbacks.length = 0;
    tabBSync.length = 0;
    const expiredStagePort = {
      request: async (type, args) => {
        if (type === 'vault_commit_staged') {
          return { unlocked: false, workerAck: false, reason: 'missing_or_expired_stage' };
        }
        return tabA.request(type, args);
      },
    };
    const rotRes = await pqcRotateIdentity('h3_b', 'H3B-Pass-2!', regB.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: expiredStagePort,
      BroadcastChannel: hub.BroadcastChannel,
      storage,
      idleLockMs: 0,
      onSessionRotated: ev => rotCallbacks.push(ev),
    });
    assert.equal(rotRes.vault.unlocked, false);
    assert.equal(rotRes.vault.reason, 'missing_or_expired_stage');
    assert.ok(
      tabBSync.some(e => e.type === 'vault-session-rotated' && e.user_id === regB.user_id),
      'M4: rotate_identity MUST broadcast vault-session-rotated even on expired stage!',
    );
    assert.equal(rotCallbacks.length, 1, 'M4: onSessionRotated MUST run on expired stage!');
    assert.equal(rotCallbacks[0].op, 'rotate_identity');
  } finally {
    tabA.close();
    tabB.close();
  }
});

// ---------------------------------------------------------------------------
// 18. Wave C Round 3: M3-client (seed.mjs ambiguous failure + modal requireAck) & M6-client (duplicate JWKS keys)
// ---------------------------------------------------------------------------
test('M3-client preserves recovery key on ambiguous failure and modal rejects forced close; M6-client rejects duplicate JWKS keys', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const tmpDir = await mkdtemp(join(tmpdir(), 'os-seed-m3-'));
  try {
    // M3a: Ambiguous network error AFTER onBeforeCommit wrote & fsynced recovery key -> MUST NOT unlink!
    const ambigOut = join(tmpDir, 'recovery-ambig.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server.origin,
        bootstrapSecret: server.expectedBootstrapSecret,
        rootPassword: 'Seed-Ambiguous-Pass-1!',
        recoveryOut: ambigOut,
        fetchFn: async (url, init = {}) => {
          const path = new URL(url, server.origin).pathname;
          if (path === '/api/cloud-auth/bootstrap-root') {
            throw new TypeError('network response lost after server commit');
          }
          return server.fetchFn(url, init);
        },
        log: () => {},
      }),
      /network response lost/,
    );
    const preserved = await readFile(ambigOut, 'utf8');
    assert.ok(preserved.trim().length > 20, 'M3: recovery key file MUST be preserved on ambiguous network failure!');

    // M3b: Explicit HTTP 401 rejection -> safe to unlink recovery key file!
    const rejectOut = join(tmpDir, 'recovery-401.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server.origin,
        bootstrapSecret: 'wrong-bootstrap-secret',
        rootPassword: 'Seed-Rejected-Pass-1!',
        recoveryOut: rejectOut,
        fetchFn: server.fetchFn,
        log: () => {},
      }),
      err => err?.status === 401,
    );
    await assert.rejects(
      () => stat(rejectOut),
      { code: 'ENOENT' },
      'M3: explicit 4xx rejection proves root was not bootstrapped so file may be unlinked',
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }

  // M3c: `showOneTimeSecretDialog({ requireAck: true })` MUST NOT resolve on Escape, forced close(),
  // or `dismissOneTimeSecretDialogs()`!
  const origDocument = globalThis.document;
  const created = [];
  const makeEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      textContent: '',
      open: false,
      isConnected: false,
      checked: false,
      disabled: false,
      listeners: {},
      setAttribute() {},
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); k.isConnected = true; return k; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      dispatchEvent(ev) {
        for (const fn of this.listeners[ev.type] || []) fn(ev);
        return !ev.defaultPrevented;
      },
      querySelectorAll(sel) {
        const res = [];
        const walk = n => {
          if (sel === '[data-pqc-secret-modal]' && n.dataset?.pqcSecretModal) res.push(n);
          if (sel === '[data-pqc-secret-value]' && n.dataset?.pqcSecretValue) res.push(n);
          for (const c of n.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() {
        this.open = false;
        this.dispatchEvent({ type: 'close', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
      },
      remove() {
        this.isConnected = false;
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    created.push(el);
    return el;
  };
  const body = makeEl('body');
  globalThis.document = {
    body,
    createElement: makeEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  try {
    let settled = false;
    const ackPromise = showOneTimeSecretDialog({
      kind: 'root-recovery-key',
      title: 'Root Recovery Key',
      subtitle: 'Save it',
      secretText: 'RK-MUST-ACK-1234',
      filename: 'rk.txt',
      requireAck: true,
    });
    ackPromise.then(() => { settled = true; }, () => { settled = true; });
    const dialog = body.children[0];
    // Escape (`cancel`) MUST be prevented and NOT resolve.
    const cancelEv = { type: 'cancel', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    dialog.dispatchEvent(cancelEv);
    assert.equal(cancelEv.defaultPrevented, true, 'M3: cancel/Escape must be prevented on requireAck modal');
    // Forced `dialog.close()` while connected MUST re-open dialog and NOT settle!
    dialog.close();
    assert.equal(dialog.open, true, 'M3: forced close() on requireAck modal must re-open dialog');
    await Promise.resolve();
    assert.equal(settled, false, 'M3: forced close() must NOT resolve requireAck promise');
    // Forced dismissal (`dismissOneTimeSecretDialogs`) MUST REJECT (NEVER resolve!).
    dismissOneTimeSecretDialogs();
    await assert.rejects(
      () => ackPromise,
      err => err?.code === 'SECRET_ACK_ABORTED',
      'M3: forced dismissal of requireAck modal MUST reject, never resolve!',
    );

    // Explicit checkbox + Continue click DOES resolve!
    created.length = 0;
    const ackPromise2 = showOneTimeSecretDialog({
      kind: 'root-recovery-key',
      title: 'Root Recovery Key',
      subtitle: 'Save it',
      secretText: 'RK-MUST-ACK-5678',
      filename: 'rk.txt',
      requireAck: true,
    });
    const checkbox = created.find(e => e.dataset.pqcSecretAck === '1');
    const closeBtn = created.find(e => e.dataset.pqcSecretClose === '1');
    assert.equal(closeBtn.disabled, true);
    checkbox.checked = true;
    checkbox.dispatchEvent({ type: 'change' });
    assert.equal(closeBtn.disabled, false);
    closeBtn.onclick();
    await ackPromise2;
  } finally {
    globalThis.document = origDocument;
  }

  // M6-client: Extract and execute `findDuplicateJsonObjectKey` from `web/gui/settings/settings.js`!
  const settingsJsSrc = await readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8');
  const fnMatch = settingsJsSrc.match(/function findDuplicateJsonObjectKey\(raw\) \{[\s\S]*?\n  \}/);
  assert.ok(fnMatch, 'settings.js must define findDuplicateJsonObjectKey');
  const findDup = new Function(`${fnMatch[0]}\nreturn findDuplicateJsonObjectKey;`)();
  assert.equal(findDup('{"keys":[{"kty":"AKP","alg":"ML-DSA-87","pub":"abc"}]}'), null);
  assert.equal(findDup('{"keys":[{"kty":"AKP","alg":"ML-DSA-87","alg":"RS256"}]}'), 'alg');
  assert.equal(findDup('{"keys":[],"keys":[]}'), 'keys');
  assert.equal(findDup('{"keys":[{"alg":"ML-DSA-87","\\u0061lg":"RS256"}]}'), 'alg');
});

// ---------------------------------------------------------------------------
// 19. Wave C Round 4: Phase C Multi-Tab Same-User Preservation & M4 Honest kernelDetached
// ---------------------------------------------------------------------------
test('Phase C preserves same-user /mnt/cloud on vault-session-replaced while detaching cross-user/rotation/logout; M4 reports kernelDetached=false on sign-out error', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const hub = createMockBroadcastHub();
  const storage = createMockStorage();

  // Register alice (uid 1000) and bob (uid 1001).
  const setupPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  const aliceReg = await pqcCloudRegister('phasec_alice', 'PhaseC-Alice-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: setupPort,
    storage,
    idleLockMs: 0,
  });
  const bobReg = await pqcCloudRegister('phasec_bob', 'PhaseC-Bob-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: setupPort,
    storage,
    idleLockMs: 0,
  });
  setupPort.close();

  // Tab A is signed into Cloud as `phasec_alice`.
  let tabACloud = { signed_in: true, cloud_user: 'phasec_alice', cloud_uid: aliceReg.uid };
  let tabASignOuts = 0;
  const tabAPageEvents = [];
  const tabARemoteSync = createKernelRemoteSyncHandler({
    getCloudStatus: () => tabACloud,
    cloudSignOut: async () => {
      tabASignOuts += 1;
      tabACloud = { signed_in: false, cloud_user: null, cloud_uid: null };
    },
    notifyPage: ev => tabAPageEvents.push(ev),
  });
  const tabAPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => tabACloud,
    onRemoteSync: msg => { void tabARemoteSync(msg); },
  });
  const tabBPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'phasec_alice', cloud_uid: aliceReg.uid }),
  });

  try {
    // Establish `phasec_alice`'s active PQC browser session on Tab A first (so Tab B shares it).
    await pqcCloudLogin('phasec_alice', 'PhaseC-Alice-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabAPort,
      storage,
      idleLockMs: 0,
    });

    // 1. Same-user `pqcCloudLogin` on Tab B while Alice's PQC session is live returns
    //    `session_preserved: true`: Tab A MUST keep `/mnt/cloud` mounted & signed in!
    const sameRes = await pqcCloudLogin('phasec_alice', 'PhaseC-Alice-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabBPort,
      storage,
      idleLockMs: 0,
    });
    assert.equal(sameRes.session_preserved, true);
    await new Promise(r => setTimeout(r, 20));
    assert.equal(tabASignOuts, 0, 'Phase C: same-user preserved login on Tab B MUST NOT detach Tab A /mnt/cloud');
    assert.equal(tabACloud.signed_in, true);
    assert.equal(tabAPageEvents.length, 0, 'Phase C: same-user preserved login must not emit vault-session-invalidated to Tab A page');

    // 1b. Round-5: When the cookie EXPIRED so same-user login mints a NEW session (`session_preserved: false`),
    //     Tab A MUST detach its stale credentials for the old session!
    server.clearSession();
    const expiredRes = await pqcCloudLogin('phasec_alice', 'PhaseC-Alice-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabBPort,
      storage,
      idleLockMs: 0,
    });
    assert.equal(expiredRes.session_preserved, false);
    await new Promise(r => setTimeout(r, 20));
    assert.equal(tabASignOuts, 1, 'Expired-cookie same-user login (session_preserved=false) MUST detach stale Tab A creds');
    assert.equal(tabACloud.signed_in, false);

    // Re-attach Tab A as Alice, then test cross-user replacement by Bob.
    tabACloud = { signed_in: true, cloud_user: 'phasec_alice', cloud_uid: aliceReg.uid };

    // 2. Cross-user `pqcCloudLogin` as `phasec_bob` on Tab B MUST detach Tab A!
    await pqcCloudLogin('phasec_bob', 'PhaseC-Bob-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabBPort,
      storage,
      idleLockMs: 0,
    });
    await new Promise(r => setTimeout(r, 20));
    assert.equal(tabASignOuts, 2, 'Cross-user login on Tab B MUST detach Tab A /mnt/cloud');
    assert.equal(tabACloud.signed_in, false);
    assert.equal(tabAPageEvents.at(-1)?.kernelDetached, true);

    // 3. `vault-session-rotated` & `vault-logout` MUST detach even for the SAME user!
    tabACloud = { signed_in: true, cloud_user: 'phasec_bob', cloud_uid: bobReg.uid };
    const rotRes = await tabARemoteSync({
      type: 'vault-session-rotated',
      user_id: bobReg.user_id,
      uid: bobReg.uid,
      cloud_user: 'phasec_bob',
    });
    assert.equal(rotRes.detached, true, 'vault-session-rotated MUST detach even for same user');
    assert.equal(tabASignOuts, 3);

    // 4. M4: When `cloudSignOut()` throws (e.g. CloudFS root EBUSY), MUST report `kernelDetached: false`!
    const errPageEvents = [];
    const failingSync = createKernelRemoteSyncHandler({
      getCloudStatus: () => ({ signed_in: true, cloud_user: 'phasec_bob', cloud_uid: bobReg.uid }),
      cloudSignOut: async () => {
        throw new Error('EBUSY: Switch root or reboot before signing out of a CloudFS root.');
      },
      notifyPage: ev => errPageEvents.push(ev),
    });
    const errRes = await failingSync({
      type: 'vault-session-rotated',
      user_id: bobReg.user_id,
    });
    assert.equal(errRes.detached, false, 'M4: failed cloudSignOut MUST NOT return detached=true');
    assert.ok(errRes.error?.includes('EBUSY'));
    assert.equal(errPageEvents.length, 1);
    assert.equal(errPageEvents[0].kernelDetached, false, 'M4: notifyPage MUST receive kernelDetached=false when cloudSignOut throws');
    assert.ok(errPageEvents[0].detachError?.includes('EBUSY'));

    // 5. Round-5 M4: When the second `getCloudStatus()` read THROWS inside `serially`, MUST NOT
    //    set `kernelDetached = true` without calling `cloudSignOut()` (must still attempt sign-out
    //    and report `kernelDetached: false` if sign-out fails)!
    let statusCalls = 0;
    let signOutAttempted = 0;
    const statusThrowEvents = [];
    const statusThrowSync = createKernelRemoteSyncHandler({
      getCloudStatus: () => {
        statusCalls += 1;
        if (statusCalls === 1) {
          return { signed_in: true, cloud_user: 'phasec_bob', cloud_uid: bobReg.uid };
        }
        throw new Error('kernel wasm unreachable on second status read');
      },
      cloudSignOut: async () => {
        signOutAttempted += 1;
        throw new Error('cloudSignOut also unavailable');
      },
      notifyPage: ev => statusThrowEvents.push(ev),
    });
    const stThrowRes = await statusThrowSync({
      type: 'vault-session-rotated',
      user_id: bobReg.user_id,
    });
    assert.equal(signOutAttempted, 1, 'M4: thrown second getCloudStatus() must still attempt cloudSignOut()');
    assert.equal(stThrowRes.detached, false);
    assert.equal(statusThrowEvents[0]?.kernelDetached, false, 'M4: thrown second getCloudStatus() must NEVER falsely report kernelDetached=true');
  } finally {
    tabAPort.close();
    tabBPort.close();
  }
});

// ---------------------------------------------------------------------------
// 20. Wave C Round 4: H5 lockEpoch Login Fence, H6 Pending POST Race, & H7 Standalone Worker Fail-Closed
// ---------------------------------------------------------------------------
test('H5 lockEpoch blocks in-flight login after sibling lock; H6 awaits pending POST compensating DELETE; H7 standalone vault-worker fails closed', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const hub = createMockBroadcastHub();
  const storage = createMockStorage();

  const initPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  const reg = await pqcCloudRegister('r4_alice', 'R4-Alice-Pass-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: initPort,
    storage,
    idleLockMs: 0,
  });
  initPort.close();

  // H5: Pause `POST /api/cloud-auth/login` in flight on Tab A while sibling Tab B broadcasts `vault-locked`.
  let releaseLoginPost;
  let markLoginPostEntered;
  const loginPostEntered = new Promise(r => { markLoginPostEntered = r; });
  const pausedLoginFetch = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const path = new URL(url, server.origin).pathname;
    if (method === 'POST' && path === '/api/cloud-auth/login') {
      markLoginPostEntered();
      await new Promise(r => { releaseLoginPost = r; });
    }
    return server.fetchFn(url, init);
  };

  const tabA = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: pausedLoginFetch,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'r4_alice', cloud_uid: reg.uid }),
  });
  const tabB = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'r4_alice', cloud_uid: reg.uid }),
  });

  try {
    const loginPromise = pqcCloudLogin('r4_alice', 'R4-Alice-Pass-1!', {
      origin: server.origin,
      fetchFn: pausedLoginFetch,
      kernelPort: tabA,
      storage,
      idleLockMs: 0,
    });
    await loginPostEntered;
    // Sibling Tab B locks the vault while Tab A's login POST is still in flight!
    await tabB.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: true });
    assert.equal(tabA.host.getLockEpoch(), 1, 'H5: sibling vault-locked MUST bump Tab A lockEpoch');
    releaseLoginPost();
    const loginRes = await loginPromise;
    assert.equal(loginRes.vault.unlocked, false, 'H5: in-flight login MUST NOT install custody after sibling lock');
    assert.equal(loginRes.vault.reason, 'stale_epoch');
    assert.equal(tabA.getBundleSnapshot(), null, 'H5: Tab A Worker custody must remain empty');
  } finally {
    tabA.close();
    tabB.close();
  }

  // H6: Pending `POST /unlock-share` whose compensating `DELETE` fails 500 MUST cause
  // `setStrictVolatileMode(true)` to report `serverCleared: false`, even if the page's own
  // direct `DELETE` returns 200!
  let releasePost;
  let markPostEntered;
  const postEntered = new Promise(r => { markPostEntered = r; });
  let deleteCalls = 0;
  const h6RaceFetch = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const path = new URL(url, server.origin).pathname;
    if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
      markPostEntered();
      await new Promise(r => { releasePost = r; });
      return server.fetchFn(url, init);
    }
    if (method === 'DELETE' && path === '/api/cloud-auth/unlock-share') {
      deleteCalls += 1;
      if (deleteCalls === 1) {
        // First DELETE (the Worker's compensating DELETE!) fails with 500!
        return makeResponse(500, { error: 'compensating delete transient 500' });
      }
      // Second DELETE (page's direct DELETE) returns 200!
      return makeResponse(200, { ok: true, cleared: true });
    }
    return server.fetchFn(url, init);
  };
  const h6Port = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: h6RaceFetch,
    idbFactory: createMockIdbFactory(),
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'r4_alice', cloud_uid: reg.uid }),
  });
  try {
    const unlockP = pqcUnlockVault('r4_alice', 'R4-Alice-Pass-1!', {
      origin: server.origin,
      fetchFn: h6RaceFetch,
      kernelPort: h6Port,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    await postEntered;
    let strictResolvedEarly = false;
    const strictP = setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: h6RaceFetch,
      kernelPort: h6Port,
      storage: createMockStorage(),
    }).then(r => {
      strictResolvedEarly = true;
      return r;
    });
    await new Promise(r => setTimeout(r, 15));
    assert.equal(strictResolvedEarly, false, 'H6: strict toggle MUST wait for pending POST + compensating DELETE');
    releasePost();
    const [, strictRes] = await Promise.all([unlockP, strictP]);
    assert.equal(strictRes.strict_volatile, true);
    assert.equal(strictRes.serverCleared, false, 'H6: failed compensating DELETE MUST NOT be masked by a later 200 DELETE');
    assert.ok(strictRes.serverError?.includes('compensating delete transient 500'));
  } finally {
    h6Port.close();
  }

  // H7: Standalone `vault-worker.js` (`createVaultHost` with NO `getKernelCloudIdentity`) MUST fail closed!
  const standaloneHost = createVaultHost({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const restoreRes = await standaloneHost.handleRpc('vault_restore_reload', {
      origin: server.origin,
      expectedUserId: reg.user_id,
      expectedCloudUser: 'r4_alice',
      expectedUid: reg.uid,
    });
    assert.equal(restoreRes.unlocked, false, 'H7: standalone vault-worker MUST fail closed on vault_restore_reload');
    assert.equal(restoreRes.reason, 'no_kernel_identity_provider');
  } finally {
    standaloneHost.close();
  }
});

// ---------------------------------------------------------------------------
// 21. Wave C Round 4: Additional High 1 Unlock Wipe, Additional High 3 Bootstrap/Register Live Wipe, M3 Recovery Handoff, H1 & Ignore Audit
// ---------------------------------------------------------------------------
test('Additional High 1 wipes Worker on rejected /status; Additional High 3 wipes live custody on bootstrap/register HTTP 200; M3 delivers recovery key even on Worker commit throw', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();

  const port = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });

  try {
    // Register & unlock `r4_u1` so Worker holds live custody.
    const u1 = await pqcCloudRegister('r4_u1', 'R4-U1-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: port,
      storage,
      idleLockMs: 0,
    });
    assert.equal(u1.vault.unlocked, true);
    assert.ok(port.getBundleSnapshot() instanceof Uint8Array);

    // Additional High 1: Signed-out `/status`, keyless `/status`, and HTTP 401 `/status` MUST each
    // wipe the already-unlocked Worker BEFORE throwing!
    const statusFailures = [
      { label: 'signed_out', handler: () => makeResponse(200, { signed_in: false }) },
      { label: 'keyless', handler: () => makeResponse(200, { signed_in: true, keyless: true, cloud_user: 'r4_u1', uid: u1.uid, user_id: u1.user_id }) },
      { label: 'http_401', handler: () => makeResponse(401, { error: 'Unauthorized' }) },
    ];
    for (const { label, handler } of statusFailures) {
      // Re-unlock before each subcase.
      const reUnlocked = await pqcUnlockVault('r4_u1', 'R4-U1-Pass-1!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: port,
        storage,
        idleLockMs: 0,
      });
      assert.equal(reUnlocked.unlocked, true, `${label}: setup unlock`);
      assert.ok(port.getBundleSnapshot() instanceof Uint8Array);

      const badStatusFetch = async (url, init = {}) => {
        if (new URL(url, server.origin).pathname === '/api/cloud-auth/status') {
          return handler();
        }
        return server.fetchFn(url, init);
      };
      await assert.rejects(
        () => pqcUnlockVault('r4_u1', 'R4-U1-Pass-1!', {
          origin: server.origin,
          fetchFn: badStatusFetch,
          kernelPort: port,
          storage,
          idleLockMs: 0,
        }),
        `Additional High 1 (${label}): pqcUnlockVault must reject`,
      );
      assert.equal(port.host.publicStatus().unlocked, false, `Additional High 1 (${label}): Worker MUST be locked after rejected /status`);
      assert.equal(port.getBundleSnapshot(), null, `Additional High 1 (${label}): plaintext bundle MUST be erased`);
    }

    // Additional High 3 + M3: Worker currently holds live custody for `r4_u1`.
    // Now run `pqcBootstrapRoot` where `vault_commit_staged` THROWS after HTTP 200!
    // Prior live custody (`r4_u1`) MUST ALREADY be wiped, `onRecoveryKeyCommitted` MUST have fired
    // BEFORE `vault_commit_staged`, AND `pqcBootstrapRoot` MUST return `recovery_key_display`!
    const reUnlocked2 = await pqcUnlockVault('r4_u1', 'R4-U1-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: port,
      storage,
      idleLockMs: 0,
    });
    assert.equal(reUnlocked2.unlocked, true);

    const events = [];
    let liveUnlockedAtRecoveryCallback = null;
    const throwingCommitPort = {
      ...port,
      async request(type, args = {}) {
        if (type === 'vault_commit_staged') {
          events.push('vault_commit_staged');
          throw new Error('simulated worker crash during commit');
        }
        return port.request(type, args);
      },
    };
    const bootRes = await pqcBootstrapRoot(server.expectedBootstrapSecret, 'R4-Root-Pass-99!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: throwingCommitPort,
      storage,
      idleLockMs: 0,
      onRecoveryKeyCommitted: async info => {
        events.push('onRecoveryKeyCommitted');
        liveUnlockedAtRecoveryCallback = port.host.publicStatus().unlocked;
        assert.ok(typeof info.recovery_key_display === 'string' && info.recovery_key_display.length > 10);
      },
    });
    assert.equal(bootRes.bootstrapped, true);
    assert.ok(typeof bootRes.recovery_key_display === 'string' && bootRes.recovery_key_display.length > 10, 'M3: recovery_key_display MUST still be returned when Worker commit fails');
    assert.deepEqual(events, ['onRecoveryKeyCommitted', 'vault_commit_staged'], 'M3: onRecoveryKeyCommitted MUST fire BEFORE fallible vault_commit_staged');
    assert.equal(liveUnlockedAtRecoveryCallback, false, 'Additional High 3: prior live custody MUST ALREADY be wiped on HTTP 200 before callback/commit');
    assert.equal(port.host.publicStatus().unlocked, false, 'Additional High 3: prior live custody MUST NOT survive failed bootstrap commit');
    assert.equal(port.getBundleSnapshot(), null);
    assert.equal(bootRes.vault.unlocked, false);
    assert.equal(bootRes.vault.reason, 'worker_commit_failed');

    // Additional High 3: `pqcCloudRegister` with expired stage MUST ALSO wipe initiating tab's prior live custody!
    await pqcCloudLogin('root', 'R4-Root-Pass-99!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: port,
      storage,
      idleLockMs: 0,
    });
    assert.equal(port.host.publicStatus().unlocked, true);
    assert.equal(port.host.publicStatus().userId, ROOT_USER_ID);

    const expireStagePort = {
      ...port,
      async request(type, args = {}) {
        if (type === 'vault_lock' && args.preserveStageId) {
          // Simulate stage having expired before HTTP 201 returned by discarding it first.
          await port.request('vault_discard_staged', { stageId: args.preserveStageId });
        }
        return port.request(type, args);
      },
    };
    const reg2 = await pqcCloudRegister('r4_u2', 'R4-U2-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: expireStagePort,
      storage,
      idleLockMs: 0,
    });
    assert.equal(reg2.vault.unlocked, false);
    assert.equal(reg2.vault.reason, 'missing_or_expired_stage');
    assert.equal(port.host.publicStatus().unlocked, false, 'Additional High 3: expired register stage MUST NEVER leave prior root custody resident');
    assert.equal(port.getBundleSnapshot(), null);
  } finally {
    port.close();
  }

  // New High + H1 static contract audit:
  const gitignore = await readFile(join(REPO_ROOT, '.gitignore'), 'utf8');
  const dockerignore = await readFile(join(REPO_ROOT, '.dockerignore'), 'utf8');
  assert.match(gitignore, /^\/\.local-recovery-key\*$/m, 'New High: .gitignore must ignore /.local-recovery-key*');
  assert.match(dockerignore, /^\.local-recovery-key\*$/m, 'New High: .dockerignore must ignore .local-recovery-key*');

  const appJs = await readFile(join(REPO_ROOT, 'web/app.js'), 'utf8');
  const finalizeIdx = appJs.indexOf('async function handleFinalizeSaKey');
  const awaitIdx = appJs.indexOf('await Promise.all([', finalizeIdx);
  const dialogIdx = appJs.indexOf('showOneTimeSecretDialog({', awaitIdx);
  const betweenAwaitAndDialog = appJs.slice(awaitIdx, dialogIdx);
  assert.ok(
    betweenAwaitAndDialog.includes('pendingSaKeys.get(keyRequestId) !== stashed')
      && betweenAwaitAndDialog.includes('ctx.sessionStale()')
      && betweenAwaitAndDialog.includes('readLoginEpoch() !== stashed.initiatingLoginEpoch'),
    'H1: handleFinalizeSaKey MUST keep key in pendingSaKeys across awaits and re-check membership, sessionStale(), and live loginEpoch BEFORE showOneTimeSecretDialog',
  );
  const beforeAwait = appJs.slice(finalizeIdx, awaitIdx);
  assert.ok(
    !beforeAwait.includes('if (stashed) pendingSaKeys.delete(keyRequestId)'),
    'H1: handleFinalizeSaKey must NOT delete stashed entry from pendingSaKeys before status awaits complete',
  );
});

// ---------------------------------------------------------------------------
// 22. Wave C Round 5 Final Gate: Error Redaction, H5 Early lockEpoch, H6 Sibling Strict Fence, Add. High 1 WASM Unwrap Wipe, & M3 Lock-Suppressed Recovery Dialog
// ---------------------------------------------------------------------------
test('Round-5 closure: no recovery key on thrown Errors, H5 lock during bootstrap/WASM load, H6 sibling POST rejected 409, Add. High 1 WASM unwrap throw wipes custody, M3 lock suppresses dialog', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const storage = createMockStorage();

  // 1. Item 2: Bootstrap echo mismatch MUST NEVER attach `recovery_key_display` or `recovery_key_b64` to thrown Error!
  const badEchoServer = createMockCloudAuthServer(mod, {
    mutateEcho: (route, payload) => (route === 'bootstrap-root' ? { ...payload, key_version: 99 } : payload),
  });
  let echoErr = null;
  try {
    await pqcBootstrapRoot(badEchoServer.expectedBootstrapSecret, 'R5-Root-Echo-1!', {
      origin: badEchoServer.origin,
      fetchFn: badEchoServer.fetchFn,
      wasmModule: mod,
      storage,
      allowNodeFallback: true,
    });
  } catch (err) {
    echoErr = err;
  }
  assert.ok(echoErr, 'echo mismatch must throw');
  assert.equal(echoErr.bootstrapHttpCommitted, true);
  assert.equal('recovery_key_display' in echoErr, false, 'Item 2: thrown Error must NEVER carry recovery_key_display');
  assert.equal('recovery_key_b64' in echoErr, false, 'Item 2: thrown Error must NEVER carry recovery_key_b64');
  const seedSrc = await readFile(join(REPO_ROOT, 'scripts/seed.mjs'), 'utf8');
  assert.ok(
    seedSrc.includes('console.error(err instanceof Error ? err.message : String(err))'),
    'Item 2: scripts/seed.mjs must print only err.message to stderr',
  );

  // 2. Item 6 (H6): Sibling Worker in-flight `POST /unlock-share` hits server AFTER Tab A enables
  //    server-side `strict_volatile` -> server returns 409 `strict_volatile_enabled`, ZERO share survives!
  const server = createMockCloudAuthServer(mod);
  const setupPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  await pqcCloudRegister('r5_h6_user', 'R5-H6-Pass-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: setupPort,
    storage: createMockStorage(),
    idleLockMs: 0,
  });
  setupPort.close();

  let releaseSiblingPost;
  let markSiblingPostEntered;
  const siblingPostEntered = new Promise(r => { markSiblingPostEntered = r; });
  const siblingDelayedFetch = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const path = new URL(url, server.origin).pathname;
    if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
      markSiblingPostEntered();
      await new Promise(r => { releaseSiblingPost = r; });
    }
    return server.fetchFn(url, init);
  };
  const tabAPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
    // Deliberately separate BroadcastChannels to prove server-side enforcement works EVEN WITHOUT BC delivery!
    BroadcastChannel: createMockBroadcastHub().BroadcastChannel,
  });
  const tabBIdb = createMockIdbFactory();
  const tabBPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: siblingDelayedFetch,
    idbFactory: tabBIdb,
    BroadcastChannel: createMockBroadcastHub().BroadcastChannel,
  });
  try {
    // Query status + challenge first so Tab B simulates a completely separate browser tab/Worker
    // (independent main-thread `clientCustodyEpoch` & BroadcastChannel) calling `vault_unwrap_and_install`
    // while Tab A toggles `setStrictVolatileMode(true)` against the shared server session!
    const stB = await (await server.fetchFn(`${server.origin}/api/cloud-auth/status`)).json();
    const chB = await (await server.fetchFn(`${server.origin}/api/cloud-auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'r5_h6_user', purpose: 'login' }),
    })).json();
    const tabBUnlock = tabBPort.request('vault_unwrap_and_install', {
      password: 'R5-H6-Pass-1!',
      userId: stB.user_id,
      kdfParamsJson: JSON.stringify(chB.kdf),
      pwWrappedJson: JSON.stringify(stB.pw_wrapped_keys),
      keyVersion: stB.key_version,
      expectedKemPkB64: stB.ml_kem_1024_pk_b64,
      expectedDsaPkB64: stB.ml_dsa_87_pk_b64,
      persistReload: true,
      strictVolatile: false,
      origin: server.origin,
    });
    await siblingPostEntered;
    // Tab A enables strict volatile mode -> sends `DELETE /unlock-share?strict=1` -> server sets strict_volatile=true!
    const strictOnRes = await setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabAPort,
      storage: createMockStorage(),
    });
    assert.equal(strictOnRes.serverCleared, true);
    assert.equal(server.getStrictVolatile(), true);
    assert.equal(server.getUnlockShare(), null);
    // Now Tab B's pending `POST /unlock-share` reaches the server -> rejected 409 `strict_volatile_enabled`!
    releaseSiblingPost();
    const tabBRes = await tabBUnlock;
    assert.equal(tabBRes.unlocked, true, 'Tab B still keeps volatile RAM unlock');
    assert.equal(tabBRes.reload_persisted, false, 'H6: sibling POST must NOT persist reload wrap');
    assert.equal(tabBRes.reload_reason, 'strict_volatile', 'H6: sibling Worker syncs strict_volatile from server 409');
    assert.equal(tabBPort.host.isStrictVolatile(), true, 'H6: sibling Worker flips strictVolatile=true on server 409');
    assert.equal(server.getUnlockShare(), null, 'H6: ZERO server share may survive after Tab A enabled strict volatile!');
    assert.equal(tabBIdb.dump().size, 0, 'H6: Tab B IDB must remain empty');

    // Turning strict volatile OFF clears the server flag so subsequent unlocks persist cleanly again!
    await setStrictVolatileMode(false, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: tabAPort,
      storage: createMockStorage(),
    });
    assert.equal(server.getStrictVolatile(), false);
  } finally {
    tabAPort.close();
    tabBPort.close();
  }

  // 3. Item 7 (Additional High 1): WASM unwrap / PK mismatch throw inside `vault_unwrap_and_install`
  //    MUST zeroize previously installed custody in the Worker!
  const addH1Port = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const unlocked = await pqcUnlockVault('r5_h6_user', 'R5-H6-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: addH1Port,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    assert.equal(unlocked.unlocked, true);
    assert.ok(addH1Port.getBundleSnapshot() instanceof Uint8Array);

    // Trigger WASM unwrap failure (wrong passphrase) while Worker holds live custody!
    await assert.rejects(
      () => pqcUnlockVault('r5_h6_user', 'WRONG-PASSPHRASE!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: addH1Port,
        storage: createMockStorage(),
        idleLockMs: 0,
      }),
      'wrong passphrase must reject inside WASM unwrap',
    );
    assert.equal(
      addH1Port.host.publicStatus().unlocked,
      false,
      'Additional High 1: WASM unwrap throw MUST erase previously installed Worker custody!',
    );
    assert.equal(addH1Port.getBundleSnapshot(), null);
  } finally {
    addH1Port.close();
  }

  // 4. Item 5 (H5): Sibling lock arriving during `pqcCloudLogin` BEFORE `loadPqcAuth`/challenge
  //    (e.g. during bootstrap check status fetch) MUST still prevent custody reinstall!
  let releaseStatus;
  let markStatusEntered;
  const statusEntered = new Promise(r => { markStatusEntered = r; });
  const pausedRootStatusFetch = async (url, init = {}) => {
    const path = new URL(url, server.origin).pathname;
    if (path === '/api/cloud-auth/status') {
      markStatusEntered();
      await new Promise(r => { releaseStatus = r; });
    }
    return server.fetchFn(url, init);
  };
  await pqcBootstrapRoot(server.expectedBootstrapSecret, 'R5-Root-Login-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: mod,
    storage: createMockStorage(),
    allowNodeFallback: true,
  });
  const h5TabA = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: pausedRootStatusFetch,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
  });
  const h5TabB = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
    BroadcastChannel: hub.BroadcastChannel,
  });
  try {
    const loginP = pqcCloudLogin('root', 'R5-Root-Login-1!', {
      origin: server.origin,
      fetchFn: pausedRootStatusFetch,
      kernelPort: h5TabA,
      storage: createMockStorage(),
      checkBootstrap: true,
      idleLockMs: 0,
    });
    await statusEntered;
    // Sibling locks BEFORE `loadPqcAuth` even runs!
    await h5TabB.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: true });
    releaseStatus();
    const loginRes = await loginP;
    assert.equal(loginRes.vault.unlocked, false, 'H5: lock during pre-WASM status/load phase MUST block custody install');
    assert.equal(loginRes.vault.reason, 'stale_epoch');
    assert.equal(h5TabA.getBundleSnapshot(), null);
  } finally {
    h5TabA.close();
    h5TabB.close();
  }

  // 5. Item 9 (M3): Local lock/user-switch while `POST /api/cloud-auth/bootstrap-root` is in flight
  //    MUST suppress `onRecoveryKeyCommitted` and omit `recovery_key_display` so the root key never
  //    renders on the next desktop!
  const m3Server = createMockCloudAuthServer(mod);
  let releaseBootPost;
  let markBootPostEntered;
  const bootPostEntered = new Promise(r => { markBootPostEntered = r; });
  const pausedBootFetch = async (url, init = {}) => {
    const path = new URL(url, m3Server.origin).pathname;
    if (path === '/api/cloud-auth/bootstrap-root') {
      markBootPostEntered();
      await new Promise(r => { releaseBootPost = r; });
    }
    return m3Server.fetchFn(url, init);
  };
  const m3Port = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: pausedBootFetch,
    idbFactory: createMockIdbFactory(),
  });
  try {
    let recoveryCallbackInvoked = false;
    const bootP = pqcBootstrapRoot(m3Server.expectedBootstrapSecret, 'R5-M3-Root-1!', {
      origin: m3Server.origin,
      fetchFn: pausedBootFetch,
      kernelPort: m3Port,
      storage: createMockStorage(),
      idleLockMs: 0,
      onRecoveryKeyCommitted: async () => {
        recoveryCallbackInvoked = true;
      },
    });
    await bootPostEntered;
    // Simulate local user switch / vault lock while bootstrap POST is in flight (bumps lockEpoch)!
    await m3Port.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false });
    releaseBootPost();
    const bootRes = await bootP;
    assert.equal(recoveryCallbackInvoked, false, 'M3: local lock/switch during bootstrap MUST suppress onRecoveryKeyCommitted');
    assert.equal(bootRes.recovery_key_suppressed, true);
    assert.equal(bootRes.switchedOrLocked, true, 'Bootstrap user-switch guard: must signal switchedOrLocked=true');
    assert.equal(bootRes.recovery_key_display, undefined, 'M3: recovery_key_display MUST be omitted when suppressed');
    assert.equal(bootRes.vault.unlocked, false);
    assert.equal(bootRes.vault.reason, 'stale_epoch');
  } finally {
    m3Port.close();
  }
});

// ---------------------------------------------------------------------------
// 23. Wave C Final 8 Surgical Fixes: Sibling vault-locked purge, options.startLockEpoch, strict_volatile_ver, 409 identity check, M3 throw fail-closed, M4 app.js detach
// ---------------------------------------------------------------------------
test('Final 8 surgical fixes: sibling vault-locked purge, startLockEpoch, strict_volatile_ver, 409 identity check, M3 lock-throw suppression, app.js guards', async () => {
  const mod = await loadPqcAuth();

  // 1. Item 2 (H1): Sibling `vault-locked` notifies page (`vaultLockedOnly: true`) and purges pending
  //    SA keys + dismisses dialogs WITHOUT detaching `/mnt/cloud`!
  const pageNotifs = [];
  let signOutCalls = 0;
  let purged = 0;
  let dismissed = 0;
  const syncHandler = createKernelRemoteSyncHandler({
    getCloudStatus: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 }),
    cloudSignOut: async () => { signOutCalls += 1; },
    notifyPage: info => {
      pageNotifs.push(info);
      void handleVaultSessionInvalidatedEvent(info, {
        purgeAllPendingSaKeys: () => { purged += 1; },
        dismissOneTimeSecretDialogs: () => { dismissed += 1; },
        cloudSignOutKernel: async () => { signOutCalls += 1; },
      });
    },
  });
  const lockMsgRes = await syncHandler({ type: 'vault-locked', user_id: 'u-alice' });
  assert.equal(lockMsgRes.vaultLocked, true);
  assert.equal(lockMsgRes.detached, false);
  assert.equal(pageNotifs.length, 1);
  assert.equal(pageNotifs[0].vaultLockedOnly, true);
  assert.equal(purged, 1, 'H1: sibling vault-locked must purge pendingSaKeys');
  assert.equal(dismissed, 1, 'H1: sibling vault-locked must dismiss secret dialogs');
  assert.equal(signOutCalls, 0, 'H1: sibling vault-locked must NOT detach /mnt/cloud');

  // 2. Item 3 (H5): Caller-supplied `options.startLockEpoch` (sampled before desktop root status read)
  //    prevents custody reinstall if a sibling locked before `pqcCloudLogin` started!
  const server = createMockCloudAuthServer(mod);
  const setupPort = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  const regA = await pqcCloudRegister('r6_alice', 'R6-Alice-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: setupPort,
    storage: createMockStorage(),
    idleLockMs: 0,
  });
  const regB = await pqcCloudRegister('r6_bob', 'R6-Bob-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: setupPort,
    storage: createMockStorage(),
    idleLockMs: 0,
  });
  setupPort.close();

  const portA = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  try {
    const startLockEpoch = portA.host.getLockEpoch();
    // Sibling lock happens BEFORE `pqcCloudLogin` is even invoked (e.g. during app.js status check)!
    await portA.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false });
    const loginRes = await pqcCloudLogin('r6_alice', 'R6-Alice-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: portA,
      startLockEpoch,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    assert.equal(loginRes.vault.unlocked, false, 'H5: stale caller-supplied startLockEpoch must block reinstall');
    assert.equal(loginRes.vault.reason, 'stale_epoch');
    assert.equal(portA.getBundleSnapshot(), null);
  } finally {
    portA.close();
  }

  // 3. Item 4 & 5 (H6 monotonic `strict_volatile_ver` + Additional High 1 identity check on 409):
  //    a) Enable strict volatile (ver=1), try stale opt-out with expected_strict_ver=0 -> 409,
  //       server remains strict & ZERO share minted!
  //    b) While server holds Bob's cookie (strict_volatile=true), Alice attempts `vault_unwrap_and_install`:
  //       409 strict_volatile_enabled carries Bob's user_id != Alice's user_id -> MUST throw
  //       `share_metadata_mismatch` and zeroize Worker custody!
  const portH6 = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: createMockIdbFactory() });
  try {
    await pqcCloudLogin('r6_alice', 'R6-Alice-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: portH6,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    const stAlice = await (await server.fetchFn(`${server.origin}/api/cloud-auth/status`)).json();
    const chAlice = await (await server.fetchFn(`${server.origin}/api/cloud-auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'r6_alice', purpose: 'login' }),
    })).json();

    const s1 = await setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: portH6,
      storage: createMockStorage(),
    });
    assert.equal(s1.strict_volatile_ver, 1);

    // Delayed retry of an older opt-out (`expectedStrictVer: 0`) CANNOT clear ver=1!
    const staleOptOut = await portH6.request('vault_unwrap_and_install', {
      password: 'R6-Alice-1!',
      userId: stAlice.user_id,
      kdfParamsJson: JSON.stringify(chAlice.kdf),
      pwWrappedJson: JSON.stringify(stAlice.pw_wrapped_keys),
      keyVersion: stAlice.key_version,
      expectedKemPkB64: stAlice.ml_kem_1024_pk_b64,
      expectedDsaPkB64: stAlice.ml_dsa_87_pk_b64,
      persistReload: true,
      strictVolatile: false,
      clearStrictVolatile: true,
      expectedStrictVer: 0,
      origin: server.origin,
    });
    // Server rejected stale ver=0 with 409 (carrying Alice's matching identity), so strict mode stays ON!
    assert.equal(staleOptOut.reload_persisted, false);
    assert.equal(server.getStrictVolatile(), true, 'H6: delayed opt-out with stale strict_volatile_ver MUST NOT clear strict mode');
    assert.equal(server.getUnlockShare(), null);

    // Now switch server cookie to Bob and enable strict mode on Bob's session!
    await pqcCloudLogin('r6_bob', 'R6-Bob-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      storage: createMockStorage(),
      idleLockMs: 0,
    });
    await setStrictVolatileMode(true, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      storage: createMockStorage(),
    });
    // Now Alice's Worker (holding Alice's custody before receiving invalidation) attempts unlock
    // while server cookie belongs to Bob -> 409 strict_volatile_enabled carries Bob's user_id != Alice's!
    await portH6.request('vault_set_strict_volatile', { enabled: false, broadcast: false });
    await assert.rejects(
      () => portH6.request('vault_unwrap_and_install', {
        password: 'R6-Alice-1!',
        userId: stAlice.user_id,
        kdfParamsJson: JSON.stringify(chAlice.kdf),
        pwWrappedJson: JSON.stringify(stAlice.pw_wrapped_keys),
        keyVersion: stAlice.key_version,
        expectedKemPkB64: stAlice.ml_kem_1024_pk_b64,
        expectedDsaPkB64: stAlice.ml_dsa_87_pk_b64,
        persistReload: true,
        strictVolatile: false,
        origin: server.origin,
      }),
      err => err?.code === 'share_metadata_mismatch',
      'Additional High 1: 409 strict_volatile_enabled for mismatched user_id MUST reject with share_metadata_mismatch!',
    );
    assert.equal(portH6.host.publicStatus().unlocked, false, 'Additional High 1: custody must be erased on mismatched 409');
    assert.equal(portH6.getBundleSnapshot(), null);
    assert.notEqual(regA.user_id, regB.user_id);
  } finally {
    portH6.close();
  }

  // 4. Item 1 (M3): If post-commit `vault_lock` throws during `pqcBootstrapRoot`, fail closed on
  //    `lockEpoch` confirmation -> suppress recovery dialog & set `switchedOrLocked: true`!
  const throwBootServer = createMockCloudAuthServer(mod);
  const rawBootPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: throwBootServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  const throwingLockPort = {
    ...rawBootPort,
    async request(type, args = {}) {
      if (type === 'vault_lock' && args.reason === 'session_replaced') {
        throw new Error('worker lock rpc failed');
      }
      return rawBootPort.request(type, args);
    },
  };
  try {
    let cbCalled = false;
    const bootRes = await pqcBootstrapRoot(throwBootServer.expectedBootstrapSecret, 'R6-ThrowLock-Root-1!', {
      origin: throwBootServer.origin,
      fetchFn: throwBootServer.fetchFn,
      kernelPort: throwingLockPort,
      storage: createMockStorage(),
      onRecoveryKeyCommitted: async () => { cbCalled = true; },
    });
    assert.equal(cbCalled, false, 'M3: thrown post-commit vault_lock must fail closed and suppress recovery dialog');
    assert.equal(bootRes.switchedOrLocked, true);
    assert.equal(bootRes.recovery_key_suppressed, true);
    assert.equal(bootRes.recovery_key_display, undefined);
  } finally {
    rawBootPort.close();
  }

  // 5. H6 strict-mode opt-out CAS: unversioned DELETE ?strict=0 MUST 400, AND a fresh tab
  //    without cached `lastKnownStrictVer` fetches `/api/cloud-auth/status` first to send
  //    explicit `expected_strict_ver`!
  const casServer = createMockCloudAuthServer(mod);
  const casPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: casServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const casStorage = createMockStorage();
    await pqcCloudRegister('cas_user', 'Cas-Pass-1!', {
      origin: casServer.origin,
      fetchFn: casServer.fetchFn,
      kernelPort: casPort,
      storage: casStorage,
      idleLockMs: 0,
    });
    const enabled = await setStrictVolatileMode(true, {
      origin: casServer.origin,
      fetchFn: casServer.fetchFn,
      kernelPort: casPort,
      storage: casStorage,
      idbFactory: createMockIdbFactory(),
    });
    assert.equal(enabled.strict_volatile, true);
    assert.equal(enabled.strict_volatile_ver, 1);

    // Direct unversioned DELETE ?strict=0 MUST fail with HTTP 400!
    const badDel = await casServer.fetchFn(`${casServer.origin}/api/cloud-auth/unlock-share?strict=0`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ strict_volatile: false }),
    });
    assert.equal(badDel.status, 400, 'H6 CAS: unversioned DELETE ?strict=0 must return 400');

    // Simulate a fresh tab (clear cached strict version via same-session status check or explicit null):
    // Track requests to confirm `/api/cloud-auth/status` supplies `strict_volatile_ver` and
    // `DELETE ?strict=0` carries explicit numeric `expected_strict_ver`!
    const beforeReqs = casServer.requests.length;
    const disabled = await setStrictVolatileMode(false, {
      origin: casServer.origin,
      fetchFn: casServer.fetchFn,
      kernelPort: casPort,
      storage: casStorage,
    });
    assert.equal(disabled.strict_volatile, false);
    assert.equal(disabled.strict_volatile_ver, 2);
    const delReq = casServer.requests.slice(beforeReqs).find(r => r.method === 'DELETE' && r.path === '/api/cloud-auth/unlock-share');
    assert.equal(delReq?.body?.expected_strict_ver, 1, 'H6 CAS: DELETE ?strict=0 must supply expected_strict_ver');
  } finally {
    casPort.close();
  }

  // 6. Late vault lock AFTER recovery-key acknowledgement (during `vault_commit_staged`) in
  //    `pqcBootstrapRoot` MUST return `switchedOrLocked: true` with `vault.reason === 'stale_epoch'`!
  const lateLockServer = createMockCloudAuthServer(mod);
  const lateLockPort = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: lateLockServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    let ackSeen = false;
    const lateBoot = await pqcBootstrapRoot(lateLockServer.expectedBootstrapSecret, 'R7-LateLock-Root-1!', {
      origin: lateLockServer.origin,
      fetchFn: lateLockServer.fetchFn,
      kernelPort: lateLockPort,
      storage: createMockStorage(),
      onRecoveryKeyCommitted: async () => {
        ackSeen = true;
        // Sibling/local lock fires right AFTER recovery key ack, BEFORE `vault_commit_staged`!
        await lateLockPort.request('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: false });
      },
    });
    assert.equal(ackSeen, true);
    assert.equal(lateBoot.switchedOrLocked, true, 'Late lock after recovery ack must set switchedOrLocked=true');
    assert.equal(lateBoot.vault.unlocked, false);
    assert.ok(
      lateBoot.vault.reason === 'stale_epoch' || lateBoot.vault.reason === 'missing_or_expired_stage',
      `expected stale_epoch or missing_or_expired_stage, got ${lateBoot.vault.reason}`,
    );
  } finally {
    lateLockPort.close();
  }

  // 7. Static contracts in `web/app.js`, `web/greeter.js`, and `web/stage0-menu.js`:
  const appJs = await readFile(join(REPO_ROOT, 'web/app.js'), 'utf8');
  const greeterJs = await readFile(join(REPO_ROOT, 'web/greeter.js'), 'utf8');
  const stage0Js = await readFile(join(REPO_ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(
    appJs.includes('payload?.switchedOrLocked === true') && appJs.includes('kernelNow.local_uid !== startLocalUid'),
    'Item 1: app.js cloudSignIn must abort before cloudSignInKernel when switchedOrLocked or local_uid changed',
  );
  assert.ok(
    greeterJs.includes('body?.switchedOrLocked === true') && greeterJs.includes('setPendingCloudAttach(null)'),
    'Item 1: greeter.js must abort without attaching credentials when switchedOrLocked is true',
  );
  assert.ok(
    stage0Js.includes('payload?.switchedOrLocked === true'),
    'Item 1: stage0-menu.js must abort without attaching credentials when switchedOrLocked is true',
  );
  assert.ok(
    appJs.includes("new BroadcastChannel('os-vault-sync')") && appJs.includes('saKeyPurgeEpoch !== startPurgeEpoch'),
    'Item 2 (H1): app.js must listen on BroadcastChannel(os-vault-sync) and fence in-flight SA keygen with saKeyPurgeEpoch',
  );
  assert.ok(
    appJs.includes('startLockEpoch !== null ? { startLockEpoch } : {}'),
    'Item 3 (H5): app.js cloudSignIn must sample startLockEpoch before status read and pass to pqcCloudLogin/pqcBootstrapRoot',
  );
  const rotStart = appJs.indexOf('async function handleSessionRotated');
  const rotSlice = appJs.slice(rotStart, rotStart + 650);
  assert.ok(
    !rotSlice.includes('cloudStatus().catch(() => null)') && rotSlice.includes('cloudSignOutKernel().catch'),
    'Item 8 (M4): handleSessionRotated must detach kernel and throw when cloudStatus() fails',
  );
});

// ---------------------------------------------------------------------------
// Wave E B2: pqcRotateIdentity automatically fetches rotation volumes, prepares
// Worker-only signed volume_handoffs (zero DEKs/seeds on main page), and fails
// closed when vault is locked or /rotation-volumes errors.
// ---------------------------------------------------------------------------
test('Wave E B2: pqcRotateIdentity builds & submits signed volume_handoffs and fails closed when locked', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('rot_owner', 'RotOwner-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const oldId = kernel.host.getPublicVolumeIdentity();
    const oldSeeds = kernel.getBundleSnapshot();
    const userRec = server.users.get('rot_owner');
    const personalTenant = `u${userRec.uid}`;

    const lineageHex = 'f1'.repeat(16);
    const epoch1Dek = new Uint8Array(randomBytes(32));
    const oldWrap = await kernel.host.wrapVolumeDek({
      dekBytes: epoch1Dek,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: oldId.ml_kem_1024_pk_b64,
    });
    const epoch1Keyring = await sealLineageKeyringV2(
      [{ lineageHex, epoch: 1, dekBytes: epoch1Dek }],
      lineageHex,
      1,
      epoch1Dek,
      globalThis.crypto,
    );

    server.setRotationVolumes('rot_owner', [
      {
        tenant: personalTenant,
        volume_id: 'home',
        head_epoch: 3,
        populated: true,
        sole_owner: true,
        meta: {
          mode: 'encrypted',
          origin_lineage_id: lineageHex,
          key_epoch: 1,
          min_write_epoch: 1,
          rekey_required: false,
          ancestor_lineages: [],
        },
        wraps: [oldWrap],
        sealed_keyring_b64: encodeBase64Url(epoch1Keyring),
        members: [
          {
            uid: userRec.uid,
            user_id: reg.user_id,
            principal_kind: 'user',
            key_version: 1,
            ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64,
            kem_kid_hex: oldId.recipient_kid_hex,
            ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
            dsa_kid_hex: oldId.granter_kid_hex,
          },
        ],
        granters: [
          {
            uid: userRec.uid,
            user_id: reg.user_id,
            principal_kind: 'user',
            ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
            dsa_kid_hex: oldId.granter_kid_hex,
            active: true,
          },
        ],
      },
      {
        tenant: personalTenant,
        volume_id: 'scratch-empty',
        head_epoch: 0,
        populated: false,
        sole_owner: true,
        meta: {
          mode: 'encrypted',
          origin_lineage_id: 'e2'.repeat(16),
          key_epoch: 1,
          min_write_epoch: 1,
          rekey_required: false,
          ancestor_lineages: [],
        },
        wraps: [],
        sealed_keyring_b64: null,
        members: [],
        granters: [],
      },
    ]);

    // 1. Server 500 on GET /api/cloud-auth/rotation-volumes MUST fail closed without rotating!
    server.setRotationVolumesStatus(500);
    const reqsBefore500 = server.requests.length;
    await assert.rejects(() => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    }));
    assert.equal(
      server.requests.slice(reqsBefore500).some(r => r.path === '/api/cloud-auth/rotate-identity' || r.path === '/api/cloud-auth/challenge'),
      false,
      'Must fail closed before issuing challenge or posting rotate-identity when /rotation-volumes fails',
    );
    server.setRotationVolumesStatus(null);

    // 2. Locked vault with populated personal encrypted volume MUST fail closed unless opted out!
    await pqcLockVault({ kernelPort: kernel, wipeIdb: false, broadcast: false });
    const reqsBeforeLocked = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      err => err?.code === 'vault_locked' && /vault is locked/i.test(err.message),
    );
    assert.equal(
      server.requests.slice(reqsBeforeLocked).some(r => r.path === '/api/cloud-auth/rotate-identity' || r.path === '/api/cloud-auth/challenge'),
      false,
      'Locked vault must fail closed before wasting challenge or posting rotate-identity',
    );

    // 3. Re-unlock vault -> pqcRotateIdentity automatically fetches rotation volumes, prepares
    //    signed volume_handoffs inside Worker, submits them, and commits new rotated identity!
    await pqcUnlockVault('rot_owner', 'RotOwner-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const rotRes = await pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.vault.unlocked, true);
    assert.equal(rotRes.prior_key_retained, false);
    assert.deepEqual(rotRes.skipped_handoffs, []);

    // Wave E Round-3 Blocker: page MUST NEVER send inline `volumes` or `members` over RPC!
    const handoffRpcCalls = kernel.calls.filter(c => c.type === 'vault_prepare_volume_handoffs');
    assert.equal(handoffRpcCalls.length, 1);
    assert.equal('volumes' in handoffRpcCalls[0].args, false);
    assert.equal('members' in handoffRpcCalls[0].args, false);
    assert.equal('wraps' in handoffRpcCalls[0].args, false);
    assert.equal('sealed_keyring_b64' in handoffRpcCalls[0].args, false);
    assert.equal('replacement_kem_ek_b64' in handoffRpcCalls[0].args, false);

    // Reject options.rotationVolumes (page may never inject untrusted volume list).
    await assert.rejects(
      () => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        rotationVolumes: [],
      }),
      err => err?.errno === 'EINVAL',
    );

    const newId = kernel.host.getPublicVolumeIdentity();
    const newSeeds = kernel.getBundleSnapshot();
    assert.notEqual(newId.recipient_kid_hex, oldId.recipient_kid_hex);

    const submitted = server.getLastVolumeHandoffs();
    assert.equal(submitted.length, 1, 'populated volume gets handoff while empty volume is skipped');
    const h = submitted[0];
    assert.deepEqual(Object.keys(h).sort(), ['tenant', 'update', 'volume_id']);
    assert.equal(h.tenant, personalTenant);
    assert.equal(h.volume_id, 'home');
    assert.equal(h.update.origin_lineage_id, lineageHex);
    assert.equal(h.update.new_key_epoch, 2);
    assert.deepEqual(h.update.wraps.map(w => w.recipient_kid_hex), [newId.recipient_kid_hex]);
    assert.equal(h.update.wraps[0].granter_kid_hex, oldId.granter_kid_hex);
    assert.ok(Array.isArray(h.update.sealed_keyring) && h.update.sealed_keyring.length > 41);

    // Next-mount simulation: unwrap epoch-2 wrap using the NEW rotated ML-KEM-1024 identity
    // (verified against the OLD historical ML-DSA-87 public key) and recover BOTH epochs!
    const epoch2Dek = await kernel.host.unwrapVolumeDek({
      wrapJson: h.update.wraps[0].wrap_json,
      expectedGranterVkB64: oldId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 2,
    });
    assert.notDeepEqual(epoch2Dek, epoch1Dek);
    const recoveredKr = await openLineageKeyringV2(
      Uint8Array.from(h.update.sealed_keyring),
      lineageHex,
      2,
      epoch2Dek,
      globalThis.crypto,
    );
    assert.equal(recoveredKr.length, 2);
    assert.deepEqual(recoveredKr[0].dekBytes, epoch1Dek);
    assert.deepEqual(recoveredKr[1].dekBytes, epoch2Dek);

    // Zero raw DEKs or old/new identity seeds crossed RPC boundary or return value!
    assertNoSeedMaterial(rotRes, [oldSeeds, newSeeds, epoch1Dek, epoch2Dek], 'pqcRotateIdentity B2 return');
    assertNoSeedMaterial(kernel.calls, [oldSeeds, newSeeds, epoch1Dek, epoch2Dek], 'pqcRotateIdentity B2 RPC trace');
    assert.equal(kernel.host._debugActiveTransientBufferCountForTests(), 0);

    // 4. Explicit `allowUnmigratedPersonalVolumes: true` succeeds even when vault is locked.
    await pqcLockVault({ kernelPort: kernel, wipeIdb: false, broadcast: false });
    const optOutRes = await pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      allowUnmigratedPersonalVolumes: true,
    });
    assert.equal(optOutRes.new_key_version, 3);
    assert.deepEqual(server.getLastVolumeHandoffs(), []);

    epoch1Dek.fill(0);
    epoch2Dek.fill(0);
    for (const item of recoveredKr) item.dekBytes.fill(0);
  } finally {
    kernel.close();
  }
});


// ---------------------------------------------------------------------------
// Wave E Round-3: Canonical volume_handoffs SHA-384 golden vector, PoP digest
// binding against mutation/dropping, >256 volume batch pre-staging, abort on
// failed batch, and surfacing prior_key_retained / skipped_handoffs.
// ---------------------------------------------------------------------------
test('Wave E Round-3: canonical handoffs SHA-384 golden vector, PoP binding, and >256 batch pre-staging', async () => {
  const EMPTY_HANDOFFS_SHA384_HEX = '51a333404158bec0d9a9dd03b78443bdf43e9602db8225378203c46b09614195a2ecf18c35aa28b628448eb61610c050';
  assert.equal(EMPTY_HANDOFFS_SHA384_HEX.length, 96);
  const emptyPreimage = encodeRotateVolumeHandoffsPreimage([]);
  assert.equal(emptyPreimage.byteLength, 30, '26-byte prefix + 4-byte u32 BE count 0');
  assert.equal(await computeRotateVolumeHandoffsSha384Hex([]), EMPTY_HANDOFFS_SHA384_HEX);
  assert.equal((await computeRotateVolumeHandoffsSha384([])).byteLength, 48);

  const sampleHandoff = (idx = 0) => ({
    tenant: 'u1001',
    volume_id: `vol-${idx}`,
    update: {
      origin_lineage_id: '0123456789abcdef0123456789abcdef',
      new_key_epoch: 2 + (idx % 5),
      sealed_keyring: [0x43, 0x4f, 0x57, 0x4b, 2, idx & 0xff],
      wraps: [
        {
          recipient_kid_hex: 'a'.repeat(96),
          granter_kid_hex: 'b'.repeat(96),
          origin_lineage_id: '0123456789abcdef0123456789abcdef',
          key_epoch: 2 + (idx % 5),
          wrap_json: JSON.stringify({ version: 2, idx }),
        },
      ],
    },
  });

  const baseDigestB64 = encodeBase64Url(new Uint8Array(48).fill(0x42));
  const h0 = sampleHandoff(0);
  const h1 = sampleHandoff(1);
  const boundEmpty = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, []);
  const boundOne = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h0]);
  const boundTwo = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h0, h1]);
  const boundSwapped = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h1, h0]);
  assert.equal(decodeBase64Url(boundEmpty).byteLength, 48);
  assert.notEqual(boundEmpty, baseDigestB64, 'even empty handoffs uses rotate-payload-bound.v3');
  assert.notEqual(boundOne, boundEmpty, 'dropping handoff must alter bound digest');
  assert.notEqual(boundTwo, boundOne, 'dropping second handoff must alter bound digest');
  assert.notEqual(boundTwo, boundSwapped, 'reordering handoffs must alter bound digest');

  // Mutating every single covered field alters the bound payload digest!
  const mutations = [
    h => { h.tenant = 'u9999'; },
    h => { h.volume_id = 'vol-tampered'; },
    h => { h.update.origin_lineage_id = 'fedcba9876543210fedcba9876543210'; },
    h => { h.update.new_key_epoch += 1; },
    h => { h.update.sealed_keyring[5] ^= 0xff; },
    h => { h.update.wraps[0].recipient_kid_hex = 'c'.repeat(96); },
    h => { h.update.wraps[0].granter_kid_hex = 'd'.repeat(96); },
    h => { h.update.wraps[0].origin_lineage_id = 'fedcba9876543210fedcba9876543210'; },
    h => { h.update.wraps[0].key_epoch += 1; },
    h => { h.update.wraps[0].wrap_json = '{"version":2,"idx":999}'; },
  ];
  for (let i = 0; i < mutations.length; i++) {
    const mutated = structuredClone(h0);
    mutations[i](mutated);
    const d = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [mutated]);
    assert.notEqual(d, boundOne, `mutation #${i} must change bound payload_sha384`);
  }

  // Verify `pqcRotateIdentity` binds BOTH PoP signatures to the exact inline `volume_handoffs`,
  // pre-stages leading chunks of 256 via `POST /api/cloud-auth/rotation-handoffs`, aborts &
  // discards staged identity on failed batch, and surfaces `prior_key_retained` / `skipped_handoffs`.
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('batch_rot_user', 'BatchRot-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const userRec = server.users.get('batch_rot_user');
    assert.equal(MAX_ROTATION_HANDOFF_BATCH, 256);

    // Build 260 synthetic handoffs -> 1 pre-stage batch of 256 + 4 inline in rotate-identity.
    const total260 = Array.from({ length: 260 }, (_, i) => sampleHandoff(i));

    // (a) Failed pre-stage batch MUST abort BEFORE POST /rotate-identity AND discard staged identity!
    server.setRotationHandoffsHandler(() => ({
      ok: false,
      status: 503,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({ error: 'storage busy' }),
      json: async () => ({ error: 'storage busy' }),
    }));
    const reqsBeforeFail = server.requests.length;
    const callsBeforeFail = kernel.calls.length;
    await assert.rejects(() => pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: total260,
    }));
    assert.equal(
      server.requests.slice(reqsBeforeFail).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
      'must not POST rotate-identity when a pre-staging batch fails',
    );
    assert.equal(
      kernel.calls.slice(callsBeforeFail).some(c => c.type === 'vault_discard_staged'),
      true,
      'must discard staged replacement identity when a pre-staging batch fails',
    );
    assert.equal(userRec.key_version, 1);

    // (b) Batch with non-empty `skipped_handoffs` also aborts and discards staged identity.
    server.setRotationHandoffsHandler(() => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({ ok: true, skipped_handoffs: [{ tenant: 'u1001', volume_id: 'vol-3' }] }),
      json: async () => ({ ok: true, skipped_handoffs: [{ tenant: 'u1001', volume_id: 'vol-3' }] }),
    }));
    await assert.rejects(
      () => pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: total260,
      }),
      err => err?.code === 'handoff_batch_skipped' && err.skipped_handoffs.length === 1,
    );
    assert.equal(userRec.key_version, 1);

    // (c) Successful >256 batched rotation: 256 pre-staged + 4 inline + bound PoP signatures!
    server.setRotationHandoffsHandler(null);
    server.clearPreStagedHandoffBatches();
    const simulatedSkipped = [{ tenant: 'u1001', volume_id: 'vol-259', reason: 'stale_epoch' }];
    server.setRotateIdentityExtraResponse({
      prior_key_retained: true,
      skipped_handoffs: simulatedSkipped,
    });
    const rotRes = await pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: total260,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.pre_staged_handoff_batches, 1);
    assert.equal(rotRes.prior_key_retained, true);
    assert.deepEqual(rotRes.skipped_handoffs, simulatedSkipped);

    const stagedBatches = server.getPreStagedHandoffBatches();
    assert.equal(stagedBatches.length, 1);
    assert.equal(stagedBatches[0].length, 256);
    assert.equal(stagedBatches[0][0].volume_id, 'vol-0');
    assert.equal(stagedBatches[0][255].volume_id, 'vol-255');

    const inlineSubmitted = server.getLastVolumeHandoffs();
    assert.equal(inlineSubmitted.length, 4);
    assert.deepEqual(inlineSubmitted.map(h => h.volume_id), ['vol-256', 'vol-257', 'vol-258', 'vol-259']);

    // Deterministic FIPS 204 ML-DSA-87 re-signing proves BOTH `signature_b64` AND
    // `recovery_sig_b64` signed the v3 bound digest over BOTH the inline 4 handoffs AND
    // the 256 pre-staged `staged_handoff_digests` (NOT the unbound base or inline-only!).
    const sub = server.getLastRotateIdentitySubmission();
    const expectedStagedDigests = await Promise.all(
      total260.slice(0, 256).map(async h => ({
        ...(h.tenant ? { tenant: h.tenant } : {}),
        volume_id: h.volume_id,
        handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h),
      })),
    );
    assert.deepEqual(sub.body.staged_handoff_digests, expectedStagedDigests);
    const baseSha = mod.wasm_rotate_identity_payload_sha384_b64(
      sub.body.new_key_version,
      sub.body.ml_kem_1024_pk_b64,
      sub.body.ml_dsa_87_pk_b64,
      JSON.stringify(sub.body.pw_wrapped_keys),
      JSON.stringify(sub.body.recovery_wrapped_keys),
    );
    const expectedBoundSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted,
      expectedStagedDigests,
    );
    const inlineOnlyBoundSha = await computeBoundRotateIdentityPayloadSha384B64(baseSha, inlineSubmitted, []);
    assert.notEqual(expectedBoundSha, inlineOnlyBoundSha, 'omitting staged_handoff_digests must alter v3 bound digest');
    const expectedReauth = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'BatchRot-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBoundSha,
    ));
    const expectedRecovery = JSON.parse(mod.wasm_sign_rotate_identity_recovery_proof(
      reg.recovery_key_display,
      reg.user_id,
      userRec.recovery_salt_b64,
      server.origin,
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBoundSha,
    ));
    assert.equal(sub.body.signature_b64, expectedReauth.signature_b64, 'reauth signature must sign bound digest');
    assert.equal(sub.body.recovery_sig_b64, expectedRecovery.signature_b64, 'recovery proof must sign bound digest');

    const unboundReauth = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'BatchRot-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      baseSha,
    ));
    assert.notEqual(sub.body.signature_b64, unboundReauth.signature_b64, 'must NOT sign unbound base digest');

    const droppedOneSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted.slice(0, 3),
      expectedStagedDigests,
    );
    assert.notEqual(expectedBoundSha, droppedOneSha, 'dropping an inline handoff invalidates PoP digest');

    const droppedStagedSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted,
      expectedStagedDigests.slice(0, 255),
    );
    assert.notEqual(expectedBoundSha, droppedStagedSha, 'dropping a staged digest invalidates PoP digest');

    // (d) pqcSubmitRotationHandoffs chunks >256 handoffs cleanly for retry flows.
    server.clearPreStagedHandoffBatches();
    const retryRes = await pqcSubmitRotationHandoffs(total260, {
      origin: server.origin,
      fetchFn: server.fetchFn,
    });
    assert.equal(retryRes.ok, true);
    assert.equal(retryRes.batches.length, 2);
    assert.deepEqual(server.getPreStagedHandoffBatches().map(b => b.length), [256, 4]);
    assert.equal(retryRes.staged_handoff_digests.length, 260);
  } finally {
    kernel.close();
  }
});


// ---------------------------------------------------------------------------
// Wave E Round-4: Locked v3 staged_handoff_digests wire contract, golden vector,
// 768 KiB byte-aware chunking (<256 items), server digest verification, and
// unlocked vault currentPassword enforcement during pqcRotateIdentity.
// ---------------------------------------------------------------------------
test('Wave E Round-4: staged_digests_sha384 golden vector, tamper detection, and 768 KiB byte-aware chunking', async () => {
  const utf8Enc = new TextEncoder();
  assert.equal(MAX_ROTATION_HANDOFF_BATCH_BYTES, 768 * 1024);
  assert.equal(utf8Enc.encode(ROTATE_HANDOFF_ITEM_DIGEST_PREFIX).byteLength, 30);
  assert.equal(utf8Enc.encode(ROTATE_STAGED_DIGESTS_PREFIX).byteLength, 32);
  assert.equal(utf8Enc.encode(ROTATE_PAYLOAD_BOUND_PREFIX).byteLength, 31);

  const EMPTY_STAGED_DIGESTS_SHA384_HEX =
    '9a3cb57e61f03f4eab5b553688ee286ec08e6940307b8ebb4b6fe5d26609ee5f94fe94c110efdb2964f81bd514d3f7c0';
  assert.equal(EMPTY_STAGED_DIGESTS_SHA384_HEX.length, 96);
  assert.equal(encodeRotateStagedDigestsPreimage([]).byteLength, 36, '32-byte prefix + 4-byte u32 BE count 0');
  assert.equal(await computeRotateStagedDigestsSha384Hex([]), EMPTY_STAGED_DIGESTS_SHA384_HEX);
  assert.equal((await computeRotateStagedDigestsSha384([])).byteLength, 48);

  const makeBigHandoff = (idx, padChars = 64 * 1024) => ({
    tenant: 'u2002',
    volume_id: `big-vol-${idx}`,
    update: {
      origin_lineage_id: '0123456789abcdef0123456789abcdef',
      new_key_epoch: 2,
      sealed_keyring: [0x43, 0x4f, 0x57, 0x4b, 2, idx & 0xff],
      wraps: [
        {
          recipient_kid_hex: 'a'.repeat(96),
          granter_kid_hex: 'b'.repeat(96),
          origin_lineage_id: '0123456789abcdef0123456789abcdef',
          key_epoch: 2,
          wrap_json: JSON.stringify({ version: 2, idx, pad: 'x'.repeat(padChars) }),
        },
      ],
    },
  });

  // Single-item preimage prefix & per-field sensitivity + empty/omitted tenant equivalence.
  const small0 = makeBigHandoff(0, 16);
  const pre0 = encodeSingleRotateHandoffPreimage(small0);
  assert.equal(new TextDecoder().decode(pre0.subarray(0, 30)), 'os.pqc.rotate-handoff-item.v1\0');
  const d0 = await computeSingleRotateHandoffSha384Hex(small0);
  assert.match(d0, /^[0-9a-f]{96}$/);
  const noTenant = structuredClone(small0);
  delete noTenant.tenant;
  const emptyTenant = structuredClone(small0);
  emptyTenant.tenant = '';
  assert.equal(
    await computeSingleRotateHandoffSha384Hex(noTenant),
    await computeSingleRotateHandoffSha384Hex(emptyTenant),
  );
  const tamperedItem = structuredClone(small0);
  tamperedItem.update.sealed_keyring[5] ^= 0x01;
  assert.notEqual(await computeSingleRotateHandoffSha384Hex(tamperedItem), d0);

  // Tampering, dropping, adding, or reordering staged_handoff_digests changes bound digest.
  const baseDigestB64 = encodeBase64Url(new Uint8Array(48).fill(0x5a));
  const d1 = await computeSingleRotateHandoffSha384Hex(makeBigHandoff(1, 16));
  const stagedPair = [
    { tenant: 'u2002', volume_id: 'big-vol-0', handoff_sha384_hex: d0 },
    { tenant: 'u2002', volume_id: 'big-vol-1', handoff_sha384_hex: d1 },
  ];
  const boundPair = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], stagedPair);
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], []),
    'dropping all staged digests must alter bound digest',
  );
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [stagedPair[0]]),
    'dropping one staged digest must alter bound digest',
  );
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [stagedPair[1], stagedPair[0]]),
    'reordering staged digests must alter bound digest',
  );
  const flippedHex = (d0[0] === '0' ? '1' : '0') + d0.slice(1);
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [
      { ...stagedPair[0], handoff_sha384_hex: flippedHex },
      stagedPair[1],
    ]),
    'tampering handoff_sha384_hex must alter bound digest',
  );

  // Single oversized handoff (>768 KiB JSON) fails closed with E2BIG.
  assert.throws(
    () => chunkRotationHandoffs([makeBigHandoff(99, 768 * 1024)]),
    err => err?.errno === 'E2BIG',
  );

  // 18 handoffs x ~64 KiB = ~1.15 MiB total (< 256 items, > 768 KiB) -> MUST pre-stage!
  const eighteenBig = Array.from({ length: 18 }, (_, i) => makeBigHandoff(i, 64 * 1024));
  assert.ok(eighteenBig.length < MAX_ROTATION_HANDOFF_BATCH);
  assert.ok(utf8Enc.encode(JSON.stringify({ handoffs: eighteenBig })).byteLength > MAX_ROTATION_HANDOFF_BATCH_BYTES);

  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('byte_chunk_user', 'ByteChunk-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const userRec = server.users.get('byte_chunk_user');

    // (a) Server returning a tampered staged digest aborts before rotate-identity and discards stage!
    server.setRotationHandoffsHandler(chunk => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: chunk.map(h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: 'f'.repeat(96),
        })),
        skipped_handoffs: [],
      }),
      json: async () => ({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: chunk.map(h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: 'f'.repeat(96),
        })),
        skipped_handoffs: [],
      }),
    }));
    const reqsBeforeBadDigest = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('byte_chunk_user', 'ByteChunk-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: eighteenBig,
      }),
      err => err?.code === 'staged_handoff_digest_mismatch',
    );
    assert.equal(
      server.requests.slice(reqsBeforeBadDigest).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
    );

    // (b) Server returning matching staged digests succeeds; every batch & inline payload <= 768 KiB!
    const preStagedRecorded = [];
    server.setRotationHandoffsHandler(chunk => {
      const bodyBytes = utf8Enc.encode(JSON.stringify({ handoffs: chunk })).byteLength;
      assert.ok(bodyBytes <= MAX_ROTATION_HANDOFF_BATCH_BYTES, `batch bytes ${bodyBytes} exceeded 768 KiB`);
      assert.ok(chunk.length <= MAX_ROTATION_HANDOFF_BATCH);
      preStagedRecorded.push(structuredClone(chunk));
      const payloadPromise = Promise.all(
        chunk.map(async h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h),
        })),
      ).then(digests => ({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: digests.slice().reverse(), // out-of-order echo still matched 1-to-1
        skipped_handoffs: [],
      }));
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify(await payloadPromise),
        json: async () => payloadPromise,
      };
    });

    const rotRes = await pqcRotateIdentity('byte_chunk_user', 'ByteChunk-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: eighteenBig,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.ok(preStagedRecorded.length >= 1, '<256 items exceeding 768 KiB MUST trigger pre-staging');
    assert.equal(rotRes.pre_staged_handoff_batches, preStagedRecorded.length);

    const sub = server.getLastRotateIdentitySubmission();
    const inlineList = sub.body.volume_handoffs ?? [];
    assert.ok(
      utf8Enc.encode(JSON.stringify(inlineList)).byteLength <= MAX_ROTATION_HANDOFF_BATCH_BYTES,
      'inline volume_handoffs must stay <= 768 KiB',
    );
    const flatPreStaged = preStagedRecorded.flat();
    assert.equal(flatPreStaged.length + inlineList.length, eighteenBig.length);
    assert.equal(sub.body.staged_handoff_digests.length, flatPreStaged.length);

    const baseSha = mod.wasm_rotate_identity_payload_sha384_b64(
      sub.body.new_key_version,
      sub.body.ml_kem_1024_pk_b64,
      sub.body.ml_dsa_87_pk_b64,
      JSON.stringify(sub.body.pw_wrapped_keys),
      JSON.stringify(sub.body.recovery_wrapped_keys),
    );
    const expectedBound = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineList,
      sub.body.staged_handoff_digests,
    );
    const reauthCheck = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'ByteChunk-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBound,
    ));
    const recoveryCheck = JSON.parse(mod.wasm_sign_rotate_identity_recovery_proof(
      reg.recovery_key_display,
      reg.user_id,
      userRec.recovery_salt_b64,
      server.origin,
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBound,
    ));
    assert.equal(sub.body.signature_b64, reauthCheck.signature_b64);
    assert.equal(sub.body.recovery_sig_b64, recoveryCheck.signature_b64);

    // (c) Wrong password against an unlocked vault is rejected by vault_prepare_rotation with EACCES!
    const reqsBeforeWrongPw = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('byte_chunk_user', 'Wrong-Pass-99!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: [],
      }),
      err => err?.errno === 'EACCES',
    );
    assert.equal(
      server.requests.slice(reqsBeforeWrongPw).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
    );
  } finally {
    kernel.close();
  }
});

test('Wave E Round-4b (#1 & #2): pqcSubmitRotationHandoffs accepts recovery apply mode with staged:[] and pqcRotateIdentity rejects split currentPassword', async () => {
  const sampleHandoffs = [0, 1, 2, 3, 4].map(i => ({
    tenant: 'u99',
    volume_id: `vol-rec-${i}`,
    update: {
      origin_lineage_id: `${String(i + 1).padStart(2, '0')}02030405060708090a0b0c0d0e0f10`,
      new_key_epoch: 2,
      wraps: [],
      sealed_keyring: [],
    },
  }));

  // (1a) Multi-batch recovery `mode: 'apply'` returns `staged: []` — MUST process every batch
  // without throwing `staged_handoff_digest_mismatch` and keep `staged_handoff_digests` empty.
  const applyBatches = [];
  const applyRes = await pqcSubmitRotationHandoffs(sampleHandoffs, {
    origin: 'https://recovery.example',
    maxItems: 2,
    fetchFn: async (_url, init) => {
      const reqBody = JSON.parse(init.body);
      applyBatches.push(reqBody.handoffs.map(h => h.volume_id));
      const payload = {
        ok: true,
        mode: 'apply',
        applied: reqBody.handoffs.length,
        already_done: 0,
        staged: [],
        staged_count: 0,
        skipped_handoffs: [],
        prior_key_retained: applyBatches.length < 3,
      };
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify(payload),
        json: async () => payload,
      };
    },
  });
  assert.equal(applyRes.ok, true);
  assert.deepEqual(applyBatches, [
    ['vol-rec-0', 'vol-rec-1'],
    ['vol-rec-2', 'vol-rec-3'],
    ['vol-rec-4'],
  ]);
  assert.deepEqual(applyRes.staged_handoff_digests, []);
  assert.equal(applyRes.batches.length, 3);

  // (1b) Pre-rotation `mode: 'stage'` returning `staged: []` MUST still reject!
  await assert.rejects(
    () => pqcSubmitRotationHandoffs(sampleHandoffs.slice(0, 2), {
      origin: 'https://recovery.example',
      fetchFn: async () => {
        const payload = { ok: true, mode: 'stage', staged: [], staged_count: 0, skipped_handoffs: [] };
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () => JSON.stringify(payload),
          json: async () => payload,
        };
      },
    }),
    err => err?.code === 'staged_handoff_digest_mismatch',
  );

  // (1c) Caller explicitly requiring `expectedMode: 'stage'` rejects an unexpected `mode: 'apply'`.
  await assert.rejects(
    () => pqcSubmitRotationHandoffs(sampleHandoffs.slice(0, 1), {
      origin: 'https://recovery.example',
      expectedMode: 'stage',
      fetchFn: async () => {
        const payload = { ok: true, mode: 'apply', applied: 1, staged: [], staged_count: 0, skipped_handoffs: [] };
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () => JSON.stringify(payload),
          json: async () => payload,
        };
      },
    }),
    err => err?.code === 'staged_handoff_digest_mismatch',
  );

  // (2) `pqcRotateIdentity` rejects `options.currentPassword !== password` before any network call.
  let fetchCalled = 0;
  for (const badCurrent of ['Different-Pass-2!', '', null]) {
    await assert.rejects(
      () => pqcRotateIdentity('alice', 'Actual-Pass-1!', 'RK-TEST-1234', {
        origin: 'https://recovery.example',
        currentPassword: badCurrent,
        fetchFn: async () => {
          fetchCalled += 1;
          throw new Error('fetch should not be called');
        },
      }),
      err => err?.code === 'password_mismatch' && err?.errno === 'EINVAL',
    );
  }
  assert.equal(fetchCalled, 0);
});

// ---------------------------------------------------------------------------
// Phase 1 (#132): Reserved usernames, recovery key grouping & spot-check,
// 100% client-side dry-run verification, Print Emergency Kit, & 403 gate.
// ---------------------------------------------------------------------------
test('Phase 1 (#132): isReservedCloudUsername rejects exact, case-insensitive, and root-* names', () => {
  for (const reserved of RESERVED_CLOUD_USERNAMES) {
    assert.equal(isReservedCloudUsername(reserved), true, `expected ${reserved} reserved`);
    assert.equal(isReservedCloudUsername(reserved.toUpperCase()), true, `expected ${reserved.toUpperCase()} reserved`);
    assert.equal(isReservedCloudUsername(`  ${reserved[0].toUpperCase()}${reserved.slice(1)}  `), true);
  }
  for (const prefixed of ['root-0', 'root-admin', 'ROOT-backup', ' root-service ']) {
    assert.equal(isReservedCloudUsername(prefixed), true, `expected ${prefixed} reserved`);
  }
  for (const allowed of ['alice', 'bob_42', 'charlie-1', 'rooter', 'my-root', 'adminuser', 'guest1', '', '   ', null, undefined, 123]) {
    assert.equal(isReservedCloudUsername(allowed), false, `expected ${String(allowed)} allowed/false`);
  }
});

test('Phase 1 (#132): splitRecoveryKeyGroups, pickSpotCheckIndices, and verifyRecoveryKeySpotCheck', async () => {
  const mod = await loadPqcAuth();
  const enrolled = JSON.parse(mod.wasm_generate_enrollment('u-0123456789abcdef0123456789abcdef', 'SpotCheck-Pass-1!'));
  const display = enrolled.recovery_key_display;
  const b64 = enrolled.recovery_key_b64;

  const groups = splitRecoveryKeyGroups(display);
  assert.equal(groups.length, 8);
  for (const g of groups) assert.match(g, /^[0-9A-F]{8}$/);
  assert.equal(formatRecoveryKeyDisplay(display), display);

  // Lossless parse from lowercase/whitespace hex, ungrouped 64-hex, and 43-char base64url.
  assert.deepEqual(splitRecoveryKeyGroups(display.toLowerCase().replaceAll('-', '   ')), groups);
  assert.deepEqual(splitRecoveryKeyGroups(display.replaceAll('-', '').toLowerCase()), groups);
  assert.deepEqual(splitRecoveryKeyGroups(b64), groups);
  assert.equal(formatRecoveryKeyDisplay(b64), display);
  assert.deepEqual(splitRecoveryKeyGroups('aaaa-bbbb-cccc-dddd'), ['AAAA', 'BBBB', 'CCCC', 'DDDD']);
  assert.deepEqual(splitRecoveryKeyGroups('   '), []);
  assert.deepEqual(splitRecoveryKeyGroups(null), []);

  // pickSpotCheckIndices returns distinct sorted indices within bounds.
  for (let i = 0; i < 40; i++) {
    const picked = pickSpotCheckIndices(groups.length, 2);
    assert.equal(picked.length, 2);
    assert.notEqual(picked[0], picked[1]);
    assert.ok(picked[0] >= 0 && picked[0] < picked[1] && picked[1] < groups.length);
  }
  assert.throws(() => pickSpotCheckIndices(1, 2), RangeError);
  assert.throws(() => pickSpotCheckIndices(0, 1), RangeError);
  assert.throws(() => pickSpotCheckIndices(8, 0), RangeError);

  // Deterministic CSPRNG override: i=0 picks j=0+5 (5), i=1 picks j=1+1 (2) -> sorted [2, 5].
  let call = 0;
  const detCrypto = {
    getRandomValues(arr) {
      arr[0] = call++ === 0 ? 5 : 1;
      return arr;
    },
  };
  assert.deepEqual(pickSpotCheckIndices(8, 2, detCrypto), [2, 5]);

  // verifyRecoveryKeySpotCheck: exact, whitespace/case-normalized, and failure cases.
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: groups[1] },
      { index: 6, value: groups[6] },
    ]),
    true,
  );
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: `  ${groups[1].slice(0, 4).toLowerCase()}-${groups[1].slice(4).toLowerCase()}  ` },
      { index: 6, value: ` ${groups[6].toLowerCase()} ` },
    ]),
    true,
  );
  // Flip one hex character in group 6 -> rejected.
  const badChar = groups[6][0] === '0' ? '1' : '0';
  const wrongGroup = badChar + groups[6].slice(1);
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: groups[1] },
      { index: 6, value: wrongGroup },
    ]),
    false,
  );
  // Duplicate indices, out-of-range indices, empty values, empty check list -> rejected.
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 2, value: groups[2] },
      { index: 2, value: groups[2] },
    ]),
    false,
  );
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: -1, value: groups[0] }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: 8, value: groups[0] }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: 0, value: '   ' }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, []), false);
});

test('Phase 1 (#132): pqcVerifyRecoveryKeyDryRun validates locally with ZERO POSTs carrying the recovery key', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const idbFactory = createMockIdbFactory();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory,
  });
  try {
    const reg = await pqcCloudRegister('dryrun_alice', 'DryRun-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const rkDisplay = reg.recovery_key_display;
    const rkB64 = reg.recovery_key_b64;
    const rkCompact = rkDisplay.replaceAll('-', '').toLowerCase();

    // Initially unverified in localStorage for `(user_id, key_version)`.
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);

    // Record EVERY fetch performed during dry-run verification (URL, method, headers, body).
    const wireLog = [];
    const spyFetch = async (url, init = {}) => {
      wireLog.push({
        url: String(url),
        method: String(init.method || 'GET').toUpperCase(),
        body: init.body != null ? String(init.body) : '',
        headers: init.headers ? JSON.stringify([...new Headers(init.headers).entries()]) : '',
      });
      return server.fetchFn(url, init);
    };

    // 1. Valid canonical recovery key succeeds and marks `(user_id, 1)` verified locally.
    const okRes = await pqcVerifyRecoveryKeyDryRun(rkDisplay, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
      now: '2026-12-07T10:00:00.000Z',
    });
    assert.equal(okRes.valid, true);
    assert.equal(okRes.reason, 'matched');
    assert.equal(okRes.user_id, reg.user_id);
    assert.equal(okRes.key_version, 1);
    assert.equal(okRes.verified_at, '2026-12-07T10:00:00.000Z');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), '2026-12-07T10:00:00.000Z');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 2, storage), null, 'verification badge must be scoped per key_version');

    // 2. Lowercase / whitespace and 43-char base64url forms also validate cleanly.
    const okLower = await pqcVerifyRecoveryKeyDryRun(
      `  ${rkDisplay.toLowerCase().replaceAll('-', ' ')}  `,
      { origin: server.origin, fetchFn: spyFetch, storage, recordVerified: false },
    );
    assert.equal(okLower.valid, true);

    const okB64 = await pqcVerifyRecoveryKeyDryRun(rkB64, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
      recordVerified: false,
    });
    assert.equal(okB64.valid, true);

    // 3. Wrong recovery key fails cleanly and does NOT record verification!
    clearRecoveryKeyVerified(reg.user_id, 1, storage);
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);
    const flipped = (rkDisplay[0] === '0' ? 'F' : '0') + rkDisplay.slice(1);
    const badRes = await pqcVerifyRecoveryKeyDryRun(flipped, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
    });
    assert.equal(badRes.valid, false);
    assert.equal(badRes.reason, 'mismatch');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);

    // 4. Malformed recovery key returns `invalid_format` without throwing.
    const malformedRes = await pqcVerifyRecoveryKeyDryRun('not-a-valid-recovery-key', {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
    });
    assert.equal(malformedRes.valid, false);
    assert.equal(malformedRes.reason, 'invalid_format');

    // 5. Security invariant: ZERO POST requests and ZERO recovery-key material anywhere on the wire!
    assert.ok(wireLog.length > 0);
    for (const req of wireLog) {
      assert.equal(req.method, 'GET', `dry-run MUST only issue GET requests, saw ${req.method} ${req.url}`);
      assert.ok(req.url.endsWith('/api/cloud-auth/status'), `unexpected endpoint ${req.url}`);
      const serialized = `${req.url}\n${req.headers}\n${req.body}`.toLowerCase();
      assert.equal(serialized.includes(rkDisplay.toLowerCase()), false, 'recovery_key_display leaked on wire');
      assert.equal(serialized.includes(rkCompact), false, 'compact hex recovery key leaked on wire');
      assert.equal(serialized.includes(rkB64.toLowerCase()), false, 'recovery_key_b64 leaked on wire');
      assert.equal(serialized.includes(flipped.toLowerCase()), false, 'entered wrong recovery key leaked on wire');
    }

    // 6. Fail closed with `code: 'missing_recovery_pk'` when server status omits `recovery_pk_b64`.
    await assert.rejects(
      () => pqcVerifyRecoveryKeyDryRun(rkDisplay, {
        origin: server.origin,
        fetchFn: async (url, init) => {
          const resp = await server.fetchFn(url, init);
          const data = await resp.json();
          delete data.recovery_pk_b64;
          return makeResponse(200, data);
        },
        storage,
      }),
      err => err?.code === 'missing_recovery_pk',
    );
  } finally {
    kernel.close();
  }
});

test('Phase 1 (#132): pqcCloudRegister handles HTTP 403 for REGISTRATION_MODE=closed and invite cleanly', async () => {
  const mod = await loadPqcAuth();
  for (const [mode, expectedCode] of [
    ['closed', 'registration_closed'],
    ['invite', 'registration_invite_required'],
  ]) {
    const server = createMockCloudAuthServer(mod, { registrationMode: mode });
    const storage = createMockStorage();
    const idbFactory = createMockIdbFactory();
    const kernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory,
    });
    try {
      await assert.rejects(
        () => pqcCloudRegister(`blocked_${mode}`, 'Blocked-Pass-123!', {
          origin: server.origin,
          fetchFn: server.fetchFn,
          kernelPort: kernel,
          storage,
          idleLockMs: 0,
        }),
        err => (
          err?.status === 403
          && err?.code === expectedCode
          && err?.registration_mode === mode
        ),
      );
      assert.equal(kernel.host.publicStatus().unlocked, false, `403 (${mode}) must leave vault locked`);
      assert.equal(kernel.getBundleSnapshot(), null, `403 (${mode}) must leave zero resident seed bundle`);
      assert.ok(
        kernel.calls.some(c => c.type === 'vault_discard_staged'),
        `403 (${mode}) must discard staged Worker enrollment`,
      );
    } finally {
      kernel.close();
    }
  }
});

test('Phase 1 (#132): showOneTimeSecretDialog requireSpotCheck enforces Copy/Download, 2-group verification, Escape/backdrop blocking, and Print Emergency Kit cleanup', async () => {
  const key = '01234567-89ABCDEF-FEDCBA98-76543210-11223344-55667788-99AABBCC-DDEEFF00';
  const groups = splitRecoveryKeyGroups(key);
  const kitHtml = buildEmergencyKitHtml({
    title: 'Recovery Kit <script>alert(1)</script>',
    username: 'alice&co',
    userId: 'u-0123456789abcdef0123456789abcdef',
    keyVersion: 1,
    timestamp: '2026-12-07T10:00:00.000Z',
    secretText: key,
  });
  assert.ok(kitHtml.includes("default-src 'none'"), 'Emergency Kit must embed strict zero-network CSP');
  assert.ok(kitHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'Emergency Kit must HTML-escape title');
  assert.ok(kitHtml.includes('alice&amp;co'), 'Emergency Kit must HTML-escape username');
  assert.ok(kitHtml.includes(key), 'Emergency Kit must display canonical grouped recovery key');
  assert.equal(/https?:\/\//i.test(kitHtml), false, 'Emergency Kit must contain zero external URLs');

  const origDocument = globalThis.document;
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setMockNavigator = value => {
    Object.defineProperty(globalThis, 'navigator', {
      value,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  };
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;
  const origOpen = globalThis.open;
  const created = [];
  const revoked = [];
  let blobSeq = 0;
  let printWinClosed = false;
  let printCalled = false;

  const makeEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      attrs: {},
      textContent: '',
      value: '',
      open: false,
      isConnected: false,
      checked: false,
      disabled: false,
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); k.isConnected = true; return k; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      dispatchEvent(ev) {
        for (const fn of this.listeners[ev.type] || []) fn(ev);
        return !ev.defaultPrevented;
      },
      querySelectorAll(sel) {
        const res = [];
        const walk = n => {
          if (sel === '[data-pqc-secret-modal]' && n.dataset?.pqcSecretModal) res.push(n);
          if (sel === '[data-pqc-secret-value]' && n.dataset?.pqcSecretValue) res.push(n);
          if (sel === '[data-pqc-secret-groups]' && n.dataset?.pqcSecretGroups) res.push(n);
          if (sel === '[data-pqc-spotcheck-input]' && n.dataset?.pqcSpotcheckInput != null) res.push(n);
          for (const c of n.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      focus() {},
      click() {},
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() {
        this.open = false;
        this.dispatchEvent({ type: 'close', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
      },
      remove() {
        this.isConnected = false;
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    created.push(el);
    return el;
  };
  const body = makeEl('body');
  globalThis.document = {
    body,
    createElement: makeEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  URL.createObjectURL = () => `blob:spotcheck-${++blobSeq}`;
  URL.revokeObjectURL = u => revoked.push(u);
  const printListeners = {};
  globalThis.open = () => ({
    opener: globalThis,
    addEventListener(ev, fn) { printListeners[ev] = fn; },
    focus() {},
    print() { printCalled = true; },
    close() { printWinClosed = true; },
  });

  try {
    let settled = false;
    const modalPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Save & Verify Recovery Key',
      subtitle: 'Store offline',
      secretText: key.toLowerCase(),
      filename: 'rk.txt',
      username: 'alice',
      userId: 'u-0123456789abcdef0123456789abcdef',
      keyVersion: 1,
      requireAck: true,
      requireSpotCheck: true,
      spotCheckIndices: [2, 6],
    });
    modalPromise.then(() => { settled = true; }, () => { settled = true; });

    const dialog = body.children[0];
    const pre = created.find(e => e.dataset.pqcSecretValue === '1');
    assert.equal(pre.textContent, key, 'canonical recovery key should be formatted uppercase hyphenated');

    const inp0 = created.find(e => e.dataset.pqcSpotcheckInput === '0');
    const inp1 = created.find(e => e.dataset.pqcSpotcheckInput === '1');
    const errEl = created.find(e => e.dataset.pqcSpotcheckError === '1');
    const ack = created.find(e => e.dataset.pqcSecretAck === '1');
    const copyBtn = created.find(e => e.dataset.pqcSecretCopy === '1');
    const dlBtn = created.find(e => e.dataset.pqcSecretDownload === '1');
    const manualBox = created.find(e => e.dataset.pqcManualCopyBox === '1');
    const manualConfirmBtn = created.find(e => e.dataset.pqcManualCopyConfirm === '1');
    const printBtn = created.find(e => e.dataset.pqcSecretPrint === '1');
    const closeBtn = created.find(e => e.dataset.pqcSecretClose === '1');
    assert.equal(inp0.dataset.pqcSpotcheckIdx, '2');
    assert.equal(inp1.dataset.pqcSpotcheckIdx, '6');
    assert.equal(closeBtn.disabled, true);
    assert.equal(manualBox.hidden, true);

    // Escape & backdrop click & forced close() MUST NOT close or resolve.
    const cancelEv = { type: 'cancel', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    dialog.dispatchEvent(cancelEv);
    assert.equal(cancelEv.defaultPrevented, true);
    const backdropEv = { type: 'click', target: dialog, defaultPrevented: false, stopped: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; } };
    dialog.dispatchEvent(backdropEv);
    assert.equal(backdropEv.defaultPrevented, true);
    dialog.close();
    assert.equal(dialog.open, true);

    // Print Emergency Kit opens blob URL, triggers print on load, and cleans up on afterprint.
    printBtn.onclick();
    assert.equal(blobSeq, 1);
    printListeners.load?.();
    assert.equal(printCalled, true);
    printListeners.afterprint?.();
    assert.equal(printWinClosed, true);
    assert.ok(revoked.includes('blob:spotcheck-1'));

    // Checking ack + entering correct groups WITHOUT clicking Copy or Download keeps button disabled!
    ack.checked = true;
    ack.dispatchEvent({ type: 'change' });
    inp0.value = groups[2];
    inp0.dispatchEvent({ type: 'input' });
    inp1.value = '00000000';
    inp1.dispatchEvent({ type: 'input' });
    assert.equal(closeBtn.disabled, true, 'must require Copy or Download click first');
    assert.ok(errEl.textContent.length > 0, 'mismatch should populate inline error');

    // P0 UX fix: clicking Copy when navigator.clipboard is unavailable MUST NOT claim "Copied" or unlock Continue!
    setMockNavigator({});
    copyBtn.onclick();
    assert.equal(closeBtn.disabled, true, 'unavailable clipboard must NOT mark recovery key saved');
    assert.notEqual(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, false, 'manual copy fallback must be shown when clipboard is unavailable');

    // P0 UX fix: clicking Copy when navigator.clipboard.writeText rejects MUST NOT claim "Copied" or unlock Continue!
    setMockNavigator({ clipboard: { writeText: () => Promise.reject(new Error('clipboard denied')) } });
    copyBtn.onclick();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(closeBtn.disabled, true, 'rejected clipboard write must NOT mark recovery key saved');
    assert.notEqual(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, false, 'manual copy fallback must stay visible on clipboard rejection');

    // Clicking Download when createObjectURL throws MUST NOT unlock Continue either.
    const savedCreateUrl = URL.createObjectURL;
    URL.createObjectURL = () => { throw new Error('blob failed'); };
    dlBtn.onclick();
    URL.createObjectURL = savedCreateUrl;
    assert.equal(closeBtn.disabled, true, 'failed download must NOT mark recovery key saved');
    assert.equal(dlBtn.textContent, 'Download failed');

    // Clicking Copy when navigator.clipboard.writeText resolves -> marks saved & enables button,
    // but wrong spot-check group still refuses to resolve and keeps inline error!
    let copiedText = '';
    setMockNavigator({
      clipboard: {
        writeText: async text => { copiedText = text; },
      },
    });
    copyBtn.onclick();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(copiedText, key);
    assert.equal(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, true);
    assert.equal(closeBtn.disabled, false);
    closeBtn.onclick();
    await Promise.resolve();
    assert.equal(settled, false);
    assert.ok(errEl.textContent.includes('mismatch'));

    // Enter normalized lowercase + whitespace for both selected groups -> resolves & wipes DOM!
    inp0.value = ` ${groups[2].toLowerCase()} `;
    inp0.dispatchEvent({ type: 'input' });
    inp1.value = `${groups[6].slice(0, 4).toLowerCase()}-${groups[6].slice(4).toLowerCase()}`;
    inp1.dispatchEvent({ type: 'input' });
    assert.equal(errEl.textContent, '');
    closeBtn.onclick();
    const res = await modalPromise;
    assert.deepEqual(res, { verified: true, indices: [2, 6] });
    assert.equal(pre.textContent, '', 'secret DOM text must be wiped on close');
    assert.equal(inp0.value, '', 'spot-check input 0 must be wiped on close');
    assert.equal(inp1.value, '', 'spot-check input 1 must be wiped on close');
    assert.equal(body.children.length, 0);

    // Manual copy confirmation & successful Download also unlock Continue cleanly when clipboard is absent.
    setMockNavigator({});
    const manualPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Manual Copy Test',
      subtitle: 'Store offline',
      secretText: key,
      filename: 'rk-manual.txt',
      requireAck: true,
      requireSpotCheck: true,
      spotCheckIndices: [2, 6],
    });
    const mCopyBtn = [...created].reverse().find(e => e.dataset.pqcSecretCopy === '1');
    const mManualBox = [...created].reverse().find(e => e.dataset.pqcManualCopyBox === '1');
    const mManualConfirm = [...created].reverse().find(e => e.dataset.pqcManualCopyConfirm === '1');
    const mAck = [...created].reverse().find(e => e.dataset.pqcSecretAck === '1');
    const mInp0 = [...created].reverse().find(e => e.dataset.pqcSpotcheckInput === '0');
    const mInp1 = [...created].reverse().find(e => e.dataset.pqcSpotcheckInput === '1');
    const mClose = [...created].reverse().find(e => e.dataset.pqcSecretClose === '1');
    mAck.checked = true;
    mAck.dispatchEvent({ type: 'change' });
    mInp0.value = groups[2];
    mInp0.dispatchEvent({ type: 'input' });
    mInp1.value = groups[6];
    mInp1.dispatchEvent({ type: 'input' });
    mCopyBtn.onclick();
    assert.equal(mManualBox.hidden, false);
    assert.equal(mClose.disabled, true);
    mManualConfirm.onclick();
    assert.equal(mManualBox.hidden, true);
    assert.equal(mCopyBtn.textContent, 'Copied manually');
    assert.equal(mClose.disabled, false);
    mClose.onclick();
    const manualRes = await manualPromise;
    assert.deepEqual(manualRes, { verified: true, indices: [2, 6] });

    // Forced dismissal of a spot-check modal MUST reject with SECRET_ACK_ABORTED.
    const abortedPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Aborted',
      subtitle: 'Store offline',
      secretText: key,
      filename: 'rk.txt',
      requireSpotCheck: true,
    });
    dismissOneTimeSecretDialogs();
    await assert.rejects(() => abortedPromise, err => err?.code === 'SECRET_ACK_ABORTED');
  } finally {
    globalThis.document = origDocument;
    if (origNavigatorDesc) Object.defineProperty(globalThis, 'navigator', origNavigatorDesc);
    else delete globalThis.navigator;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
    globalThis.open = origOpen;
  }
});

test('Phase 2 (#133): thin publisher-key and DEK RPC wrappers in pqc-auth-client.js', async () => {
  const calls = [];
  const mockPort = {
    async request(type, args) {
      calls.push({ type, args });
      return { workerAck: true, type, args };
    },
  };

  // Wrapped publisher key requires kernelPort (never runs with user seeds on main thread).
  await assert.rejects(
    () => pqcGeneratePublisherKey({ publisherKeyId: 'pk:1', ownerId: 'org:acme', custodyMode: 'wrapped' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcRewrapPublisherKey({ orgSlug: 'acme', publisherKeyId: 'pk:1' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcApproveDekRequest({ volumeId: 'v1', requestId: 'dr-1' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcRotateVolumeDek({ volumeId: 'v1' }),
    /kernelPort is required/,
  );

  // Offline CI mode allows direct wasmModule fallback when no kernelPort is attached.
  const offlineFallback = await pqcGeneratePublisherKey(
    { custodyMode: 'offline_ci' },
    {
      wasmModule: {
        wasm_generate_publisher_key_offline: () => JSON.stringify({
          ml_dsa_87_pk_b64: 'pk',
          dsa_kid_hex: 'a'.repeat(96),
          slh_dsa_sha2_256s_pk_b64: 'slh',
          slh_kid_hex: 'b'.repeat(96),
          wraps: [],
          offline_bundle_b64: 'seed',
        }),
      },
    },
  );
  assert.equal(offlineFallback.offline_bundle_b64, 'seed');

  // With kernelPort attached, all 4 Phase 2 RPCs forward ONLY strict non-authoritative IDs
  // (never page-supplied wraps, recipients, ownerId, keyVersion, or requester KEM public keys).
  await pqcGeneratePublisherKey(
    { orgSlug: 'acme', slug: 'release', publisherKeyId: 'pk:acme:release', ownerId: 'org:acme', keyVersion: 1, custodyMode: 'wrapped', recipients: [{ kem_pk_b64: 'ek' }] },
    { kernelPort: mockPort },
  );
  await pqcRewrapPublisherKey(
    { orgSlug: 'acme', publisherKeyId: 'pk:1', forceFreshKeys: true },
    { kernelPort: mockPort },
  );
  await pqcApproveDekRequest(
    { tenant: 'org-acme', volumeId: 'v1', requestId: 'dr-1', expectedRequesterKemKidHex: 'c'.repeat(96) },
    { kernelPort: mockPort },
  );
  await pqcRotateVolumeDek(
    { tenant: 'org-acme', volumeId: 'v1' },
    { kernelPort: mockPort },
  );
  assert.deepEqual(
    calls.map(c => c.type),
    [
      'vault_generate_publisher_key',
      'vault_rewrap_publisher_key',
      'vault_approve_dek_request',
      'vault_rotate_volume_dek',
    ],
  );
  assert.deepEqual(calls[0].args, { orgSlug: 'acme', slug: 'release', publisherKeyId: 'pk:acme:release', custodyMode: 'wrapped' });
  assert.deepEqual(calls[1].args, { orgSlug: 'acme', publisherKeyId: 'pk:1', forceFreshKeys: true });
  assert.deepEqual(calls[2].args, { tenant: 'org-acme', volumeId: 'v1', requestId: 'dr-1', expectedRequesterKemKidHex: 'c'.repeat(96) });
  assert.deepEqual(calls[3].args, { tenant: 'org-acme', volumeId: 'v1' });

  // H14: pqcSubmitRotationHandoffs submits publisher_key_rewraps even when volume handoffs is [].
  const postedRecovery = [];
  const pubRecoveryRes = await pqcSubmitRotationHandoffs([], {
    origin: 'https://os.test',
    priorKeyVersion: 1,
    publisherKeyRewraps: [
      { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 1, new_key_version: 2, wraps: [{ version: 1 }] },
    ],
    fetchFn: async (url, init) => {
      postedRecovery.push({ url: String(url), body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true, mode: 'apply', publisher_keys_rewrapped: 1, prior_key_retained: false, skipped_handoffs: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  assert.equal(pubRecoveryRes.ok, true);
  assert.equal(pubRecoveryRes.publisher_keys_rewrapped, 1);
  assert.equal(postedRecovery.length, 1);
  assert.deepEqual(postedRecovery[0].body.handoffs, []);
  assert.equal(postedRecovery[0].body.prior_key_version, 1);
  assert.equal(postedRecovery[0].body.publisher_key_rewraps.length, 1);

  // H14: Publisher-only inventory triggers locked-vault guard during pqcRotateIdentity preflight,
  // AND explicit `volumeHandoffs: []` still prepares `publisher_key_rewraps` when vault is unlocked!
  const mockPubKeyItem = { id: 'pk:acme:release', owner_id: 'org:acme', key_version: 1 };
  const mkRotFetch = (onRotate = () => {}) => async (url, init) => {
    const u = new URL(String(url));
    if (u.pathname === '/api/cloud-auth/status') {
      return new Response(JSON.stringify({
        signed_in: true, cloud_user: 'alice', user_id: 'u_alice_h14', key_version: 1,
        recovery_salt_b64: encodeBase64Url(new Uint8Array(16).fill(7)),
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.pathname === '/api/cloud-auth/rotation-volumes') {
      return new Response(JSON.stringify({
        ok: true,
        volumes: [],
        publisher_keys: [mockPubKeyItem],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.pathname === '/api/cloud-auth/challenge') {
      onRotate('challenge');
      return new Response(JSON.stringify({ error: 'stop-after-preflight' }), {
        status: 418, headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ error: 'unexpected ' + u.pathname }), {
      status: 404, headers: { 'content-type': 'application/json' },
    });
  };
  let sawChallenge = false;
  const lockedPort = {
    request: async type => {
      if (type === 'vault_status') return { unlocked: false };
      throw new Error('unexpected rpc ' + type);
    },
  };
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
    }),
    err => err?.code === 'vault_locked' && /publisher key/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H14: locked vault with publisher keys must abort before consuming reauth challenge');
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
    }),
    err => err?.code === 'vault_locked' && /publisher key/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H14: explicit volumeHandoffs must NOT bypass publisher-key locked-vault guard');

  // H9: Explicit empty or partial `options.publisherKeyRewraps` (even alongside explicit
  // `options.volumeHandoffs: []`) MUST validate against authoritative `/api/cloud-auth/rotation-volumes`
  // `publisher_keys` inventory and reject before consuming a reauth challenge!
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [],
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps' && /pk:acme:release/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H9: empty caller publisherKeyRewraps must fail before challenge');

  // Wrong key_version on caller-provided publisherKeyRewraps is rejected too.
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [
        { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 9, new_key_version: 10, wraps: [{ version: 1 }] },
      ],
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps',
  );
  assert.equal(sawChallenge, false, 'H9: mismatched key_version must fail before challenge');

  // Complete matching caller-provided publisherKeyRewraps passes preflight and reaches challenge!
  let reachedChallenge = false;
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { reachedChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [
        { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 1, new_key_version: 2, wraps: [{ version: 1 }] },
      ],
    }),
    /stop-after-preflight/,
  );
  assert.equal(reachedChallenge, true, 'H9: complete publisherKeyRewraps passes preflight');

  // H9: Omitted `handoffResp.publisher_key_rewraps` from Worker MUST NEVER coerce to `[]`
  // when active wrapped publisher keys require rewrap, and MUST discard staged rotation!
  let discardedStage = null;
  const omittedPubPort = {
    request: async (type, args) => {
      if (type === 'vault_status') return { unlocked: true };
      if (type === 'vault_prepare_rotation') {
        return {
          stageId: 'st-h9-omit',
          epoch: 1,
          rotated: { ml_kem_1024_pk_b64: 'AAAA', ml_dsa_87_pk_b64: 'BBBB', pw_wrapped_keys: {}, recovery_wrapped_keys: {} },
        };
      }
      if (type === 'vault_prepare_volume_handoffs') {
        return { workerAck: true, volume_handoffs: [] }; // intentionally omits publisher_key_rewraps!
      }
      if (type === 'vault_discard_staged') {
        discardedStage = args.stageId;
        return { ok: true };
      }
      throw new Error('unexpected rpc ' + type);
    },
  };
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: async url => {
        const u = new URL(String(url));
        if (u.pathname === '/api/cloud-auth/status') {
          return new Response(JSON.stringify({
            signed_in: true, cloud_user: 'alice', user_id: 'u_alice_h14', key_version: 1,
            recovery_salt_b64: encodeBase64Url(new Uint8Array(16).fill(7)),
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/api/cloud-auth/rotation-volumes') {
          return new Response(JSON.stringify({ ok: true, volumes: [], publisher_keys: [mockPubKeyItem] }), {
            status: 200, headers: { 'content-type': 'application/json' },
          });
        }
        if (u.pathname === '/api/cloud-auth/challenge') {
          return new Response(JSON.stringify({ challenge_id: 'ch-1', nonce_b64: 'AAAA', kdf: { m_kib: 65536, t: 3, p: 1 } }), {
            status: 200, headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ error: 'unexpected ' + u.pathname }), { status: 500 });
      },
      kernelPort: omittedPubPort,
      wasmModule: {},
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps' && /omitted publisher_key_rewraps/.test(err.message),
  );
  assert.equal(discardedStage, 'st-h9-omit', 'H9: omitted Worker publisher_key_rewraps must discard staged rotation');

  // Verify wrapper decodes base64url VK bytes before invoking WASM export.
  let seenVkLen = 0;
  const ok = await pqcVerifyPublisherKeyWrap(
    { version: 1 },
    encodeBase64Url(new Uint8Array([9, 8, 7])),
    {
      wasmModule: {
        wasm_verify_publisher_key_wrap: (_json, vk) => {
          seenVkLen = vk.byteLength;
          return true;
        },
      },
    },
  );
  assert.equal(ok, true);
  assert.equal(seenVkLen, 3);
});

test('Phase 3 (#134): pqcSignCatalogDdi, 11-field transcript parity, and independent pqc_verify_bg.wasm dual-sig verification', async () => {
  const { webcrypto } = await import('node:crypto');
  const { pathToFileURL } = await import('node:url');
  const { buildCatalogDdiV4Transcript } = await import('../web/kernel/vault-host.js');

  // 1. pqcSignCatalogDdi forwards strictly non-secret fields to vault_sign_publisher_dual.
  let seenRpc = null;
  const mockPort = {
    request: async (type, args) => {
      seenRpc = { type, args };
      return { workerAck: true, committed: true, item: { id: 'ddi:acme:base:1.0.0' } };
    },
  };
  await pqcSignCatalogDdi(
    {
      orgSlug: 'acme',
      publisherKeyId: 'pk:acme:main',
      scope: 'org',
      kind: 'rootfs',
      slug: 'base',
      version: '1.0.0',
      rootDigestSha384: 'd'.repeat(96),
      tenant: 'org-acme',
      volumeId: 'vol-1',
    },
    { kernelPort: mockPort },
  );
  assert.equal(seenRpc.type, 'vault_sign_publisher_dual');
  assert.equal(seenRpc.args.orgSlug, 'acme');
  assert.equal(seenRpc.args.publisherKeyId, 'pk:acme:main');
  assert.equal('privateKey' in seenRpc.args, false);

  // 2. Load real dist/pqc_auth_bg.wasm and dist/pqc_verify_bg.wasm for cryptographic parity tests.
  const distDir = join(REPO_ROOT, 'dist');
  const [authWasm, authMod, verifyWasm, verifyMod] = await Promise.all([
    readFile(join(distDir, 'pqc_auth_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-auth.js')).href),
    readFile(join(distDir, 'pqc_verify_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-verify.js')).href),
  ]);
  await authMod.default({ module_or_path: authWasm });
  await verifyMod.default({ module_or_path: verifyWasm });

  const orgKey = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const orgBundle = new Uint8Array(Buffer.from(orgKey.offline_bundle_b64, 'base64url'));
  const manifest = {
    schema_version: 4,
    publisher: 'org:acme',
    scope: 'org',
    kind: 'rootfs',
    slug: 'sys-core',
    version: '3.0.0',
    publisher_key_id: 'pk:acme:release',
    key_epoch: 2,
    root_digest_sha384: 'e'.repeat(96),
    encryption_mode: 'encrypted',
    description: 'Core DDI',
    architecture: 'wasm32',
    size_bytes: 12345,
  };
  const manifestJson = JSON.stringify(manifest);
  const manifestShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(manifestJson, 'utf8')));
  const manifestShaHex = Buffer.from(manifestShaRaw).toString('hex');

  const t1 = pqcCatalogDdiV4Transcript(manifest, manifestShaRaw);
  const t2 = buildCatalogDdiV4Transcript(manifest, manifestShaRaw);
  assert.deepEqual(t1, t2, 'pqc-auth-client and vault-host 11-field transcripts must be byte-identical');
  assert.equal(new DataView(t1.buffer, t1.byteOffset, 4).getUint32(0, false), 11, 'transcript must encode exact 11 fields');

  const sigOut = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), t1, CATALOG_DDI_V4_DOMAIN));
  const item = {
    id: 'ddi:acme:sys-core:3.0.0',
    slug: 'sys-core',
    version: '3.0.0',
    kind: 'rootfs',
    scope: 'org',
    publisher: 'org:acme',
    publisher_org_id: 'org:acme',
    publisher_key_id: 'pk:acme:release',
    key_epoch: 2,
    root_digest_sha384: 'e'.repeat(96),
    manifest_json: manifestJson,
    manifest_sha384: manifestShaHex,
    mldsa_sig_b64: sigOut.ml_dsa_87_sig_b64,
    slh_sig_b64: sigOut.slh_dsa_sha2_256s_sig_b64,
    encryption_mode: 'encrypted',
    revoked: false,
    revoked_at: null,
    // Spoofed raw pubkeys embedded in item metadata must be IGNORED when unpinned!
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
  };
  const validPin = {
    id: 'pin-acme-1',
    scope_org_id: 'org:acme',
    subject_org_id: 'org:acme',
    publisher_key_id: 'pk:acme:release',
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    dsa_kid_hex: orgKey.dsa_kid_hex,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
    slh_kid_hex: orgKey.slh_kid_hex,
    revoked_at: null,
  };

  // Unpinned MUST return 'unpinned' even with raw pubkeys embedded in metadata.
  const unpinnedRes = await pqcVerifyCatalogDdiItem(item, { pins: [], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(unpinnedRes.status, 'unpinned');
  assert.equal(unpinnedRes.badge, 'Unpinned');

  // Verified against independent pin -> 'verified'.
  const okRes = await pqcVerifyCatalogDdiItem(item, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(okRes.status, 'verified');
  assert.equal(okRes.badge, 'Verified (Pinned Dual-Sig)');
  assert.equal(okRes.pin_id, 'pin-acme-1');

  // Compact list helper strips giant raw signature blobs.
  const summaries = await pqcVerifyCatalogDdiList([item], { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(summaries.length, 1);
  assert.equal(summaries[0].verification.status, 'verified');
  assert.equal('slh_sig_b64' in summaries[0], false);
  assert.equal('mldsa_sig_b64' in summaries[0], false);

  // Tampered SLH-DSA signature, missing ML-DSA signature, 3rd-party public scope, duplicate JSON key, v3 downgrade -> 'invalid'.
  const badSlhBytes = Buffer.from(sigOut.slh_dsa_sha2_256s_sig_b64, 'base64url');
  badSlhBytes[0] ^= 0x01;
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, slh_sig_b64: badSlhBytes.toString('base64url') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, mldsa_sig_b64: '' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, scope: 'public' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, encryption_mode: 'public_unencrypted' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, manifest_json: manifestJson.replace('"schema_version":4', '"schema_version":4,"schema_version":4') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, manifest_json: manifestJson.replace('"schema_version":4', '"schema_version":3') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, revoked: true, revoked_at: 1760001111 }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'revoked');

  // 3. Official public DDI verified via real ColdRootDelegationV4 anchored to OS_IMAGE_TRUST_SHA384!
  const coldRoot = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const coldBundle = new Uint8Array(Buffer.from(coldRoot.offline_bundle_b64, 'base64url'));
  const trustObj = {
    format: 'os.trust',
    version: 4,
    epoch: 1,
    min_release_seq: 1,
    root_mldsa_keys: { [coldRoot.dsa_kid_hex]: { alg: 'ml-dsa-87', public_key: coldRoot.ml_dsa_87_pk_b64 } },
    root_slh_keys: { [coldRoot.slh_kid_hex]: { alg: 'slh-dsa-sha2-256s', public_key: coldRoot.slh_dsa_sha2_256s_pk_b64 } },
    release_keys: {},
    release_slh_keys: {},
    revoked: [],
    min_delegation_revocation_seq: 1,
    revoked_delegations: [],
    delegations: [],
  };
  const trustJson = JSON.stringify(trustObj);
  const pinnedTrustSha384 = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustJson, 'utf8'))).toString('hex');
  const delPayload = {
    version: 4,
    delegation_id: 'del-root-2026',
    scope: 'official_public',
    publisher: 'root',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    dsa_kid_hex: orgKey.dsa_kid_hex,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
    slh_kid_hex: orgKey.slh_kid_hex,
    not_before: 1700000000,
    expires_at: 1900000000,
    revocation_seq: 2,
  };
  const delTranscript = pqcDelegationV4Transcript(
    delPayload,
    new Uint8Array(Buffer.from(orgKey.ml_dsa_87_pk_b64, 'base64url')),
    new Uint8Array(Buffer.from(orgKey.slh_dsa_sha2_256s_pk_b64, 'base64url')),
  );
  const delSigs = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), delTranscript, DELEGATION_V4_DOMAIN));
  const signedDel = {
    delegation: delPayload,
    signature: {
      version: 4,
      domain: DELEGATION_V4_DOMAIN,
      mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: delSigs.ml_dsa_87_sig_b64 },
      slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: delSigs.slh_dsa_sha2_256s_sig_b64 },
    },
  };
  const offManifest = {
    schema_version: 4,
    publisher: 'root',
    scope: 'official_public',
    kind: 'rootfs',
    slug: 'os-official',
    version: '3.0.0',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    root_digest_sha384: 'f'.repeat(96),
    encryption_mode: 'public_unencrypted',
  };
  const offManifestJson = JSON.stringify(offManifest);
  const offShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(offManifestJson, 'utf8')));
  const offSigs = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(offManifest, offShaRaw), CATALOG_DDI_V4_DOMAIN));
  const offItem = {
    id: 'ddi:official_public:os-official:3.0.0',
    slug: 'os-official',
    version: '3.0.0',
    kind: 'rootfs',
    scope: 'official_public',
    publisher: 'root',
    publisher_org_id: 'official:root',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    root_digest_sha384: 'f'.repeat(96),
    manifest_json: offManifestJson,
    manifest_sha384: Buffer.from(offShaRaw).toString('hex'),
    mldsa_sig_b64: offSigs.ml_dsa_87_sig_b64,
    slh_sig_b64: offSigs.slh_dsa_sha2_256s_sig_b64,
    delegation_id: 'del-root-2026',
    encryption_mode: 'public_unencrypted',
    revoked: false,
    revoked_at: null,
  };
  const delRow = {
    delegation_id: 'del-root-2026',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    trust_sha384: pinnedTrustSha384,
    delegation_json: JSON.stringify(signedDel),
    revoked_at: null,
  };
  const offOk = await pqcVerifyCatalogDdiItem(offItem, {
    delegations: [delRow],
    trustJson,
    pinnedTrustSha384,
    nowSec: 1760000000,
    pqcVerify: verifyMod,
    crypto: webcrypto,
  });
  assert.equal(offOk.status, 'verified');
  assert.equal(offOk.delegation_id, 'del-root-2026');
  // Expired, revoked, below floor, or mismatched trust pin must all fail closed as 'invalid'.
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, nowSec: 1900000001, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, revokedDelegations: ['del-root-2026'], nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, minDelegationRevocationSeq: 3, nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384: '0'.repeat(96), nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  // Missing local trust anchor -> 'unpinned' (never falsely 'verified').
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], pqcVerify: verifyMod, crypto: webcrypto })).status, 'unpinned');

  orgBundle.fill(0);
  coldBundle.fill(0);
});

test('Phase 3 R2 H13/H14/H15/H16: strict outer-vs-manifest parity, scope_org_id pin isolation, inner delegation parity, and fail-closed revocation', async () => {
  const { webcrypto } = await import('node:crypto');
  const { pathToFileURL } = await import('node:url');
  const distDir = join(REPO_ROOT, 'dist');
  const [authWasm, authMod, verifyWasm, verifyMod] = await Promise.all([
    readFile(join(distDir, 'pqc_auth_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-auth.js')).href),
    readFile(join(distDir, 'pqc_verify_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-verify.js')).href),
  ]);
  await authMod.default({ module_or_path: authWasm });
  await verifyMod.default({ module_or_path: verifyWasm });
  const orgKey = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const orgBundle = new Uint8Array(Buffer.from(orgKey.offline_bundle_b64, 'base64url'));
  const coldRoot = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const coldBundle = new Uint8Array(Buffer.from(coldRoot.offline_bundle_b64, 'base64url'));

  try {
    // --- Signed org DDI WITH signed storage locators (tenant, volume_id, oci_ref) ---
    const manifest = {
      schema_version: 4,
      publisher: 'org:acme',
      scope: 'org',
      kind: 'rootfs',
      slug: 'signed-app',
      version: '2.0.0',
      publisher_key_id: 'pk:acme:rel',
      key_epoch: 1,
      root_digest_sha384: 'a'.repeat(96),
      encryption_mode: 'encrypted',
      tenant: 'org-acme',
      volume_id: 'vol_acme_signed_app',
      oci_ref: 'acme/signed-app@sha256:' + 'b'.repeat(64),
    };
    const mJson = JSON.stringify(manifest);
    const mShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(mJson, 'utf8')));
    const mShaHex = Buffer.from(mShaRaw).toString('hex');
    const sigOut = JSON.parse(
      authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(manifest, mShaRaw), CATALOG_DDI_V4_DOMAIN),
    );
    const validItem = {
      id: 'ddi:acme:signed-app:2.0.0',
      slug: 'signed-app',
      version: '2.0.0',
      kind: 'rootfs',
      scope: 'org',
      publisher: 'org:acme',
      publisher_org_id: 'org:acme',
      publisher_key_id: 'pk:acme:rel',
      key_epoch: 1,
      tenant: 'org-acme',
      volume_id: 'vol_acme_signed_app',
      oci_ref: 'acme/signed-app@sha256:' + 'b'.repeat(64),
      root_digest_sha384: 'a'.repeat(96),
      manifest_json: mJson,
      manifest_sha384: mShaHex,
      mldsa_sig_b64: sigOut.ml_dsa_87_sig_b64,
      slh_sig_b64: sigOut.slh_dsa_sha2_256s_sig_b64,
      encryption_mode: 'encrypted',
      revoked: false,
      revoked_at: null,
    };
    const acmePin = {
      id: 'pin-acme',
      scope_org_id: 'org:acme',
      subject_org_id: 'org:acme',
      publisher_key_id: 'pk:acme:rel',
      ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: orgKey.slh_kid_hex,
      revoked_at: null,
    };

    // Baseline verified & summary emits strictly inner signed fields.
    const [okSummary] = await pqcVerifyCatalogDdiList([validItem], { pins: [acmePin], pqcVerify: verifyMod, crypto: webcrypto });
    assert.equal(okSummary.verification.status, 'verified');
    assert.equal(okSummary.id, 'ddi:acme:signed-app:2.0.0');
    assert.equal(okSummary.volume_id, 'vol_acme_signed_app');
    assert.equal(okSummary.tenant, 'org-acme');
    assert.equal(okSummary.manifest_sha384, mShaHex);

    // H13: Spoofed outer id, publisher, publisher_org_id, volume_id, tenant, oci_ref, or stray delegation_id -> INVALID!
    for (const [label, patch] of [
      ['spoofed id', { id: 'ddi:victim:signed-app:2.0.0' }],
      ['spoofed publisher display', { publisher: 'root' }],
      ['spoofed publisher_org_id', { publisher_org_id: 'org:victim' }],
      ['spoofed volume_id', { volume_id: 'vol_evil_hijack' }],
      ['spoofed tenant', { tenant: 'org-evil' }],
      ['spoofed oci_ref', { oci_ref: 'evil/hijack@sha256:' + 'c'.repeat(64) }],
      ['stripped volume_id', { volume_id: null }],
      ['stray delegation_id on org item', { delegation_id: 'del-root-1' }],
    ]) {
      const [badSum] = await pqcVerifyCatalogDdiList(
        [{ ...validItem, ...patch }],
        { pins: [acmePin], pqcVerify: verifyMod, crypto: webcrypto },
      );
      assert.equal(badSum.verification.status, 'invalid', `H13: ${label} must fail closed as invalid`);
      assert.equal(badSum.volume_id, null, `H13: invalid row (${label}) must not emit unverified volume_id`);
      assert.equal(badSum.tenant, null, `H13: invalid row (${label}) must not emit unverified tenant`);
      assert.equal(badSum.oci_ref, null, `H13: invalid row (${label}) must not emit unverified oci_ref`);
    }

    // H14: Cross-scope_org_id pin (Org B pinning Org A's key) MUST NOT verify Org A's item!
    const orgBPin = { ...acmePin, id: 'pin-org-b', scope_org_id: 'org:beta' };
    const personalPin = { ...acmePin, id: 'pin-personal', scope_org_id: 'org:personal-1000' };
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, { pins: [orgBPin], pqcVerify: verifyMod, crypto: webcrypto })).status,
      'unpinned',
      'H14: org:beta pin must NOT verify org:acme item under default org:acme scope',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, { pins: [personalPin], pqcVerify: verifyMod, crypto: webcrypto })).status,
      'unpinned',
      'H14: personal pin must NOT pool into org:acme scope',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, {
        pins: [orgBPin, personalPin],
        scopeOrgId: 'org:personal-1000',
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'verified',
      'H14: explicit scopeOrgId selects ONLY matching personal trust store',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, {
        pins: [acmePin],
        scopeOrgId: 'org:beta',
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H14: explicit scopeOrgId=org:beta must reject pin scoped to org:acme',
    );

    // H15 & H16: Official delegation inner-vs-outer parity + fail-closed revocation snapshot.
    const delPayload = {
      version: 4,
      delegation_id: 'del-inner-real',
      scope: 'official_public',
      publisher: 'root',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: orgKey.slh_kid_hex,
      not_before: 1700000000,
      expires_at: 1900000000,
      revocation_seq: 5,
    };
    const delTranscript = pqcDelegationV4Transcript(
      delPayload,
      new Uint8Array(Buffer.from(orgKey.ml_dsa_87_pk_b64, 'base64url')),
      new Uint8Array(Buffer.from(orgKey.slh_dsa_sha2_256s_pk_b64, 'base64url')),
    );
    const delSigs = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), delTranscript, DELEGATION_V4_DOMAIN));
    const signedDel = {
      delegation: delPayload,
      signature: {
        version: 4,
        domain: DELEGATION_V4_DOMAIN,
        mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: delSigs.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: delSigs.slh_dsa_sha2_256s_sig_b64 },
      },
    };
    const trustWithEmbedded = JSON.stringify({
      format: 'os.trust',
      version: 4,
      epoch: 1,
      min_release_seq: 1,
      root_mldsa_keys: { [coldRoot.dsa_kid_hex]: { alg: 'ml-dsa-87', public_key: coldRoot.ml_dsa_87_pk_b64 } },
      root_slh_keys: { [coldRoot.slh_kid_hex]: { alg: 'slh-dsa-sha2-256s', public_key: coldRoot.slh_dsa_sha2_256s_pk_b64 } },
      release_keys: {},
      release_slh_keys: {},
      revoked: [],
      min_delegation_revocation_seq: 1,
      revoked_delegations: [],
      delegations: [signedDel],
    });
    const trustNoEmbedded = JSON.stringify({
      ...JSON.parse(trustWithEmbedded),
      delegations: [],
    });
    const shaEmbedded = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustWithEmbedded, 'utf8'))).toString('hex');
    const shaNoEmbedded = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustNoEmbedded, 'utf8'))).toString('hex');

    const offManifest = {
      schema_version: 4,
      publisher: 'root',
      scope: 'official_public',
      kind: 'rootfs',
      slug: 'official-base',
      version: '4.0.0',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      root_digest_sha384: 'd'.repeat(96),
      encryption_mode: 'public_unencrypted',
    };
    const offMJson = JSON.stringify(offManifest);
    const offShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(offMJson, 'utf8')));
    const offSigs = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(offManifest, offShaRaw), CATALOG_DDI_V4_DOMAIN));
    const offItem = {
      id: 'ddi:official_public:official-base:4.0.0',
      ...offManifest,
      publisher_org_id: 'official:root',
      manifest_json: offMJson,
      manifest_sha384: Buffer.from(offShaRaw).toString('hex'),
      mldsa_sig_b64: offSigs.ml_dsa_87_sig_b64,
      slh_sig_b64: offSigs.slh_dsa_sha2_256s_sig_b64,
      delegation_id: 'del-inner-real',
      revoked: false,
      revoked_at: null,
    };
    const baseDelRow = {
      delegation_id: 'del-inner-real',
      scope: 'official_public',
      publisher: 'root',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_kid_hex: orgKey.slh_kid_hex,
      trust_sha384: shaNoEmbedded,
      delegation_json: JSON.stringify(signedDel),
      revoked_at: null,
    };
    // H15: Any outer-vs-inner delegation row discrepancy MUST fail closed as 'invalid'.
    for (const [label, rowPatch, itemPatch] of [
      ['outer delegation_id mismatch', { delegation_id: 'del-spoofed-outer' }, { delegation_id: 'del-spoofed-outer' }],
      ['outer delegation_id differs from inner', { delegation_id: 'del-other' }, {}],
      ['outer key_epoch mismatch', { key_epoch: 99 }, {}],
      ['outer publisher_key_id mismatch', { publisher_key_id: 'pk:root:other' }, {}],
      ['outer dsa_kid_hex mismatch', { dsa_kid_hex: '0'.repeat(96) }, {}],
      ['outer slh_kid_hex mismatch', { slh_kid_hex: '0'.repeat(96) }, {}],
      ['outer scope mismatch', { scope: 'org' }, {}],
      ['outer publisher mismatch', { publisher: 'org:evil' }, {}],
    ]) {
      const res = await pqcVerifyCatalogDdiItem(
        { ...offItem, ...itemPatch },
        {
          delegations: [{ ...baseDelRow, ...rowPatch }],
          trustJson: trustNoEmbedded,
          pinnedTrustSha384: shaNoEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        },
      );
      assert.equal(res.status, 'invalid', `H15: ${label} must be rejected as invalid`);
    }

    // H16: Failed remote revocation lookup fails closed EVEN when embedded trust.delegations is valid!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegationsFetchFailed: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H16: delegationsFetchFailed must fail closed even with embedded delegation',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        requireRemoteRevocations: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H16: missing remote revocation snapshot with requireRemoteRevocations=true must fail closed',
    );

    // R2-H16: Omitted, null, or empty delegation_id on official_public row MUST NOT wildcard-match!
    const offMissingDel = { ...offItem };
    delete offMissingDel.delegation_id;
    for (const [label, candidateItem] of [
      ['omitted delegation_id', offMissingDel],
      ['null delegation_id', { ...offItem, delegation_id: null }],
      ['empty delegation_id', { ...offItem, delegation_id: '' }],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(candidateItem, {
          delegations: [baseDelRow],
          trustJson: trustWithEmbedded,
          pinnedTrustSha384: shaEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        })).status,
        'invalid',
        `R2-H16: ${label} must fail closed as invalid`,
      );
    }

    // R2-H17: Active revokedKeys rejects BOTH revoked delegate KID and revoked cold-root signer KID!
    for (const [label, revokedKid] of [
      ['delegate dsa_kid_hex', orgKey.dsa_kid_hex],
      ['delegate slh_kid_hex', orgKey.slh_kid_hex],
      ['cold-root dsa_kid_hex', coldRoot.dsa_kid_hex],
      ['cold-root slh_kid_hex', coldRoot.slh_kid_hex],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, {
          delegations: [],
          revokedKeys: [revokedKid],
          trustJson: trustWithEmbedded,
          pinnedTrustSha384: shaEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        })).status,
        'invalid',
        `R2-H17: revokedKeys containing ${label} must reject`,
      );
    }
    // R2-H17: Mismatched active trustSha384 without verified os.trust.rotation.v3 fails closed!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegations: [],
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        trustSha384: 'e'.repeat(96),
        trustEpoch: 2,
        rotations: [],
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'invalid',
      'R2-H17: active trustSha384 jump without rotation chain must fail closed',
    );
    // R2-H17: Verified dual-signed rotation chain advances trust and enforces rotated key revocation!
    const rotatedObjOk = { ...JSON.parse(trustWithEmbedded), epoch: 2 };
    const rotatedJsonOk = JSON.stringify(rotatedObjOk);
    const rotatedShaOk = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(rotatedJsonOk, 'utf8'))).toString('hex');
    const rotBytesOk = new Uint8Array(Buffer.from(JSON.stringify({
      format: 'os.trust.rotation',
      version: 3,
      epoch: 2,
      previous_trust_sha384: shaEmbedded,
      trust_b64: Buffer.from(rotatedJsonOk, 'utf8').toString('base64url'),
    }), 'utf8'));
    const rotSigsOk = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), rotBytesOk, 'os.trust.rotation.v3'));
    const rotEntryOk = {
      payload_b64: Buffer.from(rotBytesOk).toString('base64url'),
      signature: {
        format: 'os.rotation-signatures',
        version: 3,
        mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: rotSigsOk.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: rotSigsOk.slh_dsa_sha2_256s_sig_b64 },
      },
    };
    const rotVerified = await pqcVerifyCatalogDdiItem(offItem, {
      delegations: [],
      revokedKeys: [],
      trustJson: trustWithEmbedded,
      pinnedTrustSha384: shaEmbedded,
      trustSha384: rotatedShaOk,
      trustEpoch: 2,
      rotations: [rotEntryOk],
      nowSec: 1760000000,
      pqcVerify: verifyMod,
      crypto: webcrypto,
    });
    assert.equal(rotVerified.status, 'verified', 'R2-H17: valid os.trust.rotation.v3 chain must verify');
    assert.equal(rotVerified.trust_sha384, rotatedShaOk);

    const rotatedObjRev = { ...JSON.parse(trustWithEmbedded), epoch: 2, revoked: [orgKey.dsa_kid_hex] };
    const rotatedJsonRev = JSON.stringify(rotatedObjRev);
    const rotatedShaRev = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(rotatedJsonRev, 'utf8'))).toString('hex');
    const rotBytesRev = new Uint8Array(Buffer.from(JSON.stringify({
      format: 'os.trust.rotation',
      version: 3,
      epoch: 2,
      previous_trust_sha384: shaEmbedded,
      trust_b64: Buffer.from(rotatedJsonRev, 'utf8').toString('base64url'),
    }), 'utf8'));
    const rotSigsRev = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), rotBytesRev, 'os.trust.rotation.v3'));
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegations: [],
        revokedKeys: [],
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        trustSha384: rotatedShaRev,
        trustEpoch: 2,
        rotations: [{
          payload_b64: Buffer.from(rotBytesRev).toString('base64url'),
          signature: {
            format: 'os.rotation-signatures',
            version: 3,
            mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: rotSigsRev.ml_dsa_87_sig_b64 },
            slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: rotSigsRev.slh_dsa_sha2_256s_sig_b64 },
          },
        }],
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'invalid',
      'R2-H17: rotated bundle revoking delegate key must reject even if revokedKeys option omitted',
    );

    // R3-H21: Under requireRemoteRevocations=true, fail closed on ANY incomplete remote snapshot!
    const completeEpoch1Snapshot = {
      requireRemoteRevocations: true,
      trustJson: trustWithEmbedded,
      pinnedTrustSha384: shaEmbedded,
      delegations: [],
      revokedDelegations: [],
      minDelegationRevocationSeq: 0,
      revokedKeys: [],
      trustSha384: shaEmbedded,
      trustEpoch: 1,
      rotations: [],
      anchorTrustSha384: shaEmbedded,
      serverPinnedTrustSha384: shaEmbedded,
      nowSec: 1760000000,
      pqcVerify: verifyMod,
      crypto: webcrypto,
    };
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, completeEpoch1Snapshot)).status,
      'verified',
      'R3-H21: complete epoch-1 snapshot with requireRemoteRevocations=true must verify',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        ...completeEpoch1Snapshot,
        trustSha384: rotatedShaOk,
        trustEpoch: 2,
        rotations: [rotEntryOk],
      })).status,
      'verified',
      'R3-H21: complete rotated epoch-2 snapshot with requireRemoteRevocations=true must verify',
    );
    // Legacy snapshot omitting active-trust fields must fail closed even with embedded epoch-1 delegate!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        requireRemoteRevocations: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        delegations: [],
        revokedDelegations: [],
        minDelegationRevocationSeq: 0,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'R3-H21: legacy partial snapshot omitting trustSha384/trustEpoch/revokedKeys must fail closed',
    );
    for (const field of [
      'delegations',
      'revokedDelegations',
      'minDelegationRevocationSeq',
      'revokedKeys',
      'trustSha384',
      'trustEpoch',
      'rotations',
      'anchorTrustSha384',
      'serverPinnedTrustSha384',
    ]) {
      const partial = { ...completeEpoch1Snapshot };
      delete partial[field];
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, partial)).status,
        'unpinned',
        `R3-H21: omitting '${field}' under requireRemoteRevocations=true must fail closed`,
      );
    }
    for (const [label, override] of [
      ['null revokedKeys', { revokedKeys: null }],
      ['empty revokedDelegations entry', { revokedDelegations: [''] }],
      ['malformed rotation entry', { rotations: [{}] }],
      ['mismatched unrotated serverPinnedTrustSha384', { serverPinnedTrustSha384: 'f'.repeat(96) }],
      ['unrotated mismatched rotation tip', {
        serverPinnedTrustSha384: 'f'.repeat(96),
        rotations: [rotEntryOk],
      }],
      ['unrotated forged epoch-1 rotation tip', {
        serverPinnedTrustSha384: 'f'.repeat(96),
        rotations: [{
          payload_b64: Buffer.from(JSON.stringify({
            format: 'os.trust.rotation',
            version: 3,
            epoch: 1,
            previous_trust_sha384: '0'.repeat(96),
            trust_b64: Buffer.from(trustWithEmbedded, 'utf8').toString('base64url'),
          }), 'utf8').toString('base64url'),
          signature: rotEntryOk.signature,
        }],
      }],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, { ...completeEpoch1Snapshot, ...override })).status,
        'invalid',
        `R3-H21: ${label} must fail closed as invalid`,
      );
    }
  } finally {
    orgBundle.fill(0);
    coldBundle.fill(0);
  }
});

// ---------------------------------------------------------------------------
// Wave 2A Security Regression Tests: vault-host.js H3 (browser Worker origin
// pinning & header stripping), M4 (server PK pinning when persistReload:false
// or strictVolatile:true), and pqc-auth-client.js F9 (redirect: 'error').
// ---------------------------------------------------------------------------
test('Wave 2A H3, M4 & F9: vault-host pins browser Worker origin/headers, enforces server PK pin on persistReload:false/strictVolatile, and pqc-auth-client sets redirect:error', async () => {
  const mod = await loadPqcAuth();
  const hub = createMockBroadcastHub();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  // 1. Register & unlock victim Alice cleanly first.
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    BroadcastChannel: hub.BroadcastChannel,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice_w2a', cloud_uid: 1000 }),
  });
  try {
    const reg = await pqcCloudRegister('alice_w2a', 'Alice-Wave2A-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(reg.vault.unlocked, true);

    // M4-a: Compromised page JS attempts `vault_prepare_enrollment` + `vault_commit_staged`
    // with forged attacker PKs & `persistReload: false` (and `origin: server.origin`).
    // Worker MUST verify `/api/cloud-auth/status`, reject with `share_metadata_mismatch`, and
    // leave custody LOCKED!
    const forgedPrep = await kernel.request('vault_prepare_enrollment', {
      userId: reg.user_id,
      password: 'Attacker-Forged-Pass-2026!',
    });
    await assert.rejects(
      () => kernel.request('vault_commit_staged', {
        stageId: forgedPrep.stageId,
        expectedEpoch: forgedPrep.epoch,
        expectedLockEpoch: forgedPrep.lockEpoch,
        serverEcho: forgedPrep.enrollment,
        persistReload: false,
        origin: server.origin,
      }),
      err => err?.code === 'share_metadata_mismatch',
      'M4: forged vault_commit_staged with persistReload:false MUST fail closed against /api/cloud-auth/status',
    );
    assert.equal(kernel.getBundleSnapshot(), null, 'M4: rejected commit must leave Worker custody locked');

    // M4-b: Forged `vault_commit_staged` when `strictVolatile: true` MUST ALSO fail closed!
    await kernel.request('vault_set_strict_volatile', { enabled: true, broadcast: false });
    const forgedStrictPrep = await kernel.request('vault_prepare_enrollment', {
      userId: reg.user_id,
      password: 'Attacker-Strict-Pass-2026!',
    });
    await assert.rejects(
      () => kernel.request('vault_commit_staged', {
        stageId: forgedStrictPrep.stageId,
        expectedEpoch: forgedStrictPrep.epoch,
        expectedLockEpoch: forgedStrictPrep.lockEpoch,
        serverEcho: forgedStrictPrep.enrollment,
        persistReload: true,
        strictVolatile: true,
        origin: server.origin,
      }),
      err => err?.code === 'share_metadata_mismatch',
      'M4: forged vault_commit_staged under strictVolatile:true MUST fail closed against /api/cloud-auth/status',
    );
    assert.equal(kernel.getBundleSnapshot(), null);

    // M4-c: `vault_unwrap_and_install` with `persistReload: false` and mismatched user/PKs
    // (valid bundle for a different user than currently signed-in server session) MUST fail closed!
    const forgedUnwrap = mod.wasm_generate_user_enrollment_with_bundle_bytes(reg.user_id, 'Other-Bundle-Pass-1!');
    forgedUnwrap.bundle_bytes.fill(0);
    const forgedPub = JSON.parse(forgedUnwrap.public_json);
    await assert.rejects(
      () => kernel.request('vault_unwrap_and_install', {
        password: 'Other-Bundle-Pass-1!',
        userId: reg.user_id,
        kdfParamsJson: JSON.stringify(forgedPub.kdf_params),
        pwWrappedJson: JSON.stringify(forgedPub.pw_wrapped_keys),
        keyVersion: forgedPub.key_version,
        expectedKemPkB64: forgedPub.ml_kem_1024_pk_b64,
        expectedDsaPkB64: forgedPub.ml_dsa_87_pk_b64,
        persistReload: false,
        origin: server.origin,
      }),
      err => err?.code === 'share_metadata_mismatch',
      'M4: vault_unwrap_and_install with persistReload:false MUST verify PKs against /api/cloud-auth/status',
    );
    assert.equal(kernel.getBundleSnapshot(), null);

    // M4-d: Legitimate `vault_unwrap_and_install` with `persistReload: false` matching server PKs SUCCEEDS!
    const aliceUser = server.users.get('alice_w2a');
    const legitUnlock = await kernel.request('vault_unwrap_and_install', {
      password: 'Alice-Wave2A-Pass-2026!',
      userId: aliceUser.user_id,
      kdfParamsJson: JSON.stringify(aliceUser.kdf),
      pwWrappedJson: JSON.stringify(aliceUser.pw_wrapped_keys),
      keyVersion: aliceUser.key_version,
      expectedKemPkB64: aliceUser.ml_kem_1024_pk_b64,
      expectedDsaPkB64: aliceUser.ml_dsa_87_pk_b64,
      persistReload: false,
      origin: server.origin,
    });
    assert.equal(legitUnlock.unlocked, true);
    assert.equal(legitUnlock.userId, aliceUser.user_id);

    // H3 (BroadcastChannel monotonicity): remote BroadcastChannel message with `enabled: false`
    // MUST NOT disable `strictVolatile` once enabled!
    assert.equal(kernel.host.isStrictVolatile(), true);
    const spoofChan = new hub.BroadcastChannel('os-vault-sync');
    spoofChan.postMessage({ type: 'vault-strict-volatile', enabled: false, senderId: 'attacker-page' });
    spoofChan.close();
    assert.equal(
      kernel.host.isStrictVolatile(),
      true,
      'H3: untrusted BroadcastChannel vault-strict-volatile(false) MUST NOT disable strictVolatile',
    );
  } finally {
    kernel.close();
  }

  // 2. H3 & M4 in simulated browser Worker runtime (`self.location.origin` set, no Node fetchImpl):
  //    - `workerFetchJson` pins strictly to `self.location.origin`
  //    - rejects cross-origin `args.origin` with `forbidden_origin` (ZERO outbound fetch)
  //    - ignores untrusted caller `args.headers` overrides (e.g. Authorization / X-Spoof)
  //    - sets `redirect: 'error'` and `credentials: 'same-origin'`
  //    - enforces M4 PK check even when `args.origin` is omitted AND `persistReload: false`!
  const savedSelf = globalThis.self;
  const savedFetch = globalThis.fetch;
  const capturedWorkerFetches = [];
  const workerOrigin = 'https://os.worker.test';
  try {
    globalThis.self = { location: { origin: workerOrigin } };
    globalThis.fetch = async (url, init) => {
      const hdrs = {};
      if (init?.headers instanceof Headers) {
        for (const [k, v] of init.headers.entries()) hdrs[k.toLowerCase()] = v;
      } else if (init?.headers && typeof init.headers === 'object') {
        for (const [k, v] of Object.entries(init.headers)) hdrs[k.toLowerCase()] = v;
      }
      capturedWorkerFetches.push({
        url: String(url),
        method: init?.method ?? 'GET',
        redirect: init?.redirect,
        credentials: init?.credentials,
        headers: hdrs,
      });
      // Delegate same-origin API requests to our mock Cloud Auth server (rewriting origin).
      const parsed = new URL(String(url));
      assert.equal(parsed.origin, workerOrigin, 'H3: browser Worker fetch MUST stay strictly on self.location.origin');
      return server.fetchFn(`${server.origin}${parsed.pathname}${parsed.search}`, init);
    };

    const workerIdb = createMockIdbFactory();
    const aliceUser = server.users.get('alice_w2a');
    const browserHost = createVaultHost({
      wasmModule: mod,
      idbFactory: workerIdb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice_w2a', cloud_uid: aliceUser.uid }),
    });
    try {
      // M4 inside browser Worker WITHOUT args.origin and WITH persistReload: false -> STILL rejects forged PKs!
      const forgedBrowserPrep = await browserHost.handleRpc('vault_prepare_enrollment', {
        userId: aliceUser.user_id,
        password: 'Browser-Forged-Pass-2026!',
      });
      await assert.rejects(
        () => browserHost.handleRpc('vault_commit_staged', {
          stageId: forgedBrowserPrep.stageId,
          expectedEpoch: forgedBrowserPrep.epoch,
          expectedLockEpoch: forgedBrowserPrep.lockEpoch,
          serverEcho: forgedBrowserPrep.enrollment,
          persistReload: false,
        }),
        err => err?.code === 'share_metadata_mismatch',
        'M4: browser Worker MUST enforce server PK pin on persistReload:false even without args.origin',
      );
      assert.equal(browserHost._debugGetBundleCopyForTests(), null);

      // Legit unlock in browser Worker succeeds cleanly.
      const unlocked = await browserHost.handleRpc('vault_unwrap_and_install', {
        password: 'Alice-Wave2A-Pass-2026!',
        userId: aliceUser.user_id,
        kdfParamsJson: JSON.stringify(aliceUser.kdf),
        pwWrappedJson: JSON.stringify(aliceUser.pw_wrapped_keys),
        keyVersion: aliceUser.key_version,
        expectedKemPkB64: aliceUser.ml_kem_1024_pk_b64,
        expectedDsaPkB64: aliceUser.ml_dsa_87_pk_b64,
        persistReload: false,
      });
      assert.equal(unlocked.unlocked, true);

      // H3: Cross-origin `vault_rebind_reload` MUST fail closed with `forbidden_origin` and ZERO fetches!
      const fetchesBeforeRebind = capturedWorkerFetches.length;
      await assert.rejects(
        () => browserHost.handleRpc('vault_rebind_reload', {
          origin: 'https://attacker.example',
          headers: { Authorization: 'Bearer stolen', 'X-Evil': '1' },
        }),
        err => err?.code === 'forbidden_origin' && err?.errno === 'EACCES',
        'H3: cross-origin vault_rebind_reload MUST be rejected inside browser Worker',
      );
      assert.equal(capturedWorkerFetches.length, fetchesBeforeRebind, 'H3: cross-origin request must issue ZERO fetches');

      // H3: Cross-origin `vault_restore_reload` MUST also fail closed with `forbidden_origin`!
      await assert.rejects(
        () => browserHost.handleRpc('vault_restore_reload', {
          expectedUserId: aliceUser.user_id,
          expectedCloudUser: 'alice_w2a',
          expectedUid: aliceUser.uid,
          origin: 'https://attacker.example',
        }),
        err => err?.code === 'forbidden_origin' && err?.errno === 'EACCES',
      );
      assert.equal(capturedWorkerFetches.length, fetchesBeforeRebind, 'H3: cross-origin restore must issue ZERO fetches');

      // H3: Same-origin `vault_rebind_reload` succeeds on `self.location.origin` while IGNORING untrusted caller headers!
      const rebindRes = await browserHost.handleRpc('vault_rebind_reload', {
        origin: workerOrigin,
        headers: { Authorization: 'Bearer attacker-injected', 'X-Spoof-Header': 'pwned' },
      });
      assert.equal(rebindRes.persisted, true);
      const lastFetch = capturedWorkerFetches.at(-1);
      assert.equal(lastFetch.url, `${workerOrigin}/api/cloud-auth/unlock-share`);
      assert.equal(lastFetch.redirect, 'error');
      assert.equal(lastFetch.credentials, 'same-origin');
      assert.equal(lastFetch.headers.authorization, undefined, 'H3: untrusted caller Authorization header MUST be ignored');
      assert.equal(lastFetch.headers['x-spoof-header'], undefined, 'H3: untrusted caller custom header MUST be ignored');
    } finally {
      browserHost.close();
    }
  } finally {
    if (savedSelf === undefined) delete globalThis.self;
    else globalThis.self = savedSelf;
    globalThis.fetch = savedFetch;
  }

  // 3. F9 (`web/pqc-auth-client.js`): Auth API fetches MUST set `redirect: 'error'` & `credentials: 'same-origin'`
  //    and reject HTTP 307 redirects fail-closed!
  const authFetchInits = [];
  await assert.rejects(
    () => pqcCloudLogin('alice_w2a', 'Alice-Wave2A-Pass-2026!', {
      origin: server.origin,
      fetchFn: async (url, init) => {
        authFetchInits.push({ url: String(url), redirect: init?.redirect, credentials: init?.credentials });
        return new Response(null, { status: 307, headers: { Location: 'https://evil.example/steal' } });
      },
      storage,
      idleLockMs: 0,
    }),
    /redirected|307/i,
    'F9: auth API fetch MUST fail closed on HTTP 3xx redirect',
  );
  assert.equal(authFetchInits.length, 1);
  assert.equal(authFetchInits[0].redirect, 'error');
  assert.equal(authFetchInits[0].credentials, 'same-origin');
});


