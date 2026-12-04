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
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  restoreVaultOnReload,
  setStrictVolatileMode,
  isStrictVolatileMode,
} from '../web/pqc-auth-client.js';
import { createVaultHost } from '../web/kernel/vault-host.js';
import {
  maskRecoveryKey,
  resolveSeedCredentials,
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
  BroadcastChannel,
  getKernelCloudIdentity = () => ({ signed_in: true }),
  initialStrictVolatile = false,
  onRpc = null,
} = {}) {
  const host = createVaultHost({
    wasmModule,
    fetchFn,
    idbFactory,
    BroadcastChannel,
    getKernelCloudIdentity,
    initialStrictVolatile,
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
} = {}) {
  const users = new Map();
  const challenges = new Map();
  let rootBootstrapped = false;
  let currentSession = null;
  let seq = 0;
  const requests = [];

  const mintSession = user => {
    const sid = `sess_${++seq}`;
    // H6: Sessions NEVER pre-mint unlock_share! Client explicitly POSTs { create: true } iff !strictVolatile.
    currentSession = {
      session_id: sid,
      username: user.username,
      unlock_share_b64: null,
    };
    return currentSession;
  };

  const applyEcho = (route, payload) => (typeof mutateEcho === 'function' ? mutateEcho(route, { ...payload }) : payload);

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
        ...(user && !user.keyless && !omitStatusRecoverySalt
          ? { recovery_salt_b64: user.recovery_salt_b64 }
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
        recovery_salt_b64: parsedBody.kdf.salt_b64,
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
        recovery_salt_b64: parsedBody.kdf.salt_b64,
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
      user.recovery_salt_b64 = parsedBody.kdf.salt_b64;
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
      const sess = mintSession(user);
      return makeResponse(200, {
        username: user.username,
        uid: user.uid,
        gid: user.gid,
        groups: [user.gid],
        user_id: user.user_id,
        key_version: user.key_version,
        keyless: false,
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
      if (parsedBody?.create === true || !currentSession.unlock_share_b64) {
        if (parsedBody?.create !== true && !currentSession.unlock_share_b64) {
          return makeResponse(404, { error: 'unlock share not minted' });
        }
        currentSession.unlock_share_b64 = encodeBase64Url(randomBytes(32));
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
      return makeResponse(200, typeof mutateUnlockShare === 'function' ? mutateUnlockShare('POST', resp) : resp);
    }

    if (method === 'DELETE' && path === '/api/cloud-auth/unlock-share') {
      if (failDeleteUnlockShare) return makeResponse(503, { error: 'offline' });
      if (currentSession) currentSession.unlock_share_b64 = null;
      return makeResponse(200, { ok: true });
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
      const user = users.get(currentSession.username);
      user.key_version = parsedBody.new_key_version;
      user.ml_kem_1024_pk_b64 = parsedBody.ml_kem_1024_pk_b64;
      user.ml_dsa_87_pk_b64 = parsedBody.ml_dsa_87_pk_b64;
      user.pw_wrapped_keys = parsedBody.pw_wrapped_keys;
      user.recovery_wrapped_keys = parsedBody.recovery_wrapped_keys;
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
    clearSession() {
      currentSession = null;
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

  // H3: Keyless enrollment sends `user_id` and rejects tampered echo.
  const serverOk = createMockCloudAuthServer(mod);
  const kernelOk = createRealVaultKernelPort({ wasmModule: mod, fetchFn: serverOk.fetchFn, idbFactory: idb });
  try {
    const keylessId = 'u-11111111111111111111111111111111';
    serverOk.seedKeylessUser('oidc_eve', keylessId);
    const enrolled = await pqcEnrollVault(null, 'Eve-Vault-Pass-1!', {
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: kernelOk,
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
    const kernel2 = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
    try {
      const restored = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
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

      await setStrictVolatileMode(true, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel2,
        idbFactory: idb,
        storage,
      });
      releasePostShare?.();
      releasePostShare = null;

      const raceResult = await racingUnlockPromise;
      assert.equal(raceResult.reload_persisted, false, 'H6: in-flight persist MUST abort after strict-volatile toggle');
      assert.equal(idb.dump().size, 0, 'H6: IDB MUST remain empty after strict-volatile race');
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
  });

  try {
    await pqcCloudRegister('bob', 'Bob-Secret-Pass-2026!', {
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

    // H7c: POST /unlock-share returning mismatched user_id / key_version / PK MUST be rejected!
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
    } finally {
      badShareKernel.close();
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
    const kernelReload1 = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
    try {
      const restoredAfterPw = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernelReload1,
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

    // Fresh `--recovery-out` writes exact recovery key with mode 0600 and redacts stdout!
    const outPath = join(tmpDir, 'root-recovery.txt');
    const logs = [];
    const auth = await seedAuthenticate({
      origin: server1.origin,
      bootstrapSecret: 'bs-seed-1',
      rootPassword: 'root-seed-independent-1',
      recoveryOut: outPath,
      fetchFn: server1.fetchFn,
      log: msg => logs.push(msg),
    });
    const st = await stat(outPath);
    assert.equal(st.mode & 0o777, 0o600, '--recovery-out file MUST have mode 0600');
    const writtenKey = (await readFile(outPath, 'utf8')).trim();
    assert.equal(writtenKey, auth.recovery_key_display);
    assert.ok(logs.join('\n').includes('[redacted from stdout]'));
    assert.ok(!logs.join('\n').includes(writtenKey), 'Raw recovery key MUST NEVER be printed to stdout');

    // Without `--recovery-out`, recovery key MUST be masked on stdout!
    const server2 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-2' });
    const maskedLogs = [];
    const auth2 = await seedAuthenticate({
      origin: server2.origin,
      bootstrapSecret: 'bs-seed-2',
      rootPassword: 'root-seed-independent-2',
      recoveryOut: '',
      fetchFn: server2.fetchFn,
      log: msg => maskedLogs.push(msg),
    });
    assert.ok(!maskedLogs.join('\n').includes(auth2.recovery_key_display), 'Raw recovery key MUST NEVER appear in default stdout');
    assert.ok(maskedLogs.join('\n').includes(maskRecoveryKey(auth2.recovery_key_display)));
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
