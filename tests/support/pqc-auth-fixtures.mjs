// Shared PQC Cloud Auth & Vault host test fixtures.
// Not matched by `tests/*.test.mjs`.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  ROOT_USER_ID,
  VAULT_IDB_NAME,
  VAULT_IDB_STORE,
  encodeBase64Url,
  decodeBase64Url,
} from '../../web/pqc-auth-client.js';
import { createVaultHost } from '../../web/kernel/vault-host.js';
import {
  REPO_ROOT,
  createMockBroadcastHub,
  createMockIdbFactory as createBaseMockIdbFactory,
  createMockStorage,
} from './browser-mocks.mjs';

export { REPO_ROOT, createMockBroadcastHub, createMockStorage };

export function createMockIdbFactory() {
  return createBaseMockIdbFactory({
    defaultDbName: VAULT_IDB_NAME,
    defaultStoreName: VAULT_IDB_STORE,
  });
}

// Recursively assert that NO plaintext 96B seed, 64B KEM seed, 32B DSA seed, or base64url
// representation of them EVER crosses the Worker RPC boundary or appears in main-page returns!
export function assertNoSeedMaterial(value, forbiddenSeedBuffers, label = 'value') {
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
export function createRealVaultKernelPort({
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

export function makeResponse(status, bodyObj, headers = {}) {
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
export function createMockCloudAuthServer(wasmMod, {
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
