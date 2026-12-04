import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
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

function createMockStorage() {
  const map = new Map();
  return {
    getItem: k => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: k => map.delete(k),
  };
}

function createMockKernelPort() {
  let bundle = null;
  let meta = null;
  const calls = [];
  return {
    calls,
    getBundleSnapshot: () => (bundle ? new Uint8Array(bundle) : null),
    async request(type, args = {}, transfer = []) {
      calls.push({ type, transferCount: transfer.length });
      if (type === 'vault_set_bundle') {
        assert.ok(args.bundleBytes instanceof Uint8Array);
        assert.equal(args.bundleBytes.byteLength, 96);
        assert.equal(transfer.length, 1, 'bundle buffer must be transferred out of main thread');
        assert.equal(transfer[0], args.bundleBytes.buffer);
        bundle = new Uint8Array(args.bundleBytes);
        // Simulate structured transfer neutering the sender's buffer.
        args.bundleBytes.fill(0);
        meta = {
          userId: args.userId,
          keyVersion: args.keyVersion,
          mlKem1024PkB64: args.mlKem1024PkB64,
          mlDsa87PkB64: args.mlDsa87PkB64,
          unlockedAt: Date.now(),
        };
        return { unlocked: true, ...meta };
      }
      if (type === 'vault_status') {
        return bundle ? { unlocked: true, ...meta } : { unlocked: false, userId: null, keyVersion: null };
      }
      if (type === 'vault_lock') {
        if (bundle) bundle.fill(0);
        bundle = null;
        meta = null;
        return { unlocked: false, locked: true };
      }
      throw new Error(`Unexpected kernel RPC: ${type}`);
    },
  };
}

function makeResponse(status, bodyObj, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    async json() {
      return bodyObj;
    },
    async text() {
      return JSON.stringify(bodyObj);
    },
  };
}

// Faithful in-memory mock Worker implementing the Wave C `/api/cloud-auth/*` HTTP contract
// and verifying real ML-DSA-87 challenge signatures via the compiled `dist/pqc_auth_bg.wasm`.
function createMockCloudAuthServer(wasmMod, origin = 'https://os.test.local') {
  const users = new Map();
  const challenges = new Map();
  let rootBootstrapped = false;
  let currentSession = null;
  let seq = 0;
  const requests = [];

  const mintSession = user => {
    const sid = `sess_${++seq}`;
    currentSession = {
      session_id: sid,
      username: user.username,
      unlock_share_b64: encodeBase64Url(randomBytes(32)),
    };
    return currentSession;
  };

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
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/bootstrap-root') {
      if (rootBootstrapped) return makeResponse(409, { error: 'Root already bootstrapped' });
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
      mintSession(user);
      return makeResponse(200, {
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
      });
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
      mintSession(user);
      return makeResponse(201, {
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
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/enroll-vault') {
      const user = currentSession ? users.get(currentSession.username) : null;
      if (!user || !user.keyless) return makeResponse(409, { error: 'Not a keyless session' });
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
      currentSession.unlock_share_b64 = encodeBase64Url(randomBytes(32));
      return makeResponse(200, {
        ok: true,
        user_id: user.user_id,
        key_version: 1,
        keyless: false,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
      });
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
      return makeResponse(200, {
        user_id: user.user_id,
        key_version: user.key_version,
        kdf,
        challenge_id: cid,
        nonce_b64,
        expires_at: Math.floor(Date.now() / 1000) + 120,
        keyless: user.keyless,
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/login') {
      assert.equal(parsedBody.password, undefined, 'raw password MUST NEVER be sent on login');
      const ch = challenges.get(parsedBody.challenge_id);
      challenges.delete(parsedBody.challenge_id);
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
      mintSession(user);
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
      });
    }

    if (method === 'POST' && path === '/api/cloud-auth/unlock-share') {
      if (!currentSession) return makeResponse(401, { error: 'not signed in' });
      if (!currentSession.unlock_share_b64) {
        if (parsedBody?.create === true) {
          currentSession.unlock_share_b64 = encodeBase64Url(randomBytes(32));
        } else {
          return makeResponse(404, { error: 'unlock share cleared' });
        }
      }
      const user = users.get(currentSession.username);
      return makeResponse(200, {
        unlock_share_b64: currentSession.unlock_share_b64,
        session_id: currentSession.session_id,
        user_id: user.user_id,
        key_version: user.key_version,
        ml_kem_1024_pk_b64: user.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: user.ml_dsa_87_pk_b64,
        pw_wrapped_keys: user.pw_wrapped_keys,
      });
    }

    if (method === 'DELETE' && path === '/api/cloud-auth/unlock-share') {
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
      const user = users.get(currentSession.username);
      user.kdf = parsedBody.new_kdf;
      user.auth_pk_b64 = parsedBody.new_auth_pk_b64;
      user.pw_wrapped_keys = parsedBody.new_pw_wrapped_keys;
      return makeResponse(200, { ok: true });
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
      const user = users.get(currentSession.username);
      user.key_version = parsedBody.new_key_version;
      user.ml_kem_1024_pk_b64 = parsedBody.ml_kem_1024_pk_b64;
      user.ml_dsa_87_pk_b64 = parsedBody.ml_dsa_87_pk_b64;
      user.pw_wrapped_keys = parsedBody.pw_wrapped_keys;
      user.recovery_wrapped_keys = parsedBody.recovery_wrapped_keys;
      return makeResponse(200, { ok: true, key_version: user.key_version });
    }

    return makeResponse(404, { error: `Unhandled route ${method} ${path}` });
  };

  return {
    origin,
    users,
    requests,
    fetchFn,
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
      currentSession.unlock_share_b64 = null;
      return user;
    },
    clearSession() {
      currentSession = null;
    },
  };
}

test('real dist/pqc-auth.wasm loads lazily, enrolls, logs in with ML-DSA-87 challenge, and enforces Argon2id floor', async () => {
  const mod = await loadPqcAuth();
  assert.equal(typeof mod.wasm_generate_enrollment, 'function');
  assert.equal(typeof mod.wasm_sign_login_challenge, 'function');
  assert.equal(typeof mod.wasm_sign_recovery_unlock_challenge, 'function');

  // Verify KDF anti-downgrade floor (< 49152 KiB) is rejected BEFORE allocation!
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
  // Oversized OOM cap (> 262144 KiB) rejected too!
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
  const kernel = createMockKernelPort();

  // Bootstrap root once -> auto-detected by pqcCloudLogin('root', ...) when root_bootstrapped === false!
  const boot = await pqcCloudLogin('root', 'RootBootstrap-PQC-2026!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(boot.bootstrapped, true);
  assert.equal(boot.user_id, ROOT_USER_ID);
  assert.match(boot.recovery_key_display, /^[0-9A-F]{8}(-[0-9A-F]{8}){7}$/);
  assert.ok(kernel.getBundleSnapshot()?.byteLength === 96);

  // Subsequent root login uses /challenge + /login with ML-DSA-87 signature (no raw password sent!).
  const rootSeedBefore = kernel.getBundleSnapshot();
  const relogin = await pqcCloudLogin('root', 'RootBootstrap-PQC-2026!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(relogin.bootstrapped, undefined);
  assert.deepEqual(kernel.getBundleSnapshot(), rootSeedBefore);

  // Wrong password fails ML-DSA-87 challenge verification (HTTP 401).
  await assert.rejects(
    () => pqcCloudLogin('root', 'WrongPassword!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      storage,
      idleLockMs: 0,
    }),
    /invalid ML-DSA-87 signature/,
  );

  // Opus X4: tampered server public key MUST fail unwrap verification!
  const rootUser = server.users.get('root');
  const origKem = rootUser.ml_kem_1024_pk_b64;
  const tamperedBytes = decodeBase64Url(origKem);
  tamperedBytes[0] ^= 0xff;
  rootUser.ml_kem_1024_pk_b64 = encodeBase64Url(tamperedBytes);
  await assert.rejects(
    () => pqcCloudLogin('root', 'RootBootstrap-PQC-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      storage,
      idleLockMs: 0,
    }),
    /public keys do not match/i,
  );
  rootUser.ml_kem_1024_pk_b64 = origKem;
});

test('Decision 3 split-share IDB reload custody, logout wipe, and strict volatile-only toggle', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const kernel1 = createMockKernelPort();

  const reg = await pqcCloudRegister('alice', 'Alice-PQC-Vault-Secret!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel1,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(reg.vault.unlocked, true);
  assert.equal(reg.vault.reload_persisted, true);
  const originalSeeds = kernel1.getBundleSnapshot();
  assert.equal(originalSeeds.byteLength, 96);

  // Inspect IDB: local_share MUST be non-extractable CryptoKey; wrapped_bundle MUST be ciphertext only!
  const dump = idb.dump();
  const localShare = dump.get('local_share');
  const wrappedRecord = dump.get('wrapped_bundle');
  assert.ok(localShare, 'local_share must exist in IDB');
  assert.equal(localShare.extractable, false, 'local_share MUST be non-extractable');
  assert.equal(wrappedRecord.v, 3);
  assert.equal(wrappedRecord.user_id, reg.user_id);
  const ctBytes = decodeBase64Url(wrappedRecord.ct_b64);
  assert.equal(ctBytes.byteLength, 96 + 16, 'AES-256-GCM ciphertext must be 96B + 16B tag');
  assert.notDeepEqual(ctBytes.subarray(0, 96), originalSeeds, 'IDB must NEVER contain plaintext seeds');

  // Simulate page reload with a brand-new dedicated kernel Worker while session cookie is valid!
  const kernel2 = createMockKernelPort();
  const restored = await restoreVaultOnReload({
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel2,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(restored.unlocked, true);
  assert.equal(restored.user_id, reg.user_id);
  assert.deepEqual(kernel2.getBundleSnapshot(), originalSeeds, 'Reload restore must recover exact 96B bundle into kernel Worker');

  // Enable strict volatile-only mode -> calls DELETE /unlock-share and wipes IDB!
  assert.equal(isStrictVolatileMode(storage), false);
  const strictRes = await setStrictVolatileMode(true, {
    origin: server.origin,
    fetchFn: server.fetchFn,
    idbFactory: idb,
    storage,
  });
  assert.equal(strictRes.strict_volatile, true);
  assert.equal(isStrictVolatileMode(storage), true);
  assert.equal(idb.dump().size, 0, 'Enabling strict volatile mode must wipe IDB');
  assert.ok(
    server.requests.some(r => r.method === 'DELETE' && r.path === '/api/cloud-auth/unlock-share'),
    'Enabling strict volatile mode must call DELETE /api/cloud-auth/unlock-share',
  );

  // Page reload under strict volatile-only mode MUST NOT unlock silently!
  const kernel3 = createMockKernelPort();
  const blockedReload = await restoreVaultOnReload({
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel3,
    idbFactory: idb,
    storage,
  });
  assert.equal(blockedReload.unlocked, false);
  assert.equal(blockedReload.reason, 'strict_volatile');
  assert.equal(kernel3.getBundleSnapshot(), null);

  // Passphrase unlock works under strict volatile-only mode (via status.pw_wrapped_keys!) without writing to IDB!
  const unlocked = await pqcUnlockVault('alice', 'Alice-PQC-Vault-Secret!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel3,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(unlocked.unlocked, true);
  assert.equal(unlocked.reload_persisted, false);
  assert.equal(idb.dump().size, 0, 'Strict volatile mode must NEVER write to IDB on unlock');
  assert.deepEqual(kernel3.getBundleSnapshot(), originalSeeds);

  // Disable strict volatile mode, unlock again -> reload wrap re-created, then logout wipes everything!
  await setStrictVolatileMode(false, { origin: server.origin, fetchFn: server.fetchFn, idbFactory: idb, storage });
  const relocked = await pqcUnlockVault('alice', 'Alice-PQC-Vault-Secret!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel3,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(relocked.reload_persisted, true);
  assert.equal(idb.dump().size, 2);

  await pqcWipeVaultOnLogout({
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel3,
    idbFactory: idb,
  });
  assert.equal(idb.dump().size, 0, 'Logout must wipe IDB');
  assert.equal(kernel3.getBundleSnapshot(), null, 'Logout must zeroize kernel Worker bundle');
});

test('password change, 2-step signed recovery (preserving bundle!), identity rotation, and keyless vault enrollment', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const kernel = createMockKernelPort();

  // 1. Keyless OIDC user enrolls vault via POST /api/cloud-auth/enroll-vault
  const keylessUserId = 'u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  server.seedKeylessUser('dana', keylessUserId);
  const enrolled = await pqcEnrollVault(keylessUserId, 'Dana-Initial-Pass!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(enrolled.vault.unlocked, true);
  const originalSeeds = kernel.getBundleSnapshot();
  const recoveryKey = enrolled.recovery_key_display;

  // 2. Password change preserves underlying 96-byte UserSecretBundle
  await pqcChangePassword('dana', 'Dana-Initial-Pass!', 'Dana-Second-Pass!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  await pqcCloudLogin('dana', 'Dana-Second-Pass!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.deepEqual(kernel.getBundleSnapshot(), originalSeeds, 'Password change must preserve exact UserSecretBundle');

  // 3. 2-step signed recovery works EVEN AFTER password change (original recovery_salt preserved!)
  await pqcRecoverPassword('dana', recoveryKey, 'Dana-Recovered-Pass!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
  });
  assert.equal(kernel.getBundleSnapshot(), null, 'Recovery must lock/zeroize current volatile bundle');
  await pqcCloudLogin('dana', 'Dana-Recovered-Pass!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.deepEqual(kernel.getBundleSnapshot(), originalSeeds, '2-step recovery must preserve exact UserSecretBundle');

  // 4. Separate identity key rotation generates brand-new ML-KEM-1024 + ML-DSA-87 seeds & bumps key_version to 2!
  const rotated = await pqcRotateIdentity('dana', 'Dana-Recovered-Pass!', recoveryKey, {
    origin: server.origin,
    fetchFn: server.fetchFn,
    kernelPort: kernel,
    idbFactory: idb,
    storage,
    idleLockMs: 0,
  });
  assert.equal(rotated.new_key_version, 2);
  const rotatedSeeds = kernel.getBundleSnapshot();
  assert.equal(rotatedSeeds.byteLength, 96);
  assert.notDeepEqual(rotatedSeeds, originalSeeds, 'Identity rotation must replace ML-KEM + ML-DSA seeds');
});

test('client-side RFC 9964 Service Account keypair generation and empty-context ML-DSA-87 JWS signing', async () => {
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
});
