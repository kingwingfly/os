// PQC strict volatile mode, vault custody guards, transient zeroization, epoch fences, and Worker origin pinning tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  loadPqcAuth,
  decodeBase64Url,
  pqcBootstrapRoot,
  pqcCloudRegister,
  pqcCloudLogin,
  pqcUnlockVault,
  pqcLockVault,
  restoreVaultOnReload,
  setStrictVolatileMode,
  isStrictVolatileMode,
  handleVaultSessionInvalidatedEvent,
} from '../web/pqc-auth-client.js';
import { createVaultHost, createKernelRemoteSyncHandler } from '../web/kernel/vault-host.js';
import { dismissOneTimeSecretDialogs } from '../web/pqc-bootstrap-modal.js';
import {
  REPO_ROOT,
  createMockIdbFactory,
  createMockStorage,
  createMockBroadcastHub,
  assertNoSeedMaterial,
  createRealVaultKernelPort,
  makeResponse,
  createMockCloudAuthServer,
} from './support/pqc-auth-fixtures.mjs';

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
