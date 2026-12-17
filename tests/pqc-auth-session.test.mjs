// PQC Cloud Auth session lifecycle, reload restore, cross-tab BroadcastChannel sync, and lock/logout ordering tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  ROOT_USER_ID,
  loadPqcAuth,
  pqcBootstrapRoot,
  pqcCloudRegister,
  pqcCloudLogin,
  pqcUnlockVault,
  pqcLockVault,
  pqcChangePassword,
  pqcRotateIdentity,
  restoreVaultOnReload,
  setStrictVolatileMode,
  handleVaultSessionInvalidatedEvent,
} from '../web/pqc-auth-client.js';
import {
  createVaultHost,
  createKernelRemoteSyncHandler,
  executeKernelCloudSignOut,
} from '../web/kernel/vault-host.js';
import {
  showOneTimeSecretDialog,
  dismissOneTimeSecretDialogs,
} from '../web/pqc-bootstrap-modal.js';
import {
  REPO_ROOT,
  createMockIdbFactory,
  createMockStorage,
  createMockBroadcastHub,
  createRealVaultKernelPort,
  makeResponse,
  createMockCloudAuthServer,
} from './support/pqc-auth-fixtures.mjs';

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
