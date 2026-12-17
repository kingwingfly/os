import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  CLOUD_SESSION_BINDING_KEY,
  PENDING_CLOUD_ATTACH_KEY,
  validateExplicitCloudScope,
  attachPendingCloudHandoff,
  normalizePersistentVolumeUuid,
  saveCloudSessionBinding,
  loadCloudSessionBinding,
  clearCloudSessionBinding,
  clearCloudSessionBindingsMatchingCloudIdentity,
  clearAllCloudSessionBindings,
  restorePersistedCloudSession,
} from '../web/cloud-session-binding.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function createMockStorage() {
  const map = new Map();
  return {
    getItem: key => (map.has(key) ? map.get(key) : null),
    setItem: (key, val) => { map.set(key, String(val)); },
    removeItem: key => { map.delete(key); },
    clear: () => map.clear(),
    _map: map,
  };
}

const SAMPLE_SCOPE = {
  cloud_fs: true,
  devices: ['archive'],
  containers: false,
  relay: true,
  volumes: false,
  volume_ids: [],
  volumes_ro: false,
};

test('#156: save/load scopes bindings strictly to (origin, persistent volume_uuid, local_uid) and stores zero secrets', () => {
  const storage = createMockStorage();

  assert.equal(normalizePersistentVolumeUuid('ephemeral'), null);
  assert.equal(normalizePersistentVolumeUuid(''), null);
  assert.equal(normalizePersistentVolumeUuid('vol-uuid-1'), 'vol-uuid-1');

  // Ephemeral roots and guest cloud users are rejected.
  assert.equal(
    saveCloudSessionBinding({
      origin: 'https://pubdev.louisfly.icu',
      volumeUuid: 'ephemeral',
      localUid: 0,
      cloudUser: 'louis',
      cloudUid: 1001,
      userId: 'u-0132d8826a1baa20a54e980b5fd03e86',
      scope: SAMPLE_SCOPE,
    }, storage),
    false,
  );
  assert.equal(
    saveCloudSessionBinding({
      origin: 'https://pubdev.louisfly.icu',
      volumeUuid: 'vol-root-1',
      localUid: 0,
      cloudUser: 'guest',
      cloudUid: 65534,
      scope: SAMPLE_SCOPE,
    }, storage),
    false,
  );

  // Save with extra secret-like keys -> stripped from persisted storage.
  assert.equal(
    saveCloudSessionBinding({
      origin: 'https://pubdev.louisfly.icu/',
      volumeUuid: 'vol-root-1',
      localUid: 0,
      cloudUser: 'louis',
      cloudUid: 1001,
      cloudGid: 1001,
      cloudGroups: [1001, 100],
      userId: 'u-0132d8826a1baa20a54e980b5fd03e86',
      scope: SAMPLE_SCOPE,
      password: 'never-store-this-password',
      token: 'never-store-this-token',
      ml_dsa_87_seed_b64: 'never-store-this-seed',
    }, storage),
    true,
  );

  const raw = storage.getItem(CLOUD_SESSION_BINDING_KEY);
  assert.ok(raw);
  assert.ok(!raw.includes('never-store-this'));

  // Exact match loads cleanly.
  const loaded = loadCloudSessionBinding(
    { origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 0 },
    storage,
  );
  assert.equal(loaded.cloud_user, 'louis');
  assert.equal(loaded.cloud_uid, 1001);
  assert.equal(loaded.user_id, 'u-0132d8826a1baa20a54e980b5fd03e86');
  assert.deepEqual(loaded.scope, SAMPLE_SCOPE);

  // Different local_uid (Codex H7), different volume_uuid (factory reset), or different origin fail closed.
  assert.equal(
    loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 60001 }, storage),
    null,
  );
  assert.equal(
    loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-after-reset', localUid: 0 }, storage),
    null,
  );
  assert.equal(
    loadCloudSessionBinding({ origin: 'http://127.0.0.1:8787', volumeUuid: 'vol-root-1', localUid: 0 }, storage),
    null,
  );

  // Clearing one local user does not disturb another local user's binding.
  assert.equal(
    saveCloudSessionBinding({
      origin: 'https://pubdev.louisfly.icu',
      volumeUuid: 'vol-root-1',
      localUid: 60001,
      cloudUser: 'alice',
      cloudUid: 1002,
      userId: 'u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      scope: SAMPLE_SCOPE,
    }, storage),
    true,
  );
  clearCloudSessionBinding({ volumeUuid: 'vol-root-1', localUid: 0 }, storage);
  assert.equal(
    loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 0 }, storage),
    null,
  );
  assert.equal(
    loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 60001 }, storage)?.cloud_user,
    'alice',
  );

  // Matching cloud identity cleanup clears only the logged-out cloud account.
  clearCloudSessionBindingsMatchingCloudIdentity({ cloudUid: 1002 }, storage);
  assert.equal(storage.getItem(CLOUD_SESSION_BINDING_KEY), null);
});

test('#156: restorePersistedCloudSession seamlessly re-attaches kernel Cloud session and unlocks PQC vault after reboot', async () => {
  const storage = createMockStorage();
  saveCloudSessionBinding({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    localUid: 0,
    cloudUser: 'louis',
    cloudUid: 1001,
    cloudGid: 1001,
    cloudGroups: [1001],
    userId: 'u-0132d8826a1baa20a54e980b5fd03e86',
    scope: SAMPLE_SCOPE,
  }, storage);

  const calls = [];
  const res = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: true,
    isStrictVolatile: () => false,
    getVaultStatus: async () => ({ lockEpoch: 3, unlocked: false }),
    getCloudStatus: async () => ({ signed_in: false, local_uid: 0 }),
    fetchCloudAuthStatus: async ({ origin }) => {
      calls.push(['status', origin]);
      return {
        signed_in: true,
        cloud_user: 'louis',
        uid: 1001,
        gid: 1001,
        groups: [1001, 100],
        user_id: 'u-0132d8826a1baa20a54e980b5fd03e86',
        keyless: false,
      };
    },
    attachCloudKernel: async args => {
      calls.push(['attach', args]);
      return { signed_in: true, cloud_user: args.cloudUser, cloud_uid: args.cloudUid, local_uid: 0, scope: args.scope };
    },
    restoreVault: async args => {
      calls.push(['vault', args]);
      return { unlocked: true, workerAck: true };
    },
  });

  assert.equal(res.restored, true);
  assert.equal(res.status.signed_in, true);
  assert.equal(res.status.cloud_user, 'louis');
  assert.equal(res.vault.unlocked, true);
  assert.deepEqual(calls.map(c => c[0]), ['status', 'attach', 'vault']);
  assert.equal(calls[2][1].expectedUserId, 'u-0132d8826a1baa20a54e980b5fd03e86');
  assert.equal(calls[2][1].expectedUid, 1001);
});

test('#156: offline boot preserves binding with zero network calls; expired or mismatched session clears stale binding', async () => {
  const storage = createMockStorage();
  saveCloudSessionBinding({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    localUid: 0,
    cloudUser: 'louis',
    cloudUid: 1001,
    userId: 'u-0132d8826a1baa20a54e980b5fd03e86',
    scope: SAMPLE_SCOPE,
  }, storage);

  // Offline boot -> zero network requests, binding kept for later reconnect.
  let fetchCount = 0;
  const offlineRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: false,
    fetchCloudAuthStatus: async () => { fetchCount++; return null; },
    attachCloudKernel: async () => { throw new Error('must not attach offline'); },
  });
  assert.equal(offlineRes.restored, false);
  assert.equal(offlineRes.reason, 'offline');
  assert.equal(fetchCount, 0);
  assert.ok(loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 0 }, storage));

  // Transient network error -> binding still preserved.
  const netErrRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: true,
    fetchCloudAuthStatus: async () => { throw new TypeError('Failed to fetch'); },
    attachCloudKernel: async () => { throw new Error('must not attach on network error'); },
  });
  assert.equal(netErrRes.restored, false);
  assert.equal(netErrRes.reason, 'network_error');
  assert.ok(loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 0 }, storage));

  // Expired server session (`signed_in: false`) -> binding cleared cleanly.
  const expiredRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: true,
    fetchCloudAuthStatus: async () => ({ signed_in: false, cloud_user: null, uid: 65534 }),
    attachCloudKernel: async () => { throw new Error('must not attach expired session'); },
  });
  assert.equal(expiredRes.restored, false);
  assert.equal(expiredRes.reason, 'session_expired_or_mismatch');
  assert.equal(loadCloudSessionBinding({ origin: 'https://pubdev.louisfly.icu', volumeUuid: 'vol-root-1', localUid: 0 }, storage), null);
});

test('#156: strict volatile mode wipes all bindings, and mid-flight lock/local_uid switch aborts attach', async () => {
  const storage = createMockStorage();
  saveCloudSessionBinding({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    localUid: 0,
    cloudUser: 'louis',
    cloudUid: 1001,
    userId: 'u-0132d8826a1baa20a54e980b5fd03e86',
    scope: SAMPLE_SCOPE,
  }, storage);

  // Mid-flight local_uid switch aborts BEFORE attachCloudKernel.
  let attachedCalled = false;
  const switchedRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: true,
    getVaultStatus: async () => ({ lockEpoch: 2 }),
    getCloudStatus: async () => ({ signed_in: false, local_uid: 60001 }),
    fetchCloudAuthStatus: async () => ({
      signed_in: true,
      cloud_user: 'louis',
      uid: 1001,
      user_id: 'u-0132d8826a1baa20a54e980b5fd03e86',
    }),
    attachCloudKernel: async () => { attachedCalled = true; return { signed_in: true }; },
  });
  assert.equal(switchedRes.restored, false);
  assert.equal(switchedRes.reason, 'local_user_changed');
  assert.equal(attachedCalled, false);

  // Mid-flight vault lock aborts BEFORE attachCloudKernel.
  let lockReads = 0;
  const lockedRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    online: true,
    getVaultStatus: async () => ({ lockEpoch: ++lockReads }),
    getCloudStatus: async () => ({ signed_in: false, local_uid: 0 }),
    fetchCloudAuthStatus: async () => ({
      signed_in: true,
      cloud_user: 'louis',
      uid: 1001,
      user_id: 'u-0132d8826a1baa20a54e980b5fd03e86',
    }),
    attachCloudKernel: async () => { attachedCalled = true; return { signed_in: true }; },
  });
  assert.equal(lockedRes.restored, false);
  assert.equal(lockedRes.reason, 'vault_locked_mid_restore');
  assert.equal(attachedCalled, false);

  // Strict volatile mode wipes all bindings immediately.
  const strictRes = await restorePersistedCloudSession({
    origin: 'https://pubdev.louisfly.icu',
    volumeUuid: 'vol-root-1',
    currentCloudStatus: { signed_in: false, local_uid: 0 },
    storage,
    isStrictVolatile: () => true,
    fetchCloudAuthStatus: async () => { throw new Error('must not fetch in strict volatile mode'); },
    attachCloudKernel: async () => { throw new Error('must not attach in strict volatile mode'); },
  });
  assert.equal(strictRes.restored, false);
  assert.equal(strictRes.reason, 'strict_volatile');
  assert.equal(storage.getItem(CLOUD_SESSION_BINDING_KEY), null);
  clearAllCloudSessionBindings(storage);
});

test('#156: web/app.js wires persistent binding save, clear, and verified reboot auto-restore', async () => {
  const appSrc = await readFile(join(REPO_ROOT, 'web/app.js'), 'utf8');
  assert.ok(appSrc.includes("from './cloud-session-binding.js'"));
  assert.ok(appSrc.includes('restorePersistedCloudSession('));
  assert.ok(appSrc.includes('persistCurrentCloudBinding('));
  assert.ok(appSrc.includes('clearCurrentCloudBinding('));
  assert.ok(appSrc.includes('clearAllCloudSessionBindings('));
});

test('P0 UX: validateExplicitCloudScope allows Volumes with empty volume_ids across all 3 sign-in UIs', async () => {
  // Ticking Volumes without pinning specific volume_ids must succeed (no Catch-22 for first-time users).
  const emptyList = validateExplicitCloudScope({ volumes: true, volume_ids: [] });
  assert.deepEqual(emptyList, { volumes: true, volume_ids: [] });

  const omittedList = validateExplicitCloudScope({ volumes: true });
  assert.deepEqual(omittedList, { volumes: true, volume_ids: [] });

  const trimmedList = validateExplicitCloudScope({ volumes: true, volume_ids: [' vol-a ', '', '  ', 'vol-b'] });
  assert.deepEqual(trimmedList, { volumes: true, volume_ids: ['vol-a', 'vol-b'] });

  // Non-empty volume_ids when volumes !== true must still fail closed.
  assert.throws(
    () => validateExplicitCloudScope({ volumes: false, volume_ids: ['vol-a'] }),
    /require Cloud volume access/,
  );
  assert.throws(
    () => validateExplicitCloudScope({ volumes: true, volume_ids: [123] }),
    /must be strings/,
  );
  // Registry scope still requires explicit registry_repos.
  assert.throws(
    () => validateExplicitCloudScope({ registry_pull: true, registry_repos: [] }),
    /explicit registry_repos/,
  );
  assert.deepEqual(
    validateExplicitCloudScope({ registry_pull: true, registry_repos: ['org/app'] }),
    { registry_pull: true, registry_repos: ['org/app'] },
  );

  // All 3 Cloud Sign-In UIs (desktop app, shell-session, greeter) share validateExplicitCloudScope.
  const [appSrc, shellSrc, greeterSrc] = await Promise.all([
    readFile(join(REPO_ROOT, 'web/app.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/shell-session.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/greeter.js'), 'utf8'),
  ]);
  assert.ok(appSrc.includes('validateExplicitCloudScope('));
  assert.ok(shellSrc.includes('validateExplicitCloudScope'));
  assert.ok(shellSrc.includes('attachPendingCloudHandoff('));
  assert.ok(greeterSrc.includes('validateExplicitCloudScope('));
});

test('P0 UX: attachPendingCloudHandoff preserves pending storage on error, surfaces retry/dismiss, and clears on success', async () => {
  const storage = createMockStorage();
  const payload = {
    cloudUser: 'louis',
    cloudUid: 1001,
    cloudGid: 1001,
    cloudGroups: [1001],
    scope: { cloud_fs: true, volumes: true, volume_ids: [] },
  };
  storage.setItem(PENDING_CLOUD_ATTACH_KEY, JSON.stringify(payload));

  // Transient failure preserves sessionStorage entry so user can Retry, and reports retryable: true.
  const events = [];
  let dismissFn = null;
  const failRes = await attachPendingCloudHandoff({
    storage,
    attachCloudKernel: async () => { throw new Error('network down'); },
    onConnecting: p => events.push(['connecting', p.cloudUser]),
    onError: (err, meta) => {
      events.push(['error', err.message, meta.retryable]);
      dismissFn = meta.dismiss;
    },
  });
  assert.equal(failRes.handled, true);
  assert.equal(failRes.attached, false);
  assert.ok(storage.getItem(PENDING_CLOUD_ATTACH_KEY), 'pending handoff must be preserved for Retry');
  assert.deepEqual(events, [['connecting', 'louis'], ['error', 'network down', true]]);

  // Retry succeeds and clears sessionStorage cleanly.
  let successStatus = null;
  const okRes = await attachPendingCloudHandoff({
    storage,
    attachCloudKernel: async args => ({ signed_in: true, cloud_user: args.cloudUser, scope: args.scope }),
    onSuccess: (_p, status) => { successStatus = status; },
  });
  assert.equal(okRes.handled, true);
  assert.equal(okRes.attached, true);
  assert.equal(successStatus?.signed_in, true);
  assert.equal(storage.getItem(PENDING_CLOUD_ATTACH_KEY), null, 'pending handoff must be cleared after attach');

  // Dismiss removes preserved handoff cleanly.
  storage.setItem(PENDING_CLOUD_ATTACH_KEY, JSON.stringify(payload));
  dismissFn();
  assert.equal(storage.getItem(PENDING_CLOUD_ATTACH_KEY), null);

  // Malformed JSON handoff clears storage and surfaces non-retryable error instead of failing silently.
  storage.setItem(PENDING_CLOUD_ATTACH_KEY, '{bad-json');
  let badMeta = null;
  const badRes = await attachPendingCloudHandoff({
    storage,
    attachCloudKernel: async () => { throw new Error('should not call'); },
    onError: (_err, meta) => { badMeta = meta; },
  });
  assert.equal(badRes.handled, true);
  assert.equal(badRes.attached, false);
  assert.equal(badMeta?.retryable, false);
  assert.equal(storage.getItem(PENDING_CLOUD_ATTACH_KEY), null);

  // Codex P0: Failed handoff binds to initiating (localUid, volumeUuid, lockEpoch) and MUST NOT
  // replay across a local account switch, factory reset, or vault lock.
  storage.setItem(PENDING_CLOUD_ATTACH_KEY, JSON.stringify(payload));
  let curIdentity = { localUid: 60001, volumeUuid: 'vol-root-1', lockEpoch: 2 };
  const firstFail = await attachPendingCloudHandoff({
    storage,
    getIdentity: async () => curIdentity,
    attachCloudKernel: async () => { throw new Error('temporary 503'); },
  });
  assert.equal(firstFail.attached, false);
  const retained = JSON.parse(storage.getItem(PENDING_CLOUD_ATTACH_KEY));
  assert.equal(retained.localUid, 60001);
  assert.equal(retained.volumeUuid, 'vol-root-1');
  assert.equal(retained.lockEpoch, 2);

  // Switch local user -> retry MUST abort, clear storage, and never call attachCloudKernel!
  curIdentity = { localUid: 60002, volumeUuid: 'vol-root-1', lockEpoch: 2 };
  let replayCalled = false;
  let mismatchReason = null;
  const switchRes = await attachPendingCloudHandoff({
    storage,
    getIdentity: async () => curIdentity,
    attachCloudKernel: async () => { replayCalled = true; return { signed_in: true }; },
    onIdentityMismatch: reason => { mismatchReason = reason; },
  });
  assert.equal(replayCalled, false);
  assert.equal(switchRes.attached, false);
  assert.equal(switchRes.reason, 'local_user_changed');
  assert.equal(mismatchReason, 'local_user_changed');
  assert.equal(storage.getItem(PENDING_CLOUD_ATTACH_KEY), null);

  // Codex P1: Failing onSuccess after successful kernel attach MUST NOT offer a dead Retry button.
  storage.setItem(PENDING_CLOUD_ATTACH_KEY, JSON.stringify(payload));
  let postErrMeta = null;
  const postFail = await attachPendingCloudHandoff({
    storage,
    attachCloudKernel: async args => ({ signed_in: true, cloud_user: args.cloudUser, scope: args.scope }),
    onSuccess: async () => { throw new Error('binding storage quota exceeded'); },
    onError: (_err, meta) => { postErrMeta = meta; },
  });
  assert.equal(postFail.attached, true);
  assert.equal(postErrMeta?.retryable, false, 'post-attach onSuccess failure must not offer Retry after storage was cleared');
  assert.equal(postErrMeta?.attached, true);
  assert.equal(storage.getItem(PENDING_CLOUD_ATTACH_KEY), null);
});
