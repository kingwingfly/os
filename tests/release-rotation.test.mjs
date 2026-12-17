// Dual-signed trust rotation chains, min_release_seq floors, zero-network rollback, and idempotent rotation tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import {
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  createOfflineInstaller,
  createOfflineSwHandler,
  decodeBase64UrlStrict,
  encodeBase64Url,
  verifyTrustRotationV3,
} from '../web/kernel/offline-installer.js';
import {
  pqc,
  sha384,
  signDetachedV4,
  makeTrustV3,
  makeDualSignedRotation,
  getReleaseTestKeys,
  nextReleaseTestSeq,
  buildMemoryStores,
  makeSignedReleaseV3Bundle,
  makeMemoryCachesApi,
} from './support/release-fixtures.mjs';

const {
  ROOT_ML_1,
  ROOT_ML_2,
  ROOT_SLH_1,
  ROOT_SLH_2,
  REL_KEY_A,
  REL_KEY_B,
  REL_KEY_C,
  ATTACKER_ML,
  ATTACKER_SLH,
} = getReleaseTestKeys();

test('Dual-signed os.trust.rotation.v3 chains epoch 1 -> 2 -> 3 over exact raw bytes and rejects all downgrade/single-sig/tamper attacks', async () => {
  // Use pretty-printed non-compact JSON for epoch 1 & 2 to prove exact raw bytes (NEVER re-serialized) are hashed!
  const t1 = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B],
    revoked: [],
    pretty: true,
  });
  const t2 = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1, ROOT_ML_2],
    rootSlh: [ROOT_SLH_1, ROOT_SLH_2],
    releaseKeys: [REL_KEY_A, REL_KEY_B, REL_KEY_C],
    revoked: [REL_KEY_A.id],
    pretty: true,
  });
  const t3 = makeTrustV3({
    epoch: 3,
    minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_2],
    rootSlh: [ROOT_SLH_2],
    releaseKeys: [REL_KEY_B, REL_KEY_C],
    revoked: [REL_KEY_A.id, ROOT_ML_1.id, ROOT_SLH_1.id],
    pretty: false,
  });

  // Chain epoch 1 -> 2 (signed by ROOT_ML_1 + ROOT_SLH_1)
  const rot12 = makeDualSignedRotation({
    prevRawBytes: t1.rawBytes,
    nextRawBytes: t2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  const step2 = await verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, rot12.signature, { pqc });
  assert.equal(step2.trust.epoch, 2);
  assert.equal(step2.trust.min_release_seq, 2);
  assert.deepEqual(step2.trust.revoked, [REL_KEY_A.id]);
  assert.deepEqual(Buffer.from(step2.rawTrustBytes), t2.rawBytes);

  // Chain epoch 2 -> 3 (signed by rotated ROOT_ML_2 + ROOT_SLH_2 over exact pretty raw bytes from step2!)
  const rot23 = makeDualSignedRotation({
    prevRawBytes: step2.rawTrustBytes,
    nextRawBytes: t3.rawBytes,
    epoch: 3,
    rootMldsaKey: ROOT_ML_2,
    rootSlhKey: ROOT_SLH_2,
  });
  const step3 = await verifyTrustRotationV3(step2.rawTrustBytes, step2.trust, rot23.payloadBytes, rot23.signature, { pqc });
  assert.equal(step3.trust.epoch, 3);
  assert.equal(step3.trust.min_release_seq, 5);
  assert.ok(step3.trust.revoked.includes(REL_KEY_A.id));
  assert.ok(step3.trust.revoked.includes(ROOT_ML_1.id));
  assert.ok(step3.trust.revoked.includes(ROOT_SLH_1.id));

  // Single-signed rotation (only ML-DSA-87 valid, SLH-DSA-SHA2-256s missing or forged) -> REJECTED!
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, {
      format: 'os.rotation-signatures',
      version: 3,
      mldsa: rot12.signature.mldsa,
    }, { pqc }),
    /Missing required field 'slh'/,
  );
  const badSlhSig = structuredClone(rot12.signature);
  badSlhSig.slh = signDetachedV4(ATTACKER_SLH, SIGNING_DOMAIN_TRUST_ROTATION_V3, rot12.payloadBytes);
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, badSlhSig, { pqc }),
    /not trusted/,
  );
  const corruptedSlh = structuredClone(rot12.signature);
  const slhRaw = decodeBase64UrlStrict(corruptedSlh.slh.signature, 29792);
  slhRaw[0] ^= 0x01;
  corruptedSlh.slh.signature = encodeBase64Url(slhRaw);
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, corruptedSlh, { pqc }),
    /Invalid slh-dsa-sha2-256s signature/,
  );

  // Single-signed rotation (only SLH-DSA-SHA2-256s valid, ML-DSA-87 missing or forged) -> REJECTED!
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, {
      format: 'os.rotation-signatures',
      version: 3,
      slh: rot12.signature.slh,
    }, { pqc }),
    /Missing required field 'mldsa'/,
  );
  const corruptedMl = structuredClone(rot12.signature);
  const mlRaw = decodeBase64UrlStrict(corruptedMl.mldsa.signature, 4627);
  mlRaw[0] ^= 0x80;
  corruptedMl.mldsa.signature = encodeBase64Url(mlRaw);
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, corruptedMl, { pqc }),
    /Invalid ml-dsa-87 signature/,
  );

  // Release key attempting to sign root rotation -> REJECTED!
  const relAsRoot = structuredClone(rot12.signature);
  relAsRoot.mldsa = signDetachedV4(REL_KEY_A, SIGNING_DOMAIN_TRUST_ROTATION_V3, rot12.payloadBytes);
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, relAsRoot, { pqc }),
    /not trusted/,
  );

  // Wrong domain on rotation signatures -> REJECTED!
  const wrongDomainRot = makeDualSignedRotation({
    prevRawBytes: t1.rawBytes,
    nextRawBytes: t2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
    domain: SIGNING_DOMAIN_RELEASE_V3,
  });
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, wrongDomainRot.payloadBytes, wrongDomainRot.signature, { pqc }),
    /Invalid ml-dsa-87 signature/,
  );

  // Re-serialized compact JSON previous_trust_sha384 fails against stored pretty raw bytes!
  const compactT1Bytes = Buffer.from(JSON.stringify(t1.trust), 'utf8');
  assert.notEqual(sha384(compactT1Bytes), sha384(t1.rawBytes));
  const wrongPrevShaRot = makeDualSignedRotation({
    prevRawBytes: compactT1Bytes,
    nextRawBytes: t2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, wrongPrevShaRot.payloadBytes, wrongPrevShaRot.signature, { pqc }),
    /previous_trust_sha384 mismatch/,
  );

  // Epoch rollback (replaying epoch 2 when at epoch 2, or epoch 1 when at epoch 2) -> REJECTED!
  await assert.rejects(
    verifyTrustRotationV3(step2.rawTrustBytes, step2.trust, rot12.payloadBytes, rot12.signature, { pqc }),
    /epoch mismatch/,
  );
  // Epoch skip (epoch 1 -> 3) -> REJECTED!
  const skipRot = makeDualSignedRotation({
    prevRawBytes: t1.rawBytes,
    nextRawBytes: t3.rawBytes,
    epoch: 3,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, skipRot.payloadBytes, skipRot.signature, { pqc }),
    /epoch mismatch/,
  );

  // min_release_seq downgrade (2 -> 1) -> REJECTED!
  const downgradeSeqTrust = makeTrustV3({
    epoch: 3,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_2],
    rootSlh: [ROOT_SLH_2],
    releaseKeys: [REL_KEY_B],
    revoked: [REL_KEY_A.id],
  });
  const downgradeSeqRot = makeDualSignedRotation({
    prevRawBytes: step2.rawTrustBytes,
    nextRawBytes: downgradeSeqTrust.rawBytes,
    epoch: 3,
    rootMldsaKey: ROOT_ML_2,
    rootSlhKey: ROOT_SLH_2,
  });
  await assert.rejects(
    verifyTrustRotationV3(step2.rawTrustBytes, step2.trust, downgradeSeqRot.payloadBytes, downgradeSeqRot.signature, { pqc }),
    /min_release_seq downgrade/,
  );

  // Revoked-key drop (dropping REL_KEY_A from revoked list) -> REJECTED!
  const droppedRevokedTrust = makeTrustV3({
    epoch: 3,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_2],
    rootSlh: [ROOT_SLH_2],
    releaseKeys: [REL_KEY_A, REL_KEY_B],
    revoked: [],
  });
  const droppedRevokedRot = makeDualSignedRotation({
    prevRawBytes: step2.rawTrustBytes,
    nextRawBytes: droppedRevokedTrust.rawBytes,
    epoch: 3,
    rootMldsaKey: ROOT_ML_2,
    rootSlhKey: ROOT_SLH_2,
  });
  await assert.rejects(
    verifyTrustRotationV3(step2.rawTrustBytes, step2.trust, droppedRevokedRot.payloadBytes, droppedRevokedRot.signature, { pqc }),
    /dropped revoked key/,
  );

  // Unknown field in rotation payload or rotation-signatures -> REJECTED!
  const extraFieldRot = makeDualSignedRotation({
    prevRawBytes: t1.rawBytes,
    nextRawBytes: t2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
    mutatePayload: p => { p.extra = 'nope'; },
  });
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, extraFieldRot.payloadBytes, extraFieldRot.signature, { pqc }),
    /Unknown field/,
  );
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, t1.trust, rot12.payloadBytes, { ...rot12.signature, extra: 1 }, { pqc }),
    /Unknown field/,
  );
});

test('F2-01 + H9/B6: unsigned /boot/entries revocation & min_release_seq injection are REJECTED; dual-signed os.trust.rotation.v3 chains 1 -> 2 -> 3 cleanly', async () => {
  const trustE1 = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B],
    revoked: [],
    pretty: true,
  });
  const trustE2 = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1, ROOT_ML_2],
    rootSlh: [ROOT_SLH_1, ROOT_SLH_2],
    releaseKeys: [REL_KEY_A, REL_KEY_B, REL_KEY_C],
    revoked: [REL_KEY_A.id],
    pretty: true,
  });
  const trustE3 = makeTrustV3({
    epoch: 3,
    minReleaseSeq: 3,
    rootMldsa: [ROOT_ML_2],
    rootSlh: [ROOT_SLH_2],
    releaseKeys: [REL_KEY_B, REL_KEY_C],
    revoked: [REL_KEY_A.id, ROOT_ML_1.id, ROOT_SLH_1.id],
    pretty: false,
  });

  const rot12 = makeDualSignedRotation({
    prevRawBytes: trustE1.rawBytes,
    nextRawBytes: trustE2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  const rot23 = makeDualSignedRotation({
    prevRawBytes: trustE2.rawBytes,
    nextRawBytes: trustE3.rawBytes,
    epoch: 3,
    rootMldsaKey: ROOT_ML_2,
    rootSlhKey: ROOT_SLH_2,
  });

  const rel1 = makeSignedReleaseV3Bundle('rel-1', { releaseKey: REL_KEY_A, trustPack: trustE1, releaseSeq: 1 });
  const rel2 = makeSignedReleaseV3Bundle('rel-2', { releaseKey: REL_KEY_B, trustPack: trustE1, releaseSeq: 2 });
  const relDowngrade = makeSignedReleaseV3Bundle('rel-old', { releaseKey: REL_KEY_B, trustPack: trustE1, releaseSeq: 1 });
  const relUnsequenced = makeSignedReleaseV3Bundle('rel-unseq', { releaseKey: REL_KEY_B, trustPack: trustE1 });

  // Attacker injects unsigned new key in /boot/entries
  const trustAttacker = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B, ATTACKER_ML],
    revoked: [],
  });
  const relAttacker = makeSignedReleaseV3Bundle('rel-evil', { releaseKey: ATTACKER_ML, trustPack: trustAttacker, releaseSeq: 3 });

  // Rotated release signed by newly-added REL_KEY_C under epoch 2 -> 3
  const rel3Rotated = makeSignedReleaseV3Bundle('rel-rot-3', {
    releaseKey: REL_KEY_C,
    trustPack: trustE3,
    releaseSeq: 3,
    trustRotations: [rot23],
  });

  const stores = buildMemoryStores();
  let activeRoutes = rel1.routes;
  let online = true;
  const origin = 'https://os.test';

  const networkFetch = async url => {
    if (!online) throw new Error('offline');
    const rawUrl = typeof url === 'string' ? url : url.url;
    const path = new URL(rawUrl, origin).pathname;
    const buf = activeRoutes.get(path);
    return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
  };

  const swFetch = createOfflineSwHandler({
    stateStore: stores.stateStore,
    opfs: stores.opfs,
    cachesApi: makeMemoryCachesApi(stores.cacheStore),
    fetchFn: networkFetch,
    origin,
  });

  const installer = createOfflineInstaller({
    ...stores,
    fetch: async (url, init) => swFetch(new Request(new URL(url, origin), init)),
  });

  // 1. Install rel1 (seq 1, signed by REL_KEY_A) and boot healthy.
  await installer.install(rel1.releaseId);
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(rel1.releaseId);

  // 2. Unanchored attacker key in /boot/entries MUST be rejected!
  activeRoutes = relAttacker.routes;
  await assert.rejects(installer.install(relAttacker.releaseId), /503|Unsigned trust mutation|not trusted/i);
  assert.equal((await installer.getState()).trustRoot.trust.epoch, 1);

  // 3. CRITICAL (Opus H9 / Codex B6): Unsigned `/boot/entries` revocation DoS injection MUST BE REJECTED
  //    AND MUST NOT mutate stored IDB `trustRoot`!
  const unsignedRevokeTrust = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B],
    revoked: [REL_KEY_A.id],
  });
  activeRoutes = new Map([
    ['/boot/entries', Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: rel1.releaseId,
      protocol: 2,
      schema: 11,
      trust: unsignedRevokeTrust.trust,
      trust_b64: unsignedRevokeTrust.rawB64,
    }))],
  ]);
  const h9Res = await swFetch(new Request(`${origin}/boot/entries`));
  assert.equal(h9Res.status, 503, 'SW must reject unsigned /boot/entries revocation injection');
  assert.match(await h9Res.text(), /Unsigned trust mutation rejected/);
  // Anchored trustRoot MUST remain completely untouched (REL_KEY_A still NOT revoked)!
  assert.deepEqual((await installer.getState()).trustRoot.trust.revoked, []);
  assert.equal((await installer.getState()).trustRoot.trust.epoch, 1);

  // Unsigned min_release_seq DoS injection in /boot/entries MUST ALSO be rejected!
  activeRoutes = new Map([
    ['/boot/entries', Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: rel1.releaseId,
      protocol: 2,
      schema: 11,
      min_release_seq: 999999,
      trust: trustE1.trust,
      trust_b64: trustE1.rawB64,
    }))],
  ]);
  const h9SeqRes = await swFetch(new Request(`${origin}/boot/entries`));
  assert.equal(h9SeqRes.status, 503);
  assert.equal((await installer.getState()).trustRoot.minReleaseSeq, 1);

  // 4. Install rel2 (seq 2, signed by REL_KEY_B). Previous = rel1 (signed by REL_KEY_A).
  activeRoutes = rel2.routes;
  await installer.install(rel2.releaseId);
  assert.equal((await installer.getState()).previous, rel1.releaseId);

  // 5. Downgrade below minReleaseSeq (seq 1 < 2) and unsequenced release MUST be refused!
  activeRoutes = relDowngrade.routes;
  await assert.rejects(installer.install(relDowngrade.releaseId), /downgrade refused/i);
  activeRoutes = relUnsequenced.routes;
  await assert.rejects(installer.install(relUnsequenced.releaseId), /downgrade refused/i);

  // 6. Dual-signed rotation (epoch 1 -> 2) via SW `/boot/entries` revokes REL_KEY_A and adds REL_KEY_C!
  activeRoutes = new Map([
    ['/boot/entries', Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: rel2.releaseId,
      protocol: 2,
      schema: 11,
      trust: trustE2.trust,
      trust_b64: trustE2.rawB64,
      trust_rotations: [{ payload_b64: rot12.payload_b64, signature: rot12.signature }],
    }))],
  ]);
  const rotRes = await swFetch(new Request(`${origin}/boot/entries`));
  assert.equal(rotRes.status, 200);
  const parsedRot = await rotRes.json();
  assert.equal(parsedRot.trust.epoch, 2);
  assert.ok(parsedRot.trust.revoked.includes(REL_KEY_A.id));
  assert.equal((await installer.getState()).trustRoot.trust.epoch, 2);
  assert.ok((await installer.getState()).trustRoot.trust.revoked.includes(REL_KEY_A.id));

  // 7. Offline: rel1 (signed by now-revoked REL_KEY_A) CANNOT verify, CANNOT be rolled back to,
  //    and SW refuses its cached assets with 409!
  online = false;
  await assert.rejects(installer.verifyInstalledOffline(rel1.releaseId), /revoked/);
  await assert.rejects(installer.rollback(), /revoked/);
  const pinnedAssetRes = await swFetch(new Request(`${origin}/boot/releases/${rel1.releaseId}/assets/index.html`));
  assert.equal(pinnedAssetRes.status, 409);

  // Stale /boot/entries replaying epoch 1 (omitting REL_KEY_A revocation) MUST BE REJECTED (503)
  // and CANNOT un-revoke REL_KEY_A!
  online = true;
  activeRoutes = rel1.routes;
  const staleRes = await swFetch(new Request(`${origin}/boot/entries`));
  assert.equal(staleRes.status, 503);
  assert.ok((await installer.getState()).trustRoot.trust.revoked.includes(REL_KEY_A.id));
  assert.equal((await installer.getState()).trustRoot.trust.epoch, 2);

  // 8. Chained dual-signed rotation (epoch 2 -> 3) during install advances to epoch 3 and installs rel3Rotated (signed by REL_KEY_C)!
  activeRoutes = rel3Rotated.routes;
  await installer.install(rel3Rotated.releaseId);
  const finalState = await installer.getState();
  assert.equal(finalState.active, rel3Rotated.releaseId);
  assert.equal(finalState.trustRoot.trust.epoch, 3);
  assert.equal(finalState.trustRoot.minReleaseSeq, 3);
});

test('WEB-R3-P1-01 + H9: zero-network verifyRelease() allows authorized healthy rollback, refuses unhealthy downgrade, and rejects unsigned /boot/entries revocations', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const rel1 = makeSignedReleaseV3Bundle('rollback-seq-1', { releaseKey: REL_KEY_A, trustPack, releaseSeq: 1 });
  const rel2 = makeSignedReleaseV3Bundle('rollback-seq-2', { releaseKey: REL_KEY_A, trustPack, releaseSeq: 2 });
  const stores = buildMemoryStores();
  let activeRoutes = rel1.routes;

  const installer = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      const buf = activeRoutes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });

  await installer.install(rel1.releaseId);
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(rel1.releaseId);

  activeRoutes = rel2.routes;
  await installer.install(rel2.releaseId);
  assert.equal((await installer.getState()).trustRoot.minReleaseSeq, 2);

  await installer.beginOfflineBoot();
  await installer.abortOfflineBoot(rel2.releaseId);
  const rolled = await installer.beginOfflineBoot();
  assert.equal(rolled.rolledBack, true);
  assert.equal(rolled.releaseId, rel1.releaseId);

  const makeMockIdb = stateStore => ({
    open() {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        req.result = {
          objectStoreNames: { contains: () => true },
          transaction(_store, mode, opts) {
            const tx = { durability: opts?.durability ?? 'default', oncomplete: null, onerror: null, onabort: null, abort() {} };
            return {
              get durability() { return tx.durability; },
              set oncomplete(fn) { tx.oncomplete = fn; },
              set onerror(fn) { tx.onerror = fn; },
              set onabort(fn) { tx.onabort = fn; },
              abort() { tx.abort(); },
              objectStore() {
                return {
                  get() {
                    const getReq = { result: undefined, error: null, onsuccess: null, onerror: null };
                    stateStore.read().then(val => {
                      getReq.result = val;
                      getReq.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    }, err => {
                      getReq.error = err;
                      getReq.onerror?.();
                      tx.onerror?.();
                    });
                    return getReq;
                  },
                  put(val) {
                    stateStore.updateStrict(() => val).then(() => tx.oncomplete?.(), err => { tx.error = err; tx.onerror?.(); });
                  },
                };
              },
            };
          },
          close() {},
        };
        req.onsuccess?.();
      });
      return req;
    },
  });
  const makeOpfsDir = prefixPath => ({
    async getDirectoryHandle(name) {
      const next = prefixPath ? `${prefixPath}/${name}` : name;
      const hasAny = [...stores.opfs.files.keys()].some(k => k.startsWith(`${next}/`));
      if (!hasAny) throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      return makeOpfsDir(next);
    },
    async getFileHandle(name) {
      const full = prefixPath ? `${prefixPath}/${name}` : name;
      const data = stores.opfs.files.get(full);
      if (!data) throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      return {
        async getFile() {
          return { async arrayBuffer() { return data.slice().buffer; } };
        },
      };
    },
  });

  const saved = {
    location: globalThis.location,
    fetch: globalThis.fetch,
    flag: globalThis.__osReleaseFetch,
    indexedDB: globalThis.indexedDB,
    navigatorDesc: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
  };
  const setNavigator = value => {
    Object.defineProperty(globalThis, 'navigator', { value, configurable: true, writable: true });
  };
  try {
    globalThis.indexedDB = makeMockIdb(stores.stateStore);
    setNavigator({ storage: { getDirectory: async () => makeOpfsDir('') } });
    globalThis.fetch = async () => { throw new Error('verifyRelease must not touch network for local rollback'); };
    globalThis.location = {
      pathname: `/boot/releases/${rel1.releaseId}/assets/index.html`,
      href: `https://os.test/boot/releases/${rel1.releaseId}/assets/index.html`,
      origin: 'https://os.test',
    };
    delete globalThis.__osReleaseFetch;
    const modHealthy = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
    await modHealthy.verifyRelease();

    // refreshOnlineTrustRoot MUST reject unsigned /boot/entries revocation injection without mutating IDB!
    const badTrust = makeTrustV3({
      epoch: 1,
      minReleaseSeq: 1,
      rootMldsa: [ROOT_ML_1],
      rootSlh: [ROOT_SLH_1],
      releaseKeys: [REL_KEY_A],
      revoked: [REL_KEY_A.id],
    });
    globalThis.fetch = async () => Response.json({
      format: 'os.boot',
      version: 4,
      default: rel1.releaseId,
      protocol: 2,
      schema: 11,
      trust: badTrust.trust,
      trust_b64: badTrust.rawB64,
    });
    await assert.rejects(
      modHealthy.refreshOnlineTrustRoot(),
      /Unsigned trust mutation rejected/,
    );
    assert.deepEqual((await stores.stateStore.read()).trustRoot.trust.revoked, []);

    // Unhealthy local generation below minReleaseSeq MUST still be refused!
    globalThis.fetch = async () => { throw new Error('must not touch network'); };
    await stores.stateStore.updateStrict(cur => {
      cur.generations[rel1.releaseId].healthy = false;
      cur.activeBootVerified = false;
      return cur;
    });
    delete globalThis.__osReleaseFetch;
    const modUnhealthy = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
    await assert.rejects(modUnhealthy.verifyRelease(), /Release downgrade refused \(seq 1 < minReleaseSeq 2\)/);
  } finally {
    globalThis.location = saved.location;
    globalThis.fetch = saved.fetch;
    globalThis.__osReleaseFetch = saved.flag;
    globalThis.indexedDB = saved.indexedDB;
    if (saved.navigatorDesc) Object.defineProperty(globalThis, 'navigator', saved.navigatorDesc);
    else delete globalThis.navigator;
  }
});

test('H1 (JS): signed min_release_seq floor raise with SAME publisher key retires healthy active/previous generations everywhere; allowDowngrade only relaxes local high-water mark', async () => {
  const trustFloor1 = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  // Floor rises 1 -> 2 while keeping the EXACT SAME publisher key REL_KEY_A (NOT revoked)!
  const trustFloor2 = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const rotFloor2 = makeDualSignedRotation({
    prevRawBytes: trustFloor1.rawBytes,
    nextRawBytes: trustFloor2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });

  const rel1 = makeSignedReleaseV3Bundle('h1-seq-1', { releaseKey: REL_KEY_A, trustPack: trustFloor1, releaseSeq: 1 });
  const rel2 = makeSignedReleaseV3Bundle('h1-seq-2', { releaseKey: REL_KEY_A, trustPack: trustFloor1, releaseSeq: 2 });
  const stores = buildMemoryStores();
  let activeRoutes = rel1.routes;

  const swFetch = createOfflineSwHandler({
    stateStore: stores.stateStore,
    opfs: stores.opfs,
    cachesApi: makeMemoryCachesApi(stores.cacheStore),
    fetchFn: async req => {
      const p = new URL(typeof req === 'string' ? req : req.url, 'https://os.test').pathname;
      const buf = activeRoutes.get(p);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
    origin: 'https://os.test',
  });
  const installer = createOfflineInstaller({
    ...stores,
    fetch: async (url, init) => swFetch(new Request(new URL(url, 'https://os.test'), init)),
  });

  // Install healthy rel1 (seq 1) and rel2 (seq 2); local high-water mark = 2 while signed floor = 1.
  await installer.install(rel1.releaseId);
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(rel1.releaseId);
  activeRoutes = rel2.routes;
  await installer.install(rel2.releaseId);
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(rel2.releaseId);

  // While signed floor is still 1, allowDowngrade:true CAN relax the local high-water mark (2 -> 1)!
  activeRoutes = rel1.routes;
  await installer.install(rel1.releaseId, { allowDowngrade: true });
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(rel1.releaseId);
  assert.equal((await installer.getState()).active, rel1.releaseId);
  assert.equal((await installer.getState()).generations[rel1.releaseId].healthy, true);

  // Now rotate signed min_release_seq floor 1 -> 2 keeping the SAME publisher key REL_KEY_A!
  await installer.applyTrustRotation(rotFloor2);

  // 1. Offline verification, boot, and rollback MUST refuse healthy active rel1!
  await assert.rejects(installer.verifyInstalledOffline(rel1.releaseId), /min_release_seq/);
  // Fresh seq=1 release AND unsequenced release under floor=2 MUST be rejected by checkTrustMinReleaseSeq
  // EVEN when allowDowngrade:true is passed!
  const rel1Fresh = makeSignedReleaseV3Bundle('h1-fresh-seq-1', { releaseKey: REL_KEY_A, trustPack: trustFloor2, releaseSeq: 1 });
  activeRoutes = rel1Fresh.routes;
  await assert.rejects(installer.install(rel1Fresh.releaseId, { allowDowngrade: true }), /min_release_seq/);
  const relUnseq = makeSignedReleaseV3Bundle('h1-unseq', { releaseKey: REL_KEY_A, trustPack: trustFloor2 });
  activeRoutes = relUnseq.routes;
  await assert.rejects(installer.install(relUnseq.releaseId, { allowDowngrade: true }), /min_release_seq/);

  // 2. Service Worker MUST refuse serving healthy active rel1 (navigation -> 503 recovery, subresource -> 409)!
  const navRes = await swFetch({ url: 'https://os.test/index.html', method: 'GET', mode: 'navigate', headers: new Headers() });
  assert.equal(navRes.status, 503);
  assert.match(await navRes.text(), /min_release_seq/);
  const assetRes = await swFetch(new Request(`https://os.test/boot/releases/${rel1.releaseId}/assets/index.html`));
  assert.equal(assetRes.status, 409);

  // 3. Stage 0 web/release.js verifyRelease() MUST refuse healthy active rel1 (NO active/previous exemption)!
  const makeMockIdb = stateStore => ({
    open() {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        req.result = {
          objectStoreNames: { contains: () => true },
          transaction(_store, mode, opts) {
            const tx = { durability: opts?.durability ?? 'default', oncomplete: null, onerror: null, onabort: null, abort() {} };
            return {
              get durability() { return tx.durability; },
              set oncomplete(fn) { tx.oncomplete = fn; },
              set onerror(fn) { tx.onerror = fn; },
              set onabort(fn) { tx.onabort = fn; },
              abort() { tx.abort(); },
              objectStore() {
                return {
                  get() {
                    const g = { result: undefined, error: null, onsuccess: null, onerror: null };
                    stateStore.read().then(val => { g.result = val; g.onsuccess?.(); if (mode === 'readonly') tx.oncomplete?.(); });
                    return g;
                  },
                };
              },
            };
          },
          close() {},
        };
        req.onsuccess?.();
      });
      return req;
    },
  });
  const makeOpfsDir = prefixPath => ({
    async getDirectoryHandle(name) {
      const next = prefixPath ? `${prefixPath}/${name}` : name;
      if (![...stores.opfs.files.keys()].some(k => k.startsWith(`${next}/`))) {
        throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      }
      return makeOpfsDir(next);
    },
    async getFileHandle(name) {
      const full = prefixPath ? `${prefixPath}/${name}` : name;
      const data = stores.opfs.files.get(full);
      if (!data) throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      return { async getFile() { return { async arrayBuffer() { return data.slice().buffer; } }; } };
    },
  });

  const saved = {
    location: globalThis.location,
    fetch: globalThis.fetch,
    flag: globalThis.__osReleaseFetch,
    indexedDB: globalThis.indexedDB,
    navigatorDesc: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
  };
  try {
    globalThis.indexedDB = makeMockIdb(stores.stateStore);
    Object.defineProperty(globalThis, 'navigator', { value: { storage: { getDirectory: async () => makeOpfsDir('') } }, configurable: true, writable: true });
    globalThis.fetch = async () => { throw new Error('must not touch network'); };
    globalThis.location = {
      pathname: `/boot/releases/${rel1.releaseId}/assets/index.html`,
      href: `https://os.test/boot/releases/${rel1.releaseId}/assets/index.html`,
      origin: 'https://os.test',
    };
    delete globalThis.__osReleaseFetch;
    const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
    await assert.rejects(mod.verifyRelease(), /min_release_seq/);
  } finally {
    globalThis.location = saved.location;
    globalThis.fetch = saved.fetch;
    globalThis.__osReleaseFetch = saved.flag;
    globalThis.indexedDB = saved.indexedDB;
    if (saved.navigatorDesc) Object.defineProperty(globalThis, 'navigator', saved.navigatorDesc);
    else delete globalThis.navigator;
  }
});

test('H5: idempotent rotation reconciliation survives two consecutive refreshes through a controlling SW and applies only chained suffix', async () => {
  const t1 = makeTrustV3({ epoch: 1, minReleaseSeq: 1, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A, REL_KEY_B], revoked: [], pretty: true });
  const t2 = makeTrustV3({ epoch: 2, minReleaseSeq: 1, rootMldsa: [ROOT_ML_1, ROOT_ML_2], rootSlh: [ROOT_SLH_1, ROOT_SLH_2], releaseKeys: [REL_KEY_A, REL_KEY_B], revoked: [], pretty: true });
  const t3 = makeTrustV3({ epoch: 3, minReleaseSeq: 1, rootMldsa: [ROOT_ML_2], rootSlh: [ROOT_SLH_2], releaseKeys: [REL_KEY_B], revoked: [REL_KEY_A.id], pretty: false });
  const rot12 = makeDualSignedRotation({ prevRawBytes: t1.rawBytes, nextRawBytes: t2.rawBytes, epoch: 2, rootMldsaKey: ROOT_ML_1, rootSlhKey: ROOT_SLH_1 });
  const rot23 = makeDualSignedRotation({ prevRawBytes: t2.rawBytes, nextRawBytes: t3.rawBytes, epoch: 3, rootMldsaKey: ROOT_ML_2, rootSlhKey: ROOT_SLH_2 });

  const rel1 = makeSignedReleaseV3Bundle('h5-rel1', { releaseKey: REL_KEY_B, trustPack: t1, releaseSeq: 1 });
  const stores = buildMemoryStores();
  let serverEntriesBody = null;
  const origin = 'https://os.test';

  const swFetch = createOfflineSwHandler({
    stateStore: stores.stateStore,
    opfs: stores.opfs,
    cachesApi: makeMemoryCachesApi(stores.cacheStore),
    fetchFn: async req => {
      const p = new URL(typeof req === 'string' ? req : req.url, origin).pathname;
      if (p === '/boot/entries' && serverEntriesBody) {
        return new Response(serverEntriesBody, { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      const buf = rel1.routes.get(p);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
    origin,
  });

  const installer = createOfflineInstaller({
    ...stores,
    fetch: async (url, init) => swFetch(new Request(new URL(url, origin), init)),
  });
  await installer.install(rel1.releaseId);

  const mockIdb = {
    open() {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        req.result = {
          objectStoreNames: { contains: () => true },
          transaction(_store, mode, opts) {
            const tx = { durability: opts?.durability ?? 'default', oncomplete: null, onerror: null, onabort: null, abort() {} };
            return {
              get durability() { return tx.durability; },
              set oncomplete(fn) { tx.oncomplete = fn; },
              set onerror(fn) { tx.onerror = fn; },
              set onabort(fn) { tx.onabort = fn; },
              abort() { tx.abort(); },
              objectStore() {
                return {
                  get() {
                    const g = { result: undefined, error: null, onsuccess: null, onerror: null };
                    stores.stateStore.read().then(val => { g.result = val; g.onsuccess?.(); if (mode === 'readonly') tx.oncomplete?.(); });
                    return g;
                  },
                  put(val) {
                    stores.stateStore.updateStrict(() => val).then(() => tx.oncomplete?.());
                  },
                };
              },
            };
          },
          close() {},
        };
        req.onsuccess?.();
      });
      return req;
    },
  };

  const saved = {
    location: globalThis.location,
    fetch: globalThis.fetch,
    flag: globalThis.__osReleaseFetch,
    indexedDB: globalThis.indexedDB,
    navigatorDesc: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
  };
  try {
    globalThis.indexedDB = mockIdb;
    Object.defineProperty(globalThis, 'navigator', { value: { onLine: true }, configurable: true, writable: true });
    globalThis.location = { pathname: '/', href: `${origin}/`, origin };
    globalThis.__osReleaseFetch = true;
    // Page fetches go through the controlling SW!
    globalThis.fetch = async (input, init) => swFetch(new Request(new URL(typeof input === 'string' ? input : input.url, origin), init));

    const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);

    // Server publishes rotation 1 -> 2 (and continues publishing it across refreshes).
    serverEntriesBody = Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: rel1.releaseId,
      protocol: 2,
      schema: 11,
      trust: t2.trust,
      trust_b64: t2.rawB64,
      trust_rotations: [{ payload_b64: rot12.payload_b64, signature: rot12.signature }],
    }));

    // Refresh #1: SW commits 1->2 AND forwards trust_rotations; page reads epoch 2 from IDB and succeeds idempotently!
    const after1 = await mod.refreshOnlineTrustRoot();
    assert.equal(after1.trust.epoch, 2);
    assert.equal(after1.rawTrustB64, t2.rawB64);

    // Refresh #2 (consecutive refresh with the SAME rotation proof): BOTH SW and page succeed idempotently!
    const after2 = await mod.refreshOnlineTrustRoot();
    assert.equal(after2.trust.epoch, 2);
    assert.equal(after2.rawTrustB64, t2.rawB64);

    // Refresh #3: Server appends rot23 -> publishes full history [rot12, rot23] with default: null (C4).
    // SW skips already-committed rot12 prefix and applies ONLY suffix rot23 -> advances to epoch 3!
    serverEntriesBody = Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: null,
      protocol: 2,
      schema: 11,
      trust: t3.trust,
      trust_b64: t3.rawB64,
      trust_rotations: [
        { payload_b64: rot12.payload_b64, signature: rot12.signature },
        { payload_b64: rot23.payload_b64, signature: rot23.signature },
      ],
    }));
    const after3 = await mod.refreshOnlineTrustRoot();
    assert.equal(after3.trust.epoch, 3);
    assert.ok(after3.trust.revoked.includes(REL_KEY_A.id));

    // Refresh #4 (consecutive refresh at epoch 3 with full [rot12, rot23] history): idempotent no-op!
    const after4 = await mod.refreshOnlineTrustRoot();
    assert.equal(after4.trust.epoch, 3);
  } finally {
    globalThis.location = saved.location;
    globalThis.fetch = saved.fetch;
    globalThis.__osReleaseFetch = saved.flag;
    globalThis.indexedDB = saved.indexedDB;
    if (saved.navigatorDesc) Object.defineProperty(globalThis, 'navigator', saved.navigatorDesc);
    else delete globalThis.navigator;
  }
});
