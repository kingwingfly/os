// Pre-boot client auth, IDB CAS root protection, Cache Storage integrity, console reboot, and OCI/Cloud ESP gates.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import vm from 'node:vm';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  CACHE_PREFIX,
  CHUNK_SIZE_MIN,
  SIGNING_DOMAIN_KERNEL_V4,
  createOfflineInstaller,
  encodeBase64Url,
} from '../web/kernel/offline-installer.js';
import { createBootProfileStore, defaultBootProfile } from '../web/kernel/boot-profile.js';
import { readClientKernelSource } from './support/client-kernel-source.mjs';
import {
  ROOT,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
  makeTrustV3,
  makeDualSignedRotation,
  getReleaseTestKeys,
  nextReleaseTestSeq,
  releaseJsFixture,
  createMockWebLocks,
  buildMemoryStores,
  makeSignedReleaseV3Bundle,
} from './support/release-fixtures.mjs';

const {
  ROOT_ML_1,
  ROOT_ML_2,
  ROOT_SLH_1,
  ROOT_SLH_2,
  REL_KEY_A,
  REL_KEY_B,
  REL_SLH_A,
  ATTACKER_ML,
  ATTACKER_SLH,
} = getReleaseTestKeys();

test('F2-02: OfflineInstaller rejects symlink escapes, composition violations, and tampered Cache Storage client_kernel & pqc_verify Wasm', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const genGood = makeSignedReleaseV3Bundle('good-comp', { releaseKey: REL_KEY_A, trustPack });
  const stores = buildMemoryStores();
  let activeRoutes = genGood.routes;
  const installer = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      const buf = activeRoutes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });

  await installer.install(genGood.releaseId);

  const dir = path => ({ path, uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } });
  const link = (path, target) => ({ path, uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target } });
  const fileOf = (blobs, text) => {
    const buf = Buffer.from(text);
    const digest = sha384(buf);
    blobs.set(digest, buf);
    return { type: 'file', sha384: digest, size: buf.length, chunk_size: CHUNK_SIZE_MIN, chunks: [digest] };
  };

  const badCases = [
    ['initramfs extra symlink escaping root', makeSignedReleaseV3Bundle('escape-initramfs', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.initramfsImg.entries.push(link('/bin/escape', '../../../outside')); },
    })],
    ['roottemplate symlink escaping to /etc/os-trust', makeSignedReleaseV3Bundle('escape-roottpl', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.rootTemplateImg.entries.push(link('/etc/escape-trust', 'os-trust')); },
    })],
    ['sysext symlink escaping to /etc', makeSignedReleaseV3Bundle('escape-sysext', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.extraSysext = [{
          format: 'os.image',
          version: 4,
          kind: 'sysext',
          name: 'bad-link',
          revision: '1',
          abi: 1,
          features: [],
          level: 1,
          provenance: {},
          entries: [dir('/'), dir('/usr'), link('/usr/leak', '/etc')],
        }];
      },
    })],
    ['sysext symlink-parent shadowing (/usr/alias/file)', makeSignedReleaseV3Bundle('shadow-sysext', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.extraSysext = [{
          format: 'os.image',
          version: 4,
          kind: 'sysext',
          name: 'shadow',
          revision: '1',
          abi: 1,
          features: [],
          level: 1,
          provenance: {},
          entries: [
            dir('/'),
            dir('/usr'),
            link('/usr/alias', 'bin'),
            { path: '/usr/alias/hidden', uid: 0, gid: 0, mode: 0o644, node: fileOf(ctx.blobs, 'x') },
          ],
        }];
      },
    })],
  ];

  for (const [label, bad] of badCases) {
    activeRoutes = bad.routes;
    await assert.rejects(installer.install(bad.releaseId), undefined, `expected rejection for ${label}`);
  }

  // Tampering cached client_kernel_bg.wasm OR pqc_verify_bg.wasm in Cache Storage MUST fail verifyInstalledOffline!
  const cacheMap = stores.cacheStore.cachesMap.get(`${CACHE_PREFIX}${genGood.releaseId}`);
  const wasmUrl = `/boot/releases/${genGood.releaseId}/assets/client_kernel_bg.wasm`;
  const origWasm = cacheMap.get(wasmUrl).bytes;
  cacheMap.get(wasmUrl).bytes = new Uint8Array([0, 1, 2, 3, 4]);
  await assert.rejects(installer.verifyInstalledOffline(genGood.releaseId), /Cached loader asset digest mismatch/);
  cacheMap.get(wasmUrl).bytes = origWasm;

  const pqcUrl = `/boot/releases/${genGood.releaseId}/assets/pqc_verify_bg.wasm`;
  cacheMap.get(pqcUrl).bytes = new Uint8Array([9, 9, 9]);
  await assert.rejects(installer.verifyInstalledOffline(genGood.releaseId), /Cached loader asset digest mismatch/);
});

test('B3: strict IDB CAS prevents concurrent first-install root substitution & stale-candidate verification across installer and release.js', async () => {
  // 1. Two concurrent first installs observing empty IDB: R1 (epoch 1) commits first;
  //    Install 2 carries unrelated R2 (epoch 2, NO rotation from R1) -> MUST fail CAS and keep R1 intact!
  const rootR1 = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const rootR2Attacker = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 0,
    rootMldsa: [ATTACKER_ML],
    rootSlh: [ATTACKER_SLH],
    releaseKeys: [REL_KEY_B],
    revoked: [],
  });
  const rel1 = makeSignedReleaseV3Bundle('cas-r1', { releaseKey: REL_KEY_A, trustPack: rootR1 });
  const rel2Evil = makeSignedReleaseV3Bundle('cas-r2-evil', { releaseKey: REL_KEY_B, trustPack: rootR2Attacker });

  const stores = buildMemoryStores();
  const baseFetch = routes => async url => {
    const buf = routes.get(url);
    return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
  };

  let releaseGate;
  const install2Paused = new Promise(resolve => { releaseGate = resolve; });
  let resumeInstall2;
  const waitInstall2 = new Promise(resolve => { resumeInstall2 = resolve; });

  const installer1 = createOfflineInstaller({ ...stores, fetch: baseFetch(rel1.routes) });
  const installer2 = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      if (url === `/boot/releases/${rel2Evil.releaseId}/manifest.json`) {
        // Pause Install 2 AFTER it observed trustRoot === null so Install 1 commits R1 first!
        releaseGate();
        await waitInstall2;
      }
      return baseFetch(rel2Evil.routes)(url);
    },
  });

  const p2 = installer2.install(rel2Evil.releaseId);
  await install2Paused;
  await installer1.install(rel1.releaseId);
  assert.equal((await stores.stateStore.read()).trustRoot.rawTrustB64, rootR1.rawB64);

  resumeInstall2();
  await assert.rejects(p2, /Unsigned trust mutation rejected/);
  const afterRace = await stores.stateStore.read();
  assert.equal(afterRace.trustRoot.rawTrustB64, rootR1.rawB64, 'R1 must remain anchored');
  assert.equal(afterRace.trustRoot.trust.epoch, 1);
  assert.equal(afterRace.active, rel1.releaseId);
  assert.equal(stores.cacheStore.cachesMap.has(`${CACHE_PREFIX}${rel2Evil.releaseId}`), false, 'failed concurrent install cache cleaned');

  // 2. Concurrent rotation revoking REL_KEY_A while an install of a REL_KEY_A-signed release is staging -> REJECTED at CAS!
  const rootR1E2RevokeA = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B],
    revoked: [REL_KEY_A.id],
  });
  const rotRevokeA = makeDualSignedRotation({
    prevRawBytes: rootR1.rawBytes,
    nextRawBytes: rootR1E2RevokeA.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  const rel1Next = makeSignedReleaseV3Bundle('cas-revoked-mid-install', { releaseKey: REL_KEY_A, trustPack: rootR1 });

  let midInstallPausedResolve;
  const midInstallPaused = new Promise(resolve => { midInstallPausedResolve = resolve; });
  let midInstallResume;
  const midInstallWait = new Promise(resolve => { midInstallResume = resolve; });

  const racingInstaller = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      if (url === `/boot/releases/${rel1Next.releaseId}/kernel.json`) {
        midInstallPausedResolve();
        await midInstallWait;
      }
      return baseFetch(rel1Next.routes)(url);
    },
  });
  const pRevoked = racingInstaller.install(rel1Next.releaseId);
  await midInstallPaused;
  await installer1.applyTrustRotation(rotRevokeA);
  assert.equal((await stores.stateStore.read()).trustRoot.trust.epoch, 2);
  midInstallResume();
  await assert.rejects(pRevoked, /Unsigned trust mutation|revoked/i);
  assert.equal((await stores.stateStore.read()).active, rel1.releaseId);

  // 3. web/release.js verifyRelease(): if IDB concurrently advances to epoch 3 (revoking REL_KEY_A) before
  //    persistRotatedTrustHead commits epoch 2, CAS detects conflict, reloads epoch 3, and NEVER verifies
  //    against stale candidate epoch 2!
  const t1 = makeTrustV3({ epoch: 1, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A, REL_KEY_B], revoked: [] });
  const t2 = makeTrustV3({ epoch: 2, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A, REL_KEY_B], revoked: [] });
  const t3 = makeTrustV3({ epoch: 3, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A, REL_KEY_B], revoked: [REL_KEY_A.id] });
  const r12 = makeDualSignedRotation({ prevRawBytes: t1.rawBytes, nextRawBytes: t2.rawBytes, epoch: 2, rootMldsaKey: ROOT_ML_1, rootSlhKey: ROOT_SLH_1 });
  const r23 = makeDualSignedRotation({ prevRawBytes: t2.rawBytes, nextRawBytes: t3.rawBytes, epoch: 3, rootMldsaKey: ROOT_ML_1, rootSlhKey: ROOT_SLH_1 });

  let idbState = {
    format: 'os.offline.state',
    version: 3,
    revision: 1,
    active: null,
    previous: null,
    activeBootVerified: false,
    bootAttempts: 0,
    trustRoot: { format: 'os.trust.head', version: 3, rawTrustB64: t1.rawB64, trust: t1.trust, minReleaseSeq: 0, requireExplicitSeq: false },
    generations: {},
  };
  let writeTxCount = 0;
  const racingIdb = {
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
                    queueMicrotask(() => {
                      if (mode === 'readwrite' && writeTxCount === 0) {
                        // Simulate concurrent tab committing epoch 3 (revoking REL_KEY_A) right before our CAS!
                        writeTxCount++;
                        idbState.trustRoot = {
                          format: 'os.trust.head',
                          version: 3,
                          rawTrustB64: t3.rawB64,
                          trust: t3.trust,
                          minReleaseSeq: 0,
                          requireExplicitSeq: false,
                        };
                        idbState.revision = 9;
                      }
                      g.result = structuredClone(idbState);
                      g.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return g;
                  },
                  put(val) {
                    idbState = structuredClone(val);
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

  const savedIdb = globalThis.indexedDB;
  globalThis.indexedDB = racingIdb;
  const f = await releaseJsFixture(s => {
    s.signingKey = REL_KEY_A;
    s.entries.trust = structuredClone(t3.trust);
    s.entries.trust_b64 = t3.rawB64;
    s.entries.trust_rotations = [
      { payload_b64: r12.payload_b64, signature: r12.signature },
      { payload_b64: r23.payload_b64, signature: r23.signature },
    ];
  });
  try {
    // Page starts at epoch 1, verifies r12+r23, hits CAS conflict against already-committed epoch 3,
    // reloads epoch 3, and MUST reject the REL_KEY_A-signed release!
    await assert.rejects(f.verifyRelease(), /revoked/);
    assert.equal(idbState.trustRoot.trust.epoch, 3);
  } finally {
    f.close();
    globalThis.indexedDB = savedIdb;
  }
});

test('B3 (page): verifyRelease() re-reads committed IDB trust AFTER awaiting network I/O (both absent->present AND concurrent epoch rotation)', async () => {
  const trustA = makeTrustV3({
    epoch: 1, minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });
  const trustOther = makeTrustV3({
    epoch: 1, minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_2], rootSlh: [ROOT_SLH_2],
    releaseKeys: [REL_KEY_B], revoked: [],
  });
  const trustA_E2 = makeTrustV3({
    epoch: 2, minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });

  const makeMockIdb = getStored => ({
    open() {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        req.result = {
          objectStoreNames: { contains: () => true },
          transaction(_store, mode, opts) {
            const tx = { durability: opts?.durability ?? 'strict', oncomplete: null, onerror: null, onabort: null, abort() {} };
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
                    queueMicrotask(() => {
                      const val = getStored();
                      g.result = val === undefined ? undefined : structuredClone(val);
                      g.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    });
                    return g;
                  },
                  put() { queueMicrotask(() => tx.oncomplete?.()); },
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

  // Case A: IDB is initially empty when verifyRelease() starts; WHILE awaiting manifest.json,
  // another tab commits trustOther (different root, only REL_KEY_B). verifyRelease() MUST
  // observe trustOther post-await and REJECT REL_KEY_A's manifest (never authorize against stale empty IDB)!
  {
    const rel = makeSignedReleaseV3Bundle('b3-page-absent', { releaseKey: REL_KEY_A, trustPack: trustA, releaseSeq: 1 });
    let idbState = undefined;
    const saved = {
      location: globalThis.location,
      fetch: globalThis.fetch,
      flag: globalThis.__osReleaseFetch,
      indexedDB: globalThis.indexedDB,
    };
    try {
      globalThis.indexedDB = makeMockIdb(() => idbState);
      globalThis.location = {
        pathname: `/boot/releases/${rel.releaseId}/assets/index.html`,
        href: `https://os.test/boot/releases/${rel.releaseId}/assets/index.html`,
        origin: 'https://os.test',
      };
      globalThis.fetch = async input => {
        const path = new URL(input instanceof Request ? input.url : input, 'https://os.test').pathname;
        if (path.endsWith('/manifest.json')) {
          // Concurrent tab commits trustOther into IDB while we await manifest.json!
          idbState = {
            format: 'os.offline.state',
            version: 3,
            revision: 1,
            active: null,
            previous: null,
            activeBootVerified: false,
            bootAttempts: 0,
            trustRoot: {
              format: 'os.trust.head',
              version: 3,
              rawTrustB64: trustOther.rawB64,
              trust: structuredClone(trustOther.trust),
              minReleaseSeq: 0,
              requireExplicitSeq: false,
              maxInstalledSeq: 0,
              releaseSeqs: {},
            },
            generations: {},
          };
        }
        const buf = rel.routes.get(path);
        return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
      };
      delete globalThis.__osReleaseFetch;
      const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
      await assert.rejects(mod.verifyRelease(), /Unsigned trust mutation rejected|not trusted/);
    } finally {
      globalThis.location = saved.location;
      globalThis.fetch = saved.fetch;
      globalThis.__osReleaseFetch = saved.flag;
      globalThis.indexedDB = saved.indexedDB;
    }
  }

  // Case B: IDB initially has trustA (epoch 1, min_release_seq=0); WHILE awaiting signature.json,
  // another tab commits trustA_E2 (epoch 2, min_release_seq=5). verifyRelease() MUST observe
  // epoch 2 post-await and REJECT the retired seq 1 release (even when /boot/entries served epoch 1)!
  {
    const rel = makeSignedReleaseV3Bundle('b3-page-stale-e1', { releaseKey: REL_KEY_A, trustPack: trustA, releaseSeq: 1 });
    let idbState = {
      format: 'os.offline.state',
      version: 3,
      revision: 1,
      active: null,
      previous: null,
      activeBootVerified: false,
      bootAttempts: 0,
      trustRoot: {
        format: 'os.trust.head',
        version: 3,
        rawTrustB64: trustA.rawB64,
        trust: structuredClone(trustA.trust),
        minReleaseSeq: 0,
        requireExplicitSeq: false,
        maxInstalledSeq: 0,
        releaseSeqs: {},
      },
      generations: {},
    };
    const saved = {
      location: globalThis.location,
      fetch: globalThis.fetch,
      flag: globalThis.__osReleaseFetch,
      indexedDB: globalThis.indexedDB,
    };
    try {
      globalThis.indexedDB = makeMockIdb(() => idbState);
      globalThis.location = {
        pathname: `/boot/releases/${rel.releaseId}/assets/index.html`,
        href: `https://os.test/boot/releases/${rel.releaseId}/assets/index.html`,
        origin: 'https://os.test',
      };
      globalThis.fetch = async input => {
        const path = new URL(input instanceof Request ? input.url : input, 'https://os.test').pathname;
        if (path.endsWith('/signature.json')) {
          // Concurrent tab rotates IDB to epoch 2 (min_release_seq=5) while we await signature.json!
          idbState = {
            ...idbState,
            revision: 2,
            trustRoot: {
              ...idbState.trustRoot,
              rawTrustB64: trustA_E2.rawB64,
              trust: structuredClone(trustA_E2.trust),
              minReleaseSeq: 5,
              requireExplicitSeq: true,
            },
          };
        }
        const buf = rel.routes.get(path);
        return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
      };
      delete globalThis.__osReleaseFetch;
      const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
      await assert.rejects(mod.verifyRelease(), /Unsigned trust mutation rejected|min_release_seq/);
    } finally {
      globalThis.location = saved.location;
      globalThis.fetch = saved.fetch;
      globalThis.__osReleaseFetch = saved.flag;
      globalThis.indexedDB = saved.indexedDB;
    }
  }
});

test('B2 + H1 + H3/F4: client.js authenticates Release v3 + client_kernel_bg.wasm BEFORE wasm_bindgen, locks unsigned dev gate to loopback, strips boot_cowfs_root caller opts, enforces post-boot IDB floor on reboot, and handles set_trust', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);

  // 1. Direct authenticateOnlineReleaseV3 + verifyReleaseArtifactsAgainstTrust checks (including duplicate-key /boot/entries!).
  {
    const trust1 = makeTrustV3({
      epoch: 1, minReleaseSeq: 0,
      rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
      releaseKeys: [REL_KEY_A], revoked: [],
    });
    const trust2 = makeTrustV3({
      epoch: 2, minReleaseSeq: 5,
      rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
      releaseKeys: [REL_KEY_A], revoked: [],
    });
    const rel = makeSignedReleaseV3Bundle('b2-direct', { releaseKey: REL_KEY_A, trustPack: trust1, releaseSeq: 1 });
    const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
    const auth = await mod.authenticateOnlineReleaseV3(rel.releaseId, {
      indexedDB: null,
      fetch: async url => {
        const buf = rel.routes.get(url);
        return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
      },
    });
    assert.equal(auth.releaseId, rel.releaseId);
    assert.equal(auth.kernelText, rel.kernelBuf.toString('utf8'));
    assert.equal(auth.initramfsDescText, rel.initramfsDescBuf.toString('utf8'));
    assert.equal(auth.initramfsSigText, rel.initramfsSigBuf.toString('utf8'));

    // Duplicate JSON key in /boot/entries MUST be rejected (Medium client.js:1171 fix)!
    const dupRoutes = new Map(rel.routes);
    dupRoutes.set('/boot/entries', Buffer.from(
      `{"format":"os.boot","version":99,"version":4,"protocol":2,"schema":11,"default":"${rel.releaseId}","trust":${trust1.rawBytes.toString('utf8')},"trust_b64":"${trust1.rawB64}"}`,
    ));
    await assert.rejects(
      mod.authenticateOnlineReleaseV3(rel.releaseId, {
        indexedDB: null,
        fetch: async url => {
          const buf = dupRoutes.get(url);
          return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
        },
      }),
      /Duplicate JSON key/,
    );

    // H1 warm-reboot re-verification succeeds at epoch 1, fails closed at epoch 2 (min_release_seq=5)!
    await mod.verifyReleaseArtifactsAgainstTrust({
      releaseId: rel.releaseId,
      releaseText: auth.releaseText,
      releaseSigText: auth.releaseSigText,
      kernelText: auth.kernelText,
      kernelSigText: auth.kernelSigText,
      initramfsDescText: auth.initramfsDescText,
      initramfsSigText: auth.initramfsSigText,
      trustText: trust1.rawBytes.toString('utf8'),
    });
    await assert.rejects(
      mod.verifyReleaseArtifactsAgainstTrust({
        releaseId: rel.releaseId,
        releaseText: auth.releaseText,
        releaseSigText: auth.releaseSigText,
        kernelText: auth.kernelText,
        kernelSigText: auth.kernelSigText,
        initramfsDescText: auth.initramfsDescText,
        initramfsSigText: auth.initramfsSigText,
        trustText: trust2.rawBytes.toString('utf8'),
      }),
      /min_release_seq/,
    );
  }

  // 2. Compile REAL web/kernel/client.js IIFE (matching scripts/build.mjs!) and execute it in a VM worker!
  const clientBuild = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    format: 'iife',
    minify: false,
    write: false,
    define: {
      __OS_BUILD_ASSET_SIZES__: JSON.stringify({}),
      __OS_CLIENT_KERNEL_JS_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_WS_HOST_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  // Replace dynamic `import(asset('/offline-installer.js'))` with a VM bridge hook so our worker VM
  // can exercise the exact real client.js code offline without hitting the filesystem URL loader.
  const clientCode = clientBuild.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
  assert.equal(clientCode.includes('__osTestPqcVerifyPins'), false, 'client-kernel.js has no __osTestPqcVerifyPins');
  assert.equal(clientCode.includes('__osPqcVerifyGlue'), false, 'client-kernel.js has no __osPqcVerifyGlue');

  const compiledInstallerBuild = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/offline-installer.js'],
    bundle: true,
    format: 'esm',
    minify: true,
    write: false,
    define: {
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
    },
  });
  const compiledInstallerMod = await import(
    `data:text/javascript;base64,${Buffer.from(compiledInstallerBuild.outputFiles[0].text, 'utf8').toString('base64')}`,
  );

  async function runClientWorkerHarness({
    href,
    routes,
    getIdbState,
    setIdbState,
    withTestStores = false,
  }) {
    let wasmBindgenCalls = [];
    let setTrustCalls = [];
    let setAllowUnsignedCalls = [];
    let bootCowfsRootCalls = [];
    let onMessageHandler = null;
    let vmJsonParse = JSON.parse;

    const fakeIdb = getIdbState
      ? {
          open() {
            const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
            queueMicrotask(() => {
              req.result = {
                objectStoreNames: { contains: () => true },
                transaction(_store, mode, opts) {
                  const tx = { durability: opts?.durability ?? 'strict', oncomplete: null, onerror: null, onabort: null, abort() {} };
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
                          queueMicrotask(() => {
                            const val = getIdbState();
                            g.result = val === undefined ? undefined : vmJsonParse(JSON.stringify(val));
                            g.onsuccess?.();
                            if (mode === 'readonly') tx.oncomplete?.();
                          });
                          return g;
                        },
                        put(val) {
                          setIdbState?.(JSON.parse(JSON.stringify(val)));
                          queueMicrotask(() => tx.oncomplete?.());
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
        }
      : undefined;

    class MockKernel {
      constructor() {}
      set_trust(json) { setTrustCalls.push(json); }
      set_allow_unsigned_oci_dev(v) { setAllowUnsignedCalls.push(v); }
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root(_store, _prof, optsJson) {
        const parsed = optsJson ? JSON.parse(optsJson) : {};
        bootCowfsRootCalls.push(parsed);
        return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-1' } });
      }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot() {}
      async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: 0 }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
    }
    const wasmBindgenFn = async arg => {
      wasmBindgenCalls.push(arg);
    };
    wasmBindgenFn.Kernel = MockKernel;

    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };

    const sandbox = {
      location: new URL(href),
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      Headers,
      Request,
      Response,
      URL,
      URLSearchParams,
      AbortController,
      Blob,
      Uint8Array,
      Int8Array,
      ArrayBuffer,
      FinalizationRegistry,
      BroadcastChannel: undefined,
      structuredClone: v => vmJsonParse(JSON.stringify(v)),
      console,
      setTimeout,
      clearTimeout,
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: fakeIdb,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: withTestStores ? fakeTestStores : undefined,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                const st = getIdbState?.();
                return st ? vmJsonParse(JSON.stringify(st)) : { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.startsWith('blob:')) {
          // Verified Blob URL import in browser path -> load real pqc-verify.js from verified bytes!
          const bytes = blobRegistry.get(s);
          return import(`data:text/javascript;base64,${Buffer.from(bytes).toString('base64')}`);
        }
        if (s.includes('executor-host.js')) {
          return { async resetMountHost() {}, async reconcile() {} };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              async reset() {}
              async tick() {}
              async call() { return {}; }
              current() { return null; }
            },
          };
        }
        return compiledInstallerMod;
      },
      fetch: async input => {
        const p = new URL(input instanceof Request ? input.url : String(input), href).pathname;
        if (p.endsWith('/pqc-verify.js')) return new Response(PQC_JS_BYTES, { status: 200, headers: { 'Content-Type': 'application/javascript' } });
        if (p.endsWith('/pqc_verify_bg.wasm')) return new Response(PQC_WASM_BYTES, { status: 200, headers: { 'Content-Type': 'application/wasm' } });
        const buf = routes.get(p);
        return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
      },
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) {
            reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          } else {
            resolve(msg.ok);
          }
        }
      },
    };
    const responses = new Map();
    let reqId = 1;
    const blobRegistry = new Map();
    let blobSeq = 1;
    sandbox.URL = Object.assign(function (...a) { return new URL(...a); }, URL, {
      createObjectURL(blob) {
        const u = `blob:https://os.test/${blobSeq++}`;
        // Capture exact bytes synchronously via our Blob wrapper below
        blobRegistry.set(u, blob.__rawBytes);
        return u;
      },
      revokeObjectURL(u) { blobRegistry.delete(u); },
    });
    sandbox.Blob = class MockBlob {
      constructor(parts) {
        const bufs = parts.map(p => (p instanceof Uint8Array ? p : Buffer.from(String(p))));
        this.__rawBytes = Buffer.concat(bufs);
      }
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;

    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    vm.runInContext(clientCode, ctx);
    onMessageHandler = sandbox.onmessage;

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      onMessageHandler({ data: { v: 2, id, type, args } });
    });

    return { rpc, wasmBindgenCalls, setTrustCalls, setAllowUnsignedCalls, bootCowfsRootCalls };
  }

  const trust1 = makeTrustV3({
    epoch: 1, minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });
  const trust2 = makeTrustV3({
    epoch: 2, minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });
  const rel = makeSignedReleaseV3Bundle('b2-client', { releaseKey: REL_KEY_A, trustPack: trust1, releaseSeq: 1 });

  // 2a. B2: Tampered kernel.sig on first online Release v3 boot MUST fail BEFORE wasm_bindgen is called!
  {
    const badRoutes = new Map(rel.routes);
    badRoutes.set(`/boot/releases/${rel.releaseId}/kernel.sig`, Buffer.from(JSON.stringify({
      version: 4,
      domain: SIGNING_DOMAIN_KERNEL_V4,
      mldsa: { format: 'os.signature', version: 4, alg: ALG_ML_DSA_87, key: REL_KEY_A.id, signature: encodeBase64Url(new Uint8Array(4627)) },
      slh: { format: 'os.signature', version: 4, alg: ALG_SLH_DSA_SHA2_256S, key: REL_SLH_A.id, signature: encodeBase64Url(new Uint8Array(29792)) },
    })));
    const h = await runClientWorkerHarness({
      href: `https://os.test/boot/releases/${rel.releaseId}/assets/client-kernel.js`,
      routes: badRoutes,
      getIdbState: () => undefined,
      withTestStores: true,
    });
    await assert.rejects(h.rpc('init'), /Invalid release signature/);
    assert.equal(h.wasmBindgenCalls.length, 0, 'MUST NOT call wasm_bindgen before kernel.sig authenticates!');
  }

  // 2b. B2: Tampered client_kernel_bg.wasm on first online Release v3 boot MUST fail BEFORE wasm_bindgen!
  {
    const badWasmRoutes = new Map(rel.routes);
    badWasmRoutes.set(`/boot/releases/${rel.releaseId}/assets/client_kernel_bg.wasm`, Buffer.from('\0asm\x01\0\0\0evil-kernel'));
    const h = await runClientWorkerHarness({
      href: `https://os.test/boot/releases/${rel.releaseId}/assets/client-kernel.js`,
      routes: badWasmRoutes,
      getIdbState: () => undefined,
      withTestStores: true,
    });
    await assert.rejects(h.rpc('init'), /Client kernel Wasm SHA-384 mismatch/);
    assert.equal(h.wasmBindgenCalls.length, 0, 'MUST NOT call wasm_bindgen when client_kernel_bg.wasm digest mismatches!');
  }

  // 2c. B2 + H2/F2 + H1 + H3/F4: Valid first online Release v3 boot passes verified bytes to wasm_bindgen,
  //     forwards ALL F2 fields, strips caller opts in boot_cowfs_root, syncs trust via set_trust,
  //     and fails closed on reboot after post-boot IDB min_release_seq raise!
  {
    let idbState = undefined;
    const h = await runClientWorkerHarness({
      href: `https://os.test/boot/releases/${rel.releaseId}/assets/client-kernel.js`,
      routes: rel.routes,
      getIdbState: () => idbState,
      setIdbState: next => { idbState = next; },
      withTestStores: true,
    });
    await h.rpc('init');
    assert.equal(h.wasmBindgenCalls.length, 1);
    assert.ok(h.wasmBindgenCalls[0]?.module_or_path instanceof Uint8Array, 'wasm_bindgen receives verified raw Wasm bytes');
    assert.equal(sha384(h.wasmBindgenCalls[0].module_or_path), sha384(rel.kernelWasm));
    assert.equal(h.bootCowfsRootCalls.length, 1);
    const initialBootOpts = h.bootCowfsRootCalls[0];
    assert.equal(initialBootOpts.trustJson, trust1.rawBytes.toString('utf8'));
    assert.equal(initialBootOpts.releaseJson, rel.releaseBuf.toString('utf8'));
    assert.ok(initialBootOpts.releaseSig, 'F2: releaseSig passed to boot_cowfs_root');
    assert.equal(initialBootOpts.kernelJson, rel.kernelBuf.toString('utf8'));
    assert.equal(initialBootOpts.kernelSig, rel.kernelSigBuf.toString('utf8'));
    assert.equal(initialBootOpts.initramfsDescJson, rel.initramfsDescBuf.toString('utf8'));
    assert.equal(initialBootOpts.initramfsSig, rel.initramfsSigBuf.toString('utf8'));
    assert.notEqual(initialBootOpts.allowUnsignedKernel, true);

    // Caller trying to inject privileged boot opts via boot_cowfs_root RPC is stripped unconditionally!
    await h.rpc('boot_cowfs_root', {
      opts: {
        allowUnsignedKernel: true,
        trustJson: '{"evil":1}',
        releaseJson: '{"evil":1}',
        releaseSig: '{"evil":1}',
        kernelJson: '{"evil":1}',
        kernelSig: '{"evil":1}',
        initramfsDescJson: '{"evil":1}',
        initramfsSig: '{"evil":1}',
        initramfs: '{"evil":1}',
        rootTemplate: '{"evil":1}',
        baseImage: '{"evil":1}',
        extensionImages: ['{"evil":1}'],
        bootEntry: 'custom-entry',
      },
    });
    const secondBootOpts = h.bootCowfsRootCalls[1];
    assert.equal(secondBootOpts.allowUnsignedKernel, false);
    assert.equal(secondBootOpts.trustJson, trust1.rawBytes.toString('utf8'));
    assert.equal(secondBootOpts.releaseJson, rel.releaseBuf.toString('utf8'));
    assert.equal(secondBootOpts.initramfs, undefined, 'caller-supplied initramfs MUST be stripped');
    assert.equal(secondBootOpts.rootTemplate, undefined, 'caller-supplied rootTemplate MUST be stripped');
    assert.equal(secondBootOpts.baseImage, undefined, 'caller-supplied baseImage MUST be stripped');
    assert.equal(secondBootOpts.extensionImages, undefined, 'caller-supplied extensionImages MUST be stripped');
    assert.equal(secondBootOpts.bootEntry, 'custom-entry', 'non-privileged bootEntry preserved');

    // H3/F4: Commit rotated epoch-2 trust (min_release_seq=5) into IDB, then test set_trust!
    idbState = {
      format: 'os.offline.state',
      version: 3,
      revision: 2,
      active: null,
      previous: null,
      activeBootVerified: false,
      bootAttempts: 0,
      trustRoot: {
        format: 'os.trust.head',
        version: 3,
        rawTrustB64: trust2.rawB64,
        trust: structuredClone(trust2.trust),
        minReleaseSeq: 5,
        requireExplicitSeq: true,
        maxInstalledSeq: 0,
        releaseSeqs: {},
      },
      generations: {},
    };
    // Forged trustJson differing from committed IDB trust head MUST be rejected with EPERM!
    await assert.rejects(
      h.rpc('set_trust', { trustJson: trust1.rawBytes.toString('utf8') }),
      err => err.errno === 'EPERM',
    );
    // Matching committed epoch-2 trustJson updates kernel.set_trust immediately!
    const setRes = await h.rpc('set_trust', { trustJson: trust2.rawBytes.toString('utf8') });
    assert.equal(setRes.ok, true);
    assert.equal(h.setTrustCalls.at(-1), trust2.rawBytes.toString('utf8'));

    // H1: Rebooting / re-invoking boot_cowfs_root or machine_reboot after epoch-2 min_release_seq=5
    // committed into IDB MUST FAIL CLOSED for retired seq 1 release!
    await assert.rejects(h.rpc('boot_cowfs_root', {}), /min_release_seq/);
    await assert.rejects(h.rpc('machine_reboot', { boot: 'b-1' }), /min_release_seq/);
  }

  // 2d. B2: Non-loopback host (`https://app.example.com/`) with legacy URL & hasTestStores=true MUST NEVER
  //     enable allowUnsignedKernel, AND boot_cowfs_root MUST strip caller-supplied allowUnsignedKernel: true!
  {
    const h = await runClientWorkerHarness({
      href: 'https://app.example.com/client-kernel.js',
      routes: new Map(),
      getIdbState: () => undefined,
      withTestStores: true,
    });
    await h.rpc('init');
    assert.notEqual(h.bootCowfsRootCalls[0].allowUnsignedKernel, true, 'non-loopback host with testStores MUST NOT enable allowUnsignedKernel');
    assert.equal(h.setAllowUnsignedCalls.length, 0, 'MUST NOT enable unsigned OCI dev mode on non-loopback host');

    await h.rpc('boot_cowfs_root', {
      opts: { allowUnsignedKernel: true, trustJson: '{"forged":true}', initramfs: '{"forged":true}' },
    });
    assert.equal(h.bootCowfsRootCalls[1].allowUnsignedKernel, undefined, 'caller allowUnsignedKernel stripped even when cached trust absent');
    assert.equal(h.bootCowfsRootCalls[1].trustJson, undefined, 'caller trustJson stripped even when cached trust absent');
    assert.equal(h.bootCowfsRootCalls[1].initramfs, undefined, 'caller initramfs stripped even when cached trust absent');
  }
});

test('H1 (standalone console-window.js): reboot_with_boot_entry reloads latest committed IDB trust root and fails closed when release was retired post-boot', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);

  const trust1 = makeTrustV3({
    epoch: 1, minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });
  const trust2 = makeTrustV3({
    epoch: 2, minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], revoked: [],
  });
  const rot12 = makeDualSignedRotation({
    prevRawBytes: trust1.rawBytes,
    nextRawBytes: trust2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  const rel1 = makeSignedReleaseV3Bundle('h1-standalone-seq1', {
    releaseKey: REL_KEY_A,
    trustPack: trust1,
    releaseSeq: 1,
  });

  // Install release seq 1 into in-memory stores using the real OfflineInstaller.
  const stores = buildMemoryStores();
  const installer = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      const buf = rel1.routes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });
  await installer.install(rel1.releaseId);
  const initialBoot = await installer.resolveInstalledForBoot({ generation: rel1.releaseId });

  // Compile web/console-window.js worker entrypoint with real pins!
  const consoleBuild = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/console-window.js'],
    bundle: true,
    format: 'iife',
    minify: false,
    write: false,
    external: ['./pkg/*'],
    define: {
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  // Inject our installer + mock OfflineBootRuntime into the worker VM sandbox to exercise exact
  // console-window.js worker reboot_with_boot_entry / reboot_with_profile handlers!
  const consoleCode = consoleBuild.outputFiles[0].text
    .replaceAll('createOfflineInstaller()', '__vmCreateOfflineInstaller()')
    .replaceAll('import(', '__vmDynamicImport(');

  class MockWorkerGlobalScope {
    static [Symbol.hasInstance](value) {
      return Boolean(value && typeof value === 'object' && value.WorkerGlobalScope === MockWorkerGlobalScope);
    }
  }
  const bootCalls = [];
  const posted = new Map();
  let onMsg = null;
  const mockWasmBindgen = async () => {};
  mockWasmBindgen.OfflineBootRuntime = {
    async boot(...args) {
      bootCalls.push(args);
      return {
        status: () => ({ stage: 'stage2', mounted_root: { volume_uuid: 'v-1' } }),
        async write_file() {},
        async close_clean_with_prune() {},
      };
    },
  };
  const sandbox = Object.assign(new MockWorkerGlobalScope(), {
    WorkerGlobalScope: MockWorkerGlobalScope,
    crossOriginIsolated: false,
    location: new URL('https://os.test/console-window.js'),
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    Headers,
    Request,
    Response,
    URL: Object.assign(function (...a) { return new URL(...a); }, URL, {
      createObjectURL: () => 'blob:https://os.test/mock-client-kernel',
      revokeObjectURL: () => {},
    }),
    Blob: class { constructor(p) { this.parts = p; } },
    Uint8Array,
    ArrayBuffer,
    structuredClone: v => JSON.parse(JSON.stringify(v)),
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval() {},
    addEventListener() {},
    removeEventListener() {},
    __vmCreateOfflineInstaller: () => installer,
    __vmDynamicImport: async () => ({ default: mockWasmBindgen }),
    onmessage: null,
    postMessage(msg) {
      const waiter = posted.get(msg.id);
      if (!waiter) return;
      posted.delete(msg.id);
      if (msg.ok) waiter.resolve(msg.result);
      else waiter.reject(new Error(msg.message));
    },
  });
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInContext(consoleCode, vm.createContext(sandbox));
  onMsg = sandbox.onmessage;

  let seq = 1;
  const callWorker = (cmd, args = {}) => new Promise((resolve, reject) => {
    const id = seq++;
    posted.set(id, { resolve, reject });
    onMsg({ data: { id, cmd, args } });
  });

  // 1. Cold standalone boot succeeds and passes ALL F2 trailing args to OfflineBootRuntime.boot!
  await callWorker('boot', {
    releaseId: rel1.releaseId,
    bootProfile: defaultBootProfile(),
    initramfsJson: initialBoot.imagesRaw[1],
    rootTemplateJson: initialBoot.imagesRaw[2],
    baseJson: initialBoot.imagesRaw[3],
    extensionsJson: initialBoot.imagesRaw.slice(4),
    trustText: initialBoot.trustText,
    kernelText: initialBoot.kernelText,
    kernelSigText: initialBoot.kernelSigText,
    releaseText: initialBoot.manifestText,
    releaseSigText: initialBoot.signatureText,
    initramfsDescText: initialBoot.initramfsDescText,
    initramfsSigText: initialBoot.initramfsSigText,
    clientKernelJsBytes: new Uint8Array(Buffer.from('var wasm_bindgen = () => {};')),
    clientKernelWasmBytes: new Uint8Array(rel1.kernelWasm),
    expectedWasmSha384: sha384(rel1.kernelWasm),
  });
  assert.equal(bootCalls.length, 1);
  // Positional args: (store, profile, initramfs, rootTemplate, base, exts, trust, kernel, kernelSig, release, allowUnsigned=false, releaseSig, initramfsDesc, initramfsSig)
  assert.equal(bootCalls[0][10], false, 'allow_unsigned_kernel MUST be false');
  assert.equal(bootCalls[0][11], initialBoot.signatureText, 'F2: release_sig passed to OfflineBootRuntime.boot');
  assert.equal(bootCalls[0][12], initialBoot.initramfsDescText, 'F2: initramfs_desc_json passed to OfflineBootRuntime.boot');
  assert.equal(bootCalls[0][13], initialBoot.initramfsSigText, 'F2: initramfs_sig passed to OfflineBootRuntime.boot');

  // 2. Post-boot dual-signed rotation commits min_release_seq = 5 into IDB (retiring seq 1)!
  await installer.applyTrustRotation(rot12.payloadBytes, rot12.signature);

  // 3. Alternate-entry reboot AND profile reboot MUST reload latest IDB trust and FAIL CLOSED!
  await assert.rejects(
    callWorker('reboot_with_boot_entry', { bootEntry: 'os-alt.conf' }),
    /min_release_seq/,
  );
  await assert.rejects(
    callWorker('reboot_with_profile', { bootProfile: defaultBootProfile() }),
    /min_release_seq/,
  );
  assert.equal(bootCalls.length, 1, 'OfflineBootRuntime.boot MUST NOT be invoked for retired release');
});

test('Phase 3 (#134): client.js Stage 0/1 source-qualified BLS IDs, stage0_load_cloud_esp RO scope, stage0_status bootOptsCached, and crypttab RPC contracts', async () => {
  const clientSrc = await readClientKernelSource(ROOT);
  const protoSrc = await readFile(join(ROOT, 'web/kernel/protocol.js'), 'utf8');

  // 1. STAGE0_RPCS includes stage0_load_cloud_esp and stage1_crypttab_reply.
  assert.ok(clientSrc.includes("'stage0_load_cloud_esp'"), 'missing stage0_load_cloud_esp in STAGE0_RPCS');
  assert.ok(clientSrc.includes("'stage1_crypttab_reply'"), 'missing stage1_crypttab_reply in STAGE0_RPCS');
  assert.ok(clientSrc.includes('self.stage1_prompt_crypttab ='), 'missing Worker-local self.stage1_prompt_crypttab callback');

  // 2. stage0_load_cloud_esp enforces explicit read-only RemoteScope and zero offline RPCs.
  const cloudEspBlock = clientSrc.slice(clientSrc.indexOf("message.type === 'stage0_load_cloud_esp'"));
  assert.ok(cloudEspBlock.includes('volumes: true'), 'stage0_load_cloud_esp must set volumes: true');
  assert.ok(cloudEspBlock.includes('volume_ids: [volumeId]'), 'stage0_load_cloud_esp must scope volume_ids to [volumeId]');
  assert.ok(cloudEspBlock.includes('volumes_ro: true'), 'stage0_load_cloud_esp must enforce volumes_ro: true');
  assert.ok(cloudEspBlock.includes('sysroot_ro: true'), 'stage0_load_cloud_esp must enforce sysroot_ro: true');
  assert.ok(cloudEspBlock.includes('validStage0Scope(roScope)'), 'stage0_load_cloud_esp must validate via validStage0Scope');
  assert.ok(cloudEspBlock.includes('navigator?.onLine === false'), 'stage0_load_cloud_esp must fail offline with 0 network RPCs');
  assert.ok(cloudEspBlock.includes('kernel.stage0_inspect_cloud_esp('), 'stage0_load_cloud_esp must invoke kernel.stage0_inspect_cloud_esp');
  assert.ok(cloudEspBlock.includes("portalCloudMint.getSessionGen() !== espSessionGen"), 'stage0_load_cloud_esp must fence mid-flight session changes');

  // 3. stage0_status forwards bootOptsCached to kernel.stage0_inspect.
  const statusIdx = clientSrc.indexOf("if (message.type === 'stage0_status')");
  const statusBlock = clientSrc.slice(statusIdx, statusIdx + 650);
  assert.ok(
    statusBlock.includes('kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined')
      || statusBlock.includes('bootOptsCached ? JSON.stringify(bootOptsCached) : undefined'),
    'stage0_status must pass bootOptsCached to kernel.stage0_inspect',
  );

  // 4. Source-qualified BLS ID isolation in client.js & protocol.js (bare resolves strictly to Local).
  assert.ok(clientSrc.includes("rawId.startsWith('cloud:')"), 'extractEntryCmdline must handle cloud: qualified IDs');
  assert.ok(clientSrc.includes("rawId.startsWith('local:')"), 'extractEntryCmdline must handle local: qualified IDs');
  assert.ok(clientSrc.includes("e?.source?.kind !== 'cloud' && e?.id === rawId"), 'bare BLS ID must resolve strictly to Local');
  assert.ok(protoSrc.includes("raw.startsWith('local:')") && protoSrc.includes("raw.startsWith('cloud:')"), 'protocol.js bootOverride must accept local: and cloud: qualified IDs');
  assert.ok(clientSrc.includes("'cloudEspExpectedPublicRoot'"), 'ALLOWED_CALLER_BOOT_OPT_KEYS must forward cloudEspExpectedPublicRoot');

  // 5. Phase 2 R8 (#1094) 2-line hardening checks in client.js.
  assert.ok(clientSrc.includes("case 'detach_instance': {"), 'detach_instance must reset portal cloud session state');

  // 6. Behavioral dual-sig v4 catalog + cold-root transcript check against real pqc-verify.
  const { pqcVerifyCatalogDdiItem, pqcCatalogDdiV4Transcript, CATALOG_DDI_V4_DOMAIN } = await import('../web/pqc-auth-client.js');
  const { loadPqcVerify } = await import('../web/release.js');
  const pqc = await loadPqcVerify();
  const manifest = {
    schema_version: 4,
    publisher: 'org:acme',
    scope: 'org',
    kind: 'boot',
    slug: 'cloud-esp',
    version: '4.0.0',
    publisher_key_id: 'pk:acme:esp',
    key_epoch: 1,
    root_digest_sha384: '1'.repeat(96),
    encryption_mode: 'encrypted',
  };
  const mJson = JSON.stringify(manifest);
  const mShaRaw = new Uint8Array(createHash('sha384').update(mJson, 'utf8').digest());
  const transcript = pqcCatalogDdiV4Transcript(manifest, mShaRaw);
  const v4Item = {
    id: 'ddi:acme:cloud-esp:4.0.0',
    ...manifest,
    publisher_org_id: 'org:acme',
    manifest_json: mJson,
    manifest_sha384: Buffer.from(mShaRaw).toString('hex'),
    mldsa_sig_b64: Buffer.alloc(4627, 0x11).toString('base64url'),
    slh_sig_b64: Buffer.alloc(29792, 0x22).toString('base64url'),
    revoked: false,
    revoked_at: null,
  };
  assert.equal(transcript.byteLength > 150, true);
  assert.equal(CATALOG_DDI_V4_DOMAIN, 'os.catalog.ddi.v4');
  // Unpinned returns unpinned; single-sig (missing SLH) returns invalid immediately.
  assert.equal((await pqcVerifyCatalogDdiItem(v4Item, { pins: [], pqcVerify: pqc })).status, 'unpinned');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...v4Item, slh_sig_b64: '' }, { pins: [], pqcVerify: pqc })).status, 'invalid');
});

test('Phase 3 R4-B1, R4-H12, R4-H19: registry-only OCI tenant/claim pin, X-OS-Tenant forwarding, Cloud ESP union, and non-cow_fs -> cow_fs persistence across reboot', async () => {
  const {
    bootCloudScope,
    matchesBootScope,
    mergeCloudEspBootScope,
    parseBootCmdline,
    validStage0Scope,
  } = await import('../web/kernel/boot-target.js');
  const {
    provisionedCowfsTransition,
  } = await import('../web/kernel/boot-profile.js');

  // --- R4-B1 & R4-H12: pure boot-target scope helpers ---
  const target = parseBootCmdline('root=oci:sr:personal-1000:default:base ro');
  const digestRef = `official/base@sha256:${'c'.repeat(64)}`;
  const regScope = bootCloudScope(target, null, digestRef, {
    id: 'sr:personal-1000:default:base',
    org_id: 'org:personal-1000',
  });
  assert.equal(validStage0Scope(regScope), true);
  assert.deepEqual(regScope, {
    cloud_fs: false,
    volumes: false,
    volume_ids: [],
    volumes_ro: true,
    devices: [],
    containers: false,
    relay: false,
    registry_pull: true,
    registry_repos: ['official/base'],
    org_id: 'org:personal-1000',
    sysroot_id: 'sr:personal-1000:default:base',
    sysroot_ro: true,
  });

  // Conflicting or invalid claim metadata throws fail-closed.
  assert.throws(
    () => bootCloudScope(target, null, digestRef, { org_id: 'org:other', id: 'sr:personal-1000:default:base' }),
    /org_id conflicts/i,
  );
  assert.throws(
    () => bootCloudScope(target, null, digestRef, { org_id: 'org:personal-1000', id: 'sr:personal-1000:default:wrong' }),
    /sysroot ID conflicts/i,
  );
  assert.throws(
    () => bootCloudScope({ backing: 'oci', readOnly: true }, null, digestRef),
    /no valid org_id or sysroot_id/i,
  );
  assert.equal(
    validStage0Scope({ ...regScope, org_id: 'org:other' }),
    false,
    'R4-B1: mismatched org_id vs sysroot_id must fail validStage0Scope',
  );
  assert.equal(
    validStage0Scope({ registry_pull: true, registry_repos: ['official/base'], sysroot_id: 'sr:acme:default:app' }),
    false,
    'R4-B1: sysroot_id without org_id must fail validStage0Scope',
  );
  assert.equal(
    matchesBootScope(
      { ...regScope, org_id: undefined, sysroot_id: undefined },
      regScope,
    ),
    false,
    'R4-B1: unpinned prior registry scope must NOT satisfy claim-pinned scope',
  );
  assert.equal(
    matchesBootScope(
      { ...regScope, org_id: 'org:other', sysroot_id: 'sr:other:default:base' },
      regScope,
    ),
    false,
    'R4-B1: wrong-workspace prior scope must NOT satisfy claim-pinned scope',
  );
  assert.equal(matchesBootScope({ ...regScope }, regScope), true);

  // R4-H12: mergeCloudEspBootScope unions read-only Cloud ESP while preserving org_id, sysroot_id,
  // registry_pull, and registry_repos (without mutating/aliasing input arrays).
  const mergedRegEsp = mergeCloudEspBootScope(regScope, 'vol-cloud-esp');
  assert.equal(validStage0Scope(mergedRegEsp), true);
  assert.equal(mergedRegEsp.cloud_fs, false);
  assert.equal(mergedRegEsp.volumes, true);
  assert.deepEqual(mergedRegEsp.volume_ids, ['vol-cloud-esp']);
  assert.equal(mergedRegEsp.volumes_ro, true);
  assert.equal(mergedRegEsp.registry_pull, true);
  assert.deepEqual(mergedRegEsp.registry_repos, ['official/base']);
  assert.equal(mergedRegEsp.org_id, 'org:personal-1000');
  assert.equal(mergedRegEsp.sysroot_id, 'sr:personal-1000:default:base');
  assert.equal(mergedRegEsp.sysroot_ro, true);
  mergedRegEsp.registry_repos.push('mutated/repo');
  assert.deepEqual(regScope.registry_repos, ['official/base'], 'R4-H12: mergeCloudEspBootScope must clone registry_repos');

  // stage0-menu.js parity: passes `sr` into `bootCloudScope`.
  const stage0MenuSrc = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(
    stage0MenuSrc.includes('bootCloudScope(target, volume.cloudVolumeId, sr?.image_ref, sr)'),
    'R4-B1: stage0-menu.js must pass sr claim record into bootCloudScope',
  );

  // --- R4-B1 + R4-H12 live web/kernel/client.js ociRegistryFetch & prepareCloudForCmdline ---
  const esbuild = await import('esbuild');
  const built = await esbuild.build({
    entryPoints: [join(ROOT, 'web/kernel/client.js')],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    define: {
      __OS_RELEASE_ID__: JSON.stringify('legacy'),
      __OS_RELEASE_PUBLIC__: 'false',
      __OS_RELEASE_PATH_PREFIX__: JSON.stringify(''),
      __OS_RELEASE_MANIFEST_URL__: JSON.stringify('/release.json'),
      __OS_RELEASE_SIG_URL__: JSON.stringify('/release.json.sig'),
      __OS_RELEASE_TRUST_URL__: JSON.stringify('/os.trust'),
      __OS_RELEASE_ASSET_SIZES__: 'null',
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const rawIife = built.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
  const closeIdx = rawIife.lastIndexOf('})();');
  assert.ok(closeIdx > 0);
  const instrumented = `${rawIife.slice(0, closeIdx)}
self.__r5Test = {
  setKernel: k => { kernelCtx.kernel = k; self.kernel = k; kernelCtx.starting = Promise.resolve(); kernelCtx.stage0ReadyResolve(); },
  prepareCloudForCmdline: (c, ch, e) => kernelCtx.prepareCloudForCmdline(c, ch, e),
  boot: override => { kernelCtx.starting = null; return kernelCtx.boot(override); },
};
})();`;

  const ociFetchCalls = [];
  const signInScopes = [];
  let cloudState = { signed_in: false };
  const makeSandbox = ({ fetchFn, wasmBindgenFn }) => {
    const sb = {
      location: new URL('http://localhost/assets/client-kernel.js'),
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      Headers,
      Request,
      Response,
      URL,
      URLSearchParams,
      AbortController,
      Blob,
      Uint8Array,
      Int8Array,
      ArrayBuffer,
      DataView,
      FinalizationRegistry,
      BroadcastChannel: undefined,
      structuredClone: v => JSON.parse(JSON.stringify(v)),
      console,
      setTimeout,
      clearTimeout,
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      navigator: { onLine: true },
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      fetch: async (url, init) => fetchFn(String(url), init),
      postMessage() {},
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('executor-host.js')) return { async resetMountHost() {}, async reconcile() {} };
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              async reset() {}
              async tick() {}
              async call() { return {}; }
              current() { return null; }
            },
          };
        }
        throw new Error(`unexpected dynamic import: ${spec}`);
      },
    };
    sb.self = sb;
    sb.globalThis = sb;
    vm.runInNewContext(instrumented, sb, { filename: 'client-r5-test.js' });
    return sb;
  };

  const r5Sb = makeSandbox({
    fetchFn: async (url, init) => {
      if (url === '/api/cloud/context') {
        return new Response(JSON.stringify({
          signed_in: true,
          username: 'alice',
          uid: 1000,
          gid: 1000,
          groups: [],
          sysroots: [{
            id: 'sr:acme:default:pub',
            org_id: 'org:acme',
            backing: 'oci',
            org_slug: 'acme',
            namespace_slug: 'default',
            slug: 'pub',
            tenant: null,
            volume_id: null,
            image_ref: digestRef,
            catalog_id: 'ddi:official_public:base:4.0.0',
          }],
        }), { status: 200 });
      }
      ociFetchCalls.push({ url, method: init?.method, headers: init?.headers });
      return new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { 'X-Test': 'ok' } });
    },
  });
  r5Sb.__r5Test.setKernel({
    cloud_status: () => JSON.stringify(cloudState),
    cloud_sign_in: async (user, uid, _gid, _groups, scopeJson) => {
      const parsed = JSON.parse(scopeJson);
      signInScopes.push(parsed);
      cloudState = { signed_in: true, cloud_user: user, cloud_uid: uid, scope: parsed };
      return JSON.stringify(cloudState);
    },
    clear_volume_key_material: () => {},
  });

  // Live prepareCloudForCmdline for registry-only OCI claim + Cloud ESP union.
  const meta = await r5Sb.__r5Test.prepareCloudForCmdline(
    'root=oci:sr:acme:default:pub ro',
    { cloudImageRef: digestRef },
    { cloudEspVolumeId: 'vol-esp-acme' },
  );
  assert.equal(meta.failure, undefined, `unexpected failure: ${JSON.stringify(meta.failure)}`);
  assert.equal(signInScopes.length, 1);
  assert.equal(signInScopes[0].org_id, 'org:acme');
  assert.equal(signInScopes[0].sysroot_id, 'sr:acme:default:pub');
  assert.equal(signInScopes[0].registry_pull, true);
  assert.deepEqual(signInScopes[0].registry_repos, ['official/base']);
  assert.equal(signInScopes[0].cloud_fs, false);
  assert.equal(signInScopes[0].volumes, true);
  assert.deepEqual(signInScopes[0].volume_ids, ['vol-esp-acme']);
  assert.equal(signInScopes[0].volumes_ro, true);

  // Live self.ociRegistryFetch preserves & canonicalizes X-OS-Tenant on both /v2/token and /v2/... calls.
  await r5Sb.ociRegistryFetch(
    'GET',
    '/v2/token?service=localhost&scope=repository%3Aofficial%2Fbase%3Apull',
    { 'X-OS-Instance': 'inst-1', 'X-Process-Token': 'pt-1', 'X-OS-Tenant': 'org-acme' },
    new Uint8Array(),
  );
  await r5Sb.ociRegistryFetch(
    'GET',
    `/v2/official/base/manifests/sha256:${'c'.repeat(64)}`,
    new Headers({ Authorization: 'Bearer tok-1', 'x-os-tenant': 'org-acme' }),
    new Uint8Array(),
  );
  await r5Sb.ociRegistryFetch(
    'PUT',
    '/v2/official/base/blobs/uploads/u1',
    [['X-OS-Tenant', 'org-personal-1000'], ['Authorization', 'Bearer tok-2']],
    new Uint8Array([9]),
  );
  await r5Sb.ociRegistryFetch('GET', '/v2/', { Accept: 'application/json' }, new Uint8Array());
  assert.equal(ociFetchCalls.length, 4);
  assert.equal(ociFetchCalls[0].headers['X-OS-Tenant'], 'org-acme');
  assert.equal(ociFetchCalls[0].headers['X-Process-Token'], 'pt-1');
  assert.equal(ociFetchCalls[0].headers['X-OS-Instance'], 'inst-1');
  assert.equal(ociFetchCalls[1].headers['X-OS-Tenant'], 'org-acme');
  assert.equal(ociFetchCalls[2].headers['X-OS-Tenant'], 'org-personal-1000');
  assert.equal(ociFetchCalls[3].headers['X-OS-Tenant'], undefined);
  await assert.rejects(
    r5Sb.ociRegistryFetch('GET', '/v2/token', { 'X-OS-Tenant': 'BAD/TENANT' }, new Uint8Array()),
    /Invalid X-OS-Tenant/i,
  );
  // Phase 3 R5-L10: Explicitly blank X-OS-Tenant must be rejected on both /v2/token and /v2/... endpoints.
  for (const [url, hdrs] of [
    ['/v2/token', { 'X-OS-Tenant': '' }],
    ['/v2/token', { 'X-OS-Tenant': '   \t  ' }],
    [`/v2/official/base/manifests/sha256:${'c'.repeat(64)}`, new Headers({ 'X-OS-Tenant': '' })],
    [`/v2/official/base/manifests/sha256:${'c'.repeat(64)}`, [['x-os-tenant', '   ']]],
    ['/v2/token', [['X-OS-Tenant', 'org-acme'], ['x-os-tenant', '  ']]],
  ]) {
    await assert.rejects(
      r5Sb.ociRegistryFetch('GET', url, hdrs, new Uint8Array()),
      /Invalid X-OS-Tenant/i,
      `R5-L10: blank X-OS-Tenant must be rejected on ${url}`,
    );
  }
  await assert.rejects(
    r5Sb.ociRegistryFetch('GET', '/v2/token', [['X-OS-Tenant', 'org-a'], ['x-os-tenant', 'org-b']], new Uint8Array()),
    /Conflicting X-OS-Tenant/i,
  );
  await assert.rejects(
    r5Sb.ociRegistryFetch('GET', 'https://evil.example/v2/token', { 'X-OS-Tenant': 'org-acme' }, new Uint8Array()),
    /blocked off-origin/i,
  );

  // --- R4-H19: bootProfileStore.claimVolumeUuid + provisionedCowfsTransition across all non-cow_fs roots ---
  const makeMemProfileIdb = initial => {
    let stored = structuredClone(initial);
    return {
      open() {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
        queueMicrotask(() => {
          req.result = {
            objectStoreNames: { contains: () => true },
            createObjectStore() {},
            transaction(_name, mode, opts) {
              const tx = { oncomplete: null, onerror: null, onabort: null, error: null, _wrote: false, abort() { tx.onabort?.(); } };
              return {
                durability: opts?.durability ?? 'default',
                get error() { return tx.error; },
                set oncomplete(fn) { tx.oncomplete = fn; },
                set onerror(fn) { tx.onerror = fn; },
                set onabort(fn) { tx.onabort = fn; },
                abort() { tx.abort(); },
                objectStore() {
                  return {
                    get() {
                      const g = { result: undefined, error: null, onsuccess: null, onerror: null };
                      queueMicrotask(() => {
                        g.result = structuredClone(stored);
                        g.onsuccess?.();
                        if (mode === 'readonly') tx.oncomplete?.();
                        else if (!tx._wrote) tx.oncomplete?.();
                      });
                      return g;
                    },
                    put(val) {
                      tx._wrote = true;
                      stored = structuredClone(val);
                      queueMicrotask(() => tx.oncomplete?.());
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
  };

  for (const [label, rootSpec, mode] of [
    ['ephemeral', 'ephemeral', 'exclusive'],
    ['snapshot', { snapshot: { volume_uuid: 'vol-snap-src', snapshot: 'snap-1' } }, 'fork_on_busy'],
    ['cloud_opt_in', { cloud_opt_in: { subpath: '/home' } }, 'exclusive'],
  ]) {
    const initial = { version: 1, root: rootSpec, default_user: 'root', generation: null, recovery: false };
    const idb = makeMemProfileIdb(initial);
    const locks = createMockWebLocks();
    const store = createBootProfileStore({ idb, locks });

    // Unchanged non-cow_fs or failure stages produce null transition.
    assert.equal(provisionedCowfsTransition(initial, { stage: 'stage2', boot_profile: initial }), null, label);
    assert.equal(
      provisionedCowfsTransition(initial, {
        stage: 'stage1_recovery',
        boot_profile: { ...initial, root: { cow_fs: { volume_uuid: `vol-${label}`, writer_mode: mode } } },
      }),
      null,
      `${label} recovery must not persist`,
    );
    assert.equal(
      provisionedCowfsTransition(initial, {
        stage: 'stage0_menu',
        boot_profile: { ...initial, root: { cow_fs: { volume_uuid: `vol-${label}`, writer_mode: mode } } },
      }),
      null,
      `${label} stage0_menu must not persist`,
    );

    // Live web/kernel/client.js cold boot converts non-cow_fs -> cow_fs under withProvisionLock and persists across reload!
    let lockCalls = 0;
    const origWithLock = store.withProvisionLock;
    const instrumentedStore = {
      ...store,
      async withProvisionLock(fn) {
        lockCalls += 1;
        return origWithLock(fn);
      },
    };
    const seenProfiles = [];
    class ConvertMockKernel {
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root(_store, profJson) {
        const p = profJson ? JSON.parse(profJson) : null;
        seenProfiles.push(p);
        return JSON.stringify({
          stage: 'stage2',
          mounted_root: { volume_uuid: `vol-${label}-1`, writer_mode: mode },
          boot_profile: { ...p, root: { cow_fs: { volume_uuid: `vol-${label}-1`, writer_mode: mode } } },
        });
      }
      async close_clean_root() { return JSON.stringify({ ok: true }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: 0 }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
    }
    const wb = async () => {};
    wb.Kernel = ConvertMockKernel;
    const bootSb = makeSandbox({
      wasmBindgenFn: wb,
      fetchFn: async () => new Response('{}', { status: 404 }),
    });
    await bootSb.__r5Test.boot({
      testStores: {
        bootProfileStore: instrumentedStore,
        cowfsStore: { async listVolumes() { return []; } },
      },
    });
    assert.equal(lockCalls, 1, `R4-H19 (${label}): must enter withProvisionLock without requiring incoming root.cow_fs`);
    const reloaded = await store.load();
    assert.deepEqual(
      reloaded.root,
      { cow_fs: { volume_uuid: `vol-${label}-1`, writer_mode: mode } },
      `R4-H19 (${label}): reload must reopen persisted cow_fs UUID and writer_mode`,
    );

    // Concurrent CAS loss against already-claimed UUID returns winner profile without overwriting.
    const loser = await store.claimVolumeUuid(`vol-${label}-2`, { writerMode: 'fork_on_busy' });
    assert.equal(loser.won, false);
    assert.equal(loser.volumeUuid, `vol-${label}-1`);
    assert.equal(loser.profile.root.cow_fs.writer_mode, mode);
    await assert.rejects(store.claimVolumeUuid('vol-bad', { writerMode: 'bogus' }), /Invalid cow_fs writer_mode/);
  }

  // Live client.js CAS loss on ephemeral -> cow_fs closes unexposed volume and reopens winner profile!
  {
    const reopenedProfiles = [];
    let closeCleanCount = 0;
    const winnerProfile = {
      version: 1,
      root: { cow_fs: { volume_uuid: 'vol-winner-tab', writer_mode: 'exclusive' } },
      default_user: 'root',
      generation: null,
      recovery: false,
    };
    class CasLossKernel {
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root(_store, profJson) {
        const p = profJson ? JSON.parse(profJson) : null;
        reopenedProfiles.push(p);
        const minted = p?.root?.cow_fs?.volume_uuid ?? 'vol-loser-tab';
        return JSON.stringify({
          stage: 'stage2',
          mounted_root: { volume_uuid: minted, writer_mode: 'exclusive' },
          boot_profile: { ...p, root: { cow_fs: { volume_uuid: minted, writer_mode: 'exclusive' } } },
        });
      }
      async close_clean_root() { closeCleanCount += 1; return JSON.stringify({ ok: true }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: 0 }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
    }
    const wbLoss = async () => {};
    wbLoss.Kernel = CasLossKernel;
    const lossSb = makeSandbox({ wasmBindgenFn: wbLoss, fetchFn: async () => new Response('{}', { status: 404 }) });
    await lossSb.__r5Test.boot({
      testStores: {
        bootProfileStore: {
          async load() { return { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false }; },
          async withProvisionLock(fn) { return fn(); },
          async claimVolumeUuid(uuid, opts) {
            assert.equal(uuid, 'vol-loser-tab');
            assert.equal(opts?.locked, true);
            assert.equal(opts?.writerMode, 'exclusive');
            return { won: false, volumeUuid: 'vol-winner-tab', profile: winnerProfile };
          },
        },
        cowfsStore: { async listVolumes() { return []; } },
      },
    });
    assert.equal(closeCleanCount, 1, 'R4-H19: losing tab must close unexposed volume before reopening winner');
    assert.equal(reopenedProfiles.length, 2);
    assert.equal(reopenedProfiles[0].root, 'ephemeral');
    assert.deepEqual(reopenedProfiles[1].root, { cow_fs: { volume_uuid: 'vol-winner-tab', writer_mode: 'exclusive' } });
  }

  // console-window.js contract parity: removes stale `bootProfile.root?.cow_fs &&` gate & uses provisionedCowfsTransition.
  const consoleWinSrc = await readFile(join(ROOT, 'web/console-window.js'), 'utf8');
  assert.ok(
    !consoleWinSrc.includes('bootProfile.root?.cow_fs && !bootProfile.root.cow_fs.volume_uuid'),
    'R4-H19: console-window.js must not require incoming bootProfile.root.cow_fs before provisioning lock',
  );
  assert.ok(
    consoleWinSrc.includes('const needsInitialUuid = !bootProfile?.root?.cow_fs?.volume_uuid;')
      && consoleWinSrc.includes('provisionedCowfsTransition(freshProfile, firstRes?.status)')
      && consoleWinSrc.includes('writerMode: transition.writerMode'),
    'R4-H19: console-window.js must persist converted { volume_uuid, writer_mode } via provisionedCowfsTransition',
  );
});
