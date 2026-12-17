// OfflineInstaller atomic pinning, rollback, streaming OPFS writes, and Stage 1 boot helper tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  CACHE_PREFIX,
  CHUNK_SIZE_MIN,
  MANIFEST_MAX,
  PQC_VERIFY_CACHE_NAME,
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_RELEASE_V4,
  createBrowserOpfsStore,
  createOfflineInstaller,
  createOfflineSwHandler,
  encodeBase64Url,
} from '../web/kernel/offline-installer.js';
import {
  pqc,
  sha384,
  chunkDigests,
  signDetachedV3,
  makeTrustV3,
  getReleaseTestKeys,
  buildMemoryStores,
  makeSignedReleaseV3Bundle,
  makeMemoryCachesApi,
} from './support/release-fixtures.mjs';

const {
  ROOT_ML_1,
  ROOT_SLH_1,
  REL_KEY_A,
  REL_KEY_REVOKED,
  REL_SLH_A,
  ATTACKER_ML,
} = getReleaseTestKeys();

test('OfflineInstaller pins Release v3 (ML-DSA-87 + SHA-384 + pqc-verify) atomically, refuses bad updates keeping A intact, and rolls back on crash', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_REVOKED],
    revoked: [REL_KEY_REVOKED.id],
  });
  const genA = makeSignedReleaseV3Bundle('gen-A', { releaseKey: REL_KEY_A, trustPack });
  const genB = makeSignedReleaseV3Bundle('gen-B', { releaseKey: REL_KEY_A, trustPack });

  const stores = buildMemoryStores();
  let activeRoutes = genA.routes;
  let networkEnabled = true;

  const installer = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      if (!networkEnabled) throw new Error('Network disabled (offline boot)');
      const buf = activeRoutes.get(url);
      if (!buf) return new Response(null, { status: 404 });
      return new Response(buf, { status: 200 });
    },
  });

  // 1. Install healthy generation A and boot offline with network disabled.
  await installer.install(genA.releaseId);
  assert.equal((await installer.getState()).active, genA.releaseId);
  assert.equal((await installer.getState()).activeBootVerified, false);
  // Confirm pqc-verify assets were pre-cached into PQC_VERIFY_CACHE_NAME & release cache!
  assert.ok(stores.cacheStore.cachesMap.get(PQC_VERIFY_CACHE_NAME)?.has('/pqc_verify_bg.wasm'));
  assert.ok(stores.cacheStore.cachesMap.get(PQC_VERIFY_CACHE_NAME)?.has('/pqc-verify.js'));
  assert.ok(stores.cacheStore.cachesMap.get(`${CACHE_PREFIX}${genA.releaseId}`)?.has(`/boot/releases/${genA.releaseId}/assets/pqc_verify_bg.wasm`));

  networkEnabled = false;
  const bootA = await installer.beginOfflineBoot();
  assert.equal(bootA.releaseId, genA.releaseId);
  assert.equal(bootA.rolledBack, false);
  await installer.markBootHealthy(genA.releaseId);
  assert.equal((await installer.getState()).activeBootVerified, true);

  // 2. Tampered/revoked/unknown/incomplete/bad-initramfs/v2 installs MUST fail and keep A intact!
  networkEnabled = true;
  const badCases = [
    ['tampered blob byte', makeSignedReleaseV3Bundle('bad-blob', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes, blobs }) => {
          const utilSha = ctx.initramfsImg.entries.find(e => e.path === '/bin/utilities').node.sha384;
          const mutated = Buffer.from(blobs.get(utilSha));
          mutated[0] ^= 0xff;
          routes.set(`/boot/blobs/${utilSha}`, mutated);
        };
      },
    })],
    ['tampered boot asset byte', makeSignedReleaseV3Bundle('bad-boot-asset', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes, releaseId }) => {
          routes.set(`/boot/releases/${releaseId}/assets/index.html`, Buffer.from('<!doctype html><title>tampered</title>'));
        };
      },
    })],
    ['tampered chunk digest', makeSignedReleaseV3Bundle('bad-chunk', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        const util = ctx.initramfsImg.entries.find(e => e.path === '/bin/utilities');
        util.node.chunks[1] = 'f'.repeat(96);
      },
    })],
    ['revoked publisher key', makeSignedReleaseV3Bundle('bad-revoked', {
      releaseKey: REL_KEY_REVOKED,
      trustPack,
    })],
    ['unknown publisher key', makeSignedReleaseV3Bundle('bad-unknown', {
      releaseKey: ATTACKER_ML,
      trustPack,
    })],
    ['invalid signature (legacy single-sig v3)', makeSignedReleaseV3Bundle('bad-single-v3', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes, releaseId }) => {
          const relBytes = routes.get(`/boot/releases/${releaseId}/manifest.json`);
          routes.set(`/boot/releases/${releaseId}/signature.json`, Buffer.from(JSON.stringify(
            signDetachedV3(REL_KEY_A, SIGNING_DOMAIN_RELEASE_V3, relBytes),
          )));
        };
      },
    })],
    ['invalid signature (zeroed dual v4)', makeSignedReleaseV3Bundle('bad-sig', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes, releaseId, keyId }) => {
          routes.set(`/boot/releases/${releaseId}/signature.json`, Buffer.from(JSON.stringify({
            version: 4,
            domain: SIGNING_DOMAIN_RELEASE_V4,
            mldsa: {
              format: 'os.signature',
              version: 4,
              alg: ALG_ML_DSA_87,
              key: keyId,
              signature: encodeBase64Url(new Uint8Array(4627)),
            },
            slh: {
              format: 'os.signature',
              version: 4,
              alg: ALG_SLH_DSA_SHA2_256S,
              key: REL_SLH_A.id,
              signature: encodeBase64Url(new Uint8Array(29792)),
            },
          })));
        };
      },
    })],
    ['interrupted missing blob', makeSignedReleaseV3Bundle('bad-missing', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes }) => {
          const utilSha = ctx.initramfsImg.entries.find(e => e.path === '/bin/utilities').node.sha384;
          routes.delete(`/boot/blobs/${utilSha}`);
        };
      },
    })],
    ['missing initramfs binary (/bin/cowfsck)', makeSignedReleaseV3Bundle('bad-initramfs', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.initramfsImg.entries = ctx.initramfsImg.entries.filter(e => e.path !== '/bin/cowfsck');
      },
    })],
    ['protected /etc/passwd in confext', makeSignedReleaseV3Bundle('bad-confext', {
      releaseKey: REL_KEY_A,
      trustPack,
      extraConfext: (fileNode, dirEntry) => ({
        format: 'os.image',
        version: 4,
        kind: 'confext',
        name: 'evil-confext',
        revision: '1',
        abi: 1,
        features: [],
        level: 1,
        provenance: {},
        entries: [
          dirEntry('/'),
          dirEntry('/etc'),
          { path: '/etc/passwd', uid: 0, gid: 0, mode: 0o644, node: fileNode(Buffer.from('evil')) },
        ],
      }),
    })],
    ['legacy v2 release version', makeSignedReleaseV3Bundle('bad-v2', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.releaseVersion = 2; },
    })],
  ];

  for (const [label, bad] of badCases) {
    activeRoutes = bad.routes;
    await assert.rejects(installer.install(bad.releaseId), undefined, `expected refusal for ${label}`);
    const st = await installer.getState();
    assert.equal(st.active, genA.releaseId, `active changed on ${label}`);
    assert.equal(st.activeBootVerified, true, `activeBootVerified cleared on ${label}`);
    assert.equal([...stores.opfs.files.keys()].some(k => k.includes(`/staging/${bad.releaseId}`)), false);
  }

  // 3. Install valid generation B -> previous A is preserved until markBootHealthy(B).
  activeRoutes = genB.routes;
  await installer.install(genB.releaseId);
  const afterInstallB = await installer.getState();
  assert.equal(afterInstallB.active, genB.releaseId);
  assert.equal(afterInstallB.previous, genA.releaseId);
  assert.equal(afterInstallB.activeBootVerified, false);

  // 4. Simulate crash during first offline boot of B (beginOfflineBoot without markBootHealthy).
  networkEnabled = false;
  const firstAttemptB = await installer.beginOfflineBoot();
  assert.equal(firstAttemptB.releaseId, genB.releaseId);
  assert.equal(firstAttemptB.rolledBack, false);
  assert.equal((await installer.getState()).bootAttempts, 1);

  // 5. Next offline boot detects prior unverified crash and automatically rolls back to A!
  const recovered = await installer.beginOfflineBoot();
  assert.equal(recovered.rolledBack, true);
  assert.equal(recovered.rolledBackFrom, genB.releaseId);
  assert.equal(recovered.releaseId, genA.releaseId);
  assert.equal((await installer.getState()).active, genA.releaseId);
  assert.equal((await installer.getState()).activeBootVerified, true);
});

test('OfflineInstaller preserves known-good previous A across back-to-back unverified installs (A healthy -> B unverified -> C crash -> restores A)', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const genA = makeSignedReleaseV3Bundle('gen-A', { releaseKey: REL_KEY_A, trustPack });
  const genB = makeSignedReleaseV3Bundle('gen-B', { releaseKey: REL_KEY_A, trustPack });
  const genC = makeSignedReleaseV3Bundle('gen-C', { releaseKey: REL_KEY_A, trustPack });

  const stores = buildMemoryStores();
  let activeRoutes = genA.routes;
  let networkEnabled = true;

  const installer = createOfflineInstaller({
    ...stores,
    fetch: async url => {
      if (!networkEnabled) throw new Error('Network disabled (offline boot)');
      const buf = activeRoutes.get(url);
      if (!buf) return new Response(null, { status: 404 });
      return new Response(buf, { status: 200 });
    },
  });

  await installer.install(genA.releaseId);
  networkEnabled = false;
  await installer.beginOfflineBoot();
  await installer.markBootHealthy(genA.releaseId);
  assert.equal((await installer.getState()).activeBootVerified, true);

  networkEnabled = true;
  activeRoutes = genB.routes;
  await installer.install(genB.releaseId);
  let state = await installer.getState();
  assert.equal(state.active, genB.releaseId);
  assert.equal(state.previous, genA.releaseId);
  assert.equal(state.activeBootVerified, false);

  activeRoutes = genC.routes;
  await installer.install(genC.releaseId);
  state = await installer.getState();
  assert.equal(state.active, genC.releaseId);
  assert.equal(state.previous, genA.releaseId);
  assert.equal(state.activeBootVerified, false);

  networkEnabled = false;
  const attemptC = await installer.beginOfflineBoot();
  assert.equal(attemptC.releaseId, genC.releaseId);
  assert.equal(attemptC.rolledBack, false);

  const recovered = await installer.beginOfflineBoot();
  assert.equal(recovered.rolledBack, true);
  assert.equal(recovered.rolledBackFrom, genC.releaseId);
  assert.equal(recovered.releaseId, genA.releaseId);
  state = await installer.getState();
  assert.equal(state.active, genA.releaseId);
  assert.equal(state.previous, null);
  assert.equal(state.activeBootVerified, true);
});

test('F2-04: install streams blobs via IncrementalSha384 + openWriter, cancels oversized responses, and SW serveOpfsBlob slices bounded Range & streams large 200', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const bigBlob = Buffer.alloc(1024 * 1024 + 5000, 0x5a);
  const bigSha = sha384(bigBlob);
  const gen = makeSignedReleaseV3Bundle('stream-gen', {
    releaseKey: REL_KEY_A,
    trustPack,
    mutate: ctx => {
      ctx.blobs.set(bigSha, bigBlob);
      ctx.baseImg.entries.push({
        path: '/usr/bin/big-tool',
        uid: 0,
        gid: 0,
        mode: 0o755,
        node: {
          type: 'file',
          sha384: bigSha,
          size: bigBlob.length,
          chunk_size: CHUNK_SIZE_MIN,
          chunks: chunkDigests(bigBlob, CHUNK_SIZE_MIN),
        },
      });
    },
  });
  const stores = buildMemoryStores();

  let maxStreamWriteChunk = 0;
  let fullReadCallsOnLargeBlob = 0;
  let rangeReadBytes = 0;

  const files = stores.opfs.files;
  const streamingOpfs = {
    ...stores.opfs,
    async openWriter(relPath) {
      const chunks = [];
      return {
        async write(chunk) {
          maxStreamWriteChunk = Math.max(maxStreamWriteChunk, chunk.byteLength);
          chunks.push(new Uint8Array(chunk));
        },
        async commit() {
          const total = chunks.reduce((s, c) => s + c.byteLength, 0);
          const out = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { out.set(c, off); off += c.byteLength; }
          files.set(relPath, out);
        },
        async abort() {},
      };
    },
    async fileSize(relPath) {
      return files.has(relPath) ? files.get(relPath).byteLength : null;
    },
    async readRange(relPath, start, endExclusive) {
      const v = files.get(relPath);
      if (!v) return null;
      const slice = new Uint8Array(v.subarray(start, endExclusive));
      if (relPath.startsWith('os-releases/blobs/')) rangeReadBytes += slice.byteLength;
      return slice;
    },
    async readFile(relPath) {
      if (relPath.startsWith('os-releases/blobs/')) fullReadCallsOnLargeBlob++;
      return stores.opfs.readFile(relPath);
    },
    async moveFile(fromPath, toPath) {
      files.set(toPath, files.get(fromPath));
      files.delete(fromPath);
    },
  };

  // 1. Oversized /boot/entries stream (> MANIFEST_MAX) cancels stream and rejects!
  {
    let cancelled = false;
    const badInstaller = createOfflineInstaller({
      opfs: streamingOpfs,
      stateStore: stores.stateStore,
      cacheStore: stores.cacheStore,
      fetch: async () => new Response(new ReadableStream({
        pull(controller) { controller.enqueue(new Uint8Array(1024 * 1024)); },
        cancel() { cancelled = true; },
      }), { status: 200 }),
    });
    await assert.rejects(badInstaller.install(gen.releaseId), new RegExp(String(MANIFEST_MAX)));
    assert.equal(cancelled, true);
  }

  // 2. Normal install streams multi-chunk blobs via openWriter + WASM IncrementalSha384.
  const installer = createOfflineInstaller({
    opfs: streamingOpfs,
    stateStore: stores.stateStore,
    cacheStore: stores.cacheStore,
    fetch: async url => {
      const buf = gen.routes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });
  await installer.install(gen.releaseId);
  assert.ok(maxStreamWriteChunk > 0 && maxStreamWriteChunk <= CHUNK_SIZE_MIN, `maxStreamWriteChunk=${maxStreamWriteChunk}`);

  // 3. SW serveOpfsBlob serves bounded 206 Range AND full streaming 200 (> 1 MiB using IncrementalSha384).
  fullReadCallsOnLargeBlob = 0;
  rangeReadBytes = 0;
  const swFetch = createOfflineSwHandler({
    stateStore: stores.stateStore,
    opfs: streamingOpfs,
    cachesApi: makeMemoryCachesApi(stores.cacheStore),
    fetchFn: async () => new Response(null, { status: 404 }),
    origin: 'https://os.test',
  });

  const rangeRes = await swFetch(new Request(`https://os.test/boot/blobs/${bigSha}`, {
    headers: { Range: `bytes=${CHUNK_SIZE_MIN}-${CHUNK_SIZE_MIN + 15}`, 'If-Range': `"${bigSha}"` },
  }));
  assert.equal(rangeRes.status, 206);
  assert.equal(rangeRes.headers.get('Content-Range'), `bytes ${CHUNK_SIZE_MIN}-${CHUNK_SIZE_MIN + 15}/${bigBlob.length}`);
  assert.deepEqual(Buffer.from(await rangeRes.arrayBuffer()), bigBlob.subarray(CHUNK_SIZE_MIN, CHUNK_SIZE_MIN + 16));
  assert.equal(fullReadCallsOnLargeBlob, 0, 'SW Range must never read full blob');
  assert.equal(rangeReadBytes, CHUNK_SIZE_MIN, 'SW Range must read only the covering chunk');

  const fullStreamRes = await swFetch(new Request(`https://os.test/boot/blobs/${bigSha}`));
  assert.equal(fullStreamRes.status, 200);
  const fullStreamBytes = Buffer.from(await fullStreamRes.arrayBuffer());
  assert.deepEqual(fullStreamBytes, bigBlob);

  // Corrupting that chunk in OPFS causes SW Range to fail closed with 409!
  files.get(`os-releases/blobs/${bigSha}`)[CHUNK_SIZE_MIN + 3] ^= 0xff;
  const corruptRes = await swFetch(new Request(`https://os.test/boot/blobs/${bigSha}`, {
    headers: { Range: `bytes=${CHUNK_SIZE_MIN}-${CHUNK_SIZE_MIN + 15}`, 'If-Range': `"${bigSha}"` },
  }));
  assert.equal(corruptRes.status, 409);
});

test('F2-06: createBrowserOpfsStore writes atomically via temp+move and failed promotion cleans up os-release-v3 cache', async () => {
  const entries = new Map();
  let failZeroWrite = false;
  const moveLog = [];

  function makeDirHandle() {
    const dir = {
      async getDirectoryHandle(name, { create = false } = {}) {
        if (!entries.has(name)) {
          if (!create) throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
          entries.set(name, makeDirHandle());
        }
        return entries.get(name);
      },
      async getFileHandle(name, { create = false } = {}) {
        if (!entries.has(name)) {
          if (!create) throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
          entries.set(name, { kind: 'file', data: new Uint8Array(0) });
        }
        const rec = entries.get(name);
        let curName = name;
        return {
          async createSyncAccessHandle() {
            let buf = new Uint8Array(rec.data);
            let flushed = false;
            return {
              truncate(len) { buf = buf.slice(0, len); },
              write(view, { at = 0 } = {}) {
                if (failZeroWrite) return 0;
                const take = Math.min(view.byteLength, 3);
                const needed = at + take;
                if (needed > buf.byteLength) {
                  const next = new Uint8Array(needed);
                  next.set(buf);
                  buf = next;
                }
                buf.set(view.subarray(0, take), at);
                return take;
              },
              flush() { flushed = true; rec.data = new Uint8Array(buf); },
              close() { if (!flushed) rec.data = new Uint8Array(buf); },
            };
          },
          async getFile() {
            return {
              size: rec.data.byteLength,
              slice: (s, e) => ({ arrayBuffer: async () => rec.data.slice(s, e).buffer }),
              arrayBuffer: async () => rec.data.slice().buffer,
            };
          },
          async move(_targetDir, newName) {
            moveLog.push({ from: curName, to: newName });
            entries.delete(curName);
            entries.set(newName, rec);
            curName = newName;
          },
        };
      },
      async removeEntry(name) { entries.delete(name); },
      entries,
    };
    return dir;
  }

  const rootDir = makeDirHandle();
  const opfs = createBrowserOpfsStore(async () => rootDir);
  const payload = new TextEncoder().encode('atomic-payload-0123456789');
  await opfs.writeFile('manifest.json', payload);
  assert.deepEqual(await opfs.readFile('manifest.json'), payload);
  assert.equal(moveLog.length, 1);
  assert.equal(moveLog[0].to, 'manifest.json');

  failZeroWrite = true;
  await assert.rejects(opfs.writeFile('manifest.json', new Uint8Array([1, 2, 3, 4])), /short write/);
  assert.deepEqual(await opfs.readFile('manifest.json'), payload);

  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const gen = makeSignedReleaseV3Bundle('fail-promote', { releaseKey: REL_KEY_A, trustPack });
  const stores = buildMemoryStores();
  const failingOpfs = {
    ...stores.opfs,
    async writeFile(relPath, bytes) {
      if (relPath === `os-releases/releases/${gen.releaseId}/signature.json`) {
        throw new Error('simulated mid-promotion crash');
      }
      return stores.opfs.writeFile(relPath, bytes);
    },
  };
  const installer = createOfflineInstaller({
    opfs: failingOpfs,
    stateStore: stores.stateStore,
    cacheStore: stores.cacheStore,
    fetch: async url => {
      const buf = gen.routes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });
  await assert.rejects(installer.install(gen.releaseId), /simulated mid-promotion crash/);
  assert.equal([...stores.opfs.files.keys()].some(k => k.startsWith(`os-releases/releases/${gen.releaseId}/`)), false);
  assert.equal(stores.cacheStore.cachesMap.has(`${CACHE_PREFIX}${gen.releaseId}`), false);
});

test('WEB-R3-P1-02: shared Stage 1 boot helper executes /init, gates Stage 2 strictly on real switch_root, and refuses healthy ack when /init exits 1', async () => {
  const {
    claimPid1Owner,
    createStage1SwitchRootWaiter,
    execPid1Boot,
    isStage2AfterSwitchRoot,
    releasePid1Owner,
    waitForPid1BootHealthy,
  } = await import('../web/kernel/stage1-boot.js');

  let stage = 'stage1';
  let healthyFileExists = true;
  const released = [];
  const fakeKernel = {
    boot_status: () => JSON.stringify({ stage }),
    machine_init_action: async reqJson => {
      const req = JSON.parse(reqJson);
      if (req.op === 'inspect') return JSON.stringify({ boot: 'b1', generation: 1 });
      if (req.op === 'claim') return JSON.stringify({ boot: 'b1', generation: 2, owner: req.owner });
      if (req.op === 'release') {
        released.push(req.owner);
        return JSON.stringify({ boot: 'b1', generation: 2 });
      }
      throw new Error(`unexpected op ${req.op}`);
    },
    proc_statat: async (_pid, _anchor, path) => {
      if (path === '/run/os/boot-healthy' && healthyFileExists) return { mode: 0o100644 };
      throw Object.assign(new Error('ENOENT'), { errno: 'ENOENT' });
    },
  };

  const { owner } = await claimPid1Owner(fakeKernel, 'host-1', 'a'.repeat(64));
  assert.equal(isStage2AfterSwitchRoot(fakeKernel, 1), false);

  const waiterFail = createStage1SwitchRootWaiter(500);
  const resFail = await execPid1Boot({
    exec: async (_stages, opts) => {
      await opts.prepare();
      return { status: 1 };
    },
    kernelRequest: async () => ({ pid: 1, path: '/init' }),
    owner,
    token: 'b'.repeat(64),
    stage1: true,
  });
  assert.equal(resFail.status, 1);
  waiterFail.settle({ ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init exited 1' });
  const failOutcome = await waiterFail.promise;
  assert.equal(failOutcome.ok, false);

  const notHealthy = await waitForPid1BootHealthy({
    kernel: fakeKernel,
    timeoutMs: 80,
    pollMs: 10,
    requireStage2: true,
  });
  assert.equal(notHealthy.healthy, false);

  healthyFileExists = false;
  stage = 'stage2';
  assert.equal(isStage2AfterSwitchRoot(fakeKernel, 1), true);
  setTimeout(() => { healthyFileExists = true; }, 25);
  const healthyRes = await waitForPid1BootHealthy({
    kernel: fakeKernel,
    timeoutMs: 500,
    pollMs: 10,
    requireStage2: true,
  });
  assert.equal(healthyRes.healthy, true);
  await releasePid1Owner(fakeKernel, 'host-1', owner);
  assert.equal(released.length, 1);
});
