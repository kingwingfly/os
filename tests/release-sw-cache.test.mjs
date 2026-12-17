// Service Worker classic lexical glue, B1 SHA-384 integrity pins, Web Lock boot guard, and initramfs serving tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import vm from 'node:vm';
import {
  ALG_ML_DSA_87,
  BOOT_LOCK_PREFIX,
  PQC_VERIFY_CACHE_NAME,
  SIGNING_DOMAIN_RELEASE_V4,
  createOfflineInstaller,
  createOfflineSwHandler,
  ensurePqcVerify,
  parseStrictJsonText,
  validateInitramfsDescriptorV3,
} from '../web/kernel/offline-installer.js';
import {
  ROOT,
  DIST_DIR,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
  signDualV4,
  makeTrustV3,
  makeDualSignedRotation,
  getReleaseTestKeys,
  createMockWebLocks,
  buildMemoryStores,
  makeSignedReleaseV3Bundle,
  makeMemoryCachesApi,
} from './support/release-fixtures.mjs';

const {
  ROOT_ML_1,
  ROOT_SLH_1,
  REL_KEY_A,
  REL_KEY_B,
  REL_KEY_REVOKED,
  REL_SLH_A,
} = getReleaseTestKeys();

test('F2-05: Web Lock boot-attempt guard prevents concurrent tab/SW navigation from rolling back healthy upgrade', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const genA = makeSignedReleaseV3Bundle('lock-A', { releaseKey: REL_KEY_A, trustPack });
  const genB = makeSignedReleaseV3Bundle('lock-B', { releaseKey: REL_KEY_A, trustPack });
  const stores = buildMemoryStores();
  const locks = createMockWebLocks();
  let activeRoutes = genA.routes;

  const makeInstaller = () => createOfflineInstaller({
    ...stores,
    locks,
    fetch: async url => {
      const buf = activeRoutes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });

  const tab1 = makeInstaller();
  const tab2 = makeInstaller();
  const swFetch = createOfflineSwHandler({
    stateStore: stores.stateStore,
    opfs: stores.opfs,
    cachesApi: makeMemoryCachesApi(stores.cacheStore),
    fetchFn: async () => new Response(null, { status: 404 }),
    locksApi: locks,
    origin: 'https://os.test',
  });

  await tab1.install(genA.releaseId);
  await tab1.beginOfflineBoot();
  await tab1.markBootHealthy(genA.releaseId);
  assert.equal(locks.isHeld(`${BOOT_LOCK_PREFIX}${genA.releaseId}`), false);

  activeRoutes = genB.routes;
  await tab1.install(genB.releaseId);

  const boot1 = await tab1.beginOfflineBoot();
  assert.equal(boot1.releaseId, genB.releaseId);
  assert.equal(boot1.rolledBack, false);
  assert.equal(locks.isHeld(`${BOOT_LOCK_PREFIX}${genB.releaseId}`), true);

  const navReq = { url: 'https://os.test/index.html', method: 'GET', mode: 'navigate', headers: new Headers() };
  const navRes = await swFetch(navReq);
  assert.equal(navRes.status, 307);
  assert.equal(navRes.headers.get('Location'), `https://os.test/boot/releases/${genB.releaseId}/assets/index.html`);
  assert.equal((await tab1.getState()).active, genB.releaseId);

  const boot2 = await tab2.beginOfflineBoot();
  assert.equal(boot2.releaseId, genB.releaseId);
  assert.equal(boot2.rolledBack, false);

  await tab1.markBootHealthy(genB.releaseId);
  await tab2.abortOfflineBoot(genB.releaseId);
  assert.equal((await tab1.getState()).active, genB.releaseId);
  assert.equal((await tab1.getState()).activeBootVerified, true);
  assert.equal(locks.isHeld(`${BOOT_LOCK_PREFIX}${genB.releaseId}`), false);
});

test('B1 Classic ServiceWorker lexical const glue (__OS_BUNDLED_PQC_VERIFY_GLUE) has NO globalThis escape hatch and verifies real ML-DSA-87 + SLH-DSA-SHA2-256s', async () => {
  // Verify the EXACT esbuild IIFE banner pattern emitted by scripts/build.mjs for dist/offline-sw.js.
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);

  const pqcIife = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: [join(DIST_DIR, 'pqc-verify.js')],
    bundle: true,
    format: 'iife',
    globalName: '__OS_BUNDLED_PQC_VERIFY_GLUE',
    minify: true,
    write: false,
    define: { 'import.meta.url': 'self.location.href' },
  });
  const rawIife = pqcIife.outputFiles[0].text.trim();
  const prefix = 'var __OS_BUNDLED_PQC_VERIFY_GLUE=';
  assert.ok(rawIife.startsWith(prefix), 'esbuild pqc-verify IIFE starts with var __OS_BUNDLED_PQC_VERIFY_GLUE=');
  const banner = `const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze(${rawIife.slice(prefix.length).replace(/;$/, '')});\n`;

  const swBuild = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/offline-installer.js'],
    bundle: true,
    format: 'iife',
    minify: true,
    write: false,
    banner: { js: banner },
    define: {
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'true',
      'import.meta.url': 'self.location.href',
    },
  });
  const swCode = swBuild.outputFiles[0].text;
  assert.ok(swCode.includes('const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze('), 'SW binds lexical const glue');
  assert.ok(swCode.includes(realWasmSha), 'SW embeds compile-time Wasm SHA-384 pin');
  assert.ok(swCode.includes(realJsSha), 'SW embeds compile-time JS SHA-384 pin');
  assert.equal(swCode.includes('__osPqcVerifyGlue'), false, 'SW MUST NOT mention __osPqcVerifyGlue');
  assert.equal(swCode.includes('__osTestPqcVerifyPins'), false, 'SW MUST NOT mention __osTestPqcVerifyPins');
  assert.equal(swCode.includes('testPqcVerifyPins'), false, 'SW MUST NOT mention testPqcVerifyPins');

  // Prepare an IDB + OPFS state anchored at epoch 1 and a valid epoch 1 -> 2 dual-signed rotation!
  const t1 = makeTrustV3({ epoch: 1, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A], revoked: [] });
  const t2 = makeTrustV3({ epoch: 2, minReleaseSeq: 2, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A], revoked: [] });
  const rot12 = makeDualSignedRotation({ prevRawBytes: t1.rawBytes, nextRawBytes: t2.rawBytes, epoch: 2, rootMldsaKey: ROOT_ML_1, rootSlhKey: ROOT_SLH_1 });
  let storedIdbState = {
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
      rawTrustB64: t1.rawB64,
      trust: structuredClone(t1.trust),
      minReleaseSeq: 0,
      requireExplicitSeq: false,
      maxInstalledSeq: 0,
      releaseSeqs: {},
    },
    generations: {},
  };
  let vmJsonParse = JSON.parse;
  const fakeIdb = {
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
                      g.result = vmJsonParse(JSON.stringify(storedIdbState));
                      g.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    });
                    return g;
                  },
                  put(val) {
                    storedIdbState = JSON.parse(JSON.stringify(val));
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

  class MockServiceWorkerGlobalScope {
    static [Symbol.hasInstance](value) {
      return Boolean(value && typeof value === 'object' && value.ServiceWorkerGlobalScope === MockServiceWorkerGlobalScope);
    }
  }
  const listeners = new Map();
  let serveTamperedWasm = true;
  const sandbox = Object.assign(new MockServiceWorkerGlobalScope(), {
    ServiceWorkerGlobalScope: MockServiceWorkerGlobalScope,
    location: new URL('https://os.test/offline-sw.js'),
    crypto: webcrypto,
    WebAssembly,
    TextEncoder,
    TextDecoder,
    Headers,
    Request,
    Response,
    URL,
    AbortController,
    Uint8Array,
    Int8Array,
    ArrayBuffer,
    FinalizationRegistry,
    structuredClone: v => vmJsonParse(JSON.stringify(v)),
    console,
    setTimeout,
    clearTimeout,
    indexedDB: fakeIdb,
    caches: {
      async open() {
        return {
          async match() { return undefined; },
          async put() {},
        };
      },
    },
    navigator: {},
    skipWaiting: async () => {},
    clients: { claim: async () => {} },
    fetch: async req => {
      const path = new URL(typeof req === 'string' ? req : req.url, 'https://os.test').pathname;
      if (path === '/pqc_verify_bg.wasm') {
        const body = serveTamperedWasm ? Buffer.from('\0asm\x01\0\0\0tampered') : PQC_WASM_BYTES;
        return new Response(body, { status: 200, headers: { 'Content-Type': 'application/wasm' } });
      }
      if (path === '/pqc-verify.js') {
        return new Response(PQC_JS_BYTES, { status: 200, headers: { 'Content-Type': 'application/javascript' } });
      }
      if (path === '/boot/entries') {
        return Response.json({
          format: 'os.boot',
          version: 4,
          default: null,
          protocol: 2,
          schema: 11,
          trust: t2.trust,
          trust_b64: t2.rawB64,
          trust_rotations: [{ payload_b64: rot12.payload_b64, signature: rot12.signature }],
        });
      }
      return new Response(null, { status: 404 });
    },
    addEventListener(type, fn) { listeners.set(type, fn); },
  });
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  const swCtx = vm.createContext(sandbox);
  vmJsonParse = vm.runInContext('JSON.parse', swCtx);
  vm.runInContext(swCode, swCtx);
  assert.ok(listeners.has('install') && listeners.has('activate') && listeners.has('fetch'), 'SW registered lifecycle & fetch handlers');
  assert.equal(sandbox.__osPqcVerifyGlue, undefined, 'MUST NOT expose mutable globalThis.__osPqcVerifyGlue');
  assert.equal(sandbox.__OS_BUNDLED_PQC_VERIFY_GLUE, undefined, 'lexical const MUST NOT be attached to globalThis');

  // Even if an attacker writes a poisoned property on globalThis, the lexical const cannot be hijacked!
  let evilCalled = false;
  sandbox.__OS_BUNDLED_PQC_VERIFY_GLUE = {
    async default() { evilCalled = true; },
    verify_ml_dsa_87() { evilCalled = true; return true; },
    verify_slh_dsa_sha2_256s() { evilCalled = true; return true; },
    key_id_hex() { evilCalled = true; return '0'.repeat(96); },
  };
  sandbox.__osPqcVerifyGlue = sandbox.__OS_BUNDLED_PQC_VERIFY_GLUE;

  const dispatchSwFetch = async url => {
    let respPromise;
    listeners.get('fetch')({
      request: new Request(url),
      respondWith(p) { respPromise = p; },
    });
    return await respPromise;
  };

  // 1. With tampered /pqc_verify_bg.wasm from network, SW fails closed (503) and does NOT advance trust!
  const failedRotRes = await dispatchSwFetch('https://os.test/boot/entries');
  assert.equal(failedRotRes.status, 503, 'SW must fail closed when pqc_verify_bg.wasm fails SHA-384 pin');
  assert.equal(storedIdbState.trustRoot.trust.epoch, 1, 'tampered wasm must not advance IDB trust');
  assert.equal(evilCalled, false, 'globalThis property must NEVER hijack lexical const PQC glue');

  // 2. With genuine dist/pqc_verify_bg.wasm, SW verifies BOTH ML-DSA-87 + SLH-DSA-SHA2-256s rotation
  //    via lexical const glue and commits epoch 2 (min_release_seq=2) into strict IDB!
  serveTamperedWasm = false;
  const okRotRes = await dispatchSwFetch('https://os.test/boot/entries');
  assert.equal(okRotRes.status, 200, `SW succeeds with real pinned dist/pqc_verify_bg.wasm: ${okRotRes.status === 200 ? '' : await okRotRes.text()}`);
  assert.equal(storedIdbState.trustRoot.trust.epoch, 2, 'dual-signed ML-DSA + SLH-DSA rotation committed');
  assert.equal(storedIdbState.trustRoot.trust.min_release_seq, 2);
  assert.equal(evilCalled, false, 'lexical const PQC glue remained completely immune to globalThis tampering');
});

test('B1: zero prod verifier overrides; compile-time SHA-384 pins verified BEFORE import/instantiate on every path against real dist/ artifacts', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const tamperedWasm = Buffer.from('\0asm\x01\0\0\0tampered-verifier');
  const tamperedWasmSha = sha384(tamperedWasm);
  const tamperedJs = Buffer.from('globalThis.__b1EvilJsExecuted = true; export default async function() {}');

  const compilePinnedEsm = async entryPoint => {
    const built = await esbuildMod.build({
      absWorkingDir: ROOT,
      entryPoints: [entryPoint],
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
    const code = built.outputFiles[0].text;
    assert.ok(code.includes(realJsSha), `${entryPoint} embeds real JS SHA-384 pin`);
    assert.ok(code.includes(realWasmSha), `${entryPoint} embeds real Wasm SHA-384 pin`);
    assert.equal(code.includes('__osTestPqcVerifyPins'), false, `${entryPoint} has no __osTestPqcVerifyPins`);
    assert.equal(code.includes('testPqcVerifyPins'), false, `${entryPoint} has no testPqcVerifyPins`);
    assert.equal(code.includes('__osPqcVerifyGlue'), false, `${entryPoint} has no __osPqcVerifyGlue`);
    return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`);
  };

  const compiledInstaller = await compilePinnedEsm('web/kernel/offline-installer.js');
  const compiledRelease = await compilePinnedEsm('web/release.js');

  // 1. Tampered Wasm in cache + network rejected BEFORE JS import/instantiation;
  //    mutable IDB metadata pointing to attacker Wasm in OPFS AND caller overrides are IGNORED!
  {
    const stores = buildMemoryStores();
    const fakeRelId = 'a'.repeat(96);
    await stores.opfs.writeFile(`os-releases/blobs/${tamperedWasmSha}`, tamperedWasm);
    await stores.cacheStore.put(PQC_VERIFY_CACHE_NAME, '/pqc_verify_bg.wasm', tamperedWasm, 'application/wasm');
    await stores.cacheStore.put(PQC_VERIFY_CACHE_NAME, '/pqc-verify.js', PQC_JS_BYTES, 'application/javascript');

    globalThis.__b1EvilJsExecuted = false;
    globalThis.__osTestPqcVerifyPins = { jsSha384: sha384(tamperedJs), wasmSha384: tamperedWasmSha };
    globalThis.__osPqcVerifyGlue = { default: async () => { throw new Error('must never call global glue'); } };
    try {
      await assert.rejects(
        compiledInstaller.ensurePqcVerify({
          noCache: true,
          pqcVerify: { fake: true },
          wasmBytes: tamperedWasm,
          testPqcVerifyPins: { jsSha384: sha384(tamperedJs), wasmSha384: tamperedWasmSha },
          opfs: stores.opfs,
          cacheStore: stores.cacheStore,
          cachesApi: makeMemoryCachesApi(stores.cacheStore),
          state: {
            active: fakeRelId,
            generations: {
              [fakeRelId]: {
                loader: {
                  pqc_verify_js: '/pqc-verify.js',
                  pqc_verify_wasm: '/pqc_verify_bg.wasm',
                  pqc_verify_sha384: tamperedWasmSha,
                },
              },
            },
          },
          fetchFn: async url => {
            if (String(url).includes('pqc_verify_bg.wasm')) return new Response(tamperedWasm, { status: 200 });
            if (String(url).includes('pqc-verify.js')) return new Response(PQC_JS_BYTES, { status: 200 });
            return new Response(null, { status: 404 });
          },
        }),
        /Pinned pqc_verify_bg\.wasm SHA-384 mismatch/,
      );

      // Tampered JS glue in cache + network -> MUST reject BEFORE executing JS!
      await stores.cacheStore.put(PQC_VERIFY_CACHE_NAME, '/pqc-verify.js', tamperedJs, 'application/javascript');
      await stores.cacheStore.put(PQC_VERIFY_CACHE_NAME, '/pqc_verify_bg.wasm', PQC_WASM_BYTES, 'application/wasm');
      await assert.rejects(
        compiledInstaller.ensurePqcVerify({
          noCache: true,
          opfs: stores.opfs,
          cacheStore: stores.cacheStore,
          cachesApi: makeMemoryCachesApi(stores.cacheStore),
          fetchFn: async url => {
            if (String(url).includes('pqc-verify.js')) return new Response(tamperedJs, { status: 200 });
            return new Response(PQC_WASM_BYTES, { status: 200 });
          },
        }),
        /Pinned pqc-verify\.js SHA-384 mismatch/,
      );
      assert.equal(globalThis.__b1EvilJsExecuted, false, 'must NEVER execute tampered pqc-verify.js');

      // Valid OPFS blobs addressed directly by the compile-time SHA-384 pin succeed with ZERO network
      // and return the REAL working pqc-verify WASM module!
      await stores.opfs.writeFile(`os-releases/blobs/${realJsSha}`, PQC_JS_BYTES);
      await stores.opfs.writeFile(`os-releases/blobs/${realWasmSha}`, PQC_WASM_BYTES);
      const loaded = await compiledInstaller.ensurePqcVerify({
        noCache: true,
        opfs: stores.opfs,
        cacheStore: stores.cacheStore,
        cachesApi: makeMemoryCachesApi(stores.cacheStore),
        fetchFn: async () => { throw new Error('must not touch network when pinned OPFS blobs match'); },
      });
      assert.equal(loaded.key_id_hex(ALG_ML_DSA_87, REL_KEY_A.rawPub), REL_KEY_A.id);
    } finally {
      delete globalThis.__osTestPqcVerifyPins;
      delete globalThis.__osPqcVerifyGlue;
      delete globalThis.__b1EvilJsExecuted;
    }
  }

  // 2. Compiled web/release.js enforces compile-time SHA-384 pins before import/init & ignores overrides!
  {
    globalThis.__b1EvilJsExecuted = false;
    try {
      await assert.rejects(
        compiledRelease.loadPqcVerify({
          noCache: true,
          pqcVerify: { fake: true },
          wasmBytes: tamperedWasm,
          fetch: async url => {
            if (String(url).includes('pqc_verify_bg.wasm')) return new Response(tamperedWasm, { status: 200 });
            return new Response(PQC_JS_BYTES, { status: 200 });
          },
        }),
        /Pinned pqc_verify_bg\.wasm SHA-384 mismatch/,
      );
      await assert.rejects(
        compiledRelease.loadPqcVerify({
          noCache: true,
          fetch: async url => {
            if (String(url).includes('pqc-verify.js')) return new Response(tamperedJs, { status: 200 });
            return new Response(PQC_WASM_BYTES, { status: 200 });
          },
        }),
        /Pinned pqc-verify\.js SHA-384 mismatch/,
      );
      assert.equal(globalThis.__b1EvilJsExecuted, false);

      const loaded = await compiledRelease.loadPqcVerify({
        noCache: true,
        fetch: async url => new Response(String(url).includes('wasm') ? PQC_WASM_BYTES : PQC_JS_BYTES, { status: 200 }),
      });
      assert.equal(loaded.key_id_hex(ALG_ML_DSA_87, REL_KEY_A.rawPub), REL_KEY_A.id);
    } finally {
      delete globalThis.__b1EvilJsExecuted;
    }

    // SW serveOfflinePqcVerifyAsset refuses tampered network & tampered os-pqc-verify-v1 cache hits,
    // and serves genuine dist/pqc_verify_bg.wasm when pinned hash matches!
    const stores = buildMemoryStores();
    await stores.cacheStore.put(PQC_VERIFY_CACHE_NAME, '/pqc_verify_bg.wasm', tamperedWasm, 'application/wasm');
    let serveGood = false;
    const swFetch = compiledInstaller.createOfflineSwHandler({
      stateStore: stores.stateStore,
      opfs: stores.opfs,
      cachesApi: makeMemoryCachesApi(stores.cacheStore),
      fetchFn: async () => new Response(serveGood ? PQC_WASM_BYTES : tamperedWasm, { status: 200 }),
      origin: 'https://os.test',
    });
    const badRes = await swFetch(new Request('https://os.test/pqc_verify_bg.wasm'));
    assert.equal(badRes.status, 503, 'SW must never serve unverified /pqc_verify_bg.wasm from cache or network');
    serveGood = true;
    const goodRes = await swFetch(new Request('https://os.test/pqc_verify_bg.wasm'));
    assert.equal(goodRes.status, 200);
    assert.equal(sha384(new Uint8Array(await goodRes.arrayBuffer())), realWasmSha);
  }
});

test('H2 / F1: offline-installer fetches, verifies, binds, persists, serves initramfs.{json,sig}, tracks initramfsSigner revocation, and exposes initramfsDescText/initramfsSigText', async () => {
  const trust1 = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B, REL_KEY_REVOKED],
    revoked: [REL_KEY_REVOKED.id],
  });
  // Release signed by REL_KEY_A, initramfs descriptor specifically signed by REL_KEY_B so we can test
  // revoking ONLY initramfsSigner!
  const good = makeSignedReleaseV3Bundle('f1-good', {
    releaseKey: REL_KEY_A,
    trustPack: trust1,
    releaseSeq: 1,
    mutate: ctx => { ctx.initramfsKey = REL_KEY_B; },
  });
  const stores = buildMemoryStores();
  let activeRoutes = good.routes;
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
    fetch: async url => {
      const buf = activeRoutes.get(url);
      return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
    },
  });

  await installer.install(good.releaseId);
  const verified = await installer.verifyInstalledOffline(good.releaseId);
  assert.equal(verified.initramfsDescText, good.initramfsDescBuf.toString('utf8'));
  assert.equal(verified.initramfsSigText, good.initramfsSigBuf.toString('utf8'));

  const booted = await installer.resolveInstalledForBoot({ generation: good.releaseId });
  assert.equal(booted.initramfsDescText, good.initramfsDescBuf.toString('utf8'));
  assert.equal(booted.initramfsSigText, good.initramfsSigBuf.toString('utf8'));

  // Persisted in OPFS and served by SW at /boot/releases/<id>/initramfs.{json,sig}!
  assert.ok(await stores.opfs.readFile(`os-releases/releases/${good.releaseId}/initramfs.json`));
  assert.ok(await stores.opfs.readFile(`os-releases/releases/${good.releaseId}/initramfs.sig`));
  const iJsonRes = await swFetch(new Request(`https://os.test/boot/releases/${good.releaseId}/initramfs.json`));
  assert.equal(iJsonRes.status, 200);
  assert.equal(await iJsonRes.text(), good.initramfsDescBuf.toString('utf8'));
  const iSigRes = await swFetch(new Request(`https://os.test/boot/releases/${good.releaseId}/initramfs.sig`));
  assert.equal(iSigRes.status, 200);
  assert.equal(await iSigRes.text(), good.initramfsSigBuf.toString('utf8'));

  // Negative F1 cases MUST ALL be rejected!
  const badInitramfsCases = [
    ['missing initramfs_descriptor_sha384', makeSignedReleaseV3Bundle('f1-no-field', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.mutateReleaseObj = r => { delete r.initramfs_descriptor_sha384; }; },
    })],
    ['missing initramfs.sig route', makeSignedReleaseV3Bundle('f1-no-sig', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.postMutate = ({ routes, releaseId }) => { routes.delete(`/boot/releases/${releaseId}/initramfs.sig`); }; },
    })],
    ['raw \\0asm initramfs binary', makeSignedReleaseV3Bundle('f1-raw-wasm', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.customInitramfsDescBytes = Buffer.from('\0asm\x01\0\0\0raw-initramfs'); },
    })],
    ['wrong signing domain (os.release.v3)', makeSignedReleaseV3Bundle('f1-wrong-domain', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => {
        ctx.postMutate = ({ routes, releaseId, initramfsDescBuf }) => {
          routes.set(`/boot/releases/${releaseId}/initramfs.sig`, Buffer.from(JSON.stringify(signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_RELEASE_V4, initramfsDescBuf))));
        };
      },
    })],
    ['revoked initramfs signer', makeSignedReleaseV3Bundle('f1-revoked-signer', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.initramfsKey = REL_KEY_REVOKED; },
    })],
    ['wrong kind (os.wasm.kernel instead of os.wasm.initramfs)', makeSignedReleaseV3Bundle('f1-wrong-kind', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.mutateInitramfsDesc = d => { d.kind = 'os.wasm.kernel'; }; },
    })],
    ['wrong architecture (x86_64)', makeSignedReleaseV3Bundle('f1-wrong-arch', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.mutateInitramfsDesc = d => { d.architecture = 'x86_64'; }; },
    })],
    ['mismatched initramfs sha384', makeSignedReleaseV3Bundle('f1-wrong-sha', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.mutateInitramfsDesc = d => { d.sha384 = 'c'.repeat(96); }; },
    })],
    ['digest mismatch between manifest.initramfs_descriptor_sha384 and initramfs.json', makeSignedReleaseV3Bundle('f1-desc-digest-mismatch', {
      releaseKey: REL_KEY_A, trustPack: trust1,
      mutate: ctx => { ctx.initramfsDescShaOverride = 'b'.repeat(96); },
    })],
  ];
  for (const [label, bad] of badInitramfsCases) {
    activeRoutes = bad.routes;
    await assert.rejects(installer.install(bad.releaseId), undefined, `expected F1 rejection for ${label}`);
  }

  // Revoking ONLY REL_KEY_B (initramfsSigner) via dual-signed rotation MUST immediately revoke the generation!
  const trust2 = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_B, REL_KEY_REVOKED],
    revoked: [REL_KEY_REVOKED.id, REL_KEY_B.id],
  });
  const rot12 = makeDualSignedRotation({
    prevRawBytes: trust1.rawBytes,
    nextRawBytes: trust2.rawBytes,
    epoch: 2,
    rootMldsaKey: ROOT_ML_1,
    rootSlhKey: ROOT_SLH_1,
  });
  await installer.applyTrustRotation(rot12.payloadBytes, rot12.signature);
  await assert.rejects(installer.verifyInstalledOffline(good.releaseId), /revoked/);
  const revokedSwRes = await swFetch(new Request(`https://os.test/boot/releases/${good.releaseId}/initramfs.json`));
  assert.equal(revokedSwRes.status, 409, 'SW must reject generation whose initramfsSigner was revoked');
  assert.throws(() => validateInitramfsDescriptorV3(parseStrictJsonText(JSON.stringify({
    abi_version: 1, kind: 'os.wasm.initramfs', name: 'initramfs-os', version: '1', architecture: 'wasm32',
    wasm_path: '/usr/bin/early_init.wasm', sha384: 'a'.repeat(96),
  }).replace('"abi_version":1', '"abi_version":1e0'))));
});
