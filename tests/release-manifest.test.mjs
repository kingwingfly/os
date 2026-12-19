// Release manifest, pqc-verify.wasm primitives, Stage 0 handshake, kernel descriptors, and image composition tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import vm from 'node:vm';
import { readClientKernelSource } from './support/client-kernel-source.mjs';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  CHUNK_SIZE_MIN,
  EMPTY_SHA384,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_RELEASE_V4,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  createOfflineInstaller,
  createOfflineSwHandler,
  decodeBase64UrlStrict,
  encodeBase64Url,
  ensurePqcVerify,
  isLegacyProfileError,
  parseStrictJsonBytes,
  parseStrictJsonText,
  validateImageV3Manifest,
  validateImageV4Manifest,
  validateKernelDescriptorV3,
  validateReleaseV3Manifest,
  validateSystemComposition,
  validateTrustV3,
  validateTrustV4,
  verifyDualSignatureV4,
  verifyPqcDetached,
  verifyTrustRotationV3,
} from '../web/kernel/offline-installer.js';
import { createBootProfileStore, defaultBootProfile } from '../web/kernel/boot-profile.js';
import {
  ROOT,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
  chunkDigests,
  signDetachedV3,
  signDetachedV4,
  signDualV4,
  makeTrustV3,
  makeDualSignedRotation,
  getReleaseTestKeys,
  nextReleaseTestSeq,
  releaseJsFixture,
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
  ATTACKER_SLH,
} = getReleaseTestKeys();

test('pqc-verify.wasm: IncrementalSha384 matches WebCrypto SHA-384 across chunk splits & FIPS 180-4 empty KAT', async () => {
  // Empty string FIPS 180-4 KAT.
  const emptyHasher = new pqc.IncrementalSha384();
  assert.equal(emptyHasher.finalize_hex(), EMPTY_SHA384);

  const data = new Uint8Array(131_100);
  for (let i = 0; i < data.length; i++) data[i] = (i * 73 + (i >> 8) * 19 + 7) & 0xff;

  for (const len of [0, 1, 63, 64, 127, 128, 129, 254, 255, 256, 257, 1025, 131_100]) {
    const slice = data.subarray(0, len);
    const webCryptoHex = Buffer.from(await webcrypto.subtle.digest('SHA-384', slice)).toString('hex');
    for (const step of [1, 7, 127, 128, 255, 16384]) {
      if (len > 2048 && step < 128) continue;
      const h = new pqc.IncrementalSha384();
      h.update(new Uint8Array(0));
      for (let off = 0; off < slice.length; off += step) {
        h.update(slice.subarray(off, Math.min(slice.length, off + step)));
      }
      h.update(new Uint8Array(0));
      assert.equal(h.finalize_hex(), webCryptoHex, `mismatch for len=${len}, step=${step}`);
    }
  }
});

test('pqc-verify.wasm: strict base64url, key_id domain separation, unknown fields, and detached PQC validation', async () => {
  // key_id_hex domain separation
  assert.notEqual(
    pqc.key_id_hex(ALG_ML_DSA_87, ROOT_SLH_1.rawPub),
    pqc.key_id_hex(ALG_SLH_DSA_SHA2_256S, ROOT_SLH_1.rawPub),
  );

  // Strict unpadded canonical base64url rejects padding, standard alphabet, invalid length, non-canonical trailing bits
  assert.deepEqual(decodeBase64UrlStrict(encodeBase64Url(new Uint8Array([1, 2, 3, 4]))), new Uint8Array([1, 2, 3, 4]));
  assert.throws(() => decodeBase64UrlStrict('AA=='), /character/);
  assert.throws(() => decodeBase64UrlStrict('AQID='), /length|character/);
  assert.throws(() => decodeBase64UrlStrict('AQ+D'), /character/);
  assert.throws(() => decodeBase64UrlStrict('AQ/D'), /character/);
  assert.throws(() => decodeBase64UrlStrict('A'), /length/);
  // Single byte 0x00 -> canonical 'AA'; 'AB' has non-zero low 4 trailing bits!
  assert.deepEqual(decodeBase64UrlStrict('AA', 1), new Uint8Array([0]));
  assert.throws(() => decodeBase64UrlStrict('AB', 1), /Non-canonical/);
  // Two bytes [0, 0] -> canonical 'AAA'; 'AAB' has non-zero low 2 trailing bits!
  assert.deepEqual(decodeBase64UrlStrict('AAA', 2), new Uint8Array([0, 0]));
  assert.throws(() => decodeBase64UrlStrict('AAB', 2), /Non-canonical/);
  // Exact length checked before decode
  assert.throws(() => decodeBase64UrlStrict('AAAA', 2), /length/);

  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_REVOKED],
    revoked: [REL_KEY_REVOKED.id],
  });
  validateTrustV3(trust, pqc);

  // Unknown field in os.trust v3 rejected
  assert.throws(() => validateTrustV3({ ...trust, extra: 1 }, pqc), /Unknown field/);
  // Unknown field in key entry rejected
  const badKeyEntryTrust = structuredClone(trust);
  badKeyEntryTrust.release_keys[REL_KEY_A.id].extra = true;
  assert.throws(() => validateTrustV3(badKeyEntryTrust, pqc), /Unknown field/);
  // Key ID mismatch rejected
  const badIdTrust = structuredClone(trust);
  badIdTrust.release_keys['a'.repeat(96)] = { ...REL_KEY_A.entry };
  assert.throws(() => validateTrustV3(badIdTrust, pqc), /identifier mismatch/);

  // Legacy v3 os.trust rejected (zero downgrade!)
  assert.throws(() => validateTrustV4({ ...trust, version: 3 }, pqc), /Legacy v3 trust bundle rejected/);

  // Real dual ML-DSA-87 + SLH-DSA-SHA2-256s v4 verify pass / wrong domain / tampered msg / revoked / unknown field / legacy v3 single-sig rejection
  const msg = Buffer.from('{"format":"os.release","version":4}');
  const sig = signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_RELEASE_V4, msg);
  assert.equal(await verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, sig, trust, { pqc }), REL_KEY_A.id);
  const dualRes = await verifyDualSignatureV4(SIGNING_DOMAIN_RELEASE_V4, msg, sig, trust, { pqc });
  assert.equal(dualRes.mldsaKey, REL_KEY_A.id);
  assert.equal(dualRes.slhKey, REL_SLH_A.id);
  // Single-sig v3 payload and v3 signing domain MUST be rejected!
  const legacySingleV3 = signDetachedV3(REL_KEY_A, SIGNING_DOMAIN_RELEASE_V3, msg);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, legacySingleV3, trust, { pqc }), /single-signature payload rejected/i);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V3, msg, legacySingleV3, trust, { pqc }), /single-signature|Legacy v3/i);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, signDetachedV4(REL_KEY_A, SIGNING_DOMAIN_RELEASE_V4, msg), trust, { pqc }), /single-signature payload rejected/i);
  // Missing or corrupted SLH-DSA half MUST be rejected!
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, { version: 4, domain: SIGNING_DOMAIN_RELEASE_V4, mldsa: sig.mldsa }, trust, { pqc }), /Missing required field 'slh'/);
  const badSlhHalf = structuredClone(sig);
  const slhBytes = decodeBase64UrlStrict(badSlhHalf.slh.signature, 29792);
  slhBytes[0] ^= 0x01;
  badSlhHalf.slh.signature = encodeBase64Url(slhBytes);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, badSlhHalf, trust, { pqc }), /Invalid slh-dsa-sha2-256s signature/i);
  // Wrong domain, tampered msg, unknown field, revoked ML-DSA key, revoked SLH-DSA key
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_IMAGE_V4, msg, sig, trust, { pqc }), /Signature domain mismatch|Invalid ml-dsa-87 signature/);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, Buffer.from(msg.toString() + ' '), sig, trust, { pqc }), /Invalid ml-dsa-87 signature/);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, { ...sig, extra: 1 }, trust, { pqc }), /Unknown field/);
  const revokedSig = signDualV4(REL_KEY_REVOKED, REL_SLH_A, SIGNING_DOMAIN_RELEASE_V4, msg);
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, revokedSig, trust, { pqc }), /revoked/);
  const trustSlhRevoked = makeTrustV3({
    epoch: 1, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A], releaseSlhKeys: [REL_SLH_A], revoked: [REL_SLH_A.id],
  }).trust;
  await assert.rejects(verifyPqcDetached(SIGNING_DOMAIN_RELEASE_V4, msg, sig, trustSlhRevoked, { pqc }), /revoked/);
});

test('release v3 handshake verifies real ML-DSA-87 signature and pins SHA-384 generation on assets & API', async () => {
  assert.ok(webcrypto.subtle);
  const f = await releaseJsFixture();
  try {
    await f.verifyRelease();
    assert.equal(f.releaseId.length, 96);
    assert.equal(f.asset('/client-kernel.js'), f.prefix + '/client-kernel.js');
    assert.equal(f.asset('/pqc-verify.js'), f.prefix + '/pqc-verify.js');
    assert.equal(f.asset('/api/sys'), '/api/sys');
    assert.equal(f.asset('/boot/blobs/abc'), '/boot/blobs/abc');
    assert.equal(f.asset('//another.test/script.js'), '//another.test/script.js');
    await fetch('https://os.test/api/sys', { method: 'POST', body: '{}' });
    assert.equal(f.requests.at(-1).headers.get('X-OS-Release'), f.id);
    await fetch('https://os.test/os-config.json');
    assert.equal(f.requests.at(-1).path, f.prefix + '/os-config.json');
  } finally {
    f.close();
  }
});

for (const [name, change, message] of [
  ['byte tampering', s => { s.tamperBytes = Buffer.concat([Buffer.from(JSON.stringify(s.manifestObj)), Buffer.from(' ')]); }, /digest mismatch/],
  ['revoked release key', s => { s.entries.trust.revoked.push(REL_KEY_A.id); s.syncTrustB64 = true; }, /revoked/],
  ['unknown publisher', s => { s.entries.trust.release_keys = {}; s.syncTrustB64 = true; }, /not trusted/],
  ['signature tampering (zeroed dual sig)', s => {
    s.tamperSig = {
      version: 4,
      domain: SIGNING_DOMAIN_RELEASE_V4,
      mldsa: { format: 'os.signature', version: 4, alg: ALG_ML_DSA_87, key: REL_KEY_A.id, signature: encodeBase64Url(new Uint8Array(4627)) },
      slh: { format: 'os.signature', version: 4, alg: ALG_SLH_DSA_SHA2_256S, key: REL_SLH_A.id, signature: encodeBase64Url(new Uint8Array(29792)) },
    };
  }, /Invalid (release|ml-dsa-87) signature/],
  ['legacy single-sig v3 payload rejected', s => {
    const bytes = Buffer.from(JSON.stringify(s.manifestObj));
    s.tamperSig = signDetachedV3(REL_KEY_A, SIGNING_DOMAIN_RELEASE_V3, bytes);
  }, /single-signature payload rejected/i],
  ['wrong signing domain (os.image.v4)', s => { s.domain = SIGNING_DOMAIN_IMAGE_V4; }, /domain mismatch|Invalid release signature/i],
  ['legacy v3 signing domain', s => { s.domain = SIGNING_DOMAIN_RELEASE_V3; }, /Legacy v3|domain mismatch|Invalid release signature/i],
  ['legacy v2 signing domain', s => { s.domain = 'os.release.v2'; }, /domain mismatch|Invalid release signature/i],
  ['unknown field in signature', s => {
    const bytes = Buffer.from(JSON.stringify(s.manifestObj));
    s.tamperSig = { ...signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_RELEASE_V4, bytes), bogus: 1 };
  }, /Unknown field/],
  ['legacy v3 release version', s => { s.manifestObj.version = 3; }, /Legacy v3|Incompatible release metadata/i],
  ['v2 release version', s => { s.manifestObj.version = 2; }, /Incompatible release metadata/],
  ['missing pqc_verify_sha384', s => { delete s.manifestObj.loader.pqc_verify_sha384; }, /Incompatible release metadata/],
  ['legacy v3 authority boot entries version', s => { s.entries.version = 3; }, /incompatible/i],
  ['v2 authority boot entries version', s => { s.entries.version = 2; }, /incompatible/],
  ['v1 authority protocol', s => { s.entries.protocol = 1; }, /incompatible/],
  ['incompatible authority schema', s => { s.entries.schema = 9; }, /incompatible/],
]) {
  test(`release v3 handshake rejects ${name} before application initialization`, async () => {
    const f = await releaseJsFixture(change);
    try {
      await assert.rejects(f.verifyRelease(), message);
    } finally {
      f.close();
    }
  });
}

test('recovery navigation keeps child entry points on the same fallback generation', async () => {
  const saved = { location: globalThis.location, flag: globalThis.__osReleaseFetch };
  globalThis.location = { pathname: '/', search: '?recovery=1', href: 'https://os.test/?recovery=1', origin: 'https://os.test' };
  globalThis.__osReleaseFetch = true;
  try {
    const f = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
    assert.equal(f.entry('/console.html'), '/console.html?recovery=1');
    assert.equal(f.entry('/shell.html'), '/shell.html?recovery=1');
    assert.equal(f.entry('/shell.html?managed=1#status'), '/shell.html?managed=1&recovery=1#status');
    assert.equal(f.entry('/shell.html?managed=1&recovery=0'), '/shell.html?managed=1&recovery=1');
    assert.equal(f.asset('/client-kernel.js'), '/client-kernel.js');
  } finally {
    globalThis.location = saved.location;
    globalThis.__osReleaseFetch = saved.flag;
  }
});

test('Legacy pre-PQC profile detection (v2 IDB state, legacy 64-hex URL, legacy BootProfile generation) flags Stage 0 recovery and supports explicit reset', async () => {
  // 1. Legacy 64-hex release URL in web/release.js
  {
    const saved = { location: globalThis.location, flag: globalThis.__osReleaseFetch };
    globalThis.location = {
      pathname: `/boot/releases/${'a'.repeat(64)}/assets/index.html`,
      href: `https://os.test/boot/releases/${'a'.repeat(64)}/assets/index.html`,
      origin: 'https://os.test',
    };
    globalThis.__osReleaseFetch = true;
    try {
      const mod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
      await assert.rejects(
        mod.verifyRelease(),
        err => err.errno === 'EPROTONOSUPPORT' && mod.isLegacyProfileError(err),
      );
    } finally {
      globalThis.location = saved.location;
      globalThis.__osReleaseFetch = saved.flag;
    }
  }

  // 2. Legacy 64-hex pinned generation in BootProfile store -> throws legacyProfile error; resetLegacyGeneration() clears it preserving volume_uuid!
  {
    let stored = {
      version: 1,
      root: { cow_fs: { volume_uuid: 'vol-keep-123', writer_mode: 'fork_on_busy' } },
      default_user: 'root',
      generation: 'b'.repeat(64),
      recovery: false,
    };
    const fakeIdb = {
      open() {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
        queueMicrotask(() => {
          req.result = {
            objectStoreNames: { contains: () => true },
            transaction(_store, _mode, opts) {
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
                        g.result = structuredClone(stored);
                        g.onsuccess?.();
                        if (_mode === 'readonly') tx.oncomplete?.();
                      });
                      return g;
                    },
                    put(val) {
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
    const profileStore = createBootProfileStore({ idb: fakeIdb });
    await assert.rejects(
      profileStore.load(),
      err => err.errno === 'EPROTONOSUPPORT' && isLegacyProfileError(err),
    );
    const cleaned = await profileStore.resetLegacyGeneration();
    assert.equal(cleaned.generation, null);
    assert.equal(cleaned.root.cow_fs.volume_uuid, 'vol-keep-123');
    const reloaded = await profileStore.load();
    assert.equal(reloaded.generation, null);
    assert.equal(reloaded.root.cow_fs.volume_uuid, 'vol-keep-123');
    const fullReset = await profileStore.reset();
    assert.deepEqual(fullReset, defaultBootProfile());
  }
});

test('image-pager v3 verifies SHA-384 chunk manifests & sha384: blob IDs and rejects legacy sha256: IDs', async () => {
  const { createImagePager } = await import('../web/kernel/image-pager.js');
  const data = new Uint8Array(CHUNK_SIZE_MIN + 1024);
  for (let i = 0; i < data.length; i++) data[i] = (i * 13 + 5) & 0xff;
  const manifest = {
    sha384: sha384(data),
    size: data.byteLength,
    chunk_size: CHUNK_SIZE_MIN,
    chunks: chunkDigests(data, CHUNK_SIZE_MIN),
  };
  const pager = createImagePager({
    readLocalRange: async () => null,
    fetch: async (url, init) => {
      assert.equal(url, `/boot/blobs/${manifest.sha384}`);
      assert.equal(init.headers['If-Range'], `"${manifest.sha384}"`);
      const [, s, e] = /^bytes=(\d+)-(\d+)$/.exec(init.headers.Range);
      const start = Number(s);
      const end = Number(e);
      const slice = data.subarray(start, end + 1);
      return new Response(slice, {
        status: 206,
        headers: {
          'Content-Range': `bytes ${start}-${end}/${data.byteLength}`,
          'Content-Length': String(slice.byteLength),
        },
      });
    },
  });
  const got = await pager.imageBlobRead(`sha384:${manifest.sha384}`, CHUNK_SIZE_MIN - 32, 64, manifest);
  assert.deepEqual(got, data.subarray(CHUNK_SIZE_MIN - 32, CHUNK_SIZE_MIN + 32));
  await assert.rejects(
    pager.imageBlobRead(`sha256:${'a'.repeat(64)}`, 0, 16, null),
    err => err.errno === 'EINVAL',
  );
});

test('OfflineInstaller detects legacy v2 IDB state with legacyProfile flag and resetLegacyProfile() clears it cleanly', async () => {
  let stored = {
    format: 'os.offline.state',
    version: 2,
    active: 'a'.repeat(64),
    previous: null,
    activeBootVerified: true,
    bootAttempts: 0,
    trustRoot: { keys: { ['b'.repeat(64)]: 'c'.repeat(64) }, revoked: [] },
    generations: {},
  };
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
                      g.result = structuredClone(stored);
                      g.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    });
                    return g;
                  },
                  put(val) {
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
  const removedDirs = [];
  const installer = createOfflineInstaller({
    indexedDB: fakeIdb,
    opfs: { async removeDir(p) { removedDirs.push(p); } },
    cacheStore: { async deleteCache() {} },
    caches: { async keys() { return ['os-release-v2:old']; }, async delete() {} },
  });
  await assert.rejects(
    installer.getState(),
    err => err.errno === 'EPROTONOSUPPORT' && isLegacyProfileError(err),
  );
  const fresh = await installer.resetLegacyProfile();
  assert.equal(fresh.version, 3);
  assert.equal(fresh.active, null);
  assert.equal(fresh.trustRoot, null);
  assert.deepEqual(removedDirs, ['os-releases']);
});

test('C2/C3: offline-installer fetches, verifies, binds, persists, and serves kernel.json/kernel.sig and exposes kernelText/kernelSigText', async () => {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_REVOKED],
    revoked: [REL_KEY_REVOKED.id],
  });
  const good = makeSignedReleaseV3Bundle('c2-good', { releaseKey: REL_KEY_A, trustPack });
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
  assert.equal(verified.kernelText, good.kernelBuf.toString('utf8'));
  assert.equal(verified.kernelSigText, good.kernelSigBuf.toString('utf8'));

  const booted = await installer.resolveInstalledForBoot({ generation: good.releaseId });
  assert.equal(booted.kernelText, good.kernelBuf.toString('utf8'));
  assert.equal(booted.kernelSigText, good.kernelSigBuf.toString('utf8'));

  // SW serves verified kernel.json & kernel.sig offline!
  const kJsonRes = await swFetch(new Request(`https://os.test/boot/releases/${good.releaseId}/kernel.json`));
  assert.equal(kJsonRes.status, 200);
  assert.equal(await kJsonRes.text(), good.kernelBuf.toString('utf8'));
  const kSigRes = await swFetch(new Request(`https://os.test/boot/releases/${good.releaseId}/kernel.sig`));
  assert.equal(kSigRes.status, 200);
  assert.equal(await kSigRes.text(), good.kernelSigBuf.toString('utf8'));

  // Negative C2/C3 cases MUST all be rejected!
  const badKernelCases = [
    ['missing kernel_descriptor_sha384', makeSignedReleaseV3Bundle('c2-no-field', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.mutateReleaseObj = r => { delete r.kernel_descriptor_sha384; }; },
    })],
    ['missing kernel.sig route', makeSignedReleaseV3Bundle('c2-no-sig', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.postMutate = ({ routes, releaseId }) => { routes.delete(`/boot/releases/${releaseId}/kernel.sig`); }; },
    })],
    ['raw \\0asm kernel binary', makeSignedReleaseV3Bundle('c2-raw-wasm', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.customKernelBytes = Buffer.from('\0asm\x01\0\0\0raw-kernel'); },
    })],
    ['wrong signing domain (os.release.v3)', makeSignedReleaseV3Bundle('c2-wrong-domain', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => {
        ctx.postMutate = ({ routes, releaseId, kernelBuf }) => {
          routes.set(`/boot/releases/${releaseId}/kernel.sig`, Buffer.from(JSON.stringify(signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_RELEASE_V4, kernelBuf))));
        };
      },
    })],
    ['revoked kernel signer', makeSignedReleaseV3Bundle('c2-revoked-kernel-key', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.kernelKey = REL_KEY_REVOKED; },
    })],
    ['transplanted kernel.json with mismatched client_kernel_sha384', makeSignedReleaseV3Bundle('c2-wrong-kernel-sha', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.mutateKernelDesc = d => { d.sha384 = 'f'.repeat(96); }; },
    })],
    ['transplanted kernel.json with mismatched initramfs_sha384', makeSignedReleaseV3Bundle('c2-wrong-initramfs-sha', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.mutateKernelDesc = d => { d.initramfs_sha384 = 'e'.repeat(96); }; },
    })],
    ['digest mismatch between manifest.kernel_descriptor_sha384 and kernel.json', makeSignedReleaseV3Bundle('c2-digest-mismatch', {
      releaseKey: REL_KEY_A,
      trustPack,
      mutate: ctx => { ctx.kernelDescShaOverride = 'd'.repeat(96); },
    })],
  ];
  for (const [label, bad] of badKernelCases) {
    activeRoutes = bad.routes;
    await assert.rejects(installer.install(bad.releaseId), undefined, `expected rejection for ${label}`);
  }
});

test('Mediums/Lows: duplicate-key JSON rejection, strict typed range checks, predecessor-bytes rotation derivation, no object-only bootstrap, SW IDB fail-closed, loader retry, and sync XHR 96-hex', async () => {
  // 1. Duplicate-key JSON rejection (including Unicode escape equivalence!)
  assert.throws(() => parseStrictJsonText('{"a":1,"a":2}'), /Duplicate JSON key/);
  assert.throws(() => parseStrictJsonText('{"a":1,"\\u0061":2}'), /Duplicate JSON key/);
  assert.throws(() => parseStrictJsonText('{"nested":{"k":1,"k":2}}'), /Duplicate JSON key/);
  assert.throws(() => parseStrictJsonBytes(Buffer.from('{"__proto__":1,"__proto__":2}')), /Duplicate JSON key/);

  const releaseMod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
  assert.throws(() => releaseMod.parseStrictJsonText('{"x":1,"\\u0078":2}'), /Duplicate JSON key/);

  // Signed rotation payload with duplicate epoch key MUST be rejected!
  const t1 = makeTrustV3({ epoch: 1, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A], revoked: [] });
  const t2 = makeTrustV3({ epoch: 2, minReleaseSeq: 0, rootMldsa: [ROOT_ML_1], rootSlh: [ROOT_SLH_1], releaseKeys: [REL_KEY_A], revoked: [] });
  const dupRotRaw = Buffer.from(
    `{"format":"os.trust.rotation","version":3,"epoch":99,"epoch":2,"previous_trust_sha384":"${sha384(t1.rawBytes)}","trust_b64":"${t2.rawB64}"}`,
    'utf8',
  );
  const dupRotSig = {
    format: 'os.rotation-signatures',
    version: 3,
    mldsa: signDetachedV4(ROOT_ML_1, SIGNING_DOMAIN_TRUST_ROTATION_V3, dupRotRaw),
    slh: signDetachedV4(ROOT_SLH_1, SIGNING_DOMAIN_TRUST_ROTATION_V3, dupRotRaw),
  };
  await assert.rejects(verifyTrustRotationV3(t1.rawBytes, null, dupRotRaw, dupRotSig, { pqc }), /Duplicate JSON key/);
  await assert.rejects(releaseMod.verifyTrustRotationV3(t1.rawBytes, null, dupRotRaw, dupRotSig, pqc), /Duplicate JSON key/);

  // 2. verifyTrustRotationV3 derives keys+epoch strictly from exact predecessor bytes and rejects mismatched object!
  const validRot12 = makeDualSignedRotation({ prevRawBytes: t1.rawBytes, nextRawBytes: t2.rawBytes, epoch: 2, rootMldsaKey: ROOT_ML_1, rootSlhKey: ROOT_SLH_1 });
  const derivedStep = await verifyTrustRotationV3(t1.rawBytes, null, validRot12.payloadBytes, validRot12.signature, { pqc });
  assert.equal(derivedStep.trust.epoch, 2);
  const derivedReleaseStep = await releaseMod.verifyTrustRotationV3(t1.rawBytes, null, validRot12.payloadBytes, validRot12.signature, pqc);
  assert.equal(derivedReleaseStep.trust.epoch, 2);
  const fakeTrust = makeTrustV3({ epoch: 1, minReleaseSeq: 0, rootMldsa: [ATTACKER_ML], rootSlh: [ATTACKER_SLH], releaseKeys: [REL_KEY_A], revoked: [] });
  await assert.rejects(
    verifyTrustRotationV3(t1.rawBytes, fakeTrust.trust, validRot12.payloadBytes, validRot12.signature, { pqc }),
    /does not match predecessor raw bytes/,
  );
  await assert.rejects(
    releaseMod.verifyTrustRotationV3(t1.rawBytes, fakeTrust.trust, validRot12.payloadBytes, validRot12.signature, pqc),
    /does not match predecessor raw bytes/,
  );

  // 3. Strict typed range checks reject empty/missing/string/float/inverted bounds!
  const baseRelease = {
    format: 'os.release',
    version: 4,
    name: 'range-test',
    loader: {
      entry: '/index.html',
      client_kernel_js: '/client-kernel.js',
      client_kernel_wasm: '/client_kernel_bg.wasm',
      client_kernel_sha384: '1'.repeat(96),
      pqc_verify_js: '/pqc-verify.js',
      pqc_verify_wasm: '/pqc_verify_bg.wasm',
      pqc_verify_sha384: '2'.repeat(96),
      host_adapter: { min: 2, max: 2 },
    },
    boot: '3'.repeat(96),
    initramfs: '4'.repeat(96),
    root_template: '5'.repeat(96),
    base: '6'.repeat(96),
    sysext: [],
    confext: [],
    protocol: { min: 2, max: 2 },
    schema: { min: 11, max: 11 },
    kernel_descriptor_sha384: '7'.repeat(96),
    initramfs_descriptor_sha384: '8'.repeat(96),
    provenance: {},
  };
  validateReleaseV3Manifest(baseRelease);
  for (const badRange of [{}, { min: 2 }, { max: 2 }, { min: '2', max: '2' }, { min: 2.5, max: 3 }, { min: 3, max: 1 }, { min: 2, max: 2, extra: 1 }]) {
    assert.throws(() => validateReleaseV3Manifest({ ...baseRelease, protocol: badRange }));
    assert.throws(() => validateReleaseV3Manifest({ ...baseRelease, schema: badRange }));
    assert.throws(() => validateReleaseV3Manifest({ ...baseRelease, loader: { ...baseRelease.loader, host_adapter: badRange } }));
  }

  // 3b. Strict JSON integer grammar rejects decimal/exponent/-0/precision-loss tokens across ALL integer fields!
  {
    const baseTrustJson = JSON.stringify(t1.trust);
    for (const badTok of ['4.0', '4e0', '4E0']) {
      assert.throws(() => validateTrustV4(parseStrictJsonText(baseTrustJson.replace('"version":4', `"version":${badTok}`)), pqc));
      assert.throws(() => releaseMod.validateTrustV4(releaseMod.parseStrictJsonText(baseTrustJson.replace('"version":4', `"version":${badTok}`)), pqc));
    }
    for (const badTok of ['1.0', '1e0', '1E0', '9007199254740993']) {
      assert.throws(() => validateTrustV3(parseStrictJsonText(baseTrustJson.replace('"epoch":1', `"epoch":${badTok}`)), pqc));
      assert.throws(() => releaseMod.validateTrustV3(releaseMod.parseStrictJsonText(baseTrustJson.replace('"epoch":1', `"epoch":${badTok}`)), pqc));
    }
    for (const badTok of ['0.0', '0e0', '1E2', '-0', '9007199254740993']) {
      assert.throws(() => validateTrustV3(parseStrictJsonText(baseTrustJson.replace('"min_release_seq":0', `"min_release_seq":${badTok}`)), pqc));
      assert.throws(() => releaseMod.validateTrustV3(releaseMod.parseStrictJsonText(baseTrustJson.replace('"min_release_seq":0', `"min_release_seq":${badTok}`)), pqc));
    }
    const baseRelJson = JSON.stringify({ ...baseRelease, release_seq: 5 });
    for (const [orig, bad] of [
      ['"version":4', '"version":4.0'],
      ['"version":4', '"version":4e0'],
      ['"release_seq":5', '"release_seq":5.0'],
      ['"release_seq":5', '"release_seq":5e0'],
      ['"release_seq":5', '"release_seq":1E2'],
      ['"protocol":{"min":2,"max":2}', '"protocol":{"min":2.0,"max":2}'],
      ['"schema":{"min":11,"max":11}', '"schema":{"min":11,"max":1.1e1}'],
      ['"host_adapter":{"min":2,"max":2}', '"host_adapter":{"min":2E0,"max":2}'],
    ]) {
      assert.throws(() => validateReleaseV3Manifest(parseStrictJsonText(baseRelJson.replace(orig, bad))));
    }
    const baseKernelJson = JSON.stringify({
      abi_version: 1, kind: 'os.wasm.kernel', name: 'os-wasm', version: '1', architecture: 'wasm32',
      wasm_path: '/client_kernel_bg.wasm', sha384: '1'.repeat(96),
    });
    for (const badTok of ['1.0', '1e0', '1E0']) {
      assert.throws(() => validateKernelDescriptorV3(parseStrictJsonText(baseKernelJson.replace('"abi_version":1', `"abi_version":${badTok}`))));
    }
    const baseImgJson = JSON.stringify({
      format: 'os.image', version: 4, kind: 'boot', name: 'boot', revision: '1', abi: 1,
      features: ['wasi-preview1'], level: 1, provenance: {},
      entries: [{
        path: '/index.html', uid: 0, gid: 0, mode: 420,
        node: { type: 'file', sha384: EMPTY_SHA384, size: 0, chunk_size: CHUNK_SIZE_MIN, chunks: [] },
      }],
    });
    validateImageV4Manifest(parseStrictJsonText(baseImgJson), 'boot');
    assert.throws(() => validateImageV4Manifest(parseStrictJsonText(baseImgJson.replace('"version":4', '"version":3')), 'boot'), /Legacy v3|Unsupported/i);
    for (const [orig, bad] of [
      ['"version":4', '"version":4.0'],
      ['"abi":1', '"abi":1e0'],
      ['"level":1', '"level":1E0'],
      ['"uid":0', '"uid":0.0'],
      ['"uid":0', '"uid":-0'],
      ['"gid":0', '"gid":0e0'],
      ['"mode":420', '"mode":420.0'],
      ['"size":0', '"size":0e0'],
      [`"chunk_size":${CHUNK_SIZE_MIN}`, `"chunk_size":${CHUNK_SIZE_MIN}.0`],
    ]) {
      assert.throws(() => validateImageV3Manifest(parseStrictJsonText(baseImgJson.replace(orig, bad)), 'boot'));
    }
  }

  // 4. Object-only bootstrap without raw trust bytes is rejected (no JSON.stringify synthesis)!
  {
    const stores = buildMemoryStores();
    const rel = makeSignedReleaseV3Bundle('no-raw-trust', { releaseKey: REL_KEY_A, trustPack: t1 });
    rel.routes.set('/boot/entries', Buffer.from(JSON.stringify({
      format: 'os.boot',
      version: 4,
      default: rel.releaseId,
      protocol: 2,
      schema: 11,
      trust: t1.trust,
    })));
    rel.routes.delete('/boot/trust.json');
    const installer = createOfflineInstaller({
      ...stores,
      fetch: async url => {
        const buf = rel.routes.get(url);
        return buf ? new Response(buf, { status: 200 }) : new Response(null, { status: 404 });
      },
    });
    await assert.rejects(installer.install(rel.releaseId), /exact raw trust bytes/);
  }

  // 5. SW fails closed on ordinary IDB state read errors for /boot/*, root verifier URLs, and top-level entry routes!
  {
    let networkCalled = false;
    const swFetch = createOfflineSwHandler({
      stateStore: { async read() { throw new Error('DOMException: IDB backing store IO error'); } },
      opfs: buildMemoryStores().opfs,
      cachesApi: null,
      fetchFn: async () => { networkCalled = true; return new Response('origin-ok', { status: 200 }); },
      origin: 'https://os.test',
    });
    const relAsset = await swFetch(new Request(`https://os.test/boot/releases/${'a'.repeat(96)}/assets/index.html`));
    assert.equal(relAsset.status, 409);
    assert.equal(networkCalled, false, 'SW must not fall back to network on IDB read error for /boot/*');

    const rootJs = await swFetch(new Request('https://os.test/pqc-verify.js'));
    assert.equal(rootJs.status, 409);
    assert.equal(networkCalled, false, 'SW must fail closed on IDB read error for /pqc-verify.js');

    const rootWasm = await swFetch(new Request('https://os.test/pqc_verify_bg.wasm'));
    assert.equal(rootWasm.status, 409);
    assert.equal(networkCalled, false, 'SW must fail closed on IDB read error for /pqc_verify_bg.wasm');

    const navHome = await swFetch({ url: 'https://os.test/', method: 'GET', mode: 'navigate', headers: new Headers() });
    assert.equal(navHome.status, 503);
    assert.equal(networkCalled, false, 'SW must return recovery page on IDB read error for entry navigation');

    // Explicit recovery route still bypasses broken IDB so user can recover!
    const recRes = await swFetch({ url: 'https://os.test/?recovery=1', method: 'GET', mode: 'navigate', headers: new Headers() });
    assert.equal(recRes.status, 200);
    assert.equal(networkCalled, true);
  }

  // 6. Promise-cache retry fix in BOTH release.js (loadPqcVerify + outer verifyRelease) AND
  //    offline-installer.js (ensurePqcVerify) using REAL esbuild-compiled bundles (zero test overrides)!
  {
    const esbuildMod = await loadEsbuild();
    const realJsSha = sha384(PQC_JS_BYTES);
    const realWasmSha = sha384(PQC_WASM_BYTES);
    const compileFresh = async entry => {
      const built = await esbuildMod.build({
        absWorkingDir: ROOT,
        entryPoints: [entry],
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
      return import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`);
    };

    const freshRelease = await compileFresh('web/release.js');
    let attemptsR = 0;
    const fetchR = async url => {
      attemptsR++;
      if (attemptsR <= 2) throw new Error('transient network drop');
      return new Response(String(url).includes('wasm') ? PQC_WASM_BYTES : PQC_JS_BYTES, { status: 200 });
    };
    await assert.rejects(
      freshRelease.loadPqcVerify({ fetch: fetchR }),
      /transient network drop/,
    );
    const recoveredR = await freshRelease.loadPqcVerify({ fetch: fetchR });
    assert.equal(recoveredR.key_id_hex(ALG_ML_DSA_87, REL_KEY_A.rawPub), REL_KEY_A.id);

    const freshInstaller = await compileFresh('web/kernel/offline-installer.js');
    let attemptsI = 0;
    const fetchI = async url => {
      attemptsI++;
      if (attemptsI <= 2) throw new Error('transient sw network drop');
      return new Response(String(url).includes('wasm') ? PQC_WASM_BYTES : PQC_JS_BYTES, { status: 200 });
    };
    await assert.rejects(
      freshInstaller.ensurePqcVerify({ fetchFn: fetchI }),
      /transient sw network drop/,
    );
    const recoveredI = await freshInstaller.ensurePqcVerify({ fetchFn: fetchI });
    assert.equal(recoveredI.key_id_hex(ALG_ML_DSA_87, REL_KEY_A.rawPub), REL_KEY_A.id);

    // Outer verifyRelease() clears rejected promise so subsequent retry succeeds cleanly!
    const f = await releaseJsFixture();
    const origFetch = globalThis.fetch;
    let firstCall = true;
    globalThis.fetch = async (...args) => {
      if (firstCall) {
        firstCall = false;
        throw new Error('transient boot entries outage');
      }
      return origFetch(...args);
    };
    try {
      await assert.rejects(f.verifyRelease(), /transient boot entries outage/);
      await f.verifyRelease();
    } finally {
      f.close();
    }
  }

  // 7. Synchronous WASI XHR (web/wasi/process.js sendSync) attaches X-OS-Release for 96-hex v3 releaseId!
  {
    const v3Id = '0123456789abcdef'.repeat(6);
    assert.equal(v3Id.length, 96);
    const savedLoc = globalThis.location;
    const savedXhr = globalThis.XMLHttpRequest;
    const savedFlag = globalThis.__osReleaseFetch;
    const savedOnMsg = globalThis.onmessage;
    const sentHeaders = [];
    try {
      globalThis.location = {
        pathname: `/boot/releases/${v3Id}/assets/wasi-process.js`,
        href: `https://os.test/boot/releases/${v3Id}/assets/wasi-process.js`,
        origin: 'https://os.test',
      };
      globalThis.__osReleaseFetch = true;
      globalThis.XMLHttpRequest = class MockXHR {
        constructor() { this.headers = {}; this.status = 200; this.responseText = 'ok'; }
        open() {}
        setRequestHeader(k, v) { this.headers[k] = v; }
        send() { sentHeaders.push({ ...this.headers }); }
      };
      // Note: process.js statically imports '../release.js'; verify sendSync in a fresh ESM import with
      // the v3 releaseId via a vm/data URL check or direct process.js import when releaseId is pinned.
      const procMod = await import(`../web/wasi/process.js?test=${nextReleaseTestSeq()}`);
      // Because '../release.js' was already cached as 'legacy' in this Node process, also verify
      // release.js's isReleaseId validator (reused by process.js) AND direct sendSync behavior!
      procMod.sendSync({ method: 'POST', url: 'https://os.test/api/sys', body: '{}' });
      assert.equal(sentHeaders.at(-1)['X-OS-Release'], undefined, 'legacy releaseId must not set X-OS-Release');

      // Verify in a fresh Node ESM subprocess where process.js + release.js load with v3 96-hex location!
      assert.equal(releaseMod.isReleaseId(v3Id), true);
      assert.equal(releaseMod.isReleaseId('a'.repeat(64)), false);
      const subOut = execFileSync(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `
          const id = ${JSON.stringify(v3Id)};
          globalThis.location = { pathname: '/boot/releases/' + id + '/assets/wasi-process.js', href: 'https://os.test/boot/releases/' + id + '/assets/wasi-process.js', origin: 'https://os.test' };
          globalThis.__osReleaseFetch = true;
          const headers = {};
          globalThis.XMLHttpRequest = class {
            open() {}
            setRequestHeader(k, v) { headers[k] = v; }
            send() {}
            status = 200;
            responseText = 'ok';
          };
          const { sendSync } = await import('./web/wasi/process.js');
          sendSync({ method: 'POST', url: 'https://os.test/api/sys', body: '{}' });
          console.log(JSON.stringify(headers));
          `,
        ],
        { cwd: ROOT, encoding: 'utf8' },
      ).trim();
      assert.equal(JSON.parse(subOut)['X-OS-Release'], v3Id, 'synchronous XHR MUST attach 96-hex X-OS-Release');
    } finally {
      globalThis.location = savedLoc;
      globalThis.XMLHttpRequest = savedXhr;
      globalThis.__osReleaseFetch = savedFlag;
      globalThis.onmessage = savedOnMsg;
    }
  }
});

test('Phase 3 R3: WasmKernelDescriptor expected_root_kind accepts root_template/cowfs_root and rejects invalid or dangling values', async () => {
  const kernelSha = '1'.repeat(96);
  const initramfsSha = '2'.repeat(96);
  const rootTplSha = '3'.repeat(96);
  const cowfsRootSha = '4'.repeat(96);
  const fakeRelease = {
    loader: { client_kernel_sha384: kernelSha },
    initramfs: initramfsSha,
    root_template: rootTplSha,
  };
  const baseDesc = {
    abi_version: 1,
    kind: 'os.wasm.kernel',
    name: 'os-wasm',
    version: '3.0.0',
    architecture: 'wasm32',
    wasm_path: '/client_kernel_bg.wasm',
    sha384: kernelSha,
    initramfs: '/boot/initramfs-os.wasm',
    initramfs_sha384: initramfsSha,
    capabilities: ['bls-v1'],
  };
  validateKernelDescriptorV3(
    { ...baseDesc, expected_root_sha384: rootTplSha, expected_root_kind: 'os.image.root_template.json.sha384' },
    fakeRelease,
  );
  validateKernelDescriptorV3(
    { ...baseDesc, expected_root_sha384: cowfsRootSha, expected_root_kind: 'os.cowfs.root.sha384' },
    fakeRelease,
  );
  assert.throws(
    () => validateKernelDescriptorV3(
      { ...baseDesc, expected_root_sha384: cowfsRootSha, expected_root_kind: 'os.image.root_template.json.sha384' },
      fakeRelease,
    ),
    /does not match release root image digest/,
  );
  assert.throws(
    () => validateKernelDescriptorV3(
      { ...baseDesc, expected_root_sha384: rootTplSha, expected_root_kind: 'os.bogus.root' },
      fakeRelease,
    ),
    /expected_root_kind/,
  );
  assert.throws(
    () => validateKernelDescriptorV3(
      { ...baseDesc, expected_root_kind: 'os.image.root_template.json.sha384' },
      fakeRelease,
    ),
    /requires expected_root_sha384/,
  );
  const releaseMod = await import(`../web/release.js?test=${nextReleaseTestSeq()}`);
  assert.equal(releaseMod.EXPECTED_ROOT_KIND_ROOT_TEMPLATE, 'os.image.root_template.json.sha384');
  assert.equal(releaseMod.EXPECTED_ROOT_KIND_COWFS_ROOT, 'os.cowfs.root.sha384');
});

test('Phase 4 R2 (#1338 #4, B9, H9, H11): offline-installer RootTemplate/Base/PROTECTED_PATHS sync, COI+non-COI legacy root cutover & H11 desktop-shell teardown', async () => {
  const { createBootProfileStore } = await import('../web/kernel/boot-profile.js');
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
                        if (mode === 'readonly' || !tx._wrote) tx.oncomplete?.();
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
  const osrBytes = Buffer.from('NAME="OS"\nID="os"\nVERSION_ID="3"\nPRETTY_NAME="OS Release v3"\n');
  const osrNode = {
    type: 'file',
    sha384: sha384(osrBytes),
    size: osrBytes.length,
    chunk_size: CHUNK_SIZE_MIN,
    chunks: [sha384(osrBytes)],
  };
  const emptyFile = {
    type: 'file',
    sha384: EMPTY_SHA384,
    size: 0,
    chunk_size: CHUNK_SIZE_MIN,
    chunks: [],
  };
  const baseManifest = (kind, entries) => ({
    format: 'os.image',
    version: 4,
    kind,
    name: `test-${kind}`,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: entries.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)),
  });

  // 1. #1338 #4: RootTemplate accepts `/.extra`, `/.extra/sysext`, `/.extra/confext`, `/usr/lib`,
  //    and regular file `/usr/lib/os-release`.
  validateImageV4Manifest(baseManifest('roottemplate', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/.extra', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/.extra/confext', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/.extra/sysext', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc/group', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/etc/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode },
    { path: '/etc/passwd', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/root', uid: 0, gid: 0, mode: 0o700, node: { type: 'directory' } },
    { path: '/usr', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode },
    { path: '/var', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
  ]), 'roottemplate');

  // 2. #1338 #1 + B12: Kind::Base allows baked file `/usr/lib/os-release` and valid `/lib -> usr/lib`,
  //    while rejecting non-file `/usr/lib/os-release`, `/usr/lib/initrd-release`, whiteouts,
  //    non-dir `/usr/lib`, and symlinks targeting protected paths.
  validateImageV4Manifest(baseManifest('base', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/lib', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'usr/lib' } },
    { path: '/usr', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode },
  ]), 'base');

  for (const badBaseEntry of [
    { path: '/usr/lib/os-release', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/etc/os-release' } },
    { path: '/usr/lib/initrd-release', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/usr/lib/.wh.os-release', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/usr/lib', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/usr/bad-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/etc/os-release' } },
    { path: '/usr/bad-root-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/' } },
    { path: '/usr/bad-etc-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/etc' } },
    { path: '/etc/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode },
  ]) {
    assert.throws(
      () => validateImageV4Manifest(baseManifest('base', [
        { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
        badBaseEntry,
      ]), 'base'),
      /disallowed|forbidden/i,
      `Kind::Base must reject ${badBaseEntry.path}`,
    );
  }

  // 3. PROTECTED_PATHS sync for sysext/confext: block os-release, initrd-release, homed-keys, whiteouts, root-escape symlinks.
  for (const [kind, badEntry] of [
    ['sysext', { path: '/usr/lib/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode }],
    ['sysext', { path: '/usr/lib/initrd-release', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['sysext', { path: '/usr/lib/.wh.os-release', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['sysext', { path: '/usr/lib', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['sysext', { path: '/usr/esc', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/' } }],
    ['sysext', { path: '/usr/wh-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/usr/bin/.wh.foo' } }],
    ['confext', { path: '/etc/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode }],
    ['confext', { path: '/etc/initrd-release', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['confext', { path: '/etc/os/homed-keys/evil.json', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['confext', { path: '/etc/.wh..wh..opq', uid: 0, gid: 0, mode: 0o644, node: emptyFile }],
    ['confext', { path: '/etc/esc', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '..' } }],
  ]) {
    assert.throws(
      () => validateImageV4Manifest(baseManifest(kind, [
        { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
        badEntry,
      ]), kind),
      /disallowed|forbidden/i,
      `${kind} must reject ${badEntry.path}`,
    );
  }

  // 4. B9 + H9: Real `console-window.js` worker + main API in BOTH COI & non-COI modes!
  const esbuildMod = await loadEsbuild();
  const cwBuild = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/console-window.js'],
    bundle: true,
    format: 'iife',
    minify: false,
    write: false,
    external: ['./pkg/*'],
    define: {
      __OS_RELEASE_TRUST_URL__: JSON.stringify('/os.trust'),
      __OS_RELEASE_ASSET_SIZES__: 'null',
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const cwBundle = cwBuild.outputFiles[0].text
    .replaceAll('createOfflineInstaller()', '__vmCreateOfflineInstaller()')
    .replaceAll('createBootProfileStore()', '__vmCreateBootProfileStore()')
    .replaceAll('createCowfsStore({', '__vmCreateCowfsStore({')
    .replaceAll('import(', '__vmDynamicImport(');

  const makeDomNode = () => {
    const node = {
      style: {},
      dataset: {},
      children: [],
      textContent: '',
      className: '',
      value: '',
      scrollTop: 0,
      scrollHeight: 0,
      append(...xs) { this.children.push(...xs); },
      replaceChildren(...xs) { this.children = [...xs]; },
      setAttribute() {},
      removeAttribute() {},
      remove() {},
      addEventListener() {},
      removeEventListener() {},
      focus() {},
      scrollTo() {},
      querySelector() { return null; },
    };
    return node;
  };

  for (const isolated of [true, false]) {
    // Seed a Phase 3 profile with `default_user: 'user'` pointing at legacy root volume!
    const idb = makeMemProfileIdb({
      version: 1,
      root: { cow_fs: { volume_uuid: 'legacy-p3-vol', writer_mode: 'fork_on_busy' } },
      default_user: 'user',
      generation: null,
      recovery: false,
    });
    const locks = { request: async (_n, _o, fn) => fn({}) };
    const profileStore = createBootProfileStore({ idb, locks });

    let recoveryMode = true;
    const resetCalls = [];
    const bootProfilesSeen = [];
    const wasmBytes = new Uint8Array([0, 97, 115, 109]);
    const wasmSha = createHash('sha384').update(wasmBytes).digest('hex');

    const mockStatus = () => (recoveryMode
      ? {
          stage: 'stage1_recovery',
          mounted_root: null,
          recovery: {
            volume_uuid: 'legacy-p3-vol',
            message: 'Legacy mutable /etc detected',
            reason: { kind: 'amutable_legacy_etc_reset_required', found_layout: 'legacy', expected_layout: 'amutable-v1' },
            available_snapshots: [],
          },
        }
      : {
          stage: 'stage2',
          mounted_root: { volume_uuid: 'clean-amutable-v1-vol', writer_mode: 'fork_on_busy' },
          recovery: null,
        });

    const mockWasmBindgen = async () => {};
    mockWasmBindgen.Kernel = class MockKernel {
      set_trust() {}
      async boot_stage1_standalone(_store, profileJson) {
        bootProfilesSeen.push(JSON.parse(profileJson));
        return JSON.stringify(mockStatus());
      }
      async boot_menu_inspect() {
        return JSON.stringify({ entries: [], loader: { timeout: { seconds: 0 } } });
      }
      standalone_status() { return JSON.stringify(mockStatus()); }
      async boot_reset_root_volume(uuid) {
        resetCalls.push({ mode: 'coi', uuid });
        recoveryMode = false;
        return JSON.stringify({ stage: 'stage0_menu' });
      }
      async close_clean_root() { return JSON.stringify({ closed: true }); }
      async flush_root() { return JSON.stringify(null); }
    };
    mockWasmBindgen.OfflineBootRuntime = {
      async boot(_store, profileJson) {
        bootProfilesSeen.push(JSON.parse(profileJson));
        return {
          status: () => mockStatus(),
          async boot_menu_inspect() {
            return { entries: [], loader: { timeout: { seconds: 0 } } };
          },
          async reset_legacy_root_volume(uuid) {
            resetCalls.push({ mode: 'non-coi', uuid });
            recoveryMode = false;
            return mockStatus();
          },
          async close_clean_with_prune() { return { closed: true }; },
          async flush_for_suspend() { return null; },
        };
      },
    };
    const mockInstaller = {
      async resolveInstalledForBoot() {
        return {
          releaseId: 'rel-p4-b9',
          rolledBack: false,
          pinnedGeneration: false,
          release: { loader: { client_kernel_wasm: '/client_kernel_bg.wasm', client_kernel_sha384: wasmSha } },
          imagesRaw: ['', '{}', '{}', '{}'],
          images: { initramfs: {}, root_template: {}, base: {}, sysext: [], confext: [] },
        };
      },
      async verifyInstalledOffline() {
        return {
          trustText: '{}', manifestText: '{}', signatureText: '{}',
          kernelText: '{}', kernelSigText: '{}', initramfsDescText: '{}', initramfsSigText: '{}',
          imagesRaw: ['', '{}', '{}', '{}'],
          images: { initramfs: {}, root_template: {}, base: {}, sysext: [], confext: [] },
        };
      },
      async readVerifiedBootAsset(_boot, path) {
        return path.endsWith('.wasm') ? wasmBytes.slice() : new TextEncoder().encode('// mock');
      },
      async markBootHealthy() {},
    };

    class MockWorkerGlobalScope {
      static [Symbol.hasInstance](v) { return Boolean(v && v.WorkerGlobalScope === MockWorkerGlobalScope); }
    }
    let hostOnMsg = null;
    const workerSb = Object.assign(new MockWorkerGlobalScope(), {
      WorkerGlobalScope: MockWorkerGlobalScope,
      crossOriginIsolated: isolated,
      location: new URL('https://os.test/console-window.js'),
      crypto: webcrypto,
      TextEncoder, TextDecoder, Headers, Request, Response,
      URL: Object.assign(function (...a) { return new URL(...a); }, URL, {
        createObjectURL: () => 'blob:https://os.test/mock-p4',
        revokeObjectURL: () => {},
      }),
      Blob: class { constructor(p) { this.parts = p; } },
      Uint8Array, ArrayBuffer,
      structuredClone: v => JSON.parse(JSON.stringify(v)),
      console, setTimeout, clearTimeout,
      addEventListener() {}, removeEventListener() {},
      postMessage(msg) { queueMicrotask(() => hostOnMsg?.({ data: msg })); },
      onmessage: null,
      __vmCreateOfflineInstaller: () => mockInstaller,
      __vmCreateBootProfileStore: () => profileStore,
      __vmCreateCowfsStore: () => ({ async listVolumes() { return []; } }),
      __vmDynamicImport: async () => ({ default: mockWasmBindgen, Kernel: mockWasmBindgen.Kernel, OfflineBootRuntime: mockWasmBindgen.OfflineBootRuntime }),
    });
    workerSb.self = workerSb;
    workerSb.globalThis = workerSb;

    let created = false;
    class LinkedWorker {
      constructor() {
        this._main = !created;
        if (this._main) {
          created = true;
          vm.runInNewContext(cwBundle, workerSb, { filename: `p4-b9-worker-${isolated}.js` });
        }
      }
      set onmessage(fn) { if (this._main) hostOnMsg = fn; }
      get onmessage() { return this._main ? hostOnMsg : null; }
      postMessage(msg) { if (this._main) queueMicrotask(() => workerSb.onmessage?.({ data: msg })); }
      terminate() {}
    }
    const winSb = {
      crossOriginIsolated: isolated,
      location: new URL('https://os.test/console.html?standalone=1'),
      opener: null,
      crypto: webcrypto,
      TextEncoder, TextDecoder, URL, URLSearchParams, Uint8Array, ArrayBuffer,
      structuredClone: v => JSON.parse(JSON.stringify(v)),
      Worker: LinkedWorker,
      document: {
        documentElement: makeDomNode(),
        body: makeDomNode(),
        title: '',
        createElement: () => makeDomNode(),
        createTextNode: t => ({ textContent: String(t) }),
        getElementById: () => makeDomNode(),
        querySelector: () => makeDomNode(),
        addEventListener() {},
      },
      addEventListener() {}, removeEventListener() {},
      console, setTimeout, clearTimeout,
      __vmCreateOfflineInstaller: () => mockInstaller,
      __vmCreateBootProfileStore: () => profileStore,
      __vmCreateCowfsStore: () => ({ async listVolumes() { return []; } }),
      __vmDynamicImport: async () => ({}),
    };
    winSb.window = winSb;
    winSb.self = winSb;
    winSb.globalThis = winSb;
    vm.runInNewContext(cwBundle, winSb, { filename: `p4-b9-win-${isolated}.js` });
    const api = winSb.osStandaloneConsole;
    await api.ready;

    // H9: Mismatched volume UUID MUST be rejected with EPERM (zero deletions)!
    await assert.rejects(
      () => api.resetLegacyRootVolume('other-unrelated-volume'),
      err => err?.errno === 'EPERM',
      `H9 (${isolated}): mismatched volume UUID must fail EPERM`,
    );
    assert.equal(resetCalls.length, 0);

    // B9: Matching legacy volume UUID succeeds in BOTH COI and non-COI modes and resets default_user -> 'root'!
    const nextStatus = await api.resetLegacyRootVolume('legacy-p3-vol');
    assert.equal(nextStatus.stage, 'stage2');
    assert.equal(nextStatus.mounted_root.volume_uuid, 'clean-amutable-v1-vol');
    assert.deepEqual(resetCalls, [{ mode: isolated ? 'coi' : 'non-coi', uuid: 'legacy-p3-vol' }]);
    const persisted = await profileStore.load();
    assert.equal(persisted.default_user, 'root', `B9 (${isolated}): persisted profile must reset default_user -> 'root'`);
    assert.equal(persisted.root.cow_fs.volume_uuid, 'clean-amutable-v1-vol');
    assert.equal(persisted.recovery, false);
    if (isolated) {
      assert.equal(bootProfilesSeen.at(-1).default_user, 'root', 'B9 (COI): reboot profile must pass default_user=root');
      assert.equal(bootProfilesSeen.at(-1).root.cow_fs.volume_uuid, null);
    }

    // H9: Once out of `amutable_legacy_etc_reset_required` recovery, calling resetLegacyRootVolume MUST fail EPERM!
    await assert.rejects(
      () => api.resetLegacyRootVolume('clean-amutable-v1-vol'),
      err => err?.errno === 'EPERM',
      `H9 (${isolated}): reset outside amutable_legacy_etc_reset_required must fail EPERM`,
    );
  }

  // 5. Verify B9, H9 & H11 contracts in `web/kernel/client.js`.
  const clientSrc = await readClientKernelSource(ROOT);
  assert.ok(clientSrc.includes("p.default_user = 'root';"), 'B9: client.js must reset default_user to root');
  assert.ok(clientSrc.includes("activeFailure?.kind !== 'amutable_legacy_etc_reset_required'"), 'H9: client.js must gate stage0_reset_legacy_root on amutable_legacy_etc_reset_required');
  assert.ok(clientSrc.includes('stopDesktopShellForOwner'), 'H11: client.js must stop prior desktop-shell across user switches');
  assert.ok(clientSrc.includes('skipDesktopShellSync'), 'H11: client.js must coordinate desktop-shell stop/start between greeter switch and non-greeter login_refresh');
  assert.ok(clientSrc.includes('assertServiceControlOk'), 'R2-H15: client.js must inspect structured ControlResponse::Error replies');
  assert.ok(clientSrc.includes('user manager control socket peer credentials mismatch'), 'R2-H15: client.js must verify fallback user manager socket peerCred');
  assert.ok(clientSrc.includes('desktop-shell fallback helper credentials mismatch'), 'R2-H15: client.js must verify fallback helper PID uid/gid before signaling');
  assert.ok(clientSrc.includes('remountRootForReboot'), 'E2E #15: client.js machine_reboot must remount /usr & root via remountRootForReboot');
  assert.ok(
    clientSrc.includes('const nextWorkspace = await kernelCtx.guiExecutor.currentWorkspace()')
      || clientSrc.includes('const nextWorkspace = await guiExecutor.currentWorkspace()'),
    'E2E #4: gui_greeter_switch_user must initialize session VFS via currentWorkspace() before gui_service_control_rpc',
  );
});

test('Phase 4 R3 (R2-B1): validateSystemComposition accepts Base /lib -> usr/lib & /lib64 -> usr/lib and enforces composition.rs parity', () => {
  const osrBytes = Buffer.from('NAME="OS"\nID="os"\nVERSION_ID="4"\nPRETTY_NAME="OS Release v4"\n');
  const osrNode = {
    type: 'file',
    sha384: sha384(osrBytes),
    size: osrBytes.length,
    chunk_size: CHUNK_SIZE_MIN,
    chunks: [sha384(osrBytes)],
  };
  const emptyFile = {
    type: 'file',
    sha384: EMPTY_SHA384,
    size: 0,
    chunk_size: CHUNK_SIZE_MIN,
    chunks: [],
  };
  const manifest = (kind, entries) => ({
    format: 'os.image',
    version: 4,
    kind,
    name: `r2-b1-${kind}`,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: entries.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)),
  });

  const base = manifest('base', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/bin', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'usr/bin' } },
    { path: '/etc', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/lib', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'usr/lib' } },
    { path: '/lib64', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'usr/lib' } },
    { path: '/opt', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/sbin', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'usr/sbin' } },
    { path: '/usr', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/bin', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/lib/os-release', uid: 0, gid: 0, mode: 0o644, node: osrNode },
    { path: '/usr/lib64', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'lib' } },
    { path: '/usr/sbin', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
  ]);
  validateImageV4Manifest(base, 'base');
  const composed = validateSystemComposition(base);
  assert.equal(composed.get('/lib')?.node?.target, 'usr/lib');
  assert.equal(composed.get('/lib64')?.node?.target, 'usr/lib');
  assert.equal(composed.get('/usr/lib64')?.node?.target, 'lib');

  // Valid sysext & confext symlinks compose cleanly alongside Base.
  const goodSysext = manifest('sysext', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/bin', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/bin/demo', uid: 0, gid: 0, mode: 0o755, node: emptyFile },
    { path: '/usr/bin/demo-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'demo' } },
  ]);
  const goodConfext = manifest('confext', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc/demo', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc/demo/a.conf', uid: 0, gid: 0, mode: 0o644, node: emptyFile },
    { path: '/etc/demo/cur.conf', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'a.conf' } },
  ]);
  validateSystemComposition(base, [goodSysext, goodConfext]);

  // Base symlink targeting '/' or '/etc' or protected '/usr/lib/os-release' must be rejected.
  for (const [label, extra] of [
    ['base -> /', { path: '/usr/root-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/' } }],
    ['base -> /etc', { path: '/usr/etc-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/etc' } }],
    ['base -> /usr/lib/os-release', { path: '/usr/osr-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/usr/lib/os-release' } }],
  ]) {
    assert.throws(
      () => validateSystemComposition(manifest('base', [...base.entries, extra])),
      /Image symlink escapes its roots/,
      `composition must reject ${label}`,
    );
  }

  // Sysext / Confext symlink targeting protected ancestor dirs ('/usr/lib', '/etc', '/etc/os') must be rejected.
  const badSysext = manifest('sysext', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/bin', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/usr/bin/lib-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/usr/lib' } },
  ]);
  assert.throws(
    () => validateSystemComposition(base, [badSysext]),
    /Image symlink escapes its roots/,
    'sysext symlink to protected ancestor /usr/lib must be rejected',
  );

  const badConfext = manifest('confext', [
    { path: '/', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc/os', uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } },
    { path: '/etc/os-dir-link', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: '/etc/os' } },
  ]);
  assert.throws(
    () => validateSystemComposition(base, [badConfext]),
    /Image symlink escapes its roots/,
    'confext symlink to protected ancestor /etc/os must be rejected',
  );
});

test('P0 UX & JS dedup: Stage 0 legacy storage resets require explicit confirmation modal and shared release/PQC helpers stay deduplicated', async () => {
  const [stage0Src, releaseSrc, installerSrc, releaseCoreSrc, pqcAuthSrc, vaultHostSrc, pqcHelpersSrc] = await Promise.all([
    readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8'),
    readFile(join(ROOT, 'web/release.js'), 'utf8'),
    readFile(join(ROOT, 'web/kernel/offline-installer.js'), 'utf8'),
    readFile(join(ROOT, 'web/kernel/release-core.js'), 'utf8'),
    readFile(join(ROOT, 'web/pqc-auth-client.js'), 'utf8'),
    readFile(join(ROOT, 'web/kernel/vault-host.js'), 'utf8'),
    readFile(join(ROOT, 'web/kernel/pqc-helpers.js'), 'utf8'),
  ]);

  // 1. Stage 0 storage reset buttons open an explicit confirmation modal (checkbox + confirm submit) instead of instant reset,
  //    disable background controls while open, and bind consent to the exact recovery target.
  assert.ok(stage0Src.includes('data-stage0-storage-reset-dialog="1"'));
  assert.ok(stage0Src.includes('data-stage0-storage-reset-ack'));
  assert.ok(stage0Src.includes('data-stage0-storage-reset-confirm'));
  assert.ok(stage0Src.includes("pendingStorageReset = 'legacy_root'"));
  assert.ok(stage0Src.includes("pendingStorageReset = 'legacy_profile'"));
  assert.ok(stage0Src.includes('storageResetTargetKey('));
  assert.ok(stage0Src.includes('const bgDisabled = busy || modalOpen;'));
  assert.ok(stage0Src.includes("Object.hasOwn(e.target?.dataset || {}, 'stage0CmdlineInput')"));
  assert.ok(!stage0Src.includes('window.confirm'));

  // 2. Shared release-core.js deduplicates pure validation/crypto-codec helpers between release.js and offline-installer.js,
  //    and offline-installer.js exercises delegated OFFICIAL_PUBLISHER / SCOPE_OFFICIAL_PUBLIC trust checks without ReferenceError.
  const { isGenerationRevoked } = await import('../web/kernel/offline-installer.js');
  const { OFFICIAL_PUBLISHER, SCOPE_OFFICIAL_PUBLIC, TRUST_VERSION } = await import('../web/kernel/release-core.js');
  const delMlKid = 'a'.repeat(96);
  const delSlhKid = 'b'.repeat(96);
  const delGen = {
    signer: delMlKid,
    slhSigner: delSlhKid,
    kernelSigner: delMlKid,
    kernelSlhSigner: delSlhKid,
    initramfsSigner: delMlKid,
    initramfsSlhSigner: delSlhKid,
    imageSigners: [delMlKid],
    imageSlhSigners: [delSlhKid],
    imageSignerPairs: [{ mldsaKey: delMlKid, slhKey: delSlhKid }],
  };
  const baseTrustRoot = {
    rawTrustB64: 'e30',
    trust: {
      format: 'os.trust',
      version: TRUST_VERSION,
      release_keys: {},
      release_slh_keys: {},
      revoked: [],
      revoked_delegations: [],
      min_delegation_revocation_seq: 1,
      delegations: [{
        delegation: {
          delegation_id: 'del-official-1',
          dsa_kid_hex: delMlKid,
          slh_kid_hex: delSlhKid,
          scope: SCOPE_OFFICIAL_PUBLIC,
          publisher: OFFICIAL_PUBLISHER,
          revocation_seq: 1,
          not_before: 1000,
          expires_at: 2000,
        },
      }],
    },
  };
  assert.equal(isGenerationRevoked(delGen, baseTrustRoot, 1500), false, 'valid official delegated signer pair must be trusted');
  assert.equal(isGenerationRevoked(delGen, baseTrustRoot, 2500), true, 'expired delegated signer pair must be treated as revoked');
  const revokedDelRoot = structuredClone(baseTrustRoot);
  revokedDelRoot.trust.revoked_delegations = ['del-official-1'];
  assert.equal(isGenerationRevoked(delGen, revokedDelRoot, 1500), true, 'revoked delegation_id must be rejected');

  assert.ok(releaseSrc.includes("from './kernel/release-core.js'"));
  assert.ok(installerSrc.includes("from './release-core.js'"));
  for (const fnName of [
    'decodeBase64UrlStrict',
    'parseStrictJsonBytes',
    'validateDualSignatureV4Structure',
    'validateTrustV4',
    'verifyDualSignatureV4With',
    'verifyTrustRotationV3With',
    'selectIdempotentRotationSuffix',
  ]) {
    const defRe = new RegExp(`(?:export\\s+)?(?:async\\s+)?function\\s+${fnName}\\b`);
    assert.ok(defRe.test(releaseCoreSrc), `release-core.js must define ${fnName}`);
    assert.ok(!defRe.test(releaseSrc), `release.js must not duplicate ${fnName}`);
    assert.ok(!defRe.test(installerSrc), `offline-installer.js must not duplicate ${fnName}`);
  }

  // 3. Shared pqc-helpers.js deduplicates pure helpers between pqc-auth-client.js and vault-host.js.
  assert.ok(pqcAuthSrc.includes("from './kernel/pqc-helpers.js'"));
  assert.ok(vaultHostSrc.includes("from './pqc-helpers.js'"));
  for (const fnName of [
    'bytesToHex',
    'sha384Hex',
    'encodeBase64Url',
    'decodeBase64Url',
    'encodeFields',
    'wrappedSlotsEqual',
  ]) {
    const defRe = new RegExp(`(?:export\\s+)?(?:async\\s+)?function\\s+${fnName}\\b`);
    assert.ok(defRe.test(pqcHelpersSrc), `pqc-helpers.js must define ${fnName}`);
    assert.ok(!defRe.test(pqcAuthSrc), `pqc-auth-client.js must not duplicate ${fnName}`);
    assert.ok(!defRe.test(vaultHostSrc), `vault-host.js must not duplicate ${fnName}`);
  }
});
