import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  createVaultHost,
  MAX_DEK_WRAP_JSON_BYTES,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SEED_BYTES,
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_SEED_BYTES,
  VAULT_HOST_RPCS,
  VAULT_SYNC_CHANNEL,
  VOLUME_DEK_BYTES,
} from '../web/kernel/vault-host.js';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(HERE, '..');
const DIST_DIR = join(REPO_ROOT, 'dist');
const cryptoApi = globalThis.crypto ?? webcrypto;

function b64urlDecode(str) {
  return new Uint8Array(Buffer.from(str, 'base64url'));
}

function b64urlEncode(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
}

async function sha384Hex(bytes) {
  const digest = await cryptoApi.subtle.digest('SHA-384', bytes);
  return Buffer.from(digest).toString('hex');
}

function isAllZero(u8) {
  return u8 instanceof Uint8Array && u8.every(b => b === 0);
}

function createMockBroadcastChannelFactory() {
  const peers = new Map();
  return class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      if (!peers.has(name)) peers.set(name, new Set());
      peers.get(name).add(this);
    }
    postMessage(data) {
      for (const peer of peers.get(this.name) ?? []) {
        if (peer !== this && typeof peer.onmessage === 'function') {
          peer.onmessage({ data: structuredClone(data) });
        }
      }
    }
    close() {
      peers.get(this.name)?.delete(this);
    }
  };
}

function createMockIdbFactory() {
  const dbs = new Map();
  return {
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
          objectStoreNames: { contains: storeName => stores.has(storeName) },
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
                  put(val, key) { storeMap.set(key, val); },
                  clear() { storeMap.clear(); },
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
  };
}

async function loadRealPqcAuth() {
  const jsPath = join(DIST_DIR, 'pqc-auth.js');
  const wasmPath = join(DIST_DIR, 'pqc_auth_bg.wasm');
  const [wasmBytes, mod] = await Promise.all([
    readFile(wasmPath),
    import(pathToFileURL(jsPath).href),
  ]);
  await mod.default({ module_or_path: wasmBytes });
  return mod;
}

async function enrollAndUnlock(host, userId, password) {
  const prep = await host.handleRpc('vault_prepare_enrollment', { userId, password });
  const pub = prep.enrollment;
  const committed = await host.handleRpc('vault_commit_staged', {
    stageId: prep.stageId,
    expectedEpoch: prep.epoch,
    expectedLockEpoch: prep.lockEpoch,
    persistReload: false,
    serverEcho: {
      user_id: pub.user_id,
      key_version: pub.key_version,
      ml_kem_1024_pk_b64: pub.ml_kem_1024_pk_b64,
      ml_dsa_87_pk_b64: pub.ml_dsa_87_pk_b64,
      pw_wrapped_keys: pub.pw_wrapped_keys,
    },
  });
  assert.equal(committed.unlocked, true);
  return { pub, password };
}

test('Wave E vault-host.js DekWrapV2: real WASM wrap/unwrap, fail-closed checks, zeroization, and main-page isolation', async t => {
  const realWasm = await loadRealPqcAuth();
  assert.equal(typeof realWasm.wasm_wrap_volume_dek_v2, 'function');
  assert.equal(typeof realWasm.wasm_unwrap_volume_dek_v2, 'function');
  assert.equal(typeof realWasm.wasm_verify_volume_dek_wrap_v2_signature, 'function');

  // Enroll Alice & Bob once with real FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 WASM keys.
  const aliceHost = createVaultHost({ distDir: DIST_DIR, cryptoApi });
  const bobHost = createVaultHost({ distDir: DIST_DIR, cryptoApi });
  t.after(() => {
    aliceHost.close();
    bobHost.close();
  });

  assert.equal(aliceHost.getPublicVolumeIdentity(), null);
  const aliceCred = await enrollAndUnlock(aliceHost, 'u_alice_wave_e', 'correct-horse-alice-123!');
  const bobCred = await enrollAndUnlock(bobHost, 'u_bob_wave_e', 'correct-horse-bob-456!');

  const aliceId = aliceHost.getPublicVolumeIdentity();
  const bobId = bobHost.getPublicVolumeIdentity();

  await t.test('getPublicVolumeIdentity returns public metadata only with exact SHA-384 KIDs', async () => {
    assert.ok(aliceId);
    assert.ok(bobId);
    assert.deepEqual(
      Object.keys(aliceId).sort(),
      ['granter_kid_hex', 'key_version', 'ml_dsa_87_pk_b64', 'ml_kem_1024_pk_b64', 'recipient_kid_hex', 'user_id'],
    );
    const aliceEk = b64urlDecode(aliceId.ml_kem_1024_pk_b64);
    const aliceVk = b64urlDecode(aliceId.ml_dsa_87_pk_b64);
    assert.equal(aliceEk.byteLength, ML_KEM_1024_PK_BYTES);
    assert.equal(aliceVk.byteLength, ML_DSA_87_PK_BYTES);
    assert.equal(aliceId.recipient_kid_hex, await sha384Hex(aliceEk));
    assert.equal(aliceId.granter_kid_hex, await sha384Hex(aliceVk));
    assert.equal(aliceId.user_id, 'u_alice_wave_e');
    assert.equal(aliceId.key_version, 1);

    const status = await aliceHost.handleRpc('vault_status');
    assert.equal(status.bundleBytes, undefined);
    assert.equal(status.ml_kem_1024_seed, undefined);
    assert.equal(status.ml_dsa_87_seed, undefined);
  });

  await t.test('main-page isolation: DekWrapV2 ops are strictly unreachable via VAULT_HOST_RPCS and handleRpc', async () => {
    const forbidden = [
      'wrapVolumeDek',
      'unwrapVolumeDek',
      'getPublicVolumeIdentity',
      'vault_wrap_volume_dek',
      'vault_unwrap_volume_dek',
      'vault_get_public_volume_identity',
      'volume_dek_wrap',
      'volume_dek_unwrap',
      'volume_dek_identity',
      'volume_members_keys',
    ];
    for (const name of forbidden) {
      assert.equal(VAULT_HOST_RPCS.has(name), false, `${name} must NOT be in VAULT_HOST_RPCS`);
      await assert.rejects(
        () => aliceHost.handleRpc(name, {}),
        err => err?.errno === 'ENOSYS',
      );
    }

    // Verify client.js & vault-worker.js never expose volume DEK callbacks via RPC cases.
    const [clientSrc, workerSrc] = await Promise.all([
      readFile(join(REPO_ROOT, 'web', 'kernel', 'client.js'), 'utf8'),
      readFile(join(REPO_ROOT, 'web', 'kernel', 'vault-worker.js'), 'utf8'),
    ]);
    assert.doesNotMatch(clientSrc, /case\s+['"](?:volume_dek_|vault_.*dek|wrapVolumeDek|unwrapVolumeDek)/);
    assert.doesNotMatch(workerSrc, /wrapVolumeDek|unwrapVolumeDek|getPublicVolumeIdentity/);
    assert.match(clientSrc, /onVaultLocked\s*:/);
    assert.match(clientSrc, /clear_volume_key_material/);
    assert.match(clientSrc, /self\.volume_dek_identity\s*=/);
    assert.match(clientSrc, /self\.volume_dek_unwrap\s*=/);
    assert.match(clientSrc, /self\.volume_dek_wrap\s*=/);
    assert.match(clientSrc, /self\.volume_members_keys\s*=/);
  });

  const lineageHex = '0123456789abcdef0123456789abcdef';
  const dek1 = new Uint8Array(randomBytes(VOLUME_DEK_BYTES));
  let wrapAlice;
  let wrapBob;

  await t.test('real ML-KEM-1024 + ML-DSA-87 wrapVolumeDek / unwrapVolumeDek roundtrip + uniform dek_commit_b64', async () => {
    wrapAlice = await aliceHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: aliceId.ml_kem_1024_pk_b64,
    });
    wrapBob = await aliceHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: bobId.ml_kem_1024_pk_b64,
    });

    assert.equal(wrapAlice.recipient_kid_hex, aliceId.recipient_kid_hex);
    assert.equal(wrapAlice.granter_kid_hex, aliceId.granter_kid_hex);
    assert.equal(wrapAlice.origin_lineage_id, lineageHex);
    assert.equal(wrapAlice.key_epoch, 1);

    assert.equal(wrapBob.recipient_kid_hex, bobId.recipient_kid_hex);
    assert.equal(wrapBob.granter_kid_hex, aliceId.granter_kid_hex);
    assert.equal(wrapBob.origin_lineage_id, lineageHex);
    assert.equal(wrapBob.key_epoch, 1);

    const parsedA = JSON.parse(wrapAlice.wrap_json);
    const parsedB = JSON.parse(wrapBob.wrap_json);
    assert.equal(parsedA.version, 2);
    assert.equal(parsedB.version, 2);
    assert.equal(parsedA.dek_commit_b64, parsedB.dek_commit_b64, 'wraps for same DEK/epoch must share identical dek_commit_b64');
    assert.notEqual(parsedA.kem_ct_b64, parsedB.kem_ct_b64);

    // Server-side zero-knowledge signature verification succeeds under Alice's ML-DSA-87 VK.
    const aliceVkBytes = b64urlDecode(aliceId.ml_dsa_87_pk_b64);
    assert.equal(realWasm.wasm_verify_volume_dek_wrap_v2_signature(wrapAlice.wrap_json, aliceVkBytes), true);
    assert.equal(realWasm.wasm_verify_volume_dek_wrap_v2_signature(wrapBob.wrap_json, aliceVkBytes), true);

    const recoveredAlice = await aliceHost.unwrapVolumeDek({
      wrapJson: wrapAlice.wrap_json,
      expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 1,
    });
    const recoveredBob = await bobHost.unwrapVolumeDek({
      wrapJson: wrapBob.wrap_json,
      expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 1,
    });
    assert.ok(recoveredAlice instanceof Uint8Array);
    assert.equal(recoveredAlice.byteLength, VOLUME_DEK_BYTES);
    assert.deepEqual(recoveredAlice, dek1);
    assert.deepEqual(recoveredBob, dek1);
    recoveredAlice.fill(0);
    recoveredBob.fill(0);

    // Epoch 2 rotation wrapped by Bob and unwrapped by Alice.
    const dek2 = new Uint8Array(randomBytes(VOLUME_DEK_BYTES));
    const wrapEp2 = await bobHost.wrapVolumeDek({
      dekBytes: dek2,
      originLineageIdHex: lineageHex,
      keyEpoch: 2,
      recipientEkB64: aliceId.ml_kem_1024_pk_b64,
    });
    const recoveredEp2 = await aliceHost.unwrapVolumeDek({
      wrapJson: wrapEp2.wrap_json,
      expectedGranterVkB64: bobId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 2,
    });
    assert.deepEqual(recoveredEp2, dek2);
    recoveredEp2.fill(0);
    dek2.fill(0);

    assert.equal(aliceHost._debugActiveTransientBufferCountForTests(), 0);
    assert.equal(bobHost._debugActiveTransientBufferCountForTests(), 0);
  });

  await t.test('fail-closed rejection for wrong granter, forged sig, replay, wrong recipient, and invalid args', async () => {
    // Wrong expectedGranterVkB64 (Bob's VK on Alice-signed wrap).
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: wrapBob.wrap_json,
        expectedGranterVkB64: bobId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'dek_unwrap_failed',
    );

    // 1-bit flip in ML-DSA-87 signature.
    const forgedObj = JSON.parse(wrapBob.wrap_json);
    const sigBytes = b64urlDecode(forgedObj.granter_sig_b64);
    sigBytes[0] ^= 0x01;
    forgedObj.granter_sig_b64 = b64urlEncode(sigBytes);
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: JSON.stringify(forgedObj),
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'dek_unwrap_failed',
    );

    // 1-bit flip in wrapped_dek_b64.
    const tamperedCt = JSON.parse(wrapBob.wrap_json);
    const ctBytes = b64urlDecode(tamperedCt.wrapped_dek_b64);
    ctBytes[5] ^= 0x80;
    tamperedCt.wrapped_dek_b64 = b64urlEncode(ctBytes);
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: JSON.stringify(tamperedCt),
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EACCES',
    );

    // Cross-epoch replay rejected.
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: wrapBob.wrap_json,
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 2,
      }),
      err => err?.errno === 'EACCES',
    );

    // Cross-lineage replay rejected.
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: wrapBob.wrap_json,
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: 'fedcba9876543210fedcba9876543210',
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EACCES',
    );

    // Wrong recipient (Bob attempting to unwrap Alice's wrap).
    await assert.rejects(
      () => bobHost.unwrapVolumeDek({
        wrapJson: wrapAlice.wrap_json,
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EACCES',
    );

    // Invalid parameters rejected with EINVAL.
    await assert.rejects(
      () => aliceHost.wrapVolumeDek({
        dekBytes: new Uint8Array(31),
        originLineageIdHex: lineageHex,
        keyEpoch: 1,
        recipientEkB64: aliceId.ml_kem_1024_pk_b64,
      }),
      err => err?.errno === 'EINVAL',
    );
    await assert.rejects(
      () => aliceHost.wrapVolumeDek({
        dekBytes: dek1,
        originLineageIdHex: '0'.repeat(32),
        keyEpoch: 1,
        recipientEkB64: aliceId.ml_kem_1024_pk_b64,
      }),
      err => err?.errno === 'EINVAL',
    );
    await assert.rejects(
      () => aliceHost.wrapVolumeDek({
        dekBytes: dek1,
        originLineageIdHex: lineageHex,
        keyEpoch: 0,
        recipientEkB64: aliceId.ml_kem_1024_pk_b64,
      }),
      err => err?.errno === 'EINVAL',
    );
    await assert.rejects(
      () => aliceHost.unwrapVolumeDek({
        wrapJson: 'x'.repeat(MAX_DEK_WRAP_JSON_BYTES + 1),
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EINVAL',
    );
    await assert.rejects(
      () => aliceHost.unwrapVolumeDek({
        wrapJson: wrapAlice.wrap_json,
        expectedGranterVkB64: 'not+valid/b64=',
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.errno === 'EINVAL',
    );

    assert.equal(aliceHost._debugActiveTransientBufferCountForTests(), 0);
    assert.equal(bobHost._debugActiveTransientBufferCountForTests(), 0);
  });

  await t.test('transient seed/DEK zeroization & synchronous mid-call lock protection', async () => {
    let observedKemSeed = null;
    let observedRawDek = null;
    let observedDsaSeed = null;
    let observedDekCopy = null;
    let countDuringUnwrap = 0;
    let countDuringWrap = 0;
    let lockDuringNextUnwrap = false;
    let lockDuringNextWrap = false;

    const spyHost = createVaultHost({
      cryptoApi,
      wasmModule: {
        wasm_unwrap_and_verify_user_bundle_bytes: (...a) => realWasm.wasm_unwrap_and_verify_user_bundle_bytes(...a),
        wasm_verify_bundle_bytes_against_public_keys: (...a) => realWasm.wasm_verify_bundle_bytes_against_public_keys(...a),
        wasm_wrap_volume_dek_v2(lineage, epoch, dekCopy, ek, dsaSeed) {
          observedDekCopy = dekCopy;
          observedDsaSeed = dsaSeed;
          countDuringWrap = spyHost._debugActiveTransientBufferCountForTests();
          assert.equal(dekCopy.byteLength, VOLUME_DEK_BYTES);
          assert.equal(dsaSeed.byteLength, ML_DSA_87_SEED_BYTES);
          assert.equal(isAllZero(dsaSeed), false);
          if (lockDuringNextWrap) {
            lockDuringNextWrap = false;
            spyHost.zeroizeCustody();
            assert.equal(isAllZero(dsaSeed), true, 'zeroizeCustody must synchronously wipe tracked dsaSeed');
            assert.equal(isAllZero(dekCopy), true, 'zeroizeCustody must synchronously wipe tracked dekCopy');
          }
          return realWasm.wasm_wrap_volume_dek_v2(lineage, epoch, dekCopy, ek, dsaSeed);
        },
        wasm_unwrap_volume_dek_v2(json, lineage, epoch, kemSeed, ek, vk) {
          observedKemSeed = kemSeed;
          countDuringUnwrap = spyHost._debugActiveTransientBufferCountForTests();
          assert.equal(kemSeed.byteLength, ML_KEM_1024_SEED_BYTES);
          assert.equal(isAllZero(kemSeed), false);
          const out = realWasm.wasm_unwrap_volume_dek_v2(json, lineage, epoch, kemSeed, ek, vk);
          observedRawDek = out;
          if (lockDuringNextUnwrap) {
            lockDuringNextUnwrap = false;
            spyHost.zeroizeCustody();
            assert.equal(isAllZero(kemSeed), true, 'zeroizeCustody must synchronously wipe tracked kemSeed');
          }
          return out;
        },
      },
    });
    t.after(() => spyHost.close());

    const unlockAlice = () => spyHost.handleRpc('vault_unwrap_and_install', {
      password: aliceCred.password,
      userId: aliceCred.pub.user_id,
      kdfParamsJson: JSON.stringify(aliceCred.pub.kdf_params),
      pwWrappedJson: JSON.stringify(aliceCred.pub.pw_wrapped_keys),
      keyVersion: aliceCred.pub.key_version,
      expectedKemPkB64: aliceCred.pub.ml_kem_1024_pk_b64,
      expectedDsaPkB64: aliceCred.pub.ml_dsa_87_pk_b64,
      persistReload: false,
    });

    await unlockAlice();

    // Normal wrap wipes transient copies in finally.
    await spyHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: aliceId.ml_kem_1024_pk_b64,
    });
    assert.ok(countDuringWrap >= 2);
    assert.equal(isAllZero(observedDsaSeed), true);
    assert.equal(isAllZero(observedDekCopy), true);
    assert.equal(spyHost._debugActiveTransientBufferCountForTests(), 0);

    // Normal unwrap wipes kemSeed and raw WASM return buffer in finally.
    const unwrapped = await spyHost.unwrapVolumeDek({
      wrapJson: wrapAlice.wrap_json,
      expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 1,
    });
    assert.ok(countDuringUnwrap >= 1);
    assert.equal(isAllZero(observedKemSeed), true);
    assert.equal(isAllZero(observedRawDek), true);
    assert.deepEqual(unwrapped, dek1);
    unwrapped.fill(0);
    assert.equal(spyHost._debugActiveTransientBufferCountForTests(), 0);

    // Mid-call lock during unwrap rejects with vault_locked and wipes rawDek.
    lockDuringNextUnwrap = true;
    await assert.rejects(
      () => spyHost.unwrapVolumeDek({
        wrapJson: wrapAlice.wrap_json,
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
    );
    assert.equal(isAllZero(observedKemSeed), true);
    assert.equal(isAllZero(observedRawDek), true);
    assert.equal(spyHost._debugActiveTransientBufferCountForTests(), 0);

    // Mid-call lock during wrap rejects with vault_locked and wipes dsaSeed + dekCopy.
    await unlockAlice();
    lockDuringNextWrap = true;
    await assert.rejects(
      () => spyHost.wrapVolumeDek({
        dekBytes: dek1,
        originLineageIdHex: lineageHex,
        keyEpoch: 1,
        recipientEkB64: aliceId.ml_kem_1024_pk_b64,
      }),
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
    );
    assert.equal(isAllZero(observedDsaSeed), true);
    assert.equal(isAllZero(observedDekCopy), true);
    assert.equal(spyHost._debugActiveTransientBufferCountForTests(), 0);

    // Locked vault rejects both wrap & unwrap immediately.
    assert.equal(spyHost.getPublicVolumeIdentity(), null);
    await assert.rejects(
      () => spyHost.unwrapVolumeDek({
        wrapJson: wrapAlice.wrap_json,
        expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
        expectedLineageIdHex: lineageHex,
        expectedKeyEpoch: 1,
      }),
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
    );
    await assert.rejects(
      () => spyHost.wrapVolumeDek({
        dekBytes: dek1,
        originLineageIdHex: lineageHex,
        keyEpoch: 1,
        recipientEkB64: aliceId.ml_kem_1024_pk_b64,
      }),
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
    );
  });

  await t.test('deferred WASM load locked mid-flight rejects with vault_locked and clears transient DEK', async () => {
    let releaseLoad;
    let loadCount = 0;
    const asyncHost = createVaultHost({
      cryptoApi,
      loadPqcAuth: () => {
        loadCount += 1;
        if (loadCount === 1) return Promise.resolve(realWasm);
        return new Promise(resolve => { releaseLoad = () => resolve(realWasm); });
      },
    });
    t.after(() => asyncHost.close());

    await asyncHost.handleRpc('vault_unwrap_and_install', {
      password: aliceCred.password,
      userId: aliceCred.pub.user_id,
      kdfParamsJson: JSON.stringify(aliceCred.pub.kdf_params),
      pwWrappedJson: JSON.stringify(aliceCred.pub.pw_wrapped_keys),
      keyVersion: aliceCred.pub.key_version,
      expectedKemPkB64: aliceCred.pub.ml_kem_1024_pk_b64,
      expectedDsaPkB64: aliceCred.pub.ml_dsa_87_pk_b64,
      persistReload: false,
    });

    const wrapPromise = asyncHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: aliceId.ml_kem_1024_pk_b64,
    });
    assert.equal(asyncHost._debugActiveTransientBufferCountForTests(), 1);
    await asyncHost.handleRpc('vault_lock', { reason: 'lock', wipeIdb: false, broadcast: false });
    assert.equal(asyncHost._debugActiveTransientBufferCountForTests(), 0);
    releaseLoad();
    await assert.rejects(
      () => wrapPromise,
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
    );
  });

  await t.test('onVaultLocked fires on lock, logout, BroadcastChannel sync, user switch, and close (fault-isolated)', async () => {
    const BroadcastChannel = createMockBroadcastChannelFactory();
    const lockEvents = [];
    let throwNext = false;
    const hostA = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      BroadcastChannel,
      onVaultLocked: info => {
        lockEvents.push(info.reason);
        if (throwNext) {
          throwNext = false;
          throw new Error('simulated listener fault');
        }
      },
    });
    const hostB = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      BroadcastChannel,
    });
    t.after(() => {
      hostA.close();
      hostB.close();
    });

    const install = (host, cred) => host.handleRpc('vault_unwrap_and_install', {
      password: cred.password,
      userId: cred.pub.user_id,
      kdfParamsJson: JSON.stringify(cred.pub.kdf_params),
      pwWrappedJson: JSON.stringify(cred.pub.pw_wrapped_keys),
      keyVersion: cred.pub.key_version,
      expectedKemPkB64: cred.pub.ml_kem_1024_pk_b64,
      expectedDsaPkB64: cred.pub.ml_dsa_87_pk_b64,
      persistReload: false,
    });

    await install(hostA, aliceCred);
    assert.equal(lockEvents.length, 0);

    // Direct user switch Alice -> Bob triggers `identity_replaced` callback!
    await install(hostA, bobCred);
    assert.deepEqual(lockEvents, ['identity_replaced']);
    assert.equal(hostA.getPublicVolumeIdentity().user_id, 'u_bob_wave_e');

    // Listener exception must not stop custody zeroization.
    throwNext = true;
    await hostA.handleRpc('vault_lock', { reason: 'lock', wipeIdb: false, broadcast: false });
    assert.equal(hostA.getPublicVolumeIdentity(), null);
    assert.equal(hostA._debugGetBundleCopyForTests(), null);
    assert.deepEqual(lockEvents, ['identity_replaced', 'zeroize']);

    // Remote BroadcastChannel vault-locked from sibling tab triggers zeroization + onVaultLocked.
    await install(hostA, aliceCred);
    const ch = new BroadcastChannel(VAULT_SYNC_CHANNEL);
    ch.postMessage({ type: 'vault-locked', senderId: 'sibling-tab' });
    ch.close();
    assert.equal(hostA.getPublicVolumeIdentity(), null);
    assert.equal(lockEvents.length, 3);
  });

  await t.test('reload restore populates getPublicVolumeIdentity() immediately for volume mounts', async () => {
    const idbFactory = createMockIdbFactory();
    const shareB64 = b64urlEncode(new Uint8Array(randomBytes(32)));
    const sessionId = 'sess-wave-e-1';
    const fetchFn = async (url, init) => {
      if (String(url).endsWith('/api/cloud-auth/status')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            signed_in: true,
            keyless: false,
            user_id: aliceCred.pub.user_id,
            cloud_user: 'alice',
            uid: 1000,
          }),
        };
      }
      if (String(url).endsWith('/api/cloud-auth/unlock-share') && (init?.method === 'POST' || init?.method === 'GET')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            unlock_share_b64: shareB64,
            session_id: sessionId,
            user_id: aliceCred.pub.user_id,
            key_version: aliceCred.pub.key_version,
            ml_kem_1024_pk_b64: aliceCred.pub.ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64: aliceCred.pub.ml_dsa_87_pk_b64,
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const identityProvider = () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 });
    const h1 = createVaultHost({ cryptoApi, wasmModule: realWasm, idbFactory, fetchFn, getKernelCloudIdentity: identityProvider });
    const h2 = createVaultHost({ cryptoApi, wasmModule: realWasm, idbFactory, fetchFn, getKernelCloudIdentity: identityProvider });
    t.after(() => { h1.close(); h2.close(); });

    const installed = await h1.handleRpc('vault_unwrap_and_install', {
      password: aliceCred.password,
      userId: aliceCred.pub.user_id,
      kdfParamsJson: JSON.stringify(aliceCred.pub.kdf_params),
      pwWrappedJson: JSON.stringify(aliceCred.pub.pw_wrapped_keys),
      keyVersion: aliceCred.pub.key_version,
      expectedKemPkB64: aliceCred.pub.ml_kem_1024_pk_b64,
      expectedDsaPkB64: aliceCred.pub.ml_dsa_87_pk_b64,
      persistReload: true,
      origin: 'https://os.example',
    });
    assert.equal(installed.reload_persisted, true);

    const restored = await h2.handleRpc('vault_restore_reload', {
      expectedIdentity: { userId: aliceCred.pub.user_id, cloudUser: 'alice', uid: 1000 },
      origin: 'https://os.example',
    });
    assert.equal(restored.unlocked, true);
    assert.deepEqual(h2.getPublicVolumeIdentity(), aliceId);
    const recovered = await h2.unwrapVolumeDek({
      wrapJson: wrapAlice.wrap_json,
      expectedGranterVkB64: aliceId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 1,
    });
    assert.deepEqual(recovered, dek1);
    recovered.fill(0);
  });

  dek1.fill(0);
});
