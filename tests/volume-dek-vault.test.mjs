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
  openLineageKeyringV2,
  sealLineageKeyringV2,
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
    assert.match(clientSrc, /onVaultUnlocked\s*:/);
    assert.match(clientSrc, /unlock_same_identity_mounts/);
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

  await t.test('COWK v2 pure-WebCrypto keyring matches Rust cowtree::LineageKeyring::open_keyring byte-for-byte', async () => {
    // Deterministic cross-language golden vector verified against `cowtree::LineageKeyring::open_keyring`
    // in `crates/client-kernel/src/remote_volume_bridge.rs` (`b2_post_rotation_mount_unwraps_new_epoch_wrap_and_opens_js_cowk_v2_keyring`).
    const linA = '11'.repeat(16);
    const linB = '22'.repeat(16);
    const dekAnc = new Uint8Array(32).fill(0xc3);
    const dekE1 = new Uint8Array(32).fill(0xa1);
    const dekE2 = new Uint8Array(32).fill(0xb2);
    const fixedNonce = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    const expectedHex = '434f574b020102030405060708090a0b0c000000b05cd1bfcedc6b280d1ca787c261d2423ed1879359150b8affc16d4501ac17dc76cc6f9f5dc8b4df7fed8a30d2dd4de958f3f5109018f1e39a7703cda1a0cf82350c001b02940e947fbe2106cd71981033057ad5e2954172eab446093671fa95cdf223c47820970fb87767b8b1327ad4d0af12d5c5dab698c97615bd75cf6f0c9348e33bfeb2c4a4afe1f2f93b5ba212ec0bac53784e2e7b3dfda5a493258f6866537b6ae0217cfae9546c7d503ff24f2e';

    // Deliberately pass unsorted input entries; sealer must emit canonical ascending `(lineage, epoch)`.
    const sealed = await sealLineageKeyringV2(
      [
        { lineageHex: linB, epoch: 2, dekBytes: dekE2 },
        { lineageHex: linA, epoch: 5, dekBytes: dekAnc },
        { lineageHex: linB, epoch: 1, dekBytes: dekE1 },
      ],
      linB,
      2,
      dekE2,
      cryptoApi,
      { nonceOverride: fixedNonce },
    );
    assert.equal(sealed.byteLength, 197);
    assert.equal(Buffer.from(sealed).toString('hex'), expectedHex);

    const opened = await openLineageKeyringV2(sealed, linB, 2, dekE2, cryptoApi);
    assert.equal(opened.length, 3);
    assert.equal(opened[0].lineageHex, linA);
    assert.equal(opened[0].epoch, 5);
    assert.deepEqual(opened[0].dekBytes, dekAnc);
    assert.equal(opened[1].lineageHex, linB);
    assert.equal(opened[1].epoch, 1);
    assert.deepEqual(opened[1].dekBytes, dekE1);
    assert.equal(opened[2].lineageHex, linB);
    assert.equal(opened[2].epoch, 2);
    assert.deepEqual(opened[2].dekBytes, dekE2);
    for (const item of opened) item.dekBytes.fill(0);

    // Wrong epoch, wrong lineage, wrong DEK, and single-bit ciphertext tamper all fail closed.
    await assert.rejects(() => openLineageKeyringV2(sealed, linB, 1, dekE2, cryptoApi));
    await assert.rejects(() => openLineageKeyringV2(sealed, linA, 2, dekE2, cryptoApi));
    await assert.rejects(() => openLineageKeyringV2(sealed, linB, 2, dekE1, cryptoApi));
    const tampered = new Uint8Array(sealed);
    tampered[tampered.byteLength - 1] ^= 0x01;
    await assert.rejects(() => openLineageKeyringV2(tampered, linB, 2, dekE2, cryptoApi));

    // Zero lineage and duplicate (lineage, epoch) entries fail closed.
    await assert.rejects(
      () => sealLineageKeyringV2([{ lineageHex: '00'.repeat(16), epoch: 1, dekBytes: dekE1 }], linB, 2, dekE2, cryptoApi),
      err => err?.errno === 'EINVAL',
    );
    await assert.rejects(
      () => sealLineageKeyringV2([
        { lineageHex: linB, epoch: 1, dekBytes: dekE1 },
        { lineageHex: linB, epoch: 1, dekBytes: dekE1 },
      ], linB, 2, dekE2, cryptoApi),
      err => err?.errno === 'EINVAL',
    );
  });

  await t.test('B2 vault_prepare_volume_handoffs fetches authoritative directory directly, rejects caller-injected inputs, and wraps strictly to staged new ML-KEM + active server members', async () => {
    assert.equal(VAULT_HOST_RPCS.has('vault_prepare_volume_handoffs'), true);
    let nextDirectoryResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, volumes: [] }),
    });
    const fetchCalls = [];
    const mockAuthFetch = async (url, init) => {
      fetchCalls.push({ url, init });
      return nextDirectoryResp(url, init);
    };
    const rotHost = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      api: { fetch: mockAuthFetch },
    });
    t.after(() => rotHost.close());

    // Locked vault fails closed with EACCES without calling fetch.
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: 'stg-missing' }),
      err => err?.errno === 'EACCES' && err?.code === 'vault_locked',
    );
    assert.equal(fetchCalls.length, 0);

    const { pub: enrolled } = await enrollAndUnlock(rotHost, 'u_rot_b2', 'Rot-Pass-1!');
    const oldId = rotHost.getPublicVolumeIdentity();
    const oldBundleSnap = rotHost._debugGetBundleCopyForTests();

    const parentLin = 'a0'.repeat(16);
    const childLin = 'b1'.repeat(16);
    const parentDek = new Uint8Array(randomBytes(VOLUME_DEK_BYTES));
    const childEpoch1Dek = new Uint8Array(randomBytes(VOLUME_DEK_BYTES));
    const soloLin = 'c2'.repeat(16);
    const soloEpoch1Dek = new Uint8Array(randomBytes(VOLUME_DEK_BYTES));

    const existingChildKeyring = await sealLineageKeyringV2(
      [
        { lineageHex: parentLin, epoch: 5, dekBytes: parentDek },
        { lineageHex: childLin, epoch: 1, dekBytes: childEpoch1Dek },
      ],
      childLin,
      1,
      childEpoch1Dek,
      cryptoApi,
    );
    const childOldWrap = await rotHost.wrapVolumeDek({
      dekBytes: childEpoch1Dek,
      originLineageIdHex: childLin,
      keyEpoch: 1,
      recipientEkB64: oldId.ml_kem_1024_pk_b64,
    });
    const soloOldWrap = await rotHost.wrapVolumeDek({
      dekBytes: soloEpoch1Dek,
      originLineageIdHex: soloLin,
      keyEpoch: 1,
      recipientEkB64: oldId.ml_kem_1024_pk_b64,
    });

    // Wrong stage kind (enrollment stage) must be rejected before fetching.
    const wrongStage = await rotHost.handleRpc('vault_prepare_enrollment', {
      userId: 'u_other_kind',
      password: 'Other-Pass-1!',
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', {
        stageId: wrongStage.stageId,
      }),
      err => err?.errno === 'ESTALE',
    );
    await rotHost.handleRpc('vault_discard_staged', { stageId: wrongStage.stageId });

    // Wave E Round-4 Blocker: XSS script on an already-unlocked vault MUST NOT be able to stage a
    // replacement rotation key (or obtain wrapped historical volume DEKs) without proving knowledge
    // of the user's current password matching the Worker's own authoritative wrapped slot!
    const recoverySaltB64 = enrolled.recovery_salt_b64;
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'Attacker-Chosen-Pass-1!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'current_auth_required',
      'missing currentPassword on unlocked vault must be rejected with EACCES',
    );
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'Attacker-Chosen-Pass-1!',
        currentPassword: 'Wrong-Current-Pass-9!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'invalid_current_password',
      'wrong currentPassword on unlocked vault must be rejected with EACCES',
    );
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_rotation', {
        userId: 'u_wrong_user',
        password: 'Rot-Pass-1!',
        currentPassword: 'Rot-Pass-1!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'current_auth_required',
      'mismatched userId on unlocked vault must be rejected with EACCES',
    );
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'Rot-Pass-1!',
        currentPassword: 'Rot-Pass-1!',
        pwWrappedKeys: enrolled.pw_wrapped_keys,
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EINVAL',
      'caller-supplied pwWrappedKeys must be rejected with EINVAL',
    );
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0, 'failed currentPassword checks must leak zero transient buffers');
    assert.equal(fetchCalls.length, 0, 'failed rotation auth checks must not fetch rotation-volumes');

    // Stage identity rotation with verified currentPassword while old bundle remains unlocked in Worker memory!
    const prep = await rotHost.handleRpc('vault_prepare_rotation', {
      userId: enrolled.user_id,
      password: 'Rot-Pass-1!',
      currentPassword: 'Rot-Pass-1!',
      recoveryKey: enrolled.recovery_key_display,
      kdfParamsJson: JSON.stringify(enrolled.kdf_params),
      recoverySaltB64,
      newKeyVersion: 2,
    });
    assert.equal(prep.currentAuthVerified, true);
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0);
    const newKemPkB64 = prep.rotated.ml_kem_1024_pk_b64;
    const newKemKidHex = await sha384Hex(b64urlDecode(newKemPkB64));
    assert.notEqual(newKemKidHex, oldId.recipient_kid_hex);

    // Wave E Round-3 Blocker: MUST reject ANY caller-supplied untrusted volume/recipient fields with EINVAL!
    const untrustedInjections = [
      { volumes: [] },
      { members: [{ ml_kem_1024_pk_b64: bobId.ml_kem_1024_pk_b64, kem_kid_hex: bobId.recipient_kid_hex }] },
      { wraps: [soloOldWrap] },
      { sealed_keyring_b64: b64urlEncode(existingChildKeyring) },
      { replacement_kem_ek_b64: bobId.ml_kem_1024_pk_b64 },
      { newMlKem1024PkB64: newKemPkB64 },
      { granters: [{ dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64 }] },
      { origin: 'https://evil.example' },
    ];
    for (const extra of untrustedInjections) {
      await assert.rejects(
        () => rotHost.handleRpc('vault_prepare_volume_handoffs', {
          stageId: prep.stageId,
          ...extra,
        }),
        err => err?.errno === 'EINVAL',
        `must reject untrusted caller parameter(s): ${Object.keys(extra).join(',')}`,
      );
    }
    assert.equal(fetchCalls.length, 0, 'untrusted caller args must be rejected before any fetch');

    // Mismatched expectedNewKemPkB64 fails closed (never used as authority).
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', {
        stageId: prep.stageId,
        expectedNewKemPkB64: oldId.ml_kem_1024_pk_b64,
      }),
      err => err?.errno === 'EINVAL',
    );

    // Non-200 HTTP response or malformed `{ ok: false }` server directory fails closed.
    nextDirectoryResp = async () => ({ ok: false, status: 503, json: async () => ({ error: 'unavailable' }) });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EIO' && err?.code === 'rotation_volumes_fetch_failed',
    );
    nextDirectoryResp = async () => ({ ok: false, status: 401, json: async () => ({ error: 'unauth' }) });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EACCES' && err?.code === 'rotation_volumes_fetch_failed',
    );
    nextDirectoryResp = async () => ({ ok: true, status: 200, json: async () => ({ ok: false, volumes: [] }) });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EIO' && err?.code === 'rotation_volumes_invalid',
    );

    // Wrap granter MUST be in authoritative `vol.granters` (never implicitly trusted via `members` or `expected_granter_vk_b64`).
    nextDirectoryResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [
          {
            tenant: 'u42',
            volume_id: 'missing-granter',
            populated: true,
            meta: {
              mode: 'encrypted',
              origin_lineage_id: soloLin,
              key_epoch: 1,
              min_write_epoch: 1,
              rekey_required: false,
              ancestor_lineages: [],
            },
            wraps: [soloOldWrap],
            expected_granter_vk_b64: oldId.ml_dsa_87_pk_b64,
            sealed_keyring_b64: null,
            members: [
              {
                ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64,
                kem_kid_hex: oldId.recipient_kid_hex,
                ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
                dsa_kid_hex: oldId.granter_kid_hex,
              },
            ],
            granters: [],
          },
        ],
      }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EACCES' && err?.code === 'unknown_granter',
    );

    const revGen = realWasm.wasm_generate_user_enrollment_with_bundle_bytes('u_revoked_b2', 'Rev-Pass-1!');
    revGen.bundle_bytes.fill(0);
    const revokedMember = JSON.parse(revGen.public_json);
    const revokedKemKid = await sha384Hex(b64urlDecode(revokedMember.ml_kem_1024_pk_b64));

    const pendGen = realWasm.wasm_generate_user_enrollment_with_bundle_bytes('u_pending_b2', 'Pend-Pass-1!');
    pendGen.bundle_bytes.fill(0);
    const pendingMember = JSON.parse(pendGen.public_json);
    const pendingKemKid = await sha384Hex(b64urlDecode(pendingMember.ml_kem_1024_pk_b64));

    // Member kem_kid_hex mismatch rejected with EACCES.
    nextDirectoryResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [
          {
            tenant: 'u42',
            volume_id: 'bad-member-kid',
            populated: true,
            meta: { mode: 'encrypted', origin_lineage_id: soloLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [] },
            wraps: [soloOldWrap],
            sealed_keyring_b64: null,
            members: [
              { ml_kem_1024_pk_b64: bobId.ml_kem_1024_pk_b64, kem_kid_hex: revokedKemKid },
            ],
            granters: [
              { dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64, active: true },
            ],
          },
        ],
      }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EACCES',
    );
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0);

    fetchCalls.length = 0;
    nextDirectoryResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [
          {
            tenant: 'u42',
            volume_id: 'home',
            populated: true,
            meta: {
              mode: 'encrypted',
              origin_lineage_id: soloLin,
              key_epoch: 1,
              min_write_epoch: 1,
              rekey_required: false,
              ancestor_lineages: [],
            },
            wraps: [soloOldWrap],
            sealed_keyring_b64: null,
            members: [
              { ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64, kem_kid_hex: oldId.recipient_kid_hex },
            ],
            granters: [
              { dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64, active: true },
            ],
          },
          {
            tenant: 'org-shared',
            volume_id: 'project-fork',
            populated: true,
            meta: {
              mode: 'encrypted',
              origin_lineage_id: childLin,
              key_epoch: 1,
              min_write_epoch: 2,
              rekey_required: true,
              ancestor_lineages: [parentLin],
            },
            wraps: [childOldWrap],
            sealed_keyring_b64: b64urlEncode(existingChildKeyring),
            other_active_wrap_kids: [bobId.recipient_kid_hex],
            members: [
              { ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64, kem_kid_hex: oldId.recipient_kid_hex },
              { ml_kem_1024_pk_b64: bobId.ml_kem_1024_pk_b64, kem_kid_hex: bobId.recipient_kid_hex },
              { ml_kem_1024_pk_b64: revokedMember.ml_kem_1024_pk_b64, kem_kid_hex: revokedKemKid, revoked: true },
              { ml_kem_1024_pk_b64: pendingMember.ml_kem_1024_pk_b64, kem_kid_hex: pendingKemKid, pending_rotation_handoff: true },
            ],
            granters: [
              { dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64, active: true },
            ],
          },
          {
            tenant: 'u42',
            volume_id: 'empty-vol',
            populated: false,
            meta: { mode: 'encrypted', origin_lineage_id: 'd3'.repeat(16), key_epoch: 1, min_write_epoch: 1 },
            wraps: [],
            members: [],
            granters: [],
          },
        ],
      }),
    });

    const resp = await rotHost.handleRpc('vault_prepare_volume_handoffs', {
      stageId: prep.stageId,
      expectedEpoch: prep.epoch,
      expectedNewKemPkB64: newKemPkB64,
    });

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, '/api/cloud-auth/rotation-volumes');
    assert.equal(fetchCalls[0].init.method, 'GET');
    assert.equal(fetchCalls[0].init.credentials, 'same-origin');
    assert.equal(fetchCalls[0].init.cache, 'no-store');
    assert.deepEqual(fetchCalls[0].init.headers, { Accept: 'application/json' });

    assert.equal(resp.workerAck, true);
    assert.equal(resp.volume_handoffs.length, 2);
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0, 'all raw DEK/seed buffers must be released and zeroized');

    // Duplicate target rejection from server response + zero leaked transient buffers.
    nextDirectoryResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [
          {
            tenant: 'u42',
            volume_id: 'home',
            meta: { mode: 'encrypted', origin_lineage_id: soloLin, key_epoch: 1 },
            wraps: [soloOldWrap],
            members: [],
            granters: [{ dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64 }],
          },
          {
            tenant: 'u42',
            volume_id: 'home',
            meta: { mode: 'encrypted', origin_lineage_id: soloLin, key_epoch: 1 },
            wraps: [soloOldWrap],
            members: [],
            granters: [{ dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64 }],
          },
        ],
      }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', {
        stageId: prep.stageId,
      }),
      err => err?.errno === 'EINVAL',
    );
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0);

    // Commit staged replacement identity inside Worker!
    const committed = await rotHost.handleRpc('vault_commit_staged', {
      stageId: prep.stageId,
      expectedEpoch: prep.epoch,
      persistReload: false,
      serverEcho: {
        user_id: enrolled.user_id,
        key_version: 2,
        ml_kem_1024_pk_b64: prep.rotated.ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64: prep.rotated.ml_dsa_87_pk_b64,
        pw_wrapped_keys: prep.rotated.pw_wrapped_keys,
      },
    });
    assert.equal(committed.unlocked, true);
    assert.equal(rotHost.getPublicVolumeIdentity().recipient_kid_hex, newKemKidHex);

    // Verify `home` handoff: only `newKemKidHex` (NEVER `old_kem_kid`), signed by old ML-DSA-87, unwraps under new identity!
    const homeH = resp.volume_handoffs[0];
    assert.equal(homeH.tenant, 'u42');
    assert.equal(homeH.volume_id, 'home');
    assert.equal(homeH.update.origin_lineage_id, soloLin);
    assert.equal(homeH.update.new_key_epoch, 2);
    assert.deepEqual(homeH.update.wraps.map(w => w.recipient_kid_hex), [newKemKidHex]);
    assert.equal(homeH.update.wraps[0].granter_kid_hex, oldId.granter_kid_hex);
    const homeNewDek = await rotHost.unwrapVolumeDek({
      wrapJson: homeH.update.wraps[0].wrap_json,
      expectedGranterVkB64: oldId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: soloLin,
      expectedKeyEpoch: 2,
    });
    assert.notDeepEqual(homeNewDek, soloEpoch1Dek, 'handoff must mint a fresh epoch-2 DEK');
    const homeKr = await openLineageKeyringV2(Uint8Array.from(homeH.update.sealed_keyring), soloLin, 2, homeNewDek, cryptoApi);
    assert.equal(homeKr.length, 2);
    assert.deepEqual(homeKr[0], { lineageHex: soloLin, epoch: 1, dekBytes: soloEpoch1Dek });
    assert.deepEqual(homeKr[1], { lineageHex: soloLin, epoch: 2, dekBytes: homeNewDek });

    // Verify `project-fork` handoff: targets `newKemKidHex` + `bobId` (excludes old & revoked!), shares dek_commit_b64, preserves parent epoch 5 + epoch 1 + new epoch 2!
    const forkH = resp.volume_handoffs[1];
    assert.equal(forkH.tenant, 'org-shared');
    assert.equal(forkH.volume_id, 'project-fork');
    assert.equal(forkH.update.new_key_epoch, 2);
    assert.deepEqual(
      forkH.update.wraps.map(w => w.recipient_kid_hex).sort(),
      [newKemKidHex, bobId.recipient_kid_hex].sort(),
    );
    assert.equal(forkH.update.wraps.some(w => w.recipient_kid_hex === oldId.recipient_kid_hex), false);
    assert.equal(forkH.update.wraps.some(w => w.recipient_kid_hex === revokedKemKid), false);
    assert.equal(forkH.update.wraps.some(w => w.recipient_kid_hex === pendingKemKid), false);
    const newOwnerWrap = forkH.update.wraps.find(w => w.recipient_kid_hex === newKemKidHex);
    const bobWrap = forkH.update.wraps.find(w => w.recipient_kid_hex === bobId.recipient_kid_hex);
    assert.equal(JSON.parse(newOwnerWrap.wrap_json).dek_commit_b64, JSON.parse(bobWrap.wrap_json).dek_commit_b64);

    const forkNewDek = await rotHost.unwrapVolumeDek({
      wrapJson: newOwnerWrap.wrap_json,
      expectedGranterVkB64: oldId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: childLin,
      expectedKeyEpoch: 2,
    });
    const bobNewDek = await bobHost.unwrapVolumeDek({
      wrapJson: bobWrap.wrap_json,
      expectedGranterVkB64: oldId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: childLin,
      expectedKeyEpoch: 2,
    });
    assert.deepEqual(bobNewDek, forkNewDek);
    const forkKr = await openLineageKeyringV2(Uint8Array.from(forkH.update.sealed_keyring), childLin, 2, forkNewDek, cryptoApi);
    assert.equal(forkKr.length, 3);
    assert.deepEqual(forkKr[0], { lineageHex: parentLin, epoch: 5, dekBytes: parentDek });
    assert.deepEqual(forkKr[1], { lineageHex: childLin, epoch: 1, dekBytes: childEpoch1Dek });
    assert.deepEqual(forkKr[2], { lineageHex: childLin, epoch: 2, dekBytes: forkNewDek });

    // Confirm zero plaintext DEKs or old/new seeds appear anywhere in the returned RPC JSON!
    const serializedResp = JSON.stringify(resp);
    for (const secret of [oldBundleSnap.subarray(0, 32), parentDek, childEpoch1Dek, soloEpoch1Dek, homeNewDek, forkNewDek]) {
      assert.equal(serializedResp.includes(b64urlEncode(secret)), false, 'secret base64url leaked in RPC response');
      assert.equal(serializedResp.includes(Buffer.from(secret).toString('hex')), false, 'secret hex leaked in RPC response');
    }

    oldBundleSnap.fill(0);
    parentDek.fill(0);
    childEpoch1Dek.fill(0);
    soloEpoch1Dek.fill(0);
    homeNewDek.fill(0);
    forkNewDek.fill(0);
    bobNewDek.fill(0);
    for (const e of [...homeKr, ...forkKr]) e.dekBytes.fill(0);
  });

  await t.test('Wave E Round-4: rotation staged while locked carries currentAuthVerified=false and cannot prepare handoffs after lock/unlock', async () => {
    let statusCalls = 0;
    const lockedHost = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      api: {
        fetch: async url => {
          if (url === '/api/cloud-auth/status') {
            statusCalls += 1;
            return { ok: false, status: 401, json: async () => ({ signed_in: false }) };
          }
          throw new Error(`unexpected fetch: ${url}`);
        },
      },
    });
    t.after(() => lockedHost.close());

    const { pub: enrolled } = await enrollAndUnlock(lockedHost, 'u_rot_locked_r4', 'Locked-Pass-1!');
    await lockedHost.handleRpc('vault_lock', { wipeIdb: false, broadcast: false });

    // While locked, vault_prepare_rotation succeeds for allowUnmigrated flows with currentAuthVerified=false.
    const unverifiedPrep = await lockedHost.handleRpc('vault_prepare_rotation', {
      userId: enrolled.user_id,
      password: 'Attacker-Pass-2!',
      recoveryKey: enrolled.recovery_key_display,
      kdfParamsJson: JSON.stringify(enrolled.kdf_params),
      recoverySaltB64: enrolled.recovery_salt_b64,
      newKeyVersion: 2,
    });
    assert.equal(unverifiedPrep.currentAuthVerified, false);

    // Locked vault rejects vault_prepare_volume_handoffs with EACCES.
    await assert.rejects(
      () => lockedHost.handleRpc('vault_prepare_volume_handoffs', { stageId: unverifiedPrep.stageId }),
      err => err?.errno === 'EACCES',
    );

    // Even after legitimate unlock, a pre-unlock unverified stage is rejected (never mints wraps).
    const unlocked = await lockedHost.handleRpc('vault_unwrap_and_install', {
      userId: enrolled.user_id,
      password: 'Locked-Pass-1!',
      kdfParamsJson: JSON.stringify(enrolled.kdf_params),
      pwWrappedJson: JSON.stringify(enrolled.pw_wrapped_keys),
      keyVersion: 1,
      expectedKemPkB64: enrolled.ml_kem_1024_pk_b64,
      expectedDsaPkB64: enrolled.ml_dsa_87_pk_b64,
      persistReload: false,
    });
    assert.equal(unlocked.unlocked, true);
    await assert.rejects(
      () => lockedHost.handleRpc('vault_prepare_volume_handoffs', { stageId: unverifiedPrep.stageId }),
      err => err?.errno === 'EACCES' || err?.errno === 'ESTALE',
    );

    // And while unlocked via vault_unwrap_and_install, wrong currentPassword is rejected with EACCES,
    // without wiping the active unlocked vault custody.
    await assert.rejects(
      () => lockedHost.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'New-Attacker-Pass-3!',
        currentPassword: 'Not-The-Real-Password!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64: enrolled.recovery_salt_b64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'invalid_current_password',
    );
    assert.equal((await lockedHost.handleRpc('vault_status', {})).unlocked, true);
    assert.equal(statusCalls, 0);
    assert.equal(lockedHost._debugActiveTransientBufferCountForTests(), 0);
  });

  await t.test('Wave E Round-4: vault_prepare_rotation falls back to same-origin /api/cloud-auth/status when reload left pwWrappedKeysJson unset', async () => {
    const { pub: enrolled } = await (async () => {
      const tmp = createVaultHost({ cryptoApi, wasmModule: realWasm });
      try {
        return await enrollAndUnlock(tmp, 'u_rot_status_fb', 'Reload-Pass-1!');
      } finally {
        tmp.close();
      }
    })();
    // Simulate reload restore where initial /status omitted pw_wrapped_keys, then later /status returns it.
    let serveWrappedSlot = false;
    let statusFetches = 0;
    const shareBytes = Buffer.from(randomBytes(32)).toString('base64url');
    const idbData = new Map();
    const mockIdb = {
      open() {
        const req = { result: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        const db = {
          objectStoreNames: { contains: () => true },
          createObjectStore() {},
          transaction() {
            const tx = { oncomplete: null, onerror: null, onabort: null };
            const store = {
              get(k) {
                const r = { result: idbData.get(k), onsuccess: null, onerror: null };
                queueMicrotask(() => r.onsuccess?.());
                return r;
              },
              put(v, k) {
                idbData.set(k, v);
                const r = { result: k, onsuccess: null, onerror: null };
                queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); });
                return r;
              },
              clear() {
                idbData.clear();
                const r = { result: undefined, onsuccess: null, onerror: null };
                queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); });
                return r;
              },
            };
            tx.objectStore = () => store;
            return tx;
          },
          close() {},
        };
        req.result = db;
        queueMicrotask(() => req.onsuccess?.());
        return req;
      },
    };
    const mkFetch = async (url, init = {}) => {
      const path = new URL(url, 'https://vault.test').pathname;
      if (path === '/api/cloud-auth/unlock-share') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            session_id: 'sess-r4',
            unlock_share_b64: shareBytes,
            user_id: enrolled.user_id,
            key_version: 1,
            ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
            strict_volatile: false,
            strict_volatile_ver: 0,
          }),
        };
      }
      if (path === '/api/cloud-auth/status') {
        statusFetches += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            signed_in: true,
            cloud_user: 'reload_u',
            uid: 42,
            user_id: enrolled.user_id,
            key_version: 1,
            keyless: false,
            ml_kem_1024_pk_b64: enrolled.ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64: enrolled.ml_dsa_87_pk_b64,
            ...(serveWrappedSlot ? { pw_wrapped_keys: enrolled.pw_wrapped_keys } : {}),
            strict_volatile: false,
            strict_volatile_ver: 0,
          }),
        };
      }
      throw new Error(`unexpected fetch ${init.method || 'GET'} ${url}`);
    };
    const host1 = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      fetchFn: mkFetch,
      idbFactory: mockIdb,
      origin: 'https://vault.test',
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'reload_u', cloud_uid: 42 }),
    });
    t.after(() => host1.close());
    const u1 = await host1.handleRpc('vault_unwrap_and_install', {
      userId: enrolled.user_id,
      password: 'Reload-Pass-1!',
      kdfParamsJson: JSON.stringify(enrolled.kdf_params),
      pwWrappedJson: JSON.stringify(enrolled.pw_wrapped_keys),
      keyVersion: 1,
      expectedKemPkB64: enrolled.ml_kem_1024_pk_b64,
      expectedDsaPkB64: enrolled.ml_dsa_87_pk_b64,
      persistReload: true,
      origin: 'https://vault.test',
    });
    assert.equal(u1.reload_persisted, true);

    const host2 = createVaultHost({
      cryptoApi,
      wasmModule: realWasm,
      fetchFn: mkFetch,
      api: { fetch: mkFetch },
      idbFactory: mockIdb,
      origin: 'https://vault.test',
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'reload_u', cloud_uid: 42 }),
    });
    t.after(() => host2.close());
    const restored = await host2.handleRpc('vault_restore_reload', {
      origin: 'https://vault.test',
      expectedIdentity: { userId: enrolled.user_id, cloudUser: 'reload_u', uid: 42 },
    });
    assert.equal(restored.unlocked, true);

    // Without pw_wrapped_keys on /status -> fails closed with EACCES.
    await assert.rejects(
      () => host2.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'Reload-Pass-1!',
        currentPassword: 'Reload-Pass-1!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64: enrolled.recovery_salt_b64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'current_auth_required',
    );
    assert.ok(statusFetches >= 2);

    // With authoritative /status returning pw_wrapped_keys: wrong password fails EACCES, right password passes!
    serveWrappedSlot = true;
    await assert.rejects(
      () => host2.handleRpc('vault_prepare_rotation', {
        userId: enrolled.user_id,
        password: 'Reload-Pass-1!',
        currentPassword: 'Wrong-Reload-Pass!',
        recoveryKey: enrolled.recovery_key_display,
        kdfParamsJson: JSON.stringify(enrolled.kdf_params),
        recoverySaltB64: enrolled.recovery_salt_b64,
        newKeyVersion: 2,
      }),
      err => err?.errno === 'EACCES' && err?.code === 'invalid_current_password',
    );
    const okPrep = await host2.handleRpc('vault_prepare_rotation', {
      userId: enrolled.user_id,
      password: 'Reload-Pass-1!',
      currentPassword: 'Reload-Pass-1!',
      recoveryKey: enrolled.recovery_key_display,
      kdfParamsJson: JSON.stringify(enrolled.kdf_params),
      recoverySaltB64: enrolled.recovery_salt_b64,
      newKeyVersion: 2,
    });
    assert.equal(okPrep.currentAuthVerified, true);
    assert.equal(host2._debugActiveTransientBufferCountForTests(), 0);
  });

  await t.test('Phase 2 (#133): vault_prepare_volume_handoffs filters vol.members strictly by other_active_wrap_kids', async t => {
    const carolGen = realWasm.wasm_generate_user_enrollment_with_bundle_bytes('u_carol_unapproved', 'Carol-Pass-1!');
    carolGen.bundle_bytes.fill(0);
    const carolPub = JSON.parse(carolGen.public_json);
    const carolKemKid = await sha384Hex(b64urlDecode(carolPub.ml_kem_1024_pk_b64));

    let nextRotResp = null;
    let rotPkHandler = null;
    const rotHost = createVaultHost({
      distDir: DIST_DIR,
      cryptoApi,
      requirePortalGrant: false,
      origin: 'https://vault.test',
      fetchFn: async (url, init) => {
        const u = String(url);
        if (u.includes('/api/cloud-auth/rotation-volumes')) {
          return nextRotResp();
        }
        if (rotPkHandler) return rotPkHandler(u, init);
        return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
      },
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice_p2', cloud_uid: 100 }),
    });
    t.after(() => rotHost.close());
    const aliceP2 = await enrollAndUnlock(rotHost, 'u_alice_p2_rot', 'Alice-P2-Pass-1!');
    const oldId = rotHost.getPublicVolumeIdentity();

    const p2Lin = '0123456789abcdef0123456789abcdef';
    const oldWrap = await rotHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: p2Lin,
      keyEpoch: 1,
      recipientEkB64: oldId.ml_kem_1024_pk_b64,
    });

    const prep = await rotHost.handleRpc('vault_prepare_rotation', {
      userId: aliceP2.pub.user_id,
      password: 'Alice-P2-Pass-2!',
      currentPassword: aliceP2.password,
      recoveryKey: aliceP2.pub.recovery_key_display,
      kdfParamsJson: JSON.stringify(aliceP2.pub.kdf_params),
      recoverySaltB64: aliceP2.pub.recovery_salt_b64,
      newKeyVersion: 2,
    });
    const newKemKid = await sha384Hex(b64urlDecode(prep.rotated.ml_kem_1024_pk_b64));

    const makeVol = otherKids => ({
      tenant: 'org-acme',
      volume_id: 'vol-shared',
      populated: true,
      meta: {
        mode: 'encrypted',
        origin_lineage_id: p2Lin,
        key_epoch: 1,
        min_write_epoch: 1,
        rekey_required: false,
        ancestor_lineages: [],
      },
      wraps: [oldWrap],
      sealed_keyring_b64: null,
      other_active_wrap_kids: otherKids,
      members: [
        { ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64, kem_kid_hex: oldId.recipient_kid_hex },
        { ml_kem_1024_pk_b64: bobId.ml_kem_1024_pk_b64, kem_kid_hex: bobId.recipient_kid_hex },
        { ml_kem_1024_pk_b64: carolPub.ml_kem_1024_pk_b64, kem_kid_hex: carolKemKid },
      ],
      granters: [
        { dsa_kid_hex: oldId.granter_kid_hex, ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64, active: true },
      ],
    });

    // Only Bob is in other_active_wrap_kids; unapproved org member Carol MUST NOT receive a wrap!
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, volumes: [makeVol([bobId.recipient_kid_hex])] }),
    });
    const res1 = await rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId });
    const kids1 = res1.volume_handoffs[0].update.wraps.map(w => w.recipient_kid_hex).sort();
    assert.deepEqual(kids1, [newKemKid, bobId.recipient_kid_hex].sort());
    assert.ok(!kids1.includes(carolKemKid), 'unapproved member Carol must be excluded');

    // Empty other_active_wrap_kids -> caller's new key only!
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, volumes: [makeVol([])] }),
    });
    const res2 = await rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId });
    const kids2 = res2.volume_handoffs[0].update.wraps.map(w => w.recipient_kid_hex);
    assert.deepEqual(kids2, [newKemKid]);

    // Missing other_active_wrap_kids when non-caller members exist MUST fail closed (EINVAL).
    const volMissingOtherKids = makeVol([]);
    delete volMissingOtherKids.other_active_wrap_kids;
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, volumes: [volMissingOtherKids] }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EINVAL',
    );

    // Sole-owner identity rotation publisher-key handoff (even when volumes: []).
    // B1: wrapped generation fetches authoritative org owners and commits POST inside Worker,
    // returning ONLY public metadata (never raw `wraps`).
    const capturedSoloPosts = new Map();
    rotPkHandler = async (url, init) => {
      const m = url.match(/^\/api\/cloud\/orgs\/([^/]+)\/publisher-keys$/);
      if (m && init.method === 'GET') {
        assert.equal(init.headers['X-OS-Expected-Uid'], '100');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: [],
            owners: [
              { uid: 100, kem_kid_hex: oldId.recipient_kid_hex, kem_pk_b64: oldId.ml_kem_1024_pk_b64 },
            ],
          }),
        };
      }
      if (m && init.method === 'POST') {
        assert.equal(init.headers['X-OS-Expected-Uid'], '100');
        const body = JSON.parse(init.body);
        capturedSoloPosts.set(m[1], body);
        return {
          ok: true,
          status: 201,
          json: async () => ({
            publisher_key: {
              id: body.publisher_key_id,
              owner_id: `org:${m[1]}`,
              slug: body.slug,
              custody_mode: body.custody_mode,
              ml_dsa_87_pk_b64: body.ml_dsa_87_pk_b64,
              dsa_kid_hex: body.dsa_kid_hex,
              slh_dsa_sha2_256s_pk_b64: body.slh_dsa_sha2_256s_pk_b64,
              slh_kid_hex: body.slh_kid_hex,
              key_version: 1,
              status: 'active',
              my_wrap: body.wraps?.[0],
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const wrappedPk = await rotHost.handleRpc('vault_generate_publisher_key', {
      orgSlug: 'solo',
      slug: 'release',
      publisherKeyId: 'custom-shared-key',
      custodyMode: 'wrapped',
    });
    assert.equal('wraps' in wrappedPk, false, 'B1: wrapped generation must never return raw wraps');
    assert.equal('my_wrap' in wrappedPk.publisher_key, false, 'B1: publisher_key metadata must strip my_wrap');
    const wrappedPk2 = await rotHost.handleRpc('vault_generate_publisher_key', {
      orgSlug: 'solo-two',
      slug: 'release',
      publisherKeyId: 'custom-shared-key',
      custodyMode: 'wrapped',
    });
    const soloWraps = capturedSoloPosts.get('solo').wraps;
    const soloTwoWraps = capturedSoloPosts.get('solo-two').wraps;
    const makePkInv = (ownerId, meta, myWrap) => ({
      id: 'custom-shared-key',
      owner_id: ownerId,
      slug: 'release',
      key_version: 1,
      dsa_kid_hex: meta.dsa_kid_hex,
      slh_kid_hex: meta.slh_kid_hex,
      rotation_required: false,
      my_wrap: myWrap,
      owners: [
        {
          uid: 100,
          username: 'alice_p2',
          kem_kid_hex: oldId.recipient_kid_hex,
          kem_pk_b64: oldId.ml_kem_1024_pk_b64,
          ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
        },
      ],
      granters: [
        { ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64 },
      ],
    });
    // H14: Composite `(owner_id, id)` deduplication permits same custom `id` across two orgs!
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [],
        publisher_keys: [
          makePkInv('org:solo', wrappedPk, soloWraps[0]),
          makePkInv('org:solo-two', wrappedPk2, soloTwoWraps[0]),
        ],
      }),
    });
    const pkRes = await rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId });
    assert.equal(pkRes.volume_handoffs.length, 0);
    assert.equal(pkRes.publisher_key_rewraps.length, 2);
    assert.equal(pkRes.publisher_key_rewraps[0].owner_id, 'org:solo');
    assert.equal(pkRes.publisher_key_rewraps[1].owner_id, 'org:solo-two');
    assert.equal(pkRes.publisher_key_rewraps[0].publisher_key_id, 'custom-shared-key');
    assert.equal(pkRes.publisher_key_rewraps[0].key_version, 1);
    assert.equal(pkRes.publisher_key_rewraps[0].new_key_version, 2);
    assert.equal(pkRes.publisher_key_rewraps[0].wraps.length, 1);
    assert.equal(pkRes.publisher_key_rewraps[0].wraps[0].recipient_kem_kid_hex, newKemKid);
    assert.equal(
      realWasm.wasm_verify_publisher_key_wrap(
        JSON.stringify(pkRes.publisher_key_rewraps[0].wraps[0]),
        b64urlDecode(oldId.ml_dsa_87_pk_b64),
      ),
      true,
    );
    // H14: True duplicate `(owner_id, id)` still fails closed with EINVAL!
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        volumes: [],
        publisher_keys: [
          makePkInv('org:solo', wrappedPk, soloWraps[0]),
          makePkInv('org:solo', wrappedPk, soloWraps[0]),
        ],
      }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EINVAL',
    );

    // Malformed other_active_wrap_kids fails closed with EINVAL.
    nextRotResp = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, volumes: [makeVol(['not-96-hex'])] }),
    });
    await assert.rejects(
      () => rotHost.handleRpc('vault_prepare_volume_handoffs', { stageId: prep.stageId }),
      err => err?.errno === 'EINVAL',
    );
    assert.equal(rotHost._debugActiveTransientBufferCountForTests(), 0);
  });

  await t.test('Phase 2 (#133): authoritative Worker-committed publisher key & DEK approve/rotate RPCs', async t => {
    for (const rpc of [
      'vault_generate_publisher_key',
      'vault_rewrap_publisher_key',
      'vault_approve_dek_request',
      'vault_rotate_volume_dek',
    ]) {
      assert.equal(VAULT_HOST_RPCS.has(rpc), true, `${rpc} must be registered in VAULT_HOST_RPCS`);
    }

    // Mock authoritative same-origin server handler shared by dedicated Alice & Bob hosts.
    let pkHandler = async () => ({ ok: false, status: 404, json: async () => ({ error: 'not found' }) });
    const makeAuthHost = (name, { withAuthHeaders = true } = {}) => createVaultHost({
      distDir: DIST_DIR,
      cryptoApi,
      requirePortalGrant: false,
      origin: 'https://vault.test',
      fetchFn: async (url, init) => pkHandler(String(url), init, name),
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: name, cloud_uid: name === 'alice' ? 1000 : 1001 }),
      ...(withAuthHeaders
        ? {
            getCloudAuthHeaders: async ({ kind, pid, expectedUid }) => ({
              headers: {
                'X-Process-Token': `tok-${name}-${kind}-${pid ?? 'page'}`,
                'X-OS-Instance': `inst-${name}`,
                ...(expectedUid !== null && expectedUid !== undefined
                  ? { 'X-OS-Expected-Uid': String(expectedUid) }
                  : {}),
              },
            }),
          }
        : {}),
    });
    const aHost = makeAuthHost('alice');
    const bHost = makeAuthHost('bob');
    const noTokHost = makeAuthHost('alice', { withAuthHeaders: false });
    t.after(() => { aHost.close(); bHost.close(); noTokHost.close(); });
    await enrollAndUnlock(aHost, 'u_alice_auth_p2', 'Alice-Auth-Pass-1!');
    await enrollAndUnlock(bHost, 'u_bob_auth_p2', 'Bob-Auth-Pass-1!');
    await enrollAndUnlock(noTokHost, 'u_alice_notok_p2', 'Alice-Auth-Pass-1!');
    const aId = aHost.getPublicVolumeIdentity();
    const bId = bHost.getPublicVolumeIdentity();

    // B1: Reject untrusted page-supplied `recipients` on `vault_generate_publisher_key`!
    await assert.rejects(
      () => aHost.handleRpc('vault_generate_publisher_key', {
        orgSlug: 'acme',
        slug: 'release',
        custodyMode: 'wrapped',
        recipients: [
          { uid: 9999, kem_kid_hex: aId.recipient_kid_hex, kem_pk_b64: aId.ml_kem_1024_pk_b64 },
        ],
      }),
      err => err?.errno === 'EINVAL',
    );

    // B1: Wrapped dual publisher keypair fetches authoritative org owners, wraps, and commits
    // POST directly inside the Worker — returning ONLY public metadata (no wraps / my_wrap / plaintext)!
    let committedCreateBody = null;
    pkHandler = async (url, init) => {
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'GET') {
        assert.equal(init.redirect, 'error');
        assert.equal(init.headers['X-Process-Token'], 'tok-alice-cloud_control-42');
        assert.equal(init.headers['X-OS-Instance'], 'inst-alice');
        assert.equal(init.headers['X-OS-Expected-Uid'], '1000');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: [],
            owners: [
              { uid: 1000, kem_kid_hex: aId.recipient_kid_hex, kem_pk_b64: aId.ml_kem_1024_pk_b64 },
              { uid: 1001, kem_kid_hex: bId.recipient_kid_hex, kem_pk_b64: bId.ml_kem_1024_pk_b64 },
            ],
          }),
        };
      }
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'POST') {
        assert.equal(init.headers['X-Process-Token'], 'tok-alice-cloud_control-42');
        assert.equal(init.headers['X-OS-Instance'], 'inst-alice');
        assert.equal(init.headers['X-OS-Expected-Uid'], '1000');
        committedCreateBody = JSON.parse(init.body);
        return {
          ok: true,
          status: 201,
          json: async () => ({
            publisher_key: {
              id: committedCreateBody.publisher_key_id,
              owner_id: 'org:acme',
              slug: committedCreateBody.slug,
              custody_mode: 'wrapped',
              ml_dsa_87_pk_b64: committedCreateBody.ml_dsa_87_pk_b64,
              dsa_kid_hex: committedCreateBody.dsa_kid_hex,
              slh_dsa_sha2_256s_pk_b64: committedCreateBody.slh_dsa_sha2_256s_pk_b64,
              slh_kid_hex: committedCreateBody.slh_kid_hex,
              key_version: 1,
              status: 'active',
              my_wrap: committedCreateBody.wraps[0],
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const wrappedPub = await aHost.handleRpc('vault_generate_publisher_key', {
      orgSlug: 'acme',
      slug: 'release',
      publisherKeyId: 'pk:org-acme:release',
      custodyMode: 'wrapped',
    }, { pid: 42 });
    assert.equal(wrappedPub.workerAck, true);
    assert.equal(wrappedPub.committed, true);
    assert.equal(wrappedPub.recipient_count, 2);
    assert.equal('offline_bundle_b64' in wrappedPub, false, 'wrapped mode must never leak plaintext bundle');
    assert.equal('wraps' in wrappedPub, false, 'B1: wrapped mode must never return raw signed envelopes');
    assert.equal('my_wrap' in wrappedPub.publisher_key, false, 'B1: sanitized publisher_key must strip my_wrap');
    assert.equal(committedCreateBody.wraps.length, 2);
    assert.equal(committedCreateBody.wraps[0].bundle_commit_b64, committedCreateBody.wraps[1].bundle_commit_b64);
    const aliceVkBytes = b64urlDecode(aId.ml_dsa_87_pk_b64);
    const bobVkBytes = b64urlDecode(bId.ml_dsa_87_pk_b64);
    assert.equal(realWasm.wasm_verify_publisher_key_wrap(JSON.stringify(committedCreateBody.wraps[0]), aliceVkBytes), true);
    assert.equal(realWasm.wasm_verify_publisher_key_wrap(JSON.stringify(committedCreateBody.wraps[1]), aliceVkBytes), true);

    // Reject caller-supplied untrusted recipients/currentWrap on vault_rewrap_publisher_key.
    await assert.rejects(
      () => aHost.handleRpc('vault_rewrap_publisher_key', {
        orgSlug: 'acme',
        publisherKeyId: 'pk:org-acme:release',
        recipients: [{ kem_kid_hex: aId.recipient_kid_hex, kem_pk_b64: aId.ml_kem_1024_pk_b64 }],
      }),
      err => err?.errno === 'EINVAL',
    );

    // Pure re-wrap by Bob (rotation_required: false) fetches authoritative my_wrap, owners, and granters,
    // commits POST /rotate inside Worker, and never returns raw `wraps` to page JS!
    let committedRotateBody = null;
    pkHandler = async (url, init) => {
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'GET') {
        assert.equal(init.redirect, 'error');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: [{
              id: 'pk:org-acme:release',
              owner_id: 'org:acme',
              slug: 'release',
              custody_mode: 'wrapped',
              status: 'active',
              key_version: 1,
              rotation_required: false,
              dsa_kid_hex: wrappedPub.dsa_kid_hex,
              slh_kid_hex: wrappedPub.slh_kid_hex,
              my_wrap: committedCreateBody.wraps[1],
            }],
            owners: [
              { uid: 1001, kem_kid_hex: bId.recipient_kid_hex, kem_pk_b64: bId.ml_kem_1024_pk_b64, ml_dsa_87_pk_b64: bId.ml_dsa_87_pk_b64 },
            ],
            granters: [
              { ml_dsa_87_pk_b64: aId.ml_dsa_87_pk_b64 },
            ],
          }),
        };
      }
      if (url === '/api/cloud/orgs/acme/publisher-keys/pk%3Aorg-acme%3Arelease/rotate' && init.method === 'POST') {
        committedRotateBody = JSON.parse(init.body);
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const bobRewrap = await bHost.handleRpc('vault_rewrap_publisher_key', {
      orgSlug: 'acme',
      publisherKeyId: 'pk:org-acme:release',
    });
    assert.equal(bobRewrap.committed, true);
    assert.equal(bobRewrap.replaced_pubkeys, false);
    assert.equal(bobRewrap.key_version, 2);
    assert.equal(bobRewrap.recipient_count, 1);
    assert.equal('wraps' in bobRewrap, false, 'vault_rewrap_publisher_key must not return raw wraps to page JS');
    assert.equal(committedRotateBody.key_version, 2);
    assert.equal(committedRotateBody.wraps.length, 1);
    assert.equal(realWasm.wasm_verify_publisher_key_wrap(JSON.stringify(committedRotateBody.wraps[0]), bobVkBytes), true);

    // When `rotation_required: true`, vault_rewrap_publisher_key generates FRESH dual signing keys!
    committedRotateBody = null;
    pkHandler = async (url, init) => {
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: [{
              id: 'pk:org-acme:release',
              owner_id: 'org:acme',
              slug: 'release',
              custody_mode: 'wrapped',
              status: 'active',
              key_version: 2,
              rotation_required: true,
              dsa_kid_hex: wrappedPub.dsa_kid_hex,
              slh_kid_hex: wrappedPub.slh_kid_hex,
            }],
            owners: [
              { uid: 1001, kem_kid_hex: bId.recipient_kid_hex, kem_pk_b64: bId.ml_kem_1024_pk_b64, ml_dsa_87_pk_b64: bId.ml_dsa_87_pk_b64 },
            ],
          }),
        };
      }
      if (url.endsWith('/rotate') && init.method === 'POST') {
        committedRotateBody = JSON.parse(init.body);
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const freshRot = await bHost.handleRpc('vault_rewrap_publisher_key', {
      orgSlug: 'acme',
      publisherKeyId: 'pk:org-acme:release',
    });
    assert.equal(freshRot.committed, true);
    assert.equal(freshRot.replaced_pubkeys, true);
    assert.equal(freshRot.key_version, 3);
    assert.notEqual(freshRot.dsa_kid_hex, wrappedPub.dsa_kid_hex);
    assert.notEqual(freshRot.slh_kid_hex, wrappedPub.slh_kid_hex);
    assert.equal('wraps' in freshRot, false);
    assert.equal(committedRotateBody.dsa_kid_hex, freshRot.dsa_kid_hex);
    assert.equal(committedRotateBody.slh_kid_hex, freshRot.slh_kid_hex);

    // Tampered wrap signature rejected before decapsulation.
    const badWrap = structuredClone(committedCreateBody.wraps[1]);
    const sigBytes = b64urlDecode(badWrap.sig_b64);
    sigBytes[0] ^= 0x01;
    badWrap.sig_b64 = b64urlEncode(sigBytes);
    pkHandler = async url => {
      if (url === '/api/cloud/orgs/acme/publisher-keys') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: [{
              id: 'pk:org-acme:release',
              owner_id: 'org:acme',
              slug: 'release',
              custody_mode: 'wrapped',
              status: 'active',
              key_version: 1,
              rotation_required: false,
              dsa_kid_hex: wrappedPub.dsa_kid_hex,
              slh_kid_hex: wrappedPub.slh_kid_hex,
              my_wrap: badWrap,
            }],
            owners: [
              { uid: 1001, kem_kid_hex: bId.recipient_kid_hex, kem_pk_b64: bId.ml_kem_1024_pk_b64 },
            ],
            granters: [{ ml_dsa_87_pk_b64: aId.ml_dsa_87_pk_b64 }],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    await assert.rejects(
      () => bHost.handleRpc('vault_rewrap_publisher_key', {
        orgSlug: 'acme',
        publisherKeyId: 'pk:org-acme:release',
      }),
      err => err?.errno === 'EACCES',
    );

    // B1: Offline CI custody mode registers directly inside Worker and ONLY returns
    // `offline_bundle_b64` on 2xx (never on rejected POST)!
    pkHandler = async (url, init) => {
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'POST') {
        return { ok: false, status: 409, json: async () => ({ error: 'slug already exists' }) };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    await assert.rejects(
      () => aHost.handleRpc('vault_generate_publisher_key', {
        orgSlug: 'acme',
        slug: 'ci-key',
        custodyMode: 'offline_ci',
      }),
      err => err?.status === 409 && !('offline_bundle_b64' in err),
    );
    let committedOfflineBody = null;
    pkHandler = async (url, init) => {
      if (url === '/api/cloud/orgs/acme/publisher-keys' && init.method === 'POST') {
        committedOfflineBody = JSON.parse(init.body);
        assert.equal('offline_bundle_b64' in committedOfflineBody, false, 'private bundle must never be uploaded');
        return {
          ok: true,
          status: 201,
          json: async () => ({
            publisher_key: {
              id: committedOfflineBody.publisher_key_id,
              owner_id: 'org:acme',
              slug: 'ci-key',
              custody_mode: 'offline_ci',
              ml_dsa_87_pk_b64: committedOfflineBody.ml_dsa_87_pk_b64,
              dsa_kid_hex: committedOfflineBody.dsa_kid_hex,
              slh_dsa_sha2_256s_pk_b64: committedOfflineBody.slh_dsa_sha2_256s_pk_b64,
              slh_kid_hex: committedOfflineBody.slh_kid_hex,
              key_version: 1,
              status: 'active',
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const offlinePub = await aHost.handleRpc('vault_generate_publisher_key', {
      orgSlug: 'acme',
      slug: 'ci-key',
      custodyMode: 'offline_ci',
    });
    assert.equal(offlinePub.committed, true);
    assert.equal('wraps' in offlinePub, false);
    const offlineBytes = b64urlDecode(offlinePub.offline_bundle_b64);
    assert.equal(offlineBytes.byteLength, 128);
    const dualSig = JSON.parse(realWasm.wasm_sign_publisher_dual(offlineBytes, new Uint8Array([1, 2, 3]), 'os.publisher.sign.v1'));
    assert.equal(b64urlDecode(dualSig.ml_dsa_87_sig_b64).byteLength, 4627);
    assert.equal(b64urlDecode(dualSig.slh_dsa_sha2_256s_sig_b64).byteLength, 29792);

    // Approve DEK request: rejects untrusted caller-supplied requesterKemPkB64 / currentWrap!
    const reqLin = 'fedcba9876543210fedcba9876543210';
    const aliceSelfWrap = await aHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: reqLin,
      keyEpoch: 1,
      recipientEkB64: aId.ml_kem_1024_pk_b64,
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_approve_dek_request', {
        volumeId: 'vol-e2ee',
        requestId: 'dr-1',
        requesterKemPkB64: bId.ml_kem_1024_pk_b64,
      }),
      err => err?.errno === 'EINVAL',
    );
    let committedApproveBody = null;
    const approveAuthTokens = [];
    // R3-H19: Wrap with Bob's granter key so Alice's approval also fetches `/api/volumes/members-keys`
    // and proves ALL three `/api/volumes/*` requests carry the unstripped `volumes` token!
    const bobWrapForAlice = await bHost.wrapVolumeDek({
      dekBytes: dek1,
      originLineageIdHex: reqLin,
      keyEpoch: 1,
      recipientEkB64: aId.ml_kem_1024_pk_b64,
    });
    pkHandler = async (url, init) => {
      if (url === '/api/volumes/vol-e2ee/dek-requests?tenant=org-acme' && init.method === 'GET') {
        assert.equal(init.redirect, 'error');
        approveAuthTokens.push(['GET dek-requests', init.headers['X-Process-Token']]);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            tenant: 'org-acme',
            volume_id: 'vol-e2ee',
            origin_lineage_id_hex: reqLin,
            key_epoch: 1,
            rekey_required: false,
            caller_can_approve: true,
            caller_active_wrap: JSON.parse(bobWrapForAlice.wrap_json),
            requests: [{
              id: 'dr-1',
              status: 'pending',
              username: 'bob',
              key_stale: false,
              requester_kem_kid_hex: bId.recipient_kid_hex,
              requester_kem_pk_b64: bId.ml_kem_1024_pk_b64,
            }],
          }),
        };
      }
      if (url === '/api/volumes/members-keys?volume=vol-e2ee&tenant=org-acme' && init.method === 'GET') {
        assert.equal(init.redirect, 'error');
        approveAuthTokens.push(['GET members-keys', init.headers['X-Process-Token']]);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            tenant: 'org-acme',
            volume_id: 'vol-e2ee',
            granters: [{ uid: 1001, dsa_kid_hex: bId.granter_kid_hex, ml_dsa_87_pk_b64: bId.ml_dsa_87_pk_b64 }],
            members: [],
          }),
        };
      }
      if (url === '/api/volumes/vol-e2ee/dek-requests/dr-1/approve' && init.method === 'POST') {
        approveAuthTokens.push(['POST approve', init.headers['X-Process-Token']]);
        committedApproveBody = JSON.parse(init.body);
        return { ok: true, status: 200, json: async () => ({ request: { id: 'dr-1', status: 'approved', username: 'bob' } }) };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    const approved = await aHost.handleRpc('vault_approve_dek_request', {
      tenant: 'org-acme',
      volumeId: 'vol-e2ee',
      requestId: 'dr-1',
      expectedRequesterKemKidHex: bId.recipient_kid_hex,
    }, { pid: 42 });
    assert.deepEqual(
      approveAuthTokens,
      [
        ['GET dek-requests', 'tok-alice-volumes-42'],
        ['GET members-keys', 'tok-alice-volumes-42'],
        ['POST approve', 'tok-alice-volumes-42'],
      ],
      'R3-H19: vault_approve_dek_request must mint volumes scope (not stripped cloud_control) for all /api/volumes/* calls',
    );
    assert.equal(approved.committed, true);
    assert.equal(approved.request.status, 'approved');
    assert.equal('wrap' in approved, false, 'vault_approve_dek_request must never return raw wrap to page JS');
    assert.equal('wrap_json' in approved, false);
    assert.equal(committedApproveBody.wrap.recipient_kid_hex, bId.recipient_kid_hex);
    assert.equal(committedApproveBody.wrap.dek_commit_b64, JSON.parse(aliceSelfWrap.wrap_json).dek_commit_b64);
    const bobGotDek = await bHost.unwrapVolumeDek({
      wrapJson: JSON.stringify(committedApproveBody.wrap),
      expectedGranterVkB64: aId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: reqLin,
      expectedKeyEpoch: 1,
    });
    assert.deepEqual(bobGotDek, dek1);
    bobGotDek.fill(0);

    // Mismatched expectedRequesterKemKidHex rejected with ESTALE before unwrapping.
    await assert.rejects(
      () => aHost.handleRpc('vault_approve_dek_request', {
        tenant: 'org-acme',
        volumeId: 'vol-e2ee',
        requestId: 'dr-1',
        expectedRequesterKemKidHex: '0'.repeat(96),
      }),
      err => err?.errno === 'ESTALE',
    );

    // Rotate DEK: rejects untrusted caller-supplied recipients / approvedWrapKids!
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', {
        volumeId: 'vol-e2ee',
        recipients: [{ kem_kid_hex: aId.recipient_kid_hex, kem_pk_b64: aId.ml_kem_1024_pk_b64 }],
      }),
      err => err?.errno === 'EINVAL',
    );

    // Rotate DEK: fails loudly if `get_dek_wraps` fails or returns an unrecognized shape!
    const mkDekRotateFixture = wrapsHandler => async (url, init) => {
      if (url === '/api/volumes/vol-e2ee/dek-requests?tenant=org-acme' && init.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            tenant: 'org-acme',
            volume_id: 'vol-e2ee',
            origin_lineage_id_hex: reqLin,
            key_epoch: 1,
            caller_active_wrap: aliceSelfWrap,
            requests: [],
          }),
        };
      }
      if (url === '/api/volumes/members-keys?volume=vol-e2ee&tenant=org-acme' && init.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            tenant: 'org-acme',
            volume: 'vol-e2ee',
            members: [
              { kem_kid_hex: aId.recipient_kid_hex, ml_kem_1024_pk_b64: aId.ml_kem_1024_pk_b64 },
              { kem_kid_hex: bId.recipient_kid_hex, ml_kem_1024_pk_b64: bId.ml_kem_1024_pk_b64 },
            ],
            granters: [{ dsa_kid_hex: aId.granter_kid_hex, ml_dsa_87_pk_b64: aId.ml_dsa_87_pk_b64, active: true }],
          }),
        };
      }
      if (url === '/api/volumes/rpc' && init.method === 'POST') {
        // H13: `/api/volumes/rpc` MUST carry `X-Process-Token`, `X-OS-Instance`, and `X-OS-Expected-Uid`!
        assert.ok(typeof init.headers?.['X-Process-Token'] === 'string' && init.headers['X-Process-Token'].length > 0, 'H13: missing X-Process-Token on /api/volumes/rpc');
        assert.ok(typeof init.headers?.['X-OS-Instance'] === 'string' && init.headers['X-OS-Instance'].length > 0, 'H13: missing X-OS-Instance on /api/volumes/rpc');
        assert.equal(init.headers?.['X-OS-Expected-Uid'], '1000', 'H13/B3: missing X-OS-Expected-Uid on /api/volumes/rpc');
        const rpc = JSON.parse(init.body);
        return wrapsHandler(rpc, init.headers);
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    };
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return { ok: false, status: 502, json: async () => ({ error: 'storage timeout' }) };
      }
      throw new Error(`must not reach ${rpc.call.op} after get_dek_wraps failure`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.errno === 'EIO',
    );
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return { ok: true, status: 200, json: async () => ({ unexpected: true }) };
      }
      throw new Error(`must not reach ${rpc.call.op} after unrecognized get_dek_wraps shape`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_fetch_invalid',
    );
    // H13: Without a process credential provider, vault_rotate_volume_dek fails closed BEFORE fetch!
    await assert.rejects(
      () => noTokHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'missing_process_token' && err?.errno === 'EACCES',
    );
    // H16: Missing `meta.key_epoch` MUST fail closed (never default to `currentWrap.key_epoch`)!
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, min_write_epoch: 1, ancestor_lineages: [] },
              wraps: [aliceSelfWrap],
            },
          }),
        };
      }
      throw new Error(`must not reach ${rpc.call.op} with missing meta.key_epoch`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_fetch_invalid',
    );
    // H16: Malformed historical wrap row MUST fail closed (never silently skipped)!
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [] },
              wraps: [aliceSelfWrap, { recipient_kid_hex: aId.recipient_kid_hex, origin_lineage_id: 'bad-lineage', key_epoch: 0 }],
            },
          }),
        };
      }
      throw new Error(`must not reach ${rpc.call.op} with malformed wrap row`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_fetch_invalid',
    );
    // H16: Unexpected mode (`public_unencrypted`) or malformed `ancestor_lineages` MUST fail closed!
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: ['not-hex'] },
              wraps: [aliceSelfWrap],
            },
          }),
        };
      }
      throw new Error(`must not reach ${rpc.call.op} with malformed ancestor_lineages`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_fetch_invalid',
    );

    // Successful Worker-committed DEK rotation: attach_rw -> rotate_key_epoch -> detach_rw;
    // returns ONLY non-secret metadata (no wraps / stored_wraps / sealed_keyring)!
    const rpcOps = [];
    let committedUpdate = null;
    pkHandler = mkDekRotateFixture(rpc => {
      rpcOps.push(rpc.call.op);
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [] },
              wraps: [aliceSelfWrap],
            },
          }),
        };
      }
      if (rpc.call.op === 'attach_rw') {
        return { ok: true, status: 200, json: async () => ({ attached: { head: { incarnation: 7, fence: 9 }, expires: 999999 } }) };
      }
      if (rpc.call.op === 'rotate_key_epoch') {
        committedUpdate = rpc.call.update;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            encryption_meta: {
              mode: 'encrypted',
              origin_lineage_id: reqLin,
              key_epoch: 2,
              min_write_epoch: 2,
              rekey_required: false,
            },
          }),
        };
      }
      if (rpc.call.op === 'detach_rw') {
        return { ok: true, status: 200, json: async () => ({ done: null }) };
      }
      return { ok: false, status: 400, json: async () => ({ error: 'unexpected op' }) };
    });
    const rotated = await aHost.handleRpc('vault_rotate_volume_dek', {
      tenant: 'org-acme',
      volumeId: 'vol-e2ee',
    });
    assert.deepEqual(rpcOps, ['get_dek_wraps', 'attach_rw', 'rotate_key_epoch', 'detach_rw']);
    assert.equal(rotated.committed, true);
    assert.equal(rotated.newKeyEpoch, 2);
    assert.equal(rotated.recipient_count, 2);
    assert.equal(rotated.keyring_entries, 2);
    assert.equal('wraps' in rotated, false);
    assert.equal('stored_wraps' in rotated, false);
    assert.equal('sealed_keyring' in rotated, false);
    assert.equal('sealed_keyring_b64' in rotated, false);
    assert.equal(committedUpdate.wraps.length, 2);
    const bobNewDek = await bHost.unwrapVolumeDek({
      wrapJson: committedUpdate.wraps[1].wrap_json,
      expectedGranterVkB64: aId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: reqLin,
      expectedKeyEpoch: 2,
    });
    assert.notDeepEqual(bobNewDek, dek1);
    const openedKr = await openLineageKeyringV2(
      Uint8Array.from(committedUpdate.sealed_keyring),
      reqLin,
      2,
      bobNewDek,
      cryptoApi,
    );
    assert.equal(openedKr.length, 2);
    for (const e of openedKr) e.dekBytes.fill(0);
    bobNewDek.fill(0);

    // H10: Even when `existingSealed` COWK v2 keyring is nonempty, `vault_rotate_volume_dek`
    // MUST validate and reconcile `validatedHistWraps` — failing closed on corrupt/conflicting
    // historical envelopes and preserving missing historical `(lineage, epoch)` keys!
    const ancLin = 'ab'.repeat(16);
    const ancDek = cryptoApi.getRandomValues(new Uint8Array(VOLUME_DEK_BYTES));
    const ancWrap = await aHost.wrapVolumeDek({
      dekBytes: ancDek,
      originLineageIdHex: ancLin,
      keyEpoch: 1,
      recipientEkB64: aId.ml_kem_1024_pk_b64,
    });
    const partialSealed = Array.from(await sealLineageKeyringV2(
      [{ lineageHex: reqLin, epoch: 1, dekBytes: dek1 }],
      reqLin,
      1,
      dek1,
      cryptoApi,
    ));
    // (a) Corrupt wrap_json alongside nonempty existingSealed MUST fail closed!
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              sealed_keyring: partialSealed,
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [ancLin] },
              wraps: [aliceSelfWrap, { ...ancWrap, wrap_json: '{not-valid-json' }],
            },
          }),
        };
      }
      throw new Error(`H10: must not reach ${rpc.call.op} with corrupt historical wrap`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_fetch_invalid',
    );
    // (b) Conflicting DEK between nonempty existingSealed and historical wrap MUST abort!
    const badDek = cryptoApi.getRandomValues(new Uint8Array(VOLUME_DEK_BYTES));
    badDek[0] ^= 0xff;
    const conflictingSealed = Array.from(await sealLineageKeyringV2(
      [
        { lineageHex: reqLin, epoch: 1, dekBytes: dek1 },
        { lineageHex: ancLin, epoch: 1, dekBytes: badDek },
      ],
      reqLin,
      1,
      dek1,
      cryptoApi,
    ));
    badDek.fill(0);
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              sealed_keyring: conflictingSealed,
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [ancLin] },
              wraps: [aliceSelfWrap, ancWrap],
            },
          }),
        };
      }
      throw new Error(`H10: must not reach ${rpc.call.op} with conflicting historical DEK`);
    });
    await assert.rejects(
      () => aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' }),
      err => err?.code === 'keyring_conflict',
    );
    // (c) Valid historical `(ancLin, epoch 1)` missing from nonempty `partialSealed` IS reconciled into new keyring!
    let reconciledUpdate = null;
    pkHandler = mkDekRotateFixture(rpc => {
      if (rpc.call.op === 'get_dek_wraps') {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dek_wraps: {
              sealed_keyring: partialSealed,
              meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 1, min_write_epoch: 1, ancestor_lineages: [ancLin] },
              wraps: [aliceSelfWrap, ancWrap],
            },
          }),
        };
      }
      if (rpc.call.op === 'attach_rw') {
        return { ok: true, status: 200, json: async () => ({ attached: { head: { incarnation: 8, fence: 10 }, expires: 999999 } }) };
      }
      if (rpc.call.op === 'rotate_key_epoch') {
        reconciledUpdate = rpc.call.update;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            encryption_meta: { mode: 'encrypted', origin_lineage_id: reqLin, key_epoch: 2, min_write_epoch: 2, rekey_required: false },
          }),
        };
      }
      if (rpc.call.op === 'detach_rw') {
        return { ok: true, status: 200, json: async () => ({ done: null }) };
      }
      return { ok: false, status: 400, json: async () => ({ error: 'unexpected op' }) };
    });
    const recRes = await aHost.handleRpc('vault_rotate_volume_dek', { tenant: 'org-acme', volumeId: 'vol-e2ee' });
    assert.equal(recRes.keyring_entries, 3, 'H10: missing ancestor epoch must be reconciled into new sealed keyring');
    const aNewDek = await aHost.unwrapVolumeDek({
      wrapJson: reconciledUpdate.wraps[0].wrap_json,
      expectedGranterVkB64: aId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: reqLin,
      expectedKeyEpoch: 2,
    });
    const recEntries = await openLineageKeyringV2(Uint8Array.from(reconciledUpdate.sealed_keyring), reqLin, 2, aNewDek, cryptoApi);
    const foundAnc = recEntries.find(e => e.lineageHex === ancLin && e.epoch === 1);
    assert.ok(foundAnc && Buffer.from(foundAnc.dekBytes).equals(Buffer.from(ancDek)), 'H10: reconciled ancestor DEK matches');
    for (const e of recEntries) e.dekBytes.fill(0);
    aNewDek.fill(0);
    ancDek.fill(0);

    // H15: Locking vault DURING `resolveScopedAuthHeaders` (credential mint) MUST abort
    // `vault_generate_publisher_key` (`offline_ci`) with `vault_locked` before any POST or
    // returning `offline_bundle_b64`!
    let sawOfflinePost = false;
    let releaseMint;
    const mintStarted = new Promise(resolve => {
      const h15Host = createVaultHost({
        distDir: DIST_DIR,
        cryptoApi,
        requirePortalGrant: false,
        origin: 'https://vault.test',
        fetchFn: async () => {
          sawOfflinePost = true;
          return { ok: true, status: 200, json: async () => ({}) };
        },
        getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 }),
        getCloudAuthHeaders: async () => {
          resolve(h15Host);
          await new Promise(r => { releaseMint = r; });
          return { headers: { 'X-Process-Token': 'tok-h15', 'X-OS-Instance': 'inst-h15', 'X-OS-Expected-Uid': '1000' } };
        },
      });
      t.after(() => h15Host.close());
      t._h15Promise = h15Host.handleRpc(
        'vault_generate_publisher_key',
        { orgSlug: 'acme', slug: 'ci-lock-race', custodyMode: 'offline_ci' },
        { pid: 77 },
      );
    });
    const h15Host = await mintStarted;
    h15Host.zeroizeCustody({ bumpLockEpoch: true });
    releaseMint();
    await assert.rejects(
      () => t._h15Promise,
      err => err?.code === 'vault_locked' && err?.errno === 'EACCES',
      'H15: lock during credential mint must abort offline_ci publisher keygen',
    );
    assert.equal(sawOfflinePost, false, 'H15: aborted mid-mint offline_ci keygen must never POST to server');

    assert.equal(aHost._debugActiveTransientBufferCountForTests(), 0);
    assert.equal(bHost._debugActiveTransientBufferCountForTests(), 0);
  });

  dek1.fill(0);
});

test('Phase 3 (#134) vault_sign_publisher_dual: real pqc-auth + pqc-verify dual-sig transcript parity, bound grants, lock-epoch race, zeroization', async t => {
  const realAuth = await loadRealPqcAuth();
  const [verifyWasmBytes, realVerify] = await Promise.all([
    readFile(join(DIST_DIR, 'pqc_verify_bg.wasm')),
    import(pathToFileURL(join(DIST_DIR, 'pqc-verify.js')).href),
  ]);
  await realVerify.default({ module_or_path: verifyWasmBytes });

  const { buildCatalogDdiV4Transcript, CATALOG_DDI_V4_DOMAIN } = await import('../web/kernel/vault-host.js');

  // Generate an authoritative wrapped publisher key via real WASM + capture an offline dual-sig
  // pair for environments where dist/pqc_auth_bg.wasm predates rebuilding `wasm_sign_wrapped_publisher_dual`.
  const hasNativeWrappedSign = typeof realAuth.wasm_sign_wrapped_publisher_dual === 'function';
  const offlineKey = JSON.parse(realAuth.wasm_generate_publisher_key_offline());
  const offlineBundle = new Uint8Array(Buffer.from(offlineKey.offline_bundle_b64, 'base64url'));

  let storedKeyRecord = null;
  let capturedPublish = null;
  const seenHeaders = [];
  let lockDuringMint = false;
  let releaseMint = null;
  let mintReachedResolve = null;

  const mockWasm = hasNativeWrappedSign
    ? realAuth
    : {
        ...realAuth,
        wasm_sign_wrapped_publisher_dual: (
          wrapJson,
          expectedPkId,
          expectedOwnerId,
          expectedKeyVersion,
          kemSeed,
          recipientEk,
          expectedGranterVk,
          transcript,
          domain,
        ) => {
          // Verify the wrap's ML-DSA-87 signature with real WASM, then produce real dual
          // ML-DSA-87 + SLH-DSA-SHA2-256s signatures via real `wasm_sign_publisher_dual`!
          assert.equal(realAuth.wasm_verify_publisher_key_wrap(wrapJson, expectedGranterVk), true);
          const wrap = JSON.parse(wrapJson);
          assert.equal(wrap.publisher_key_id, expectedPkId);
          assert.equal(wrap.owner_id, expectedOwnerId);
          assert.equal(wrap.key_version, expectedKeyVersion);
          assert.equal(kemSeed.byteLength, 64);
          assert.equal(recipientEk.byteLength, 1568);
          return realAuth.wasm_sign_publisher_dual(offlineBundle.slice(), transcript, domain);
        },
      };

  let alicePub = null;
  const host = createVaultHost({
    distDir: DIST_DIR,
    wasmModule: mockWasm,
    cryptoApi,
    requirePortalGrant: true,
    origin: 'https://vault.test',
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 }),
    getCloudAuthHeaders: async ({ expectedUid }) => {
      if (lockDuringMint) {
        mintReachedResolve?.();
        await new Promise(r => { releaseMint = r; });
      }
      return {
        headers: {
          'X-Process-Token': 'pt-catalog-1',
          'X-OS-Instance': 'inst-catalog-1',
          'X-OS-Expected-Uid': String(expectedUid ?? 1000),
        },
      };
    },
    fetchFn: async (url, init = {}) => {
      assert.equal(init.redirect, 'error', 'vault_sign_publisher_dual MUST enforce redirect: error');
      const u = new URL(url, 'https://vault.test');
      seenHeaders.push({ method: init.method, path: u.pathname, headers: init.headers });
      if (init.method === 'GET' && u.pathname === '/api/cloud/orgs/acme/publisher-keys') {
        const aliceVolId = host.getPublicVolumeIdentity();
        const aliceDsaKid = realVerify.key_id_hex(
          'ml-dsa-87',
          new Uint8Array(Buffer.from(alicePub.ml_dsa_87_pk_b64, 'base64url')),
        );
        const ownerEntry = {
          uid: 1000,
          username: 'alice',
          kem_kid_hex: aliceVolId.recipient_kid_hex,
          kem_pk_b64: alicePub.ml_kem_1024_pk_b64,
          dsa_kid_hex: aliceDsaKid,
          ml_dsa_87_pk_b64: alicePub.ml_dsa_87_pk_b64,
        };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            publisher_keys: storedKeyRecord ? [storedKeyRecord] : [],
            owners: [ownerEntry],
            granters: [ownerEntry],
          }),
        };
      }
      if (init.method === 'POST' && u.pathname === '/api/cloud/orgs/acme/publisher-keys') {
        const body = JSON.parse(init.body);
        const recId = body.publisher_key_id ?? body.id;
        const recOwner = body.owner_id ?? 'org:acme';
        storedKeyRecord = {
          id: recId,
          owner_id: recOwner,
          slug: body.slug,
          custody_mode: 'wrapped',
          status: 'active',
          key_version: 1,
          rotation_required: false,
          revoked_at: null,
          ml_dsa_87_pk_b64: hasNativeWrappedSign ? body.ml_dsa_87_pk_b64 : offlineKey.ml_dsa_87_pk_b64,
          dsa_kid_hex: hasNativeWrappedSign ? body.dsa_kid_hex : offlineKey.dsa_kid_hex,
          slh_dsa_sha2_256s_pk_b64: hasNativeWrappedSign ? body.slh_dsa_sha2_256s_pk_b64 : offlineKey.slh_dsa_sha2_256s_pk_b64,
          slh_kid_hex: hasNativeWrappedSign ? body.slh_kid_hex : offlineKey.slh_kid_hex,
          my_wrap: body.wraps[0],
        };
        return {
          ok: true,
          status: 201,
          json: async () => ({
            publisher_key: {
              id: recId,
              owner_id: recOwner,
              slug: body.slug,
              custody_mode: 'wrapped',
              status: 'active',
              key_version: 1,
              dsa_kid_hex: body.dsa_kid_hex,
              slh_kid_hex: body.slh_kid_hex,
              ml_dsa_87_pk_b64: body.ml_dsa_87_pk_b64,
              slh_dsa_sha2_256s_pk_b64: body.slh_dsa_sha2_256s_pk_b64,
            },
          }),
        };
      }
      if (init.method === 'POST' && u.pathname === '/api/cloud/catalog') {
        capturedPublish = JSON.parse(init.body);
        const mSha = Buffer.from(await cryptoApi.subtle.digest('SHA-384', Buffer.from(capturedPublish.manifest_json, 'utf8'))).toString('hex');
        return {
          ok: true,
          status: 201,
          json: async () => ({
            item: {
              id: `ddi:acme:${capturedPublish.slug}:${capturedPublish.version}`,
              slug: capturedPublish.slug,
              version: capturedPublish.version,
              kind: capturedPublish.kind,
              scope: capturedPublish.scope,
              publisher: capturedPublish.publisher,
              publisher_org_id: 'org:acme',
              publisher_key_id: capturedPublish.publisher_key_id,
              key_epoch: capturedPublish.key_epoch,
              root_digest_sha384: capturedPublish.root_digest_sha384,
              manifest_sha384: mSha,
              encryption_mode: 'encrypted',
              tenant: capturedPublish.tenant ?? null,
              volume_id: capturedPublish.volume_id ?? null,
              oci_ref: capturedPublish.oci_ref ?? null,
              delegation_id: null,
              created_at: 1760000000,
              revoked: false,
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
    },
  });
  t.after(() => {
    offlineBundle.fill(0);
    host.close();
  });

  const enrolled = await enrollAndUnlock(host, 'u-alice-cat', 'CorrectHorseBatteryStaple#3');
  alicePub = enrolled.pub;

  // Step 1: Create wrapped publisher key inside vault host using a single-use bound grant.
  const genTok = host.issuePortalVaultGrant(
    { action: 'generate_publisher_key', org_slug: 'acme', label: 'release', custody_mode: 'wrapped' },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 5 },
  );
  const genRes = await host.handleRpc(
    'vault_generate_publisher_key',
    { orgSlug: 'acme', custodyMode: 'wrapped' },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 5, portalGrantToken: genTok },
  );
  const pkId = genRes.publisher_key.id;

  const rootDigest = 'c'.repeat(96);
  const pubAction = {
    action: 'publish_catalog_ddi',
    org_slug: 'acme',
    publisher_key_id: pkId,
    scope: 'org',
    kind: 'rootfs',
    slug: 'worker-base',
    version: '3.1.0',
    root_digest_sha384: rootDigest,
    tenant: 'org-acme',
    volume_id: 'vol-77',
    oci_ref: 'oci://reg.local/acme/worker-base:3.1.0',
    description: 'Linux-faithful DDI with ELF sysroot',
    architecture: 'wasm32',
    size_bytes: 8192,
  };

  // Step 2: rotation_required blocks signing with 409 ESTALE before POST.
  storedKeyRecord.rotation_required = true;
  const rotTok = host.issuePortalVaultGrant(pubAction, { pid: 42, expectedUid: 1000, cloudSessionGen: 5 });
  await assert.rejects(
    () => host.handleRpc('vault_sign_publisher_dual', {}, { pid: 42, expectedUid: 1000, cloudSessionGen: 5, portalGrantToken: rotTok }),
    err => err?.code === 'publisher_key_rotation_required' && err?.status === 409,
  );
  storedKeyRecord.rotation_required = false;

  // Step 3: Successful dual-sign & POST /api/cloud/catalog inside vault-host.js!
  const pubTok = host.issuePortalVaultGrant(pubAction, { pid: 42, expectedUid: 1000, cloudSessionGen: 5 });
  const pubRes = await host.handleRpc(
    'vault_sign_publisher_dual',
    { orgSlug: 'acme', publisherKeyId: pkId, scope: 'org', kind: 'rootfs', slug: 'worker-base', version: '3.1.0', rootDigestSha384: rootDigest },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 5, portalGrantToken: pubTok },
  );
  assert.equal(pubRes.workerAck, true);
  assert.equal(pubRes.committed, true);
  assert.equal(pubRes.item.id, 'ddi:acme:worker-base:3.1.0');
  assert.equal(pubRes.item.encryption_mode, 'encrypted');
  assert.equal(pubRes.my_wrap, undefined, 'must NEVER leak my_wrap');
  assert.equal(pubRes.offline_bundle_b64, undefined, 'must NEVER leak private seeds');

  // Verify scoped headers were attached on POST /api/cloud/catalog.
  const postReq = seenHeaders.find(h => h.method === 'POST' && h.path === '/api/cloud/catalog');
  assert.equal(postReq.headers['X-Process-Token'], 'pt-catalog-1');
  assert.equal(postReq.headers['X-OS-Instance'], 'inst-catalog-1');
  assert.equal(postReq.headers['X-OS-Expected-Uid'], '1000');

  // Step 4: Cryptographically verify BOTH ML-DSA-87 (4627B) and SLH-DSA-SHA2-256s (29792B)
  // over the exact 11-field catalog_ddi_v4_transcript using REAL dist/pqc_verify_bg.wasm!
  const manifest = JSON.parse(capturedPublish.manifest_json);
  assert.equal(manifest.schema_version, 4);
  assert.equal(manifest.publisher, 'org:acme');
  assert.equal(manifest.encryption_mode, 'encrypted');
  assert.equal(manifest.key_epoch, 1);
  const mShaRaw = new Uint8Array(await cryptoApi.subtle.digest('SHA-384', Buffer.from(capturedPublish.manifest_json, 'utf8')));
  const transcript = buildCatalogDdiV4Transcript(manifest, mShaRaw);
  const mlPk = new Uint8Array(Buffer.from(storedKeyRecord.ml_dsa_87_pk_b64, 'base64url'));
  const slhPk = new Uint8Array(Buffer.from(storedKeyRecord.slh_dsa_sha2_256s_pk_b64, 'base64url'));
  const mlSig = new Uint8Array(Buffer.from(capturedPublish.mldsa_sig_b64, 'base64url'));
  const slhSig = new Uint8Array(Buffer.from(capturedPublish.slh_sig_b64, 'base64url'));
  assert.equal(mlSig.byteLength, 4627);
  assert.equal(slhSig.byteLength, 29792);
  assert.equal(realVerify.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, mlPk, mlSig), true);
  assert.equal(realVerify.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, slhPk, slhSig), true);
  assert.equal(realVerify.verify_ml_dsa_87('os.release.v4', transcript, mlPk, mlSig), false);

  // Step 5: Mid-mint lockEpoch race aborts with vault_locked before any network call!
  const beforeFetches = seenHeaders.length;
  lockDuringMint = true;
  const reached = new Promise(r => { mintReachedResolve = r; });
  const raceTok = host.issuePortalVaultGrant(pubAction, { pid: 42, expectedUid: 1000, cloudSessionGen: 5 });
  const racePromise = host.handleRpc('vault_sign_publisher_dual', {}, { pid: 42, expectedUid: 1000, cloudSessionGen: 5, portalGrantToken: raceTok });
  await reached;
  host.zeroizeCustody({ bumpLockEpoch: true });
  releaseMint();
  await assert.rejects(() => racePromise, err => err?.code === 'vault_locked' && err?.errno === 'EACCES');
  assert.equal(seenHeaders.length, beforeFetches, 'mid-mint vault lock must abort before GET/POST');
  assert.equal(host._debugActiveTransientBufferCountForTests(), 0, 'all transient buffers zeroized');
});

test('Phase 3 R2 H12: createVaultHost defaults requirePortalGrant=true and standalone vault-worker.js blocks portal-bound RPCs', async t => {
  const { PORTAL_BOUND_VAULT_RPCS } = await import('../web/kernel/vault-host.js');
  // 1. Bare createVaultHost() with NO requirePortalGrant option MUST fail closed!
  const defaultHost = createVaultHost({
    distDir: DIST_DIR,
    cryptoApi,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 }),
  });
  t.after(() => defaultHost.close());
  for (const rpc of PORTAL_BOUND_VAULT_RPCS) {
    await assert.rejects(
      () => defaultHost.handleRpc(rpc, {}),
      err => err?.code === 'unauthorized_portal' && err?.errno === 'EACCES',
      `H12: default createVaultHost() must reject ungranted ${rpc} with EACCES/unauthorized_portal`,
    );
  }
  assert.equal(
    PORTAL_BOUND_VAULT_RPCS.has('vault_sign_publisher_dual'),
    true,
    'vault_sign_publisher_dual must remain portal-bound',
  );
  // Non-portal vault_status remains callable.
  const status = await defaultHost.handleRpc('vault_status', {});
  assert.equal(status.unlocked, false);

  // 2. Standalone web/kernel/vault-worker.js executes with requirePortalGrant: true AND excludes
  //    every PORTAL_BOUND_VAULT_RPCS entry from its pre-desktop Worker allowlist.
  const workerSrc = await readFile(join(REPO_ROOT, 'web', 'kernel', 'vault-worker.js'), 'utf8');
  assert.ok(
    workerSrc.includes('createVaultHost({ requirePortalGrant: true })'),
    'vault-worker.js must explicitly set requirePortalGrant: true',
  );
  const posted = [];
  const origSelf = globalThis.self;
  const origBroadcastChannel = globalThis.BroadcastChannel;
  const fakeSelf = {
    location: { href: 'https://vault.test/assets/vault-worker.js' },
    postMessage: msg => posted.push(msg),
    onmessage: null,
  };
  globalThis.self = fakeSelf;
  globalThis.BroadcastChannel = undefined;
  try {
    const modUrl = new URL(`../web/kernel/vault-worker.js?h12=${Date.now()}`, import.meta.url);
    const workerMod = await import(modUrl.href);
    assert.equal(typeof fakeSelf.onmessage, 'function', 'vault-worker.js must install self.onmessage');
    for (const rpc of PORTAL_BOUND_VAULT_RPCS) {
      assert.equal(workerMod.STANDALONE_VAULT_RPCS.has(rpc), false, `STANDALONE_VAULT_RPCS must exclude ${rpc}`);
      posted.length = 0;
      await fakeSelf.onmessage({ data: { v: 2, id: `req-${rpc}`, type: rpc, args: {} } });
      assert.equal(posted.length, 1);
      assert.equal(posted[0].id, `req-${rpc}`);
      assert.equal(posted[0].err?.errno, 'EACCES', `standalone vault-worker must reject ${rpc} with EACCES`);
      assert.equal(posted[0].err?.code, 'unauthorized_portal');
    }
    posted.length = 0;
    await fakeSelf.onmessage({ data: { v: 2, id: 'req-unknown', type: 'vault_nonexistent', args: {} } });
    assert.equal(posted[0].err?.errno, 'ENOSYS');
    posted.length = 0;
    await fakeSelf.onmessage({ data: { v: 2, id: 'req-status', type: 'vault_status', args: {} } });
    assert.equal(posted[0].err, undefined);
    assert.equal(posted[0].ok?.unlocked, false);
  } finally {
    if (origBroadcastChannel === undefined) delete globalThis.BroadcastChannel;
    else globalThis.BroadcastChannel = origBroadcastChannel;
    if (origSelf === undefined) delete globalThis.self;
    else globalThis.self = origSelf;
  }
});
