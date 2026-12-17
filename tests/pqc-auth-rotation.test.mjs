// PQC password change, sudo reauth, identity rotation, volume handoffs, publisher keys, and catalog DDI signing tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  loadPqcAuth,
  encodeBase64Url,
  decodeBase64Url,
  pqcCloudRegister,
  pqcCloudLogin,
  pqcSudo,
  pqcUnlockVault,
  pqcLockVault,
  pqcRecoverPassword,
  pqcChangePassword,
  pqcRotateIdentity,
  pqcSubmitRotationHandoffs,
  chunkRotationHandoffs,
  computeRotateVolumeHandoffsSha384,
  computeRotateVolumeHandoffsSha384Hex,
  computeSingleRotateHandoffSha384Hex,
  computeRotateStagedDigestsSha384,
  computeRotateStagedDigestsSha384Hex,
  computeBoundRotateIdentityPayloadSha384B64,
  encodeRotateVolumeHandoffsPreimage,
  encodeSingleRotateHandoffPreimage,
  encodeRotateStagedDigestsPreimage,
  MAX_ROTATION_HANDOFF_BATCH,
  MAX_ROTATION_HANDOFF_BATCH_BYTES,
  ROTATE_HANDOFF_ITEM_DIGEST_PREFIX,
  ROTATE_STAGED_DIGESTS_PREFIX,
  ROTATE_PAYLOAD_BOUND_PREFIX,
  pqcGeneratePublisherKey,
  pqcRewrapPublisherKey,
  pqcVerifyPublisherKeyWrap,
  pqcApproveDekRequest,
  pqcRotateVolumeDek,
  pqcSignCatalogDdi,
  pqcCatalogDdiV4Transcript,
  pqcDelegationV4Transcript,
  pqcVerifyCatalogDdiItem,
  pqcVerifyCatalogDdiList,
  CATALOG_DDI_V4_DOMAIN,
  DELEGATION_V4_DOMAIN,
  restoreVaultOnReload,
} from '../web/pqc-auth-client.js';
import { openLineageKeyringV2, sealLineageKeyringV2 } from '../web/kernel/vault-host.js';
import {
  createMockIdbFactory,
  createMockStorage,
  assertNoSeedMaterial,
  createRealVaultKernelPort,
  createMockCloudAuthServer,
} from './support/pqc-auth-fixtures.mjs';
import { loadDistPqcAuth, loadDistPqcVerify } from './support/browser-mocks.mjs';

test('M1 sudo reauth, M2 new_kdf binding, H2 rotate-identity recovery proof & persisted salt, and M4 session rotation refresh', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);
  const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
  const rotationEvents = [];
  const onSessionRotated = ev => rotationEvents.push(ev);

  try {
    // 1. Register user + seed a second user for sudo switch testing.
    const reg = await pqcCloudRegister('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const originalSeeds = kernel.getBundleSnapshot();
    const recoveryKey = reg.recovery_key_display;
    const origRecoverySalt = server.users.get('dana').recovery_salt_b64;

    // 2. M1: pqcSudo signs caller's `reauth` challenge with `action: "sudo"` (`CTX_REAUTH`).
    const sudoRes = await pqcSudo('Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      username: 'dana',
    });
    assert.equal(sudoRes.sudo_verified, true);
    const sudoChallenge = [...server.requests].reverse().find(r => r.path === '/api/cloud-auth/challenge');
    assert.deepEqual(sudoChallenge?.body, { username: 'dana', purpose: 'reauth', action: 'sudo' });

    // M1: pqcCloudLogin(target, callerPw, { sudo: true }) also uses caller's `reauth` `sudo` challenge!
    server.seedKeylessUser('target_user', 'u-22222222222222222222222222222222');
    // Re-login as dana first so dana is current caller.
    await pqcCloudLogin('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const sudoSwitch = await pqcCloudLogin('target_user', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      storage,
      sudo: true,
      switch: true,
    });
    assert.equal(sudoSwitch.sudo_switched, true);
    assert.equal(sudoSwitch.username, 'target_user');
    assert.equal(kernel.getBundleSnapshot(), null, 'Switching account via sudo locks previous user vault');

    // Log back in as dana for password change + rotation + recovery.
    await pqcCloudLogin('dana', 'Dana-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const sessBeforePwChange = server.getSessionId();

    // 3. M2 + M4: Password change binds new_kdf, preserves exact 96B bundle, rebinds reload wrap
    //    to the NEW session ID, and invokes onSessionRotated({ reason: 'password_change', detachOnly: false })!
    const pwRes = await pqcChangePassword('dana', 'Dana-Pass-1!', 'Dana-Pass-2!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      onSessionRotated,
    });
    assert.equal(pwRes.vault.unlocked, true);
    assert.equal(pwRes.vault.reload_persisted, true);
    assert.deepEqual(kernel.getBundleSnapshot(), originalSeeds, 'Password change preserves exact UserSecretBundle');
    assertNoSeedMaterial(pwRes, [originalSeeds], 'pqcChangePassword return');
    const sessAfterPwChange = server.getSessionId();
    assert.notEqual(sessAfterPwChange, sessBeforePwChange, 'M4: password change rotated session');
    assert.equal(idb.dump().get('wrapped_bundle')?.session_id, sessAfterPwChange, 'M4: reload wrap rebound to new session');
    assert.equal(rotationEvents.at(-1)?.op, 'change_password');
    assert.equal(rotationEvents.at(-1)?.detachOnly, false);

    // Verify new password KDF salt differs from original recovery_salt_b64 (critical precondition for H2!).
    assert.notEqual(server.users.get('dana').kdf.salt_b64, origRecoverySalt);

    // Verify reload restore works IMMEDIATELY with the rebound reload record!
    const kernelReload1 = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory: idb,
      getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'dana', cloud_uid: reg.uid }),
    });
    try {
      const restoredAfterPw = await restoreVaultOnReload({
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernelReload1,
        expectedUserId: reg.user_id,
        expectedCloudUser: 'dana',
        expectedUid: reg.uid,
        storage,
        idleLockMs: 0,
      });
      assert.equal(restoredAfterPw.unlocked, true);
      assert.deepEqual(kernelReload1.getBundleSnapshot(), originalSeeds);
    } finally {
      kernelReload1.close();
    }

    // 4. H2 fail-closed: if server status omits `recovery_salt_b64`, pqcRotateIdentity MUST FAIL CLOSED
    //    (NEVER fall back to kdf.salt_b64!).
    const missingSaltServer = createMockCloudAuthServer(mod, { omitStatusRecoverySalt: true });
    const kMissing = createRealVaultKernelPort({ wasmModule: mod, fetchFn: missingSaltServer.fetchFn, idbFactory: createMockIdbFactory() });
    try {
      const mReg = await pqcCloudRegister('no_salt_user', 'Pass-NoSalt-1!', {
        origin: missingSaltServer.origin,
        fetchFn: missingSaltServer.fetchFn,
        kernelPort: kMissing,
        storage,
        idleLockMs: 0,
      });
      await assert.rejects(
        () => pqcRotateIdentity('no_salt_user', 'Pass-NoSalt-1!', mReg.recovery_key_display, {
          origin: missingSaltServer.origin,
          fetchFn: missingSaltServer.fetchFn,
          kernelPort: kMissing,
          storage,
          idleLockMs: 0,
        }),
        /recovery_salt_b64/i,
      );
    } finally {
      kMissing.close();
    }

    // 5. H2 + M4: Identity rotation uses persisted `recovery_salt_b64` (even AFTER password change!),
    //    submits `recovery_sig_b64`, bumps key_version to 2, replaces 96B bundle, rebinds reload wrap
    //    to the NEW rotated session, and fires onSessionRotated({ reason: 'rotate_identity', detachOnly: false })!
    const sessBeforeRotate = server.getSessionId();
    const rotRes = await pqcRotateIdentity('dana', 'Dana-Pass-2!', recoveryKey, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      onSessionRotated,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.vault.unlocked, true);
    assert.equal(rotRes.vault.reload_persisted, true);
    const rotatedSeeds = kernel.getBundleSnapshot();
    assert.equal(rotatedSeeds?.byteLength, 96);
    assert.notDeepEqual(rotatedSeeds, originalSeeds, 'Identity rotation generates fresh ML-KEM + ML-DSA seeds');
    assertNoSeedMaterial(rotRes, [originalSeeds, rotatedSeeds], 'pqcRotateIdentity return');
    assertNoSeedMaterial(kernel.calls, [originalSeeds, rotatedSeeds], 'pqcRotateIdentity RPC trace');
    const sessAfterRotate = server.getSessionId();
    assert.notEqual(sessAfterRotate, sessBeforeRotate);
    assert.equal(idb.dump().get('wrapped_bundle')?.session_id, sessAfterRotate);
    assert.equal(idb.dump().get('wrapped_bundle')?.key_version, 2);
    assert.equal(rotationEvents.at(-1)?.op, 'rotate_identity');
    assert.equal(rotationEvents.at(-1)?.detachOnly, false);

    // 6. M2 + M4: 2-step signed recovery works AFTER BOTH password change AND identity rotation,
    //    preserves the rotated 96B bundle, locks custody, and fires onSessionRotated({ detachOnly: true })!
    await pqcRecoverPassword('dana', recoveryKey, 'Dana-Pass-3-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      idbFactory: idb,
      onSessionRotated,
    });
    assert.equal(kernel.getBundleSnapshot(), null, 'Recovery wipes current volatile custody');
    assert.equal(rotationEvents.at(-1)?.op, 'recover');
    assert.equal(rotationEvents.at(-1)?.detachOnly, true);

    await pqcCloudLogin('dana', 'Dana-Pass-3-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.deepEqual(kernel.getBundleSnapshot(), rotatedSeeds, '2-step recovery preserves exact post-rotation bundle');
  } finally {
    kernel.close();
  }
});

test('Wave E B2: pqcRotateIdentity builds & submits signed volume_handoffs and fails closed when locked', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('rot_owner', 'RotOwner-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const oldId = kernel.host.getPublicVolumeIdentity();
    const oldSeeds = kernel.getBundleSnapshot();
    const userRec = server.users.get('rot_owner');
    const personalTenant = `u${userRec.uid}`;

    const lineageHex = 'f1'.repeat(16);
    const epoch1Dek = new Uint8Array(randomBytes(32));
    const oldWrap = await kernel.host.wrapVolumeDek({
      dekBytes: epoch1Dek,
      originLineageIdHex: lineageHex,
      keyEpoch: 1,
      recipientEkB64: oldId.ml_kem_1024_pk_b64,
    });
    const epoch1Keyring = await sealLineageKeyringV2(
      [{ lineageHex, epoch: 1, dekBytes: epoch1Dek }],
      lineageHex,
      1,
      epoch1Dek,
      globalThis.crypto,
    );

    server.setRotationVolumes('rot_owner', [
      {
        tenant: personalTenant,
        volume_id: 'home',
        head_epoch: 3,
        populated: true,
        sole_owner: true,
        meta: {
          mode: 'encrypted',
          origin_lineage_id: lineageHex,
          key_epoch: 1,
          min_write_epoch: 1,
          rekey_required: false,
          ancestor_lineages: [],
        },
        wraps: [oldWrap],
        sealed_keyring_b64: encodeBase64Url(epoch1Keyring),
        members: [
          {
            uid: userRec.uid,
            user_id: reg.user_id,
            principal_kind: 'user',
            key_version: 1,
            ml_kem_1024_pk_b64: oldId.ml_kem_1024_pk_b64,
            kem_kid_hex: oldId.recipient_kid_hex,
            ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
            dsa_kid_hex: oldId.granter_kid_hex,
          },
        ],
        granters: [
          {
            uid: userRec.uid,
            user_id: reg.user_id,
            principal_kind: 'user',
            ml_dsa_87_pk_b64: oldId.ml_dsa_87_pk_b64,
            dsa_kid_hex: oldId.granter_kid_hex,
            active: true,
          },
        ],
      },
      {
        tenant: personalTenant,
        volume_id: 'scratch-empty',
        head_epoch: 0,
        populated: false,
        sole_owner: true,
        meta: {
          mode: 'encrypted',
          origin_lineage_id: 'e2'.repeat(16),
          key_epoch: 1,
          min_write_epoch: 1,
          rekey_required: false,
          ancestor_lineages: [],
        },
        wraps: [],
        sealed_keyring_b64: null,
        members: [],
        granters: [],
      },
    ]);

    // 1. Server 500 on GET /api/cloud-auth/rotation-volumes MUST fail closed without rotating!
    server.setRotationVolumesStatus(500);
    const reqsBefore500 = server.requests.length;
    await assert.rejects(() => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    }));
    assert.equal(
      server.requests.slice(reqsBefore500).some(r => r.path === '/api/cloud-auth/rotate-identity' || r.path === '/api/cloud-auth/challenge'),
      false,
      'Must fail closed before issuing challenge or posting rotate-identity when /rotation-volumes fails',
    );
    server.setRotationVolumesStatus(null);

    // 2. Locked vault with populated personal encrypted volume MUST fail closed unless opted out!
    await pqcLockVault({ kernelPort: kernel, wipeIdb: false, broadcast: false });
    const reqsBeforeLocked = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      err => err?.code === 'vault_locked' && /vault is locked/i.test(err.message),
    );
    assert.equal(
      server.requests.slice(reqsBeforeLocked).some(r => r.path === '/api/cloud-auth/rotate-identity' || r.path === '/api/cloud-auth/challenge'),
      false,
      'Locked vault must fail closed before wasting challenge or posting rotate-identity',
    );

    // 3. Re-unlock vault -> pqcRotateIdentity automatically fetches rotation volumes, prepares
    //    signed volume_handoffs inside Worker, submits them, and commits new rotated identity!
    await pqcUnlockVault('rot_owner', 'RotOwner-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const rotRes = await pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.vault.unlocked, true);
    assert.equal(rotRes.prior_key_retained, false);
    assert.deepEqual(rotRes.skipped_handoffs, []);

    // Wave E Round-3 Blocker: page MUST NEVER send inline `volumes` or `members` over RPC!
    const handoffRpcCalls = kernel.calls.filter(c => c.type === 'vault_prepare_volume_handoffs');
    assert.equal(handoffRpcCalls.length, 1);
    assert.equal('volumes' in handoffRpcCalls[0].args, false);
    assert.equal('members' in handoffRpcCalls[0].args, false);
    assert.equal('wraps' in handoffRpcCalls[0].args, false);
    assert.equal('sealed_keyring_b64' in handoffRpcCalls[0].args, false);
    assert.equal('replacement_kem_ek_b64' in handoffRpcCalls[0].args, false);

    // Reject options.rotationVolumes (page may never inject untrusted volume list).
    await assert.rejects(
      () => pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        rotationVolumes: [],
      }),
      err => err?.errno === 'EINVAL',
    );

    const newId = kernel.host.getPublicVolumeIdentity();
    const newSeeds = kernel.getBundleSnapshot();
    assert.notEqual(newId.recipient_kid_hex, oldId.recipient_kid_hex);

    const submitted = server.getLastVolumeHandoffs();
    assert.equal(submitted.length, 1, 'populated volume gets handoff while empty volume is skipped');
    const h = submitted[0];
    assert.deepEqual(Object.keys(h).sort(), ['tenant', 'update', 'volume_id']);
    assert.equal(h.tenant, personalTenant);
    assert.equal(h.volume_id, 'home');
    assert.equal(h.update.origin_lineage_id, lineageHex);
    assert.equal(h.update.new_key_epoch, 2);
    assert.deepEqual(h.update.wraps.map(w => w.recipient_kid_hex), [newId.recipient_kid_hex]);
    assert.equal(h.update.wraps[0].granter_kid_hex, oldId.granter_kid_hex);
    assert.ok(Array.isArray(h.update.sealed_keyring) && h.update.sealed_keyring.length > 41);

    // Next-mount simulation: unwrap epoch-2 wrap using the NEW rotated ML-KEM-1024 identity
    // (verified against the OLD historical ML-DSA-87 public key) and recover BOTH epochs!
    const epoch2Dek = await kernel.host.unwrapVolumeDek({
      wrapJson: h.update.wraps[0].wrap_json,
      expectedGranterVkB64: oldId.ml_dsa_87_pk_b64,
      expectedLineageIdHex: lineageHex,
      expectedKeyEpoch: 2,
    });
    assert.notDeepEqual(epoch2Dek, epoch1Dek);
    const recoveredKr = await openLineageKeyringV2(
      Uint8Array.from(h.update.sealed_keyring),
      lineageHex,
      2,
      epoch2Dek,
      globalThis.crypto,
    );
    assert.equal(recoveredKr.length, 2);
    assert.deepEqual(recoveredKr[0].dekBytes, epoch1Dek);
    assert.deepEqual(recoveredKr[1].dekBytes, epoch2Dek);

    // Zero raw DEKs or old/new identity seeds crossed RPC boundary or return value!
    assertNoSeedMaterial(rotRes, [oldSeeds, newSeeds, epoch1Dek, epoch2Dek], 'pqcRotateIdentity B2 return');
    assertNoSeedMaterial(kernel.calls, [oldSeeds, newSeeds, epoch1Dek, epoch2Dek], 'pqcRotateIdentity B2 RPC trace');
    assert.equal(kernel.host._debugActiveTransientBufferCountForTests(), 0);

    // 4. Explicit `allowUnmigratedPersonalVolumes: true` succeeds even when vault is locked.
    await pqcLockVault({ kernelPort: kernel, wipeIdb: false, broadcast: false });
    const optOutRes = await pqcRotateIdentity('rot_owner', 'RotOwner-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      allowUnmigratedPersonalVolumes: true,
    });
    assert.equal(optOutRes.new_key_version, 3);
    assert.deepEqual(server.getLastVolumeHandoffs(), []);

    epoch1Dek.fill(0);
    epoch2Dek.fill(0);
    for (const item of recoveredKr) item.dekBytes.fill(0);
  } finally {
    kernel.close();
  }
});

test('Wave E Round-3: canonical handoffs SHA-384 golden vector, PoP binding, and >256 batch pre-staging', async () => {
  const EMPTY_HANDOFFS_SHA384_HEX = '51a333404158bec0d9a9dd03b78443bdf43e9602db8225378203c46b09614195a2ecf18c35aa28b628448eb61610c050';
  assert.equal(EMPTY_HANDOFFS_SHA384_HEX.length, 96);
  const emptyPreimage = encodeRotateVolumeHandoffsPreimage([]);
  assert.equal(emptyPreimage.byteLength, 30, '26-byte prefix + 4-byte u32 BE count 0');
  assert.equal(await computeRotateVolumeHandoffsSha384Hex([]), EMPTY_HANDOFFS_SHA384_HEX);
  assert.equal((await computeRotateVolumeHandoffsSha384([])).byteLength, 48);

  const sampleHandoff = (idx = 0) => ({
    tenant: 'u1001',
    volume_id: `vol-${idx}`,
    update: {
      origin_lineage_id: '0123456789abcdef0123456789abcdef',
      new_key_epoch: 2 + (idx % 5),
      sealed_keyring: [0x43, 0x4f, 0x57, 0x4b, 2, idx & 0xff],
      wraps: [
        {
          recipient_kid_hex: 'a'.repeat(96),
          granter_kid_hex: 'b'.repeat(96),
          origin_lineage_id: '0123456789abcdef0123456789abcdef',
          key_epoch: 2 + (idx % 5),
          wrap_json: JSON.stringify({ version: 2, idx }),
        },
      ],
    },
  });

  const baseDigestB64 = encodeBase64Url(new Uint8Array(48).fill(0x42));
  const h0 = sampleHandoff(0);
  const h1 = sampleHandoff(1);
  const boundEmpty = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, []);
  const boundOne = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h0]);
  const boundTwo = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h0, h1]);
  const boundSwapped = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [h1, h0]);
  assert.equal(decodeBase64Url(boundEmpty).byteLength, 48);
  assert.notEqual(boundEmpty, baseDigestB64, 'even empty handoffs uses rotate-payload-bound.v3');
  assert.notEqual(boundOne, boundEmpty, 'dropping handoff must alter bound digest');
  assert.notEqual(boundTwo, boundOne, 'dropping second handoff must alter bound digest');
  assert.notEqual(boundTwo, boundSwapped, 'reordering handoffs must alter bound digest');

  // Mutating every single covered field alters the bound payload digest!
  const mutations = [
    h => { h.tenant = 'u9999'; },
    h => { h.volume_id = 'vol-tampered'; },
    h => { h.update.origin_lineage_id = 'fedcba9876543210fedcba9876543210'; },
    h => { h.update.new_key_epoch += 1; },
    h => { h.update.sealed_keyring[5] ^= 0xff; },
    h => { h.update.wraps[0].recipient_kid_hex = 'c'.repeat(96); },
    h => { h.update.wraps[0].granter_kid_hex = 'd'.repeat(96); },
    h => { h.update.wraps[0].origin_lineage_id = 'fedcba9876543210fedcba9876543210'; },
    h => { h.update.wraps[0].key_epoch += 1; },
    h => { h.update.wraps[0].wrap_json = '{"version":2,"idx":999}'; },
  ];
  for (let i = 0; i < mutations.length; i++) {
    const mutated = structuredClone(h0);
    mutations[i](mutated);
    const d = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [mutated]);
    assert.notEqual(d, boundOne, `mutation #${i} must change bound payload_sha384`);
  }

  // Verify `pqcRotateIdentity` binds BOTH PoP signatures to the exact inline `volume_handoffs`,
  // pre-stages leading chunks of 256 via `POST /api/cloud-auth/rotation-handoffs`, aborts &
  // discards staged identity on failed batch, and surfaces `prior_key_retained` / `skipped_handoffs`.
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('batch_rot_user', 'BatchRot-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const userRec = server.users.get('batch_rot_user');
    assert.equal(MAX_ROTATION_HANDOFF_BATCH, 256);

    // Build 260 synthetic handoffs -> 1 pre-stage batch of 256 + 4 inline in rotate-identity.
    const total260 = Array.from({ length: 260 }, (_, i) => sampleHandoff(i));

    // (a) Failed pre-stage batch MUST abort BEFORE POST /rotate-identity AND discard staged identity!
    server.setRotationHandoffsHandler(() => ({
      ok: false,
      status: 503,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({ error: 'storage busy' }),
      json: async () => ({ error: 'storage busy' }),
    }));
    const reqsBeforeFail = server.requests.length;
    const callsBeforeFail = kernel.calls.length;
    await assert.rejects(() => pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: total260,
    }));
    assert.equal(
      server.requests.slice(reqsBeforeFail).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
      'must not POST rotate-identity when a pre-staging batch fails',
    );
    assert.equal(
      kernel.calls.slice(callsBeforeFail).some(c => c.type === 'vault_discard_staged'),
      true,
      'must discard staged replacement identity when a pre-staging batch fails',
    );
    assert.equal(userRec.key_version, 1);

    // (b) Batch with non-empty `skipped_handoffs` also aborts and discards staged identity.
    server.setRotationHandoffsHandler(() => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({ ok: true, skipped_handoffs: [{ tenant: 'u1001', volume_id: 'vol-3' }] }),
      json: async () => ({ ok: true, skipped_handoffs: [{ tenant: 'u1001', volume_id: 'vol-3' }] }),
    }));
    await assert.rejects(
      () => pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: total260,
      }),
      err => err?.code === 'handoff_batch_skipped' && err.skipped_handoffs.length === 1,
    );
    assert.equal(userRec.key_version, 1);

    // (c) Successful >256 batched rotation: 256 pre-staged + 4 inline + bound PoP signatures!
    server.setRotationHandoffsHandler(null);
    server.clearPreStagedHandoffBatches();
    const simulatedSkipped = [{ tenant: 'u1001', volume_id: 'vol-259', reason: 'stale_epoch' }];
    server.setRotateIdentityExtraResponse({
      prior_key_retained: true,
      skipped_handoffs: simulatedSkipped,
    });
    const rotRes = await pqcRotateIdentity('batch_rot_user', 'BatchRot-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: total260,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.equal(rotRes.pre_staged_handoff_batches, 1);
    assert.equal(rotRes.prior_key_retained, true);
    assert.deepEqual(rotRes.skipped_handoffs, simulatedSkipped);

    const stagedBatches = server.getPreStagedHandoffBatches();
    assert.equal(stagedBatches.length, 1);
    assert.equal(stagedBatches[0].length, 256);
    assert.equal(stagedBatches[0][0].volume_id, 'vol-0');
    assert.equal(stagedBatches[0][255].volume_id, 'vol-255');

    const inlineSubmitted = server.getLastVolumeHandoffs();
    assert.equal(inlineSubmitted.length, 4);
    assert.deepEqual(inlineSubmitted.map(h => h.volume_id), ['vol-256', 'vol-257', 'vol-258', 'vol-259']);

    // Deterministic FIPS 204 ML-DSA-87 re-signing proves BOTH `signature_b64` AND
    // `recovery_sig_b64` signed the v3 bound digest over BOTH the inline 4 handoffs AND
    // the 256 pre-staged `staged_handoff_digests` (NOT the unbound base or inline-only!).
    const sub = server.getLastRotateIdentitySubmission();
    const expectedStagedDigests = await Promise.all(
      total260.slice(0, 256).map(async h => ({
        ...(h.tenant ? { tenant: h.tenant } : {}),
        volume_id: h.volume_id,
        handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h),
      })),
    );
    assert.deepEqual(sub.body.staged_handoff_digests, expectedStagedDigests);
    const baseSha = mod.wasm_rotate_identity_payload_sha384_b64(
      sub.body.new_key_version,
      sub.body.ml_kem_1024_pk_b64,
      sub.body.ml_dsa_87_pk_b64,
      JSON.stringify(sub.body.pw_wrapped_keys),
      JSON.stringify(sub.body.recovery_wrapped_keys),
    );
    const expectedBoundSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted,
      expectedStagedDigests,
    );
    const inlineOnlyBoundSha = await computeBoundRotateIdentityPayloadSha384B64(baseSha, inlineSubmitted, []);
    assert.notEqual(expectedBoundSha, inlineOnlyBoundSha, 'omitting staged_handoff_digests must alter v3 bound digest');
    const expectedReauth = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'BatchRot-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBoundSha,
    ));
    const expectedRecovery = JSON.parse(mod.wasm_sign_rotate_identity_recovery_proof(
      reg.recovery_key_display,
      reg.user_id,
      userRec.recovery_salt_b64,
      server.origin,
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBoundSha,
    ));
    assert.equal(sub.body.signature_b64, expectedReauth.signature_b64, 'reauth signature must sign bound digest');
    assert.equal(sub.body.recovery_sig_b64, expectedRecovery.signature_b64, 'recovery proof must sign bound digest');

    const unboundReauth = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'BatchRot-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      baseSha,
    ));
    assert.notEqual(sub.body.signature_b64, unboundReauth.signature_b64, 'must NOT sign unbound base digest');

    const droppedOneSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted.slice(0, 3),
      expectedStagedDigests,
    );
    assert.notEqual(expectedBoundSha, droppedOneSha, 'dropping an inline handoff invalidates PoP digest');

    const droppedStagedSha = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineSubmitted,
      expectedStagedDigests.slice(0, 255),
    );
    assert.notEqual(expectedBoundSha, droppedStagedSha, 'dropping a staged digest invalidates PoP digest');

    // (d) pqcSubmitRotationHandoffs chunks >256 handoffs cleanly for retry flows.
    server.clearPreStagedHandoffBatches();
    const retryRes = await pqcSubmitRotationHandoffs(total260, {
      origin: server.origin,
      fetchFn: server.fetchFn,
    });
    assert.equal(retryRes.ok, true);
    assert.equal(retryRes.batches.length, 2);
    assert.deepEqual(server.getPreStagedHandoffBatches().map(b => b.length), [256, 4]);
    assert.equal(retryRes.staged_handoff_digests.length, 260);
  } finally {
    kernel.close();
  }
});

test('Wave E Round-4: staged_digests_sha384 golden vector, tamper detection, and 768 KiB byte-aware chunking', async () => {
  const utf8Enc = new TextEncoder();
  assert.equal(MAX_ROTATION_HANDOFF_BATCH_BYTES, 768 * 1024);
  assert.equal(utf8Enc.encode(ROTATE_HANDOFF_ITEM_DIGEST_PREFIX).byteLength, 30);
  assert.equal(utf8Enc.encode(ROTATE_STAGED_DIGESTS_PREFIX).byteLength, 32);
  assert.equal(utf8Enc.encode(ROTATE_PAYLOAD_BOUND_PREFIX).byteLength, 31);

  const EMPTY_STAGED_DIGESTS_SHA384_HEX =
    '9a3cb57e61f03f4eab5b553688ee286ec08e6940307b8ebb4b6fe5d26609ee5f94fe94c110efdb2964f81bd514d3f7c0';
  assert.equal(EMPTY_STAGED_DIGESTS_SHA384_HEX.length, 96);
  assert.equal(encodeRotateStagedDigestsPreimage([]).byteLength, 36, '32-byte prefix + 4-byte u32 BE count 0');
  assert.equal(await computeRotateStagedDigestsSha384Hex([]), EMPTY_STAGED_DIGESTS_SHA384_HEX);
  assert.equal((await computeRotateStagedDigestsSha384([])).byteLength, 48);

  const makeBigHandoff = (idx, padChars = 64 * 1024) => ({
    tenant: 'u2002',
    volume_id: `big-vol-${idx}`,
    update: {
      origin_lineage_id: '0123456789abcdef0123456789abcdef',
      new_key_epoch: 2,
      sealed_keyring: [0x43, 0x4f, 0x57, 0x4b, 2, idx & 0xff],
      wraps: [
        {
          recipient_kid_hex: 'a'.repeat(96),
          granter_kid_hex: 'b'.repeat(96),
          origin_lineage_id: '0123456789abcdef0123456789abcdef',
          key_epoch: 2,
          wrap_json: JSON.stringify({ version: 2, idx, pad: 'x'.repeat(padChars) }),
        },
      ],
    },
  });

  // Single-item preimage prefix & per-field sensitivity + empty/omitted tenant equivalence.
  const small0 = makeBigHandoff(0, 16);
  const pre0 = encodeSingleRotateHandoffPreimage(small0);
  assert.equal(new TextDecoder().decode(pre0.subarray(0, 30)), 'os.pqc.rotate-handoff-item.v1\0');
  const d0 = await computeSingleRotateHandoffSha384Hex(small0);
  assert.match(d0, /^[0-9a-f]{96}$/);
  const noTenant = structuredClone(small0);
  delete noTenant.tenant;
  const emptyTenant = structuredClone(small0);
  emptyTenant.tenant = '';
  assert.equal(
    await computeSingleRotateHandoffSha384Hex(noTenant),
    await computeSingleRotateHandoffSha384Hex(emptyTenant),
  );
  const tamperedItem = structuredClone(small0);
  tamperedItem.update.sealed_keyring[5] ^= 0x01;
  assert.notEqual(await computeSingleRotateHandoffSha384Hex(tamperedItem), d0);

  // Tampering, dropping, adding, or reordering staged_handoff_digests changes bound digest.
  const baseDigestB64 = encodeBase64Url(new Uint8Array(48).fill(0x5a));
  const d1 = await computeSingleRotateHandoffSha384Hex(makeBigHandoff(1, 16));
  const stagedPair = [
    { tenant: 'u2002', volume_id: 'big-vol-0', handoff_sha384_hex: d0 },
    { tenant: 'u2002', volume_id: 'big-vol-1', handoff_sha384_hex: d1 },
  ];
  const boundPair = await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], stagedPair);
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], []),
    'dropping all staged digests must alter bound digest',
  );
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [stagedPair[0]]),
    'dropping one staged digest must alter bound digest',
  );
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [stagedPair[1], stagedPair[0]]),
    'reordering staged digests must alter bound digest',
  );
  const flippedHex = (d0[0] === '0' ? '1' : '0') + d0.slice(1);
  assert.notEqual(
    boundPair,
    await computeBoundRotateIdentityPayloadSha384B64(baseDigestB64, [], [
      { ...stagedPair[0], handoff_sha384_hex: flippedHex },
      stagedPair[1],
    ]),
    'tampering handoff_sha384_hex must alter bound digest',
  );

  // Single oversized handoff (>768 KiB JSON) fails closed with E2BIG.
  assert.throws(
    () => chunkRotationHandoffs([makeBigHandoff(99, 768 * 1024)]),
    err => err?.errno === 'E2BIG',
  );

  // 18 handoffs x ~64 KiB = ~1.15 MiB total (< 256 items, > 768 KiB) -> MUST pre-stage!
  const eighteenBig = Array.from({ length: 18 }, (_, i) => makeBigHandoff(i, 64 * 1024));
  assert.ok(eighteenBig.length < MAX_ROTATION_HANDOFF_BATCH);
  assert.ok(utf8Enc.encode(JSON.stringify({ handoffs: eighteenBig })).byteLength > MAX_ROTATION_HANDOFF_BATCH_BYTES);

  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('byte_chunk_user', 'ByteChunk-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const userRec = server.users.get('byte_chunk_user');

    // (a) Server returning a tampered staged digest aborts before rotate-identity and discards stage!
    server.setRotationHandoffsHandler(chunk => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: chunk.map(h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: 'f'.repeat(96),
        })),
        skipped_handoffs: [],
      }),
      json: async () => ({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: chunk.map(h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: 'f'.repeat(96),
        })),
        skipped_handoffs: [],
      }),
    }));
    const reqsBeforeBadDigest = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('byte_chunk_user', 'ByteChunk-Pass-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: eighteenBig,
      }),
      err => err?.code === 'staged_handoff_digest_mismatch',
    );
    assert.equal(
      server.requests.slice(reqsBeforeBadDigest).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
    );

    // (b) Server returning matching staged digests succeeds; every batch & inline payload <= 768 KiB!
    const preStagedRecorded = [];
    server.setRotationHandoffsHandler(chunk => {
      const bodyBytes = utf8Enc.encode(JSON.stringify({ handoffs: chunk })).byteLength;
      assert.ok(bodyBytes <= MAX_ROTATION_HANDOFF_BATCH_BYTES, `batch bytes ${bodyBytes} exceeded 768 KiB`);
      assert.ok(chunk.length <= MAX_ROTATION_HANDOFF_BATCH);
      preStagedRecorded.push(structuredClone(chunk));
      const payloadPromise = Promise.all(
        chunk.map(async h => ({
          tenant: h.tenant,
          volume_id: h.volume_id,
          handoff_sha384_hex: await computeSingleRotateHandoffSha384Hex(h),
        })),
      ).then(digests => ({
        ok: true,
        mode: 'stage',
        staged: chunk.length,
        staged_handoff_digests: digests.slice().reverse(), // out-of-order echo still matched 1-to-1
        skipped_handoffs: [],
      }));
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify(await payloadPromise),
        json: async () => payloadPromise,
      };
    });

    const rotRes = await pqcRotateIdentity('byte_chunk_user', 'ByteChunk-Pass-1!', reg.recovery_key_display, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
      volumeHandoffs: eighteenBig,
    });
    assert.equal(rotRes.new_key_version, 2);
    assert.ok(preStagedRecorded.length >= 1, '<256 items exceeding 768 KiB MUST trigger pre-staging');
    assert.equal(rotRes.pre_staged_handoff_batches, preStagedRecorded.length);

    const sub = server.getLastRotateIdentitySubmission();
    const inlineList = sub.body.volume_handoffs ?? [];
    assert.ok(
      utf8Enc.encode(JSON.stringify(inlineList)).byteLength <= MAX_ROTATION_HANDOFF_BATCH_BYTES,
      'inline volume_handoffs must stay <= 768 KiB',
    );
    const flatPreStaged = preStagedRecorded.flat();
    assert.equal(flatPreStaged.length + inlineList.length, eighteenBig.length);
    assert.equal(sub.body.staged_handoff_digests.length, flatPreStaged.length);

    const baseSha = mod.wasm_rotate_identity_payload_sha384_b64(
      sub.body.new_key_version,
      sub.body.ml_kem_1024_pk_b64,
      sub.body.ml_dsa_87_pk_b64,
      JSON.stringify(sub.body.pw_wrapped_keys),
      JSON.stringify(sub.body.recovery_wrapped_keys),
    );
    const expectedBound = await computeBoundRotateIdentityPayloadSha384B64(
      baseSha,
      inlineList,
      sub.body.staged_handoff_digests,
    );
    const reauthCheck = JSON.parse(mod.wasm_sign_reauth_challenge_digest(
      'ByteChunk-Pass-1!',
      reg.user_id,
      JSON.stringify(userRec.kdf),
      server.origin,
      'rotate_identity',
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBound,
    ));
    const recoveryCheck = JSON.parse(mod.wasm_sign_rotate_identity_recovery_proof(
      reg.recovery_key_display,
      reg.user_id,
      userRec.recovery_salt_b64,
      server.origin,
      sub.body.challenge_id,
      sub.challenge.nonce_b64,
      expectedBound,
    ));
    assert.equal(sub.body.signature_b64, reauthCheck.signature_b64);
    assert.equal(sub.body.recovery_sig_b64, recoveryCheck.signature_b64);

    // (c) Wrong password against an unlocked vault is rejected by vault_prepare_rotation with EACCES!
    const reqsBeforeWrongPw = server.requests.length;
    await assert.rejects(
      () => pqcRotateIdentity('byte_chunk_user', 'Wrong-Pass-99!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
        volumeHandoffs: [],
      }),
      err => err?.errno === 'EACCES',
    );
    assert.equal(
      server.requests.slice(reqsBeforeWrongPw).some(r => r.path === '/api/cloud-auth/rotate-identity'),
      false,
    );
  } finally {
    kernel.close();
  }
});

test('Wave E Round-4b (#1 & #2): pqcSubmitRotationHandoffs accepts recovery apply mode with staged:[] and pqcRotateIdentity rejects split currentPassword', async () => {
  const sampleHandoffs = [0, 1, 2, 3, 4].map(i => ({
    tenant: 'u99',
    volume_id: `vol-rec-${i}`,
    update: {
      origin_lineage_id: `${String(i + 1).padStart(2, '0')}02030405060708090a0b0c0d0e0f10`,
      new_key_epoch: 2,
      wraps: [],
      sealed_keyring: [],
    },
  }));

  // (1a) Multi-batch recovery `mode: 'apply'` returns `staged: []` — MUST process every batch
  // without throwing `staged_handoff_digest_mismatch` and keep `staged_handoff_digests` empty.
  const applyBatches = [];
  const applyRes = await pqcSubmitRotationHandoffs(sampleHandoffs, {
    origin: 'https://recovery.example',
    maxItems: 2,
    fetchFn: async (_url, init) => {
      const reqBody = JSON.parse(init.body);
      applyBatches.push(reqBody.handoffs.map(h => h.volume_id));
      const payload = {
        ok: true,
        mode: 'apply',
        applied: reqBody.handoffs.length,
        already_done: 0,
        staged: [],
        staged_count: 0,
        skipped_handoffs: [],
        prior_key_retained: applyBatches.length < 3,
      };
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify(payload),
        json: async () => payload,
      };
    },
  });
  assert.equal(applyRes.ok, true);
  assert.deepEqual(applyBatches, [
    ['vol-rec-0', 'vol-rec-1'],
    ['vol-rec-2', 'vol-rec-3'],
    ['vol-rec-4'],
  ]);
  assert.deepEqual(applyRes.staged_handoff_digests, []);
  assert.equal(applyRes.batches.length, 3);

  // (1b) Pre-rotation `mode: 'stage'` returning `staged: []` MUST still reject!
  await assert.rejects(
    () => pqcSubmitRotationHandoffs(sampleHandoffs.slice(0, 2), {
      origin: 'https://recovery.example',
      fetchFn: async () => {
        const payload = { ok: true, mode: 'stage', staged: [], staged_count: 0, skipped_handoffs: [] };
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () => JSON.stringify(payload),
          json: async () => payload,
        };
      },
    }),
    err => err?.code === 'staged_handoff_digest_mismatch',
  );

  // (1c) Caller explicitly requiring `expectedMode: 'stage'` rejects an unexpected `mode: 'apply'`.
  await assert.rejects(
    () => pqcSubmitRotationHandoffs(sampleHandoffs.slice(0, 1), {
      origin: 'https://recovery.example',
      expectedMode: 'stage',
      fetchFn: async () => {
        const payload = { ok: true, mode: 'apply', applied: 1, staged: [], staged_count: 0, skipped_handoffs: [] };
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () => JSON.stringify(payload),
          json: async () => payload,
        };
      },
    }),
    err => err?.code === 'staged_handoff_digest_mismatch',
  );

  // (2) `pqcRotateIdentity` rejects `options.currentPassword !== password` before any network call.
  let fetchCalled = 0;
  for (const badCurrent of ['Different-Pass-2!', '', null]) {
    await assert.rejects(
      () => pqcRotateIdentity('alice', 'Actual-Pass-1!', 'RK-TEST-1234', {
        origin: 'https://recovery.example',
        currentPassword: badCurrent,
        fetchFn: async () => {
          fetchCalled += 1;
          throw new Error('fetch should not be called');
        },
      }),
      err => err?.code === 'password_mismatch' && err?.errno === 'EINVAL',
    );
  }
  assert.equal(fetchCalled, 0);
});

test('Phase 2 (#133): thin publisher-key and DEK RPC wrappers in pqc-auth-client.js', async () => {
  const calls = [];
  const mockPort = {
    async request(type, args) {
      calls.push({ type, args });
      return { workerAck: true, type, args };
    },
  };

  // Wrapped publisher key requires kernelPort (never runs with user seeds on main thread).
  await assert.rejects(
    () => pqcGeneratePublisherKey({ publisherKeyId: 'pk:1', ownerId: 'org:acme', custodyMode: 'wrapped' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcRewrapPublisherKey({ orgSlug: 'acme', publisherKeyId: 'pk:1' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcApproveDekRequest({ volumeId: 'v1', requestId: 'dr-1' }),
    /kernelPort is required/,
  );
  await assert.rejects(
    () => pqcRotateVolumeDek({ volumeId: 'v1' }),
    /kernelPort is required/,
  );

  // Offline CI mode allows direct wasmModule fallback when no kernelPort is attached.
  const offlineFallback = await pqcGeneratePublisherKey(
    { custodyMode: 'offline_ci' },
    {
      wasmModule: {
        wasm_generate_publisher_key_offline: () => JSON.stringify({
          ml_dsa_87_pk_b64: 'pk',
          dsa_kid_hex: 'a'.repeat(96),
          slh_dsa_sha2_256s_pk_b64: 'slh',
          slh_kid_hex: 'b'.repeat(96),
          wraps: [],
          offline_bundle_b64: 'seed',
        }),
      },
    },
  );
  assert.equal(offlineFallback.offline_bundle_b64, 'seed');

  // With kernelPort attached, all 4 Phase 2 RPCs forward ONLY strict non-authoritative IDs
  // (never page-supplied wraps, recipients, ownerId, keyVersion, or requester KEM public keys).
  await pqcGeneratePublisherKey(
    { orgSlug: 'acme', slug: 'release', publisherKeyId: 'pk:acme:release', ownerId: 'org:acme', keyVersion: 1, custodyMode: 'wrapped', recipients: [{ kem_pk_b64: 'ek' }] },
    { kernelPort: mockPort },
  );
  await pqcRewrapPublisherKey(
    { orgSlug: 'acme', publisherKeyId: 'pk:1', forceFreshKeys: true },
    { kernelPort: mockPort },
  );
  await pqcApproveDekRequest(
    { tenant: 'org-acme', volumeId: 'v1', requestId: 'dr-1', expectedRequesterKemKidHex: 'c'.repeat(96) },
    { kernelPort: mockPort },
  );
  await pqcRotateVolumeDek(
    { tenant: 'org-acme', volumeId: 'v1' },
    { kernelPort: mockPort },
  );
  assert.deepEqual(
    calls.map(c => c.type),
    [
      'vault_generate_publisher_key',
      'vault_rewrap_publisher_key',
      'vault_approve_dek_request',
      'vault_rotate_volume_dek',
    ],
  );
  assert.deepEqual(calls[0].args, { orgSlug: 'acme', slug: 'release', publisherKeyId: 'pk:acme:release', custodyMode: 'wrapped' });
  assert.deepEqual(calls[1].args, { orgSlug: 'acme', publisherKeyId: 'pk:1', forceFreshKeys: true });
  assert.deepEqual(calls[2].args, { tenant: 'org-acme', volumeId: 'v1', requestId: 'dr-1', expectedRequesterKemKidHex: 'c'.repeat(96) });
  assert.deepEqual(calls[3].args, { tenant: 'org-acme', volumeId: 'v1' });

  // H14: pqcSubmitRotationHandoffs submits publisher_key_rewraps even when volume handoffs is [].
  const postedRecovery = [];
  const pubRecoveryRes = await pqcSubmitRotationHandoffs([], {
    origin: 'https://os.test',
    priorKeyVersion: 1,
    publisherKeyRewraps: [
      { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 1, new_key_version: 2, wraps: [{ version: 1 }] },
    ],
    fetchFn: async (url, init) => {
      postedRecovery.push({ url: String(url), body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true, mode: 'apply', publisher_keys_rewrapped: 1, prior_key_retained: false, skipped_handoffs: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  assert.equal(pubRecoveryRes.ok, true);
  assert.equal(pubRecoveryRes.publisher_keys_rewrapped, 1);
  assert.equal(postedRecovery.length, 1);
  assert.deepEqual(postedRecovery[0].body.handoffs, []);
  assert.equal(postedRecovery[0].body.prior_key_version, 1);
  assert.equal(postedRecovery[0].body.publisher_key_rewraps.length, 1);

  // H14: Publisher-only inventory triggers locked-vault guard during pqcRotateIdentity preflight,
  // AND explicit `volumeHandoffs: []` still prepares `publisher_key_rewraps` when vault is unlocked!
  const mockPubKeyItem = { id: 'pk:acme:release', owner_id: 'org:acme', key_version: 1 };
  const mkRotFetch = (onRotate = () => {}) => async (url, init) => {
    const u = new URL(String(url));
    if (u.pathname === '/api/cloud-auth/status') {
      return new Response(JSON.stringify({
        signed_in: true, cloud_user: 'alice', user_id: 'u_alice_h14', key_version: 1,
        recovery_salt_b64: encodeBase64Url(new Uint8Array(16).fill(7)),
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.pathname === '/api/cloud-auth/rotation-volumes') {
      return new Response(JSON.stringify({
        ok: true,
        volumes: [],
        publisher_keys: [mockPubKeyItem],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.pathname === '/api/cloud-auth/challenge') {
      onRotate('challenge');
      return new Response(JSON.stringify({ error: 'stop-after-preflight' }), {
        status: 418, headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ error: 'unexpected ' + u.pathname }), {
      status: 404, headers: { 'content-type': 'application/json' },
    });
  };
  let sawChallenge = false;
  const lockedPort = {
    request: async type => {
      if (type === 'vault_status') return { unlocked: false };
      throw new Error('unexpected rpc ' + type);
    },
  };
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
    }),
    err => err?.code === 'vault_locked' && /publisher key/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H14: locked vault with publisher keys must abort before consuming reauth challenge');
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
    }),
    err => err?.code === 'vault_locked' && /publisher key/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H14: explicit volumeHandoffs must NOT bypass publisher-key locked-vault guard');

  // H9: Explicit empty or partial `options.publisherKeyRewraps` (even alongside explicit
  // `options.volumeHandoffs: []`) MUST validate against authoritative `/api/cloud-auth/rotation-volumes`
  // `publisher_keys` inventory and reject before consuming a reauth challenge!
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [],
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps' && /pk:acme:release/.test(err.message),
  );
  assert.equal(sawChallenge, false, 'H9: empty caller publisherKeyRewraps must fail before challenge');

  // Wrong key_version on caller-provided publisherKeyRewraps is rejected too.
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { sawChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [
        { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 9, new_key_version: 10, wraps: [{ version: 1 }] },
      ],
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps',
  );
  assert.equal(sawChallenge, false, 'H9: mismatched key_version must fail before challenge');

  // Complete matching caller-provided publisherKeyRewraps passes preflight and reaches challenge!
  let reachedChallenge = false;
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: mkRotFetch(() => { reachedChallenge = true; }),
      kernelPort: lockedPort,
      volumeHandoffs: [],
      publisherKeyRewraps: [
        { owner_id: 'org:acme', publisher_key_id: 'pk:acme:release', key_version: 1, new_key_version: 2, wraps: [{ version: 1 }] },
      ],
    }),
    /stop-after-preflight/,
  );
  assert.equal(reachedChallenge, true, 'H9: complete publisherKeyRewraps passes preflight');

  // H9: Omitted `handoffResp.publisher_key_rewraps` from Worker MUST NEVER coerce to `[]`
  // when active wrapped publisher keys require rewrap, and MUST discard staged rotation!
  let discardedStage = null;
  const omittedPubPort = {
    request: async (type, args) => {
      if (type === 'vault_status') return { unlocked: true };
      if (type === 'vault_prepare_rotation') {
        return {
          stageId: 'st-h9-omit',
          epoch: 1,
          rotated: { ml_kem_1024_pk_b64: 'AAAA', ml_dsa_87_pk_b64: 'BBBB', pw_wrapped_keys: {}, recovery_wrapped_keys: {} },
        };
      }
      if (type === 'vault_prepare_volume_handoffs') {
        return { workerAck: true, volume_handoffs: [] }; // intentionally omits publisher_key_rewraps!
      }
      if (type === 'vault_discard_staged') {
        discardedStage = args.stageId;
        return { ok: true };
      }
      throw new Error('unexpected rpc ' + type);
    },
  };
  await assert.rejects(
    () => pqcRotateIdentity('alice', 'Pass-1!', 'RK-1', {
      origin: 'https://os.test',
      fetchFn: async url => {
        const u = new URL(String(url));
        if (u.pathname === '/api/cloud-auth/status') {
          return new Response(JSON.stringify({
            signed_in: true, cloud_user: 'alice', user_id: 'u_alice_h14', key_version: 1,
            recovery_salt_b64: encodeBase64Url(new Uint8Array(16).fill(7)),
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname === '/api/cloud-auth/rotation-volumes') {
          return new Response(JSON.stringify({ ok: true, volumes: [], publisher_keys: [mockPubKeyItem] }), {
            status: 200, headers: { 'content-type': 'application/json' },
          });
        }
        if (u.pathname === '/api/cloud-auth/challenge') {
          return new Response(JSON.stringify({ challenge_id: 'ch-1', nonce_b64: 'AAAA', kdf: { m_kib: 65536, t: 3, p: 1 } }), {
            status: 200, headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ error: 'unexpected ' + u.pathname }), { status: 500 });
      },
      kernelPort: omittedPubPort,
      wasmModule: {},
    }),
    err => err?.code === 'incomplete_publisher_key_rewraps' && /omitted publisher_key_rewraps/.test(err.message),
  );
  assert.equal(discardedStage, 'st-h9-omit', 'H9: omitted Worker publisher_key_rewraps must discard staged rotation');

  // Verify wrapper decodes base64url VK bytes before invoking WASM export.
  let seenVkLen = 0;
  const ok = await pqcVerifyPublisherKeyWrap(
    { version: 1 },
    encodeBase64Url(new Uint8Array([9, 8, 7])),
    {
      wasmModule: {
        wasm_verify_publisher_key_wrap: (_json, vk) => {
          seenVkLen = vk.byteLength;
          return true;
        },
      },
    },
  );
  assert.equal(ok, true);
  assert.equal(seenVkLen, 3);
});

test('Phase 3 (#134): pqcSignCatalogDdi, 11-field transcript parity, and independent pqc_verify_bg.wasm dual-sig verification', async () => {
  const { webcrypto } = await import('node:crypto');
  const { buildCatalogDdiV4Transcript } = await import('../web/kernel/vault-host.js');

  // 1. pqcSignCatalogDdi forwards strictly non-secret fields to vault_sign_publisher_dual.
  let seenRpc = null;
  const mockPort = {
    request: async (type, args) => {
      seenRpc = { type, args };
      return { workerAck: true, committed: true, item: { id: 'ddi:acme:base:1.0.0' } };
    },
  };
  await pqcSignCatalogDdi(
    {
      orgSlug: 'acme',
      publisherKeyId: 'pk:acme:main',
      scope: 'org',
      kind: 'rootfs',
      slug: 'base',
      version: '1.0.0',
      rootDigestSha384: 'd'.repeat(96),
      tenant: 'org-acme',
      volumeId: 'vol-1',
    },
    { kernelPort: mockPort },
  );
  assert.equal(seenRpc.type, 'vault_sign_publisher_dual');
  assert.equal(seenRpc.args.orgSlug, 'acme');
  assert.equal(seenRpc.args.publisherKeyId, 'pk:acme:main');
  assert.equal('privateKey' in seenRpc.args, false);

  // 2. Load real dist/pqc_auth_bg.wasm and dist/pqc_verify_bg.wasm for cryptographic parity tests.
  const [authMod, verifyMod] = await Promise.all([
    loadDistPqcAuth(),
    loadDistPqcVerify(),
  ]);

  const orgKey = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const orgBundle = new Uint8Array(Buffer.from(orgKey.offline_bundle_b64, 'base64url'));
  const manifest = {
    schema_version: 4,
    publisher: 'org:acme',
    scope: 'org',
    kind: 'rootfs',
    slug: 'sys-core',
    version: '3.0.0',
    publisher_key_id: 'pk:acme:release',
    key_epoch: 2,
    root_digest_sha384: 'e'.repeat(96),
    encryption_mode: 'encrypted',
    description: 'Core DDI',
    architecture: 'wasm32',
    size_bytes: 12345,
  };
  const manifestJson = JSON.stringify(manifest);
  const manifestShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(manifestJson, 'utf8')));
  const manifestShaHex = Buffer.from(manifestShaRaw).toString('hex');

  const t1 = pqcCatalogDdiV4Transcript(manifest, manifestShaRaw);
  const t2 = buildCatalogDdiV4Transcript(manifest, manifestShaRaw);
  assert.deepEqual(t1, t2, 'pqc-auth-client and vault-host 11-field transcripts must be byte-identical');
  assert.equal(new DataView(t1.buffer, t1.byteOffset, 4).getUint32(0, false), 11, 'transcript must encode exact 11 fields');

  const sigOut = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), t1, CATALOG_DDI_V4_DOMAIN));
  const item = {
    id: 'ddi:acme:sys-core:3.0.0',
    slug: 'sys-core',
    version: '3.0.0',
    kind: 'rootfs',
    scope: 'org',
    publisher: 'org:acme',
    publisher_org_id: 'org:acme',
    publisher_key_id: 'pk:acme:release',
    key_epoch: 2,
    root_digest_sha384: 'e'.repeat(96),
    manifest_json: manifestJson,
    manifest_sha384: manifestShaHex,
    mldsa_sig_b64: sigOut.ml_dsa_87_sig_b64,
    slh_sig_b64: sigOut.slh_dsa_sha2_256s_sig_b64,
    encryption_mode: 'encrypted',
    revoked: false,
    revoked_at: null,
    // Spoofed raw pubkeys embedded in item metadata must be IGNORED when unpinned!
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
  };
  const validPin = {
    id: 'pin-acme-1',
    scope_org_id: 'org:acme',
    subject_org_id: 'org:acme',
    publisher_key_id: 'pk:acme:release',
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    dsa_kid_hex: orgKey.dsa_kid_hex,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
    slh_kid_hex: orgKey.slh_kid_hex,
    revoked_at: null,
  };

  // Unpinned MUST return 'unpinned' even with raw pubkeys embedded in metadata.
  const unpinnedRes = await pqcVerifyCatalogDdiItem(item, { pins: [], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(unpinnedRes.status, 'unpinned');
  assert.equal(unpinnedRes.badge, 'Unpinned');

  // Verified against independent pin -> 'verified'.
  const okRes = await pqcVerifyCatalogDdiItem(item, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(okRes.status, 'verified');
  assert.equal(okRes.badge, 'Verified (Pinned Dual-Sig)');
  assert.equal(okRes.pin_id, 'pin-acme-1');

  // Compact list helper strips giant raw signature blobs.
  const summaries = await pqcVerifyCatalogDdiList([item], { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto });
  assert.equal(summaries.length, 1);
  assert.equal(summaries[0].verification.status, 'verified');
  assert.equal('slh_sig_b64' in summaries[0], false);
  assert.equal('mldsa_sig_b64' in summaries[0], false);

  // Tampered SLH-DSA signature, missing ML-DSA signature, 3rd-party public scope, duplicate JSON key, v3 downgrade -> 'invalid'.
  const badSlhBytes = Buffer.from(sigOut.slh_dsa_sha2_256s_sig_b64, 'base64url');
  badSlhBytes[0] ^= 0x01;
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, slh_sig_b64: badSlhBytes.toString('base64url') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, mldsa_sig_b64: '' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, scope: 'public' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, encryption_mode: 'public_unencrypted' }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, manifest_json: manifestJson.replace('"schema_version":4', '"schema_version":4,"schema_version":4') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, manifest_json: manifestJson.replace('"schema_version":4', '"schema_version":3') }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem({ ...item, revoked: true, revoked_at: 1760001111 }, { pins: [validPin], pqcVerify: verifyMod, crypto: webcrypto })).status, 'revoked');

  // 3. Official public DDI verified via real ColdRootDelegationV4 anchored to OS_IMAGE_TRUST_SHA384!
  const coldRoot = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const coldBundle = new Uint8Array(Buffer.from(coldRoot.offline_bundle_b64, 'base64url'));
  const trustObj = {
    format: 'os.trust',
    version: 4,
    epoch: 1,
    min_release_seq: 1,
    root_mldsa_keys: { [coldRoot.dsa_kid_hex]: { alg: 'ml-dsa-87', public_key: coldRoot.ml_dsa_87_pk_b64 } },
    root_slh_keys: { [coldRoot.slh_kid_hex]: { alg: 'slh-dsa-sha2-256s', public_key: coldRoot.slh_dsa_sha2_256s_pk_b64 } },
    release_keys: {},
    release_slh_keys: {},
    revoked: [],
    min_delegation_revocation_seq: 1,
    revoked_delegations: [],
    delegations: [],
  };
  const trustJson = JSON.stringify(trustObj);
  const pinnedTrustSha384 = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustJson, 'utf8'))).toString('hex');
  const delPayload = {
    version: 4,
    delegation_id: 'del-root-2026',
    scope: 'official_public',
    publisher: 'root',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
    dsa_kid_hex: orgKey.dsa_kid_hex,
    slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
    slh_kid_hex: orgKey.slh_kid_hex,
    not_before: 1700000000,
    expires_at: 1900000000,
    revocation_seq: 2,
  };
  const delTranscript = pqcDelegationV4Transcript(
    delPayload,
    new Uint8Array(Buffer.from(orgKey.ml_dsa_87_pk_b64, 'base64url')),
    new Uint8Array(Buffer.from(orgKey.slh_dsa_sha2_256s_pk_b64, 'base64url')),
  );
  const delSigs = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), delTranscript, DELEGATION_V4_DOMAIN));
  const signedDel = {
    delegation: delPayload,
    signature: {
      version: 4,
      domain: DELEGATION_V4_DOMAIN,
      mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: delSigs.ml_dsa_87_sig_b64 },
      slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: delSigs.slh_dsa_sha2_256s_sig_b64 },
    },
  };
  const offManifest = {
    schema_version: 4,
    publisher: 'root',
    scope: 'official_public',
    kind: 'rootfs',
    slug: 'os-official',
    version: '3.0.0',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    root_digest_sha384: 'f'.repeat(96),
    encryption_mode: 'public_unencrypted',
  };
  const offManifestJson = JSON.stringify(offManifest);
  const offShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(offManifestJson, 'utf8')));
  const offSigs = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(offManifest, offShaRaw), CATALOG_DDI_V4_DOMAIN));
  const offItem = {
    id: 'ddi:official_public:os-official:3.0.0',
    slug: 'os-official',
    version: '3.0.0',
    kind: 'rootfs',
    scope: 'official_public',
    publisher: 'root',
    publisher_org_id: 'official:root',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    root_digest_sha384: 'f'.repeat(96),
    manifest_json: offManifestJson,
    manifest_sha384: Buffer.from(offShaRaw).toString('hex'),
    mldsa_sig_b64: offSigs.ml_dsa_87_sig_b64,
    slh_sig_b64: offSigs.slh_dsa_sha2_256s_sig_b64,
    delegation_id: 'del-root-2026',
    encryption_mode: 'public_unencrypted',
    revoked: false,
    revoked_at: null,
  };
  const delRow = {
    delegation_id: 'del-root-2026',
    publisher_key_id: 'pk:root:official',
    key_epoch: 1,
    trust_sha384: pinnedTrustSha384,
    delegation_json: JSON.stringify(signedDel),
    revoked_at: null,
  };
  const offOk = await pqcVerifyCatalogDdiItem(offItem, {
    delegations: [delRow],
    trustJson,
    pinnedTrustSha384,
    nowSec: 1760000000,
    pqcVerify: verifyMod,
    crypto: webcrypto,
  });
  assert.equal(offOk.status, 'verified');
  assert.equal(offOk.delegation_id, 'del-root-2026');
  // Expired, revoked, below floor, or mismatched trust pin must all fail closed as 'invalid'.
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, nowSec: 1900000001, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, revokedDelegations: ['del-root-2026'], nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384, minDelegationRevocationSeq: 3, nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], trustJson, pinnedTrustSha384: '0'.repeat(96), nowSec: 1760000000, pqcVerify: verifyMod, crypto: webcrypto })).status, 'invalid');
  // Missing local trust anchor -> 'unpinned' (never falsely 'verified').
  assert.equal((await pqcVerifyCatalogDdiItem(offItem, { delegations: [delRow], pqcVerify: verifyMod, crypto: webcrypto })).status, 'unpinned');

  orgBundle.fill(0);
  coldBundle.fill(0);
});

test('Phase 3 R2 H13/H14/H15/H16: strict outer-vs-manifest parity, scope_org_id pin isolation, inner delegation parity, and fail-closed revocation', async () => {
  const { webcrypto } = await import('node:crypto');
  const [authMod, verifyMod] = await Promise.all([
    loadDistPqcAuth(),
    loadDistPqcVerify(),
  ]);
  const orgKey = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const orgBundle = new Uint8Array(Buffer.from(orgKey.offline_bundle_b64, 'base64url'));
  const coldRoot = JSON.parse(authMod.wasm_generate_publisher_key_offline());
  const coldBundle = new Uint8Array(Buffer.from(coldRoot.offline_bundle_b64, 'base64url'));

  try {
    // --- Signed org DDI WITH signed storage locators (tenant, volume_id, oci_ref) ---
    const manifest = {
      schema_version: 4,
      publisher: 'org:acme',
      scope: 'org',
      kind: 'rootfs',
      slug: 'signed-app',
      version: '2.0.0',
      publisher_key_id: 'pk:acme:rel',
      key_epoch: 1,
      root_digest_sha384: 'a'.repeat(96),
      encryption_mode: 'encrypted',
      tenant: 'org-acme',
      volume_id: 'vol_acme_signed_app',
      oci_ref: 'acme/signed-app@sha256:' + 'b'.repeat(64),
    };
    const mJson = JSON.stringify(manifest);
    const mShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(mJson, 'utf8')));
    const mShaHex = Buffer.from(mShaRaw).toString('hex');
    const sigOut = JSON.parse(
      authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(manifest, mShaRaw), CATALOG_DDI_V4_DOMAIN),
    );
    const validItem = {
      id: 'ddi:acme:signed-app:2.0.0',
      slug: 'signed-app',
      version: '2.0.0',
      kind: 'rootfs',
      scope: 'org',
      publisher: 'org:acme',
      publisher_org_id: 'org:acme',
      publisher_key_id: 'pk:acme:rel',
      key_epoch: 1,
      tenant: 'org-acme',
      volume_id: 'vol_acme_signed_app',
      oci_ref: 'acme/signed-app@sha256:' + 'b'.repeat(64),
      root_digest_sha384: 'a'.repeat(96),
      manifest_json: mJson,
      manifest_sha384: mShaHex,
      mldsa_sig_b64: sigOut.ml_dsa_87_sig_b64,
      slh_sig_b64: sigOut.slh_dsa_sha2_256s_sig_b64,
      encryption_mode: 'encrypted',
      revoked: false,
      revoked_at: null,
    };
    const acmePin = {
      id: 'pin-acme',
      scope_org_id: 'org:acme',
      subject_org_id: 'org:acme',
      publisher_key_id: 'pk:acme:rel',
      ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: orgKey.slh_kid_hex,
      revoked_at: null,
    };

    // Baseline verified & summary emits strictly inner signed fields.
    const [okSummary] = await pqcVerifyCatalogDdiList([validItem], { pins: [acmePin], pqcVerify: verifyMod, crypto: webcrypto });
    assert.equal(okSummary.verification.status, 'verified');
    assert.equal(okSummary.id, 'ddi:acme:signed-app:2.0.0');
    assert.equal(okSummary.volume_id, 'vol_acme_signed_app');
    assert.equal(okSummary.tenant, 'org-acme');
    assert.equal(okSummary.manifest_sha384, mShaHex);

    // H13: Spoofed outer id, publisher, publisher_org_id, volume_id, tenant, oci_ref, or stray delegation_id -> INVALID!
    for (const [label, patch] of [
      ['spoofed id', { id: 'ddi:victim:signed-app:2.0.0' }],
      ['spoofed publisher display', { publisher: 'root' }],
      ['spoofed publisher_org_id', { publisher_org_id: 'org:victim' }],
      ['spoofed volume_id', { volume_id: 'vol_evil_hijack' }],
      ['spoofed tenant', { tenant: 'org-evil' }],
      ['spoofed oci_ref', { oci_ref: 'evil/hijack@sha256:' + 'c'.repeat(64) }],
      ['stripped volume_id', { volume_id: null }],
      ['stray delegation_id on org item', { delegation_id: 'del-root-1' }],
    ]) {
      const [badSum] = await pqcVerifyCatalogDdiList(
        [{ ...validItem, ...patch }],
        { pins: [acmePin], pqcVerify: verifyMod, crypto: webcrypto },
      );
      assert.equal(badSum.verification.status, 'invalid', `H13: ${label} must fail closed as invalid`);
      assert.equal(badSum.volume_id, null, `H13: invalid row (${label}) must not emit unverified volume_id`);
      assert.equal(badSum.tenant, null, `H13: invalid row (${label}) must not emit unverified tenant`);
      assert.equal(badSum.oci_ref, null, `H13: invalid row (${label}) must not emit unverified oci_ref`);
    }

    // H14: Cross-scope_org_id pin (Org B pinning Org A's key) MUST NOT verify Org A's item!
    const orgBPin = { ...acmePin, id: 'pin-org-b', scope_org_id: 'org:beta' };
    const personalPin = { ...acmePin, id: 'pin-personal', scope_org_id: 'org:personal-1000' };
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, { pins: [orgBPin], pqcVerify: verifyMod, crypto: webcrypto })).status,
      'unpinned',
      'H14: org:beta pin must NOT verify org:acme item under default org:acme scope',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, { pins: [personalPin], pqcVerify: verifyMod, crypto: webcrypto })).status,
      'unpinned',
      'H14: personal pin must NOT pool into org:acme scope',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, {
        pins: [orgBPin, personalPin],
        scopeOrgId: 'org:personal-1000',
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'verified',
      'H14: explicit scopeOrgId selects ONLY matching personal trust store',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(validItem, {
        pins: [acmePin],
        scopeOrgId: 'org:beta',
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H14: explicit scopeOrgId=org:beta must reject pin scoped to org:acme',
    );

    // H15 & H16: Official delegation inner-vs-outer parity + fail-closed revocation snapshot.
    const delPayload = {
      version: 4,
      delegation_id: 'del-inner-real',
      scope: 'official_public',
      publisher: 'root',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      ml_dsa_87_pk_b64: orgKey.ml_dsa_87_pk_b64,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: orgKey.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: orgKey.slh_kid_hex,
      not_before: 1700000000,
      expires_at: 1900000000,
      revocation_seq: 5,
    };
    const delTranscript = pqcDelegationV4Transcript(
      delPayload,
      new Uint8Array(Buffer.from(orgKey.ml_dsa_87_pk_b64, 'base64url')),
      new Uint8Array(Buffer.from(orgKey.slh_dsa_sha2_256s_pk_b64, 'base64url')),
    );
    const delSigs = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), delTranscript, DELEGATION_V4_DOMAIN));
    const signedDel = {
      delegation: delPayload,
      signature: {
        version: 4,
        domain: DELEGATION_V4_DOMAIN,
        mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: delSigs.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: delSigs.slh_dsa_sha2_256s_sig_b64 },
      },
    };
    const trustWithEmbedded = JSON.stringify({
      format: 'os.trust',
      version: 4,
      epoch: 1,
      min_release_seq: 1,
      root_mldsa_keys: { [coldRoot.dsa_kid_hex]: { alg: 'ml-dsa-87', public_key: coldRoot.ml_dsa_87_pk_b64 } },
      root_slh_keys: { [coldRoot.slh_kid_hex]: { alg: 'slh-dsa-sha2-256s', public_key: coldRoot.slh_dsa_sha2_256s_pk_b64 } },
      release_keys: {},
      release_slh_keys: {},
      revoked: [],
      min_delegation_revocation_seq: 1,
      revoked_delegations: [],
      delegations: [signedDel],
    });
    const trustNoEmbedded = JSON.stringify({
      ...JSON.parse(trustWithEmbedded),
      delegations: [],
    });
    const shaEmbedded = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustWithEmbedded, 'utf8'))).toString('hex');
    const shaNoEmbedded = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(trustNoEmbedded, 'utf8'))).toString('hex');

    const offManifest = {
      schema_version: 4,
      publisher: 'root',
      scope: 'official_public',
      kind: 'rootfs',
      slug: 'official-base',
      version: '4.0.0',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      root_digest_sha384: 'd'.repeat(96),
      encryption_mode: 'public_unencrypted',
    };
    const offMJson = JSON.stringify(offManifest);
    const offShaRaw = new Uint8Array(await webcrypto.subtle.digest('SHA-384', Buffer.from(offMJson, 'utf8')));
    const offSigs = JSON.parse(authMod.wasm_sign_publisher_dual(orgBundle.slice(), pqcCatalogDdiV4Transcript(offManifest, offShaRaw), CATALOG_DDI_V4_DOMAIN));
    const offItem = {
      id: 'ddi:official_public:official-base:4.0.0',
      ...offManifest,
      publisher_org_id: 'official:root',
      manifest_json: offMJson,
      manifest_sha384: Buffer.from(offShaRaw).toString('hex'),
      mldsa_sig_b64: offSigs.ml_dsa_87_sig_b64,
      slh_sig_b64: offSigs.slh_dsa_sha2_256s_sig_b64,
      delegation_id: 'del-inner-real',
      revoked: false,
      revoked_at: null,
    };
    const baseDelRow = {
      delegation_id: 'del-inner-real',
      scope: 'official_public',
      publisher: 'root',
      publisher_key_id: 'pk:root:official',
      key_epoch: 1,
      dsa_kid_hex: orgKey.dsa_kid_hex,
      slh_kid_hex: orgKey.slh_kid_hex,
      trust_sha384: shaNoEmbedded,
      delegation_json: JSON.stringify(signedDel),
      revoked_at: null,
    };
    // H15: Any outer-vs-inner delegation row discrepancy MUST fail closed as 'invalid'.
    for (const [label, rowPatch, itemPatch] of [
      ['outer delegation_id mismatch', { delegation_id: 'del-spoofed-outer' }, { delegation_id: 'del-spoofed-outer' }],
      ['outer delegation_id differs from inner', { delegation_id: 'del-other' }, {}],
      ['outer key_epoch mismatch', { key_epoch: 99 }, {}],
      ['outer publisher_key_id mismatch', { publisher_key_id: 'pk:root:other' }, {}],
      ['outer dsa_kid_hex mismatch', { dsa_kid_hex: '0'.repeat(96) }, {}],
      ['outer slh_kid_hex mismatch', { slh_kid_hex: '0'.repeat(96) }, {}],
      ['outer scope mismatch', { scope: 'org' }, {}],
      ['outer publisher mismatch', { publisher: 'org:evil' }, {}],
    ]) {
      const res = await pqcVerifyCatalogDdiItem(
        { ...offItem, ...itemPatch },
        {
          delegations: [{ ...baseDelRow, ...rowPatch }],
          trustJson: trustNoEmbedded,
          pinnedTrustSha384: shaNoEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        },
      );
      assert.equal(res.status, 'invalid', `H15: ${label} must be rejected as invalid`);
    }

    // H16: Failed remote revocation lookup fails closed EVEN when embedded trust.delegations is valid!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegationsFetchFailed: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H16: delegationsFetchFailed must fail closed even with embedded delegation',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        requireRemoteRevocations: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'H16: missing remote revocation snapshot with requireRemoteRevocations=true must fail closed',
    );

    // R2-H16: Omitted, null, or empty delegation_id on official_public row MUST NOT wildcard-match!
    const offMissingDel = { ...offItem };
    delete offMissingDel.delegation_id;
    for (const [label, candidateItem] of [
      ['omitted delegation_id', offMissingDel],
      ['null delegation_id', { ...offItem, delegation_id: null }],
      ['empty delegation_id', { ...offItem, delegation_id: '' }],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(candidateItem, {
          delegations: [baseDelRow],
          trustJson: trustWithEmbedded,
          pinnedTrustSha384: shaEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        })).status,
        'invalid',
        `R2-H16: ${label} must fail closed as invalid`,
      );
    }

    // R2-H17: Active revokedKeys rejects BOTH revoked delegate KID and revoked cold-root signer KID!
    for (const [label, revokedKid] of [
      ['delegate dsa_kid_hex', orgKey.dsa_kid_hex],
      ['delegate slh_kid_hex', orgKey.slh_kid_hex],
      ['cold-root dsa_kid_hex', coldRoot.dsa_kid_hex],
      ['cold-root slh_kid_hex', coldRoot.slh_kid_hex],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, {
          delegations: [],
          revokedKeys: [revokedKid],
          trustJson: trustWithEmbedded,
          pinnedTrustSha384: shaEmbedded,
          nowSec: 1760000000,
          pqcVerify: verifyMod,
          crypto: webcrypto,
        })).status,
        'invalid',
        `R2-H17: revokedKeys containing ${label} must reject`,
      );
    }
    // R2-H17: Mismatched active trustSha384 without verified os.trust.rotation.v3 fails closed!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegations: [],
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        trustSha384: 'e'.repeat(96),
        trustEpoch: 2,
        rotations: [],
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'invalid',
      'R2-H17: active trustSha384 jump without rotation chain must fail closed',
    );
    // R2-H17: Verified dual-signed rotation chain advances trust and enforces rotated key revocation!
    const rotatedObjOk = { ...JSON.parse(trustWithEmbedded), epoch: 2 };
    const rotatedJsonOk = JSON.stringify(rotatedObjOk);
    const rotatedShaOk = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(rotatedJsonOk, 'utf8'))).toString('hex');
    const rotBytesOk = new Uint8Array(Buffer.from(JSON.stringify({
      format: 'os.trust.rotation',
      version: 3,
      epoch: 2,
      previous_trust_sha384: shaEmbedded,
      trust_b64: Buffer.from(rotatedJsonOk, 'utf8').toString('base64url'),
    }), 'utf8'));
    const rotSigsOk = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), rotBytesOk, 'os.trust.rotation.v3'));
    const rotEntryOk = {
      payload_b64: Buffer.from(rotBytesOk).toString('base64url'),
      signature: {
        format: 'os.rotation-signatures',
        version: 3,
        mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: rotSigsOk.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: rotSigsOk.slh_dsa_sha2_256s_sig_b64 },
      },
    };
    const rotVerified = await pqcVerifyCatalogDdiItem(offItem, {
      delegations: [],
      revokedKeys: [],
      trustJson: trustWithEmbedded,
      pinnedTrustSha384: shaEmbedded,
      trustSha384: rotatedShaOk,
      trustEpoch: 2,
      rotations: [rotEntryOk],
      nowSec: 1760000000,
      pqcVerify: verifyMod,
      crypto: webcrypto,
    });
    assert.equal(rotVerified.status, 'verified', 'R2-H17: valid os.trust.rotation.v3 chain must verify');
    assert.equal(rotVerified.trust_sha384, rotatedShaOk);

    const rotatedObjRev = { ...JSON.parse(trustWithEmbedded), epoch: 2, revoked: [orgKey.dsa_kid_hex] };
    const rotatedJsonRev = JSON.stringify(rotatedObjRev);
    const rotatedShaRev = Buffer.from(await webcrypto.subtle.digest('SHA-384', Buffer.from(rotatedJsonRev, 'utf8'))).toString('hex');
    const rotBytesRev = new Uint8Array(Buffer.from(JSON.stringify({
      format: 'os.trust.rotation',
      version: 3,
      epoch: 2,
      previous_trust_sha384: shaEmbedded,
      trust_b64: Buffer.from(rotatedJsonRev, 'utf8').toString('base64url'),
    }), 'utf8'));
    const rotSigsRev = JSON.parse(authMod.wasm_sign_publisher_dual(coldBundle.slice(), rotBytesRev, 'os.trust.rotation.v3'));
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        delegations: [],
        revokedKeys: [],
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        trustSha384: rotatedShaRev,
        trustEpoch: 2,
        rotations: [{
          payload_b64: Buffer.from(rotBytesRev).toString('base64url'),
          signature: {
            format: 'os.rotation-signatures',
            version: 3,
            mldsa: { format: 'os.signature', version: 4, alg: 'ml-dsa-87', key: coldRoot.dsa_kid_hex, signature: rotSigsRev.ml_dsa_87_sig_b64 },
            slh: { format: 'os.signature', version: 4, alg: 'slh-dsa-sha2-256s', key: coldRoot.slh_kid_hex, signature: rotSigsRev.slh_dsa_sha2_256s_sig_b64 },
          },
        }],
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'invalid',
      'R2-H17: rotated bundle revoking delegate key must reject even if revokedKeys option omitted',
    );

    // R3-H21: Under requireRemoteRevocations=true, fail closed on ANY incomplete remote snapshot!
    const completeEpoch1Snapshot = {
      requireRemoteRevocations: true,
      trustJson: trustWithEmbedded,
      pinnedTrustSha384: shaEmbedded,
      delegations: [],
      revokedDelegations: [],
      minDelegationRevocationSeq: 0,
      revokedKeys: [],
      trustSha384: shaEmbedded,
      trustEpoch: 1,
      rotations: [],
      anchorTrustSha384: shaEmbedded,
      serverPinnedTrustSha384: shaEmbedded,
      nowSec: 1760000000,
      pqcVerify: verifyMod,
      crypto: webcrypto,
    };
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, completeEpoch1Snapshot)).status,
      'verified',
      'R3-H21: complete epoch-1 snapshot with requireRemoteRevocations=true must verify',
    );
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        ...completeEpoch1Snapshot,
        trustSha384: rotatedShaOk,
        trustEpoch: 2,
        rotations: [rotEntryOk],
      })).status,
      'verified',
      'R3-H21: complete rotated epoch-2 snapshot with requireRemoteRevocations=true must verify',
    );
    // Legacy snapshot omitting active-trust fields must fail closed even with embedded epoch-1 delegate!
    assert.equal(
      (await pqcVerifyCatalogDdiItem(offItem, {
        requireRemoteRevocations: true,
        trustJson: trustWithEmbedded,
        pinnedTrustSha384: shaEmbedded,
        delegations: [],
        revokedDelegations: [],
        minDelegationRevocationSeq: 0,
        nowSec: 1760000000,
        pqcVerify: verifyMod,
        crypto: webcrypto,
      })).status,
      'unpinned',
      'R3-H21: legacy partial snapshot omitting trustSha384/trustEpoch/revokedKeys must fail closed',
    );
    for (const field of [
      'delegations',
      'revokedDelegations',
      'minDelegationRevocationSeq',
      'revokedKeys',
      'trustSha384',
      'trustEpoch',
      'rotations',
      'anchorTrustSha384',
      'serverPinnedTrustSha384',
    ]) {
      const partial = { ...completeEpoch1Snapshot };
      delete partial[field];
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, partial)).status,
        'unpinned',
        `R3-H21: omitting '${field}' under requireRemoteRevocations=true must fail closed`,
      );
    }
    for (const [label, override] of [
      ['null revokedKeys', { revokedKeys: null }],
      ['empty revokedDelegations entry', { revokedDelegations: [''] }],
      ['malformed rotation entry', { rotations: [{}] }],
      ['mismatched unrotated serverPinnedTrustSha384', { serverPinnedTrustSha384: 'f'.repeat(96) }],
      ['unrotated mismatched rotation tip', {
        serverPinnedTrustSha384: 'f'.repeat(96),
        rotations: [rotEntryOk],
      }],
      ['unrotated forged epoch-1 rotation tip', {
        serverPinnedTrustSha384: 'f'.repeat(96),
        rotations: [{
          payload_b64: Buffer.from(JSON.stringify({
            format: 'os.trust.rotation',
            version: 3,
            epoch: 1,
            previous_trust_sha384: '0'.repeat(96),
            trust_b64: Buffer.from(trustWithEmbedded, 'utf8').toString('base64url'),
          }), 'utf8').toString('base64url'),
          signature: rotEntryOk.signature,
        }],
      }],
    ]) {
      assert.equal(
        (await pqcVerifyCatalogDdiItem(offItem, { ...completeEpoch1Snapshot, ...override })).status,
        'invalid',
        `R3-H21: ${label} must fail closed as invalid`,
      );
    }
  } finally {
    orgBundle.fill(0);
    coldBundle.fill(0);
  }
});
