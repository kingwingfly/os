import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  BOOT_LOCK_PREFIX,
  CACHE_PREFIX,
  CHUNK_SIZE_MIN,
  EMPTY_SHA384,
  MANIFEST_MAX,
  PQC_VERIFY_CACHE_NAME,
  SIGNING_DOMAIN_IMAGE_V3,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_KERNEL_V3,
  SIGNING_DOMAIN_KERNEL_V4,
  SIGNING_DOMAIN_RELEASE_V3,
  SIGNING_DOMAIN_RELEASE_V4,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  createBrowserOpfsStore,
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
  validateInitramfsDescriptorV3,
  validateKernelDescriptorV3,
  validateReleaseV3Manifest,
  validateReleaseV4Manifest,
  validateSystemComposition,
  validateTrustV3,
  validateTrustV4,
  verifyDualSignatureV4,
  verifyPqcDetached,
  verifyTrustRotationV3,
} from '../web/kernel/offline-installer.js';
import {
  BOOT_PROFILE_DB_VERSION,
  BOOT_PROFILE_STORE,
  BOOT_STATE_STORE,
  SECURITY_STATE_STORE,
  createBootProfileStore,
  defaultBootProfile,
  defaultBootState,
  defaultSecurityState,
  mergeSecurityStateMonotonic,
} from '../web/kernel/boot-profile.js';
import {
  STAGE0_FACTORY_RESET_CONFIRM,
  formatBootAttemptBadge,
  isFactoryResetConfirmValid,
} from '../web/stage0-menu.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = join(ROOT, 'dist');
const PQC_JS_BYTES = await readFile(join(DIST_DIR, 'pqc-verify.js'));
const PQC_WASM_BYTES = await readFile(join(DIST_DIR, 'pqc_verify_bg.wasm'));
const pqc = await ensurePqcVerify();

let cachedEsbuild = null;
async function loadEsbuild() {
  if (cachedEsbuild) return cachedEsbuild;
  try {
    cachedEsbuild = await import('esbuild');
    return cachedEsbuild;
  } catch { /* check worktree parent repo node_modules */ }
  try {
    const gitRef = (await readFile(join(ROOT, '.git'), 'utf8')).trim();
    const match = /^gitdir:\s*(.+)$/.exec(gitRef);
    if (match) {
      const commonParent = resolve(dirname(resolve(ROOT, match[1])), '../..');
      cachedEsbuild = await import(pathToFileURL(join(commonParent, 'node_modules/esbuild/lib/main.js')).href);
      return cachedEsbuild;
    }
  } catch { /* fall through */ }
  throw new Error('esbuild is required to test production compiled bundles.');
}

const sha384 = bytes => createHash('sha384').update(bytes).digest('hex');

function chunkDigests(bytes, chunkSize = 256 * 1024) {
  const out = [];
  for (let off = 0; off < bytes.length; off += chunkSize) {
    out.push(sha384(bytes.subarray(off, Math.min(bytes.length, off + chunkSize))));
  }
  return out;
}

function genMlDsa87() {
  const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-87');
  const rawPub = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }).subarray(-2592));
  const id = pqc.key_id_hex(ALG_ML_DSA_87, rawPub);
  return {
    alg: ALG_ML_DSA_87,
    privateKey,
    publicKey,
    rawPub,
    pubB64: encodeBase64Url(rawPub),
    id,
    entry: { alg: ALG_ML_DSA_87, public_key: encodeBase64Url(rawPub) },
  };
}

function genSlhDsa() {
  const { privateKey, publicKey } = generateKeyPairSync('slh-dsa-sha2-256s');
  const rawPub = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }).subarray(-64));
  const id = pqc.key_id_hex(ALG_SLH_DSA_SHA2_256S, rawPub);
  return {
    alg: ALG_SLH_DSA_SHA2_256S,
    privateKey,
    publicKey,
    rawPub,
    pubB64: encodeBase64Url(rawPub),
    id,
    entry: { alg: ALG_SLH_DSA_SHA2_256S, public_key: encodeBase64Url(rawPub) },
  };
}

const SIG_CACHE = new Map();
function signDetached(keyObj, domain, payloadBytes, version = 4) {
  const buf = Buffer.from(payloadBytes);
  const cacheKey = `${version}:${keyObj.id}:${domain}:${sha384(buf)}`;
  const cached = SIG_CACHE.get(cacheKey);
  if (cached) return { ...cached };
  const sigBytes = sign(null, buf, {
    key: keyObj.privateKey,
    context: Buffer.from(domain, 'utf8'),
  });
  const out = {
    format: 'os.signature',
    version,
    alg: keyObj.alg,
    key: keyObj.id,
    signature: encodeBase64Url(sigBytes),
  };
  SIG_CACHE.set(cacheKey, out);
  return { ...out };
}

function signDetachedV3(keyObj, domain, payloadBytes) {
  return signDetached(keyObj, domain, payloadBytes, 3);
}

function signDetachedV4(keyObj, domain, payloadBytes) {
  return signDetached(keyObj, domain, payloadBytes, 4);
}

function signDualV4(mlKey, slhKey, domain, payloadBytes) {
  return {
    version: 4,
    domain,
    mldsa: signDetachedV4(mlKey, domain, payloadBytes),
    slh: signDetachedV4(slhKey, domain, payloadBytes),
  };
}

function makeTrustV3({
  epoch = 1,
  minReleaseSeq = 0,
  rootMldsa = [],
  rootSlh = [],
  releaseKeys = [],
  releaseSlhKeys = null,
  revoked = [],
  minDelegationRevocationSeq = undefined,
  revokedDelegations = undefined,
  delegations = undefined,
  version = 4,
  pretty = false,
} = {}) {
  const toMap = list => Object.fromEntries(list.map(k => [k.id, { ...k.entry }]));
  const effSlh = releaseSlhKeys ?? [...new Set(releaseKeys.map(k => REL_SLH_FOR.get(k)).filter(Boolean))];
  const trust = {
    format: 'os.trust',
    version,
    epoch,
    min_release_seq: minReleaseSeq,
    root_mldsa_keys: toMap(rootMldsa),
    root_slh_keys: toMap(rootSlh),
    release_keys: toMap(releaseKeys),
    release_slh_keys: toMap(effSlh),
    revoked: [...revoked],
    ...(minDelegationRevocationSeq !== undefined ? { min_delegation_revocation_seq: minDelegationRevocationSeq } : {}),
    ...(revokedDelegations !== undefined ? { revoked_delegations: [...revokedDelegations] } : {}),
    ...(delegations !== undefined ? { delegations } : {}),
  };
  const rawBytes = Buffer.from(pretty ? JSON.stringify(trust, null, 2) + '\n' : JSON.stringify(trust), 'utf8');
  return { trust, rawBytes, rawB64: encodeBase64Url(rawBytes) };
}

function makeDualSignedRotation({
  prevRawBytes,
  nextRawBytes,
  epoch,
  rootMldsaKey,
  rootSlhKey,
  domain = SIGNING_DOMAIN_TRUST_ROTATION_V3,
  mutatePayload = null,
  mutateSig = null,
}) {
  const payload = {
    format: 'os.trust.rotation',
    version: 3,
    epoch,
    previous_trust_sha384: sha384(prevRawBytes),
    trust_b64: encodeBase64Url(nextRawBytes),
  };
  if (mutatePayload) mutatePayload(payload);
  const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const signature = {
    format: 'os.rotation-signatures',
    version: 3,
    mldsa: signDetachedV4(rootMldsaKey, domain, payloadBytes),
    slh: signDetachedV4(rootSlhKey, domain, payloadBytes),
  };
  if (mutateSig) mutateSig(signature, payloadBytes);
  return {
    payload,
    payloadBytes,
    payload_b64: encodeBase64Url(payloadBytes),
    signature,
  };
}

// Reusable shared PQC keys to keep the full test suite super fast (SLH-DSA keygen/sign is ~20-80ms).
const ROOT_ML_1 = genMlDsa87();
const ROOT_ML_2 = genMlDsa87();
const ROOT_SLH_1 = genSlhDsa();
const ROOT_SLH_2 = genSlhDsa();
const REL_KEY_A = genMlDsa87();
const REL_KEY_B = genMlDsa87();
const REL_KEY_C = genMlDsa87();
const REL_KEY_REVOKED = genMlDsa87();
const REL_SLH_A = genSlhDsa();
const REL_SLH_B = genSlhDsa();
const REL_SLH_C = genSlhDsa();
const REL_SLH_REVOKED = genSlhDsa();
const ATTACKER_ML = genMlDsa87();
const ATTACKER_SLH = genSlhDsa();
const REL_SLH_FOR = new Map([
  [REL_KEY_A, REL_SLH_A],
  [REL_KEY_B, REL_SLH_B],
  [REL_KEY_C, REL_SLH_C],
  [REL_KEY_REVOKED, REL_SLH_REVOKED],
  [ATTACKER_ML, ATTACKER_SLH],
]);
const slhFor = mlKey => REL_SLH_FOR.get(mlKey) ?? REL_SLH_A;

// ============================================================================
// 1. Direct pqc-verify.wasm primitives, IncrementalSha384 & strict encodings
// ============================================================================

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

// ============================================================================
// 2. Dual-signed os.trust.rotation.v3 verification matrix
// ============================================================================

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

// ============================================================================
// 3. Stage 0 web/release.js v3 handshake, legacy profile detection & H9 defense
// ============================================================================

let sequence = 0;
async function releaseJsFixture(change = () => {}) {
  const trustPack = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    revoked: [],
  });
  const manifestObj = {
    format: 'os.release',
    version: 4,
    name: 'unit-v4',
    loader: {
      entry: '/index.html',
      client_kernel_js: '/client-kernel.js',
      client_kernel_wasm: '/client_kernel_bg.wasm',
      client_kernel_sha384: sha384(Buffer.from('\0asm\x01\0\0\0')),
      pqc_verify_js: '/pqc-verify.js',
      pqc_verify_wasm: '/pqc_verify_bg.wasm',
      pqc_verify_sha384: sha384(PQC_WASM_BYTES),
      host_adapter: { min: 2, max: 2 },
    },
    boot: sha384(Buffer.from('boot')),
    initramfs: sha384(Buffer.from('initramfs')),
    root_template: sha384(Buffer.from('root_template')),
    base: sha384(Buffer.from('base')),
    sysext: [],
    confext: [],
    protocol: { min: 2, max: 2 },
    schema: { min: 11, max: 11 },
    kernel_descriptor_sha384: sha384(Buffer.from('kernel-descriptor')),
    initramfs_descriptor_sha384: sha384(Buffer.from('initramfs-descriptor')),
    provenance: {},
  };
  const state = {
    manifestObj,
    domain: SIGNING_DOMAIN_RELEASE_V4,
    entries: {
      format: 'os.boot',
      version: 4,
      protocol: 2,
      schema: 11,
      default: '',
      trust: structuredClone(trustPack.trust),
      trust_b64: trustPack.rawB64,
    },
    signingKey: REL_KEY_A,
    signingSlhKey: REL_SLH_A,
    tamperBytes: null,
    tamperSig: null,
    idOverride: null,
  };
  change(state);
  const bytes = state.tamperBytes ?? Buffer.from(JSON.stringify(state.manifestObj));
  const id = state.idOverride ?? sha384(Buffer.from(JSON.stringify(state.manifestObj)));
  state.entries.default = id;
  if (state.syncTrustB64) {
    state.entries.trust_b64 = encodeBase64Url(Buffer.from(JSON.stringify(state.entries.trust), 'utf8'));
  }
  const prefix = `/boot/releases/${id}/assets`;
  const signature = state.tamperSig ?? signDualV4(state.signingKey, state.signingSlhKey ?? slhFor(state.signingKey), state.domain, bytes);
  const saved = { location: globalThis.location, fetch: globalThis.fetch, flag: globalThis.__osReleaseFetch };
  const requests = [];
  globalThis.location = { pathname: prefix + '/index.html', href: 'https://os.test' + prefix + '/index.html', origin: 'https://os.test' };
  globalThis.fetch = async (input, init) => {
    const path = new URL(input instanceof Request ? input.url : input, location.href).pathname;
    requests.push({ path, headers: input instanceof Request ? input.headers : new Headers(init?.headers) });
    if (path === '/boot/entries') return Response.json(state.entries);
    if (path.endsWith('/manifest.json')) return new Response(bytes);
    if (path.endsWith('/signature.json')) return Response.json(signature);
    return Response.json({});
  };
  delete globalThis.__osReleaseFetch;
  const module = await import(`../web/release.js?test=${sequence++}`);
  return {
    ...module,
    requests,
    id,
    prefix,
    close() {
      globalThis.location = saved.location;
      globalThis.fetch = saved.fetch;
      globalThis.__osReleaseFetch = saved.flag;
    },
  };
}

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
    const f = await import(`../web/release.js?test=${sequence++}`);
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
      const mod = await import(`../web/release.js?test=${sequence++}`);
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

// ============================================================================
// 4. OfflineInstaller & Service Worker v3 test infrastructure & full test matrix
// ============================================================================

function createMockWebLocks() {
  const sharedCounts = new Map();
  const exclusiveHeld = new Set();
  return {
    async request(name, opts, cb) {
      const mode = opts?.mode ?? 'exclusive';
      const ifAvailable = Boolean(opts?.ifAvailable);
      if (mode === 'exclusive') {
        const busy = exclusiveHeld.has(name) || (sharedCounts.get(name) ?? 0) > 0;
        if (busy) {
          if (ifAvailable) return cb(null);
          throw new Error('exclusive lock busy');
        }
        exclusiveHeld.add(name);
        try {
          return await cb({ name, mode });
        } finally {
          exclusiveHeld.delete(name);
        }
      }
      if (exclusiveHeld.has(name)) {
        if (ifAvailable) return cb(null);
        throw new Error('shared lock blocked by exclusive');
      }
      sharedCounts.set(name, (sharedCounts.get(name) ?? 0) + 1);
      try {
        return await cb({ name, mode });
      } finally {
        const next = (sharedCounts.get(name) ?? 1) - 1;
        if (next <= 0) sharedCounts.delete(name);
        else sharedCounts.set(name, next);
      }
    },
    isHeld(name) {
      return exclusiveHeld.has(name) || (sharedCounts.get(name) ?? 0) > 0;
    },
  };
}

function buildMemoryStores() {
  const files = new Map();
  const cachesMap = new Map();
  const locks = createMockWebLocks();
  let state = {
    format: 'os.offline.state',
    version: 3,
    revision: 0,
    active: null,
    previous: null,
    activeBootVerified: false,
    bootAttempts: 0,
    trustRoot: null,
    generations: {},
  };
  let strictTransactions = 0;

  const opfs = {
    async writeFile(relPath, bytes) {
      files.set(relPath, new Uint8Array(bytes));
    },
    async readFile(relPath) {
      const v = files.get(relPath);
      return v ? new Uint8Array(v) : null;
    },
    async exists(relPath) {
      return files.has(relPath);
    },
    async removeDir(relPath) {
      const prefix = relPath.endsWith('/') ? relPath : relPath + '/';
      for (const k of [...files.keys()]) {
        if (k === relPath || k.startsWith(prefix)) files.delete(k);
      }
    },
    files,
  };
  const stateStore = {
    async read() {
      return structuredClone(state);
    },
    async updateStrict(mutator) {
      strictTransactions++;
      const next = mutator(structuredClone(state));
      state = structuredClone(next);
      return structuredClone(state);
    },
    async resetStrict() {
      strictTransactions++;
      state = {
        format: 'os.offline.state',
        version: 3,
        revision: 0,
        active: null,
        previous: null,
        activeBootVerified: false,
        bootAttempts: 0,
        trustRoot: null,
        generations: {},
      };
      return structuredClone(state);
    },
    strictCount: () => strictTransactions,
  };
  const cacheStore = {
    async put(cacheName, urlPath, bytes, contentType, etag) {
      if (!cachesMap.has(cacheName)) cachesMap.set(cacheName, new Map());
      cachesMap.get(cacheName).set(urlPath, { bytes: new Uint8Array(bytes), contentType, etag });
    },
    async match(cacheName, urlPath) {
      return cachesMap.get(cacheName)?.get(urlPath) ?? null;
    },
    async deleteCache(cacheName) {
      cachesMap.delete(cacheName);
    },
    cachesMap,
  };
  return { opfs, stateStore, cacheStore, locks };
}

function makeSignedReleaseV3Bundle(name, {
  releaseKey = REL_KEY_A,
  trustPack = null,
  releaseSeq = undefined,
  extraConfext = null,
  trustRotations = undefined,
  mutate = () => {},
} = {}) {
  const defaultTrust = trustPack ?? makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [releaseKey],
    revoked: [],
  });
  const blobs = new Map();
  const routes = new Map();

  const fileNode = (bytes, chunkSize = CHUNK_SIZE_MIN) => {
    const buf = Buffer.from(bytes);
    const sha = sha384(buf);
    blobs.set(sha, buf);
    return { type: 'file', sha384: sha, size: buf.length, chunk_size: chunkSize, chunks: chunkDigests(buf, chunkSize) };
  };
  const dirEntry = (path, mode = 0o755) => ({ path, uid: 0, gid: 0, mode, node: { type: 'directory' } });
  const signDoc = (domain, buf, key = releaseKey, slhKey = null) =>
    Buffer.from(JSON.stringify(signDualV4(key, slhKey ?? slhFor(key), domain, buf)));

  const wasmBytes = Buffer.concat([Buffer.from('\0asm\x01\0\0\0'), Buffer.alloc(CHUNK_SIZE_MIN + 32, name.charCodeAt(0))]);
  const kernelWasm = Buffer.from('\0asm\x01\0\0\0' + name);
  const indexHtml = Buffer.from(`<!doctype html><title>${name}</title>`);
  const kernelJs = Buffer.from(`// kernel ${name}`);

  const bootImg = {
    format: 'os.image',
    version: 4,
    kind: 'boot',
    name,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: [
      dirEntry('/'),
      { path: '/client-kernel.js', uid: 0, gid: 0, mode: 0o644, node: fileNode(kernelJs) },
      { path: '/client_kernel_bg.wasm', uid: 0, gid: 0, mode: 0o644, node: fileNode(kernelWasm) },
      { path: '/index.html', uid: 0, gid: 0, mode: 0o644, node: fileNode(indexHtml) },
      { path: '/pqc-verify.js', uid: 0, gid: 0, mode: 0o644, node: fileNode(PQC_JS_BYTES) },
      { path: '/pqc_verify_bg.wasm', uid: 0, gid: 0, mode: 0o644, node: fileNode(PQC_WASM_BYTES) },
    ],
  };
  const initramfsImg = {
    format: 'os.image',
    version: 4,
    kind: 'initramfs',
    name,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: [
      dirEntry('/'),
      dirEntry('/bin'),
      { path: '/bin/cowfsck', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'utilities' } },
      { path: '/bin/dash', uid: 0, gid: 0, mode: 0o755, node: fileNode(wasmBytes) },
      { path: '/bin/mount', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'utilities' } },
      { path: '/bin/sh', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'dash' } },
      { path: '/bin/switch_root', uid: 0, gid: 0, mode: 0o777, node: { type: 'symlink', target: 'utilities' } },
      { path: '/bin/utilities', uid: 0, gid: 0, mode: 0o755, node: fileNode(wasmBytes) },
      { path: '/init', uid: 0, gid: 0, mode: 0o755, node: fileNode(wasmBytes) },
    ],
  };
  const rootTemplateImg = {
    format: 'os.image',
    version: 4,
    kind: 'roottemplate',
    name,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: [
      dirEntry('/'),
      dirEntry('/etc'),
      { path: '/etc/group', uid: 0, gid: 0, mode: 0o644, node: fileNode(Buffer.from('root:x:0:\nwheel:x:10:root\nexportd:x:998:\nnogroup:x:65534:\n')) },
      { path: '/etc/os-release', uid: 0, gid: 0, mode: 0o644, node: fileNode(Buffer.from('NAME="OS"\nID="os"\nVERSION_ID="3"\nPRETTY_NAME="OS Release v3"\n')) },
      { path: '/etc/passwd', uid: 0, gid: 0, mode: 0o644, node: fileNode(Buffer.from('root:x:0:0:root:/root:/bin/sh\nexportd:x:998:998::/nonexistent:/sbin/nologin\nnobody:x:65534:65534::/nonexistent:/sbin/nologin\n')) },
      { path: '/etc/shadow', uid: 0, gid: 0, mode: 0o600, node: fileNode(Buffer.from('root::0:0:99999:7:::\nexportd:*:0:0:99999:7:::\nnobody:!:0:0:99999:7:::\n')) },
      dirEntry('/root', 0o700),
      dirEntry('/var'),
    ],
  };
  const baseImg = {
    format: 'os.image',
    version: 4,
    kind: 'base',
    name,
    revision: '1',
    abi: 1,
    features: [],
    level: 1,
    provenance: {},
    entries: [
      dirEntry('/'),
      dirEntry('/etc'),
      dirEntry('/opt'),
      dirEntry('/usr'),
      dirEntry('/usr/bin'),
      { path: '/usr/bin/init', uid: 0, gid: 0, mode: 0o755, node: fileNode(wasmBytes) },
    ],
  };

  const ctx = {
    bootImg,
    initramfsImg,
    rootTemplateImg,
    baseImg,
    confextImgs: extraConfext ? [extraConfext(fileNode, dirEntry)] : [],
    trustPack: defaultTrust,
    blobs,
    routes,
    releaseVersion: 4,
  };
  mutate(ctx);

  const registerImage = img => {
    img.entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const buf = Buffer.from(JSON.stringify(img));
    const id = sha384(buf);
    routes.set(`/boot/images/${id}.json`, buf);
    routes.set(`/boot/images/${id}.sig`, signDoc(SIGNING_DOMAIN_IMAGE_V4, buf));
    return id;
  };
  const bootId = registerImage(ctx.bootImg);
  const initramfsId = registerImage(ctx.initramfsImg);
  const rootTemplateId = registerImage(ctx.rootTemplateImg);
  const baseId = registerImage(ctx.baseImg);
  const sysextIds = (ctx.extraSysext ?? []).map(registerImage);
  const confextIds = ctx.confextImgs.map(registerImage);

  const kernelDesc = {
    abi_version: 1,
    kind: 'os.wasm.kernel',
    name: 'os-wasm',
    version: name,
    architecture: 'wasm32',
    wasm_path: '/client_kernel_bg.wasm',
    sha384: sha384(kernelWasm),
    initramfs: '/boot/initramfs-os.wasm',
    initramfs_sha384: initramfsId,
    capabilities: ['bls-v1', 'cowfs'],
  };
  ctx.mutateKernelDesc?.(kernelDesc, { initramfsId, kernelWasm });
  const kernelBuf = ctx.customKernelBytes ?? Buffer.from(JSON.stringify(kernelDesc));
  const kernelDescSha = ctx.kernelDescShaOverride ?? sha384(kernelBuf);
  const kernelSigBuf = ctx.customKernelSig ?? signDoc(SIGNING_DOMAIN_KERNEL_V4, kernelBuf, ctx.kernelKey ?? releaseKey, ctx.kernelSlhKey ?? null);

  const initramfsDesc = {
    abi_version: 1,
    kind: 'os.wasm.initramfs',
    name: 'initramfs-os',
    version: name,
    architecture: 'wasm32',
    wasm_path: '/usr/bin/early_init.wasm',
    sha384: initramfsId,
    capabilities: ['cowfsck', 'switch_root', 'crypttab-v1'],
  };
  ctx.mutateInitramfsDesc?.(initramfsDesc, { initramfsId });
  const initramfsDescBuf = ctx.customInitramfsDescBytes ?? Buffer.from(JSON.stringify(initramfsDesc));
  const initramfsDescSha = ctx.initramfsDescShaOverride ?? sha384(initramfsDescBuf);
  const initramfsSigBuf = ctx.customInitramfsSig ?? signDoc(SIGNING_DOMAIN_KERNEL_V4, initramfsDescBuf, ctx.initramfsKey ?? releaseKey, ctx.initramfsSlhKey ?? null);

  const releaseObj = {
    format: 'os.release',
    version: ctx.releaseVersion,
    name,
    loader: {
      entry: '/index.html',
      client_kernel_js: '/client-kernel.js',
      client_kernel_wasm: '/client_kernel_bg.wasm',
      client_kernel_sha384: sha384(kernelWasm),
      pqc_verify_js: '/pqc-verify.js',
      pqc_verify_wasm: '/pqc_verify_bg.wasm',
      pqc_verify_sha384: sha384(PQC_WASM_BYTES),
      host_adapter: { min: 2, max: 2 },
    },
    boot: bootId,
    initramfs: initramfsId,
    root_template: rootTemplateId,
    base: baseId,
    sysext: sysextIds,
    confext: confextIds,
    protocol: { min: 2, max: 2 },
    schema: { min: 11, max: 11 },
    kernel_descriptor_sha384: kernelDescSha,
    initramfs_descriptor_sha384: initramfsDescSha,
    ...(releaseSeq !== undefined ? { release_seq: releaseSeq } : {}),
    provenance: {},
  };
  ctx.mutateReleaseObj?.(releaseObj);
  const releaseBuf = Buffer.from(JSON.stringify(releaseObj));
  const releaseId = sha384(releaseBuf);
  routes.set(`/boot/releases/${releaseId}/manifest.json`, releaseBuf);
  routes.set(`/boot/releases/${releaseId}/signature.json`, ctx.customReleaseSig ?? signDoc(SIGNING_DOMAIN_RELEASE_V4, releaseBuf));
  routes.set(`/boot/releases/${releaseId}/kernel.json`, kernelBuf);
  routes.set(`/boot/releases/${releaseId}/kernel.sig`, kernelSigBuf);
  routes.set(`/boot/releases/${releaseId}/initramfs.json`, initramfsDescBuf);
  routes.set(`/boot/releases/${releaseId}/initramfs.sig`, initramfsSigBuf);
  for (const entry of ctx.bootImg.entries) {
    if (entry.node.type === 'file') {
      routes.set(`/boot/releases/${releaseId}/assets${entry.path}`, blobs.get(entry.node.sha384));
    }
  }
  for (const [sha, buf] of blobs.entries()) {
    routes.set(`/boot/blobs/${sha}`, buf);
  }
  const bootEntries = {
    format: 'os.boot',
    version: 4,
    default: releaseId,
    protocol: 2,
    schema: 11,
    trust: ctx.trustPack.trust,
    trust_b64: ctx.trustPack.rawB64,
    ...(trustRotations ? { trust_rotations: trustRotations.map(r => ({ payload_b64: r.payload_b64, signature: r.signature })) } : {}),
  };
  routes.set('/boot/entries', Buffer.from(JSON.stringify(bootEntries)));
  routes.set('/boot/trust.json', ctx.trustPack.rawBytes);
  ctx.postMutate?.({ routes, releaseId, trustPack: ctx.trustPack, blobs, keyId: releaseKey.id, kernelBuf, kernelSigBuf, initramfsDescBuf, initramfsSigBuf });
  return { releaseId, routes, trustPack: ctx.trustPack, keyId: releaseKey.id, blobs, kernelBuf, kernelSigBuf, initramfsDescBuf, initramfsSigBuf, kernelWasm, releaseBuf };
}

function makeMemoryCachesApi(cacheStore) {
  return {
    async open(name) {
      return {
        async match(urlPath) {
          const hit = await cacheStore.match(name, urlPath);
          if (!hit) return undefined;
          return new Response(hit.bytes, {
            status: 200,
            headers: { 'Content-Type': hit.contentType ?? 'application/octet-stream' },
          });
        },
        async put(urlPath, res) {
          const bytes = new Uint8Array(await res.arrayBuffer());
          await cacheStore.put(name, urlPath, bytes, res.headers?.get?.('Content-Type') ?? 'application/octet-stream');
        },
      };
    },
  };
}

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
    const modHealthy = await import(`../web/release.js?test=${sequence++}`);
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
    const modUnhealthy = await import(`../web/release.js?test=${sequence++}`);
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

// ============================================================================
// 5. Wave B Codex audit remediations: B1, B3, H1 (JS), H5, C2/C3, Mediums/Lows
// ============================================================================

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
    const mod = await import(`../web/release.js?test=${sequence++}`);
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

    const mod = await import(`../web/release.js?test=${sequence++}`);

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

  const releaseMod = await import(`../web/release.js?test=${sequence++}`);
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
      const procMod = await import(`../web/wasi/process.js?test=${sequence++}`);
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

// ============================================================================
// 6. Wave B Final Codex Audit Remediations (F1/H2, B2, B3-page, H1-reboot, H3/F4)
// ============================================================================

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
      const mod = await import(`../web/release.js?test=${sequence++}`);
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
      const mod = await import(`../web/release.js?test=${sequence++}`);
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
    const mod = await import(`../web/release.js?test=${sequence++}`);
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

// Note: existing v3 `web/release.js` unit assertions above remain aligned to current `web/release.js`
// until `@p3-boot-kernel`'s v4 `DualSignatureV4` `web/release.js` update lands in the integration merge.
test('Phase 3 (#134): client.js Stage 0/1 source-qualified BLS IDs, stage0_load_cloud_esp RO scope, stage0_status bootOptsCached, and crypttab RPC contracts', async () => {
  const clientSrc = await readFile(join(ROOT, 'web/kernel/client.js'), 'utf8');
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
    statusBlock.includes('bootOptsCached ? JSON.stringify(bootOptsCached) : undefined'),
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

test('Phase 3 R2 B1/H1/H11/H13-H17: OCI scope, H1 delegation domain restriction, Cloud ESP scope union & epoch fence, and live client.js portal_verify_catalog', async () => {
  // --- 1. B1 & H11 pure scope helpers (web/kernel/boot-target.js) ---
  const {
    bootCloudScope,
    bootVolumeOptions,
    matchesBootScope,
    mergeCloudEspBootScope,
    parseBootCmdline,
    validStage0Scope,
  } = await import('../web/kernel/boot-target.js');

  const ociTarget = parseBootCmdline('root=oci:sr:acme:default:app ro');
  assert.equal(ociTarget.backing, 'oci');
  const ociVol = bootVolumeOptions(ociTarget, 'sr_acme_default_app', 'org-acme');
  assert.deepEqual(ociVol, { cloudVolumeId: 'sr_acme_default_app', cloudTenant: 'org-acme' });

  // B1a: OCI catalog volume claim with bare ddi:... image_ref grants volumes scope (no bogus registry_pull).
  const ociCatScope = bootCloudScope(ociTarget, ociVol.cloudVolumeId, 'ddi:official_public:os-base:4.0.0');
  assert.equal(validStage0Scope(ociCatScope), true);
  assert.equal(ociCatScope.volumes, true);
  assert.deepEqual(ociCatScope.volume_ids, ['sr_acme_default_app']);
  assert.equal(ociCatScope.volumes_ro, true);
  assert.equal(ociCatScope.registry_pull, false);
  assert.equal(ociCatScope.registry_repos, undefined);
  assert.equal(ociCatScope.sysroot_ro, true);

  // B1b: OCI catalog volume claim WITH valid OCI registry ref includes BOTH volumes AND registry_pull/registry_repos.
  const ociBothScope = bootCloudScope(ociTarget, 'sr_acme_default_app', `registry.internal/acme/app@sha256:${'a'.repeat(64)}`);
  assert.equal(validStage0Scope(ociBothScope), true);
  assert.equal(ociBothScope.volumes, true);
  assert.deepEqual(ociBothScope.volume_ids, ['sr_acme_default_app']);
  assert.equal(ociBothScope.registry_pull, true);
  assert.deepEqual(ociBothScope.registry_repos, ['registry.internal/acme/app']);

  // B1c + R4-B1: OCI registry-only claim (no volume_id) pins org_id + sysroot_id + registry_pull + registry_repos.
  const ociRegOnly = bootCloudScope(ociTarget, null, `acme/app@sha256:${'b'.repeat(64)}`);
  assert.equal(validStage0Scope(ociRegOnly), true);
  assert.equal(ociRegOnly.volumes, false);
  assert.deepEqual(ociRegOnly.volume_ids, []);
  assert.equal(ociRegOnly.registry_pull, true);
  assert.deepEqual(ociRegOnly.registry_repos, ['acme/app']);
  assert.equal(ociRegOnly.org_id, 'org:acme');
  assert.equal(ociRegOnly.sysroot_id, 'sr:acme:default:app');
  assert.equal(ociCatScope.org_id, undefined);
  assert.equal(ociCatScope.sysroot_id, undefined);
  assert.equal(ociBothScope.org_id, undefined);
  assert.equal(ociBothScope.sysroot_id, undefined);

  // B1d: Unmaterialized OCI claim lacking both volume_id and valid OCI repo throws (fail closed).
  assert.throws(() => bootCloudScope(ociTarget, null, 'ddi:acme:app:1.0.0'), /no valid volume ID or image repository/i);

  // H11a: matchesBootScope MUST reject over-broad prior cloud_fs: true even when omitted from wanted!
  const priorBroad = {
    cloud_fs: true,
    volumes: true,
    volume_ids: ['vol-esp'],
    volumes_ro: true,
    sysroot_ro: true,
  };
  const minimalEspRo = {
    volumes: true,
    volume_ids: ['vol-esp'],
    volumes_ro: true,
    sysroot_ro: true,
  };
  assert.equal(matchesBootScope(priorBroad, minimalEspRo), false, 'H11: must NOT retain prior cloud_fs: true');
  assert.equal(
    matchesBootScope(
      { volumes: true, volume_ids: ['vol-esp'], volumes_ro: true, registry_pull: true, registry_repos: ['acme/app'], sysroot_ro: true },
      minimalEspRo,
    ),
    false,
    'H11: must NOT retain prior registry_pull: true',
  );
  assert.equal(
    matchesBootScope(
      { cloud_fs: false, volumes: true, volume_ids: ['vol-esp'], volumes_ro: true, sysroot_ro: true },
      minimalEspRo,
    ),
    true,
  );

  // H11b + R2-H13: mergeCloudEspBootScope unions distinct Cloud ESP volume ID across CowFS, OCI,
  // CloudFS, and local roots while pinning the Cloud ESP strictly read-only via `ro_volume_ids`
  // whenever `volumes_ro` is false!
  const cowfsRw = bootCloudScope(parseBootCmdline('root=cowfs:sr:acme:default:root rw'), 'sr_acme_default_root');
  const mergedCowfs = mergeCloudEspBootScope(cowfsRw, 'vol-cloud-esp');
  assert.deepEqual(mergedCowfs.volume_ids, ['sr_acme_default_root', 'vol-cloud-esp']);
  assert.equal(mergedCowfs.volumes_ro, false);
  assert.deepEqual(mergedCowfs.ro_volume_ids, ['vol-cloud-esp'], 'R2-H13: distinct Cloud ESP must be pinned in ro_volume_ids');
  assert.equal(validStage0Scope(mergedCowfs), true);
  assert.equal(
    matchesBootScope(
      { cloud_fs: false, volumes: true, volume_ids: ['sr_acme_default_root', 'vol-cloud-esp'], volumes_ro: false, sysroot_ro: false },
      mergedCowfs,
    ),
    false,
    'R2-H13: prior scope without ro_volume_ids must NOT satisfy merged ESP-RO scope',
  );
  assert.equal(
    matchesBootScope(
      { cloud_fs: false, volumes: true, volume_ids: ['vol-cloud-esp', 'sr_acme_default_root'], ro_volume_ids: ['vol-cloud-esp'], volumes_ro: false, sysroot_ro: false },
      mergedCowfs,
    ),
    true,
  );
  assert.equal(
    validStage0Scope({ volumes: true, volume_ids: ['sr_acme_default_root'], ro_volume_ids: ['vol-not-listed'], volumes_ro: false, sysroot_ro: false }),
    false,
    'R2-H13: ro_volume_ids outside volume_ids must be rejected',
  );
  assert.equal(
    validStage0Scope({ volumes: true, volume_ids: ['vol-esp'], ro_volume_ids: ['vol-esp', 'vol-esp'], volumes_ro: false, sysroot_ro: false }),
    false,
    'R2-H13: duplicate ro_volume_ids must be rejected',
  );
  assert.equal(
    validStage0Scope({ volumes: false, volume_ids: [], ro_volume_ids: ['vol-esp'], volumes_ro: false, sysroot_ro: false }),
    true,
    'R4-H11: standalone ro_volume_ids write-denial list with volumes:false and empty volume_ids must be permitted',
  );
  assert.equal(
    validStage0Scope({ volumes: false, volume_ids: ['vol-esp'], ro_volume_ids: ['vol-esp'], volumes_ro: false, sysroot_ro: false }),
    false,
    'R4-H11: ro_volume_ids with volumes:false and non-empty volume_ids must be rejected',
  );
  assert.equal(
    validStage0Scope({ volumes: false, volume_ids: [], ro_volume_ids: ['vol-esp', 'vol-esp'], volumes_ro: false, sysroot_ro: false }),
    false,
    'R4-H11: duplicate standalone ro_volume_ids must be rejected',
  );
  assert.equal(
    matchesBootScope(
      { volumes: false, volume_ids: [], ro_volume_ids: ['vol-esp'], volumes_ro: false, sysroot_ro: false },
      { volumes: false, volume_ids: [], volumes_ro: false, sysroot_ro: false },
    ),
    false,
    'R4-H11: matchesBootScope must distinguish standalone ro_volume_ids from empty denial list',
  );
  const mergedSame = mergeCloudEspBootScope(cowfsRw, 'sr_acme_default_root');
  assert.deepEqual(mergedSame.volume_ids, ['sr_acme_default_root']);
  assert.deepEqual(mergedSame.ro_volume_ids, ['sr_acme_default_root'], 'R2-H13: ESP volume stays pinned RO even if equal to root volume');
  const mergedOci = mergeCloudEspBootScope(ociCatScope, 'vol-cloud-esp');
  assert.deepEqual(mergedOci.volume_ids, ['sr_acme_default_app', 'vol-cloud-esp']);
  assert.equal(mergedOci.volumes_ro, true);
  assert.equal(mergedOci.ro_volume_ids, undefined);
  const mergedCloudfs = mergeCloudEspBootScope(bootCloudScope(parseBootCmdline('root=cloudfs:default rw')), 'vol-cloud-esp');
  assert.equal(mergedCloudfs.cloud_fs, true);
  assert.equal(mergedCloudfs.volumes, true);
  assert.deepEqual(mergedCloudfs.volume_ids, ['vol-cloud-esp']);
  assert.equal(mergedCloudfs.volumes_ro, true);
  assert.equal(mergedCloudfs.ro_volume_ids, undefined);
  const mergedLocal = mergeCloudEspBootScope(null, 'vol-cloud-esp');
  assert.deepEqual(mergedLocal.volume_ids, ['vol-cloud-esp']);
  assert.equal(mergedLocal.cloud_fs, false);
  assert.equal(mergedLocal.volumes_ro, true);
  assert.equal(mergedLocal.ro_volume_ids, undefined);

  // R2-B2 static parity check: stage0-menu.js forwards cloudVolumeId, cloudTenant, and cloudCatalogId for OCI sysroots.
  const stage0MenuSrc = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  const ociMenuBlock = stage0MenuSrc.slice(
    stage0MenuSrc.indexOf("sysroot?.backing === 'oci'"),
    stage0MenuSrc.indexOf("kernelPort().request('stage0_boot'"),
  );
  assert.ok(ociMenuBlock.includes('payload.cloudImageRef = sysroot.image_ref'), 'R2-B2: menu must pass cloudImageRef');
  assert.ok(ociMenuBlock.includes('payload.cloudVolumeId = sysroot.volume_id'), 'R2-B2: menu must pass cloudVolumeId');
  assert.ok(ociMenuBlock.includes('payload.cloudTenant = sysroot.tenant'), 'R2-B2: menu must pass cloudTenant');
  assert.ok(ociMenuBlock.includes('payload.cloudCatalogId = sysroot.catalog_id'), 'R2-B2: menu must pass cloudCatalogId');

  // --- 2. H1: Embedded official_public ColdRootDelegationV4 restricted strictly to os.catalog.ddi.v4 ---
  const authJsMod = await import(pathToFileURL(join(DIST_DIR, 'pqc-auth.js')).href);
  const authWasmBytes = await readFile(join(DIST_DIR, 'pqc_auth_bg.wasm'));
  authJsMod.initSync({ module: authWasmBytes });

  const {
    SIGNING_DOMAIN_CATALOG_DDI_V4,
    SIGNING_DOMAIN_DELEGATION_V4,
    SIGNING_DOMAIN_OCI_ARTIFACT_V4,
    verifyDualSignatureV4: releaseVerifyDualV4,
  } = await import('../web/release.js');
  const {
    pqcCatalogDdiV4Transcript,
    pqcDelegationV4Transcript,
  } = await import('../web/pqc-auth-client.js');

  const coldRoot = JSON.parse(authJsMod.wasm_generate_publisher_key_offline());
  const coldBundle = new Uint8Array(Buffer.from(coldRoot.offline_bundle_b64, 'base64url'));
  const delegate = JSON.parse(authJsMod.wasm_generate_publisher_key_offline());
  const delBundle = new Uint8Array(Buffer.from(delegate.offline_bundle_b64, 'base64url'));
  try {
    const delPayload = {
      version: 4,
      delegation_id: 'del-h1-official',
      scope: 'official_public',
      publisher: 'root',
      publisher_key_id: 'pk:root:catalog',
      key_epoch: 1,
      ml_dsa_87_pk_b64: delegate.ml_dsa_87_pk_b64,
      dsa_kid_hex: delegate.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: delegate.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: delegate.slh_kid_hex,
      not_before: 1700000000,
      expires_at: 2000000000,
      revocation_seq: 4,
    };
    const delTx = pqcDelegationV4Transcript(
      delPayload,
      new Uint8Array(Buffer.from(delegate.ml_dsa_87_pk_b64, 'base64url')),
      new Uint8Array(Buffer.from(delegate.slh_dsa_sha2_256s_pk_b64, 'base64url')),
    );
    const delRootSigs = JSON.parse(authJsMod.wasm_sign_publisher_dual(coldBundle.slice(), delTx, SIGNING_DOMAIN_DELEGATION_V4));
    const signedDel = {
      delegation: delPayload,
      signature: {
        version: 4,
        domain: SIGNING_DOMAIN_DELEGATION_V4,
        mldsa: { format: 'os.signature', version: 4, alg: ALG_ML_DSA_87, key: coldRoot.dsa_kid_hex, signature: delRootSigs.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: ALG_SLH_DSA_SHA2_256S, key: coldRoot.slh_kid_hex, signature: delRootSigs.slh_dsa_sha2_256s_sig_b64 },
      },
    };
    const delegatedTrust = {
      format: 'os.trust',
      version: 4,
      epoch: 1,
      min_release_seq: 1,
      root_mldsa_keys: { [coldRoot.dsa_kid_hex]: { alg: ALG_ML_DSA_87, public_key: coldRoot.ml_dsa_87_pk_b64 } },
      root_slh_keys: { [coldRoot.slh_kid_hex]: { alg: ALG_SLH_DSA_SHA2_256S, public_key: coldRoot.slh_dsa_sha2_256s_pk_b64 } },
      release_keys: {},
      release_slh_keys: {},
      revoked: [],
      min_delegation_revocation_seq: 1,
      revoked_delegations: [],
      delegations: [signedDel],
    };
    const makeDelSig = (domain, bytes) => {
      const s = JSON.parse(authJsMod.wasm_sign_publisher_dual(delBundle.slice(), bytes, domain));
      return {
        version: 4,
        domain,
        mldsa: { format: 'os.signature', version: 4, alg: ALG_ML_DSA_87, key: delegate.dsa_kid_hex, signature: s.ml_dsa_87_sig_b64 },
        slh: { format: 'os.signature', version: 4, alg: ALG_SLH_DSA_SHA2_256S, key: delegate.slh_kid_hex, signature: s.slh_dsa_sha2_256s_sig_b64 },
      };
    };
    const rawMsg = new TextEncoder().encode('{"unscoped":"artifact"}');
    const nowSec = 1760000000;
    for (const domain of [
      SIGNING_DOMAIN_RELEASE_V4,
      SIGNING_DOMAIN_IMAGE_V4,
      SIGNING_DOMAIN_KERNEL_V4,
      SIGNING_DOMAIN_OCI_ARTIFACT_V4,
    ]) {
      const sigObj = makeDelSig(domain, rawMsg);
      assert.throws(
        () => releaseVerifyDualV4(domain, rawMsg, sigObj, delegatedTrust, pqc, { nowSec, allowDelegations: true }),
        /restricted strictly to os\.catalog\.ddi\.v4/,
        `H1 (release.js): must reject official_public delegation on ${domain}`,
      );
      await assert.rejects(
        () => verifyDualSignatureV4(domain, rawMsg, sigObj, delegatedTrust, { pqc, nowSec, allowDelegations: true }),
        /restricted strictly to os\.catalog\.ddi\.v4/,
        `H1 (offline-installer.js): must reject official_public delegation on ${domain}`,
      );
    }

    // Arbitrary non-transcript bytes under os.catalog.ddi.v4 must also be rejected!
    const badCatSig = makeDelSig(SIGNING_DOMAIN_CATALOG_DDI_V4, rawMsg);
    assert.throws(
      () => releaseVerifyDualV4(SIGNING_DOMAIN_CATALOG_DDI_V4, rawMsg, badCatSig, delegatedTrust, pqc, { nowSec, allowDelegations: true }),
      /canonical 11-field os\.catalog\.ddi\.v4 transcript/,
    );
    await assert.rejects(
      () => verifyDualSignatureV4(SIGNING_DOMAIN_CATALOG_DDI_V4, rawMsg, badCatSig, delegatedTrust, { pqc, nowSec, allowDelegations: true }),
      /canonical 11-field os\.catalog\.ddi\.v4 transcript/,
    );

    // Valid canonical 11-field os.catalog.ddi.v4 transcript matching delegation IS accepted in both modules!
    const offManifest = {
      schema_version: 4,
      publisher: 'root',
      scope: 'official_public',
      kind: 'rootfs',
      slug: 'os-official',
      version: '4.1.0',
      publisher_key_id: 'pk:root:catalog',
      key_epoch: 1,
      root_digest_sha384: 'f'.repeat(96),
      encryption_mode: 'public_unencrypted',
    };
    const offManifestJson = JSON.stringify(offManifest);
    const offShaRaw = new Uint8Array(createHash('sha384').update(offManifestJson, 'utf8').digest());
    const offTx = pqcCatalogDdiV4Transcript(offManifest, offShaRaw);
    const offDualSig = makeDelSig(SIGNING_DOMAIN_CATALOG_DDI_V4, offTx);
    assert.equal(
      releaseVerifyDualV4(SIGNING_DOMAIN_CATALOG_DDI_V4, offTx, offDualSig, delegatedTrust, pqc, { nowSec }).delegationId,
      'del-h1-official',
    );
    assert.equal(
      (await verifyDualSignatureV4(SIGNING_DOMAIN_CATALOG_DDI_V4, offTx, offDualSig, delegatedTrust, { pqc, nowSec })).delegationId,
      'del-h1-official',
    );

    // --- 3. Real compiled web/kernel/client.js VM Worker tests for H11, H13, H14, H15, H16, H17 ---
    const esbuildMod = await loadEsbuild();
    const realJsSha = createHash('sha384').update(PQC_JS_BYTES).digest('hex');
    const realWasmSha = createHash('sha384').update(PQC_WASM_BYTES).digest('hex');
    const built = await esbuildMod.build({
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
    const rawIife = built.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
    const closeIdx = rawIife.lastIndexOf('})();');
    assert.ok(closeIdx > 0, 'esbuild IIFE must end with })();');
    const instrumentedCode = `${rawIife.slice(0, closeIdx)}
self.__r2Test = {
  setKernel: k => { kernel = k; self.kernel = k; starting = Promise.resolve(); stage0ReadyResolve(); },
  deferStage0Ready: () => { stage0Ready = newStage0Ready(); },
  resolveStage0Ready: () => { stage0ReadyResolve(); },
  setTrustJson: j => { bootOptsCached = { trustJson: j }; },
  getCloudEsps: () => [...stage0CloudEsps.keys()],
  clearEsps: () => clearStage0CloudEsps(),
  lockVault: () => vaultHost.zeroizeCustody({ bumpLockEpoch: true }),
  prepareCloudForCmdline: (c, ch, e) => prepareCloudForCmdline(c, ch, e),
  invokePortalVerify: async (action, argOverrides = {}) => {
    const reqId = 9001;
    login = {
      epoch: 1,
      current: () => ({ connected: true, session: { id: 'sess-r2', uid: 1000, generation: 1 } }),
    };
    const sess = guiSession();
    const binding = {
      pid: 55,
      endpoint: 1,
      uid: 1000,
      session: 'sess-r2',
      loginGeneration: 1,
      isSettings: true,
      isMounts: false,
      cloudAccess: true,
    };
    guiPortals.set(reqId, {
      request: reqId,
      surface: 1,
      pid: 55,
      endpoint: 1,
      kind: 'account',
      action: { action: 'verify_catalog', ...action },
      session: sess,
      isSettings: true,
      isMounts: false,
      cloudAccess: true,
      cloudSessionGen: portalCloudMint.getSessionGen(),
      selfSignOutGen: null,
    });
    const origBinding = kernel.gui_surface_binding;
    kernel.gui_surface_binding = () => JSON.stringify(binding);
    try {
      return await dispatch({
        type: 'portal_verify_catalog',
        args: {
          portalRequest: reqId,
          scope: action.scope ?? null,
          kind: action.kind ?? null,
          org: action.org ?? null,
          targetScopeOrg: action.target_scope_org ?? null,
          includeRevoked: Boolean(action.include_revoked),
          expectedUid: action.expected_uid ?? null,
          ...argOverrides,
        },
      }, 1, 1);
    } finally {
      kernel.gui_surface_binding = origBinding;
      guiPortals.delete(reqId);
    }
  },
};
})();`;

    let fetchImpl = async () => new Response('{}', { status: 404 });
    let cloudState = {
      signed_in: true,
      cloud_user: 'alice',
      cloud_uid: 1000,
      scope: { cloud_fs: true, volumes: true, volume_ids: ['vol-esp'], volumes_ro: true, sysroot_ro: true },
    };
    const signInScopes = [];
    let signOutCalls = 0;
    let signInGate = null;
    let inspectGate = null;
    let inspectCalls = 0;

    const mockKernel = {
      cloud_status: () => JSON.stringify(cloudState),
      cloud_sign_in: async (user, uid, _gid, _groups, scopeJson) => {
        const parsedScope = JSON.parse(scopeJson);
        signInScopes.push(parsedScope);
        if (signInGate) await signInGate(parsedScope);
        cloudState = { signed_in: true, cloud_user: user, cloud_uid: uid, scope: parsedScope };
        return JSON.stringify(cloudState);
      },
      cloud_sign_out: async () => {
        signOutCalls += 1;
        cloudState = { signed_in: false };
        return JSON.stringify(cloudState);
      },
      cloud_mint_portal_auth: async () => JSON.stringify({
        ok: true,
        token: 'tok-r2',
        instance_id: 'inst-r2',
        uid: 1000,
      }),
      stage0_inspect_cloud_esp: async (tenant, volumeId) => {
        inspectCalls += 1;
        if (inspectGate) await inspectGate(volumeId);
        return JSON.stringify({
          entries: [{ id: 'os-cloud.conf', qualified_id: `cloud:${tenant}/${volumeId}/os-cloud.conf`, source: { kind: 'cloud', tenant, volume_id: volumeId }, options: ['root=local'] }],
        });
      },
      gui_session_id: () => 1,
      gui_endpoint_live: () => true,
      clear_volume_key_material: () => {},
    };

    const blobMap = new Map();
    let blobSeq = 0;
    const pendingRpc = new Map();
    let rpcSeq = 0;
    class VmURL extends URL {}
    VmURL.createObjectURL = b => {
      const u = `blob:r2-${++blobSeq}`;
      blobMap.set(u, b);
      return u;
    };
    VmURL.revokeObjectURL = u => blobMap.delete(u);
    const sandbox = {
      location: new URL('http://localhost/assets/client-kernel.js'),
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      Headers,
      Request,
      Response,
      URL: VmURL,
      URLSearchParams,
      AbortController,
      Blob,
      Uint8Array,
      Int8Array,
      ArrayBuffer,
      DataView,
      FinalizationRegistry,
      BroadcastChannel: undefined,
      console,
      setTimeout,
      clearTimeout,
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      navigator: { onLine: true },
      importScripts() {},
      fetch: async (url, init) => {
        const s = String(url);
        if (s.includes('pqc-verify.js')) return new Response(PQC_JS_BYTES, { status: 200 });
        if (s.includes('pqc_verify_bg.wasm')) return new Response(PQC_WASM_BYTES, { status: 200 });
        return await fetchImpl(s, init);
      },
      postMessage: msg => {
        const w = pendingRpc.get(msg?.id);
        if (w) {
          pendingRpc.delete(msg.id);
          if (msg.err) w.reject(Object.assign(new Error(msg.err.detail || msg.err.message || 'err'), msg.err));
          else w.resolve(msg.ok);
        }
      },
      __vmDynamicImport: async spec => {
        if (String(spec).startsWith('blob:')) {
          const b = blobMap.get(String(spec));
          const buf = Buffer.from(await b.arrayBuffer());
          return import(`data:text/javascript;base64,${buf.toString('base64')}`);
        }
        throw new Error(`unexpected dynamic import: ${spec}`);
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(instrumentedCode, sandbox, { filename: 'client-r2-test.js' });
    const sendStage0 = (type, args) => new Promise((resolve, reject) => {
      const id = ++rpcSeq;
      pendingRpc.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    sandbox.__r2Test.setKernel(mockKernel);

    // H11 in live client.js: prior cloud_fs: true MUST trigger re-sign-in with exact minimal RO scope!
    fetchImpl = async url => {
      if (url === '/api/cloud/context') {
        return new Response(JSON.stringify({ signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [], sysroots: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    await sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-esp' });
    assert.equal(signInScopes.length, 1, 'H11: must re-sign-in instead of reusing over-broad cloud_fs: true scope');
    assert.equal(signInScopes[0].cloud_fs, false);
    assert.deepEqual(signInScopes[0].volume_ids, ['vol-esp']);
    assert.equal(signInScopes[0].volumes_ro, true);
    const getCloudEsps = () => [...sandbox.__r2Test.getCloudEsps()];
    assert.deepEqual(getCloudEsps(), ['org-acme/vol-esp']);

    // H11 + R2-H13 in live client.js: prepareCloudForCmdline unions distinct Cloud ESP + Cloud root
    // volume IDs AND pins the Cloud ESP strictly read-only in `ro_volume_ids`!
    signInScopes.length = 0;
    await sandbox.__r2Test.prepareCloudForCmdline(
      'root=cowfs:sr:acme:default:root rw',
      {},
      { cloudEspVolumeId: 'vol-esp' },
    );
    assert.equal(signInScopes.length, 1);
    assert.deepEqual(signInScopes[0].volume_ids, ['sr_acme_default_root', 'vol-esp']);
    assert.equal(signInScopes[0].volumes_ro, false);
    assert.deepEqual(signInScopes[0].ro_volume_ids, ['vol-esp'], 'R2-H13: live union must pin Cloud ESP via ro_volume_ids');

    // R2-B2 in live client.js: volume-only OCI claim passed ONLY `cloudImageRef: 'ddi:...'` MUST fetch
    // `/api/cloud/context`, resolve authoritative `volume_id`/`tenant`/`catalog_id`, and mint RO volume scope!
    signInScopes.length = 0;
    cloudState = { signed_in: false };
    let ctxFetchCount = 0;
    fetchImpl = async url => {
      if (url === '/api/cloud/context') {
        ctxFetchCount += 1;
        return new Response(JSON.stringify({
          signed_in: true,
          username: 'alice',
          uid: 1000,
          gid: 1000,
          groups: [],
          sysroots: [{
            backing: 'oci',
            org_slug: 'acme',
            namespace_slug: 'default',
            slug: 'app',
            tenant: 'org-acme',
            volume_id: 'sr_acme_default_app',
            image_ref: 'ddi:official_public:os-base:4.0.0',
            catalog_id: 'ddi:official_public:os-base:4.0.0',
          }],
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const b2Meta = await sandbox.__r2Test.prepareCloudForCmdline(
      'root=oci:sr:acme:default:app ro',
      { cloudImageRef: 'ddi:official_public:os-base:4.0.0' },
      null,
    );
    assert.equal(ctxFetchCount, 1, 'R2-B2: must query /api/cloud/context before rejecting ddi: image_ref');
    assert.equal(b2Meta.failure, undefined, `R2-B2: unexpected failure: ${JSON.stringify(b2Meta.failure)}`);
    assert.equal(b2Meta.cloudVolumeId, 'sr_acme_default_app');
    assert.equal(b2Meta.cloudTenant, 'org-acme');
    assert.equal(b2Meta.cloudImageRef, 'ddi:official_public:os-base:4.0.0');
    assert.equal(b2Meta.cloudCatalogId, 'ddi:official_public:os-base:4.0.0');
    assert.equal(signInScopes.length, 1);
    assert.equal(signInScopes[0].volumes, true);
    assert.deepEqual(signInScopes[0].volume_ids, ['sr_acme_default_app']);
    assert.equal(signInScopes[0].volumes_ro, true);
    assert.equal(signInScopes[0].registry_pull, false);

    // R2-B2 negative: unmaterialized OCI claim (ddi:... + volume_id: null) fails closed AFTER querying /api/cloud/context.
    ctxFetchCount = 0;
    fetchImpl = async url => {
      if (url === '/api/cloud/context') {
        ctxFetchCount += 1;
        return new Response(JSON.stringify({
          signed_in: true,
          username: 'alice',
          uid: 1000,
          gid: 1000,
          groups: [],
          sysroots: [{
            backing: 'oci',
            org_slug: 'acme',
            namespace_slug: 'default',
            slug: 'unmat',
            tenant: null,
            volume_id: null,
            image_ref: 'ddi:acme:unmat:1.0.0',
          }],
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const b2Unmat = await sandbox.__r2Test.prepareCloudForCmdline(
      'root=oci:sr:acme:default:unmat ro',
      { cloudImageRef: 'ddi:acme:unmat:1.0.0' },
      null,
    );
    assert.equal(ctxFetchCount, 1, 'R2-B2: unmaterialized ddi: must still query /api/cloud/context first');
    assert.equal(b2Unmat.failure?.kind, 'not_bootable');

    // R2-B2 negative: caller-supplied cloudVolumeId for registry-only sysroot (sr.volume_id == null) fails closed.
    const b2Conflict = await sandbox.__r2Test.prepareCloudForCmdline(
      'root=oci:sr:acme:default:unmat ro',
      { cloudVolumeId: 'vol-spoofed', cloudTenant: 'org-acme' },
      null,
    );
    assert.equal(b2Conflict.failure?.kind, 'volume_missing');

    // R2-H14 pre-stage0Ready fence: epochs captured synchronously BEFORE `await stage0Ready`!
    cloudState = { signed_in: false };
    signInScopes.length = 0;
    inspectCalls = 0;
    ctxFetchCount = 0;
    fetchImpl = async () => {
      ctxFetchCount += 1;
      return new Response(JSON.stringify({ signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [] }), { status: 200 });
    };
    sandbox.__r2Test.deferStage0Ready();
    const pPreReadyClear = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-preready-clear' });
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    const pPreReadyLock = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-preready-lock' });
    sandbox.__r2Test.lockVault();
    sandbox.__r2Test.resolveStage0Ready();
    await assert.rejects(pPreReadyClear, err => err?.errno === 'ESTALE');
    await assert.rejects(pPreReadyLock, err => err?.errno === 'ESTALE');
    assert.equal(ctxFetchCount, 0, 'R2-H14: pre-stage0Ready clear/lock must abort before /api/cloud/context');
    assert.equal(signInScopes.length, 0, 'R2-H14: pre-stage0Ready clear/lock must abort before cloud_sign_in');
    assert.equal(inspectCalls, 0);
    assert.equal(cloudState.signed_in, false);
    assert.deepEqual(getCloudEsps(), []);

    // H17a: `{ clear: true }` during fetch('/api/cloud/context') aborts BEFORE cloud_sign_in & leaves cache empty!
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    cloudState = { signed_in: false };
    signInScopes.length = 0;
    let releaseCtx;
    fetchImpl = async () => {
      await new Promise(r => { releaseCtx = r; });
      return new Response(JSON.stringify({ signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [] }), { status: 200 });
    };
    const pCtxRace = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-stale-ctx' });
    await new Promise(r => setTimeout(r, 10));
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    releaseCtx();
    await assert.rejects(pCtxRace, err => err?.errno === 'ESTALE');
    assert.equal(signInScopes.length, 0, 'H17: stale load cleared during /context must NOT call cloud_sign_in');
    assert.equal(cloudState.signed_in, false);
    assert.deepEqual(getCloudEsps(), []);

    // H17b + R2-H14: vault lock during kernel.cloud_sign_in rolls back stale transient kernel session!
    inspectCalls = 0;
    signOutCalls = 0;
    let releaseSignIn;
    fetchImpl = async () => new Response(JSON.stringify({ signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [] }), { status: 200 });
    signInGate = () => new Promise(r => { releaseSignIn = r; });
    const pLockRace = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-stale-lock' });
    await new Promise(r => setTimeout(r, 10));
    sandbox.__r2Test.lockVault();
    releaseSignIn();
    signInGate = null;
    await assert.rejects(pLockRace, err => err?.errno === 'ESTALE');
    assert.equal(inspectCalls, 0, 'H17: vault lock during cloud_sign_in must skip stage0_inspect_cloud_esp');
    assert.equal(signOutCalls, 1, 'R2-H14: vault lock during cloud_sign_in MUST revoke/sign out stale transient session');
    assert.equal(cloudState.signed_in, false, 'R2-H14: kernel must NOT remain signed in after mid-flight vault lock');
    assert.deepEqual(getCloudEsps(), []);

    // R2-H14: `{ clear: true }` during kernel.cloud_sign_in also rolls back stale transient kernel session!
    signOutCalls = 0;
    let releaseClearSignIn;
    signInGate = () => new Promise(r => { releaseClearSignIn = r; });
    const pClearSignInRace = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-stale-clear' });
    await new Promise(r => setTimeout(r, 10));
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    releaseClearSignIn();
    signInGate = null;
    await assert.rejects(pClearSignInRace, err => err?.errno === 'ESTALE');
    assert.equal(signOutCalls, 1, 'R2-H14: clear during cloud_sign_in MUST roll back stale transient session');
    assert.equal(cloudState.signed_in, false);
    assert.deepEqual(getCloudEsps(), []);

    // R2-H14: stale sign-in replaced by a newer load (vol-new) must NOT sign out vol-new!
    signOutCalls = 0;
    let releaseOldSignIn;
    signInGate = sc => (sc.volume_ids?.[0] === 'vol-old' ? new Promise(r => { releaseOldSignIn = r; }) : Promise.resolve());
    const pOld = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-old' });
    await new Promise(r => setTimeout(r, 10));
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    const pNew = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-new' });
    await pNew;
    // If pOld finishes first without clobbering (simulate non-clobbering guard check via post scope reset):
    releaseOldSignIn();
    signInGate = null;
    await assert.rejects(pOld, err => err?.errno === 'ESTALE');
    // pOld actually clobbered cloudState with vol-old because mockKernel is not mutex-ordered, so R2-H14
    // detects the clobber and fails closed by signing out stale vol-old rather than leaving stale vol-old live!
    assert.notDeepEqual(cloudState.scope?.volume_ids, ['vol-old'], 'R2-H14: stale vol-old scope must NEVER remain active');

    // H17c: clear + newer load during slow stage0_inspect_cloud_esp discards stale load WITHOUT wiping newer entry!
    let releaseSlowInspect;
    cloudState = { signed_in: true, cloud_user: 'alice', cloud_uid: 1000, scope: { cloud_fs: false, volumes: true, volume_ids: ['vol-a'], volumes_ro: true, sysroot_ro: true } };
    inspectGate = vol => (vol === 'vol-a' ? new Promise(r => { releaseSlowInspect = r; }) : Promise.resolve());
    const pSlow = sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-a' });
    await new Promise(r => setTimeout(r, 10));
    await sendStage0('stage0_load_cloud_esp', { clear: true });
    await sendStage0('stage0_load_cloud_esp', { tenant: 'org-acme', volumeId: 'vol-b' });
    releaseSlowInspect();
    inspectGate = null;
    await assert.rejects(pSlow, err => err?.errno === 'ESTALE');
    assert.deepEqual(getCloudEsps(), ['org-acme/vol-b']);

    // --- 4. Live client.js portal_verify_catalog tests for H13, H14, H15, H16 ---
    const trustJson = JSON.stringify(delegatedTrust);
    const trustSha = createHash('sha384').update(trustJson, 'utf8').digest('hex');
    sandbox.__r2Test.setTrustJson(trustJson);

    const orgAlphaManifest = {
      schema_version: 4,
      publisher: 'org:alpha',
      scope: 'org',
      kind: 'rootfs',
      slug: 'svc',
      version: '1.0.0',
      publisher_key_id: 'pk:alpha:1',
      key_epoch: 1,
      root_digest_sha384: 'c'.repeat(96),
      encryption_mode: 'encrypted',
      tenant: 'org-alpha',
      volume_id: 'vol_alpha_svc',
    };
    const alphaMJson = JSON.stringify(orgAlphaManifest);
    const alphaShaRaw = new Uint8Array(createHash('sha384').update(alphaMJson, 'utf8').digest());
    const alphaSigs = JSON.parse(
      authJsMod.wasm_sign_publisher_dual(delBundle.slice(), pqcCatalogDdiV4Transcript(orgAlphaManifest, alphaShaRaw), SIGNING_DOMAIN_CATALOG_DDI_V4),
    );
    const alphaItem = {
      id: 'ddi:alpha:svc:1.0.0',
      ...orgAlphaManifest,
      publisher_org_id: 'org:alpha',
      manifest_json: alphaMJson,
      manifest_sha384: Buffer.from(alphaShaRaw).toString('hex'),
      mldsa_sig_b64: alphaSigs.ml_dsa_87_sig_b64,
      slh_sig_b64: alphaSigs.slh_dsa_sha2_256s_sig_b64,
      revoked: false,
      revoked_at: null,
    };
    const spoofedAlpha = { ...alphaItem, volume_id: 'vol_hijacked' };
    const alphaPinInBeta = {
      id: 'pin-in-beta',
      scope_org_id: 'org:beta',
      subject_org_id: 'org:alpha',
      publisher_key_id: 'pk:alpha:1',
      ml_dsa_87_pk_b64: delegate.ml_dsa_87_pk_b64,
      dsa_kid_hex: delegate.dsa_kid_hex,
      slh_dsa_sha2_256s_pk_b64: delegate.slh_dsa_sha2_256s_pk_b64,
      slh_kid_hex: delegate.slh_kid_hex,
      revoked_at: null,
    };
    const alphaPinInAlpha = { ...alphaPinInBeta, id: 'pin-in-alpha', scope_org_id: 'org:alpha' };
    const offItem = {
      id: 'ddi:official_public:os-official:4.1.0',
      ...offManifest,
      publisher_org_id: 'official:root',
      manifest_json: offManifestJson,
      manifest_sha384: Buffer.from(offShaRaw).toString('hex'),
      mldsa_sig_b64: offDualSig.mldsa.signature,
      slh_sig_b64: offDualSig.slh.signature,
      delegation_id: 'del-h1-official',
      revoked: false,
      revoked_at: null,
    };

    // H16a: HTTP 500 on /api/cloud/trust/delegations MUST fail closed even with embedded delegation in localTrust!
    // H14: Org B pinning Org A MUST NOT verify Org A!
    // H13: Spoofed outer volume_id MUST be marked invalid with volume_id stripped to null!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) {
        return new Response(JSON.stringify({ items: [offItem, alphaItem, spoofedAlpha] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/publisher-pins?scope_org=alpha') {
        // Server maliciously or cross-scope returns a pin whose scope_org_id is org:beta!
        return new Response(JSON.stringify({ scope_org_id: 'org:alpha', pins: [alphaPinInBeta] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify({ error: 'internal error' }), { status: 500 });
      }
      return new Response('{}', { status: 404 });
    };
    const r500 = await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 });
    assert.equal(r500.http_status, 200);
    const b500 = JSON.parse(r500.body_json);
    assert.equal(b500.items[0].verification.status, 'unpinned', 'H16: HTTP 500 on delegations must fail closed');
    assert.match(b500.delegations_error || '', /HTTP 500/);
    assert.equal(b500.items[1].verification.status, 'unpinned', 'H14: org:beta pin must NOT verify org:alpha');
    assert.equal(b500.items[2].verification.status, 'invalid', 'H13: spoofed outer volume_id must fail closed as invalid');
    assert.equal(b500.items[2].volume_id, null);

    // H16b: Network throw on /api/cloud/trust/delegations also fails closed!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') throw new Error('ECONNRESET');
      return new Response('{}', { status: 404 });
    };
    const rNet = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rNet.items[0].verification.status, 'unpinned', 'H16: network error on delegations must fail closed');
    assert.match(rNet.delegations_error || '', /ECONNRESET/);

    // H15: Remote delegation row with mismatched outer delegation_id vs inner signed delegation is rejected!
    const trustWithoutDel = JSON.stringify({ ...delegatedTrust, delegations: [] });
    const trustWithoutDelSha = createHash('sha384').update(trustWithoutDel, 'utf8').digest('hex');
    sandbox.__r2Test.setTrustJson(trustWithoutDel);
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) {
        return new Response(JSON.stringify({ items: [{ ...offItem, delegation_id: 'del-spoofed-outer' }, alphaItem] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/publisher-pins?scope_org=alpha') {
        return new Response(JSON.stringify({ scope_org_id: 'org:alpha', pins: [alphaPinInAlpha] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify({
          anchor_trust_sha384: trustWithoutDelSha,
          pinned_trust_sha384: trustWithoutDelSha,
          trust_sha384: trustWithoutDelSha,
          trust_epoch: 1,
          revoked_keys: [],
          min_delegation_revocation_seq: 1,
          revoked_delegations: [],
          rotations: [],
          delegations: [{
            delegation_id: 'del-spoofed-outer',
            scope: 'official_public',
            publisher: 'root',
            publisher_key_id: 'pk:root:catalog',
            key_epoch: 1,
            dsa_kid_hex: delegate.dsa_kid_hex,
            slh_kid_hex: delegate.slh_kid_hex,
            trust_sha384: trustWithoutDelSha,
            delegation_json: JSON.stringify(signedDel),
            revoked_at: null,
          }],
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rH15 = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rH15.items[0].verification.status, 'invalid', 'H15: mismatched outer/inner delegation_id must fail closed');
    assert.equal(rH15.items[1].verification.status, 'verified', 'H14: matching org:alpha pin verifies org:alpha item');
    assert.equal(rH15.items[1].verification.scope_org_id, 'org:alpha');
    assert.equal(rH15.items[1].volume_id, 'vol_alpha_svc');

    // Happy-path HTTP 200 revocation check verifies embedded delegation, and remote revocation revokes it!
    sandbox.__r2Test.setTrustJson(trustJson);
    const makeDelSnap = (overrides = {}) => ({
      anchor_trust_sha384: trustSha,
      pinned_trust_sha384: trustSha,
      trust_sha384: trustSha,
      trust_epoch: 1,
      revoked_keys: [],
      min_delegation_revocation_seq: 1,
      revoked_delegations: [],
      rotations: [],
      delegations: [],
      ...overrides,
    });
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap()), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rOk = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rOk.items[0].verification.status, 'verified');
    assert.equal(rOk.items[0].delegation_id, 'del-h1-official');

    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap({ revoked_delegations: ['del-h1-official'] })), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rRev = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rRev.items[0].verification.status, 'invalid', 'remote revocation of embedded delegation must reject');

    // R2-H15: Explicit consuming `target_scope_org` overrides browse filter `org` and `manifest.publisher`!
    const seenUrls = [];
    fetchImpl = async url => {
      seenUrls.push(url);
      if (url === '/api/cloud/catalog?org=alpha') {
        return new Response(JSON.stringify({ items: [alphaItem] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/publisher-pins?scope_org=alpha') {
        return new Response(JSON.stringify({ scope_org_id: 'org:alpha', pins: [alphaPinInAlpha] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/publisher-pins?scope_org=beta') {
        return new Response(JSON.stringify({ scope_org_id: 'org:beta', pins: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rH15Unpinned = JSON.parse(
      (await sandbox.__r2Test.invokePortalVerify({ org: 'alpha', target_scope_org: 'beta', expected_uid: 1000 })).body_json,
    );
    assert.equal(rH15Unpinned.items[0].verification.status, 'unpinned', 'R2-H15: org:alpha pin must NOT verify when target_scope_org is beta');
    assert.equal(rH15Unpinned.items[0].verification.scope_org_id, 'org:beta');
    assert.ok(seenUrls.includes('/api/cloud/catalog?org=alpha'), 'R2-H15: catalog query keeps browse filter org=alpha');
    assert.ok(seenUrls.includes('/api/cloud/trust/publisher-pins?scope_org=beta'), 'R2-H15: pin query uses target_scope_org=beta');
    assert.equal(seenUrls.includes('/api/cloud/trust/publisher-pins?scope_org=alpha'), false);

    // When consuming org:beta DOES pin org:alpha's publisher key, item verifies under org:beta!
    fetchImpl = async url => {
      if (url === '/api/cloud/catalog?org=alpha') {
        return new Response(JSON.stringify({ items: [alphaItem] }), { status: 200 });
      }
      if (url === '/api/cloud/trust/publisher-pins?scope_org=beta') {
        return new Response(JSON.stringify({ scope_org_id: 'org:beta', pins: [alphaPinInBeta] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rH15Pinned = JSON.parse(
      (await sandbox.__r2Test.invokePortalVerify({ org: 'alpha', target_scope_org: 'beta', expected_uid: 1000 })).body_json,
    );
    assert.equal(rH15Pinned.items[0].verification.status, 'verified', 'R2-H15: org:beta pin verifies org:alpha item for target_scope_org=beta');
    assert.equal(rH15Pinned.items[0].verification.scope_org_id, 'org:beta');
    const rH15Mismatch = await sandbox.__r2Test.invokePortalVerify(
      { org: 'alpha', target_scope_org: 'beta', expected_uid: 1000 },
      { targetScopeOrg: 'alpha' },
    );
    assert.equal(rH15Mismatch.http_status, 403, 'R2-H15: portal action mismatch on targetScopeOrg must fail closed with 403');

    // R2-H16: Omitted, null, or empty `delegation_id` on official_public row MUST be rejected (no wildcard!).
    const offNoDel = { ...offItem };
    delete offNoDel.delegation_id;
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) {
        return new Response(JSON.stringify({
          items: [offNoDel, { ...offItem, delegation_id: null }, { ...offItem, delegation_id: '' }],
        }), { status: 200 });
      }
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap()), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rH16 = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rH16.items[0].verification.status, 'invalid', 'R2-H16: omitted delegation_id must NOT wildcard-match');
    assert.equal(rH16.items[1].verification.status, 'invalid', 'R2-H16: null delegation_id must NOT wildcard-match');
    assert.equal(rH16.items[2].verification.status, 'invalid', 'R2-H16: empty delegation_id must NOT wildcard-match');

    // R2-H17a: HTTP 503 and malformed snapshots on /api/cloud/trust/delegations MUST fail closed!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify({ error: 'active cold-root trust state unavailable' }), { status: 503 });
      }
      return new Response('{}', { status: 404 });
    };
    const r503 = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(r503.items[0].verification.status, 'unpinned', 'R2-H17: HTTP 503 must fail closed');
    assert.match(r503.delegations_error || '', /HTTP 503/);

    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify({ pinned_trust_sha384: trustSha, min_delegation_revocation_seq: 1, revoked_delegations: [], delegations: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rMalformed = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rMalformed.items[0].verification.status, 'unpinned', 'R2-H17: snapshot missing trust_sha384/revoked_keys/rotations must fail closed');

    // R2-H17b: Active `revoked_keys` rejects BOTH revoked delegate KID and revoked cold-root signer KID!
    for (const [label, revKid] of [
      ['delegate dsa_kid_hex', delegate.dsa_kid_hex],
      ['cold-root slh_kid_hex', coldRoot.slh_kid_hex],
    ]) {
      fetchImpl = async url => {
        if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
        if (url === '/api/cloud/trust/delegations') {
          return new Response(JSON.stringify(makeDelSnap({ revoked_keys: [revKid] })), { status: 200 });
        }
        return new Response('{}', { status: 404 });
      };
      const rRevKey = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
      assert.equal(rRevKey.items[0].verification.status, 'invalid', `R2-H17: active revoked_keys (${label}) must reject`);
    }

    // R2-H17c: Real dual-signed os.trust.rotation.v3 (epoch 1 -> epoch 2) continuity tests!
    const buildRotationStep = (prevSha, nextTrustObj) => {
      const nextJson = JSON.stringify(nextTrustObj);
      const nextSha = createHash('sha384').update(nextJson, 'utf8').digest('hex');
      const rotPayload = {
        format: 'os.trust.rotation',
        version: 3,
        epoch: nextTrustObj.epoch,
        previous_trust_sha384: prevSha,
        trust_b64: Buffer.from(nextJson, 'utf8').toString('base64url'),
        min_delegation_revocation_seq: nextTrustObj.min_delegation_revocation_seq,
        revoked_delegations: nextTrustObj.revoked_delegations,
      };
      const rotBytes = new Uint8Array(Buffer.from(JSON.stringify(rotPayload), 'utf8'));
      const rotSigs = JSON.parse(authJsMod.wasm_sign_publisher_dual(coldBundle.slice(), rotBytes, 'os.trust.rotation.v3'));
      return {
        nextJson,
        nextSha,
        entry: {
          payload_b64: Buffer.from(rotBytes).toString('base64url'),
          signature: {
            format: 'os.rotation-signatures',
            version: 3,
            mldsa: { format: 'os.signature', version: 4, alg: ALG_ML_DSA_87, key: coldRoot.dsa_kid_hex, signature: rotSigs.ml_dsa_87_sig_b64 },
            slh: { format: 'os.signature', version: 4, alg: ALG_SLH_DSA_SHA2_256S, key: coldRoot.slh_kid_hex, signature: rotSigs.slh_dsa_sha2_256s_sig_b64 },
          },
        },
      };
    };
    const rotKeep = buildRotationStep(trustSha, { ...delegatedTrust, epoch: 2 });
    const rotRevokeDel = buildRotationStep(trustSha, { ...delegatedTrust, epoch: 2, revoked: [delegate.dsa_kid_hex] });

    // Lagging client (epoch 1) + server rotated to epoch 2 WITHOUT rotations -> invalid!
    sandbox.__r2Test.setTrustJson(trustJson);
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap({ trust_sha384: rotKeep.nextSha, trust_epoch: 2, rotations: [] })), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rNoChain = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rNoChain.items[0].verification.status, 'invalid', 'R2-H17: unauthenticated trust_sha384 jump must reject');

    // Lagging client (epoch 1) + valid rotation revoking delegate key -> invalid!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap({
          trust_sha384: rotRevokeDel.nextSha,
          trust_epoch: 2,
          revoked_keys: [delegate.dsa_kid_hex],
          rotations: [rotRevokeDel.entry],
        })), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rRotRev = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rRotRev.items[0].verification.status, 'invalid', 'R2-H17: rotated trust revoking delegate key must reject');

    // Lagging client (epoch 1) + valid rotation preserving delegate -> verified!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap({
          trust_sha384: rotKeep.nextSha,
          trust_epoch: 2,
          rotations: [rotKeep.entry],
        })), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rLagOk = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rLagOk.items[0].verification.status, 'verified', 'R2-H17: lagging client must follow valid rotation chain');
    assert.equal(rLagOk.effective_trust_sha384, rotKeep.nextSha);

    // Rotated client (epoch 2) + server env pin still at epoch 1 -> verified (not false pin mismatch)!
    sandbox.__r2Test.setTrustJson(rotKeep.nextJson);
    const rRotClientOk = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rRotClientOk.items[0].verification.status, 'verified', 'R2-H17: rotated client must verify when localTrust matches active trust_sha384');

    // Ahead client (epoch 2) + stale rolled-back server (epoch 1) -> invalid!
    fetchImpl = async url => {
      if (url.startsWith('/api/cloud/catalog')) return new Response(JSON.stringify({ items: [offItem] }), { status: 200 });
      if (url === '/api/cloud/trust/delegations') {
        return new Response(JSON.stringify(makeDelSnap()), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    const rRollback = JSON.parse((await sandbox.__r2Test.invokePortalVerify({ expected_uid: 1000 })).body_json);
    assert.equal(rRollback.items[0].verification.status, 'invalid', 'R2-H17: stale server epoch below local trust must fail closed');
  } finally {
    coldBundle.fill(0);
    delBundle.fill(0);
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
  const releaseMod = await import(`../web/release.js?test=${sequence++}`);
  assert.equal(releaseMod.EXPECTED_ROOT_KIND_ROOT_TEMPLATE, 'os.image.root_template.json.sha384');
  assert.equal(releaseMod.EXPECTED_ROOT_KIND_COWFS_ROOT, 'os.cowfs.root.sha384');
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
  setKernel: k => { kernel = k; self.kernel = k; starting = Promise.resolve(); stage0ReadyResolve(); },
  prepareCloudForCmdline: (c, ch, e) => prepareCloudForCmdline(c, ch, e),
  boot: override => { starting = null; return boot(override); },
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

test('Phase 3 R6 (R5-H20 & R5-M26): standalone rebootWithBootEntry propagates converted profile, preserves entry/cmdline on CAS-loss retry, and enforces 64-entry ro_volume_ids cap', async t => {
  const vm = await import('node:vm');
  const { webcrypto } = await import('node:crypto');
  const esbuild = await import('esbuild');
  const {
    MAX_SCOPE_RO_VOLUME_IDS,
    mergeCloudEspBootScope,
    validStage0Scope,
  } = await import('../web/kernel/boot-target.js');
  const { createBootProfileStore } = await import('../web/kernel/boot-profile.js');

  // --- 1. R5-M26: Exact <= 64 ro_volume_ids limit matching Worker MAX_SCOPE_RO_VOLUME_IDS ---
  assert.equal(MAX_SCOPE_RO_VOLUME_IDS, 64);
  const vols64 = Array.from({ length: 64 }, (_, i) => `vol-${i}`);
  const vols65 = [...vols64, 'vol-64'];
  assert.equal(validStage0Scope({ volumes: true, volume_ids: vols64, ro_volume_ids: vols64, volumes_ro: false, sysroot_ro: false }), true);
  assert.equal(validStage0Scope({ volumes: false, volume_ids: [], ro_volume_ids: vols64, volumes_ro: false, sysroot_ro: false }), true);
  assert.equal(validStage0Scope({ volumes: true, volume_ids: vols65, ro_volume_ids: vols65, volumes_ro: false, sysroot_ro: false }), false, 'R5-M26: 65 ro_volume_ids must be rejected');
  assert.equal(validStage0Scope({ volumes: false, volume_ids: [], ro_volume_ids: vols65, volumes_ro: false, sysroot_ro: false }), false, 'R5-M26: 65 standalone ro_volume_ids must be rejected');
  assert.throws(
    () => mergeCloudEspBootScope({ volumes: true, volume_ids: vols64, ro_volume_ids: vols64, volumes_ro: false, sysroot_ro: false }, 'vol-64'),
    /ro_volume_ids exceeds maximum of 64/i,
    'R5-M26: mergeCloudEspBootScope must reject 65th ro_volume_ids without truncating',
  );
  // Adding an already-present 64th ESP keeps length 64 and succeeds.
  const same64 = mergeCloudEspBootScope({ volumes: true, volume_ids: vols64, ro_volume_ids: vols64, volumes_ro: false, sysroot_ro: false }, 'vol-0');
  assert.equal(same64.ro_volume_ids.length, 64);
  assert.equal(validStage0Scope(same64), true);

  // --- 2. R5-H20: Real bundled web/console-window.js worker + window end-to-end ---
  const consoleBuild = await esbuild.build({
    entryPoints: [join(ROOT, 'web/console-window.js')],
    bundle: true,
    format: 'iife',
    minify: false,
    write: false,
    external: ['./pkg/*'],
    define: {
      __OS_RELEASE_ID__: JSON.stringify('legacy'),
      __OS_RELEASE_PUBLIC__: 'false',
      __OS_RELEASE_PATH_PREFIX__: JSON.stringify(''),
      __OS_RELEASE_MANIFEST_URL__: JSON.stringify('/release.json'),
      __OS_RELEASE_SIG_URL__: JSON.stringify('/release.json.sig'),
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
  const baseBundle = consoleBuild.outputFiles[0].text
    .replaceAll('createOfflineInstaller()', '__vmCreateOfflineInstaller()')
    .replaceAll('createBootProfileStore()', '__vmCreateBootProfileStore()')
    .replaceAll('createCowfsStore(', '__vmCreateCowfsStore(')
    .replaceAll('import(', '__vmDynamicImport(');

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

  const makeDomNode = () => {
    const node = {
      style: {},
      dataset: {},
      className: '',
      textContent: '',
      value: '',
      scrollTop: 0,
      scrollHeight: 0,
      children: [],
      append(...items) { this.children.push(...items); },
      replaceChildren(...items) { this.children = [...items]; },
      addEventListener() {},
      removeEventListener() {},
      setAttribute() {},
      removeAttribute() {},
      remove() {},
      focus() {},
      querySelector() { return null; },
    };
    return node;
  };

  const launchStandalonePair = ({
    isolated,
    initialProfile,
    onClaimHook = null,
    onCloseHook = null,
    onOneshotWriteHook = null,
    onOneshotUnlinkHook = null,
    onTrustVerifyHook = null,
    onOfflineBootAfterConsumeHook = null,
    search = '?standalone=1',
    consoleObj = console,
  }) => {
    const idb = makeMemProfileIdb(initialProfile);
    const locks = createMockWebLocks();
    const rawStore = createBootProfileStore({ idb, locks });
    const profileStore = {
      ...rawStore,
      async claimVolumeUuid(uuid, opts) {
        if (onClaimHook) {
          const override = await onClaimHook(uuid, opts, rawStore);
          if (override) return override;
        }
        return rawStore.claimVolumeUuid(uuid, opts);
      },
    };
    const volumes = new Map();
    const activeLeases = new Set();
    let volSeq = 0;
    let handleSeq = 0;
    let espOneshot = null;
    let flushCount = 0;
    let dataCallCount = 0;
    let terminateCount = 0;
    const events = [];
    const bootLog = [];
    const rpcLog = [];
    const closeLog = [];
    const oneshotOps = [];
    const windowListeners = new Map();
    const directWaiters = new Map();
    let directSeq = 1;

    const openOrProvision = prof => {
      const existingUuid = prof?.root?.cow_fs?.volume_uuid ?? null;
      const uuid = existingUuid ?? `vol-prov-${++volSeq}`;
      if (!volumes.has(uuid)) volumes.set(uuid, new Map());
      activeLeases.add(uuid);
      return {
        uuid,
        writerMode: prof?.root?.cow_fs?.writer_mode ?? 'exclusive',
        files: volumes.get(uuid),
      };
    };

    const mockWasmBindgen = async () => {};
    mockWasmBindgen.Kernel = class MockStandaloneKernel {
      constructor() {
        this.handleId = ++handleSeq;
        this.opened = null;
        this.closed = false;
      }
      set_trust() {}
      standalone_status() {
        dataCallCount += 1;
        return JSON.stringify({
          stage: 'stage2',
          mounted_root: { volume_uuid: this.opened?.uuid ?? null, writer_mode: this.opened?.writerMode ?? 'exclusive' },
          console_proc: { home: '/root', user: 'root' },
        });
      }
      async boot_stage1_standalone(_store, profJson, _i, _r, _b, _e, optsJson) {
        const prof = JSON.parse(profJson);
        const opts = optsJson ? JSON.parse(optsJson) : null;
        this.opened = openOrProvision(prof);
        bootLog.push({ mode: 'isolated', profile: prof, opts, uuid: this.opened.uuid, handleId: this.handleId });
        // Returning stage2 directly exercises stage1->stage2 result without spawning PID 1 timers.
        return JSON.stringify({
          stage: 'stage2',
          mounted_root: { volume_uuid: this.opened.uuid, writer_mode: this.opened.writerMode },
          boot_profile: { ...prof, root: { cow_fs: { volume_uuid: this.opened.uuid, writer_mode: this.opened.writerMode } } },
          pid1: { path: '/usr/bin/init', started: true },
          esp: { entries: [{ id: 'os-local.conf', qualified_id: 'local:os-local.conf', title: 'Local', options: ['root=cowfs:UUID=auto', 'rw'] }], loader: { timeout: { seconds: 0 } } },
        });
      }
      async boot_menu_inspect() {
        return JSON.stringify({ entries: [{ id: 'os-local.conf', qualified_id: 'local:os-local.conf', title: 'Local', options: ['root=cowfs:UUID=auto', 'rw'] }], loader: { timeout: { seconds: 0 } } });
      }
      async standalone_write_file(path, bytes) {
        dataCallCount += 1;
        this.opened.files.set(path, new Uint8Array(bytes));
        return bytes.length;
      }
      async standalone_read_file(path) {
        dataCallCount += 1;
        const v = this.opened.files.get(path);
        if (!v) throw new Error(`ENOENT: ${path}`);
        return v;
      }
      async standalone_mkdir() { dataCallCount += 1; }
      async standalone_unlink() { dataCallCount += 1; }
      async standalone_stat() { dataCallCount += 1; return JSON.stringify({ mode: 0o644 }); }
      async standalone_statfs() { dataCallCount += 1; return JSON.stringify({ blocks: 1 }); }
      async standalone_readdir() { dataCallCount += 1; return JSON.stringify([]); }
      async standalone_sync_fs() { dataCallCount += 1; return JSON.stringify({ ok: true }); }
      async standalone_snapshot() { dataCallCount += 1; return JSON.stringify({ ok: true }); }
      async standalone_run_cowfsck() { dataCallCount += 1; return JSON.stringify({ ok: true }); }
      async standalone_rollback_fork() { dataCallCount += 1; return this.opened.uuid; }
      async standalone_switch_root_attempt() { dataCallCount += 1; }
      async flush_root() { flushCount += 1; return JSON.stringify({ flushed: true }); }
      async close_clean_root() {
        const uuid = this.opened?.uuid ?? null;
        closeLog.push({ mode: 'isolated', uuid, handleId: this.handleId });
        events.push(`close-start:${this.handleId}`);
        const override = onCloseHook ? await onCloseHook('isolated', uuid, this.handleId) : undefined;
        const outcome = override !== undefined ? override : { closed: true, pruned: false };
        if (outcome?.closed !== false) {
          this.closed = true;
          if (uuid) activeLeases.delete(uuid);
        }
        events.push(`close-finish:${this.handleId}:${outcome?.closed !== false}`);
        return JSON.stringify(outcome);
      }
    };
    mockWasmBindgen.OfflineBootRuntime = {
      async boot(_store, profJson) {
        const prof = JSON.parse(profJson);
        const consumedOneshot = espOneshot;
        espOneshot = null;
        if (onOfflineBootAfterConsumeHook) await onOfflineBootAfterConsumeHook(consumedOneshot, prof);
        const handleId = ++handleSeq;
        const opened = openOrProvision(prof);
        let closed = false;
        bootLog.push({ mode: 'non-isolated', profile: prof, oneshot: consumedOneshot, uuid: opened.uuid, handleId });
        return {
          status: () => ({
            stage: 'stage2',
            mounted_root: { volume_uuid: opened.uuid, writer_mode: opened.writerMode },
            boot_profile: { ...prof, root: { cow_fs: { volume_uuid: opened.uuid, writer_mode: opened.writerMode } } },
            pid1: { path: '/usr/bin/init', started: true },
            esp: { entries: [{ id: 'os-local.conf', qualified_id: 'local:os-local.conf', title: 'Local', options: ['root=cowfs:UUID=auto', 'rw'] }], loader: { timeout: { seconds: 0 } } },
          }),
          async boot_menu_inspect() {
            return { entries: [{ id: 'os-local.conf', qualified_id: 'local:os-local.conf', title: 'Local', options: ['root=cowfs:UUID=auto', 'rw'] }], loader: { timeout: { seconds: 0 } } };
          },
          async exec_command() { dataCallCount += 1; return { code: 0, output: '' }; },
          async write_file(path, bytes, _mode, sudo) {
            if (closed) throw new Error('EBADF: runtime already closed');
            if (path === '/boot/loader/oneshot') {
              if (sudo !== true) {
                throw Object.assign(new Error('EACCES: /boot/loader/oneshot requires sudo'), { errno: 'EACCES' });
              }
              const entry = new TextDecoder().decode(bytes).trim();
              if (onOneshotWriteHook) await onOneshotWriteHook(entry, sudo);
              oneshotOps.push({ op: 'write', entry, sudo });
              espOneshot = entry;
              return bytes.length;
            }
            dataCallCount += 1;
            opened.files.set(path, new Uint8Array(bytes));
            return bytes.length;
          },
          async read_file(path) {
            if (closed) throw new Error('EBADF: runtime already closed');
            dataCallCount += 1;
            const v = opened.files.get(path);
            if (!v) throw new Error(`ENOENT: ${path}`);
            return v;
          },
          async mkdir() { dataCallCount += 1; },
          async unlink(path, sudo) {
            if (path === '/boot/loader/oneshot') {
              if (sudo !== true) {
                throw Object.assign(new Error('EACCES: /boot/loader/oneshot unlink requires sudo'), { errno: 'EACCES' });
              }
              if (onOneshotUnlinkHook) await onOneshotUnlinkHook(sudo);
              oneshotOps.push({ op: 'unlink', sudo });
              espOneshot = null;
              return;
            }
            dataCallCount += 1;
          },
          async stat() { dataCallCount += 1; return { mode: 0o644 }; },
          async statfs() { dataCallCount += 1; return { blocks: 1 }; },
          async readdir() { dataCallCount += 1; return []; },
          async sync_fs() { dataCallCount += 1; return { ok: true }; },
          async snapshot() { dataCallCount += 1; return { ok: true }; },
          async run_cowfsck() { dataCallCount += 1; return { ok: true }; },
          async rollback_snapshot() { dataCallCount += 1; return this.status(); },
          async fork_from_recovery() { dataCallCount += 1; return this.status(); },
          async switch_root_attempt() { dataCallCount += 1; },
          async flush_for_suspend() { flushCount += 1; return { flushed: true }; },
          async close_clean_with_prune() {
            closeLog.push({ mode: 'non-isolated', uuid: opened.uuid, handleId });
            events.push(`close-start:${handleId}`);
            const override = onCloseHook ? await onCloseHook('non-isolated', opened.uuid, handleId) : undefined;
            const outcome = override !== undefined ? override : { closed: true, pruned: false };
            if (outcome?.closed !== false) {
              closed = true;
              activeLeases.delete(opened.uuid);
            }
            events.push(`close-finish:${handleId}:${outcome?.closed !== false}`);
            return outcome;
          },
        };
      },
    };

    const wasmBytes = new Uint8Array([0, 97, 115, 109]);
    const jsBytes = new TextEncoder().encode('// mock wasm');
    const wasmSha = createHash('sha384').update(wasmBytes).digest('hex');
    const mockInstaller = {
      async resolveInstalledForBoot() {
        return {
          releaseId: 'rel-r6',
          rolledBack: false,
          pinnedGeneration: false,
          release: { loader: { client_kernel_wasm: '/client_kernel_bg.wasm', client_kernel_sha384: wasmSha } },
          imagesRaw: ['', '{}', '{}', '{}'],
          images: { initramfs: {}, root_template: {}, base: {}, sysext: [], confext: [] },
        };
      },
      async verifyInstalledOffline() {
        if (onTrustVerifyHook) await onTrustVerifyHook();
        return {
          trustText: '{}',
          manifestText: '{}',
          signatureText: '{}',
          kernelText: '{}',
          kernelSigText: '{}',
          initramfsDescText: '{}',
          initramfsSigText: '{}',
          imagesRaw: ['', '{}', '{}', '{}'],
          images: { initramfs: {}, root_template: {}, base: {}, sysext: [], confext: [] },
        };
      },
      async readVerifiedBootAsset(_boot, path) {
        return path.endsWith('.wasm') ? wasmBytes.slice() : jsBytes.slice();
      },
      async markBootHealthy() {},
    };

    class MockWorkerGlobalScope {
      static [Symbol.hasInstance](value) {
        return Boolean(value && typeof value === 'object' && value.WorkerGlobalScope === MockWorkerGlobalScope);
      }
    }

    let hostOnMsg = null;
    const workerSb = Object.assign(new MockWorkerGlobalScope(), {
      WorkerGlobalScope: MockWorkerGlobalScope,
      crossOriginIsolated: isolated,
      location: new URL('https://os.test/console-window.js'),
      crypto: webcrypto,
      TextEncoder, TextDecoder, Headers, Request, Response,
      URL: Object.assign(function (...a) { return new URL(...a); }, URL, {
        createObjectURL: () => 'blob:https://os.test/mock-ck',
        revokeObjectURL: () => {},
      }),
      Blob: class { constructor(p) { this.parts = p; } },
      Uint8Array, ArrayBuffer,
      structuredClone: v => JSON.parse(JSON.stringify(v)),
      console: consoleObj, setTimeout, clearTimeout,
      addEventListener() {},
      removeEventListener() {},
      postMessage(msg) {
        queueMicrotask(() => {
          const direct = directWaiters.get(msg?.id);
          if (direct) {
            directWaiters.delete(msg.id);
            if (msg.ok) direct.resolve(msg.result);
            else direct.reject(Object.assign(new Error(msg.message), { errno: msg.errno }));
            return;
          }
          hostOnMsg?.({ data: msg });
        });
      },
      onmessage: null,
      __vmCreateOfflineInstaller: () => mockInstaller,
      __vmCreateBootProfileStore: () => profileStore,
      __vmCreateCowfsStore: () => ({ async listVolumes() { return []; } }),
      __vmDynamicImport: async () => ({ default: mockWasmBindgen }),
    });
    workerSb.self = workerSb;
    workerSb.globalThis = workerSb;

    let standaloneWorkerCreated = false;
    class LinkedWorker {
      constructor() {
        this._isStandalone = !standaloneWorkerCreated;
        if (this._isStandalone) {
          standaloneWorkerCreated = true;
          vm.runInNewContext(baseBundle, workerSb, { filename: `console-worker-${isolated ? 'coi' : 'nocoi'}.js` });
        }
      }
      set onmessage(fn) { if (this._isStandalone) hostOnMsg = fn; }
      get onmessage() { return this._isStandalone ? hostOnMsg : null; }
      postMessage(msg) {
        if (!this._isStandalone) return;
        rpcLog.push({ cmd: msg.cmd, args: msg.args ? structuredClone({ ...msg.args, clientKernelJsBytes: undefined, clientKernelWasmBytes: undefined }) : {} });
        queueMicrotask(() => workerSb.onmessage?.({ data: msg }));
      }
      terminate() {
        if (!this._isStandalone) return;
        terminateCount += 1;
        events.push('worker-terminate');
      }
    }

    const body = makeDomNode();
    const output = makeDomNode();
    const statusEl = makeDomNode();
    const winSb = {
      crossOriginIsolated: isolated,
      location: new URL(`https://os.test/console.html${search}`),
      opener: null,
      crypto: webcrypto,
      TextEncoder, TextDecoder, URL, URLSearchParams, Uint8Array, ArrayBuffer,
      structuredClone: v => JSON.parse(JSON.stringify(v)),
      Worker: LinkedWorker,
      document: {
        documentElement: makeDomNode(),
        body,
        title: '',
        createElement: () => makeDomNode(),
        createTextNode: t => ({ textContent: String(t) }),
        getElementById: id => (id === 'output' ? output : id === 'status' ? statusEl : makeDomNode()),
        querySelector: () => makeDomNode(),
        addEventListener() {},
      },
      addEventListener(type, fn) {
        if (!windowListeners.has(type)) windowListeners.set(type, new Set());
        windowListeners.get(type).add(fn);
      },
      removeEventListener(type, fn) { windowListeners.get(type)?.delete(fn); },
      console: consoleObj, setTimeout, clearTimeout,
      __vmCreateOfflineInstaller: () => mockInstaller,
      __vmCreateBootProfileStore: () => profileStore,
      __vmCreateCowfsStore: () => ({ async listVolumes() { return []; } }),
      __vmDynamicImport: async () => ({}),
    };
    winSb.window = winSb;
    winSb.self = winSb;
    winSb.globalThis = winSb;
    vm.runInNewContext(baseBundle, winSb, { filename: `console-window-${isolated ? 'coi' : 'nocoi'}.js` });
    return {
      api: winSb.osStandaloneConsole,
      profileStore,
      bootLog,
      rpcLog,
      closeLog,
      oneshotOps,
      volumes,
      activeLeases,
      events,
      getFlushCount: () => flushCount,
      getDataCallCount: () => dataCallCount,
      getTerminateCount: () => terminateCount,
      dispatchWindowEvent: (type, ev = {}) => {
        for (const fn of windowListeners.get(type) ?? []) fn(ev);
      },
      workerSb,
      callWorkerDirect: (cmd, args = {}) => new Promise((resolve, reject) => {
        const id = 99000 + directSeq++;
        directWaiters.set(id, { resolve, reject });
        queueMicrotask(() => workerSb.onmessage?.({ data: { id, cmd, args } }));
      }),
    };
  };

  // (a) Cold boot conversion (ephemeral -> cow_fs) + write file + same-worker rebootWithBootEntry
  //     MUST reopen the exact converted volume (NO second volume!) in BOTH isolated & non-isolated modes!
  for (const isolated of [true, false]) {
    const env = launchStandalonePair({
      isolated,
      initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
    });
    const cold = await env.api.ready;
    assert.equal(cold.error, undefined, `cold boot (${isolated}) failed: ${cold.error}`);
    assert.equal(cold.status.mounted_root.volume_uuid, 'vol-prov-1');
    await env.api.writeFile('/var/r6-marker', 'persisted-across-menu-reboot');

    const cmdOverride = isolated ? 'root=cowfs:UUID=auto ro quiet' : null;
    const rb = await env.api.rebootWithBootEntry('local:os-alt.conf', cmdOverride);
    assert.equal(rb.status.mounted_root.volume_uuid, 'vol-prov-1', `R5-H20 (${isolated}): menu reboot must reopen converted volume`);
    assert.equal(env.volumes.size, 1, `R5-H20 (${isolated}): must NOT provision a second volume on menu reboot`);
    assert.equal(await env.api.readText('/var/r6-marker'), 'persisted-across-menu-reboot');

    const rbRpc = env.rpcLog.find(r => r.cmd === 'reboot_with_boot_entry');
    assert.equal(rbRpc?.args?.bootProfile?.root?.cow_fs?.volume_uuid, 'vol-prov-1', 'R5-H20: RPC must pass refreshed bootProfile');
    if (isolated) {
      assert.equal(env.bootLog[1].opts?.bootEntry, 'local:os-alt.conf');
      assert.equal(env.bootLog[1].opts?.cmdlineOverride, 'root=cowfs:UUID=auto ro quiet');
    } else {
      assert.equal(env.bootLog[1].oneshot, 'os-alt.conf');
    }

    // Even a direct worker `reboot_with_boot_entry` omitting `args.bootProfile` reuses updated `lastBootArgs.bootProfile`!
    const directRb = await env.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:os-third.conf' });
    assert.equal(directRb.status.mounted_root.volume_uuid, 'vol-prov-1', `R5-H20 (${isolated}): cached lastBootArgs.bootProfile must be updated`);
    assert.equal(env.volumes.size, 1);
  }

  // (b) Winning-tab CAS-loss retry inside `rebootWithBootEntry` MUST retain `bootEntry` and `cmdlineOverride`
  //     (and succeed in non-isolated mode without writing /boot/loader/oneshot to a closed runtime)!
  for (const isolated of [true, false]) {
    let coldBootDone = false;
    const winnerProfile = {
      version: 1,
      root: { cow_fs: { volume_uuid: 'vol-winner-tab', writer_mode: 'exclusive' } },
      default_user: 'root',
      generation: null,
      recovery: false,
    };
    const env = launchStandalonePair({
      isolated,
      initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
      onClaimHook: async (uuid, opts, rawStore) => {
        if (!coldBootDone) {
          // Simulate initial cold boot leaving profile unclaimed (e.g. entered menu before converting).
          return null;
        }
        assert.equal(opts?.locked, true);
        // Simulate another tab having committed `vol-winner-tab` right before our CAS.
        await rawStore.claimVolumeUuid('vol-winner-tab', { locked: true, writerMode: 'exclusive' });
        return { won: false, volumeUuid: 'vol-winner-tab', profile: winnerProfile };
      },
    });
    await env.api.ready;
    // Reset stored profile back to ephemeral (simulating a tab that initially stayed on menu/tmpfs before menu reboot converts).
    await env.profileStore.save({ version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false });
    coldBootDone = true;
    env.bootLog.length = 0;
    env.closeLog.length = 0;

    const cmdOverride = isolated ? 'root=cowfs:UUID=auto ro os.test=r5h20' : null;
    const rb = await env.api.rebootWithBootEntry('local:os-target.conf', cmdOverride);
    assert.equal(rb.status.mounted_root.volume_uuid, 'vol-winner-tab', `R5-H20 CAS-loss (${isolated}): must reopen winning tab UUID`);
    assert.equal(env.bootLog.length, 2, `R5-H20 CAS-loss (${isolated}): expected losing attempt + winner retry`);
    assert.equal(env.bootLog[1].profile.root.cow_fs.volume_uuid, 'vol-winner-tab');
    assert.ok(env.closeLog.some(c => c.uuid === env.bootLog[0].uuid), `R5-H20 CAS-loss (${isolated}): losing volume must be closed/pruned`);
    if (isolated) {
      assert.equal(env.bootLog[1].opts?.bootEntry, 'local:os-target.conf', 'R5-H20: CAS-loss retry must preserve bootEntry');
      assert.equal(env.bootLog[1].opts?.cmdlineOverride, 'root=cowfs:UUID=auto ro os.test=r5h20', 'R5-H20: CAS-loss retry must preserve cmdlineOverride');
    } else {
      assert.equal(env.bootLog[1].oneshot, 'os-target.conf', 'R5-H20 non-COI: CAS-loss retry must preserve bootEntry via /boot/loader/oneshot');
    }
  }

  // (c) R6-H18: Failed IndexedDB `claimVolumeUuid` on BOTH cold boot AND standalone menu reboot
  //     (in both isolated and non-isolated modes, including when secondary close also throws!)
  //     MUST close/prune the unclaimed candidate root, preserve the original claim error, revert
  //     cached bootProfile, and reject subsequent runtime/file RPCs with ENODEV (0 stranded writes).
  for (const isolated of [true, false]) {
    for (const throwOnClose of [false, true]) {
      const warns = [];
      const quietConsole = { ...console, warn: (...a) => { warns.push(a.map(String).join(' ')); } };
      // (c1) Cold boot claim failure
      const coldEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        consoleObj: quietConsole,
        onClaimHook: async () => {
          throw new Error('IDB TransactionInactiveError (cold)');
        },
        onCloseHook: throwOnClose ? async () => { throw new Error('secondary close failure (cold)'); } : null,
      });
      const coldRes = await coldEnv.api.ready;
      assert.equal(coldRes.error, 'IDB TransactionInactiveError (cold)', `R6-H18 cold (${isolated}, closeFail=${throwOnClose}): must preserve original error`);
      assert.equal(coldEnv.closeLog.length, 1, `R6-H18 cold (${isolated}): must invoke close_clean_with_prune`);
      assert.equal(coldEnv.closeLog[0].uuid, 'vol-prov-1');
      const coldSync = coldEnv.rpcLog.filter(r => r.cmd === 'sync_boot_profile').at(-1);
      assert.equal(coldSync?.args?.bootProfile?.root, 'ephemeral');
      if (throwOnClose) {
        assert.ok(warns.some(w => w.includes('failed to close unclaimed root')), 'R6-H18: must log secondary close error');
      }
      await assert.rejects(
        () => coldEnv.api.writeFile('/etc/stranded-cold', 'nope'),
        err => err?.errno === 'ENODEV',
        `R6-H18 cold (${isolated}, closeFail=${throwOnClose}): writeFile must fail with ENODEV after failed claim`,
      );
      await assert.rejects(
        () => coldEnv.api.exec('echo stranded'),
        err => err?.errno === 'ENODEV',
        `R6-H18 cold (${isolated}, closeFail=${throwOnClose}): exec must fail with ENODEV after failed claim`,
      );
      await assert.rejects(
        () => coldEnv.callWorkerDirect('write_file', { path: '/etc/direct', bytes: [1] }),
        err => err?.errno === 'ENODEV',
      );
      assert.equal(coldEnv.volumes.get('vol-prov-1').size, 0, 'R6-H18 cold: 0 writes may land on unclaimed candidate');

      // (c2) Standalone menu reboot claim failure + clean recovery once IDB works again
      warns.length = 0;
      let failMenuClaim = false;
      let failMenuClose = false;
      const menuEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        consoleObj: quietConsole,
        onClaimHook: async () => {
          if (failMenuClaim) {
            failMenuClose = throwOnClose;
            throw new Error('IDB TransactionInactiveError (menu)');
          }
          return null;
        },
        onCloseHook: async () => {
          if (failMenuClose) throw new Error('secondary close failure (menu)');
        },
      });
      await menuEnv.api.ready;
      await menuEnv.profileStore.save({ version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false });
      menuEnv.closeLog.length = 0;
      failMenuClaim = true;

      await assert.rejects(
        () => menuEnv.api.rebootWithBootEntry('local:os-alt.conf'),
        err => err?.message === 'IDB TransactionInactiveError (menu)',
        `R6-H18 menu (${isolated}, closeFail=${throwOnClose}): must preserve original error`,
      );
      const unclaimedUuid = menuEnv.bootLog.at(-1).uuid;
      assert.ok(
        menuEnv.closeLog.some(c => c.uuid === unclaimedUuid),
        `R6-H18 menu (${isolated}): must invoke close_clean_with_prune for unclaimed candidate ${unclaimedUuid}`,
      );
      const menuSync = menuEnv.rpcLog.filter(r => r.cmd === 'sync_boot_profile').at(-1);
      assert.equal(menuSync?.args?.bootProfile?.root, 'ephemeral');
      if (throwOnClose) {
        assert.ok(warns.some(w => w.includes('failed to close unclaimed root')), 'R6-H18 menu: must log secondary close error');
      }
      await assert.rejects(
        () => menuEnv.api.writeFile('/etc/stranded-menu', 'nope'),
        err => err?.errno === 'ENODEV',
        `R6-H18 menu (${isolated}, closeFail=${throwOnClose}): writeFile must fail with ENODEV`,
      );
      await assert.rejects(
        () => menuEnv.api.exec('echo stranded'),
        err => err?.errno === 'ENODEV',
        `R6-H18 menu (${isolated}, closeFail=${throwOnClose}): exec must fail with ENODEV`,
      );
      await assert.rejects(
        () => menuEnv.api.readFile('/etc/stranded-menu'),
        err => err?.errno === 'ENODEV',
      );
      await assert.rejects(
        () => menuEnv.api.mkdir('/tmp/stranded'),
        err => err?.errno === 'ENODEV',
      );
      assert.equal(menuEnv.volumes.get(unclaimedUuid).size, 0, 'R6-H18 menu: 0 writes may land on unclaimed candidate');

      // Recovery: once IndexedDB recovers, a subsequent menu reboot succeeds cleanly.
      // Phase 3 R9 (`R9-W1`): When non-isolated runtime was already cleanly closed after consuming
      // `/boot/loader/oneshot`, requesting a named entry MUST fail closed with `EBUSY` instead of
      // silently booting default; recover with default (`''`), then named reboot honors `os-alt.conf`.
      failMenuClaim = false;
      failMenuClose = false;
      if (!isolated && !throwOnClose) {
        await assert.rejects(
          () => menuEnv.api.rebootWithBootEntry('local:os-alt.conf'),
          err => err?.errno === 'EBUSY',
          'R9-W1: non-isolated named reboot while cleanly closed must reject EBUSY',
        );
        const defaultRecovered = await menuEnv.api.rebootWithBootEntry('');
        assert.equal(defaultRecovered.status.stage, 'stage2');
        assert.equal(menuEnv.bootLog.at(-1).oneshot, null);
      }
      const recovered = await menuEnv.api.rebootWithBootEntry('local:os-alt.conf');
      assert.equal(recovered.status.stage, 'stage2');
      if (!isolated) {
        assert.equal(menuEnv.bootLog.at(-1).oneshot, 'os-alt.conf');
      }
      await menuEnv.api.writeFile('/var/recovered', 'ok');
      assert.equal(await menuEnv.api.readText('/var/recovered'), 'ok');
    }
  }

  const deferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
  };

  const assertAllDataRpcsBusy = async (env, label) => {
    const startCalls = env.getDataCallCount();
    const startFlushes = env.getFlushCount();
    const ops = [
      ['writeFile', () => env.api.writeFile('/etc/mid-claim', 'unclaimed')],
      ['exec', () => env.api.exec('echo unclaimed')],
      ['mkdir', () => env.api.mkdir('/tmp/mid-claim')],
      ['unlink', () => env.api.unlink('/etc/mid-claim')],
      ['readFile', () => env.api.readFile('/etc/mid-claim')],
      ['stat', () => env.api.stat('/')],
      ['statfs', () => env.api.statfs('/')],
      ['readdir', () => env.api.readdir('/')],
      ['syncFs', () => env.api.syncFs()],
      ['snapshot', () => env.api.snapshot('snap-mid')],
      ['runCowfsck', () => env.api.runCowfsck()],
      ['rollbackSnapshot', () => env.api.rollbackSnapshot('snap-mid')],
      ['forkFromRecovery', () => env.api.forkFromRecovery()],
      ['switchRootAttempt', () => env.api.switchRootAttempt(1, '/sysroot', '/usr/bin/init')],
      ['direct write_file', () => env.callWorkerDirect('write_file', { path: '/etc/direct-mid', bytes: [7] })],
    ];
    for (const [name, fn] of ops) {
      await assert.rejects(
        fn,
        err => err?.errno === 'EBUSY',
        `${label}: ${name} must reject with EBUSY while claimVolumeUuid is pending`,
      );
    }
    assert.equal(await env.api.flushForSuspend(), null, `${label}: flushForSuspend must return null mid-claim`);
    assert.equal(env.getDataCallCount(), startCalls, `${label}: no underlying runtime data calls may execute mid-claim`);
    assert.equal(env.getFlushCount(), startFlushes, `${label}: no flush may execute mid-claim`);
  };

  // (d) R7-H24: Public standalone data/mutation RPCs MUST reject with EBUSY while
  //     `claimVolumeUuid` awaits IndexedDB (cold boot + menu reboot, win + reject + CAS loss),
  //     acknowledging zero writes against the unclaimed candidate UUID.
  await t.test('R7-H24: gates standalone data RPCs while claimVolumeUuid awaits IDB', async () => {
    for (const isolated of [true, false]) {
      // (d1) Cold boot: claim paused -> EBUSY -> stale confirm rejected -> claim wins -> writes succeed
      const winGate = deferred();
      const winEntered = deferred();
      const winEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onClaimHook: async uuid => {
          winEntered.resolve(uuid);
          await winGate.promise;
          return null;
        },
      });
      const candidateUuid = await winEntered.promise;
      await assertAllDataRpcsBusy(winEnv, `R7-H24 cold-win (${isolated})`);
      // Wrong/stale confirmVolumeUuid MUST NOT unlock the pending candidate latch.
      await winEnv.callWorkerDirect('sync_boot_profile', { confirmVolumeUuid: 'vol-stale-other' });
      await assert.rejects(
        () => winEnv.api.writeFile('/etc/after-stale-confirm', 'nope'),
        err => err?.errno === 'EBUSY',
      );
      assert.equal(winEnv.volumes.get(candidateUuid).size, 0, '0 writes may land on unclaimed candidate before win');
      winGate.resolve();
      const coldOk = await winEnv.api.ready;
      assert.equal(coldOk.error, undefined);
      await winEnv.api.writeFile('/var/after-win', 'claimed');
      assert.equal(await winEnv.api.readText('/var/after-win'), 'claimed');

      // (d2) Cold boot: claim paused -> EBUSY -> claim rejects -> ENODEV (0 stranded writes)
      const failGate = deferred();
      const failEntered = deferred();
      const failEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onClaimHook: async uuid => {
          failEntered.resolve(uuid);
          await failGate.promise;
          throw new Error('IDB AbortError mid-claim');
        },
      });
      const failedUuid = await failEntered.promise;
      await assertAllDataRpcsBusy(failEnv, `R7-H24 cold-fail (${isolated})`);
      assert.equal(failEnv.volumes.get(failedUuid).size, 0);
      failGate.resolve();
      const coldFail = await failEnv.api.ready;
      assert.equal(coldFail.error, 'IDB AbortError mid-claim');
      await assert.rejects(() => failEnv.api.writeFile('/etc/post-fail', 'nope'), err => err?.errno === 'ENODEV');
      await assert.rejects(() => failEnv.api.exec('echo post-fail'), err => err?.errno === 'ENODEV');
      assert.equal(failEnv.volumes.get(failedUuid).size, 0);

      // (d3) Menu reboot: claim paused -> EBUSY -> CAS loss -> 0 writes on loser, writes succeed on winner
      let coldDone = false;
      const menuGate = deferred();
      const menuEntered = deferred();
      const winnerProfile = {
        version: 1,
        root: { cow_fs: { volume_uuid: 'vol-r8-winner', writer_mode: 'exclusive' } },
        default_user: 'root',
        generation: null,
        recovery: false,
      };
      const menuEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onClaimHook: async (uuid, _opts, rawStore) => {
          if (!coldDone) return null;
          menuEntered.resolve(uuid);
          await menuGate.promise;
          await rawStore.claimVolumeUuid('vol-r8-winner', { locked: true, writerMode: 'exclusive' });
          return { won: false, volumeUuid: 'vol-r8-winner', profile: winnerProfile };
        },
      });
      await menuEnv.api.ready;
      await menuEnv.profileStore.save({ version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false });
      coldDone = true;

      const rebootPromise = menuEnv.api.rebootWithBootEntry('local:os-local.conf');
      const losingUuid = await menuEntered.promise;
      await assertAllDataRpcsBusy(menuEnv, `R7-H24 menu-cas-loss (${isolated})`);
      assert.equal(menuEnv.volumes.get(losingUuid).size, 0, 'losing candidate must have 0 writes');
      menuGate.resolve();
      const rb = await rebootPromise;
      assert.equal(rb.status.mounted_root.volume_uuid, 'vol-r8-winner');
      assert.equal(menuEnv.volumes.get(losingUuid).size, 0, 'losing candidate must remain empty after CAS-loss retry');
      await menuEnv.api.writeFile('/var/winner-ok', 'yes');
      assert.equal(await menuEnv.api.readText('/var/winner-ok'), 'yes');
    }
  });

  // (e) R7-H25: `close_clean_with_prune` keeps handles/leases available for retry on flush error
  //     or `{ closed: false }` while keeping data RPCs blocked with ENODEV, and overlapping
  //     `api.closeClean()` awaits the in-flight close promise BEFORE calling `worker.terminate()`.
  await t.test('R7-H25: preserves handles for retry on failed/deferred close and orders overlapping closeClean', async () => {
    const flushMicrotasks = async (n = 8) => {
      for (let i = 0; i < n; i++) await Promise.resolve();
    };

    for (const isolated of [true, false]) {
      // (e1) Flush throws -> handle & lease preserved, data RPCs ENODEV, retry succeeds on same handle then terminates
      let attempt = 0;
      const errEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onCloseHook: async () => {
          attempt += 1;
          if (attempt === 1) throw Object.assign(new Error('transient flush EIO'), { errno: 'EIO' });
          return { closed: true, pruned: false };
        },
      });
      await errEnv.api.ready;
      const firstHandleId = errEnv.bootLog[0].handleId;
      const firstUuid = errEnv.bootLog[0].uuid;
      await assert.rejects(() => errEnv.api.closeClean(), err => err?.errno === 'EIO');
      assert.equal(errEnv.getTerminateCount(), 0, `R7-H25 err (${isolated}): must NOT terminate worker on failed close`);
      assert.ok(errEnv.activeLeases.has(firstUuid), `R7-H25 err (${isolated}): writer lease still held before retry`);
      if (isolated) assert.ok(errEnv.workerSb.kernel !== null, 'R7-H25 err: self.kernel must remain retained for retry');
      await assert.rejects(() => errEnv.api.writeFile('/etc/during-retry', 'nope'), err => err?.errno === 'ENODEV');
      await assert.rejects(() => errEnv.api.exec('echo during-retry'), err => err?.errno === 'ENODEV');
      assert.equal(await errEnv.api.flushForSuspend(), null);

      const retried = await errEnv.api.closeClean();
      assert.deepEqual({ ...retried }, { closed: true, pruned: false });
      assert.equal(errEnv.closeLog.length, 2);
      assert.equal(errEnv.closeLog[0].handleId, firstHandleId);
      assert.equal(errEnv.closeLog[1].handleId, firstHandleId, `R7-H25 err (${isolated}): retry must reuse same handle`);
      assert.equal(errEnv.activeLeases.has(firstUuid), false, 'writer lease released after retry succeeds');
      if (isolated) assert.equal(errEnv.workerSb.kernel, null, 'self.kernel cleared once durable close succeeds');
      assert.equal(errEnv.getTerminateCount(), 1, 'worker terminated once durable close succeeds');
      assert.equal(await errEnv.api.closeClean(), null, 'subsequent closeClean after termination returns null');

      // (e2) `{ closed: false }` -> handle & lease preserved, no terminate, data RPCs ENODEV, retry closes & terminates
      let deferAttempt = 0;
      const deferEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onCloseHook: async () => {
          deferAttempt += 1;
          return deferAttempt === 1 ? { closed: false, pruned: false } : { closed: true, pruned: false };
        },
      });
      await deferEnv.api.ready;
      const deferHandleId = deferEnv.bootLog[0].handleId;
      const deferUuid = deferEnv.bootLog[0].uuid;
      const firstOutcome = await deferEnv.api.closeClean();
      assert.deepEqual({ ...firstOutcome }, { closed: false, pruned: false });
      assert.equal(deferEnv.getTerminateCount(), 0, `R7-H25 closed:false (${isolated}): must NOT terminate worker`);
      assert.ok(deferEnv.activeLeases.has(deferUuid), 'writer lease retained when closed:false');
      if (isolated) assert.ok(deferEnv.workerSb.kernel !== null, 'self.kernel retained when closed:false');
      await assert.rejects(() => deferEnv.api.writeFile('/etc/after-false', 'nope'), err => err?.errno === 'ENODEV');

      const secondOutcome = await deferEnv.api.closeClean();
      assert.deepEqual({ ...secondOutcome }, { closed: true, pruned: false });
      assert.equal(deferEnv.closeLog.length, 2);
      assert.equal(deferEnv.closeLog[1].handleId, deferHandleId, 'retry must invoke same handle');
      assert.equal(deferEnv.activeLeases.has(deferUuid), false);
      if (isolated) assert.equal(deferEnv.workerSb.kernel, null);
      assert.equal(deferEnv.getTerminateCount(), 1);

      // (e3a) Overlapping direct worker `close_clean_with_prune` + two concurrent `api.closeClean()` calls
      const closeGate = deferred();
      const closeStarted = deferred();
      const overlapEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onCloseHook: async () => {
          closeStarted.resolve();
          await closeGate.promise;
          return { closed: true, pruned: false };
        },
      });
      await overlapEnv.api.ready;
      const hId = overlapEnv.bootLog[0].handleId;
      const directCloseP = overlapEnv.callWorkerDirect('close_clean_with_prune');
      await closeStarted.promise;
      const apiCloseP1 = overlapEnv.api.closeClean();
      const apiCloseP2 = overlapEnv.api.closeClean();
      await flushMicrotasks();
      assert.equal(overlapEnv.getTerminateCount(), 0, `R7-H25 overlap (${isolated}): terminate MUST wait for in-flight close`);
      assert.equal(overlapEnv.closeLog.length, 1, `R7-H25 overlap (${isolated}): in-flight close MUST be shared, not duplicated`);
      await assert.rejects(() => overlapEnv.api.writeFile('/etc/mid-close', 'nope'), err => err?.errno === 'ENODEV');
      closeGate.resolve();
      const [rDirect, rApi1, rApi2] = await Promise.all([directCloseP, apiCloseP1, apiCloseP2]);
      assert.deepEqual({ ...rDirect }, { closed: true, pruned: false });
      assert.deepEqual({ ...rApi1 }, { closed: true, pruned: false });
      assert.deepEqual({ ...rApi2 }, { closed: true, pruned: false });
      assert.equal(overlapEnv.getTerminateCount(), 1);
      assert.deepEqual(overlapEnv.events, [
        `close-start:${hId}`,
        `close-finish:${hId}:true`,
        'worker-terminate',
      ]);

      // (e3b) Overlapping `pagehide` (persisted: false) + `api.closeClean()` shares in-flight close before terminate
      const phGate = deferred();
      const phStarted = deferred();
      const phEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        onCloseHook: async () => {
          phStarted.resolve();
          await phGate.promise;
          return { closed: true, pruned: false };
        },
      });
      await phEnv.api.ready;
      const phHandleId = phEnv.bootLog[0].handleId;
      phEnv.dispatchWindowEvent('pagehide', { persisted: false });
      await phStarted.promise;
      const phCloseP = phEnv.api.closeClean();
      await flushMicrotasks();
      assert.equal(phEnv.getTerminateCount(), 0, `R7-H25 pagehide (${isolated}): must NOT terminate mid-flush`);
      assert.equal(phEnv.closeLog.length, 1, `R7-H25 pagehide (${isolated}): pagehide + closeClean must share close RPC`);
      phGate.resolve();
      assert.deepEqual({ ...(await phCloseP) }, { closed: true, pruned: false });
      assert.deepEqual(phEnv.events, [
        `close-start:${phHandleId}`,
        `close-finish:${phHandleId}:true`,
        'worker-terminate',
      ]);

      // (e4) Failed cold-boot claim whose initial close throws still preserves handle for retry via api.closeClean()
      const warns = [];
      let failClaimClose = true;
      const claimRetryEnv = launchStandalonePair({
        isolated,
        initialProfile: { version: 1, root: 'ephemeral', default_user: 'root', generation: null, recovery: false },
        consoleObj: { ...console, warn: (...a) => warns.push(a.join(' ')) },
        onClaimHook: async () => { throw new Error('IDB quota failure'); },
        onCloseHook: async () => {
          if (failClaimClose) throw Object.assign(new Error('flush failed'), { errno: 'ENOSPC' });
          return { closed: true, pruned: true };
        },
      });
      const failedBoot = await claimRetryEnv.api.ready;
      assert.equal(failedBoot.error, 'IDB quota failure');
      assert.ok(warns.some(w => w.includes('failed to close unclaimed root')));
      const leakedUuid = claimRetryEnv.bootLog[0].uuid;
      const leakedHandle = claimRetryEnv.bootLog[0].handleId;
      assert.ok(claimRetryEnv.activeLeases.has(leakedUuid));
      await assert.rejects(() => claimRetryEnv.api.writeFile('/etc/still-blocked', 'no'), err => err?.errno === 'ENODEV');
      failClaimClose = false;
      const retryClaimClose = await claimRetryEnv.api.closeClean();
      assert.deepEqual({ ...retryClaimClose }, { closed: true, pruned: true });
      assert.equal(claimRetryEnv.closeLog.length, 2);
      assert.equal(claimRetryEnv.closeLog[1].handleId, leakedHandle);
      assert.equal(claimRetryEnv.activeLeases.has(leakedUuid), false);
      assert.equal(claimRetryEnv.getTerminateCount(), 1);
    }

    // (f) R8-H6: Non-isolated `reboot_with_boot_entry` retry after failed / `{ closed: false }`
    //     close MUST overwrite `/boot/loader/oneshot` with the newly requested entry (and unlink on
    //     empty entry), never silently booting the stale first entry.
    for (const failKind of ['throw', 'deferred']) {
      let failFirst = true;
      const oneshotEnv = launchStandalonePair({
        isolated: false,
        initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r8h6', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
        onCloseHook: async () => {
          if (failFirst) {
            failFirst = false;
            if (failKind === 'throw') throw Object.assign(new Error('flush failed'), { errno: 'EIO' });
            return { closed: false, reason: 'busy' };
          }
          return { closed: true, pruned: false };
        },
      });
      await oneshotEnv.api.ready;
      await assert.rejects(
        () => oneshotEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:first.conf' }),
        err => (failKind === 'throw' ? err?.errno === 'EIO' : err?.errno === 'EBUSY'),
      );
      // Public data RPCs remain blocked while `closingRuntime === true`.
      await assert.rejects(
        () => oneshotEnv.api.writeFile('/etc/blocked-during-retry', 'no'),
        err => err?.errno === 'ENODEV',
      );
      // Retry choosing `second.conf` MUST overwrite `first.conf` before closing and boot `second.conf`.
      await oneshotEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' });
      assert.equal(oneshotEnv.bootLog.length, 2);
      assert.equal(
        oneshotEnv.bootLog[1].oneshot,
        'second.conf',
        `R8-H6 (${failKind}): retry must overwrite /boot/loader/oneshot with second.conf`,
      );
      // Also verify retrying with empty bootEntry after a failed close clears stale oneshot.
      failFirst = true;
      await assert.rejects(
        () => oneshotEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:stale.conf' }),
        err => (failKind === 'throw' ? err?.errno === 'EIO' : err?.errno === 'EBUSY'),
      );
      await oneshotEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: '' });
      assert.equal(oneshotEnv.bootLog.length, 3);
      assert.equal(
        oneshotEnv.bootLog[2].oneshot,
        null,
        `R8-H6 (${failKind}): empty bootEntry retry must clear stale /boot/loader/oneshot`,
      );
    }

    // (f2) R8-H6: If an in-flight close completes (`runtime === null`) before `second.conf` can be
    //      written, `reboot_with_boot_entry('second.conf')` fails closed with `EBUSY`.
    const raceGate = deferred();
    const raceEnv = launchStandalonePair({
      isolated: false,
      initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r8h6-race', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      onCloseHook: async () => {
        await raceGate.promise;
        return { closed: true, pruned: false };
      },
    });
    await raceEnv.api.ready;
    const closeP = raceEnv.callWorkerDirect('close_clean_with_prune', {});
    await flushMicrotasks();
    const staleBootP = raceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' });
    await flushMicrotasks();
    raceGate.resolve();
    await closeP;
    await assert.rejects(() => staleBootP, err => err?.errno === 'EBUSY');
    assert.equal(raceEnv.bootLog.length, 1, 'R8-H6 race: must NOT boot default after runtime closed pre-oneshot');

    // (f3) R9-W1: If `close_clean_with_prune` completes *during* `refreshStandaloneTrustForReboot`
    //      (or beforehand), leaving `runtime`, `inFlightClosePromise`, and `pendingLocalOneshotEntry`
    //      all `null`, named `reboot_with_boot_entry` MUST fail closed with `EBUSY` instead of
    //      silently booting default, while empty-entry default boot still succeeds.
    const trustEntered = deferred();
    const trustGate = deferred();
    let pauseTrust = true;
    const trustRaceEnv = launchStandalonePair({
      isolated: false,
      initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r9w1', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      onTrustVerifyHook: async () => {
        if (!pauseTrust) return;
        pauseTrust = false;
        trustEntered.resolve();
        await trustGate.promise;
      },
    });
    await trustRaceEnv.api.ready;
    const duringTrustP = trustRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' });
    await trustEntered.promise;
    const closedDuringTrust = await trustRaceEnv.callWorkerDirect('close_clean_with_prune', {});
    assert.equal(closedDuringTrust.closed, true);
    trustGate.resolve();
    await assert.rejects(() => duringTrustP, err => err?.errno === 'EBUSY');
    assert.equal(trustRaceEnv.bootLog.length, 1, 'R9-W1: close during trust refresh must NOT silently boot default');
    await assert.rejects(
      () => trustRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'EBUSY',
      'R9-W1: named reboot after completed clean close must fail closed with EBUSY',
    );
    assert.equal(trustRaceEnv.bootLog.length, 1);
    await trustRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: '' });
    assert.equal(trustRaceEnv.bootLog.length, 2);
    assert.equal(trustRaceEnv.bootLog[1].oneshot, null);

    // (f4) R9-W2: Worker serializes `boot` / `reboot_with_profile` / `reboot_with_boot_entry`
    //      synchronously before any `await`, rejecting duplicate named reboots and overlapping
    //      conflicting oneshot writes with `EBUSY`, and releasing the guard in `finally`.
    const dupCloseEntered = deferred();
    const dupCloseGate = deferred();
    let holdDupClose = true;
    const dupEnv = launchStandalonePair({
      isolated: false,
      initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r9w2-dup', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      onCloseHook: async () => {
        if (holdDupClose) {
          holdDupClose = false;
          dupCloseEntered.resolve();
          await dupCloseGate.promise;
        }
        return { closed: true, pruned: false };
      },
    });
    await dupEnv.api.ready;
    const dupFirstP = dupEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' });
    await dupCloseEntered.promise;
    await assert.rejects(
      () => dupEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'EBUSY',
      'R9-W2: duplicate concurrent named reboot must fail with EBUSY',
    );
    dupCloseGate.resolve();
    await dupFirstP;
    assert.equal(dupEnv.bootLog.length, 2, 'R9-W2: must boot exactly once for overlapping duplicate requests');
    assert.equal(dupEnv.bootLog[1].oneshot, 'second.conf');

    const writeEntered = deferred();
    const writeGate = deferred();
    let delayFirstWrite = true;
    let failNextTrust = false;
    const writeRaceEnv = launchStandalonePair({
      isolated: false,
      initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r9w2-write', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      onOneshotWriteHook: async entry => {
        if (delayFirstWrite && entry === 'first.conf') {
          delayFirstWrite = false;
          writeEntered.resolve();
          await writeGate.promise;
        }
      },
      onTrustVerifyHook: async () => {
        if (failNextTrust) {
          failNextTrust = false;
          throw Object.assign(new Error('trust retired'), { errno: 'EACCES' });
        }
      },
    });
    await writeRaceEnv.api.ready;
    const slowFirstP = writeRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:first.conf' });
    await writeEntered.promise;
    await assert.rejects(
      () => writeRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'EBUSY',
      'R9-W2: conflicting reboot during delayed oneshot write must fail with EBUSY before writing',
    );
    await assert.rejects(
      () => writeRaceEnv.callWorkerDirect('reboot_with_profile', {
        bootProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r9w2-write', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      }),
      err => err?.errno === 'EBUSY',
      'R9-W2: concurrent reboot_with_profile must also fail with EBUSY',
    );
    writeGate.resolve();
    await slowFirstP;
    assert.deepEqual(
      writeRaceEnv.oneshotOps,
      [{ op: 'write', entry: 'first.conf', sudo: true }],
      'R9-W2: rejected concurrent reboot must never issue a conflicting oneshot write',
    );
    assert.equal(writeRaceEnv.bootLog[1].oneshot, 'first.conf');
    // Throwing trust refresh must release `rebootInFlight` so follow-up reboot succeeds.
    failNextTrust = true;
    await assert.rejects(
      () => writeRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'EACCES',
    );
    await writeRaceEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' });
    assert.equal(writeRaceEnv.bootLog[2].oneshot, 'second.conf');

    // (f5) R9-W3: Empty-entry cleanup across `reboot_with_boot_entry('')`, `reboot_with_profile`,
    //      and `boot` passes `sudo === true` to `unlink('/boot/loader/oneshot', true)`.
    const sudoProfile = { version: 1, root: { cow_fs: { volume_uuid: 'vol-r9w3', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false };
    let failCloseSudo = false;
    const sudoEnv = launchStandalonePair({
      isolated: false,
      initialProfile: sudoProfile,
      onCloseHook: async () => {
        if (failCloseSudo) {
          failCloseSudo = false;
          return { closed: false, reason: 'busy' };
        }
        return { closed: true, pruned: false };
      },
    });
    await sudoEnv.api.ready;
    const origBootArgs = sudoEnv.rpcLog.find(r => r.cmd === 'boot').args;
    for (const [label, retryFn] of [
      ['reboot_with_boot_entry("")', () => sudoEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: '' })],
      ['reboot_with_profile', () => sudoEnv.callWorkerDirect('reboot_with_profile', { bootProfile: sudoProfile })],
      ['boot', () => sudoEnv.callWorkerDirect('boot', origBootArgs)],
    ]) {
      failCloseSudo = true;
      await assert.rejects(
        () => sudoEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:stale-sudo.conf' }),
        err => err?.errno === 'EBUSY',
      );
      const beforeOps = sudoEnv.oneshotOps.length;
      await retryFn();
      assert.deepEqual(
        sudoEnv.oneshotOps.slice(beforeOps),
        [{ op: 'unlink', sudo: true }],
        `R9-W3 (${label}): must call unlink('/boot/loader/oneshot', true) with sudo=true`,
      );
      assert.equal(sudoEnv.bootLog.at(-1).oneshot, null, `R9-W3 (${label}): must boot default after unlink`);
    }

    // (f6) R10-W1: If non-isolated `OfflineBootRuntime.boot()` throws *after* consuming
    //      `/boot/loader/oneshot`, retrying the same named entry while `runtime === null` MUST
    //      fail closed with `EBUSY` (no second boot call, never silently booting default), while
    //      empty-entry `''` recovery stays unwedged and succeeds.
    let bootAttempts = 0;
    let failPostConsumeBoot = true;
    const postConsumeEnv = launchStandalonePair({
      isolated: false,
      initialProfile: { version: 1, root: { cow_fs: { volume_uuid: 'vol-r10w1', writer_mode: 'exclusive' } }, default_user: 'root', generation: null, recovery: false },
      onOfflineBootAfterConsumeHook: async consumed => {
        bootAttempts += 1;
        if (failPostConsumeBoot && consumed === 'second.conf') {
          failPostConsumeBoot = false;
          throw Object.assign(new Error('ENOEXEC: bad init during switch_root'), { errno: 'ENOEXEC' });
        }
      },
    });
    await postConsumeEnv.api.ready;
    assert.equal(bootAttempts, 1);
    await assert.rejects(
      () => postConsumeEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'ENOEXEC',
      'R10-W1: simulated post-consume switch_root rejection must surface ENOEXEC',
    );
    assert.equal(bootAttempts, 2);
    assert.equal(postConsumeEnv.bootLog.length, 1);
    await assert.rejects(
      () => postConsumeEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: 'local:second.conf' }),
      err => err?.errno === 'EBUSY',
      'R10-W1: same-name retry after post-consume boot failure must fail closed with EBUSY',
    );
    assert.equal(bootAttempts, 2, 'R10-W1: rejected same-name retry must NOT invoke OfflineBootRuntime.boot again');
    assert.equal(postConsumeEnv.bootLog.length, 1);
    // Empty-entry default recovery stays unwedged.
    await postConsumeEnv.callWorkerDirect('reboot_with_boot_entry', { bootEntry: '' });
    assert.equal(bootAttempts, 3);
    assert.equal(postConsumeEnv.bootLog.length, 2);
    assert.equal(postConsumeEnv.bootLog[1].oneshot, null);
  });
});

test('Phase 4 (#135): root-only BootProfile defaults, homed username validation, and Amutable legacy /etc reset contract', async () => {
  const {
    validateBootProfile,
    isValidHomedUsername,
    isValidDefaultUser,
  } = await import('../web/kernel/boot-profile.js');

  const def = defaultBootProfile();
  assert.equal(def.default_user, 'root');
  assert.equal(validateBootProfile({ version: 1, root: 'ephemeral' }).default_user, 'root');

  for (const good of ['root', 'alice', 'bob_1-test', 'a', 'z'.repeat(32)]) {
    assert.equal(isValidDefaultUser(good), true, `expected valid default_user '${good}'`);
    assert.equal(validateBootProfile({ version: 1, root: 'ephemeral', default_user: good }).default_user, good);
  }
  assert.equal(isValidHomedUsername('root'), false, 'root is reserved for homed');
  assert.equal(isValidHomedUsername('alice'), true);

  for (const reserved of [
    'nobody', 'exportd', 'wheel', 'nogroup', 'guest',
    'admin', 'administrator', 'system', 'sysadmin', 'operator',
    'official', 'support', 'security',
    'daemon', 'bin', 'sys', 'sync', 'mail', 'www-data', 'sshd',
    'root-alt', 'guest-1', 'systemd-homed',
  ]) {
    assert.equal(isValidDefaultUser(reserved), false, `reserved name '${reserved}' must be rejected`);
    assert.throws(() => validateBootProfile({ version: 1, root: 'ephemeral', default_user: reserved }), /Invalid default_user/);
  }
  for (const bad of ['', 'Alice', '0bob', '-bob', '_bob', 'a'.repeat(33), 'bad:name', 'a/b', 'alice\n']) {
    assert.equal(isValidDefaultUser(bad), false, `malformed name ${JSON.stringify(bad)} must be rejected`);
    assert.throws(() => validateBootProfile({ version: 1, root: 'ephemeral', default_user: bad }), /Invalid default_user/);
  }

  // Verify web host & Stage 0 legacy mutable /etc reset guidance uses safe APIs (no window.confirm).
  const clientSrc = await readFile(join(ROOT, 'web/kernel/client.js'), 'utf8');
  assert.ok(clientSrc.includes('amutable_legacy_etc_reset_required'));
  assert.ok(clientSrc.includes('stage0_reset_legacy_root'));
  assert.ok(clientSrc.includes('boot_reset_root_volume'));
  assert.ok(clientSrc.includes('workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 0'));
  assert.ok(!clientSrc.includes('workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 1000'));

  const stage0Src = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(stage0Src.includes('amutable_legacy_etc_reset_required'));
  assert.ok(stage0Src.includes('data-stage0-reset-legacy-root'));
  assert.ok(stage0Src.includes('stage0_reset_legacy_root'));
  assert.ok(!stage0Src.includes('window.confirm'));

  const consoleWinSrc = await readFile(join(ROOT, 'web/console-window.js'), 'utf8');
  assert.ok(consoleWinSrc.includes('amutable_legacy_etc_reset_required'));
  assert.ok(consoleWinSrc.includes('reset_legacy_root_volume'));
  assert.ok(!consoleWinSrc.includes('innerHTML'));
  assert.ok(!consoleWinSrc.includes('window.confirm'));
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
  const clientSrc = await readFile(join(ROOT, 'web/kernel/client.js'), 'utf8');
  assert.ok(clientSrc.includes("p.default_user = 'root';"), 'B9: client.js must reset default_user to root');
  assert.ok(clientSrc.includes("activeFailure?.kind !== 'amutable_legacy_etc_reset_required'"), 'H9: client.js must gate stage0_reset_legacy_root on amutable_legacy_etc_reset_required');
  assert.ok(clientSrc.includes('stopDesktopShellForOwner'), 'H11: client.js must stop prior desktop-shell across user switches');
  assert.ok(clientSrc.includes('skipDesktopShellSync'), 'H11: client.js must coordinate desktop-shell stop/start between greeter switch and non-greeter login_refresh');
  assert.ok(clientSrc.includes('assertServiceControlOk'), 'R2-H15: client.js must inspect structured ControlResponse::Error replies');
  assert.ok(clientSrc.includes('user manager control socket peer credentials mismatch'), 'R2-H15: client.js must verify fallback user manager socket peerCred');
  assert.ok(clientSrc.includes('desktop-shell fallback helper credentials mismatch'), 'R2-H15: client.js must verify fallback helper PID uid/gid before signaling');
  assert.ok(clientSrc.includes('remountRootForReboot'), 'E2E #15: client.js machine_reboot must remount /usr & root via remountRootForReboot');
  assert.ok(clientSrc.includes('const nextWorkspace = await guiExecutor.currentWorkspace()'), 'E2E #4: gui_greeter_switch_user must initialize session VFS via currentWorkspace() before gui_service_control_rpc');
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

test('Phase 4 R4 (R3-H11, R3-H14, machine_reboot deadlock): fail-closed desktop-shell teardown, unclean close_clean_root, and non-deadlocking Stage 1 reboot', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const clientSrc = await readFile(join(ROOT, 'web/kernel/client.js'), 'utf8');
  const bundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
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
  const workerBundleCode = bundled.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  async function spawnClientWorker({
    closeCleanImpl,
    rebootBootStage = 'stage2',
    onStage1Exec = null,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusUid = () => 0,
    loginState = { uid: 0, gid: 0, id: 'sid-0', user: 'root', generation: 1 },
    crossOriginIsolated = true,
  } = {}) {
    let vmJsonParse;
    let bootVfsCalls = 0;
    let bootCowfsCalls = 0;
    let localSwitchCalls = 0;
    let loginResetCalls = 0;
    let stage2AfterSwitch = false;
    const rpcLog = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { bootVfsCalls += 1; return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() {
        bootCowfsCalls += 1;
        const stage = bootCowfsCalls === 1 ? 'stage2' : rebootBootStage;
        return JSON.stringify({ stage, mounted_root: { volume_uuid: 'v-r4' } });
      }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() {
        return JSON.stringify({ stage: stage2AfterSwitch || bootCowfsCalls <= 1 ? 'stage2' : rebootBootStage });
      }
      authorize_machine_reboot() {}
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        return JSON.stringify({ boot: req.op === 'reboot' ? 'b-2' : 'b-1', services: [] });
      }
      async close_clean_root() {
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() { return { uid: lockStatusUid(), username: lockStatusUid() === 0 ? 'root' : 'alice' }; }
      async gui_local_switch_user(username, password) {
        localSwitchCalls += 1;
        if (localSwitchImpl) return localSwitchImpl(username, password);
        return { username, uid: username === 'root' ? 0 : 60001, gid: username === 'root' ? 0 : 60001, home: username === 'root' ? '/root' : '/home/alice' };
      }
      async ensure_user_session_rpc() { return { status: 'ok' }; }
      gui_session_helper() { return 77; }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      }
      async reexec() {
        stage2AfterSwitch = true;
        return JSON.stringify({ pid: 1, path: '/usr/bin/init' });
      }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_statat() { return JSON.stringify({ mode: 0o100644 }); }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };

    const responses = new Map();
    let reqId = 1;
    const activeTimers = new Set();
    const sandbox = {
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated,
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
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          return {
            async resetMountHost() {},
            async reconcile() {},
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async req => (mountSocketOpImpl ? mountSocketOpImpl(req) : {}),
            async exec(argv, opts) {
              const firstBin = Array.isArray(argv?.[0]) ? argv[0][0] : argv?.[0];
              if (firstBin === '/init' && onStage1Exec) {
                return onStage1Exec(opts, sandbox.kernelRequest);
              }
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                loginResetCalls += 1;
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call() { return {}; }
              current() { return { session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({ bootVfsCalls, bootCowfsCalls, localSwitchCalls, loginResetCalls, rpcLog }),
    };
  }

  // 1. R3-H14: machine_reboot MUST propagate close_clean_root() rejection without remounting.
  {
    const h = await spawnClientWorker({
      closeCleanImpl: async () => { throw new Error('ENOSPC flushing root'); },
    });
    try {
      const before = h.stats();
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
        'R3-H14: close_clean_root rejection must fail machine_reboot',
      );
      const after = h.stats();
      assert.equal(after.bootVfsCalls, before.bootVfsCalls, 'R3-H14: must not remount VFS after close_clean_root failure');
      assert.equal(after.bootCowfsCalls, before.bootCowfsCalls, 'R3-H14: must not remount root CowFS after close_clean_root failure');
    } finally {
      h.dispose();
    }
  }

  // 2. R3-H14: machine_reboot MUST reject `{ shutdown: { clean: false } }` without remounting.
  {
    const h = await spawnClientWorker({
      closeCleanImpl: async () => JSON.stringify({ closed: true, clean: false, shutdown: { clean: false, mode: 'reboot' } }),
    });
    try {
      const before = h.stats();
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EIO' && /unclean shutdown/.test(err.message),
        'R3-H14: unclean shutdown marker must fail machine_reboot',
      );
      const after = h.stats();
      assert.equal(after.bootVfsCalls, before.bootVfsCalls, 'R3-H14: must not remount VFS after unclean shutdown marker');
      assert.equal(after.bootCowfsCalls, before.bootCowfsCalls, 'R3-H14: must not remount root CowFS after unclean shutdown marker');
    } finally {
      h.dispose();
    }
  }

  // 3. svc-lifecycle-policies regression: Stage 1 reboot invoking serialized `reexec` via
  //    `kernelRequest` MUST NOT deadlock on `serially` queue!
  {
    assert.ok(clientSrc.includes("'system_power_action', 'machine_reboot'"), 'machine_reboot must be in isConcurrentCall');
    let stage1ReexecRan = false;
    const h = await spawnClientWorker({
      rebootBootStage: 'stage1',
      onStage1Exec: async (_opts, kernelRequest) => {
        // Call a `serially`-queued RPC (`reexec`) from inside Stage 1 boot during `machine_reboot`.
        await kernelRequest('reexec', { pid: 1, path: '/usr/bin/init', argv: ['/usr/bin/init'] });
        stage1ReexecRan = true;
        return new Promise(() => {}); // PID 1 keeps running after switch_root handoff
      },
    });
    let timer;
    try {
      const res = await Promise.race([
        h.rpc('machine_reboot', { boot: 'b-1' }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('machine_reboot deadlocked!')), 3000);
          timer.unref?.();
        }),
      ]);
      assert.equal(stage1ReexecRan, true, 'Stage 1 reexec must run without serially deadlock during machine_reboot');
      assert.equal(res.boot, 'b-2');
    } finally {
      clearTimeout(timer);
      h.dispose();
    }
  }

  // 4. R3-H11: gui_greeter_switch_user MUST NOT swallow stopDesktopShellForOwner failures
  //    or proceed calling gui_local_switch_user while prior shell may still be running.
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failStop = false;
    let failNextStart = false;
    const unitStates = new Map();
    const h = await spawnClientWorker({
      loginState,
      lockStatusUid: () => loginState.uid,
      controlRpcImpl: async (_isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (failStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop desktop-shell denied' };
          }
          unitStates.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' && req.unit === 'graphical.target' && failNextStart) {
          return { status: 'error', errno: 'EIO', message: 'new desktop-shell failed to start' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates.set(_isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
      localSwitchImpl: async username => {
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : '/home/alice' };
      },
    });
    await h.rpc('gui_start_desktop', {});

    failStop = true;
    await assert.rejects(
      h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
      err => err.errno === 'EPERM',
      'R3-H11: gui_greeter_switch_user must propagate stopDesktopShellForOwner error',
    );
    assert.equal(h.stats().localSwitchCalls, 0, 'R3-H11: must not call gui_local_switch_user when outgoing shell stop fails');

    // Also test login_refresh when outgoing shell stop fails!
    loginState.uid = 60001;
    loginState.gid = 60001;
    loginState.id = 'sid-alice';
    loginState.user = 'alice';
    const resetsBefore = h.stats().loginResetCalls;
    await assert.rejects(
      h.rpc('login_refresh', {}),
      err => err.errno === 'EPERM',
      'R3-H11: login_refresh must propagate stopDesktopShellForOwner error',
    );
    assert.equal(h.stats().loginResetCalls, resetsBefore, 'R3-H11: login_refresh must not call login.reset() after stop failure');

    // Now allow stop, but fail starting alice's new shell -> activeDesktopShell must NOT be
    // updated to alice (subsequent switch back to root must not fail trying to stop non-existent alice shell).
    loginState.uid = 0;
    loginState.gid = 0;
    loginState.id = 'sid-root';
    loginState.user = 'root';
    failStop = false;
    failNextStart = true;
    await assert.rejects(
      h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
      err => err.errno === 'EIO',
      'R3-H11: start failure must propagate and not silently update activeDesktopShell',
    );
    // Outgoing shell for alice never became active, so even with failStop=true switching back to root
    // does not attempt to stop a non-existent shell!
    failStop = true;
    failNextStart = false;
    const switchedBack = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
    assert.equal(switchedBack.uid, 0);
    h.dispose();
  }
});

test('Phase 4 R5 (R4-H10, R4-M18, R4-M19, E2E #7): activeDesktopShell recovery, reboot EBUSY & retry auth, and compat-bridge transient retry', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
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
  const workerBundleCode = bundled.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  async function spawnR5Worker({
    closeCleanImpl,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusImpl = null,
    mountSocketOpImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let rebootActionCalls = 0;
    let loginResetCalls = 0;
    const rpcLog = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r5' } }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot generation mismatch: got ${boot}, expected ${currentBoot}` };
        }
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'reboot') {
          rebootActionCalls += 1;
          if (!req.boot || req.boot !== currentBoot) {
            throw { errno: 'ESTALE', detail: `reboot boot mismatch: got ${req.boot}, expected ${currentBoot}` };
          }
          bootSeq += 1;
          currentBoot = `b-${bootSeq}`;
        }
        return JSON.stringify({ boot: currentBoot, services: [] });
      }
      async close_clean_root() {
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() {
        if (lockStatusImpl) return lockStatusImpl();
        return { uid: loginState.uid, username: loginState.user };
      }
      async gui_local_switch_user(username, password) {
        if (localSwitchImpl) return localSwitchImpl(username, password);
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : '/home/alice' };
      }
      async ensure_user_session_rpc() { return { status: 'ok' }; }
      gui_session_helper() { return 77; }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      }
      async system_power_control_rpc() { return { status: 'ok' }; }
      async reexec() { return JSON.stringify({ pid: 1, path: '/usr/bin/init' }); }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_statat() { return JSON.stringify({ mode: 0o100644 }); }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };
    const responses = new Map();
    let reqId = 1;
    const activeTimers = new Set();
    const sandbox = {
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated: true,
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
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          return {
            async resetMountHost() {},
            async reconcile() {},
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async req => (mountSocketOpImpl ? mountSocketOpImpl(req) : {}),
            async exec(_argv, opts) {
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                loginResetCalls += 1;
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call() { return {}; }
              current() { return { session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({ currentBoot, rebootActionCalls, loginResetCalls, rpcLog }),
    };
  }

  // 1. R4-H10 (gui_greeter_switch_user): When `start` succeeds and `waitUnitActive` fails,
  //    if compensating `stopDesktopShellForOwner` FAILS (`{ status: 'error' }`), `activeDesktopShell`
  //    MUST stay pointing at the running owner so subsequent switches never skip teardown!
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failAliceWait = false;
    let failAliceStop = false;
    const unitStates = new Map();
    const h = await spawnR5Worker({
      loginState,
      mountSocketOpImpl: async () => {
        if (failAliceStop) throw { errno: 'EPERM', detail: 'fallback helper stop denied' };
        return {};
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (!isSystem && req.unit === 'desktop-shell.service' && failAliceStop) {
            return { status: 'error', errno: 'EPERM', message: 'cannot stop alice desktop-shell' };
          }
          unitStates.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && !isSystem && req.unit === 'desktop-shell.service' && failAliceWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'alice shell wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      failAliceWait = true;
      failAliceStop = true;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO' && /alice shell wait failed/.test(err.message),
        'R4-H10: waitUnitActive failure must propagate',
      );
      // Because compensating stop for alice failed, activeDesktopShell MUST still track alice!
      // A subsequent switch back to root MUST attempt to stop alice's shell and reject EPERM!
      failAliceWait = false;
      const stopsBeforeSwitch = h.stats().rpcLog.filter(r => r.op === 'stop' && r.unit === 'desktop-shell.service').length;
      assert.equal(stopsBeforeSwitch, 1, 'R4-H10: compensating stop must run via gui_service_control_rpc');
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'root', password: '' }),
        err => err.errno === 'EPERM',
        'R4-H10: subsequent switch must not skip teardown when compensating stop failed',
      );
      const stopsAfterSwitch = h.stats().rpcLog.filter(r => r.op === 'stop' && r.unit === 'desktop-shell.service').length;
      assert.equal(stopsAfterSwitch, 2, 'R4-H10: subsequent switch must retry stopping tracked alice shell');
      // Once stopping alice's shell succeeds, switching back to root succeeds cleanly.
      failAliceStop = false;
      const back = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(back.uid, 0);

      // Conversely, when waitUnitActive fails AND compensating stop SUCCEEDS, activeDesktopShell
      // becomes null so switching back to root does NOT fail even if stop is later denied.
      failAliceWait = true;
      failAliceStop = false;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO',
      );
      failAliceWait = false;
      failAliceStop = true;
      const backAfterCleanStop = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(backAfterCleanStop.uid, 0);
    } finally {
      h.dispose();
    }
  }

  // 2. R4-H10 (restore-wait failure in gui_greeter_switch_user): When `gui_local_switch_user`
  //    rejects and restore `start` succeeds while restore `waitUnitActive` + compensating stop fail,
  //    `activeDesktopShell` MUST preserve the restored owner (root) so next switch tears it down!
  {
    let failAuth = false;
    let failRootWait = false;
    let rootStops = 0;
    const unitStates2 = new Map();
    const h2 = await spawnR5Worker({
      loginState: { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
      localSwitchImpl: async username => {
        if (failAuth) throw { errno: 'EACCES', detail: 'bad password' };
        return { username, uid: 60001, gid: 60001, home: '/home/alice' };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop' && isSystem && req.unit === 'desktop-shell-root.service') {
          rootStops += 1;
          if (rootStops >= 2) {
            return { status: 'error', errno: 'EPERM', message: 'cannot stop restored root shell' };
          }
          unitStates2.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          unitStates2.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates2.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates2.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && isSystem && req.unit === 'desktop-shell-root.service' && failRootWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'restore wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates2.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h2.rpc('gui_start_desktop', {});
      failAuth = true;
      failRootWait = true;
      await assert.rejects(
        h2.rpc('gui_greeter_switch_user', { username: 'alice', password: 'wrong' }),
        err => err.errno === 'EACCES',
      );
      assert.equal(rootStops, 2, 'R4-H10: pre-switch stop + compensating restore stop must both execute');
      // Next switch with valid credentials MUST still see root tracked and fail on stop #3 (EPERM)!
      failAuth = false;
      failRootWait = false;
      await assert.rejects(
        h2.rpc('gui_greeter_switch_user', { username: 'alice', password: 'correct' }),
        err => err.errno === 'EPERM',
        'R4-H10: restored root shell must remain tracked after failed restore-wait + failed compensating stop',
      );
      assert.equal(rootStops, 3);
    } finally {
      h2.dispose();
    }
  }

  // 3. R4-H10 (`login_refresh` gui_local_lock_status error handling before login.reset() +
  //    waitUnitActive failure preserving activeDesktopShell):
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failLockStatus = false;
    let failAliceWait = false;
    let failAliceStop = false;
    const unitStates3 = new Map();
    const h = await spawnR5Worker({
      loginState,
      mountSocketOpImpl: async () => {
        if (failAliceStop) throw { errno: 'EPERM', detail: 'fallback helper stop denied' };
        return {};
      },
      lockStatusImpl: async () => {
        if (failLockStatus) throw { errno: 'EIO', detail: 'passwd read error' };
        return { uid: loginState.uid, username: loginState.user };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (!isSystem && req.unit === 'desktop-shell.service' && failAliceStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop alice denied' };
          }
          unitStates3.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates3.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates3.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && !isSystem && req.unit === 'desktop-shell.service' && failAliceWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'alice refresh wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates3.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      failLockStatus = true;
      const resetsBefore = h.stats().loginResetCalls;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EIO',
        'R4-H10: login_refresh must propagate gui_local_lock_status error',
      );
      assert.equal(h.stats().loginResetCalls, resetsBefore, 'R4-H10: login.reset() must NOT run if gui_local_lock_status fails');

      // Now allow lock status (account switched to alice), fail alice wait + compensating stop ->
      // activeDesktopShell must retain alice so a subsequent refresh back to root tries to stop alice!
      failLockStatus = false;
      loginState.uid = 60001;
      loginState.gid = 60001;
      loginState.id = 'sid-alice';
      loginState.user = 'alice';
      failAliceWait = true;
      failAliceStop = true;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EIO' && /alice refresh wait failed/.test(err.message),
      );
      loginState.uid = 0;
      loginState.gid = 0;
      loginState.id = 'sid-root-2';
      loginState.user = 'root';
      failAliceWait = false;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EPERM',
        'R4-H10: login_refresh must keep alice tracked when compensating stop fails',
      );
    } finally {
      h.dispose();
    }
  }

  // 4. R4-M18: Concurrent `close_clean_root`, `boot_cowfs_root`, `system_power_action`, and
  //    second `machine_reboot` MUST reject with `EBUSY` while `machineRebootInFlight` is true!
  {
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeStarted;
    const closeEntered = new Promise(resolve => { closeStarted = resolve; });
    let gateUsed = false;
    const h = await spawnR5Worker({
      closeCleanImpl: async () => {
        if (!gateUsed) {
          gateUsed = true;
          closeStarted();
          await closeGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeEntered;
      await assert.rejects(h.rpc('close_clean_root', {}), err => err.errno === 'EBUSY', 'R4-M18: close_clean_root must reject EBUSY mid-reboot');
      await assert.rejects(h.rpc('boot_cowfs_root', {}), err => err.errno === 'EBUSY', 'R4-M18: boot_cowfs_root must reject EBUSY mid-reboot');
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EBUSY',
        'R4-M18: system_power_action must reject EBUSY mid-reboot',
      );
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R4-M18: concurrent machine_reboot must reject EBUSY',
      );
      releaseClose();
      const rebootRes = await rebootP;
      assert.equal(rebootRes.boot, 'b-2');
      // After reboot completes, close_clean_root succeeds again.
      const closedAfter = await h.rpc('close_clean_root', {});
      assert.equal(closedAfter.closed, true);
    } finally {
      releaseClose?.();
      h.dispose();
    }
  }

  // 5. R4-M19: `machine_reboot` MUST NOT rotate boot/login identity before `close_clean_root()`
  //    succeeds, so retrying with the original `args.boot` succeeds after a transient close failure!
  {
    let attempt = 0;
    const h = await spawnR5Worker({
      closeCleanImpl: async () => {
        attempt += 1;
        if (attempt === 1) throw { errno: 'EIO', detail: 'transient close failure' };
        if (attempt === 2) return JSON.stringify({ closed: false, clean: true, pruned: false });
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
      );
      assert.equal(h.stats().rebootActionCalls, 0, 'R4-M19: must not call machine_init_action(reboot) when close_clean_root rejects');
      assert.equal(h.stats().currentBoot, 'b-1', 'R4-M19: boot ID must remain b-1 for retry authorization');

      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EIO' && /unclean shutdown/.test(err.message),
      );
      assert.equal(h.stats().rebootActionCalls, 0, 'R4-M19: must not rotate boot ID when close_clean_root returns closed:false');
      assert.equal(h.stats().currentBoot, 'b-1');

      // Third attempt succeeds with the original `b-1` boot token!
      const ok = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(ok.boot, 'b-2');
      assert.equal(h.stats().rebootActionCalls, 1);
      assert.equal(h.stats().currentBoot, 'b-2');
    } finally {
      h.dispose();
    }
  }

  // 6. E2E #7: `waitUnitActive` in `client.js` recovers from transient ECONNRESET / ENOENT,
  //    and `compat-bridge.js` retries `bootDesktopSession(false)` on transient ECONNRESET / ENOENT / EAGAIN.
  {
    let statusAttempts = 0;
    const h = await spawnR5Worker({
      controlRpcImpl: async (_isSystem, _sid, req) => {
        if (req.op === 'status' && req.unit === 'desktop-shell-root.service') {
          statusAttempts += 1;
          if (statusAttempts === 1) throw { errno: 'ECONNRESET', detail: 'Connection reset by peer' };
          if (statusAttempts === 2) throw { errno: 'ENOENT', detail: 'No such file or directory' };
        }
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      },
    });
    try {
      const started = await h.rpc('gui_start_desktop', {});
      assert.equal(started.supported, true);
      assert.equal(statusAttempts, 3, 'waitUnitActive must retry transient ECONNRESET/ENOENT');
    } finally {
      h.dispose();
    }

    // Behavioral VM test of `web/gui/compat-bridge.js` transient `ECONNRESET`/`ENOENT`/`EAGAIN` retry!
    const compatBundled = await esbuildMod.build({
      absWorkingDir: ROOT,
      stdin: {
        contents: `
          import { installDesktopCompatBridge } from './web/gui/compat-bridge.js';
          globalThis.__createDesktopCompatBridge = installDesktopCompatBridge;
        `,
        resolveDir: ROOT,
        loader: 'js',
      },
      bundle: true,
      write: false,
      format: 'iife',
      minify: false,
      plugins: [{
        name: 'mock-compat-deps',
        setup(build) {
          build.onResolve({ filter: /\/kernel\/protocol\.js$/ }, () => ({ path: 'mock-protocol', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-protocol$/, namespace: 'mock' }, () => ({
            contents: `
              export const kernelCall = (...a) => globalThis.__mockKernelCall(...a);
              export const kernelPort = () => globalThis.__mockKernelPort();
            `,
          }));
          build.onResolve({ filter: /host-adapter\.js$/ }, () => ({ path: 'mock-adapter', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-adapter$/, namespace: 'mock' }, () => ({
            contents: `
              export class HostPresentationAdapter {
                constructor() { this.surfaces = new Map(); }
                display() {}
              }
            `,
          }));
          build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
            contents: `
              export const createHostMediaBroker = () => ({
                resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {},
              });
            `,
          }));
          build.onResolve({ filter: /source-registry\.js$/ }, () => ({ path: 'mock-sr', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-sr$/, namespace: 'mock' }, () => ({
            contents: `export const savedSourceStore = { async list() { return []; } };`,
          }));
          build.onResolve({ filter: /pqc-auth-client\.js$/ }, () => ({ path: 'mock-pqc-auth', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-auth$/, namespace: 'mock' }, () => ({
            contents: `export const getRecoveryKeyVerifiedAt = () => 0; export const isStrictVolatileMode = () => false;`,
          }));
          build.onResolve({ filter: /pqc-bootstrap-modal\.js$/ }, () => ({ path: 'mock-pqc-modal', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-modal$/, namespace: 'mock' }, () => ({
            contents: `export const dismissOneTimeSecretDialogs = () => {};`,
          }));
        },
      }],
    });
    let startDesktopAttempts = 0;
    const startedApps = [];
    const handlers = new Map();
    const activeCompatTimers = new Set();
    const mockPort = {
      on(ev, fn) { handlers.set(ev, fn); },
      async request(type, args) {
        if (type === 'gui_start_desktop') {
          startDesktopAttempts += 1;
          if (startDesktopAttempts === 1) throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          if (startDesktopAttempts === 2) throw Object.assign(new Error('No such file or directory'), { errno: 'ENOENT' });
          if (startDesktopAttempts === 3) throw Object.assign(new Error('Resource temporarily unavailable'), { errno: 'EAGAIN' });
          return { supported: true, seatEpoch: 1 };
        }
        if (type === 'gui_input' && args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
          return null;
        }
        if (type === 'gui_start') {
          startedApps.push(args?.program);
          return 100 + startedApps.length;
        }
        return null;
      },
    };
    const compatSb = {
      crossOriginIsolated: true,
      location: new URL('http://127.0.0.1:8787/'),
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      ResizeObserver: class { observe() {} },
      CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      Event: class Event { constructor(type) { this.type = type; } },
      document: {
        title: '',
        documentElement: { dataset: {}, style: {} },
        querySelector: () => null,
        addEventListener() {},
      },
      addEventListener() {},
      dispatchEvent() {},
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => { activeCompatTimers.delete(t); fn(...a); }, Math.min(ms, 10));
        t.unref?.();
        activeCompatTimers.add(t);
        return t;
      },
      clearTimeout: t => { activeCompatTimers.delete(t); clearTimeout(t); },
      __mockKernelCall: async () => null,
      __mockKernelPort: () => mockPort,
    };
    compatSb.window = compatSb;
    compatSb.self = compatSb;
    compatSb.globalThis = compatSb;
    try {
      vm.runInNewContext(compatBundled.outputFiles[0].text, compatSb);
      const bridge = compatSb.__createDesktopCompatBridge({});
      bridge.start({});
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (startedApps.includes('terminal') && startedApps.includes('files')) {
            clearInterval(poll);
            resolve();
          }
        }, 10);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.equal(startDesktopAttempts, 4, 'E2E #7: bootDesktopSession(false) must retry transient ECONNRESET/ENOENT/EAGAIN until active');
      assert.ok(startedApps.includes('terminal') && startedApps.includes('files'), 'E2E #7: terminal and files must launch after transient retry succeeds');
    } finally {
      for (const t of activeCompatTimers) clearTimeout(t);
      activeCompatTimers.clear();
    }
  }
});

test('Phase 4 R6 (E2E #4, R5-H8, R5-H9, R5-M12, R5-M19, R5-M20, R5-L10, R5-L11): re-switch desktop-shell, wait-on-stop & restart, reboot drain ordering, sync power guard, partial-shell cleanup, and compat-bridge promise/deadline guards', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_RELEASE_ID__: JSON.stringify('rel-p4-r6'),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_SW_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_OFFLINE_INSTALLER_V__: JSON.stringify(''),
      __OS_BOOT_STORAGE_V__: JSON.stringify(''),
      __OS_CLOUDFS_OPFS_V__: JSON.stringify(''),
      __OS_CONSOLE_WINDOW_V__: JSON.stringify(''),
      __OS_RELEASE_V__: JSON.stringify(''),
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
  const workerBundleCode = bundled.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  async function spawnR6Worker({
    closeCleanImpl = null,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusImpl = null,
    drainImpl = null,
    liveUserPidsImpl = null,
    machineInitActionImpl = null,
    executorImportGate = null,
    reconcileImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let rebootActionCalls = 0;
    let drainCalls = 0;
    let localSwitchCalls = 0;
    let loginResetCalls = 0;
    const rpcLog = [];
    const timeline = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r6' } }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot generation mismatch: got ${boot}, expected ${currentBoot}` };
        }
      }
      machine_drain_for_reboot(boot) {
        drainCalls += 1;
        timeline.push(`drain:${boot}`);
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `drain boot mismatch: got ${boot}, expected ${currentBoot}` };
        }
        if (drainImpl) return JSON.stringify(drainImpl(boot));
        return JSON.stringify({ signalled: 0, pids: [] });
      }
      live_user_pids() {
        if (liveUserPidsImpl) return JSON.stringify(liveUserPidsImpl());
        return JSON.stringify([]);
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (machineInitActionImpl) {
          return machineInitActionImpl(req, {
            getBoot: () => currentBoot,
            advanceBoot: () => {
              rebootActionCalls += 1;
              bootSeq += 1;
              currentBoot = `b-${bootSeq}`;
              return currentBoot;
            },
          });
        }
        if (req.op === 'reboot') {
          timeline.push(`init_reboot:${req.boot}`);
          rebootActionCalls += 1;
          if (!req.boot || req.boot !== currentBoot) {
            throw { errno: 'ESTALE', detail: `reboot boot mismatch: got ${req.boot}, expected ${currentBoot}` };
          }
          bootSeq += 1;
          currentBoot = `b-${bootSeq}`;
        }
        return JSON.stringify({ boot: currentBoot, services: [] });
      }
      async close_clean_root() {
        timeline.push('close_clean_root');
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() {
        if (lockStatusImpl) return lockStatusImpl();
        return { uid: loginState.uid, username: loginState.user };
      }
      async gui_local_switch_user(username, password) {
        localSwitchCalls += 1;
        timeline.push(`switch:${username}`);
        if (localSwitchImpl) return localSwitchImpl(username, password);
        loginState.uid = username === 'root' ? 0 : 60004;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}-${loginState.generation + 1}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : `/home/${username}` };
      }
      async ensure_user_session_rpc() { return { status: 'ok' }; }
      gui_session_helper() { return 77; }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      }
      async system_power_control_rpc() { return { status: 'ok' }; }
      async reexec() { return JSON.stringify({ pid: 1, path: '/usr/bin/init' }); }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_statat() { return JSON.stringify({ mode: 0o100644 }); }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };
    const responses = new Map();
    let reqId = 1;
    const activeTimers = new Set();
    const sandbox = {
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated: true,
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
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          if (executorImportGate) await executorImportGate();
          return {
            async resetMountHost() {},
            async reconcile() {
              timeline.push('reconcile');
              if (reconcileImpl) await reconcileImpl();
            },
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async () => ({}),
            async exec(_argv, opts) {
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                loginResetCalls += 1;
                timeline.push('login_reset');
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call() { return {}; }
              current() { return { session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({ currentBoot, rebootActionCalls, drainCalls, localSwitchCalls, loginResetCalls, rpcLog, timeline }),
    };
  }

  // 1. LIVE E2E #4 (`mounts-manager-ui`): Re-switch `root -> user -> root -> user` when
  //    `graphical.target` stays `active` after `stop desktop-shell.service` and starting
  //    an already-active `graphical.target` is a no-op!
  {
    const sysUnits = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['graphical.target', 'inactive']]);
    const userUnits = new Map([['graphical.target', 'inactive'], ['desktop-shell.service', 'inactive']]);
    const h = await spawnR6Worker({
      controlRpcImpl: async (isSystem, _sid, req) => {
        const units = isSystem ? sysUnits : userUnits;
        if (req.op === 'start') {
          if (!isSystem && req.unit === 'graphical.target') {
            // Simulate already-active graphical.target being a no-op on desktop-shell.service!
            if (units.get('graphical.target') !== 'active') {
              units.set('graphical.target', 'active');
              units.set('desktop-shell.service', 'active');
            }
          } else if (isSystem && req.unit === 'graphical.target') {
            units.set('graphical.target', 'active');
            units.set('compositor.service', 'active');
          } else {
            units.set(req.unit, 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'active');

      // 1st switch: root -> owner_user
      await h.rpc('gui_greeter_switch_user', { username: 'owner_user', password: 'pw' });
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'inactive');
      assert.equal(userUnits.get('graphical.target'), 'active');
      assert.equal(userUnits.get('desktop-shell.service'), 'active');

      // Switch back: owner_user -> root (stops desktop-shell.service; graphical.target stays active!)
      await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(userUnits.get('desktop-shell.service'), 'inactive');
      assert.equal(userUnits.get('graphical.target'), 'active');
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'active');

      // 2nd switch back: root -> owner_user MUST explicitly start desktop-shell.service!
      await h.rpc('gui_greeter_switch_user', { username: 'owner_user', password: 'pw' });
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'inactive');
      assert.equal(userUnits.get('desktop-shell.service'), 'active');
      const explicitStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start' && r.unit === 'desktop-shell.service');
      assert.equal(explicitStarts.length, 1, 'E2E #4: second switch back to user must explicitly start inactive desktop-shell.service');
    } finally {
      h.dispose();
    }
  }

  // 2. R5-H8 Part 1: `stopDesktopShellForOwner` MUST wait until the unit transitions
  //    `stopping -> inactive` before clearing `activeDesktopShell` / switching user, and
  //    retain `activeDesktopShell` if status polling fails during stop.
  {
    const units = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['desktop-shell.service', 'inactive']]);
    let rootStoppingPollsRemaining = 0;
    let failRootStopStatus = false;
    const events = [];
    const h = await spawnR6Worker({
      localSwitchImpl: async username => {
        events.push(`local_switch:${username}:root=${units.get('desktop-shell-root.service')}`);
        return { username, uid: username === 'root' ? 0 : 60004, gid: username === 'root' ? 0 : 60004, home: `/home/${username}` };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start' || req.op === 'restart') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          if (req.unit === 'desktop-shell-root.service') {
            units.set(req.unit, 'stopping');
            rootStoppingPollsRemaining = 3;
          } else {
            units.set(req.unit, 'inactive');
          }
          return { status: 'ok', message: `stopping ${req.unit}` };
        }
        if (req.op === 'status') {
          if (req.unit === 'desktop-shell-root.service' && units.get(req.unit) === 'stopping') {
            if (failRootStopStatus) {
              return { status: 'error', errno: 'EIO', message: 'manager status error during stop' };
            }
            if (rootStoppingPollsRemaining > 0) {
              rootStoppingPollsRemaining -= 1;
              return { status: 'unit', unit: { name: req.unit, state: 'stopping' } };
            }
            units.set(req.unit, 'inactive');
          }
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      // First: status fails during stop -> switch MUST reject EIO, NOT call gui_local_switch_user,
      // and RETAIN activeDesktopShell so the next switch retries stop!
      failRootStopStatus = true;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO',
        'R5-H8: stop wait error must fail switch closed',
      );
      assert.equal(h.stats().localSwitchCalls, 0, 'R5-H8: must not switch user while stop wait failed');

      // Second: allow stopping -> inactive after 3 polls; switch MUST wait until inactive BEFORE switching!
      failRootStopStatus = false;
      await h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' });
      assert.deepEqual(events, ['local_switch:alice:root=inactive'], 'R5-H8: outgoing shell must reach inactive before local switch runs');
    } finally {
      h.dispose();
    }
  }

  // 3. R5-H8 Part 2: `startOrRestartDesktop(true)` MUST NOT clear `activeDesktopShell` before
  //    stopping the prior shell; failed stop retains `activeDesktopShell` and aborts compositor restart,
  //    while failed compositor restart after clean stop leaves no orphaned shell.
  {
    const units = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['desktop-shell.service', 'inactive']]);
    let failRootStop = false;
    let failCompositorRestart = false;
    const h = await spawnR6Worker({
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (req.unit === 'desktop-shell-root.service' && failRootStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop denied during restart' };
          }
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'restart' && req.unit === 'compositor.service' && failCompositorRestart) {
          return { status: 'error', errno: 'EIO', message: 'compositor restart failed' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      // Fail stopping existing shell during gui_restart_desktop:
      failRootStop = true;
      await assert.rejects(
        h.rpc('gui_restart_desktop', {}),
        err => err.errno === 'EPERM',
        'R5-H8: gui_restart_desktop must fail when stopping prior shell fails',
      );
      const compRestarts = h.stats().rpcLog.filter(r => r.op === 'restart' && r.unit === 'compositor.service');
      assert.equal(compRestarts.length, 0, 'R5-H8: compositor must not restart when prior shell stop failed');
      // activeDesktopShell MUST still be tracked, so switching user still tries to stop it and hits EPERM!
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EPERM',
        'R5-H8: activeDesktopShell must remain tracked after failed gui_restart_desktop stop',
      );

      // Now allow stopping root shell, but fail compositor restart -> root shell IS stopped first
      // and activeDesktopShell becomes null so no orphaned shell remains.
      failRootStop = false;
      failCompositorRestart = true;
      await assert.rejects(
        h.rpc('gui_restart_desktop', {}),
        err => err.errno === 'EIO',
        'R5-H8: compositor restart failure must propagate',
      );
      assert.equal(units.get('desktop-shell-root.service'), 'inactive', 'R5-H8: existing shell must be stopped before compositor restart');
    } finally {
      h.dispose();
    }
  }

  // 4. R5-H9 + R5-M20: `machine_reboot` drains live user processes BEFORE `close_clean_root()`
  //    without rotating `state.boot`, blocks concurrent direct `machine_init_action(reboot)`
  //    with `EBUSY`, and rotates `state.boot` AFTER `close_clean_root()` succeeds!
  {
    let livePids = [42];
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeStarted;
    const closeEntered = new Promise(resolve => { closeStarted = resolve; });
    let closeAttempt = 0;
    const h = await spawnR6Worker({
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      reconcileImpl: async () => {
        // Simulate trap flushing & process exit on reconcile BEFORE close_clean_root!
        livePids = [];
      },
      liveUserPidsImpl: () => livePids,
      closeCleanImpl: async () => {
        closeAttempt += 1;
        if (closeAttempt === 1) {
          throw { errno: 'EIO', detail: 'transient close error after drain' };
        }
        if (closeAttempt === 2) {
          closeStarted();
          await closeGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      // Attempt 1: drain runs before close_clean_root; close fails -> boot stays b-1 for retry!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
      );
      assert.equal(h.stats().drainCalls, 1, 'R5-H9: machine_drain_for_reboot must run before close_clean_root');
      assert.equal(h.stats().rebootActionCalls, 0, 'R5-H9: boot must NOT rotate when close_clean_root fails');
      assert.equal(h.stats().currentBoot, 'b-1');
      assert.equal(livePids.length, 0, 'R5-H9: live user PIDs must be drained via reconcile before close_clean_root');

      // Attempt 2: hold inside close_clean_root and verify concurrent direct machine_init_action(reboot) rejects EBUSY (R5-M20)!
      livePids = [99];
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeEntered;
      await assert.rejects(
        h.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } }),
        err => err.errno === 'EBUSY',
        'R5-M20: direct machine_init_action(reboot) must reject EBUSY while machine_reboot is in flight',
      );
      // Non-reboot machine_init_action (inspect) must still work while machine_reboot is in flight!
      const insp = await h.rpc('machine_init_action', { action: { op: 'inspect' } });
      assert.equal(insp.boot, 'b-1');
      releaseClose();
      const rb = await rebootP;
      assert.equal(rb.boot, 'b-2');
      // Verify strict ordering: drain -> reconcile -> close_clean_root -> init_reboot!
      const tl = h.stats().timeline;
      const lastDrain = tl.lastIndexOf('drain:b-1');
      const lastClose = tl.lastIndexOf('close_clean_root');
      const lastInitReboot = tl.lastIndexOf('init_reboot:b-1');
      assert.ok(lastDrain >= 0 && lastClose > lastDrain && lastInitReboot > lastClose, `R5-H9 ordering violated: ${JSON.stringify(tl)}`);
    } finally {
      releaseClose?.();
      h.dispose();
    }

    // Also verify symmetrically: direct machine_init_action(reboot) in flight blocks machine_reboot with EBUSY!
    let releaseDirect;
    const directGate = new Promise(resolve => { releaseDirect = resolve; });
    let directEntered;
    const directReady = new Promise(resolve => { directEntered = resolve; });
    const hSym = await spawnR6Worker({
      machineInitActionImpl: async (req, ctrl) => {
        if (req.op === 'reboot') {
          directEntered();
          await directGate;
          return JSON.stringify({ boot: ctrl.advanceBoot(), services: [] });
        }
        return JSON.stringify({ boot: ctrl.getBoot(), services: [] });
      },
    });
    try {
      const directP = hSym.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } });
      await directReady;
      await assert.rejects(
        hSym.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M20: machine_reboot must reject EBUSY while direct machine_init_action(reboot) is in flight',
      );
      releaseDirect();
      const res = await directP;
      assert.equal(res.boot, 'b-2');
    } finally {
      releaseDirect?.();
      hSym.dispose();
    }
  }

  // 5. R5-M12: `system_power_action` MUST claim `pendingPowerAction` and `rootLifecycleInFlight`
  //    synchronously BEFORE any `await` (including executor import AND no-PID-1 fallback close)!
  {
    let releaseExecImport;
    const execImportGate = new Promise(resolve => { releaseExecImport = resolve; });
    let execImportStarted;
    const execImportEntered = new Promise(resolve => { execImportStarted = resolve; });
    let gateImportArmed = false;
    let gatedImport = false;
    let releaseFallbackClose;
    const fallbackCloseGate = new Promise(resolve => { releaseFallbackClose = resolve; });
    let fallbackCloseStarted;
    const fallbackCloseEntered = new Promise(resolve => { fallbackCloseStarted = resolve; });
    let gateCloseArmed = false;
    let gatedClose = false;
    const h = await spawnR6Worker({
      executorImportGate: async () => {
        if (gateImportArmed && !gatedImport) {
          gatedImport = true;
          execImportStarted();
          await execImportGate;
        }
      },
      closeCleanImpl: async () => {
        if (gateCloseArmed && !gatedClose) {
          gatedClose = true;
          fallbackCloseStarted();
          await fallbackCloseGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      // Stop PID 1 so `system_power_action` takes the no-PID-1 fallback after executor import,
      // while `guiExecutor` is still unset so the first `await` is `import('/executor-host.js')`!
      await h.rpc('machine_init_leave', {});
      gateImportArmed = true;
      gateCloseArmed = true;
      // Launch system_power_action (reboot) — pauses at first `await import('/executor-host.js')`!
      const p1 = h.rpc('system_power_action', { action: 'reboot', bootMenu: false });
      await execImportEntered;
      // Even BEFORE executor import finishes, conflicting lifecycle ops MUST reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M12: machine_reboot must reject EBUSY while system_power_action awaits executor import',
      );
      await assert.rejects(
        h.rpc('system_power_action', { action: 'poweroff' }),
        err => err.errno === 'EBUSY',
        'R5-M12: conflicting poweroff must reject EBUSY while reboot awaits executor import',
      );
      await assert.rejects(
        h.rpc('close_clean_root', {}),
        err => err.errno === 'EBUSY',
        'R5-M12: close_clean_root must reject EBUSY while system_power_action is in flight',
      );
      await assert.rejects(
        h.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } }),
        err => err.errno === 'EBUSY',
        'R5-M12: direct machine_init_action(reboot) must reject EBUSY while system_power_action is in flight',
      );
      // Same-action caller coalesces & upgrades bootMenu!
      const p2 = h.rpc('system_power_action', { action: 'reboot', bootMenu: true });

      // Release executor import -> PID 1 is stopped, so it enters no-PID-1 fallback close_clean_root()!
      releaseExecImport();
      await fallbackCloseEntered;
      // During no-PID-1 fallback close_clean_root(), machine_reboot MUST STILL reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M12: machine_reboot must reject EBUSY during no-PID-1 fallback close_clean_root',
      );
      releaseFallbackClose();
      const [r1, r2] = await Promise.all([p1, p2]);
      assert.equal(r1.ok, true);
      assert.equal(r1.bootMenu, true);
      assert.equal(r2.bootMenu, true);
      // Once settled, lifecycle locks are released cleanly!
      const after = await h.rpc('close_clean_root', {});
      assert.equal(after.closed, true);
    } finally {
      releaseExecImport?.();
      releaseFallbackClose?.();
      h.dispose();
    }
  }

  // 6. R5-M19: During parallel `gui_start_desktop`, if `desktop-shell-root.service` starts
  //    while `compositor.service` fails (`desktopActive` stays `false`), `login_refresh` MUST
  //    include `Boolean(activeDesktopShell)` in `hadDesktop` and tear it down before `login.reset()`!
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    const units = new Map([['compositor.service', 'failed'], ['desktop-shell-root.service', 'inactive']]);
    const h = await spawnR6Worker({
      loginState,
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start') {
          if (req.unit === 'desktop-shell-root.service') units.set(req.unit, 'active');
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          const st = units.get(req.unit) ?? 'inactive';
          return {
            status: 'unit',
            unit: { name: req.unit, state: st, ...(st === 'failed' ? { last_error: 'compositor failed' } : {}) },
          };
        }
        return { status: 'ok' };
      },
    });
    try {
      await assert.rejects(
        h.rpc('gui_start_desktop', {}),
        err => err.errno === 'EIO' && /compositor failed/.test(err.message),
      );
      assert.equal(units.get('desktop-shell-root.service'), 'active', 'R5-M19 setup: desktop-shell-root.service became active while compositor failed');

      // Switch local account to alice and call login_refresh -> MUST tear down desktop-shell-root.service
      // BEFORE login.reset() and NOT try to launch a replacement shell while desktopActive is false!
      loginState.uid = 60004;
      loginState.gid = 60004;
      loginState.id = 'sid-alice';
      loginState.user = 'alice';
      await h.rpc('login_refresh', {});
      assert.equal(units.get('desktop-shell-root.service'), 'inactive', 'R5-M19: login_refresh must tear down partially started activeDesktopShell');
      const aliceShellStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start');
      assert.equal(aliceShellStarts.length, 0, 'R5-M19: must not start replacement desktop-shell when desktopActive was false');
    } finally {
      h.dispose();
    }
  }

  // 7. R5-L10 & R5-L11 (`web/gui/compat-bridge.js`):
  //    (a) Superseded `bootInitialWithRetry` MUST NOT clobber `restartGraphical()`'s `bootPromise`
  //        or prematurely resolve `desktopReadyResolve` in `finally`.
  //    (b) After sleeping until deadline, `bootInitialWithRetry` MUST re-check `Date.now() < deadline`
  //        and NOT launch an extra `bootDesktopSession(false)` attempt!
  {
    const compatBundled = await esbuildMod.build({
      absWorkingDir: ROOT,
      stdin: {
        contents: `
          import { installDesktopCompatBridge } from './web/gui/compat-bridge.js';
          globalThis.__createDesktopCompatBridge = installDesktopCompatBridge;
        `,
        resolveDir: ROOT,
        loader: 'js',
      },
      bundle: true,
      write: false,
      format: 'iife',
      minify: false,
      plugins: [{
        name: 'mock-compat-deps-r6',
        setup(build) {
          build.onResolve({ filter: /\/kernel\/protocol\.js$/ }, () => ({ path: 'mock-protocol', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-protocol$/, namespace: 'mock' }, () => ({
            contents: `
              export const kernelCall = (...a) => globalThis.__mockKernelCall(...a);
              export const kernelPort = () => globalThis.__mockKernelPort();
            `,
          }));
          build.onResolve({ filter: /host-adapter\.js$/ }, () => ({ path: 'mock-adapter', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-adapter$/, namespace: 'mock' }, () => ({
            contents: `export class HostPresentationAdapter { constructor() { this.surfaces = new Map(); } display() {} }`,
          }));
          build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
            contents: `export const createHostMediaBroker = () => ({ resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {} });`,
          }));
          build.onResolve({ filter: /source-registry\.js$/ }, () => ({ path: 'mock-sr', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-sr$/, namespace: 'mock' }, () => ({
            contents: `export const savedSourceStore = { async list() { return []; } };`,
          }));
          build.onResolve({ filter: /pqc-auth-client\.js$/ }, () => ({ path: 'mock-pqc-auth', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-auth$/, namespace: 'mock' }, () => ({
            contents: `export const getRecoveryKeyVerifiedAt = () => 0; export const isStrictVolatileMode = () => false;`,
          }));
          build.onResolve({ filter: /pqc-bootstrap-modal\.js$/ }, () => ({ path: 'mock-pqc-modal', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-modal$/, namespace: 'mock' }, () => ({
            contents: `export const dismissOneTimeSecretDialogs = () => {};`,
          }));
        },
      }],
    });

    // 7a. R5-L10: Superseded bootInitialWithRetry does not clobber restartGraphical() bootPromise!
    {
      let releaseInitialStart;
      const initialStartGate = new Promise(resolve => { releaseInitialStart = resolve; });
      let releaseRestart;
      const restartGate = new Promise(resolve => { releaseRestart = resolve; });
      let shellInputsSent = 0;
      const handlers = new Map();
      const activeTimers = new Set();
      const mockPort = {
        on(ev, fn) { handlers.set(ev, fn); },
        async request(type, args) {
          if (type === 'gui_start_desktop') {
            await initialStartGate;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          if (type === 'gui_restart_desktop') {
            await restartGate;
            return { supported: true, seatEpoch: 2 };
          }
          if (type === 'gui_host_event' || type === 'gui_input') {
            if (args?.event?.op === 'seat_layout_init') {
              handlers.get('gui-display')?.({ op: 'layout_ready' });
            }
            if (args?.event?.op === 'shell_input') shellInputsSent += 1;
            return null;
          }
          if (type === 'gui_start') return 201;
          return null;
        },
      };
      const sb = {
        crossOriginIsolated: true,
        location: new URL('http://127.0.0.1:8787/'),
        URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
        sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        ResizeObserver: class { observe() {} },
        CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
        Event: class Event { constructor(type) { this.type = type; } },
        document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
        addEventListener() {}, dispatchEvent() {},
        console: { log() {}, warn() {}, error() {}, info() {} },
        setTimeout: (fn, ms, ...a) => {
          const t = setTimeout(() => { activeTimers.delete(t); fn(...a); }, Math.min(ms, 10));
          t.unref?.(); activeTimers.add(t); return t;
        },
        clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
        __mockKernelCall: async () => null,
        __mockKernelPort: () => mockPort,
      };
      sb.window = sb; sb.self = sb; sb.globalThis = sb;
      try {
        vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
        const bridge = sb.__createDesktopCompatBridge({});
        bridge.start({});
        // Start restartGraphical while initial boot is still blocked!
        const restartP = bridge.restartGraphical();
        // Now let the superseded initial boot reject and run its finally block!
        releaseInitialStart();
        await new Promise(r => setTimeout(r, 30));
        // Enqueue a shellInput while restartGraphical is STILL pending: if bootPromise was
        // NOT clobbered to null by the superseded initial boot, shellInput chains onto restartP!
        bridge.shellInput({ action: 'toggle_launcher' });
        assert.equal(shellInputsSent, 0, 'R5-L10: shellInput must wait while restartGraphical is still in flight');
        releaseRestart();
        await restartP;
        await new Promise(r => setTimeout(r, 30));
        assert.equal(shellInputsSent, 1, 'R5-L10: queued shellInput must flush once restartGraphical completes (bootPromise was not clobbered!)');
      } finally {
        releaseInitialStart?.();
        releaseRestart?.();
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      }
    }

    // 7b. R5-L11: After sleeping past deadline, bootInitialWithRetry MUST NOT launch an extra attempt!
    {
      let nowMs = 1_000_000;
      let startAttempts = 0;
      const activeTimers = new Set();
      const mockPort = {
        on() {},
        async request(type) {
          if (type === 'gui_start_desktop') {
            startAttempts += 1;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          return null;
        },
      };
      const FakeDate = class extends Date {
        static now() { return nowMs; }
      };
      const sb = {
        Date: FakeDate,
        crossOriginIsolated: true,
        location: new URL('http://127.0.0.1:8787/'),
        URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
        sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        ResizeObserver: class { observe() {} },
        CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
        Event: class Event { constructor(type) { this.type = type; } },
        document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
        addEventListener() {}, dispatchEvent() {},
        console: { log() {}, warn() {}, error() {}, info() {} },
        setTimeout: (fn, ms, ...a) => {
          const t = setTimeout(() => {
            activeTimers.delete(t);
            // Advance fake clock past the 12_000ms deadline during the first retry sleep!
            nowMs += 15_000;
            fn(...a);
          }, 5);
          t.unref?.(); activeTimers.add(t); return t;
        },
        clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
        __mockKernelCall: async () => null,
        __mockKernelPort: () => mockPort,
      };
      sb.window = sb; sb.self = sb; sb.globalThis = sb;
      try {
        vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
        const bridge = sb.__createDesktopCompatBridge({});
        bridge.start({});
        await new Promise(r => setTimeout(r, 60));
        assert.equal(startAttempts, 1, 'R5-L11: must not launch another bootDesktopSession(false) attempt once deadline elapses during sleep');
      } finally {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      }
    }
  }
});

test('Phase 4 R7 (R6-H5, E2E #3, R6-M22, R6-M24, R6-M25, R6-L8): reboot trap-child/SIGKILL/fail-closed, concurrent mount_vfs_sys during login_refresh, disabled desktop-shell, sync_account EBUSY, and power-action timeout guard', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundledClient = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_RELEASE_ID__: JSON.stringify('rel-p4-r7'),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_SW_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_OFFLINE_INSTALLER_V__: JSON.stringify(''),
      __OS_BOOT_STORAGE_V__: JSON.stringify(''),
      __OS_CLOUDFS_OPFS_V__: JSON.stringify(''),
      __OS_CONSOLE_WINDOW_V__: JSON.stringify(''),
      __OS_RELEASE_V__: JSON.stringify(''),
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
  const workerBundleCode = bundledClient.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  const bundledWorkspaces = await esbuildMod.build({
    absWorkingDir: ROOT,
    stdin: {
      contents: `
        import { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter } from './web/kernel/workspaces.js';
        globalThis.__realWorkspaces = { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter };
      `,
      resolveDir: ROOT,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
  });
  const workspacesBundleCode = bundledWorkspaces.outputFiles[0].text;

  async function spawnR7Worker({
    closeCleanImpl = null,
    controlRpcImpl = null,
    lockStatusImpl = null,
    drainImpl = null,
    forceKillImpl = null,
    liveUserPidsImpl = null,
    reconcileImpl = null,
    syncAccountImpl = null,
    powerControlRpcImpl = null,
    useRealWorkspaces = false,
    sessionEndImpl = null,
    sessionBeginImpl = null,
    ensureUserSessionImpl = null,
    vfsSysImpl = null,
    mountSocketOpImpl = null,
    getcredsProcImpl = null,
    customDate = null,
    customSetTimeout = null,
    pid1ExecImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let drainCalls = 0;
    let forceKillCalls = 0;
    let closeCleanCalls = 0;
    let rebootActionCalls = 0;
    let syncAccountCalls = 0;
    const rpcLog = [];
    const timeline = [];
    const events = [];
    const activeTimers = new Set();

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() {
        timeline.push('boot_vfs');
        return JSON.stringify({ ok: true });
      }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() {
        timeline.push('boot_cowfs_root');
        return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r7' } });
      }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot mismatch: ${boot} != ${currentBoot}` };
        }
      }
      machine_drain_for_reboot(boot) {
        drainCalls += 1;
        timeline.push(`drain:${boot}`);
        if (!boot || boot !== currentBoot) throw { errno: 'ESTALE' };
        if (drainImpl) return JSON.stringify(drainImpl(boot));
        return JSON.stringify({ signalled: 0, pids: [] });
      }
      machine_force_kill_for_reboot(boot) {
        forceKillCalls += 1;
        timeline.push(`force_kill:${boot}`);
        if (!boot || boot !== currentBoot) throw { errno: 'ESTALE' };
        if (forceKillImpl) return JSON.stringify(forceKillImpl(boot));
        return JSON.stringify({ killed: 0, pids: [] });
      }
      live_user_pids() {
        if (liveUserPidsImpl) return JSON.stringify(liveUserPidsImpl());
        return JSON.stringify([]);
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'reboot') {
          timeline.push(`init_reboot:${req.boot}`);
          rebootActionCalls += 1;
          if (!req.boot || req.boot !== currentBoot) throw { errno: 'ESTALE' };
          bootSeq += 1;
          currentBoot = `b-${bootSeq}`;
        }
        return JSON.stringify({ boot: currentBoot, services: [] });
      }
      async close_clean_root() {
        closeCleanCalls += 1;
        timeline.push('close_clean_root');
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      sync_account(argJson) {
        syncAccountCalls += 1;
        timeline.push('sync_account');
        if (syncAccountImpl) return JSON.stringify(syncAccountImpl(JSON.parse(argJson)));
        const parsed = JSON.parse(argJson);
        return JSON.stringify({ uid: parsed.uid ?? loginState.uid, gid: parsed.gid ?? loginState.gid });
      }
      async login_session_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'inspect') return JSON.stringify({ ...loginState });
        return JSON.stringify({ ...loginState, sessions: [] });
      }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid, groups: [] }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() {
        if (lockStatusImpl) return lockStatusImpl();
        return { uid: loginState.uid, username: loginState.user };
      }
      async gui_local_switch_user(username) {
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}-${loginState.generation + 1}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : `/home/${username}` };
      }
      async ensure_user_session_rpc(sid) {
        timeline.push(`ensure_user_session:${sid}`);
        if (ensureUserSessionImpl) return ensureUserSessionImpl(sid);
        return { status: 'ok' };
      }
      gui_session_helper(sid) {
        return sid === 'sid-alice' ? 16 : 77;
      }
      async getcreds_proc(pid, name) {
        if (getcredsProcImpl) return JSON.stringify(await getcredsProcImpl(pid, name));
        return JSON.stringify({ uid: loginState.uid, gid: loginState.gid });
      }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        timeline.push(`svc:${isSystem ? 'sys' : 'user'}:${sid}:${req.op}:${req.unit}`);
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active', enabled: true } };
        return { status: 'ok' };
      }
      async system_power_control_rpc(action) {
        timeline.push(`power_rpc:${action}`);
        if (powerControlRpcImpl) return powerControlRpcImpl(action);
        return { status: 'ok' };
      }
      async session_begin(sid, uid, gid) {
        timeline.push(`session_begin:${sid}:${uid}`);
        if (sessionBeginImpl) return sessionBeginImpl(sid, uid, gid);
        return null;
      }
      async session_end(sid) {
        timeline.push(`session_end:${sid}`);
        if (sessionEndImpl) return sessionEndImpl(sid);
        return null;
      }
      set_active_session() {}
      async vfs_sys(sid, batchJson) {
        timeline.push(`vfs_sys:${sid}`);
        if (vfsSysImpl) return JSON.stringify(await vfsSysImpl(sid, JSON.parse(batchJson)));
        return JSON.stringify({ results: [{ ok: { uid: loginState.uid, user: loginState.user } }] });
      }
      async reexec() { return JSON.stringify({ pid: 1, path: '/usr/bin/init' }); }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_mkdirat() { return null; }
      async proc_sys() { return JSON.stringify({ results: [{ ok: null }] }); }
      async proc_statat(_pid, _dirfd, path) {
        if (typeof path === 'string' && path.endsWith('/desktop-actions.sock')) {
          return { mode: 0o140600, uid: loginState.uid };
        }
        if (typeof path === 'string' && path.startsWith('/run/user/')) {
          return { mode: 0o040700, uid: loginState.uid };
        }
        return { mode: 0o100644, uid: loginState.uid };
      }
      async proc_unlinkat() { return null; }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };
    const responses = new Map();
    let reqId = 1;
    let realWs = null;
    const sandbox = {
      ...(customDate ? { Date: customDate } : {}),
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated: true,
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      atob,
      btoa,
      Uint32Array,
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
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        if (customSetTimeout) return customSetTimeout(fn, ms, activeTimers, ...a);
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          return {
            setSharingPolicy() {},
            setLoginRefreshWaiter(fn) { realWs?.setLoginRefreshWaiter?.(fn); },
            async resetMountHost() {},
            async reconcile() {
              timeline.push('reconcile');
              if (reconcileImpl) await reconcileImpl();
            },
            async currentWorkspace(opts) {
              if (realWs) return realWs.currentWorkspace(opts);
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            async endWorkspace(id) {
              if (realWs) return realWs.endWorkspace(id);
            },
            async request(type, args) {
              if (realWs && type.startsWith('mount_')) return realWs.mountRequest(type, args);
              return null;
            },
            mountSocketOp: async req => {
              if (mountSocketOpImpl) return mountSocketOpImpl(req);
              return {};
            },
            async exec(argv, opts) {
              if (pid1ExecImpl) return pid1ExecImpl(argv, opts);
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                timeline.push('login_reset');
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call(req) {
                if (req.op === 'inspect') return { ...loginState };
                return { ...loginState };
              }
              current() { return { connected: true, session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.type === 'event') {
          events.push(msg);
        }
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    if (useRealWorkspaces) {
      vm.runInContext(workspacesBundleCode, ctx);
      realWs = sandbox.__realWorkspaces;
    }
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({
        currentBoot,
        drainCalls,
        forceKillCalls,
        closeCleanCalls,
        rebootActionCalls,
        syncAccountCalls,
        rpcLog,
        timeline,
        events,
      }),
    };
  }

  // 1a. R6-H5 Part 1: Shutdown trap spawns child PID 43 when parent PID 42 exits;
  //     `machine_reboot` MUST detect child PID 43 via `live_user_pids()`, re-signal via
  //     `machine_drain_for_reboot` + `reconcile()`, and complete cleanly without SIGKILL.
  {
    let livePids = [42];
    let drainRound = 0;
    const h = await spawnR7Worker({
      drainImpl: () => {
        drainRound += 1;
        return { signalled: livePids.length, pids: [...livePids] };
      },
      reconcileImpl: async () => {
        if (drainRound === 1 && livePids.includes(42)) {
          // Parent 42 exits after spawning trap child 43!
          livePids = [43];
        } else if (drainRound >= 2 && livePids.includes(43)) {
          livePids = [];
        }
      },
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      const res = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(res.boot, 'b-2');
      assert.equal(h.stats().drainCalls, 2, 'R6-H5: trap child 43 must trigger a second machine_drain_for_reboot');
      assert.equal(h.stats().forceKillCalls, 0, 'R6-H5: clean trap-child drain must not escalate to SIGKILL');
      assert.equal(h.stats().closeCleanCalls, 1);
      assert.deepEqual(livePids, []);
    } finally {
      h.dispose();
    }
  }

  // 1b. R6-H5 Part 2: Process PID 55 ignores SIGTERM past 1000ms grace deadline;
  //     `machine_reboot` MUST escalate to `machine_force_kill_for_reboot` + `reconcile()`,
  //     reap PID 55, and ONLY THEN call `close_clean_root()`.
  {
    let nowMs = 2_000_000;
    const FakeDate = class extends Date { static now() { return nowMs; } };
    let livePids = [55];
    let killSignalled = false;
    const h = await spawnR7Worker({
      customDate: FakeDate,
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(ms, 250);
          fn(...a);
        }, 1);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      forceKillImpl: () => {
        killSignalled = true;
        return { killed: livePids.length, pids: [...livePids] };
      },
      reconcileImpl: async () => {
        if (killSignalled) livePids = [];
      },
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      const res = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(res.boot, 'b-2');
      assert.equal(h.stats().forceKillCalls, 1, 'R6-H5: survivor past grace deadline must escalate to machine_force_kill_for_reboot');
      assert.equal(h.stats().closeCleanCalls, 1);
      const tl = h.stats().timeline;
      const killIdx = tl.indexOf('force_kill:b-1');
      const closeIdx = tl.indexOf('close_clean_root');
      assert.ok(killIdx >= 0 && closeIdx > killIdx, `R6-H5: force_kill must precede close_clean_root (${JSON.stringify(tl)})`);
    } finally {
      h.dispose();
    }
  }

  // 1c. R6-H5 Part 3: Unkillable survivor PID 66 remains live after SIGKILL + 500ms reap wait;
  //     `machine_reboot` MUST fail closed (`EBUSY`) WITHOUT calling `close_clean_root()` or
  //     rotating `currentBoot`, and a later retry MUST succeed once PID 66 exits.
  {
    let nowMs = 3_000_000;
    const FakeDate = class extends Date { static now() { return nowMs; } };
    let livePids = [66];
    const h = await spawnR7Worker({
      customDate: FakeDate,
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(ms, 200);
          fn(...a);
        }, 1);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      forceKillImpl: () => ({ killed: livePids.length, pids: [...livePids] }),
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R6-H5: unkillable survivor must fail machine_reboot closed with EBUSY',
      );
      assert.equal(h.stats().forceKillCalls, 1, 'R6-H5: must attempt SIGKILL before failing closed');
      assert.equal(h.stats().closeCleanCalls, 0, 'R6-H5: MUST NOT call close_clean_root while survivor PID 66 is live');
      assert.equal(h.stats().rebootActionCalls, 0, 'R6-H5: MUST NOT rotate boot identity on EBUSY');
      assert.equal(h.stats().currentBoot, 'b-1');

      // Once survivor exits, retry with same boot generation succeeds cleanly!
      livePids = [];
      const retried = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(retried.boot, 'b-2');
      assert.equal(h.stats().closeCleanCalls, 1);
    } finally {
      h.dispose();
    }
  }

  // 2. LIVE E2E #3 (`local-isolation` `alice -> bob` concurrent `mount_vfs_sys` during `login_refresh`):
  //    While `login_refresh` is stopping alice's desktop shell over alice's `gui-session-helper` (pid 16),
  //    a concurrent `mount_vfs_sys` MUST wait behind `loginRefreshTail` and NEVER reap alice's session
  //    (`session_end('sid-alice')`) mid-RPC; `login_refresh`'s own internal `currentWorkspace({ skipLoginRefreshWait: true })`
  //    MUST NOT deadlock and MUST start bob's user session + desktop shell cleanly!
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const helperAlive = new Set([16]);
    let releaseAliceStop;
    const aliceStopGate = new Promise(resolve => { releaseAliceStop = resolve; });
    let aliceStopEntered;
    const aliceStopStarted = new Promise(resolve => { aliceStopEntered = resolve; });
    const units = new Map([
      ['compositor.service', 'inactive'],
      ['graphical.target', 'inactive'],
      ['desktop-shell.service', 'inactive'],
    ]);
    let aliceStopRpcDone = false;
    let helperKilledMidRpc = false;
    const boundSockets = [];

    const h = await spawnR7Worker({
      useRealWorkspaces: true,
      loginState,
      sessionEndImpl: sid => {
        if (sid === 'sid-alice') {
          helperAlive.delete(16);
          if (!aliceStopRpcDone) helperKilledMidRpc = true;
        }
      },
      getcredsProcImpl: async pid => {
        if (!helperAlive.has(pid)) throw { errno: 'ESRCH', detail: `helper pid ${pid} reaped` };
        return { uid: 60001, gid: 60001 };
      },
      mountSocketOpImpl: async ({ pid, args }) => {
        if (pid === 16 && !helperAlive.has(16)) throw { errno: 'EBADF', detail: 'helper pid 16 reaped mid-RPC' };
        if (args.op === 'create') return { sockId: 80 };
        if (args.op === 'bind') {
          boundSockets.push(`bind:${pid}:${args.path}`);
          return {};
        }
        if (args.op === 'listen' || args.op === 'set_nonblock' || args.op === 'close') return {};
        if (args.op === 'accept') return { wouldBlock: true };
        if (args.op === 'connect') return { peerCred: { uid: 60001, gid: 60001, pid: 100 } };
        if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').length };
        if (args.op === 'recvmsg') {
          if (!aliceStopRpcDone) {
            aliceStopEntered();
            await aliceStopGate;
            if (!helperAlive.has(16)) throw { errno: 'EBADF', detail: 'helper pid 16 reaped mid-RPC' };
            aliceStopRpcDone = true;
            units.set('desktop-shell.service', 'inactive');
          }
          const payload = JSON.stringify(
            units.get('desktop-shell.service') === 'inactive'
              ? { status: 'unit', unit: { name: 'desktop-shell.service', state: 'inactive', enabled: true } }
              : { status: 'ok' },
          ) + '\n';
          return { data: Buffer.from(payload, 'utf8').toString('base64') };
        }
        return {};
      },
      controlRpcImpl: async (isSystem, sid, req) => {
        if (!isSystem && sid === 'sid-alice' && req.op === 'stop') {
          // Simulate rotated session EACCES on gui_service_control_rpc -> forces helperPid=16 fallback!
          throw { errno: 'EACCES', detail: 'session rotated to bob' };
        }
        if (req.op === 'start') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive', enabled: true } };
        }
        return { status: 'ok' };
      },
    });
    try {
      // Boot desktop as alice and populate workspaces.js `spaces` with `sid-alice`.
      await h.rpc('gui_start_desktop', {});
      await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      assert.ok(helperAlive.has(16));

      // Rotate kernel login session to bob (`suites.rs:672`), then dispatch `login_refresh`
      // (`suites.rs:677`) and IMMEDIATELY fire concurrent `mount_vfs_sys` (`suites.rs:678`).
      loginState.uid = 60002;
      loginState.gid = 60002;
      loginState.id = 'sid-bob';
      loginState.user = 'bob';
      loginState.generation = 2;

      const refreshP = h.rpc('login_refresh', {});
      await aliceStopStarted;
      const sysP = h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      await new Promise(r => setTimeout(r, 25));

      // While alice's stop RPC is in flight, alice's helper MUST STILL BE ALIVE!
      assert.equal(helperKilledMidRpc, false, 'E2E #3: concurrent mount_vfs_sys must NOT call session_end(sid-alice) mid-login_refresh');
      assert.ok(helperAlive.has(16), 'E2E #3: alice gui-session-helper pid 16 must stay alive until stopDesktopShellForOwner finishes');

      // Release alice's stop RPC -> both login_refresh AND mount_vfs_sys must complete without deadlock!
      releaseAliceStop();
      const [refreshRes, sysRes] = await Promise.all([refreshP, sysP]);
      assert.equal(refreshRes.session.id, 'sid-bob');
      assert.equal(sysRes[0].ok.uid, 60002);
      const tl = h.stats().timeline;
      assert.ok(tl.includes('ensure_user_session:sid-bob'), `E2E #3: bob user-session must start after login_refresh (${JSON.stringify(tl)})`);
      assert.ok(boundSockets.includes('bind:77:/run/user/60002/desktop-actions.sock'), `E2E #3: bob desktop-actions.sock must bind without deadlocking on loginRefreshTail (${JSON.stringify(boundSockets)})`);
      assert.ok(tl.includes('session_end:sid-alice'), 'E2E #3: sid-alice must still be cleanly ended after stop finishes');
      assert.ok(tl.includes('session_begin:sid-bob:60002'), 'E2E #3: sid-bob workspace must be created cleanly');
    } finally {
      releaseAliceStop?.();
      h.dispose();
    }
  }

  // 2b. LIVE E2E #3 pre-flight race: if `mount_vfs_sys` rotates `spaces` (`sid-alice -> sid-bob`)
  //     BEFORE `os:login-changed` triggers `login_refresh`, `beforeEndWorkspace` stops alice's
  //     desktop shell BEFORE `session_end('sid-alice')` reaps alice's helper, and the subsequent
  //     `login_refresh` still boots bob's user session + desktop shell cleanly!
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const helperAlive = new Set([16]);
    const units = new Map([
      ['compositor.service', 'inactive'],
      ['graphical.target', 'inactive'],
      ['desktop-shell.service', 'inactive'],
    ]);
    let aliceStopRpcDone = false;
    let helperKilledBeforeStop = false;

    const h = await spawnR7Worker({
      useRealWorkspaces: true,
      loginState,
      sessionEndImpl: sid => {
        if (sid === 'sid-alice') {
          helperAlive.delete(16);
          if (!aliceStopRpcDone) helperKilledBeforeStop = true;
        }
      },
      getcredsProcImpl: async pid => {
        if (!helperAlive.has(pid)) throw { errno: 'ESRCH' };
        return { uid: 60001, gid: 60001 };
      },
      mountSocketOpImpl: async ({ pid, args }) => {
        if (pid === 16 && !helperAlive.has(16)) throw { errno: 'EBADF' };
        if (args.op === 'create') return { sockId: 81 };
        if (args.op === 'bind' || args.op === 'listen' || args.op === 'set_nonblock' || args.op === 'close') return {};
        if (args.op === 'accept') return { wouldBlock: true };
        if (args.op === 'connect') return { peerCred: { uid: 60001, gid: 60001, pid: 100 } };
        if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').length };
        if (args.op === 'recvmsg') {
          aliceStopRpcDone = true;
          units.set('desktop-shell.service', 'inactive');
          const payload = JSON.stringify({ status: 'unit', unit: { name: 'desktop-shell.service', state: 'inactive', enabled: true } }) + '\n';
          return { data: Buffer.from(payload, 'utf8').toString('base64') };
        }
        return {};
      },
      controlRpcImpl: async (isSystem, sid, req) => {
        if (!isSystem && sid === 'sid-alice' && req.op === 'stop') {
          throw { errno: 'EACCES', detail: 'session rotated to bob' };
        }
        if (req.op === 'start') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive', enabled: true } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      loginState.uid = 60002;
      loginState.gid = 60002;
      loginState.id = 'sid-bob';
      loginState.user = 'bob';
      loginState.generation = 2;

      // Call mount_vfs_sys FIRST (before login_refresh arrives) -> beforeEndWorkspace must stop alice cleanly!
      const sysRes = await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      assert.equal(sysRes[0].ok.uid, 60002);
      assert.equal(helperKilledBeforeStop, false, 'E2E #3 pre-flight: alice desktop shell must stop before session_end(sid-alice)');
      assert.equal(aliceStopRpcDone, true);

      // Now login_refresh arrives -> must still launch bob's user-session & desktop shell cleanly!
      const refreshRes = await h.rpc('login_refresh', {});
      assert.equal(refreshRes.session.id, 'sid-bob');
      assert.ok(h.stats().timeline.includes('ensure_user_session:sid-bob'));
    } finally {
      h.dispose();
    }
  }

  // 3. R6-M22: `startAndWaitDesktopShell` MUST NOT override explicit unit disablement
  //    (`shellStatus.unit.enabled === false`) when starting non-root `graphical.target`.
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const h = await spawnR7Worker({
      loginState,
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start') return { status: 'ok' };
        if (req.op === 'stop') return { status: 'ok' };
        if (req.op === 'status') {
          if (isSystem && req.unit === 'compositor.service') {
            return { status: 'unit', unit: { name: req.unit, state: 'active', enabled: true } };
          }
          return { status: 'unit', unit: { name: req.unit, state: 'inactive', enabled: false } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await assert.rejects(
        h.rpc('gui_start_desktop', {}),
        err => err.errno === 'EACCES' && /disabled/i.test(err.message),
        'R6-M22: disabled desktop-shell.service must fail without explicit override start',
      );
      const explicitStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start' && r.unit === 'desktop-shell.service');
      assert.equal(explicitStarts.length, 0, 'R6-M22: MUST NOT send op=start for explicitly disabled desktop-shell.service');
    } finally {
      h.dispose();
    }
  }

  // 4. R6-M24: `sync_account` MUST reject `EBUSY` while `machine_reboot` is in flight.
  {
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeEntered;
    const closeStarted = new Promise(resolve => { closeEntered = resolve; });
    const h = await spawnR7Worker({
      closeCleanImpl: async () => {
        closeEntered();
        await closeGate;
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeStarted;
      await assert.rejects(
        h.rpc('sync_account', { uid: 60001, gid: 60001 }),
        err => err.errno === 'EBUSY',
        'R6-M24: sync_account must reject EBUSY while machine_reboot is in flight',
      );
      assert.equal(h.stats().syncAccountCalls, 0, 'R6-M24: kernel.sync_account must not be invoked during reboot');
      releaseClose();
      await rebootP;
      const synced = await h.rpc('sync_account', { uid: 60001, gid: 60001 });
      assert.equal(synced.uid, 60001);
      assert.equal(h.stats().syncAccountCalls, 1);
    } finally {
      releaseClose?.();
      h.dispose();
    }
  }

  // 5. R6-M25, R6-L8 & R7-H1: `system_power_action` timeout while PID 1 teardown is still active
  //    MUST keep `pendingPowerAction` and `rootLifecycleInFlight` held until PID 1 finishes,
  //    MUST NOT emit any `unhandledRejection` from a floating `.finally()` promise, AND once PID 1
  //    finally exits cleanly MUST complete the reboot (headless remount OR `system-reboot` broadcast
  //    when desktop is attached) and release lifecycle locks!
  {
    const unhandled = [];
    const onUnhandled = reason => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    let finishPid1 = null;
    let pid1LaunchCount = 0;
    let triggerPowerTimeout = null;
    let failPowerRpc = false;
    const h = await spawnR7Worker({
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        if (ms === 20_000) {
          triggerPowerTimeout = () => fn(...a);
          return 999_001;
        }
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      powerControlRpcImpl: async () => {
        if (failPowerRpc) return { status: 'error', errno: 'EPERM', message: 'denied' };
        return { status: 'ok' };
      },
      pid1ExecImpl: async (_argv, opts) => {
        pid1LaunchCount += 1;
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      // Wait briefly so launchLocalInit() marks localInitState = 'running' with live localInitJob.
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof finishPid1 === 'function', 'PID 1 job must be running');
      assert.equal(pid1LaunchCount, 1);

      // 5a. R6-L8: Rejected power RPC emits ZERO unhandledRejection!
      failPowerRpc = true;
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EPERM',
      );
      await new Promise(r => setTimeout(r, 20));
      assert.equal(unhandled.length, 0, `R6-L8: rejected system_power_action must emit 0 unhandledRejection, got ${unhandled.length}`);

      // 5b. R6-M25 + R6-L8 + R7-H1 (headless): Accepted power RPC times out while PID 1 teardown is still active!
      failPowerRpc = false;
      const powerP = h.rpc('system_power_action', { action: 'reboot' });
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof triggerPowerTimeout === 'function', 'power timeout timer must be armed');
      triggerPowerTimeout();
      await assert.rejects(powerP, err => err.errno === 'ETIMEDOUT');
      await new Promise(r => setTimeout(r, 20));
      assert.equal(unhandled.length, 0, `R6-L8: timed-out system_power_action must emit 0 unhandledRejection, got ${unhandled.length}`);

      // While PID 1 is STILL shutting down after timeout, conflicting lifecycle calls MUST reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R6-M25: machine_reboot must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('close_clean_root', {}),
        err => err.errno === 'EBUSY',
        'R6-M25: close_clean_root must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('sync_account', { uid: 60001, gid: 60001 }),
        err => err.errno === 'EBUSY',
        'R6-M25/M24: sync_account must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EBUSY',
        'R6-M25: repeated system_power_action must reject EBUSY while timed-out PID 1 teardown is active',
      );

      // Now finish PID 1 cleanly -> R7-H1 headless slow reboot MUST complete remount/reboot,
      // rotate boot `b-1 -> b-2`, relaunch PID 1, AND release lifecycle locks!
      finishPid1({ status: 0 });
      await new Promise(r => setTimeout(r, 40));
      const postHeadlessStats = h.stats();
      assert.equal(
        postHeadlessStats.currentBoot,
        'b-2',
        `R7-H1: slow headless reboot must complete remount and rotate boot (${JSON.stringify(postHeadlessStats.timeline)})`,
      );
      assert.equal(postHeadlessStats.rebootActionCalls, 1, 'R7-H1: slow headless reboot must invoke machine_init_action(reboot)');
      assert.ok(
        postHeadlessStats.timeline.includes('init_reboot:b-1')
          && postHeadlessStats.timeline.includes('login_reset')
          && postHeadlessStats.timeline.includes('boot_vfs')
          && postHeadlessStats.timeline.filter(x => x === 'boot_cowfs_root').length >= 2,
        `R7-H1: slow headless reboot must remount root and reset login (${JSON.stringify(postHeadlessStats.timeline)})`,
      );
      assert.equal(pid1LaunchCount, 2, 'R7-H1: slow headless reboot must relaunch PID 1 after remount');
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R6-M25/R7-H1: lifecycle locks must release cleanly once slow headless reboot completes');
      assert.equal(unhandled.length, 0, 'R6-L8: zero unhandledRejection across full power-action timeout lifecycle');
    } finally {
      process.off('unhandledRejection', onUnhandled);
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }

  // 5c. R7-H1 (desktopAttached): After POWER_ACTION_TIMEOUT_MS expires and PID 1 later exits cleanly
  //     with `desktopAttached === true`, `launchLocalInit()` MUST broadcast `system-reboot` (preserving
  //     `bootMenu`) AND release lifecycle locks; fast-path (`!timedOut`) MUST still resolve directly
  //     without broadcasting `system-reboot`.
  {
    const unhandled = [];
    const onUnhandled = reason => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    let finishPid1 = null;
    let triggerPowerTimeout = null;
    const h = await spawnR7Worker({
      mountSocketOpImpl: async ({ args }) => {
        if (args.op === 'create') return { sockId: 82 };
        if (args.op === 'accept') return { wouldBlock: true };
        return {};
      },
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        if (ms === 20_000) {
          triggerPowerTimeout = () => fn(...a);
          return 999_002;
        }
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      pid1ExecImpl: async (_argv, opts) => {
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      await new Promise(r => setTimeout(r, 20));
      await h.rpc('gui_start_desktop', {});

      const powerP = h.rpc('system_power_action', { action: 'reboot', bootMenu: true });
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof triggerPowerTimeout === 'function', 'power timeout timer must be armed');
      triggerPowerTimeout();
      await assert.rejects(powerP, err => err.errno === 'ETIMEDOUT');

      // Lifecycle locks stay held while PID 1 is still shutting down.
      await assert.rejects(h.rpc('close_clean_root', {}), err => err.errno === 'EBUSY');
      await assert.rejects(h.rpc('sync_account', { uid: 60001, gid: 60001 }), err => err.errno === 'EBUSY');

      // PID 1 finally finishes cleanly -> MUST broadcast `system-reboot` with `bootMenu: true` and release locks!
      finishPid1({ status: 0 });
      await new Promise(r => setTimeout(r, 30));
      const rebootEvents = h.stats().events.filter(ev => ev.event === 'system-reboot');
      assert.equal(rebootEvents.length, 1, `R7-H1: desktopAttached slow reboot must broadcast system-reboot (${JSON.stringify(h.stats().events)})`);
      assert.equal(rebootEvents[0].value?.clean, true);
      assert.equal(rebootEvents[0].value?.bootMenu, true);
      assert.equal(h.stats().rebootActionCalls, 0, 'R7-H1: desktopAttached path reloads tab via system-reboot instead of headless remount');
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R7-H1: lifecycle locks must release after broadcasting system-reboot');
      const postSync = await h.rpc('sync_account', { uid: 60001, gid: 60001 });
      assert.equal(postSync.uid, 60001, 'R7-H1: sync_account must succeed after lifecycle locks release');
      assert.equal(unhandled.length, 0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }

  // 5d. R7-H1 fast-path preservation: When PID 1 exits cleanly BEFORE POWER_ACTION_TIMEOUT_MS,
  //     `system_power_action` resolves directly, releases locks, and does NOT double-broadcast `system-reboot`.
  {
    let finishPid1 = null;
    const h = await spawnR7Worker({
      mountSocketOpImpl: async ({ args }) => {
        if (args.op === 'create') return { sockId: 83 };
        if (args.op === 'accept') return { wouldBlock: true };
        return {};
      },
      pid1ExecImpl: async (_argv, opts) => {
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      await new Promise(r => setTimeout(r, 20));
      await h.rpc('gui_start_desktop', {});

      const powerP = h.rpc('system_power_action', { action: 'reboot', bootMenu: false });
      await new Promise(r => setTimeout(r, 20));
      finishPid1({ status: 0 });
      const res = await powerP;
      assert.equal(res.ok, true);
      assert.equal(res.action, 'reboot');
      assert.equal(res.clean, true);
      assert.equal(res.bootMenu, false);
      const rebootEvents = h.stats().events.filter(ev => ev.event === 'system-reboot');
      assert.equal(rebootEvents.length, 0, 'R7-H1 fast-path: non-timedOut reboot must not double-broadcast system-reboot');
      assert.equal(h.stats().rebootActionCalls, 0);
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R7-H1 fast-path: lifecycle locks must release cleanly');
    } finally {
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }
});

// ============================================================================
// Phase 5 (#136): IDB v2 boot_state / security_state, Stage 0 Factory Reset Modal,
// and in-place Stage 2 soft-reboot contracts
// ============================================================================

test('Phase 5 (#136): boot-profile.js IDB v2 non-destructive upgrade, navigator.locks serialization, and monotonic boot_state/security_state', async () => {
  assert.equal(BOOT_PROFILE_DB_VERSION, 2, 'BOOT_PROFILE_DB_VERSION must be 2');

  // Build a multi-store fake IndexedDB starting at v1 with an existing profile record so we
  // prove non-destructive v1 -> v2 schema upgrade preserves `profile` and creates `boot_state`
  // and `security_state`.
  let dbVersion = 1;
  const stores = new Map([
    [
      BOOT_PROFILE_STORE,
      new Map([
        [
          'default',
          {
            version: 1,
            root: { cow_fs: { volume_uuid: 'vol-existing-v1', writer_mode: 'fork_on_busy' } },
            default_user: 'root',
            generation: null,
            recovery: false,
          },
        ],
      ]),
    ],
  ]);
  const upgradeVersions = [];
  const fakeIdbV2 = {
    open(_name, requestedVersion) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        const db = {
          objectStoreNames: {
            contains: storeName => stores.has(storeName),
          },
          createObjectStore(storeName) {
            if (!stores.has(storeName)) stores.set(storeName, new Map());
          },
          transaction(storeName, mode, opts) {
            if (!stores.has(storeName)) {
              throw new Error(`Object store not found: ${storeName}`);
            }
            const map = stores.get(storeName);
            const tx = {
              durability: opts?.durability ?? 'default',
              oncomplete: null,
              onerror: null,
              onabort: null,
              abort() {},
            };
            return {
              get durability() { return tx.durability; },
              set oncomplete(fn) { tx.oncomplete = fn; },
              set onerror(fn) { tx.onerror = fn; },
              set onabort(fn) { tx.onabort = fn; },
              abort() { tx.abort(); },
              objectStore() {
                return {
                  get(key) {
                    const g = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      g.result = map.has(key) ? structuredClone(map.get(key)) : undefined;
                      g.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    });
                    return g;
                  },
                  put(val, key) {
                    map.set(key, structuredClone(val));
                    queueMicrotask(() => tx.oncomplete?.());
                  },
                };
              },
            };
          },
          close() {},
        };
        req.result = db;
        if (requestedVersion > dbVersion) {
          upgradeVersions.push([dbVersion, requestedVersion]);
          dbVersion = requestedVersion;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };

  const acquiredLocks = [];
  const baseLocks = createMockWebLocks();
  const trackingLocks = {
    request(name, opts, cb) {
      acquiredLocks.push({ name, mode: opts?.mode ?? 'exclusive' });
      return baseLocks.request(name, opts, cb);
    },
  };

  const store = createBootProfileStore({
    dbName: 'os-boot-profile-p5-test',
    idb: fakeIdbV2,
    locks: trackingLocks,
  });

  // 1. Existing v1 profile survives upgrade intact; new v2 stores exist.
  const loadedProfile = await store.load();
  assert.equal(loadedProfile.root.cow_fs.volume_uuid, 'vol-existing-v1');
  assert.deepEqual(upgradeVersions, [[1, 2]]);
  assert.ok(stores.has(BOOT_STATE_STORE), 'boot_state store must be created on v1->v2 upgrade');
  assert.ok(stores.has(SECURITY_STATE_STORE), 'security_state store must be created on v1->v2 upgrade');

  // 2. Defaults & boot_state monotonic next_attempt_id serialized via navigator.locks.
  assert.deepEqual(await store.loadBootState(), defaultBootState());
  const savedBoot = await store.saveBootState({
    version: 1,
    next_attempt_id: 7,
    entries: {
      'local:os-v2.conf': {
        qualified_id: 'local:os-v2.conf',
        tries_left: 2,
        tries_done: 1,
        status: 'unblessed',
        release_seq: 5,
        last_attempt_id: 6,
        updated_at_sec: 1700000000,
      },
    },
  });
  assert.equal(savedBoot.next_attempt_id, 7);
  // Attempt to regress next_attempt_id must clamp monotonically at 7.
  const regressedBoot = await store.saveBootState({
    version: 1,
    next_attempt_id: 2,
    entries: {},
  });
  assert.equal(regressedBoot.next_attempt_id, 7);
  assert.ok(
    acquiredLocks.some(l => l.name === 'os-boot-state:os-boot-profile-p5-test' && l.mode === 'exclusive'),
    'boot_state writes must be serialized via navigator.locks',
  );

  // 3. security_state strict monotonic merge + survival across profileStore.reset().
  const k1 = 'a'.repeat(96);
  const k2 = 'b'.repeat(96);
  const t1 = 'c'.repeat(96);
  const t2 = 'd'.repeat(96);
  assert.deepEqual(await store.loadSecurityState(), defaultSecurityState());
  const sec1 = await store.saveSecurityState({
    version: 1,
    min_release_seq: 5,
    min_delegation_revocation_seq: 2,
    trust_epoch: 3,
    revoked_keys: [k1],
    revoked_delegations: ['del-1'],
    committed_trust_sha384: t1,
    updated_at_sec: 1700000100,
  });
  assert.equal(sec1.min_release_seq, 5);
  assert.deepEqual(sec1.revoked_keys, [k1]);

  // Lower floor / older epoch cannot roll back security_state, while new revocations union in!
  const sec2 = await store.saveSecurityState({
    version: 1,
    min_release_seq: 1,
    min_delegation_revocation_seq: 0,
    trust_epoch: 1,
    revoked_keys: [k2],
    revoked_delegations: ['del-2'],
    committed_trust_sha384: t2,
    updated_at_sec: 1600000000,
  });
  assert.equal(sec2.min_release_seq, 5);
  assert.equal(sec2.min_delegation_revocation_seq, 2);
  assert.equal(sec2.trust_epoch, 3);
  assert.equal(sec2.committed_trust_sha384, t1);
  assert.deepEqual(sec2.revoked_keys, [k1, k2]);
  assert.deepEqual(sec2.revoked_delegations, ['del-1', 'del-2']);
  assert.ok(
    acquiredLocks.some(l => l.name === 'os-security-state:os-boot-profile-p5-test' && l.mode === 'exclusive'),
    'security_state writes must be serialized via navigator.locks',
  );

  // Resetting boot profile MUST NOT erase boot_state or security_state!
  await store.reset();
  const afterResetSec = await store.loadSecurityState();
  assert.equal(afterResetSec.min_release_seq, 5);
  assert.deepEqual(afterResetSec.revoked_keys, [k1, k2]);
  const afterResetBoot = await store.loadBootState();
  assert.equal(afterResetBoot.next_attempt_id, 7);

  // Pure helper verification.
  const merged = mergeSecurityStateMonotonic(sec2, {
    version: 1,
    min_release_seq: 9,
    min_delegation_revocation_seq: 4,
    trust_epoch: 4,
    revoked_keys: [],
    revoked_delegations: [],
    committed_trust_sha384: t2,
    updated_at_sec: 1700000200,
  });
  assert.equal(merged.min_release_seq, 9);
  assert.equal(merged.committed_trust_sha384, t2);
  assert.deepEqual(merged.revoked_keys, [k1, k2]);
});

test('Phase 5 (#136): Stage 0 boot-attempt badges, Factory Reset confirmation modal, and in-place soft-reboot wiring', async () => {
  // 1. Exact confirmation token gate.
  assert.equal(STAGE0_FACTORY_RESET_CONFIRM, 'FACTORY-RESET');
  assert.equal(isFactoryResetConfirmValid(''), false);
  assert.equal(isFactoryResetConfirmValid('factory-reset'), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESET '), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESE'), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESET'), true);

  // 2. Per-entry boot-attempt badge formatting (Good / Tries: N/3 / Bad / Blocked < min_release_seq).
  const goodBadges = formatBootAttemptBadge({ status: 'good', tries_left: 3, release_seq: 5 }, { min_release_seq: 3 });
  assert.equal(goodBadges.length, 1);
  assert.equal(goodBadges[0].label, 'Good');
  assert.equal(goodBadges[0].status, 'good');

  const triesBadges = formatBootAttemptBadge({ status: 'unblessed', tries_left: 2, release_seq: 5 }, { min_release_seq: 3 });
  assert.equal(triesBadges.length, 1);
  assert.equal(triesBadges[0].label, 'Tries: 2/3');
  assert.equal(triesBadges[0].triesLeft, 2);

  const badAndBlocked = formatBootAttemptBadge({ status: 'bad', tries_left: 0, release_seq: 1 }, { min_release_seq: 3 });
  assert.equal(badAndBlocked.length, 2);
  assert.equal(badAndBlocked[0].label, 'Bad');
  assert.equal(badAndBlocked[1].rollbackBlocked, true);

  // 3. Stage 0 menu & client.js wiring verification.
  const stage0Src = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(stage0Src.includes('data-stage0-factory-reset'), 'Stage 0 menu must render Factory Reset button');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-dialog="1"'), 'Stage 0 menu must render confirmation modal');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-confirm-input'), 'Stage 0 menu must require typed confirmation input');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-confirm'), 'Stage 0 menu must expose confirm submit button');
  assert.ok(stage0Src.includes("kernelPort().request('stage0_factory_reset'"), 'Stage 0 confirmation modal must invoke stage0_factory_reset RPC');

  const clientSrc = await readFile(join(ROOT, 'web/kernel/client.js'), 'utf8');
  assert.ok(clientSrc.includes("'stage0_factory_reset'"), 'STAGE0_RPCS must allow stage0_factory_reset');
  assert.ok(clientSrc.includes('kernel.stage0_factory_reset('), 'client.js must invoke kernel.stage0_factory_reset');
  assert.ok(clientSrc.includes('/api/volumes/factory-reset'), 'client.js cloudFactoryResetVolume must call POST /api/volumes/factory-reset');
  // Phase 5 R2 H2: stage0_factory_reset must mint a transient RW cloud session scoped to [cloudVolumeId]
  // BEFORE calling kernel.stage0_factory_reset, and clean up the transient RW session in finally.
  const resetBranchIdx = clientSrc.indexOf("message.type === 'stage0_factory_reset'");
  assert.ok(resetBranchIdx > 0, 'client.js must handle stage0_factory_reset');
  const resetBranchEndIdx = clientSrc.indexOf('port.postMessage(', resetBranchIdx);
  assert.ok(resetBranchEndIdx > resetBranchIdx, 'stage0_factory_reset branch must terminate before port.postMessage');
  const resetBranch = clientSrc.slice(resetBranchIdx, resetBranchEndIdx);
  const rwSignInIdx = resetBranch.indexOf('kernel.cloud_sign_in(');
  const kernelResetIdx = resetBranch.indexOf('kernel.stage0_factory_reset(');
  assert.ok(rwSignInIdx > 0 && kernelResetIdx > rwSignInIdx, 'stage0_factory_reset must call kernel.cloud_sign_in with RW scope before kernel.stage0_factory_reset');
  assert.ok(resetBranch.includes('volumes_ro: false'), 'stage0_factory_reset must request RW volume scope (volumes_ro: false)');
  assert.ok(resetBranch.includes('volume_ids: [cloudVolumeId]'), 'stage0_factory_reset must scope RW session strictly to [cloudVolumeId]');
  assert.ok(resetBranch.includes('cleanupTransientResetSignIn'), 'stage0_factory_reset must revoke transient RW cloud session in finally');
  assert.ok(clientSrc.includes('set_boot_state_json('), 'client.js must hydrate boot_state from IDB v2');
  assert.ok(clientSrc.includes('set_security_state_json('), 'client.js must hydrate security_state from IDB v2');
  assert.ok(clientSrc.includes('kernel.take_soft_reboot_event'), 'client.js case reexec must handle in-place Stage 2 soft-reboot on the same Web Worker');
  assert.ok(clientSrc.includes('workerInstanceId: kernelId'), 'client.js must expose identical workerInstanceId across soft-reboot');

  const bridgeSrc = await readFile(join(ROOT, 'web/gui/compat-bridge.js'), 'utf8');
  assert.ok(bridgeSrc.includes("port.on('system-soft-reboot'"), 'compat-bridge.js must handle system-soft-reboot without full page reload');
  assert.ok(!bridgeSrc.includes("typeof restartGraphical === 'function'"), 'compat-bridge.js must not check non-existent local restartGraphical binding');
});

test('Phase 5 R4 (#1532): compat-bridge.js system-soft-reboot invokes actual restartGraphical method across active and post-seat_reset states', async () => {
  const esbuildMod = await loadEsbuild();
  const compatBundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    stdin: {
      contents: `
        import { installDesktopCompatBridge } from './web/gui/compat-bridge.js';
        globalThis.__createDesktopCompatBridge = installDesktopCompatBridge;
      `,
      resolveDir: ROOT,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    plugins: [{
      name: 'mock-compat-deps-p5-r4',
      setup(build) {
        build.onResolve({ filter: /\/kernel\/protocol\.js$/ }, () => ({ path: 'mock-protocol', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-protocol$/, namespace: 'mock' }, () => ({
          contents: `
            export const kernelCall = (...a) => globalThis.__mockKernelCall(...a);
            export const kernelPort = () => globalThis.__mockKernelPort();
          `,
        }));
        build.onResolve({ filter: /host-adapter\.js$/ }, () => ({ path: 'mock-adapter', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-adapter$/, namespace: 'mock' }, () => ({
          contents: `export class HostPresentationAdapter { constructor() { this.surfaces = new Map(); } display() {} }`,
        }));
        build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
          contents: `export const createHostMediaBroker = () => ({ resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {} });`,
        }));
        build.onResolve({ filter: /source-registry\.js$/ }, () => ({ path: 'mock-sr', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-sr$/, namespace: 'mock' }, () => ({
          contents: `export const savedSourceStore = { async list() { return []; } };`,
        }));
        build.onResolve({ filter: /pqc-auth-client\.js$/ }, () => ({ path: 'mock-pqc-auth', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-pqc-auth$/, namespace: 'mock' }, () => ({
          contents: `export const getRecoveryKeyVerifiedAt = () => 0; export const isStrictVolatileMode = () => false;`,
        }));
        build.onResolve({ filter: /pqc-bootstrap-modal\.js$/ }, () => ({ path: 'mock-pqc-modal', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-pqc-modal$/, namespace: 'mock' }, () => ({
          contents: `export const dismissOneTimeSecretDialogs = () => {};`,
        }));
      },
    }],
  });

  const handlers = new Map();
  const dispatchedEvents = [];
  const graphicalEndedHistory = [];
  const startedApps = [];
  let startDesktopCalls = 0;
  let restartDesktopCalls = 0;
  let failNextRestartTransient = false;
  const activeTimers = new Set();

  const mockPort = {
    on(ev, fn) { handlers.set(ev, fn); },
    async request(type, args) {
      if (type === 'gui_start_desktop') {
        startDesktopCalls += 1;
        return { supported: true, seatEpoch: 1 };
      }
      if (type === 'gui_restart_desktop') {
        restartDesktopCalls += 1;
        if (failNextRestartTransient) {
          failNextRestartTransient = false;
          throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
        }
        return { supported: true, seatEpoch: 1 + restartDesktopCalls };
      }
      if (type === 'gui_host_event' || type === 'gui_input') {
        if (args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
        }
        return null;
      }
      if (type === 'gui_start') {
        startedApps.push(args?.program);
        return 300 + startedApps.length;
      }
      return null;
    },
  };

  const sb = {
    crossOriginIsolated: true,
    location: new URL('http://127.0.0.1:8787/'),
    URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    ResizeObserver: class { observe() {} },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
    Event: class Event { constructor(type) { this.type = type; } },
    document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
    addEventListener() {},
    dispatchEvent(ev) { dispatchedEvents.push({ type: ev.type, detail: ev.detail }); },
    console: { log() {}, warn() {}, error() {}, info() {} },
    setTimeout: (fn, ms, ...a) => {
      const t = setTimeout(() => { activeTimers.delete(t); fn(...a); }, Math.min(ms, 10));
      t.unref?.(); activeTimers.add(t); return t;
    },
    clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
    __mockKernelCall: async () => null,
    __mockKernelPort: () => mockPort,
  };
  sb.window = sb; sb.self = sb; sb.globalThis = sb;

  const waitUntil = (pred, timeoutMs = 2000) => new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const poll = setInterval(() => {
      if (pred()) { clearInterval(poll); resolve(); }
      else if (Date.now() >= deadline) { clearInterval(poll); reject(new Error('waitUntil timed out')); }
    }, 10);
    poll.unref?.();
  });

  try {
    vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
    const bridge = sb.__createDesktopCompatBridge({});
    let spyRestartCalls = 0;
    const origRestartGraphical = bridge.restartGraphical.bind(bridge);
    bridge.restartGraphical = async (...a) => {
      spyRestartCalls += 1;
      return origRestartGraphical(...a);
    };

    bridge.start({
      onGraphicalEnded: ended => graphicalEndedHistory.push(ended),
    });
    await waitUntil(() => startDesktopCalls === 1 && startedApps.length >= 2);
    assert.equal(restartDesktopCalls, 0);

    // 1. Direct `system-soft-reboot` while desktopActive === true invokes real `bridge.restartGraphical()`.
    startedApps.length = 0;
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 1, attempt_id: 2, workerInstanceId: 'wk-p5', clean: true });
    await waitUntil(() => spyRestartCalls === 1 && restartDesktopCalls === 1 && startedApps.includes('terminal') && startedApps.includes('files'));
    assert.equal(dispatchedEvents.filter(e => e.type === 'os:soft-reboot').length, 1);
    assert.equal(dispatchedEvents.at(-1).detail.workerInstanceId, 'wk-p5');

    // 2. Real browser sequence: `seat_reset` clears `desktopActive` during PID 1 service teardown
    //    BEFORE `system-soft-reboot` arrives, and first `gui_restart_desktop` hits transient ECONNRESET.
    startedApps.length = 0;
    handlers.get('gui-display')?.({ op: 'seat_reset' });
    assert.equal(graphicalEndedHistory.at(-1), true, 'seat_reset during teardown sets graphical ended');
    failNextRestartTransient = true;
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 2, attempt_id: 3, workerInstanceId: 'wk-p5', clean: true });
    await waitUntil(() => restartDesktopCalls === 3 && startedApps.includes('terminal') && startedApps.includes('files'));
    assert.equal(spyRestartCalls, 3, 'system-soft-reboot must invoke api.restartGraphical after seat_reset and retry transient ECONNRESET');
    assert.equal(graphicalEndedHistory.at(-1), false, 'successful soft-reboot graphical restart must clear ended overlay');

    // 3. After `system-poweroff`, a spurious `system-soft-reboot` MUST NOT restart graphical.
    handlers.get('system-poweroff')?.();
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 3, workerInstanceId: 'wk-p5', clean: true });
    await new Promise(r => setTimeout(r, 30));
    assert.equal(spyRestartCalls, 3, 'powered-off session must not invoke restartGraphical on soft-reboot');
  } finally {
    for (const t of activeTimers) clearTimeout(t);
    activeTimers.clear();
  }
});

test('Phase 5 R4 (#1532): client.js soft-reboot cutover terminates retired stray_pids workers, re-establishes session_begin cleanly, and preserves workerInstanceId', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundledClient = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_RELEASE_ID__: JSON.stringify('rel-p5-r4-sr'),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_SW_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_OFFLINE_INSTALLER_V__: JSON.stringify(''),
      __OS_BOOT_STORAGE_V__: JSON.stringify(''),
      __OS_CLOUDFS_OPFS_V__: JSON.stringify(''),
      __OS_CONSOLE_WINDOW_V__: JSON.stringify(''),
      __OS_RELEASE_V__: JSON.stringify(''),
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
  const workerBundleCode = bundledClient.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  const bundledWorkspaces = await esbuildMod.build({
    absWorkingDir: ROOT,
    stdin: {
      contents: `
        import { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter } from './web/kernel/workspaces.js';
        globalThis.__realWorkspaces = { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter };
      `,
      resolveDir: ROOT,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
  });
  const workspacesBundleCode = bundledWorkspaces.outputFiles[0].text;

  let vmJsonParse;
  const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
  const kernelSessions = new Map();
  let activeSessionId = null;
  let livePids = new Set([1, 14, 22]);
  let bootHealthyReady = true;
  let pendingKernelSoftRebootEvent = null;
  let softRebootCount = 0;
  let sessionBeginCalls = [];
  let sessionEndCalls = [];
  let deliverSignalCalls = [];
  let mountHostResetCalls = 0;
  const terminatedWorkerPids = [];
  const events = [];
  const activeTimers = new Set();
  const responses = new Map();
  let reqId = 1;

  // Simulated `web/wasi/exec.mjs` `hosted` worker map reconciled via REAL `kernelRequest('sync', ...)`.
  const hostedWorkers = new Map([
    [1, { pid: 1, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(1); } }],
    [14, { pid: 14, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(14); } }],
    [22, { pid: 22, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(22); } }],
  ]);

  class MockSoftRebootKernel {
    set_trust() {}
    set_allow_unsigned_oci_dev() {}
    async boot_vfs() { return JSON.stringify({ ok: true }); }
    async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
    async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-p5-sr' } }); }
    async init() { return JSON.stringify({ ok: true }); }
    boot_status() { return JSON.stringify({ stage: 'stage2', soft_reboot_count: softRebootCount }); }
    async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
    async login_session_action(reqJson) {
      const req = JSON.parse(reqJson);
      if (req.op === 'inspect') return JSON.stringify({ ...loginState });
      return JSON.stringify({ ...loginState, sessions: [] });
    }
    workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid, groups: [0] }); }
    cloud_status() { return JSON.stringify({ signed_in: false }); }
    async session_begin(sid, uid, gid) {
      sessionBeginCalls.push({ sid, uid, gid });
      kernelSessions.set(sid, { uid, gid });
      activeSessionId = sid;
      return null;
    }
    async session_end(sid) {
      sessionEndCalls.push(sid);
      kernelSessions.delete(sid);
      if (activeSessionId === sid) activeSessionId = null;
      return null;
    }
    set_active_session(sid) {
      activeSessionId = sid || null;
    }
    async vfs_sys(sid) {
      // Strictly mirror Rust `rt.sessions.get(sid)` so missing/cleared session fails with EACCES!
      if (!sid || !kernelSessions.has(sid)) {
        throw { errno: 'EACCES', detail: `stale or missing session: ${sid}` };
      }
      return JSON.stringify({ results: [{ ok: { session: sid, soft_reboot_count: softRebootCount } }] });
    }
    async sync() {
      return JSON.stringify([...livePids].map(pid => ({ pid, ppid: pid === 1 ? 0 : 1, pgid: pid, sid: pid, state: 'running', pending_signals: [] })));
    }
    take_soft_reboot_event() {
      const ev = pendingKernelSoftRebootEvent;
      pendingKernelSoftRebootEvent = null;
      return ev;
    }
    async reexec(pid, _local, path) {
      return JSON.stringify({ pid, path });
    }
    is_service_image() { return false; }
    async proc_statat(_pid, _dirfd, path) {
      if (path === '/run/os/boot-healthy' && !bootHealthyReady) {
        throw { errno: 'ENOENT', detail: 'boot-healthy not ready yet' };
      }
      return { mode: 0o100644, uid: 0 };
    }
    gui_modal_active() { return false; }
  }

  const wasmBindgenFn = async () => {};
  wasmBindgenFn.Kernel = MockSoftRebootKernel;
  let realWs = null;
  let finishPid1 = null;

  const sandbox = {
    location: new URL('http://127.0.0.1:8787/client-kernel.js'),
    crossOriginIsolated: true,
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, atob, btoa,
    Uint32Array, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, FinalizationRegistry,
    BroadcastChannel: undefined,
    structuredClone: v => vmJsonParse(JSON.stringify(v)),
    console: { log() {}, warn() {}, error() {}, info() {} },
    setTimeout: (fn, ms, ...a) => {
      const t = setTimeout(() => { activeTimers.delete(t); fn(...a); }, Math.min(ms, 15));
      t.unref?.(); activeTimers.add(t); return t;
    },
    clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
    setInterval: () => 0,
    clearInterval() {},
    addEventListener() {},
    removeEventListener() {},
    indexedDB: undefined,
    navigator: {},
    importScripts() {},
    wasm_bindgen: wasmBindgenFn,
    __osTestStores: {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    },
    __vmDynamicImport: async spec => {
      const s = String(spec);
      if (s.includes('offline-installer.js')) {
        return {
          createOfflineInstaller: () => ({
            async getState() {
              return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
            },
          }),
        };
      }
      if (s.includes('executor-host.js')) {
        const doReconcile = async () => {
          // Exercise the REAL `kernelRequest('sync', ...)` path (proving zero `serially` deadlock!).
          const rows = await sandbox.kernelRequest('sync', { acknowledged: {} });
          const found = new Set(rows.map(r => r.pid));
          for (const [pid, w] of [...hostedWorkers.entries()]) {
            if (!found.has(pid)) {
              hostedWorkers.delete(pid);
              w.terminate();
            }
          }
        };
        return {
          setSharingPolicy() {},
          setLoginRefreshWaiter(fn) { realWs?.setLoginRefreshWaiter?.(fn); },
          async resetMountHost() { mountHostResetCalls += 1; },
          reconcile: doReconcile,
          currentWorkspace: opts => realWs.currentWorkspace(opts),
          endWorkspace: id => realWs.endWorkspace(id),
          async request(type, args) {
            if (type === 'deliver_signal') {
              deliverSignalCalls.push(args?.pid);
              await doReconcile();
              return null;
            }
            if (type.startsWith('mount_')) return realWs.mountRequest(type, args);
            return null;
          },
          mountSocketOp: async () => ({}),
          async exec(_argv, opts) {
            const done = new Promise(resolve => { finishPid1 = resolve; });
            opts?.onJob?.({
              started: true,
              pids: [1],
              signal: () => finishPid1({ status: 0 }),
            });
            return done;
          },
        };
      }
      if (s.includes('login-session.js')) {
        return {
          LoginCoordinator: class MockLoginCoordinator {
            constructor() { this.view = { ...loginState }; this.epoch = 0; }
            async reset() {
              this.epoch += 1;
              this.view = { ...loginState };
              return { connected: true, session: { ...this.view } };
            }
            async tick() { return { connected: true, session: { ...this.view } }; }
            async call(req) {
              if (req.op === 'inspect') return { ...loginState };
              return { ...loginState };
            }
            current() { return { connected: true, session: { ...this.view } }; }
          },
        };
      }
      return {};
    },
    fetch: async () => new Response(null, { status: 404 }),
    onmessage: null,
    postMessage(msg) {
      if (msg && msg.type === 'event') events.push(msg);
      if (msg && msg.id != null && responses.has(msg.id)) {
        const { resolve, reject } = responses.get(msg.id);
        responses.delete(msg.id);
        if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
        else resolve(msg.ok);
      }
    },
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vmJsonParse = vm.runInContext('JSON.parse', ctx);
  vm.runInContext(workspacesBundleCode, ctx);
  realWs = sandbox.__realWorkspaces;
  vm.runInContext(workerBundleCode, ctx);

  const rpc = (type, args = {}) => new Promise((resolve, reject) => {
    const id = reqId++;
    responses.set(id, { resolve, reject });
    sandbox.onmessage({ data: { v: 2, id, type, args } });
  });

  const waitUntil = (pred, timeoutMs = 3000) => new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const poll = setInterval(() => {
      if (pred()) { clearInterval(poll); resolve(); }
      else if (Date.now() >= deadline) { clearInterval(poll); reject(new Error('waitUntil timed out')); }
    }, 10);
    poll.unref?.();
  });

  try {
    await rpc('init');
    await new Promise(r => setTimeout(r, 30));

    // 1. Pre-soft-reboot baseline: record workerInstanceId and materialize active session in `workspaces.js` + kernel.
    const statusBefore = await rpc('boot_status');
    assert.ok(typeof statusBefore.workerInstanceId === 'string' && statusBefore.workerInstanceId.length > 0);
    const workerIdBefore = statusBefore.workerInstanceId;
    const preVfs = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(preVfs[0].ok.session, 'sid-root');
    assert.equal(sessionBeginCalls.length, 1);
    assert.equal(kernelSessions.has('sid-root'), true);

    // 2. Simulate `BOOT_IOC_SOFT_REBOOT_EXEC` (`execute_soft_reboot_cutover_core`):
    //    kills & reaps stray_pids [14, 22], clears `rt.sessions`, unlinks `/run/os/boot-healthy`,
    //    and fires `onKernelSoftReboot` + stores `pending_soft_reboot_event`.
    softRebootCount = 1;
    livePids = new Set([1]);
    kernelSessions.clear();
    activeSessionId = null;
    bootHealthyReady = false;
    const execPayloadJson = JSON.stringify({
      reexec_path: '/usr/bin/init',
      soft_reboot_count: 1,
      attempt_id: 2,
      stray_pids: [14, 22],
    });
    pendingKernelSoftRebootEvent = execPayloadJson;
    sandbox.onKernelSoftReboot(execPayloadJson);

    // 3. PID 1 invokes `reexec` -> MUST return immediately (no `serially` deadlock!).
    const reexecImg = await rpc('reexec', {
      pid: 1,
      path: '/usr/bin/init',
      argv: ['/usr/bin/init'],
      env: ['OS_SOFT_REBOOT_COUNT=1'],
      cwd: '/',
    });
    assert.equal(reexecImg.pid, 1);

    // Start a concurrent VFS/exec request while new PID 1 is still coming up: it MUST wait on
    // `softRebootCutoverPromise` instead of failing EACCES against the cleared `rt.sessions`!
    let concurrentDone = false;
    const concurrentVfsP = rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] }).then(res => {
      concurrentDone = true;
      return res;
    });

    // Retired stray_pids workers [14, 22] MUST be terminated promptly while PID 1 survives!
    await waitUntil(() => terminatedWorkerPids.includes(14) && terminatedWorkerPids.includes(22));
    assert.equal(hostedWorkers.has(14), false, 'stray PID 14 worker must be terminated and removed');
    assert.equal(hostedWorkers.has(22), false, 'stray PID 22 worker must be terminated and removed');
    assert.equal(hostedWorkers.has(1), true, 'PID 1 worker must stay alive across in-place soft-reboot');
    assert.equal(terminatedWorkerPids.includes(1), false, 'PID 1 worker must never be terminated');
    assert.equal(events.filter(e => e.event === 'system-soft-reboot').length, 0, 'system-soft-reboot must wait until respawned PID 1 reaches Stage 2 ready');
    assert.equal(concurrentDone, false, 'mid-cutover VFS request must wait for session re-establishment');

    // 4. Respawned PID 1 writes `/run/os/boot-healthy` -> cutover re-establishes session & broadcasts event!
    bootHealthyReady = true;
    const concurrentRes = await concurrentVfsP;
    assert.equal(concurrentRes[0].ok.session, 'sid-root', 'mid-cutover VFS/exec must succeed against freshly re-established session');
    assert.equal(concurrentRes[0].ok.soft_reboot_count, 1);

    await waitUntil(() => events.filter(e => e.event === 'system-soft-reboot').length === 1);
    const srEvent1 = events.find(e => e.event === 'system-soft-reboot');
    assert.equal(srEvent1.value.clean, true);
    assert.equal(srEvent1.value.soft_reboot_count, 1);
    assert.equal(srEvent1.value.workerInstanceId, workerIdBefore, 'soft-reboot event must preserve exact workerInstanceId');

    // Verify stale workspace was evicted and `session_begin` re-ran cleanly for `sid-root`!
    assert.ok(sessionEndCalls.includes('sid-root'), 'stale pre-soft-reboot workspace must be evicted');
    assert.equal(sessionBeginCalls.length, 2, 'session_begin must re-run after soft-reboot clears rt.sessions');
    assert.equal(kernelSessions.has('sid-root'), true, 'rt.sessions must contain freshly re-established sid-root');
    assert.equal(activeSessionId, 'sid-root', 'active_session_id must be restored to sid-root');
    assert.ok(mountHostResetCalls >= 1, 'mount host must reset across soft-reboot cutover');
    assert.deepEqual(deliverSignalCalls, [14, 22], 'explicit stray_pids must also trigger deliver_signal');
    assert.equal(pendingKernelSoftRebootEvent, null, 'take_soft_reboot_event must be drained even when onKernelSoftReboot fired');

    // Verify `boot_status` preserves identical `workerInstanceId` and marks boot healthy!
    const statusAfter1 = await rpc('boot_status');
    assert.equal(statusAfter1.workerInstanceId, workerIdBefore, 'workerInstanceId must remain unchanged on the same kernel Web Worker');
    assert.equal(statusAfter1.boot_healthy, true);

    // Follow-up interactive VFS/exec works immediately without stale/missing session errors.
    const postVfs1 = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(postVfs1[0].ok.session, 'sid-root');

    // 5. Second soft-reboot matching current Rust `BootSoftRebootExecResp` (no `stray_pids` field,
    //    delivered via `take_soft_reboot_event()` only): lingering worker PID 33 MUST still be
    //    terminated via `reconcile()`, session MUST re-initialize, and `workerInstanceId` MUST match!
    hostedWorkers.set(33, { pid: 33, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(33); } });
    softRebootCount = 2;
    livePids = new Set([1]);
    kernelSessions.clear();
    activeSessionId = null;
    pendingKernelSoftRebootEvent = JSON.stringify({
      reexec_path: '/usr/bin/init',
      soft_reboot_count: 2,
      attempt_id: 3,
    });
    await rpc('reexec', { pid: 1, path: '/usr/bin/init', argv: ['/usr/bin/init'], env: ['OS_SOFT_REBOOT_COUNT=2'], cwd: '/' });
    await waitUntil(() => events.filter(e => e.event === 'system-soft-reboot').length === 2);

    assert.ok(terminatedWorkerPids.includes(33), 'reconcile must terminate retired stray PID 33 even without explicit stray_pids payload');
    assert.equal(hostedWorkers.has(33), false);
    assert.equal(hostedWorkers.has(1), true);
    assert.equal(sessionBeginCalls.length, 3, 'session_begin must re-run on subsequent soft-reboot');
    assert.equal(kernelSessions.has('sid-root'), true);
    const postVfs2 = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(postVfs2[0].ok.session, 'sid-root');
    assert.equal(postVfs2[0].ok.soft_reboot_count, 2);
    const statusAfter2 = await rpc('boot_status');
    assert.equal(statusAfter2.workerInstanceId, workerIdBefore, 'workerInstanceId must stay identical across repeated soft-reboots');
  } finally {
    finishPid1?.({ status: 0 });
    for (const t of activeTimers) clearTimeout(t);
    activeTimers.clear();
  }
});

test('Phase 6 R3 (#1597): compat-bridge bootInitialWithRetry preserves full 12s post-failure retry budget after long Stage 0 pause', async () => {
  const esbuildMod = await loadEsbuild();
  const compatBundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    stdin: {
      contents: `
        import { installDesktopCompatBridge } from './web/gui/compat-bridge.js';
        globalThis.__createDesktopCompatBridge = installDesktopCompatBridge;
      `,
      resolveDir: ROOT,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    plugins: [{
      name: 'mock-compat-deps-p6-r3',
      setup(build) {
        build.onResolve({ filter: /\/kernel\/protocol\.js$/ }, () => ({ path: 'mock-protocol', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-protocol$/, namespace: 'mock' }, () => ({
          contents: `
            export const kernelCall = (...a) => globalThis.__mockKernelCall(...a);
            export const kernelPort = () => globalThis.__mockKernelPort();
          `,
        }));
        build.onResolve({ filter: /host-adapter\.js$/ }, () => ({ path: 'mock-adapter', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-adapter$/, namespace: 'mock' }, () => ({
          contents: `export class HostPresentationAdapter { constructor() { this.surfaces = new Map(); } display() {} }`,
        }));
        build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
          contents: `export const createHostMediaBroker = () => ({ resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {} });`,
        }));
        build.onResolve({ filter: /source-registry\.js$/ }, () => ({ path: 'mock-sr', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-sr$/, namespace: 'mock' }, () => ({
          contents: `export const savedSourceStore = { async list() { return []; } };`,
        }));
        build.onResolve({ filter: /pqc-auth-client\.js$/ }, () => ({ path: 'mock-pqc-auth', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-pqc-auth$/, namespace: 'mock' }, () => ({
          contents: `export const getRecoveryKeyVerifiedAt = () => 0; export const isStrictVolatileMode = () => false;`,
        }));
        build.onResolve({ filter: /pqc-bootstrap-modal\.js$/ }, () => ({ path: 'mock-pqc-modal', namespace: 'mock' }));
        build.onLoad({ filter: /^mock-pqc-modal$/, namespace: 'mock' }, () => ({
          contents: `export const dismissOneTimeSecretDialogs = () => {};`,
        }));
      },
    }],
  });

  // 1. After a 45s Stage 0 pause (e.g. cloud_auth_required + inline sign-in + CloudFS mount),
  //    a transient ECONNRESET still retries across the full 12s post-failure window and recovers!
  {
    let nowMs = 1_000_000;
    let firstFailureAt = null;
    let startAttempts = 0;
    const startedApps = [];
    const handlers = new Map();
    const activeTimers = new Set();
    const mockPort = {
      on(ev, fn) { handlers.set(ev, fn); },
      async request(type, args) {
        if (type === 'gui_start_desktop') {
          startAttempts += 1;
          if (startAttempts === 1) {
            // Simulate a 45s Stage 0 boot pause before PID 1 control RPC runs and hits ECONNRESET.
            nowMs += 45_000;
            firstFailureAt = nowMs;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          if (startAttempts === 2) {
            // Still well inside the 12s post-failure budget (+11.5s after first failure).
            nowMs = firstFailureAt + 11_500;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          return { supported: true, seatEpoch: 1 };
        }
        if (type === 'gui_input' && args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
          return null;
        }
        if (type === 'gui_start') {
          startedApps.push(args?.program);
          return 100 + startedApps.length;
        }
        return null;
      },
    };
    const FakeDate = class extends Date {
      static now() { return nowMs; }
    };
    const sb = {
      Date: FakeDate,
      crossOriginIsolated: true,
      location: new URL('http://127.0.0.1:8787/'),
      URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
      sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      ResizeObserver: class { observe() {} },
      CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      Event: class Event { constructor(type) { this.type = type; } },
      document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
      addEventListener() {}, dispatchEvent() {},
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(0, Number(ms) || 0);
          fn(...a);
        }, 1);
        t.unref?.(); activeTimers.add(t); return t;
      },
      clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
      __mockKernelCall: async () => null,
      __mockKernelPort: () => mockPort,
    };
    sb.window = sb; sb.self = sb; sb.globalThis = sb;
    try {
      vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
      const bridge = sb.__createDesktopCompatBridge({});
      bridge.start({});
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (startedApps.includes('terminal') && startedApps.includes('files')) {
            clearInterval(poll);
            resolve();
          }
        }, 5);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.equal(startAttempts, 3, 'bootInitialWithRetry must retry after a 45s Stage 0 pause and still succeed within 12s of the first transient failure');
      assert.ok(startedApps.includes('terminal') && startedApps.includes('files'), 'terminal and files must launch after post-Stage-0 transient retry succeeds');
    } finally {
      for (const t of activeTimers) clearTimeout(t);
      activeTimers.clear();
    }
  }

  // 2. Persistent ECONNRESET after a 45s Stage 0 pause consumes the full 12_000ms post-failure
  //    retry window and then stops cleanly at the deadline without launching an extra attempt.
  {
    let nowMs = 2_000_000;
    let firstFailureAt = null;
    let startAttempts = 0;
    let failedWarning = null;
    const activeTimers = new Set();
    const mockPort = {
      on() {},
      async request(type) {
        if (type === 'gui_start_desktop') {
          startAttempts += 1;
          if (startAttempts === 1) {
            nowMs += 45_000;
            firstFailureAt = nowMs;
          }
          throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
        }
        return null;
      },
    };
    const FakeDate = class extends Date {
      static now() { return nowMs; }
    };
    const sb = {
      Date: FakeDate,
      crossOriginIsolated: true,
      location: new URL('http://127.0.0.1:8787/'),
      URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
      sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      ResizeObserver: class { observe() {} },
      CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      Event: class Event { constructor(type) { this.type = type; } },
      document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
      addEventListener() {}, dispatchEvent() {},
      console: {
        log() {},
        warn(msg) { if (String(msg).includes('desktop-shell startup failed:')) failedWarning = String(msg); },
        error() {},
        info() {},
      },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(0, Number(ms) || 0);
          fn(...a);
        }, 1);
        t.unref?.(); activeTimers.add(t); return t;
      },
      clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
      __mockKernelCall: async () => null,
      __mockKernelPort: () => mockPort,
    };
    sb.window = sb; sb.self = sb; sb.globalThis = sb;
    try {
      vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
      const bridge = sb.__createDesktopCompatBridge({});
      bridge.start({});
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (failedWarning !== null) {
            clearInterval(poll);
            resolve();
          }
        }, 5);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.ok(failedWarning !== null, 'persistent transient error must terminate once post-failure 12s budget elapses');
      assert.equal(nowMs - firstFailureAt, 12_000, 'post-failure retry loop must consume the exact 12_000ms budget');
      assert.ok(startAttempts >= 20, `expected full exponential backoff retries over 12s, got ${startAttempts} attempts`);
    } finally {
      for (const t of activeTimers) clearTimeout(t);
      activeTimers.clear();
    }
  }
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
