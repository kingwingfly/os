// PQC Cloud Auth enrollment, root bootstrap, registration, seed CLI, RFC 9964 SA/OIDC, and recovery-key UX tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { readClientKernelSource } from './support/client-kernel-source.mjs';
import {
  ROOT_USER_ID,
  loadPqcAuth,
  encodeBase64Url,
  decodeBase64Url,
  encodeFields,
  pqcBootstrapRoot,
  pqcCloudRegister,
  pqcCloudLogin,
  pqcEnrollVault,
  pqcUnlockVault,
  pqcRecoverPassword,
  pqcRotateIdentity,
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  restoreVaultOnReload,
  RESERVED_CLOUD_USERNAMES,
  isReservedCloudUsername,
  splitRecoveryKeyGroups,
  formatRecoveryKeyDisplay,
  pickSpotCheckIndices,
  verifyRecoveryKeySpotCheck,
  pqcVerifyRecoveryKeyDryRun,
  getRecoveryKeyVerifiedAt,
  clearRecoveryKeyVerified,
} from '../web/pqc-auth-client.js';
import { createVaultHost } from '../web/kernel/vault-host.js';
import {
  buildEmergencyKitHtml,
  showOneTimeSecretDialog,
  dismissOneTimeSecretDialogs,
} from '../web/pqc-bootstrap-modal.js';
import {
  maskRecoveryKey,
  resolveSeedCredentials,
  resolveSeedSysroot,
  seedAuthenticate,
} from '../scripts/seed.mjs';
import {
  REPO_ROOT,
  createMockIdbFactory,
  createMockStorage,
  assertNoSeedMaterial,
  createRealVaultKernelPort,
  makeResponse,
  createMockCloudAuthServer,
} from './support/pqc-auth-fixtures.mjs';

test('B2 independent root passphrase, Argon2id floor, M8 challenge, and Opus X4 verification', async () => {
  const mod = await loadPqcAuth();
  assert.equal(typeof mod.wasm_generate_user_enrollment_with_bundle_bytes, 'function');
  assert.equal(typeof mod.wasm_unwrap_and_verify_user_bundle_bytes, 'function');
  assert.equal(typeof mod.wasm_verify_bundle_bytes_against_public_keys, 'function');
  assert.equal(typeof mod.wasm_sign_rotate_identity_recovery_proof, 'function');
  assert.equal(mod.wasm_unwrap_user_keys, undefined, 'Legacy base64 seed unwrap export must remain removed');

  // Verify KDF anti-downgrade floor (< 49152 KiB) & OOM cap (> 262144 KiB) rejected before allocation.
  const downgradedKdf = JSON.stringify({
    alg: 'argon2id',
    m_kib: 16384,
    t: 3,
    p: 1,
    salt_b64: encodeBase64Url(randomBytes(32)),
  });
  assert.throws(
    () => mod.wasm_sign_login_challenge('pw', 'u-0123456789abcdef0123456789abcdef', downgradedKdf, 'https://os.test', 'ch_1', encodeBase64Url(randomBytes(32))),
    /out of allowed range/i,
  );
  const oversizedKdf = JSON.stringify({
    alg: 'argon2id',
    m_kib: 524288,
    t: 1,
    p: 1,
    salt_b64: encodeBase64Url(randomBytes(32)),
  });
  assert.throws(
    () => mod.wasm_sign_login_challenge('pw', 'u-0123456789abcdef0123456789abcdef', oversizedKdf, 'https://os.test', 'ch_1', encodeBase64Url(randomBytes(32))),
    /out of allowed range/i,
  );

  const server = createMockCloudAuthServer(mod);
  const idb = createMockIdbFactory();
  const storage = createMockStorage();
  const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });

  try {
    // B2: Using the same value for bootstrapSecret and rootPassword MUST reject!
    await assert.rejects(
      () => pqcBootstrapRoot(server.expectedBootstrapSecret, server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /must differ/i,
    );

    // B2: Ordinary pqcCloudLogin('root', ...) before bootstrap MUST reject (never silently reuse bootstrap secret!).
    await assert.rejects(
      () => pqcCloudLogin('root', server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      err => err.code === 'ROOT_BOOTSTRAP_REQUIRED',
    );

    // B2: Bootstrap root with independent rootPassword !== bootstrapSecret.
    const rootPass = 'Independent-Root-Passphrase-CNSA2!';
    const boot = await pqcBootstrapRoot(server.expectedBootstrapSecret, rootPass, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(boot.bootstrapped, true);
    assert.equal(boot.user_id, ROOT_USER_ID);
    assert.equal(boot.vault.unlocked, true);
    assert.equal(boot.vault.workerAck, true);
    assert.match(boot.recovery_key_display, /^[0-9A-F]{8}(-[0-9A-F]{8}){7}$/);
    const rootSeeds = kernel.getBundleSnapshot();
    assert.equal(rootSeeds?.byteLength, 96);

    // H4: Verify ZERO plaintext seeds crossed Worker RPC or appeared in pqcBootstrapRoot return!
    assertNoSeedMaterial(boot, [rootSeeds], 'pqcBootstrapRoot return');
    assertNoSeedMaterial(kernel.calls, [rootSeeds], 'pqcBootstrapRoot RPC trace');

    // B2: Deployment bootstrapSecret MUST fail 401 on ordinary root login afterwards!
    await assert.rejects(
      () => pqcCloudLogin('root', server.expectedBootstrapSecret, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /invalid ML-DSA-87 signature/,
    );

    // Subsequent root login with independent rootPass succeeds (even though /challenge omits key_version per M8).
    const relogin = await pqcCloudLogin('root', rootPass, {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(relogin.bootstrapped, undefined);
    assert.equal(relogin.vault.unlocked, true);
    assert.equal(relogin.vault.workerAck, true);
    assert.deepEqual(kernel.getBundleSnapshot(), rootSeeds);
    assertNoSeedMaterial(relogin, [rootSeeds], 'pqcCloudLogin return');
    assertNoSeedMaterial(kernel.calls, [rootSeeds], 'pqcCloudLogin RPC trace');

    // Opus X4: Tampered server public key MUST fail Worker constant-time unwrap verification!
    const rootUser = server.users.get('root');
    const origKem = rootUser.ml_kem_1024_pk_b64;
    const tampered = decodeBase64Url(origKem);
    tampered[0] ^= 0xff;
    rootUser.ml_kem_1024_pk_b64 = encodeBase64Url(tampered);
    await assert.rejects(
      () => pqcCloudLogin('root', rootPass, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        storage,
        idleLockMs: 0,
      }),
      /public key/i,
    );
    rootUser.ml_kem_1024_pk_b64 = origKem;
  } finally {
    kernel.close();
  }
});

test('H3 server echo verification across enrollment/register/bootstrap/rotate/password & L1 workerAck gate', async () => {
  const mod = await loadPqcAuth();
  const idb = createMockIdbFactory();
  const storage = createMockStorage();

  // Tampering server echo on register -> rejects, discards staged bundle, NEVER installs custody!
  for (const field of ['user_id', 'key_version', 'ml_kem_1024_pk_b64', 'ml_dsa_87_pk_b64', 'pw_wrapped_keys']) {
    const server = createMockCloudAuthServer(mod, {
      mutateEcho: (route, body) => {
        if (route !== 'register') return body;
        if (field === 'user_id') body.user_id = 'u-ffffffffffffffffffffffffffffffff';
        if (field === 'key_version') body.key_version = 99;
        if (field === 'ml_kem_1024_pk_b64') body.ml_kem_1024_pk_b64 = 'tampered';
        if (field === 'ml_dsa_87_pk_b64') body.ml_dsa_87_pk_b64 = 'tampered';
        if (field === 'pw_wrapped_keys') body.pw_wrapped_keys = { ...body.pw_wrapped_keys, ct_b64: 'tampered' };
        return body;
      },
    });
    const kernel = createRealVaultKernelPort({ wasmModule: mod, fetchFn: server.fetchFn, idbFactory: idb });
    try {
      await assert.rejects(
        () => pqcCloudRegister(`tamper_${field}`, 'Pass-1234!', {
          origin: server.origin,
          fetchFn: server.fetchFn,
          kernelPort: kernel,
          storage,
          idleLockMs: 0,
        }),
        /echoed/i,
      );
      assert.equal(kernel.getBundleSnapshot(), null, `Custody MUST NOT install when ${field} echo is tampered`);
    } finally {
      kernel.close();
    }
  }

  // H3: Keyless enrollment REQUIRES explicit expected account binding, sends `user_id`, and rejects tampered echo.
  const serverOk = createMockCloudAuthServer(mod);
  const kernelOk = createRealVaultKernelPort({ wasmModule: mod, fetchFn: serverOk.fetchFn, idbFactory: idb });
  try {
    const keylessId = 'u-11111111111111111111111111111111';
    const eve = serverOk.seedKeylessUser('oidc_eve', keylessId);
    // H3: Calling pqcEnrollVault(null, ...) with NO expected binding MUST fail closed!
    await assert.rejects(
      () => pqcEnrollVault(null, 'Eve-Vault-Pass-1!', {
        origin: serverOk.origin,
        fetchFn: serverOk.fetchFn,
        kernelPort: kernelOk,
        storage,
        idleLockMs: 0,
      }),
      /expected account binding/i,
    );
    const enrolled = await pqcEnrollVault(keylessId, 'Eve-Vault-Pass-1!', {
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: kernelOk,
      expectedUsername: 'oidc_eve',
      expectedUid: eve.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(enrolled.vault.unlocked, true);
    assert.equal(enrolled.vault.workerAck, true);
    const enrollReq = serverOk.requests.find(r => r.path === '/api/cloud-auth/enroll-vault');
    assert.equal(enrollReq?.body?.user_id, keylessId, 'H3: enroll-vault body MUST include user_id');
    const seeds = kernelOk.getBundleSnapshot();
    assert.equal(seeds?.byteLength, 96);
    assertNoSeedMaterial(enrolled, [seeds], 'pqcEnrollVault return');
    assertNoSeedMaterial(kernelOk.calls, [seeds], 'pqcEnrollVault RPC trace');

    // L1: A Worker returning `{ unlocked: true }` WITHOUT `workerAck: true` MUST NOT report unlocked!
    const badAckKernel = {
      async request(type) {
        if (type === 'vault_status') return { unlocked: false, epoch: 0 };
        if (type === 'vault_unwrap_and_install') return { unlocked: true }; // missing workerAck: true!
        if (type === 'vault_restore_reload') return { unlocked: true }; // missing workerAck: true!
        throw new Error(`unexpected ${type}`);
      },
    };
    const badUnlock = await pqcUnlockVault('oidc_eve', 'Eve-Vault-Pass-1!', {
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: badAckKernel,
      storage,
      idleLockMs: 0,
    });
    assert.equal(badUnlock.unlocked, false, 'L1: unlocked MUST be false without explicit workerAck === true');
    assert.equal(badUnlock.workerAck, false);

    const badRestore = await restoreVaultOnReload({
      origin: serverOk.origin,
      fetchFn: serverOk.fetchFn,
      kernelPort: badAckKernel,
      expectedUserId: keylessId,
      expectedCloudUser: 'oidc_eve',
      expectedUid: eve.uid,
      storage,
      idleLockMs: 0,
    });
    assert.equal(badRestore.unlocked, false, 'L1: restoreVaultOnReload MUST be false without explicit workerAck === true');
    assert.equal(badRestore.workerAck, false);
  } finally {
    kernelOk.close();
  }
});

test('B2 & M3 seed.mjs enforces independent root passphrase, exclusive 0600 --recovery-out, and masks stdout', async () => {
  const mod = await loadPqcAuth();

  // Never fall back to .dev.vars ADMIN_PASSWORD for rootPassword!
  const credsOnlyDevVars = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=deploy-secret-only\nSESSION_SECRET=abc\n',
    localPasswordText: '',
  });
  assert.equal(credsOnlyDevVars.bootstrapSecret, 'deploy-secret-only');
  assert.equal(credsOnlyDevVars.rootPassword, '');

  // If .local-password mistakenly equals ADMIN_PASSWORD, reject reuse!
  const credsSame = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=same-secret\n',
    localPasswordText: 'same-secret\n',
  });
  assert.equal(credsSame.rootPassword, '');

  // Distinct .local-password is accepted.
  const credsDistinct = resolveSeedCredentials({
    env: {},
    devVarsText: 'ADMIN_PASSWORD=deploy-secret\n',
    localPasswordText: 'independent-root-pass\n',
  });
  assert.equal(credsDistinct.bootstrapSecret, 'deploy-secret');
  assert.equal(credsDistinct.rootPassword, 'independent-root-pass');

  // Test `--recovery-out` exclusive 0600 write & stdout redaction!
  const tmpDir = await mkdtemp(join(tmpdir(), 'os-seed-test-'));
  try {
    const existingPath = join(tmpDir, 'already-exists.txt');
    await writeFile(existingPath, 'do-not-overwrite\n', { mode: 0o600 });

    const server1 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-1' });
    // Pre-existing `--recovery-out` MUST fail EEXIST BEFORE bootstrapping root!
    await assert.rejects(
      () => seedAuthenticate({
        origin: server1.origin,
        bootstrapSecret: 'bs-seed-1',
        rootPassword: 'root-seed-independent-1',
        recoveryOut: existingPath,
        fetchFn: server1.fetchFn,
        log: () => {},
      }),
      err => err.code === 'EEXIST',
    );
    assert.equal(
      server1.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'EEXIST on --recovery-out must fail BEFORE sending /bootstrap-root',
    );

    // Explicit cloudfs claim resolution: rejects retired default, reuses existing claim, or creates personal seed claim.
    await assert.rejects(
      () => resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: {},
        requestedSysroot: 'sr:default:default:default',
        fetchFn: async () => { throw new Error('must not fetch for retired default'); },
      }),
      /retired/i,
    );
    const createdCalls = [];
    const mockClaimFetch = async (url, init = {}) => {
      const p = new URL(url).pathname;
      if (p === '/api/cloud/context') {
        return new Response(JSON.stringify({
          default_org_id: 'org:personal-0',
          default_namespace_id: 'ns:personal-0:default',
          sysroots: [
            { id: 'sr:acme:default:docs', backing: 'cloudfs', claim_generation: 3 },
            { id: 'sr:acme:default:vol', backing: 'cowfs', claim_generation: 0 },
          ],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (p === '/api/cloud/orgs/personal-0/namespaces/default/sysroots' && init.method === 'POST') {
        createdCalls.push(JSON.parse(init.body));
        return new Response(JSON.stringify({
          sysroot: { id: 'sr:personal-0:default:seed', backing: 'cloudfs', claim_generation: 1 },
        }), { status: 201, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('not found', { status: 404 });
    };
    assert.deepEqual(
      await resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: { Origin: 'http://127.0.0.1:8787' },
        requestedSysroot: 'sr:acme:default:docs',
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      { sysrootId: 'sr:acme:default:docs', claimGeneration: 3 },
    );
    await assert.rejects(
      () => resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: {},
        requestedSysroot: 'sr:acme:default:vol',
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      /not an active cloudfs claim/i,
    );
    assert.deepEqual(
      await resolveSeedSysroot({
        origin: 'http://127.0.0.1:8787',
        headers: { Origin: 'http://127.0.0.1:8787' },
        fetchFn: mockClaimFetch,
        log: () => {},
      }),
      { sysrootId: 'sr:personal-0:default:seed', claimGeneration: 1 },
    );
    assert.equal(createdCalls.length, 1);
    assert.equal(createdCalls[0].backing, 'cloudfs');
    assert.equal(createdCalls[0].slug, 'seed');

    // Fresh `--recovery-out` writes & fsyncs exact recovery key with mode 0600 BEFORE
    // sending `POST /api/cloud-auth/bootstrap-root`, and redacts stdout!
    const outPath = join(tmpDir, 'root-recovery.txt');
    const logs = [];
    let filePresentBeforePost = false;
    let fileContentBeforePost = '';
    const wrappedFetch1 = async (url, init = {}) => {
      const p = new URL(url, server1.origin).pathname;
      if ((init.method || 'GET').toUpperCase() === 'POST' && p === '/api/cloud-auth/bootstrap-root') {
        try {
          fileContentBeforePost = (await readFile(outPath, 'utf8')).trim();
          filePresentBeforePost = fileContentBeforePost.length > 0;
        } catch {
          filePresentBeforePost = false;
        }
      }
      return server1.fetchFn(url, init);
    };
    const auth = await seedAuthenticate({
      origin: server1.origin,
      bootstrapSecret: 'bs-seed-1',
      rootPassword: 'root-seed-independent-1',
      recoveryOut: outPath,
      fetchFn: wrappedFetch1,
      log: msg => logs.push(msg),
    });
    assert.equal(filePresentBeforePost, true, 'M3: recovery key MUST be written & fsynced BEFORE POST /bootstrap-root');
    assert.equal(fileContentBeforePost, auth.recovery_key_display);
    const st = await stat(outPath);
    assert.equal(st.mode & 0o777, 0o600, '--recovery-out file MUST have mode 0600');
    const writtenKey = (await readFile(outPath, 'utf8')).trim();
    assert.equal(writtenKey, auth.recovery_key_display);
    assert.ok(logs.join('\n').includes('[redacted from stdout]'));
    assert.ok(!logs.join('\n').includes(writtenKey), 'Raw recovery key MUST NEVER be printed to stdout');

    // M3: Without `--recovery-out` / `OS_RECOVERY_OUT` AND without `--allow-stdout-recovery-key`,
    // first root bootstrap MUST FAIL CLOSED before calling `/bootstrap-root`!
    const server2 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-2' });
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: '',
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
      }),
      /--recovery-out|OS_RECOVERY_OUT|--allow-stdout-recovery-key/i,
    );
    assert.equal(
      server2.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'M3: missing recovery handoff MUST abort BEFORE calling /bootstrap-root',
    );

    // M3: Write/fsync error BEFORE POST aborts bootstrap (POST never sent!) and removes partial file.
    const fsyncFailPath = join(tmpDir, 'fsync-fail.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: fsyncFailPath,
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
        openFile: async (p, flags, mode) => {
          const { open } = await import('node:fs/promises');
          const fh = await open(p, flags, mode);
          return {
            chmod: m => fh.chmod(m),
            writeFile: (d, enc) => fh.writeFile(d, enc),
            sync: async () => { throw new Error('simulated EIO on fsync'); },
            close: () => fh.close(),
          };
        },
      }),
      /simulated EIO on fsync/,
    );
    assert.equal(
      server2.requests.some(r => r.path === '/api/cloud-auth/bootstrap-root'),
      false,
      'M3: fsync failure MUST abort BEFORE sending POST /bootstrap-root',
    );
    await assert.rejects(() => stat(fsyncFailPath), err => err.code === 'ENOENT');

    // M3: If POST /bootstrap-root fails (e.g. wrong bootstrap secret -> 401), file IS cleaned up!
    const failedPostPath = join(tmpDir, 'failed-post.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'WRONG-BOOTSTRAP-SECRET',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: failedPostPath,
        env: {},
        fetchFn: server2.fetchFn,
        log: () => {},
      }),
      /Invalid deployment bootstrap secret/i,
    );
    await assert.rejects(() => stat(failedPostPath), err => err.code === 'ENOENT');

    // M3: Once server commits root enrollment (HTTP 200), a post-commit error MUST NEVER delete the file!
    const keepAfterCommitPath = join(tmpDir, 'keep-after-commit.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server2.origin,
        bootstrapSecret: 'bs-seed-2',
        rootPassword: 'root-seed-independent-2',
        recoveryOut: '',
        env: { OS_RECOVERY_OUT: keepAfterCommitPath },
        fetchFn: server2.fetchFn,
        log: () => { throw new Error('simulated stdout pipe closed after commit'); },
      }),
      /simulated stdout pipe closed/,
    );
    const preservedKey = (await readFile(keepAfterCommitPath, 'utf8')).trim();
    assert.match(preservedKey, /^[0-9A-F]{8}(-[0-9A-F]{8}){7}$/, 'M3: committed recovery key file MUST NEVER be deleted');

    // M3: Explicit `--allow-stdout-recovery-key` allows interactive local dev bootstrap and prints full key.
    const server3 = createMockCloudAuthServer(mod, { expectedBootstrapSecret: 'bs-seed-3' });
    const interactiveLogs = [];
    const auth3 = await seedAuthenticate({
      origin: server3.origin,
      bootstrapSecret: 'bs-seed-3',
      rootPassword: 'root-seed-independent-3',
      recoveryOut: '',
      allowStdoutRecoveryKey: true,
      env: {},
      fetchFn: server3.fetchFn,
      log: msg => interactiveLogs.push(msg),
    });
    assert.ok(interactiveLogs.join('\n').includes(auth3.recovery_key_display));
    assert.match(maskRecoveryKey(auth3.recovery_key_display), /\*\*\*\*/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test('RFC 9964 SA keypair & JWS signing, plus H1 (scoped cloud-ctl) and M7 (OIDC jwks_url + PATCH) contract checks', async () => {
  const mod = await loadPqcAuth();
  const kp = await pqcGenerateSaKeypair();

  assert.equal(kp.public_jwk.kty, 'AKP');
  assert.equal(kp.public_jwk.alg, 'ML-DSA-87');
  assert.match(kp.kid, /^[0-9a-f]{96}$/);
  assert.equal(kp.public_jwk.kid, kp.kid);
  assert.equal(kp.public_jwk.priv, undefined, 'public_jwk MUST NOT contain priv');
  assert.equal(decodeBase64Url(kp.public_jwk.pub).byteLength, 2592);
  assert.equal(decodeBase64Url(kp.private_jwk.priv).byteLength, 32);
  assert.equal(decodeBase64Url(kp.kem_public_key_b64).byteLength, 1568);
  assert.equal(decodeBase64Url(kp.kem_seed_b64).byteLength, 64);

  const now = Math.floor(Date.now() / 1000);
  const jwt = await pqcSignSaJwt(kp.private_jwk, {
    iss: 'ci-bot@acme.sa.os',
    sub: 'ci-bot@acme.sa.os',
    aud: 'https://os.test.local',
    iat: now,
    exp: now + 300,
    jti: 'jti-test-1',
  });
  const parts = jwt.split('.');
  assert.equal(parts.length, 3);
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  assert.equal(header.alg, 'ML-DSA-87');
  assert.equal(header.typ, 'JWT');
  assert.equal(header.kid, kp.kid);
  assert.equal(decodeBase64Url(parts[2]).byteLength, 4627);

  const signingInput = `${parts[0]}.${parts[1]}`;
  assert.equal(mod.wasm_verify_jws_ml_dsa_87(kp.public_jwk.pub, signingInput, parts[2]), true);
  assert.equal(mod.wasm_verify_jws_ml_dsa_87(kp.public_jwk.pub, `${signingInput}x`, parts[2]), false);

  // Verify encodeFields wire format matches pqc_common::encode_fields exactly.
  assert.deepEqual(
    Array.from(encodeFields(['a:b', 'c'])),
    [0, 0, 0, 2, 0, 0, 0, 3, 97, 58, 98, 0, 0, 0, 1, 99],
  );

  // Static contract guardrails for H1, H4, M7 across browser host modules:
  const [appSrc, settingsJsSrc, protocolSrc] = await Promise.all([
    readFile(join(REPO_ROOT, 'web/app.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/kernel/protocol.js'), 'utf8'),
  ]);
  assert.equal(
    /fetch\([^)]*service-accounts[^)]*\/keys/.test(appSrc),
    false,
    'H1: web/app.js MUST NOT register SA keys via direct ambient-cookie fetch',
  );
  assert.equal(
    protocolSrc.includes('vault_set_bundle'),
    false,
    'H4: web/kernel/protocol.js MUST NOT expose vault_set_bundle',
  );
  assert.equal(
    /\bjwks_uri\b/.test(settingsJsSrc),
    false,
    'M7: settings.js MUST use jwks_url instead of jwks_uri',
  );
  assert.ok(
    settingsJsSrc.includes("'PATCH'") && settingsJsSrc.includes('/oidc/providers/${encodeURIComponent(slug)}'),
    'M7: settings.js RSA toggle MUST use field-specific PATCH /oidc/providers/:slug',
  );
});

test('H2 rejects recoverySaltB64 caller override, H3 enforces account binding on enroll, H4 runs recovery strictly in Worker', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();

  // H2a: Even if caller passes `options.recoverySaltB64`, missing status.recovery_salt_b64 MUST fail closed!
  const missingSaltServer = createMockCloudAuthServer(mod, { omitStatusRecoverySalt: true });
  const kNoSalt = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: missingSaltServer.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('h2_missing', 'Pass-H2-Missing!', {
      origin: missingSaltServer.origin,
      fetchFn: missingSaltServer.fetchFn,
      kernelPort: kNoSalt,
      storage,
      idleLockMs: 0,
    });
    await assert.rejects(
      () => pqcRotateIdentity('h2_missing', 'Pass-H2-Missing!', reg.recovery_key_display, {
        origin: missingSaltServer.origin,
        fetchFn: missingSaltServer.fetchFn,
        kernelPort: kNoSalt,
        recoverySaltB64: encodeBase64Url(randomBytes(32)),
        storage,
        idleLockMs: 0,
      }),
      /recovery_salt_b64 is missing/i,
    );
  } finally {
    kNoSalt.close();
  }

  // H2b: Passing a conflicting caller `options.recoverySaltB64` MUST fail closed!
  const server = createMockCloudAuthServer(mod);
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory: createMockIdbFactory(),
  });
  try {
    const reg = await pqcCloudRegister('h2_user', 'Pass-H2-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    await assert.rejects(
      () => pqcRotateIdentity('h2_user', 'Pass-H2-1!', reg.recovery_key_display, {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        recoverySaltB64: encodeBase64Url(randomBytes(32)),
        storage,
        idleLockMs: 0,
      }),
      /conflicts with authoritative recovery_salt_b64/i,
    );

    // H3: Cookie switches to another keyless account before pqcEnrollVault -> MUST reject!
    const idA = 'u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const idB = 'u-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const userA = server.seedKeylessUser('keyless_a', idA);
    server.seedKeylessUser('keyless_b', idB); // cookie is now keyless_b!
    await assert.rejects(
      () => pqcEnrollVault(idA, 'Vault-Pass-A!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
        kernelPort: kernel,
        expectedUsername: 'keyless_a',
        expectedUid: userA.uid,
        storage,
        idleLockMs: 0,
      }),
      /does not match expected/i,
    );

    // H4a: pqcRecoverPassword WITHOUT kernelPort MUST fail closed (never main-thread unwrap!).
    await assert.rejects(
      () => pqcRecoverPassword('h2_user', reg.recovery_key_display, 'Pass-H2-Recovered!', {
        origin: server.origin,
        fetchFn: server.fetchFn,
      }),
      /dedicated kernel Worker port/i,
    );

    // H4b: pqcRecoverPassword WITH kernelPort executes unwrap/rewrap/sign strictly inside Worker,
    // NEVER calling main-thread WASM even if options.wasmModule throws on every export!
    const forbiddenMainThreadWasm = new Proxy({}, {
      get(_target, prop) {
        return () => {
          throw new Error(`H4 violation: main-thread WASM ${String(prop)} must NEVER be called during recovery!`);
        };
      },
    });
    const recRes = await pqcRecoverPassword('h2_user', reg.recovery_key_display, 'Pass-H2-Recovered!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      wasmModule: forbiddenMainThreadWasm,
      idbFactory: createMockIdbFactory(),
    });
    assert.equal(recRes.ok, true);
    assert.ok(kernel.calls.some(c => c.type === 'vault_recover_sign_unlock'));
    assert.ok(kernel.calls.some(c => c.type === 'vault_recover_prepare'));
    assert.equal(kernel.getBundleSnapshot(), null);
    assert.equal(kernel.host._debugActiveTransientBufferCountForTests(), 0);
  } finally {
    kernel.close();
  }
});

test('H1 SA secret dialog dismiss/blob revoke on account change, L1 Settings integrity banner, and Additional Low 2 OIDC Static JWKS validation', async () => {
  // H1 DOM unit test: showOneTimeSecretDialog -> download creates blob URL -> dismissOneTimeSecretDialogs
  // clears DOM text, revokes blob URL, removes dialog, and prevents subsequent copy/download!
  const removed = [];
  const revokedUrls = [];
  const createdElements = [];
  const origDocument = globalThis.document;
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setMockNavigator = value => {
    Object.defineProperty(globalThis, 'navigator', {
      value,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  };
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  const makeMockEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      textContent: '',
      open: false,
      closed: false,
      attrs: {},
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); return k; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      querySelectorAll(sel) {
        const res = [];
        const walk = node => {
          if (sel === '[data-pqc-secret-modal]' && node.dataset?.pqcSecretModal) res.push(node);
          if (sel === '[data-pqc-secret-value]' && node.dataset?.pqcSecretValue) res.push(node);
          for (const c of node.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() { this.open = false; this.closed = true; },
      click() {},
      remove() {
        removed.push(this);
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    createdElements.push(el);
    return el;
  };
  const body = makeMockEl('body');
  globalThis.document = {
    body,
    createElement: makeMockEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  URL.createObjectURL = () => 'blob:mock-sa-key-1';
  URL.revokeObjectURL = u => revokedUrls.push(u);

  try {
    await showOneTimeSecretDialog({
      kind: 'sa-key',
      title: 'SA Key',
      subtitle: 'Save once',
      secretText: '{"private_jwk":{"priv":"SUPER-SECRET-SA-KEY"}}',
      filename: 'sa.json',
      requireAck: false,
    });
    const dialog = body.children[0];
    assert.ok(dialog);
    const pre = dialog.querySelectorAll('[data-pqc-secret-value]')[0];
    assert.ok(pre.textContent.includes('SUPER-SECRET-SA-KEY'));
    const dlBtn = createdElements.find(e => e.dataset.pqcSecretDownload === '1');
    dlBtn.onclick();

    // Account switch / lock / logout / poweroff triggers dismissOneTimeSecretDialogs!
    dismissOneTimeSecretDialogs({ kinds: ['sa-key'] });
    assert.equal(pre.textContent, '', 'H1: DOM secret text MUST be cleared');
    assert.equal(dialog.closed, true, 'H1: dialog MUST be closed');
    assert.equal(body.children.length, 0, 'H1: dialog MUST be removed from DOM');
    assert.ok(revokedUrls.includes('blob:mock-sa-key-1'), 'H1: download blob URL MUST be revoked immediately');
  } finally {
    globalThis.document = origDocument;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  }

  // Static contract checks for app.js, client.js, compat-bridge.js, and settings.js:
  const [appSrc, clientSrc, bridgeSrc, settingsJsSrc] = await Promise.all([
    readFile(join(REPO_ROOT, 'web/app.js'), 'utf8'),
    readClientKernelSource(REPO_ROOT),
    readFile(join(REPO_ROOT, 'web/gui/compat-bridge.js'), 'utf8'),
    readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8'),
  ]);

  assert.ok(
    appSrc.includes('dismissOneTimeSecretDialogs') && !/pqcEnrollVault\(\s*null/.test(appSrc),
    'H1 + H3: app.js must dismiss secret dialogs on account change and NEVER call pqcEnrollVault(null, ...)',
  );
  assert.ok(
    appSrc.includes('res.serverCleared === false') && appSrc.includes('authSt.user_id.trim() !== targetUserId'),
    'H6 + M4: app.js must check serverCleared on strict volatile toggle and verify user_id on handleSessionRotated',
  );
  assert.ok(
    clientSrc.includes("vaultHost.handleRpc('vault_lock'") && clientSrc.includes('onRemoteSync'),
    'Additional High 3 + M4: kernel client must wipe vault before gui_local_switch_user and detach on remote sync',
  );
  assert.ok(
    bridgeSrc.includes('vault_status_error') && bridgeSrc.includes('vault_storage_integrity_error'),
    'L1: compat-bridge.js must propagate non-2xx /api/cloud-auth/status errors including vault_storage_integrity_error',
  );
  assert.ok(
    settingsJsSrc.includes('data-vault-status-error') || settingsJsSrc.includes('vaultStatusError'),
    'L1: settings.js must render an explicit vault status / storage-integrity error banner',
  );
  assert.ok(
    settingsJsSrc.includes('Storage Integrity Error'),
    'L1: settings.js must show Storage Integrity Error badge rather than silently showing Unlocked in Kernel',
  );
  assert.ok(
    settingsJsSrc.includes('iamOidcStaticJwks') && settingsJsSrc.includes('!jwks_url && !staticJwksRaw'),
    'Additional Low 2: settings.js must provide Static JWKS JSON input and validate at least one JWKS source',
  );
  assert.ok(
    settingsJsSrc.includes('findDuplicateJsonObjectKey'),
    'M6: settings.js must reject duplicate JSON object keys before JSON.parse on Static JWKS',
  );
  assert.ok(
    bridgeSrc.includes('dismissOneTimeSecretDialogs') && appSrc.includes('res.localCleared === false'),
    'H1 + H6: compat-bridge.js must dismiss secret dialogs on local UID switch and app.js must check localCleared',
  );
});

test('H4 browser bootstrap/register/enroll/rotate/login use dedicated Worker (never main-thread WASM) and forward recovery_salt_b64', async () => {
  const mod = await loadPqcAuth();
  const storage = createMockStorage();
  const server = createMockCloudAuthServer(mod);

  // Poison WASM module: throws if any vault-secret generation/unwrap/rotation function runs on main thread!
  const poisonMainThreadMod = new Proxy(mod, {
    get(target, prop) {
      if (
        prop === 'wasm_generate_enrollment'
        || prop === 'wasm_generate_user_enrollment_with_bundle_bytes'
        || prop === 'wasm_unwrap_and_verify_user_bundle_bytes'
        || prop === 'wasm_rewrap_for_password_change'
        || prop === 'wasm_rewrap_for_password_change_with_bundle_bytes'
        || prop === 'wasm_generate_rotated_identity'
        || prop === 'wasm_generate_rotated_identity_with_bundle_bytes'
      ) {
        return () => {
          throw new Error(`H4 VIOLATION: ${String(prop)} executed on main page thread!`);
        };
      }
      return Reflect.get(target, prop);
    },
  });

  // H4a: In browser mode without `kernelPort` AND without `Worker`, MUST fail closed (never main-thread WASM)!
  await assert.rejects(
    () => pqcBootstrapRoot(server.expectedBootstrapSecret, 'H4-Root-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      wasmModule: poisonMainThreadMod,
      forceBrowserMode: true,
      Worker: undefined,
      storage,
    }),
    /Dedicated Worker is unavailable|refusing main-thread/i,
  );
  await assert.rejects(
    () => pqcCloudRegister('h4_no_worker', 'H4-Reg-Pass-1!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      wasmModule: poisonMainThreadMod,
      forceBrowserMode: true,
      Worker: undefined,
      storage,
    }),
    /Dedicated Worker is unavailable|refusing main-thread/i,
  );

  // H4b: With a dedicated ephemeral Worker factory (simulating `/vault-worker.js`), ALL vault-secret
  // operations run strictly inside the Worker, zeroize & terminate it, and NEVER touch main-thread WASM!
  let workerSpawns = 0;
  let workerCloses = 0;
  const mockRecoverySalt = encodeBase64Url(randomBytes(32));
  const workerWasmWithRecoverySalt = new Proxy(mod, {
    get(target, prop) {
      if (prop === 'wasm_generate_user_enrollment_with_bundle_bytes') {
        return (...args) => {
          const out = target.wasm_generate_user_enrollment_with_bundle_bytes(...args);
          const pub = JSON.parse(out.public_json);
          pub.recovery_salt_b64 = mockRecoverySalt;
          return { public_json: JSON.stringify(pub), bundle_bytes: out.bundle_bytes };
        };
      }
      return Reflect.get(target, prop);
    },
  });
  const createVaultWorker = () => {
    workerSpawns += 1;
    const host = createVaultHost({
      wasmModule: workerWasmWithRecoverySalt,
      fetchFn: server.fetchFn,
      idbFactory: createMockIdbFactory(),
    });
    return {
      request: (type, args) => host.handleRpc(type, args),
      close: async () => {
        host.close();
        workerCloses += 1;
      },
    };
  };

  // Bootstrap root in browser mode without `kernelPort` (like `window.osGreeter.pqcBootstrapRoot`):
  const bootRes = await pqcBootstrapRoot(server.expectedBootstrapSecret, 'H4-Browser-Root-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(bootRes.bootstrapped, true);
  assert.equal(bootRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 1);
  assert.equal(workerCloses, 1);
  const bootReq = server.requests.find(r => r.path === '/api/cloud-auth/bootstrap-root');
  assert.equal(
    bootReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: bootstrap-root POST MUST forward enrollment.recovery_salt_b64',
  );

  // Register user in browser mode without `kernelPort`:
  const regRes = await pqcCloudRegister('h4_browser_user', 'H4-Browser-User-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(regRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 2);
  assert.equal(workerCloses, 2);
  const regReq = server.requests.find(r => r.path === '/api/cloud-auth/register');
  assert.equal(
    regReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: register POST MUST forward enrollment.recovery_salt_b64',
  );

  // Enroll keyless user in browser mode without `kernelPort` (like `window.osGreeter.pqcEnrollVault`):
  const keylessUser = server.seedKeylessUser('h4_keyless', 'u-44444444444444444444444444444444');
  const enrollRes = await pqcEnrollVault(keylessUser.user_id, 'H4-Keyless-Pass-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    expectedUsername: 'h4_keyless',
    expectedUid: keylessUser.uid,
    storage,
  });
  assert.equal(enrollRes.user_id, keylessUser.user_id);
  assert.equal(workerSpawns, 3);
  assert.equal(workerCloses, 3);
  const enrollReq = server.requests.find(r => r.path === '/api/cloud-auth/enroll-vault');
  assert.equal(
    enrollReq?.body?.recovery_salt_b64,
    mockRecoverySalt,
    'M8: enroll-vault POST MUST forward enrollment.recovery_salt_b64',
  );

  // Login in browser mode without `kernelPort` (like `window.osGreeter.pqcCloudLogin`):
  const loginRes = await pqcCloudLogin('h4_browser_user', 'H4-Browser-User-1!', {
    origin: server.origin,
    fetchFn: server.fetchFn,
    wasmModule: poisonMainThreadMod,
    forceBrowserMode: true,
    createVaultWorker,
    storage,
  });
  assert.equal(loginRes.vault.reason, 'ephemeral_vault_worker_terminated');
  assert.equal(workerSpawns, 4);
  assert.equal(workerCloses, 4);
});

test('M3-client preserves recovery key on ambiguous failure and modal rejects forced close; M6-client rejects duplicate JWKS keys', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const tmpDir = await mkdtemp(join(tmpdir(), 'os-seed-m3-'));
  try {
    // M3a: Ambiguous network error AFTER onBeforeCommit wrote & fsynced recovery key -> MUST NOT unlink!
    const ambigOut = join(tmpDir, 'recovery-ambig.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server.origin,
        bootstrapSecret: server.expectedBootstrapSecret,
        rootPassword: 'Seed-Ambiguous-Pass-1!',
        recoveryOut: ambigOut,
        fetchFn: async (url, init = {}) => {
          const path = new URL(url, server.origin).pathname;
          if (path === '/api/cloud-auth/bootstrap-root') {
            throw new TypeError('network response lost after server commit');
          }
          return server.fetchFn(url, init);
        },
        log: () => {},
      }),
      /network response lost/,
    );
    const preserved = await readFile(ambigOut, 'utf8');
    assert.ok(preserved.trim().length > 20, 'M3: recovery key file MUST be preserved on ambiguous network failure!');

    // M3b: Explicit HTTP 401 rejection -> safe to unlink recovery key file!
    const rejectOut = join(tmpDir, 'recovery-401.txt');
    await assert.rejects(
      () => seedAuthenticate({
        origin: server.origin,
        bootstrapSecret: 'wrong-bootstrap-secret',
        rootPassword: 'Seed-Rejected-Pass-1!',
        recoveryOut: rejectOut,
        fetchFn: server.fetchFn,
        log: () => {},
      }),
      err => err?.status === 401,
    );
    await assert.rejects(
      () => stat(rejectOut),
      { code: 'ENOENT' },
      'M3: explicit 4xx rejection proves root was not bootstrapped so file may be unlinked',
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }

  // M3c: `showOneTimeSecretDialog({ requireAck: true })` MUST NOT resolve on Escape, forced close(),
  // or `dismissOneTimeSecretDialogs()`!
  const origDocument = globalThis.document;
  const created = [];
  const makeEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      textContent: '',
      open: false,
      isConnected: false,
      checked: false,
      disabled: false,
      listeners: {},
      setAttribute() {},
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); k.isConnected = true; return k; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      dispatchEvent(ev) {
        for (const fn of this.listeners[ev.type] || []) fn(ev);
        return !ev.defaultPrevented;
      },
      querySelectorAll(sel) {
        const res = [];
        const walk = n => {
          if (sel === '[data-pqc-secret-modal]' && n.dataset?.pqcSecretModal) res.push(n);
          if (sel === '[data-pqc-secret-value]' && n.dataset?.pqcSecretValue) res.push(n);
          for (const c of n.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() {
        this.open = false;
        this.dispatchEvent({ type: 'close', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
      },
      remove() {
        this.isConnected = false;
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    created.push(el);
    return el;
  };
  const body = makeEl('body');
  globalThis.document = {
    body,
    createElement: makeEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  try {
    let settled = false;
    const ackPromise = showOneTimeSecretDialog({
      kind: 'root-recovery-key',
      title: 'Root Recovery Key',
      subtitle: 'Save it',
      secretText: 'RK-MUST-ACK-1234',
      filename: 'rk.txt',
      requireAck: true,
    });
    ackPromise.then(() => { settled = true; }, () => { settled = true; });
    const dialog = body.children[0];
    // Escape (`cancel`) MUST be prevented and NOT resolve.
    const cancelEv = { type: 'cancel', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    dialog.dispatchEvent(cancelEv);
    assert.equal(cancelEv.defaultPrevented, true, 'M3: cancel/Escape must be prevented on requireAck modal');
    // Forced `dialog.close()` while connected MUST re-open dialog and NOT settle!
    dialog.close();
    assert.equal(dialog.open, true, 'M3: forced close() on requireAck modal must re-open dialog');
    await Promise.resolve();
    assert.equal(settled, false, 'M3: forced close() must NOT resolve requireAck promise');
    // Forced dismissal (`dismissOneTimeSecretDialogs`) MUST REJECT (NEVER resolve!).
    dismissOneTimeSecretDialogs();
    await assert.rejects(
      () => ackPromise,
      err => err?.code === 'SECRET_ACK_ABORTED',
      'M3: forced dismissal of requireAck modal MUST reject, never resolve!',
    );

    // Explicit checkbox + Continue click DOES resolve!
    created.length = 0;
    const ackPromise2 = showOneTimeSecretDialog({
      kind: 'root-recovery-key',
      title: 'Root Recovery Key',
      subtitle: 'Save it',
      secretText: 'RK-MUST-ACK-5678',
      filename: 'rk.txt',
      requireAck: true,
    });
    const checkbox = created.find(e => e.dataset.pqcSecretAck === '1');
    const closeBtn = created.find(e => e.dataset.pqcSecretClose === '1');
    assert.equal(closeBtn.disabled, true);
    checkbox.checked = true;
    checkbox.dispatchEvent({ type: 'change' });
    assert.equal(closeBtn.disabled, false);
    closeBtn.onclick();
    await ackPromise2;
  } finally {
    globalThis.document = origDocument;
  }

  // M6-client: Extract and execute `findDuplicateJsonObjectKey` from `web/gui/settings/settings.js`!
  const settingsJsSrc = await readFile(join(REPO_ROOT, 'web/gui/settings/settings.js'), 'utf8');
  const fnMatch = settingsJsSrc.match(/function findDuplicateJsonObjectKey\(raw\) \{[\s\S]*?\n  \}/);
  assert.ok(fnMatch, 'settings.js must define findDuplicateJsonObjectKey');
  const findDup = new Function(`${fnMatch[0]}\nreturn findDuplicateJsonObjectKey;`)();
  assert.equal(findDup('{"keys":[{"kty":"AKP","alg":"ML-DSA-87","pub":"abc"}]}'), null);
  assert.equal(findDup('{"keys":[{"kty":"AKP","alg":"ML-DSA-87","alg":"RS256"}]}'), 'alg');
  assert.equal(findDup('{"keys":[],"keys":[]}'), 'keys');
  assert.equal(findDup('{"keys":[{"alg":"ML-DSA-87","\\u0061lg":"RS256"}]}'), 'alg');
});

test('Phase 1 (#132): isReservedCloudUsername rejects exact, case-insensitive, and root-* names', () => {
  for (const reserved of RESERVED_CLOUD_USERNAMES) {
    assert.equal(isReservedCloudUsername(reserved), true, `expected ${reserved} reserved`);
    assert.equal(isReservedCloudUsername(reserved.toUpperCase()), true, `expected ${reserved.toUpperCase()} reserved`);
    assert.equal(isReservedCloudUsername(`  ${reserved[0].toUpperCase()}${reserved.slice(1)}  `), true);
  }
  for (const prefixed of ['root-0', 'root-admin', 'ROOT-backup', ' root-service ']) {
    assert.equal(isReservedCloudUsername(prefixed), true, `expected ${prefixed} reserved`);
  }
  for (const allowed of ['alice', 'bob_42', 'charlie-1', 'rooter', 'my-root', 'adminuser', 'guest1', '', '   ', null, undefined, 123]) {
    assert.equal(isReservedCloudUsername(allowed), false, `expected ${String(allowed)} allowed/false`);
  }
});

test('Phase 1 (#132): splitRecoveryKeyGroups, pickSpotCheckIndices, and verifyRecoveryKeySpotCheck', async () => {
  const mod = await loadPqcAuth();
  const enrolled = JSON.parse(mod.wasm_generate_enrollment('u-0123456789abcdef0123456789abcdef', 'SpotCheck-Pass-1!'));
  const display = enrolled.recovery_key_display;
  const b64 = enrolled.recovery_key_b64;

  const groups = splitRecoveryKeyGroups(display);
  assert.equal(groups.length, 8);
  for (const g of groups) assert.match(g, /^[0-9A-F]{8}$/);
  assert.equal(formatRecoveryKeyDisplay(display), display);

  // Lossless parse from lowercase/whitespace hex, ungrouped 64-hex, and 43-char base64url.
  assert.deepEqual(splitRecoveryKeyGroups(display.toLowerCase().replaceAll('-', '   ')), groups);
  assert.deepEqual(splitRecoveryKeyGroups(display.replaceAll('-', '').toLowerCase()), groups);
  assert.deepEqual(splitRecoveryKeyGroups(b64), groups);
  assert.equal(formatRecoveryKeyDisplay(b64), display);
  assert.deepEqual(splitRecoveryKeyGroups('aaaa-bbbb-cccc-dddd'), ['AAAA', 'BBBB', 'CCCC', 'DDDD']);
  assert.deepEqual(splitRecoveryKeyGroups('   '), []);
  assert.deepEqual(splitRecoveryKeyGroups(null), []);

  // pickSpotCheckIndices returns distinct sorted indices within bounds.
  for (let i = 0; i < 40; i++) {
    const picked = pickSpotCheckIndices(groups.length, 2);
    assert.equal(picked.length, 2);
    assert.notEqual(picked[0], picked[1]);
    assert.ok(picked[0] >= 0 && picked[0] < picked[1] && picked[1] < groups.length);
  }
  assert.throws(() => pickSpotCheckIndices(1, 2), RangeError);
  assert.throws(() => pickSpotCheckIndices(0, 1), RangeError);
  assert.throws(() => pickSpotCheckIndices(8, 0), RangeError);

  // Deterministic CSPRNG override: i=0 picks j=0+5 (5), i=1 picks j=1+1 (2) -> sorted [2, 5].
  let call = 0;
  const detCrypto = {
    getRandomValues(arr) {
      arr[0] = call++ === 0 ? 5 : 1;
      return arr;
    },
  };
  assert.deepEqual(pickSpotCheckIndices(8, 2, detCrypto), [2, 5]);

  // verifyRecoveryKeySpotCheck: exact, whitespace/case-normalized, and failure cases.
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: groups[1] },
      { index: 6, value: groups[6] },
    ]),
    true,
  );
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: `  ${groups[1].slice(0, 4).toLowerCase()}-${groups[1].slice(4).toLowerCase()}  ` },
      { index: 6, value: ` ${groups[6].toLowerCase()} ` },
    ]),
    true,
  );
  // Flip one hex character in group 6 -> rejected.
  const badChar = groups[6][0] === '0' ? '1' : '0';
  const wrongGroup = badChar + groups[6].slice(1);
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 1, value: groups[1] },
      { index: 6, value: wrongGroup },
    ]),
    false,
  );
  // Duplicate indices, out-of-range indices, empty values, empty check list -> rejected.
  assert.equal(
    verifyRecoveryKeySpotCheck(display, [
      { index: 2, value: groups[2] },
      { index: 2, value: groups[2] },
    ]),
    false,
  );
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: -1, value: groups[0] }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: 8, value: groups[0] }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, [{ index: 0, value: '   ' }]), false);
  assert.equal(verifyRecoveryKeySpotCheck(display, []), false);
});

test('Phase 1 (#132): pqcVerifyRecoveryKeyDryRun validates locally with ZERO POSTs carrying the recovery key', async () => {
  const mod = await loadPqcAuth();
  const server = createMockCloudAuthServer(mod);
  const storage = createMockStorage();
  const idbFactory = createMockIdbFactory();
  const kernel = createRealVaultKernelPort({
    wasmModule: mod,
    fetchFn: server.fetchFn,
    idbFactory,
  });
  try {
    const reg = await pqcCloudRegister('dryrun_alice', 'DryRun-Pass-2026!', {
      origin: server.origin,
      fetchFn: server.fetchFn,
      kernelPort: kernel,
      storage,
      idleLockMs: 0,
    });
    const rkDisplay = reg.recovery_key_display;
    const rkB64 = reg.recovery_key_b64;
    const rkCompact = rkDisplay.replaceAll('-', '').toLowerCase();

    // Initially unverified in localStorage for `(user_id, key_version)`.
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);

    // Record EVERY fetch performed during dry-run verification (URL, method, headers, body).
    const wireLog = [];
    const spyFetch = async (url, init = {}) => {
      wireLog.push({
        url: String(url),
        method: String(init.method || 'GET').toUpperCase(),
        body: init.body != null ? String(init.body) : '',
        headers: init.headers ? JSON.stringify([...new Headers(init.headers).entries()]) : '',
      });
      return server.fetchFn(url, init);
    };

    // 1. Valid canonical recovery key succeeds and marks `(user_id, 1)` verified locally.
    const okRes = await pqcVerifyRecoveryKeyDryRun(rkDisplay, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
      now: '2026-12-07T10:00:00.000Z',
    });
    assert.equal(okRes.valid, true);
    assert.equal(okRes.reason, 'matched');
    assert.equal(okRes.user_id, reg.user_id);
    assert.equal(okRes.key_version, 1);
    assert.equal(okRes.verified_at, '2026-12-07T10:00:00.000Z');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), '2026-12-07T10:00:00.000Z');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 2, storage), null, 'verification badge must be scoped per key_version');

    // 2. Lowercase / whitespace and 43-char base64url forms also validate cleanly.
    const okLower = await pqcVerifyRecoveryKeyDryRun(
      `  ${rkDisplay.toLowerCase().replaceAll('-', ' ')}  `,
      { origin: server.origin, fetchFn: spyFetch, storage, recordVerified: false },
    );
    assert.equal(okLower.valid, true);

    const okB64 = await pqcVerifyRecoveryKeyDryRun(rkB64, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
      recordVerified: false,
    });
    assert.equal(okB64.valid, true);

    // 3. Wrong recovery key fails cleanly and does NOT record verification!
    clearRecoveryKeyVerified(reg.user_id, 1, storage);
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);
    const flipped = (rkDisplay[0] === '0' ? 'F' : '0') + rkDisplay.slice(1);
    const badRes = await pqcVerifyRecoveryKeyDryRun(flipped, {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
    });
    assert.equal(badRes.valid, false);
    assert.equal(badRes.reason, 'mismatch');
    assert.equal(getRecoveryKeyVerifiedAt(reg.user_id, 1, storage), null);

    // 4. Malformed recovery key returns `invalid_format` without throwing.
    const malformedRes = await pqcVerifyRecoveryKeyDryRun('not-a-valid-recovery-key', {
      origin: server.origin,
      fetchFn: spyFetch,
      storage,
    });
    assert.equal(malformedRes.valid, false);
    assert.equal(malformedRes.reason, 'invalid_format');

    // 5. Security invariant: ZERO POST requests and ZERO recovery-key material anywhere on the wire!
    assert.ok(wireLog.length > 0);
    for (const req of wireLog) {
      assert.equal(req.method, 'GET', `dry-run MUST only issue GET requests, saw ${req.method} ${req.url}`);
      assert.ok(req.url.endsWith('/api/cloud-auth/status'), `unexpected endpoint ${req.url}`);
      const serialized = `${req.url}\n${req.headers}\n${req.body}`.toLowerCase();
      assert.equal(serialized.includes(rkDisplay.toLowerCase()), false, 'recovery_key_display leaked on wire');
      assert.equal(serialized.includes(rkCompact), false, 'compact hex recovery key leaked on wire');
      assert.equal(serialized.includes(rkB64.toLowerCase()), false, 'recovery_key_b64 leaked on wire');
      assert.equal(serialized.includes(flipped.toLowerCase()), false, 'entered wrong recovery key leaked on wire');
    }

    // 6. Fail closed with `code: 'missing_recovery_pk'` when server status omits `recovery_pk_b64`.
    await assert.rejects(
      () => pqcVerifyRecoveryKeyDryRun(rkDisplay, {
        origin: server.origin,
        fetchFn: async (url, init) => {
          const resp = await server.fetchFn(url, init);
          const data = await resp.json();
          delete data.recovery_pk_b64;
          return makeResponse(200, data);
        },
        storage,
      }),
      err => err?.code === 'missing_recovery_pk',
    );
  } finally {
    kernel.close();
  }
});

test('Phase 1 (#132): pqcCloudRegister handles HTTP 403 for REGISTRATION_MODE=closed and invite cleanly', async () => {
  const mod = await loadPqcAuth();
  for (const [mode, expectedCode] of [
    ['closed', 'registration_closed'],
    ['invite', 'registration_invite_required'],
  ]) {
    const server = createMockCloudAuthServer(mod, { registrationMode: mode });
    const storage = createMockStorage();
    const idbFactory = createMockIdbFactory();
    const kernel = createRealVaultKernelPort({
      wasmModule: mod,
      fetchFn: server.fetchFn,
      idbFactory,
    });
    try {
      await assert.rejects(
        () => pqcCloudRegister(`blocked_${mode}`, 'Blocked-Pass-123!', {
          origin: server.origin,
          fetchFn: server.fetchFn,
          kernelPort: kernel,
          storage,
          idleLockMs: 0,
        }),
        err => (
          err?.status === 403
          && err?.code === expectedCode
          && err?.registration_mode === mode
        ),
      );
      assert.equal(kernel.host.publicStatus().unlocked, false, `403 (${mode}) must leave vault locked`);
      assert.equal(kernel.getBundleSnapshot(), null, `403 (${mode}) must leave zero resident seed bundle`);
      assert.ok(
        kernel.calls.some(c => c.type === 'vault_discard_staged'),
        `403 (${mode}) must discard staged Worker enrollment`,
      );
    } finally {
      kernel.close();
    }
  }
});

test('Phase 1 (#132): showOneTimeSecretDialog requireSpotCheck enforces Copy/Download, 2-group verification, Escape/backdrop blocking, and Print Emergency Kit cleanup', async () => {
  const key = '01234567-89ABCDEF-FEDCBA98-76543210-11223344-55667788-99AABBCC-DDEEFF00';
  const groups = splitRecoveryKeyGroups(key);
  const kitHtml = buildEmergencyKitHtml({
    title: 'Recovery Kit <script>alert(1)</script>',
    username: 'alice&co',
    userId: 'u-0123456789abcdef0123456789abcdef',
    keyVersion: 1,
    timestamp: '2026-12-07T10:00:00.000Z',
    secretText: key,
  });
  assert.ok(kitHtml.includes("default-src 'none'"), 'Emergency Kit must embed strict zero-network CSP');
  assert.ok(kitHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'Emergency Kit must HTML-escape title');
  assert.ok(kitHtml.includes('alice&amp;co'), 'Emergency Kit must HTML-escape username');
  assert.ok(kitHtml.includes(key), 'Emergency Kit must display canonical grouped recovery key');
  assert.equal(/https?:\/\//i.test(kitHtml), false, 'Emergency Kit must contain zero external URLs');

  const origDocument = globalThis.document;
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setMockNavigator = value => {
    Object.defineProperty(globalThis, 'navigator', {
      value,
      configurable: true,
      writable: true,
      enumerable: true,
    });
  };
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;
  const origOpen = globalThis.open;
  const created = [];
  const revoked = [];
  let blobSeq = 0;
  let printWinClosed = false;
  let printCalled = false;

  const makeEl = tag => {
    const el = {
      tagName: tag.toUpperCase(),
      dataset: {},
      style: {},
      children: [],
      attrs: {},
      textContent: '',
      value: '',
      open: false,
      isConnected: false,
      checked: false,
      disabled: false,
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      append(...kids) { this.children.push(...kids); },
      appendChild(k) { this.children.push(k); k.isConnected = true; return k; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      dispatchEvent(ev) {
        for (const fn of this.listeners[ev.type] || []) fn(ev);
        return !ev.defaultPrevented;
      },
      querySelectorAll(sel) {
        const res = [];
        const walk = n => {
          if (sel === '[data-pqc-secret-modal]' && n.dataset?.pqcSecretModal) res.push(n);
          if (sel === '[data-pqc-secret-value]' && n.dataset?.pqcSecretValue) res.push(n);
          if (sel === '[data-pqc-secret-groups]' && n.dataset?.pqcSecretGroups) res.push(n);
          if (sel === '[data-pqc-spotcheck-input]' && n.dataset?.pqcSpotcheckInput != null) res.push(n);
          for (const c of n.children || []) walk(c);
        };
        walk(this);
        return res;
      },
      focus() {},
      click() {},
      show() { this.open = true; },
      showModal() { this.open = true; },
      close() {
        this.open = false;
        this.dispatchEvent({ type: 'close', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
      },
      remove() {
        this.isConnected = false;
        const idx = body.children.indexOf(this);
        if (idx >= 0) body.children.splice(idx, 1);
      },
    };
    created.push(el);
    return el;
  };
  const body = makeEl('body');
  globalThis.document = {
    body,
    createElement: makeEl,
    querySelectorAll: sel => body.querySelectorAll(sel),
  };
  URL.createObjectURL = () => `blob:spotcheck-${++blobSeq}`;
  URL.revokeObjectURL = u => revoked.push(u);
  const printListeners = {};
  globalThis.open = () => ({
    opener: globalThis,
    addEventListener(ev, fn) { printListeners[ev] = fn; },
    focus() {},
    print() { printCalled = true; },
    close() { printWinClosed = true; },
  });

  try {
    let settled = false;
    const modalPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Save & Verify Recovery Key',
      subtitle: 'Store offline',
      secretText: key.toLowerCase(),
      filename: 'rk.txt',
      username: 'alice',
      userId: 'u-0123456789abcdef0123456789abcdef',
      keyVersion: 1,
      requireAck: true,
      requireSpotCheck: true,
      spotCheckIndices: [2, 6],
    });
    modalPromise.then(() => { settled = true; }, () => { settled = true; });

    const dialog = body.children[0];
    const pre = created.find(e => e.dataset.pqcSecretValue === '1');
    assert.equal(pre.textContent, key, 'canonical recovery key should be formatted uppercase hyphenated');

    const inp0 = created.find(e => e.dataset.pqcSpotcheckInput === '0');
    const inp1 = created.find(e => e.dataset.pqcSpotcheckInput === '1');
    const errEl = created.find(e => e.dataset.pqcSpotcheckError === '1');
    const ack = created.find(e => e.dataset.pqcSecretAck === '1');
    const copyBtn = created.find(e => e.dataset.pqcSecretCopy === '1');
    const dlBtn = created.find(e => e.dataset.pqcSecretDownload === '1');
    const manualBox = created.find(e => e.dataset.pqcManualCopyBox === '1');
    const manualConfirmBtn = created.find(e => e.dataset.pqcManualCopyConfirm === '1');
    const printBtn = created.find(e => e.dataset.pqcSecretPrint === '1');
    const closeBtn = created.find(e => e.dataset.pqcSecretClose === '1');
    assert.equal(inp0.dataset.pqcSpotcheckIdx, '2');
    assert.equal(inp1.dataset.pqcSpotcheckIdx, '6');
    assert.equal(closeBtn.disabled, true);
    assert.equal(manualBox.hidden, true);

    // Escape & backdrop click & forced close() MUST NOT close or resolve.
    const cancelEv = { type: 'cancel', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    dialog.dispatchEvent(cancelEv);
    assert.equal(cancelEv.defaultPrevented, true);
    const backdropEv = { type: 'click', target: dialog, defaultPrevented: false, stopped: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; } };
    dialog.dispatchEvent(backdropEv);
    assert.equal(backdropEv.defaultPrevented, true);
    dialog.close();
    assert.equal(dialog.open, true);

    // Print Emergency Kit opens blob URL, triggers print on load, and cleans up on afterprint.
    printBtn.onclick();
    assert.equal(blobSeq, 1);
    printListeners.load?.();
    assert.equal(printCalled, true);
    printListeners.afterprint?.();
    assert.equal(printWinClosed, true);
    assert.ok(revoked.includes('blob:spotcheck-1'));

    // Checking ack + entering correct groups WITHOUT clicking Copy or Download keeps button disabled!
    ack.checked = true;
    ack.dispatchEvent({ type: 'change' });
    inp0.value = groups[2];
    inp0.dispatchEvent({ type: 'input' });
    inp1.value = '00000000';
    inp1.dispatchEvent({ type: 'input' });
    assert.equal(closeBtn.disabled, true, 'must require Copy or Download click first');
    assert.ok(errEl.textContent.length > 0, 'mismatch should populate inline error');

    // P0 UX fix: clicking Copy when navigator.clipboard is unavailable MUST NOT claim "Copied" or unlock Continue!
    setMockNavigator({});
    copyBtn.onclick();
    assert.equal(closeBtn.disabled, true, 'unavailable clipboard must NOT mark recovery key saved');
    assert.notEqual(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, false, 'manual copy fallback must be shown when clipboard is unavailable');

    // P0 UX fix: clicking Copy when navigator.clipboard.writeText rejects MUST NOT claim "Copied" or unlock Continue!
    setMockNavigator({ clipboard: { writeText: () => Promise.reject(new Error('clipboard denied')) } });
    copyBtn.onclick();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(closeBtn.disabled, true, 'rejected clipboard write must NOT mark recovery key saved');
    assert.notEqual(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, false, 'manual copy fallback must stay visible on clipboard rejection');

    // Clicking Download when createObjectURL throws MUST NOT unlock Continue either.
    const savedCreateUrl = URL.createObjectURL;
    URL.createObjectURL = () => { throw new Error('blob failed'); };
    dlBtn.onclick();
    URL.createObjectURL = savedCreateUrl;
    assert.equal(closeBtn.disabled, true, 'failed download must NOT mark recovery key saved');
    assert.equal(dlBtn.textContent, 'Download failed');

    // Clicking Copy when navigator.clipboard.writeText resolves -> marks saved & enables button,
    // but wrong spot-check group still refuses to resolve and keeps inline error!
    let copiedText = '';
    setMockNavigator({
      clipboard: {
        writeText: async text => { copiedText = text; },
      },
    });
    copyBtn.onclick();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(copiedText, key);
    assert.equal(copyBtn.textContent, 'Copied');
    assert.equal(manualBox.hidden, true);
    assert.equal(closeBtn.disabled, false);
    closeBtn.onclick();
    await Promise.resolve();
    assert.equal(settled, false);
    assert.ok(errEl.textContent.includes('mismatch'));

    // Enter normalized lowercase + whitespace for both selected groups -> resolves & wipes DOM!
    inp0.value = ` ${groups[2].toLowerCase()} `;
    inp0.dispatchEvent({ type: 'input' });
    inp1.value = `${groups[6].slice(0, 4).toLowerCase()}-${groups[6].slice(4).toLowerCase()}`;
    inp1.dispatchEvent({ type: 'input' });
    assert.equal(errEl.textContent, '');
    closeBtn.onclick();
    const res = await modalPromise;
    assert.deepEqual(res, { verified: true, indices: [2, 6] });
    assert.equal(pre.textContent, '', 'secret DOM text must be wiped on close');
    assert.equal(inp0.value, '', 'spot-check input 0 must be wiped on close');
    assert.equal(inp1.value, '', 'spot-check input 1 must be wiped on close');
    assert.equal(body.children.length, 0);

    // Manual copy confirmation & successful Download also unlock Continue cleanly when clipboard is absent.
    setMockNavigator({});
    const manualPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Manual Copy Test',
      subtitle: 'Store offline',
      secretText: key,
      filename: 'rk-manual.txt',
      requireAck: true,
      requireSpotCheck: true,
      spotCheckIndices: [2, 6],
    });
    const mCopyBtn = [...created].reverse().find(e => e.dataset.pqcSecretCopy === '1');
    const mManualBox = [...created].reverse().find(e => e.dataset.pqcManualCopyBox === '1');
    const mManualConfirm = [...created].reverse().find(e => e.dataset.pqcManualCopyConfirm === '1');
    const mAck = [...created].reverse().find(e => e.dataset.pqcSecretAck === '1');
    const mInp0 = [...created].reverse().find(e => e.dataset.pqcSpotcheckInput === '0');
    const mInp1 = [...created].reverse().find(e => e.dataset.pqcSpotcheckInput === '1');
    const mClose = [...created].reverse().find(e => e.dataset.pqcSecretClose === '1');
    mAck.checked = true;
    mAck.dispatchEvent({ type: 'change' });
    mInp0.value = groups[2];
    mInp0.dispatchEvent({ type: 'input' });
    mInp1.value = groups[6];
    mInp1.dispatchEvent({ type: 'input' });
    mCopyBtn.onclick();
    assert.equal(mManualBox.hidden, false);
    assert.equal(mClose.disabled, true);
    mManualConfirm.onclick();
    assert.equal(mManualBox.hidden, true);
    assert.equal(mCopyBtn.textContent, 'Copied manually');
    assert.equal(mClose.disabled, false);
    mClose.onclick();
    const manualRes = await manualPromise;
    assert.deepEqual(manualRes, { verified: true, indices: [2, 6] });

    // Forced dismissal of a spot-check modal MUST reject with SECRET_ACK_ABORTED.
    const abortedPromise = showOneTimeSecretDialog({
      kind: 'recovery-key',
      title: 'Aborted',
      subtitle: 'Store offline',
      secretText: key,
      filename: 'rk.txt',
      requireSpotCheck: true,
    });
    dismissOneTimeSecretDialogs();
    await assert.rejects(() => abortedPromise, err => err?.code === 'SECRET_ACK_ABORTED');
  } finally {
    globalThis.document = origDocument;
    if (origNavigatorDesc) Object.defineProperty(globalThis, 'navigator', origNavigatorDesc);
    else delete globalThis.navigator;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
    globalThis.open = origOpen;
  }
});
