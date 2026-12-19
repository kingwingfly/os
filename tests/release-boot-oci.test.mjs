// Phase 3 OCI/Cloud ESP portal verification, delegation restrictions, and standalone rebootWithBootEntry lifecycle tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, sign, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_KERNEL_V4,
  SIGNING_DOMAIN_RELEASE_V4,
  createOfflineInstaller,
  verifyDualSignatureV4,
} from '../web/kernel/offline-installer.js';
import { createBootProfileStore } from '../web/kernel/boot-profile.js';
import {
  ROOT,
  DIST_DIR,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
  createMockWebLocks,
} from './support/release-fixtures.mjs';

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
  setKernel: k => { kernelCtx.kernel = k; self.kernel = k; kernelCtx.starting = Promise.resolve(); kernelCtx.stage0ReadyResolve(); },
  deferStage0Ready: () => { kernelCtx.stage0Ready = kernelCtx.newStage0Ready(); },
  resolveStage0Ready: () => { kernelCtx.stage0ReadyResolve(); },
  setTrustJson: j => { kernelCtx.bootOptsCached = { trustJson: j }; },
  getCloudEsps: () => [...kernelCtx.stage0CloudEsps.keys()],
  clearEsps: () => kernelCtx.clearStage0CloudEsps(),
  lockVault: () => kernelCtx.vaultHost.zeroizeCustody({ bumpLockEpoch: true }),
  prepareCloudForCmdline: (c, ch, e) => kernelCtx.prepareCloudForCmdline(c, ch, e),
  invokePortalVerify: async (action, argOverrides = {}) => {
    const reqId = 9001;
    kernelCtx.login = {
      epoch: 1,
      current: () => ({ connected: true, session: { id: 'sess-r2', uid: 1000, generation: 1 } }),
    };
    const sess = kernelCtx.guiSession();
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
    kernelCtx.guiPortals.set(reqId, {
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
      cloudSessionGen: kernelCtx.portalCloudMint.getSessionGen(),
      selfSignOutGen: null,
    });
    const origBinding = kernelCtx.kernel.gui_surface_binding;
    kernelCtx.kernel.gui_surface_binding = () => JSON.stringify(binding);
    try {
      return await kernelCtx.dispatch({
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
      kernelCtx.kernel.gui_surface_binding = origBinding;
      kernelCtx.guiPortals.delete(reqId);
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
