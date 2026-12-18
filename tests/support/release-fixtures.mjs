// Shared release, trust-rotation, OfflineInstaller, and PQC test fixtures.
// Not matched by `tests/*.test.mjs`.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  ALG_ML_DSA_87,
  ALG_SLH_DSA_SHA2_256S,
  CHUNK_SIZE_MIN,
  SIGNING_DOMAIN_IMAGE_V4,
  SIGNING_DOMAIN_KERNEL_V4,
  SIGNING_DOMAIN_RELEASE_V4,
  SIGNING_DOMAIN_TRUST_ROTATION_V3,
  encodeBase64Url,
  ensurePqcVerify,
} from '../../web/kernel/offline-installer.js';
import { REPO_ROOT, loadEsbuild as loadEsbuildFromRoot } from './browser-mocks.mjs';
import { defaultDistDir } from '../../scripts/paths.mjs';

export const ROOT = REPO_ROOT;
export const DIST_DIR = defaultDistDir();
export const PQC_JS_BYTES = await readFile(join(DIST_DIR, 'pqc-verify.js'));
export const PQC_WASM_BYTES = await readFile(join(DIST_DIR, 'pqc_verify_bg.wasm'));
export const pqc = await ensurePqcVerify();

export function loadEsbuild() {
  return loadEsbuildFromRoot(ROOT);
}

export const sha384 = bytes => createHash('sha384').update(bytes).digest('hex');

export function chunkDigests(bytes, chunkSize = 256 * 1024) {
  const out = [];
  for (let off = 0; off < bytes.length; off += chunkSize) {
    out.push(sha384(bytes.subarray(off, Math.min(bytes.length, off + chunkSize))));
  }
  return out;
}

export function genMlDsa87() {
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

export function genSlhDsa() {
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
export function signDetached(keyObj, domain, payloadBytes, version = 4) {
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

export function signDetachedV3(keyObj, domain, payloadBytes) {
  return signDetached(keyObj, domain, payloadBytes, 3);
}

export function signDetachedV4(keyObj, domain, payloadBytes) {
  return signDetached(keyObj, domain, payloadBytes, 4);
}

export function signDualV4(mlKey, slhKey, domain, payloadBytes) {
  return {
    version: 4,
    domain,
    mldsa: signDetachedV4(mlKey, domain, payloadBytes),
    slh: signDetachedV4(slhKey, domain, payloadBytes),
  };
}

// Lazily initialized reusable PQC keys so non-signing split suites pay zero SLH-DSA keygen cost.
let cachedKeys = null;
export function getReleaseTestKeys() {
  if (cachedKeys) return cachedKeys;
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
  cachedKeys = {
    ROOT_ML_1,
    ROOT_ML_2,
    ROOT_SLH_1,
    ROOT_SLH_2,
    REL_KEY_A,
    REL_KEY_B,
    REL_KEY_C,
    REL_KEY_REVOKED,
    REL_SLH_A,
    REL_SLH_B,
    REL_SLH_C,
    REL_SLH_REVOKED,
    ATTACKER_ML,
    ATTACKER_SLH,
    REL_SLH_FOR,
    slhFor,
  };
  return cachedKeys;
}

export function makeTrustV3({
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
  const effSlh = releaseSlhKeys ?? (
    releaseKeys.length > 0
      ? [...new Set(releaseKeys.map(k => getReleaseTestKeys().REL_SLH_FOR.get(k)).filter(Boolean))]
      : []
  );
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

export function makeDualSignedRotation({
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

let sequence = 0;
export function nextReleaseTestSeq() {
  return sequence++;
}

export async function releaseJsFixture(change = () => {}) {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A, slhFor } = getReleaseTestKeys();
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
  const module = await import(`../../web/release.js?test=${nextReleaseTestSeq()}`);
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

export function createMockWebLocks() {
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

export function buildMemoryStores() {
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

export function makeSignedReleaseV3Bundle(name, {
  releaseKey = getReleaseTestKeys().REL_KEY_A,
  trustPack = null,
  releaseSeq = undefined,
  extraConfext = null,
  trustRotations = undefined,
  mutate = () => {},
} = {}) {
  const { ROOT_ML_1, ROOT_SLH_1, slhFor } = getReleaseTestKeys();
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

export function makeMemoryCachesApi(cacheStore) {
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
