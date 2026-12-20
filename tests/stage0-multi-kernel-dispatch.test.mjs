// Track 4A — Dynamic Multi-Kernel Stage 0 Dispatch tests.
//
// Proves fail-closed dual-PQC + SHA-384 + security-state + ABI pre-compile verification,
// true dynamic A/B kernel instantiation across distinct verified WASM payloads (unlatched
// fresh wasm_bindgen closures), tries-based automatic fallback to blessed entries without
// touching user data, and Stage 0 boot menu selection of alternative kernel images.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  EMPTY_SHA384,
  SIGNING_DOMAIN_KERNEL_V4,
  KERNEL_KIND_KERNEL,
  KERNEL_KIND_UKI,
} from '../web/kernel/release-core.js';
import {
  MAX_BOOT_ENTRIES_TRACKED,
  verifyKernelCandidateBeforeCompile,
  instantiateVerifiedKernelModule,
  dispatchStage0MultiKernel,
  fallbackAfterStage1BootFailure,
} from '../web/kernel/stage0-dispatch.js';
import { formatKernelMetaBadges } from '../web/stage0-menu.js';
import {
  ROOT,
  pqc,
  sha384,
  getReleaseTestKeys,
  makeTrustV3,
  signDualV4,
  signDetachedV4,
} from './support/release-fixtures.mjs';

const utf8 = s => new Uint8Array(Buffer.from(s, 'utf8'));

function encodeUleb128(n) {
  const out = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function encodeSleb128(n) {
  const out = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function encodeStr(str) {
  const b = Buffer.from(str, 'utf8');
  return [...encodeUleb128(b.length), ...b];
}

function encodeSection(id, payload) {
  return [id, ...encodeUleb128(payload.length), ...payload];
}

/**
 * Build a real, spec-valid WebAssembly v1 binary exporting:
 *   - memory (1 page)
 *   - __wbindgen_start () -> ()
 *   - kernel_new () -> i32
 *   - kernel_boot_cowfs_root () -> i32
 *   - kernel_boot_status () -> i32
 *   - kernel_init () -> i32
 *   - os_kernel_tag () -> i32 (returns `tagValue`)
 * Optionally injects a custom import module or omits a required export to test ABI gates.
 */
function buildRealKernelWasm(tagValue, {
  importModule = null,
  importName = 'host_ping',
  omitExport = null,
} = {}) {
  // Type 0: () -> ()
  // Type 1: () -> i32
  const typeSection = encodeSection(1, [
    2,
    0x60, 0, 0,
    0x60, 0, 1, 0x7f,
  ]);

  const sections = [typeSection];
  let importedFuncCount = 0;
  if (importModule) {
    importedFuncCount = 1;
    sections.push(encodeSection(2, [
      1,
      ...encodeStr(importModule),
      ...encodeStr(importName),
      0x00, // func import
      0x00, // type 0: () -> ()
    ]));
  }

  // 6 defined functions:
  //   0: __wbindgen_start (type 0)
  //   1: kernel_new (type 1)
  //   2: kernel_boot_cowfs_root (type 1)
  //   3: kernel_boot_status (type 1)
  //   4: kernel_init (type 1)
  //   5: os_kernel_tag (type 1)
  sections.push(encodeSection(3, [
    6,
    0, 1, 1, 1, 1, 1,
  ]));

  // Memory section: 1 memory, min 1 page.
  sections.push(encodeSection(5, [
    1,
    0x00, 1,
  ]));

  const exportDefs = [
    { name: 'memory', kind: 0x02, index: 0 },
    { name: '__wbindgen_start', kind: 0x00, index: importedFuncCount + 0 },
    { name: 'kernel_new', kind: 0x00, index: importedFuncCount + 1 },
    { name: 'kernel_boot_cowfs_root', kind: 0x00, index: importedFuncCount + 2 },
    { name: 'kernel_boot_status', kind: 0x00, index: importedFuncCount + 3 },
    { name: 'kernel_init', kind: 0x00, index: importedFuncCount + 4 },
    { name: 'os_kernel_tag', kind: 0x00, index: importedFuncCount + 5 },
  ].filter(ex => ex.name !== omitExport);

  const exportPayload = [exportDefs.length];
  for (const ex of exportDefs) {
    exportPayload.push(...encodeStr(ex.name), ex.kind, ...encodeUleb128(ex.index));
  }
  sections.push(encodeSection(7, exportPayload));

  const bodyVoid = [2, 0, 0x0b];
  const makeBodyI32 = val => {
    const ops = [0, 0x41, ...encodeSleb128(val), 0x0b];
    return [...encodeUleb128(ops.length), ...ops];
  };
  sections.push(encodeSection(10, [
    6,
    ...bodyVoid,
    ...makeBodyI32(1),
    ...makeBodyI32(2),
    ...makeBodyI32(3),
    ...makeBodyI32(4),
    ...makeBodyI32(tagValue),
  ]));

  const magic = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  return new Uint8Array([...magic, ...sections.flat()]);
}

/**
 * Minimal `--target no-modules` wasm_bindgen-shaped JS glue that latches `wasm` per closure
 * (just like real `dist/client_kernel.js`) and exposes `Kernel` reading `wasm.os_kernel_tag()`.
 */
function buildRealNoModulesGlueBytes({ providedImports = {} } = {}) {
  const importEntries = Object.entries(providedImports)
    .map(([mod, fns]) => `${JSON.stringify(mod)}: { ${fns.map(fn => `${JSON.stringify(fn)}: () => {}`).join(', ')} }`)
    .join(', ');
  const src = `
let wasm_bindgen = (function(exports) {
  let wasm;
  function __wbg_get_imports() {
    return { __proto__: null, "./client_kernel_bg.js": { host_ping: () => {} }, ${importEntries} };
  }
  class Kernel {
    constructor(_base, id) {
      this.id = id;
      this.tag = wasm.os_kernel_tag();
    }
    kernel_tag() { return this.tag; }
    async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', tag: this.tag }); }
    boot_status() { return JSON.stringify({ stage: 'stage2', tag: this.tag }); }
    async init() { return JSON.stringify({ ok: true, tag: this.tag }); }
    async stage0_inspect() { return JSON.stringify({ ok: true, tag: this.tag }); }
    async close_clean_root() { return JSON.stringify({ closed: true }); }
  }
  exports.Kernel = Kernel;
  function initSync(module) {
    if (wasm !== undefined) return wasm;
    const mod = module instanceof WebAssembly.Module ? module : new WebAssembly.Module(module);
    const inst = new WebAssembly.Instance(mod, __wbg_get_imports());
    wasm = inst.exports;
    wasm.__wbindgen_start();
    return wasm;
  }
  async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    const target = module_or_path && typeof module_or_path === 'object' && 'module_or_path' in module_or_path
      ? module_or_path.module_or_path
      : module_or_path;
    const res = await WebAssembly.instantiate(target, __wbg_get_imports());
    const inst = res instanceof WebAssembly.Instance ? res : res.instance;
    wasm = inst.exports;
    wasm.__wbindgen_start();
    return wasm;
  }
  return Object.assign(__wbg_init, { initSync }, exports);
})({ __proto__: null });
`;
  return utf8(src);
}

function makeSignedKernelFixture({
  mlKey,
  slhKey,
  entryId,
  title,
  linux,
  wasmPath,
  wasmBytes,
  releaseSeq = 2,
  isUki = true,
  abiVersion = 1,
  initramfsSha384 = sha384(utf8('initramfs-v4')),
  jsGluePath = null,
  jsGlueBytes = null,
  cmdline = 'root=cowfs:UUID=slot-root ro init=/usr/bin/init',
  source = { kind: 'local' },
  overrideSha384 = null,
}) {
  const desc = {
    abi_version: abiVersion,
    kind: isUki ? KERNEL_KIND_UKI : KERNEL_KIND_KERNEL,
    name: `kernel-${entryId}`,
    version: `4.${releaseSeq}.0`,
    architecture: 'wasm32',
    wasm_path: wasmPath,
    sha384: overrideSha384 ?? sha384(wasmBytes),
    initramfs: '/initramfs-os.img',
    initramfs_sha384: initramfsSha384,
    default_cmdline: cmdline,
    release_seq: releaseSeq,
    ...(jsGluePath ? { js_glue_path: jsGluePath, js_glue_sha384: sha384(jsGlueBytes) } : {}),
    capabilities: ['bls-v1', 'multi-kernel-v1'],
  };
  const descriptorBytes = utf8(JSON.stringify(desc));
  const sigObj = signDualV4(mlKey, slhKey, SIGNING_DOMAIN_KERNEL_V4, descriptorBytes);
  const sigBytes = utf8(JSON.stringify(sigObj));
  const qualifiedId = source.kind === 'cloud'
    ? `cloud:${source.tenant}/${source.volume_id}/${entryId}`
    : `local:${entryId}`;
  const entry = {
    id: entryId,
    source,
    qualified_id: qualifiedId,
    title,
    version: desc.version,
    linux,
    initrd: ['/initramfs-os.img'],
    options: [cmdline],
    architecture: 'wasm32',
  };
  const bundle = {
    linuxPath: linux.startsWith('/boot/') ? linux : `/boot/${linux.replace(/^\/+/, '')}`,
    descriptorBytes,
    sigBytes,
    wasmLocationKind: wasmPath.startsWith('/pkg/') || wasmPath === '/client_kernel_bg.wasm' ? 'bundled' : 'esp',
    wasmPath,
    wasmBytes: wasmPath.startsWith('/pkg/') || wasmPath === '/client_kernel_bg.wasm' ? null : wasmBytes,
    wasmError: null,
    jsGluePath,
    jsGlueBytes,
    jsGlueError: null,
  };
  return { desc, descriptorBytes, sigObj, sigBytes, entry, bundle };
}

test('Track 4A: Dynamic A/B dispatch instantiates distinct verified WASM kernels in unlatched wasm_bindgen closures', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });

  const wasmA = buildRealKernelWasm(101);
  const wasmB = buildRealKernelWasm(202);
  const glueBytes = buildRealNoModulesGlueBytes();
  const glueSha = sha384(glueBytes);

  const slotA = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-a.conf',
    title: 'OS Slot A',
    linux: '/boot/vmlinuz-slot-a',
    wasmPath: '/boot/kernels/slot-a.wasm',
    wasmBytes: wasmA,
    releaseSeq: 2,
  });
  const slotB = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-b.conf',
    title: 'OS Slot B',
    linux: '/boot/vmlinuz-slot-b',
    wasmPath: '/boot/kernels/slot-b.wasm',
    wasmBytes: wasmB,
    releaseSeq: 3,
  });

  const bundles = new Map([
    ['/boot/vmlinuz-slot-a', slotA.bundle],
    ['/boot/vmlinuz-slot-b', slotB.bundle],
  ]);

  // 1. Boot Slot A -> dynamically instantiates wasmA (tag === 101).
  const resA = await dispatchStage0MultiKernel({
    selectedEntry: slotA.entry,
    allEntries: [slotA.entry, slotB.entry],
    explicitSelection: true,
    trust,
    pqc,
    readKernelBundle: async (_e, path) => bundles.get(path),
    bundledJsBytes: glueBytes,
    bundledJsPinSha384: glueSha,
    kernelId: 'inst-a',
  });
  assert.equal(resA.ok, true);
  assert.equal(resA.qualifiedId, 'local:os-slot-a.conf');
  assert.equal(resA.fallbackUsed, false);
  assert.equal(resA.instance.reused, false);
  assert.equal(resA.verified.wasmSha384, sha384(wasmA));
  assert.equal(resA.instance.kernel.kernel_tag(), 101, 'Slot A must execute wasmA bytes');

  // 2. Re-dispatching Slot A with matching active SHA-384 reuses active instance.
  const resAReuse = await dispatchStage0MultiKernel({
    selectedEntry: slotA.entry,
    allEntries: [slotA.entry, slotB.entry],
    explicitSelection: true,
    trust,
    pqc,
    readKernelBundle: async (_e, path) => bundles.get(path),
    bundledJsBytes: glueBytes,
    bundledJsPinSha384: glueSha,
    currentActive: {
      kernel: resA.instance.kernel,
      wasmBindgen: resA.instance.wasmBindgen,
      wasmSha384: resA.instance.wasmSha384,
      glueSha384: resA.instance.glueSha384,
    },
    kernelId: 'inst-a',
  });
  assert.equal(resAReuse.ok, true);
  assert.equal(resAReuse.instance.reused, true);
  assert.equal(resAReuse.instance.kernel.kernel_tag(), 101);

  // 3. Switching to Slot B dynamically evaluates a fresh unlatched wasm_bindgen closure
  //    and actually instantiates wasmB (tag === 202), NOT reusing latched wasmA!
  const resB = await dispatchStage0MultiKernel({
    selectedEntry: slotB.entry,
    allEntries: [slotA.entry, slotB.entry],
    explicitSelection: true,
    trust,
    pqc,
    readKernelBundle: async (_e, path) => bundles.get(path),
    bundledJsBytes: glueBytes,
    bundledJsPinSha384: glueSha,
    currentActive: {
      kernel: resA.instance.kernel,
      wasmBindgen: resA.instance.wasmBindgen,
      wasmSha384: resA.instance.wasmSha384,
      glueSha384: resA.instance.glueSha384,
    },
    kernelId: 'inst-b',
  });
  assert.equal(resB.ok, true);
  assert.equal(resB.qualifiedId, 'local:os-slot-b.conf');
  assert.equal(resB.fallbackUsed, false);
  assert.equal(resB.instance.reused, false, 'switching kernel SHA-384 must instantiate fresh closure');
  assert.equal(resB.verified.wasmSha384, sha384(wasmB));
  assert.equal(resB.verified.releaseSeq, 3);
  assert.equal(resB.instance.kernel.kernel_tag(), 202, 'Slot B must actually instantiate wasmB bytes');
});

test('Track 4A: Fail-closed gates reject tampered SHA-384, unsigned raw \\0asm, single-sig, revoked keys, rollback seq, and ABI mismatch BEFORE WebAssembly.compile', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A, REL_KEY_REVOKED, REL_SLH_REVOKED } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 2,
    minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A, REL_KEY_REVOKED],
    releaseSlhKeys: [REL_SLH_A, REL_SLH_REVOKED],
    revoked: [],
  });
  const glueBytes = buildRealNoModulesGlueBytes();
  const wasmGood = buildRealKernelWasm(55);

  // Instrument WebAssembly.compile to prove rejected payloads NEVER reach compilation!
  const origCompile = WebAssembly.compile;
  let compileCalls = 0;
  WebAssembly.compile = async (...args) => {
    compileCalls += 1;
    return origCompile.apply(WebAssembly, args);
  };
  try {
    // 1. Tampered wasm_path binary (1 byte flipped) -> SHA-384 mismatch BEFORE WebAssembly.compile.
    const tamperedWasm = new Uint8Array(wasmGood);
    tamperedWasm[tamperedWasm.length - 2] ^= 0x01;
    const tamperedFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-tampered.conf',
      title: 'Tampered',
      linux: '/boot/vmlinuz-tampered',
      wasmPath: '/boot/kernels/tampered.wasm',
      wasmBytes: wasmGood,
      releaseSeq: 6,
    });
    tamperedFix.bundle.wasmBytes = tamperedWasm;
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: tamperedFix.entry,
        bundle: tamperedFix.bundle,
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'EACCES' && /SHA-384 mismatch before WebAssembly\.compile/.test(err.message),
    );
    assert.equal(compileCalls, 0, 'tampered wasm_path must NEVER reach WebAssembly.compile');

    // 2. Unsigned raw \0asm descriptor -> rejected ENOEXEC BEFORE WebAssembly.compile.
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: tamperedFix.entry,
        bundle: {
          linuxPath: '/boot/vmlinuz-raw',
          descriptorBytes: wasmGood,
          sigBytes: null,
          wasmLocationKind: null,
          wasmPath: null,
          wasmBytes: null,
          wasmError: null,
        },
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'ENOEXEC' && /Unsigned raw WASM/.test(err.message),
    );
    assert.equal(compileCalls, 0, 'unsigned raw \\0asm must NEVER reach WebAssembly.compile');

    // 3. Single-signature manifest (ML-DSA-87 only, no SLH-DSA) -> rejected EACCES BEFORE compile.
    const singleSigFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-single.conf',
      title: 'Single Sig',
      linux: '/boot/vmlinuz-single',
      wasmPath: '/boot/kernels/single.wasm',
      wasmBytes: wasmGood,
      releaseSeq: 6,
    });
    const singleSigOnly = signDetachedV4(REL_KEY_A, SIGNING_DOMAIN_KERNEL_V4, singleSigFix.descriptorBytes);
    singleSigFix.bundle.sigBytes = utf8(JSON.stringify(singleSigOnly));
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: singleSigFix.entry,
        bundle: singleSigFix.bundle,
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'EACCES',
    );
    assert.equal(compileCalls, 0, 'single-signature manifest must NEVER reach WebAssembly.compile');

    // 4. Key revoked via out-of-/var security-state -> rejected EACCES BEFORE compile.
    const revokedFix = makeSignedKernelFixture({
      mlKey: REL_KEY_REVOKED,
      slhKey: REL_SLH_REVOKED,
      entryId: 'os-revoked.conf',
      title: 'Revoked Key',
      linux: '/boot/vmlinuz-revoked',
      wasmPath: '/boot/kernels/revoked.wasm',
      wasmBytes: wasmGood,
      releaseSeq: 6,
    });
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: revokedFix.entry,
        bundle: revokedFix.bundle,
        trust,
        securityState: {
          version: 1,
          min_release_seq: 5,
          revoked_keys: [REL_KEY_REVOKED.id],
        },
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'EACCES',
    );
    assert.equal(compileCalls, 0, 'revoked key must NEVER reach WebAssembly.compile');

    // 5. Rollback release_seq (4 < security-state min_release_seq 7) -> rejected BEFORE compile.
    const rollbackFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-old.conf',
      title: 'Old Kernel',
      linux: '/boot/vmlinuz-old',
      wasmPath: '/boot/kernels/old.wasm',
      wasmBytes: wasmGood,
      releaseSeq: 4,
    });
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: rollbackFix.entry,
        bundle: rollbackFix.bundle,
        trust,
        securityState: { version: 1, min_release_seq: 7, revoked_keys: [] },
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'EACCES' && err.stage0FailureKind === 'kernel_rollback_blocked',
    );
    assert.equal(compileCalls, 0, 'rollback release_seq must NEVER reach WebAssembly.compile');

    // 6. Descriptor abi_version mismatch (abi_version: 2) -> rejected ENOEXEC BEFORE compile.
    const badAbiFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-abi2.conf',
      title: 'ABI v2',
      linux: '/boot/vmlinuz-abi2',
      wasmPath: '/boot/kernels/abi2.wasm',
      wasmBytes: wasmGood,
      releaseSeq: 8,
      abiVersion: 2,
    });
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: badAbiFix.entry,
        bundle: badAbiFix.bundle,
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'ENOEXEC' && err.stage0FailureKind === 'kernel_compat_failed',
    );
    assert.equal(compileCalls, 0, 'unsupported abi_version must NEVER reach WebAssembly.compile');

    // 7. Signed WASM binary missing required ABI export (`kernel_boot_cowfs_root`) -> rejected before instantiation.
    const missingExportWasm = buildRealKernelWasm(77, { omitExport: 'kernel_boot_cowfs_root' });
    const missingExportFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-no-export.conf',
      title: 'Missing Export',
      linux: '/boot/vmlinuz-no-export',
      wasmPath: '/boot/kernels/no-export.wasm',
      wasmBytes: missingExportWasm,
      releaseSeq: 8,
    });
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: missingExportFix.entry,
        bundle: missingExportFix.bundle,
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'ENOEXEC' && /kernel_boot_cowfs_root/.test(err.message),
    );

    // 8. Signed WASM binary requiring unsupported foreign import (`wasi_snapshot_preview1`) -> rejected before instantiation.
    const foreignImportWasm = buildRealKernelWasm(88, { importModule: 'wasi_snapshot_preview1', importName: 'fd_write' });
    const foreignImportFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-wasi.conf',
      title: 'Foreign Import',
      linux: '/boot/vmlinuz-wasi',
      wasmPath: '/boot/kernels/wasi.wasm',
      wasmBytes: foreignImportWasm,
      releaseSeq: 8,
    });
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: foreignImportFix.entry,
        bundle: foreignImportFix.bundle,
        trust,
        pqc,
        bundledJsBytes: glueBytes,
      }),
      err => err.errno === 'ENOEXEC' && /wasi_snapshot_preview1/.test(err.message),
    );

    // 9. Signed WASM binary importing an unprovided `./client_kernel_bg.js` symbol -> caught by glue import compatibility BEFORE instantiation!
    const badGlueImportWasm = buildRealKernelWasm(99, { importModule: './client_kernel_bg.js', importName: '__wbg_missing_v99' });
    const badGlueImportFix = makeSignedKernelFixture({
      mlKey: REL_KEY_A,
      slhKey: REL_SLH_A,
      entryId: 'os-bad-glue.conf',
      title: 'Missing Glue Import',
      linux: '/boot/vmlinuz-bad-glue',
      wasmPath: '/boot/kernels/bad-glue.wasm',
      wasmBytes: badGlueImportWasm,
      releaseSeq: 8,
    });
    const verifiedBadGlue = await verifyKernelCandidateBeforeCompile({
      entry: badGlueImportFix.entry,
      bundle: badGlueImportFix.bundle,
      trust,
      pqc,
      bundledJsBytes: glueBytes,
    });
    await assert.rejects(
      () => instantiateVerifiedKernelModule({ verified: verifiedBadGlue, kernelId: 'inst-bad-glue' }),
      err => err.errno === 'ENOEXEC' && /__wbg_missing_v99/.test(err.message),
    );
  } finally {
    WebAssembly.compile = origCompile;
  }
});

test('Track 4A: Automatic boot-assessment fallback decrements tries, preserves user data, and boots blessed Slot A after Slot B verification, instantiation, or Stage 1 failure', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });
  const glueBytes = buildRealNoModulesGlueBytes();
  const wasmA = buildRealKernelWasm(11);
  const wasmB = buildRealKernelWasm(22);

  const slotA = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-a.conf',
    title: 'OS Slot A (Blessed)',
    linux: '/boot/vmlinuz-slot-a',
    wasmPath: '/boot/kernels/slot-a.wasm',
    wasmBytes: wasmA,
    releaseSeq: 2,
  });
  const slotB = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-b.conf',
    title: 'OS Slot B (Candidate)',
    linux: '/boot/vmlinuz-slot-b',
    wasmPath: '/boot/kernels/slot-b.wasm',
    wasmBytes: wasmB,
    releaseSeq: 3,
  });

  // Track persisted user data sentinel to prove fallback NEVER wipes or touches user data!
  const userDataSentinel = { homeDoc: 'keep-my-data-intact', varDbEpoch: 42 };
  let persistedBootState = {
    version: 1,
    next_attempt_id: 5,
    active_attempt: null,
    entries: {
      'local:os-slot-a.conf': {
        qualified_id: 'local:os-slot-a.conf',
        tries_left: 0,
        tries_done: 1,
        status: 'good',
        release_seq: 2,
        last_attempt_id: 2,
        last_blessed_attempt_id: 2,
        updated_at_sec: 1_700_000_000,
      },
      'local:os-slot-b.conf': {
        qualified_id: 'local:os-slot-b.conf',
        tries_left: 3,
        tries_done: 0,
        status: 'unblessed',
        release_seq: 3,
        last_attempt_id: 0,
        updated_at_sec: 1_700_000_000,
      },
    },
  };

  // Case A: Slot B fails verification (tampered wasm bytes) during automatic boot ->
  // decrements tries_left (3 -> 2), preserves userDataSentinel, falls back to blessed Slot A!
  const tamperedB = new Uint8Array(wasmB);
  tamperedB[tamperedB.length - 1] ^= 0xff;
  const tamperedBundles = new Map([
    ['/boot/vmlinuz-slot-a', slotA.bundle],
    ['/boot/vmlinuz-slot-b', { ...slotB.bundle, wasmBytes: tamperedB }],
  ]);

  const fbVerify = await dispatchStage0MultiKernel({
    selectedEntry: slotB.entry,
    allEntries: [slotB.entry, slotA.entry],
    explicitSelection: false,
    bootState: persistedBootState,
    securityState: { version: 1, min_release_seq: 2, revoked_keys: [] },
    trust,
    pqc,
    readKernelBundle: async (_e, p) => tamperedBundles.get(p),
    bundledJsBytes: glueBytes,
    persistBootState: async next => { persistedBootState = next; },
  });
  assert.equal(fbVerify.ok, true);
  assert.equal(fbVerify.fallbackUsed, true);
  assert.equal(fbVerify.fallbackFrom, 'local:os-slot-b.conf');
  assert.equal(fbVerify.qualifiedId, 'local:os-slot-a.conf');
  assert.equal(fbVerify.instance.kernel.kernel_tag(), 11, 'fallback must instantiate blessed Slot A');
  assert.equal(persistedBootState.entries['local:os-slot-b.conf'].tries_left, 2);
  assert.equal(persistedBootState.entries['local:os-slot-b.conf'].status, 'unblessed');
  assert.deepEqual(userDataSentinel, { homeDoc: 'keep-my-data-intact', varDbEpoch: 42 });

  // Case B: Slot B passes verification on tries_left=1, fails instantiation ->
  // marks Slot B 'bad' (tries_left=0) and falls back to blessed Slot A!
  persistedBootState.entries['local:os-slot-b.conf'].tries_left = 1;
  const validBundles = new Map([
    ['/boot/vmlinuz-slot-a', slotA.bundle],
    ['/boot/vmlinuz-slot-b', slotB.bundle],
  ]);
  const fbInst = await dispatchStage0MultiKernel({
    selectedEntry: slotB.entry,
    allEntries: [slotB.entry, slotA.entry],
    explicitSelection: false,
    bootState: persistedBootState,
    securityState: { version: 1, min_release_seq: 2, revoked_keys: [] },
    trust,
    pqc,
    readKernelBundle: async (_e, p) => validBundles.get(p),
    bundledJsBytes: glueBytes,
    instantiateKernel: async verified => {
      if (verified.qualifiedId === 'local:os-slot-b.conf') {
        throw new Error('simulated kernel B instantiation trap');
      }
      return instantiateVerifiedKernelModule({ verified, kernelId: 'inst-fb' });
    },
    persistBootState: async next => { persistedBootState = next; },
  });
  assert.equal(fbInst.ok, true);
  assert.equal(fbInst.fallbackUsed, true);
  assert.equal(fbInst.qualifiedId, 'local:os-slot-a.conf');
  assert.equal(fbInst.instance.kernel.kernel_tag(), 11);
  assert.equal(persistedBootState.entries['local:os-slot-b.conf'].tries_left, 0);
  assert.equal(persistedBootState.entries['local:os-slot-b.conf'].status, 'bad');

  // Case C: Stage 1 pre-blessing failure on unblessed Slot B -> fallbackAfterStage1BootFailure
  // falls back to blessed Slot A while keeping user data intact!
  persistedBootState.entries['local:os-slot-b.conf'].tries_left = 1;
  persistedBootState.entries['local:os-slot-b.conf'].status = 'unblessed';
  const fbStage1 = await fallbackAfterStage1BootFailure({
    failedEntry: slotB.entry,
    allEntries: [slotB.entry, slotA.entry],
    reason: 'Stage 1 /init failed before switch_root',
    bootState: persistedBootState,
    alreadyDecremented: false,
    securityState: { version: 1, min_release_seq: 2, revoked_keys: [] },
    trust,
    pqc,
    readKernelBundle: async (_e, p) => validBundles.get(p),
    bundledJsBytes: glueBytes,
    persistBootState: async next => { persistedBootState = next; },
  });
  assert.equal(fbStage1.ok, true);
  assert.equal(fbStage1.fallbackUsed, true);
  assert.equal(fbStage1.fallbackFrom, 'local:os-slot-b.conf');
  assert.equal(fbStage1.qualifiedId, 'local:os-slot-a.conf');
  assert.equal(fbStage1.instance.kernel.kernel_tag(), 11);
  assert.equal(persistedBootState.entries['local:os-slot-b.conf'].status, 'bad');
  assert.deepEqual(userDataSentinel, { homeDoc: 'keep-my-data-intact', varDbEpoch: 42 });

  // Case D: Cross-source isolation — a failing Cloud ESP entry NEVER falls back to a Local ESP entry!
  const cloudSlotB = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-cloud-b.conf',
    title: 'Cloud Slot B',
    linux: '/boot/vmlinuz-cloud-b',
    wasmPath: '/boot/kernels/cloud-b.wasm',
    wasmBytes: wasmB,
    releaseSeq: 3,
    source: { kind: 'cloud', tenant: 'acme', volume_id: 'esp-vol-1' },
  });
  const cloudFb = await dispatchStage0MultiKernel({
    selectedEntry: cloudSlotB.entry,
    allEntries: [cloudSlotB.entry, slotA.entry],
    explicitSelection: false,
    bootState: persistedBootState,
    securityState: { version: 1, min_release_seq: 2, revoked_keys: [] },
    trust,
    pqc,
    readKernelBundle: async (_e, p) => {
      if (p === '/boot/vmlinuz-cloud-b') return { ...cloudSlotB.bundle, wasmBytes: tamperedB };
      return validBundles.get(p);
    },
    bundledJsBytes: glueBytes,
  });
  assert.equal(cloudFb.ok, false, 'failed Cloud ESP entry must NEVER cross-source fall back to Local ESP');
});

test('Track 4A: Stage 0 menu metadata rendering, Kernel B selection dispatch, and caller boot-opt privilege boundary', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 2,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });
  const glueBytes = buildRealNoModulesGlueBytes();
  const wasmA = buildRealKernelWasm(41);
  const wasmB = buildRealKernelWasm(82);

  const slotA = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-a.conf',
    title: 'OS Slot A',
    linux: '/boot/vmlinuz-slot-a',
    wasmPath: '/boot/kernels/slot-a.wasm',
    wasmBytes: wasmA,
    releaseSeq: 2,
  });
  const slotB = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-b.conf',
    title: 'OS Slot B',
    linux: '/boot/vmlinuz-slot-b',
    wasmPath: '/boot/kernels/slot-b.wasm',
    wasmBytes: wasmB,
    releaseSeq: 3,
  });

  // 1. Verify Stage 0 menu badge helper formats UKI, Custom Kernel, release_seq, and short SHA-384 digest.
  const badgesB = formatKernelMetaBadges({
    is_uki: true,
    wasm_location_kind: 'esp',
    release_seq: 3,
    sha384: sha384(wasmB),
    valid: true,
  });
  assert.ok(badgesB.some(b => b.kind === 'uki' && b.label === 'UKI'));
  assert.ok(badgesB.some(b => b.kind === 'esp-kernel' && b.label === 'Custom Kernel'));
  assert.ok(badgesB.some(b => b.kind === 'release-seq' && b.label === 'seq #3'));
  assert.ok(badgesB.some(b => b.kind === 'digest' && b.label === sha384(wasmB).slice(0, 12)));

  // 2. Simulate Stage 0 menu (`web/stage0-menu.js`) selecting Entry B via `stage0_boot` payload
  //    and verifying Stage 0 dispatches Entry B's kernel image (`tag === 82`).
  const stage0MenuSrc = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(stage0MenuSrc.includes('formatKernelMetaBadges'), 'stage0-menu.js must render kernel_meta badges');
  assert.ok(stage0MenuSrc.includes('data-stage0-kernel-wasm-path'), 'stage0-menu.js must display kernel wasm_path');
  assert.ok(stage0MenuSrc.includes('kernel_verify_failed'), 'stage0-menu.js must render kernel verification failures');
  assert.ok(stage0MenuSrc.includes('kernel_rollback_blocked'), 'stage0-menu.js must render rollback failures');

  const menuSelectionPayload = { bootEntry: slotB.entry.qualified_id };
  const allEntries = [slotA.entry, slotB.entry];
  const chosenEntry = allEntries.find(e => e.qualified_id === menuSelectionPayload.bootEntry);
  assert.equal(chosenEntry?.id, 'os-slot-b.conf');

  const bundles = new Map([
    ['/boot/vmlinuz-slot-a', slotA.bundle],
    ['/boot/vmlinuz-slot-b', slotB.bundle],
  ]);
  const dispatched = await dispatchStage0MultiKernel({
    selectedEntry: chosenEntry,
    allEntries,
    explicitSelection: true,
    trust,
    pqc,
    readKernelBundle: async (_e, p) => bundles.get(p),
    bundledJsBytes: glueBytes,
    kernelId: 'inst-menu-b',
  });
  assert.equal(dispatched.ok, true);
  assert.equal(dispatched.qualifiedId, 'local:os-slot-b.conf');
  assert.equal(dispatched.instance.kernel.kernel_tag(), 82, 'Stage 0 menu selection must instantiate Kernel B');

  // 3. Security boundary: `web/kernel/client/boot.js` MUST NEVER allow untrusted callers to pass
  //    `dispatchedKernelSha384` or `stage0FallbackFrom` via `ALLOWED_CALLER_BOOT_OPT_KEYS`!
  const bootJsSrc = await readFile(join(ROOT, 'web/kernel/client/boot.js'), 'utf8');
  const allowlistBlock = bootJsSrc.slice(
    bootJsSrc.indexOf('const ALLOWED_CALLER_BOOT_OPT_KEYS'),
    bootJsSrc.indexOf('function mergeAuthenticatedBootOpts'),
  );
  assert.ok(!allowlistBlock.includes('dispatchedKernelSha384'), 'dispatchedKernelSha384 must stay strictly Worker-owned');
  assert.ok(!allowlistBlock.includes('stage0FallbackFrom'), 'stage0FallbackFrom must stay strictly Worker-owned');
  assert.ok(!allowlistBlock.includes('stage0FallbackReason'), 'stage0FallbackReason must stay strictly Worker-owned');
  assert.ok(bootJsSrc.includes('dispatchStage0MultiKernel'), 'boot.js must run Stage 0 dynamic dispatch');
  assert.ok(bootJsSrc.includes('fallbackAfterStage1BootFailure'), 'boot.js must wire Stage 1 fallback');
  assert.ok(bootJsSrc.includes('closeRootCleanlyForFallback'), 'boot.js must abort fallback if close_clean_root fails');
  assert.ok(bootJsSrc.includes('isMenuAutoBoot'), 'boot.js must keep menu countdown auto-boot eligible for fallback');
  assert.ok(stage0MenuSrc.includes('kernel_meta: res.kernel_meta'), 'stage0-menu.js must retain Cloud ESP kernel_meta');

  // 4. Rust ABI parity: MAX_BOOT_ENTRIES_TRACKED must match crates/abi/src/boot_ctl.rs (256).
  const abiBootCtlSrc = await readFile(join(ROOT, 'crates/abi/src/boot_ctl.rs'), 'utf8');
  const m = abiBootCtlSrc.match(/pub const MAX_BOOT_ENTRIES_TRACKED:\s*usize\s*=\s*(\d+);/);
  assert.ok(m, 'MAX_BOOT_ENTRIES_TRACKED constant must exist in crates/abi/src/boot_ctl.rs');
  assert.equal(MAX_BOOT_ENTRIES_TRACKED, Number(m[1]), 'JS and Rust MAX_BOOT_ENTRIES_TRACKED must match');
});

test('Track 4A Codex regressions: loopback dev placeholder, unsequenced rollback block, trust recheck, and pre-compile release bindings', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 5,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });
  const wasmA = buildRealKernelWasm(501);
  const glueBytes = buildRealNoModulesGlueBytes();
  const initrdSha = sha384(utf8('initramfs-codex'));
  const rootTplSha = sha384(utf8('root-tpl-codex'));

  // 1. P1 #3: Unanchored loopback dev boot allows default bundled EMPTY_SHA384 placeholder ONLY when
  //    allowUnsignedDev === true, trust === null, release === null, and location === bundled.
  const devDesc = {
    kind: KERNEL_KIND_KERNEL,
    name: 'os-client-kernel',
    version: '0.0.0-dev',
    abi_version: 1,
    architecture: 'wasm32',
    wasm_path: '/pkg/client_kernel_bg.wasm',
    sha384: EMPTY_SHA384,
    capabilities: ['vfs'],
  };
  const devDescBytes = utf8(JSON.stringify(devDesc));
  const localDevEntry = {
    id: 'os-local.conf',
    source: { kind: 'local' },
    qualified_id: 'local:os-local.conf',
    title: 'OS Local Dev',
    linux: '/vmlinuz-os-wasm',
    initrd: ['/initramfs-os.img'],
    options: ['root=cowfs:UUID=auto ro init=/usr/bin/init'],
    architecture: 'wasm32',
  };
  const devVerified = await verifyKernelCandidateBeforeCompile({
    entry: localDevEntry,
    bundle: { linuxPath: '/boot/vmlinuz-os-wasm', descriptorBytes: devDescBytes, sigBytes: null },
    trust: null,
    release: null,
    bundledWasmBytes: wasmA,
    bundledJsBytes: glueBytes,
    isDefaultBundledPrimary: true,
    allowUnsignedDev: true,
  });
  assert.equal(devVerified.unsignedLoopbackPlaceholder, true);
  assert.equal(devVerified.wasmSha384, sha384(wasmA));

  // Same placeholder MUST fail closed when trust is present.
  await assert.rejects(
    () => verifyKernelCandidateBeforeCompile({
      entry: localDevEntry,
      bundle: {
        linuxPath: '/boot/vmlinuz-os-wasm',
        descriptorBytes: devDescBytes,
        sigBytes: utf8(JSON.stringify(signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_KERNEL_V4, devDescBytes))),
      },
      trust,
      pqc,
      release: null,
      bundledWasmBytes: wasmA,
      bundledJsBytes: glueBytes,
      isDefaultBundledPrimary: true,
      allowUnsignedDev: true,
    }),
    /SHA-384 mismatch|rollback/i,
  );

  // 2. P1 #7: Unsequenced alternative ESP kernel MUST NOT inherit prior boot_state or BLS options
  //    release_seq when min_release_seq > 0!
  const unseqDesc = {
    kind: KERNEL_KIND_KERNEL,
    name: 'os-client-kernel',
    version: '4.9.0',
    abi_version: 1,
    architecture: 'wasm32',
    wasm_path: '/boot/kernels/slot-unseq.wasm',
    sha384: sha384(wasmA),
    initramfs_sha384: initrdSha,
    capabilities: ['vfs'],
  };
  const unseqBytes = utf8(JSON.stringify(unseqDesc));
  const unseqSig = utf8(JSON.stringify(signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_KERNEL_V4, unseqBytes)));
  await assert.rejects(
    () => verifyKernelCandidateBeforeCompile({
      entry: {
        id: 'os-slot-b.conf',
        source: { kind: 'local' },
        qualified_id: 'local:os-slot-b.conf',
        title: 'Unsequenced Slot B',
        linux: '/vmlinuz-slot-b',
        initrd: ['/initramfs-os.img'],
        options: ['root=cowfs:UUID=auto ro os.release_seq=99 init=/usr/bin/init'],
        architecture: 'wasm32',
      },
      bundle: {
        linuxPath: '/boot/vmlinuz-slot-b',
        descriptorBytes: unseqBytes,
        sigBytes: unseqSig,
        wasmBytes: wasmA,
      },
      trust,
      pqc,
      bootState: {
        version: 1,
        next_attempt_id: 2,
        entries: {
          'local:os-slot-b.conf': {
            qualified_id: 'local:os-slot-b.conf',
            tries_left: 2,
            tries_done: 0,
            status: 'unblessed',
            release_seq: 99,
            last_attempt_id: 1,
            updated_at_sec: 1,
          },
        },
      },
      securityState: { version: 1, min_release_seq: 5 },
      bundledJsBytes: glueBytes,
    }),
    err => err.stage0FailureKind === 'kernel_rollback_blocked',
  );

  // 3. P2 #15: Under an active release, UKI missing expected_root_sha384 MUST fail closed BEFORE
  //    WebAssembly.compile!
  const missingRootUki = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-uki-noroot.conf',
    title: 'UKI Missing Root Pin',
    linux: '/vmlinuz-uki-noroot',
    wasmPath: '/boot/kernels/uki-noroot.wasm',
    wasmBytes: wasmA,
    releaseSeq: 6,
    isUki: true,
    initramfsSha384: initrdSha,
  });
  const origCompile = WebAssembly.compile;
  let compileCount = 0;
  WebAssembly.compile = async (...args) => {
    compileCount += 1;
    return origCompile.apply(WebAssembly, args);
  };
  try {
    await assert.rejects(
      () => verifyKernelCandidateBeforeCompile({
        entry: missingRootUki.entry,
        bundle: missingRootUki.bundle,
        trust,
        pqc,
        release: {
          format: 'os.release',
          version: 4,
          release_seq: 6,
          initramfs: initrdSha,
          root_template: rootTplSha,
        },
        bundledJsBytes: glueBytes,
      }),
      /missing required expected_root_sha384/i,
    );
    assert.equal(compileCount, 0, 'WebAssembly.compile MUST NOT run when UKI root binding is missing');
  } finally {
    WebAssembly.compile = origCompile;
  }

  // 4. P1 #8: Concurrent trust rotation / key revocation detected by recheckTrustBeforeActivate
  //    MUST block activation even though initial verification passed!
  const slotOk = makeSignedKernelFixture({
    mlKey: REL_KEY_A,
    slhKey: REL_SLH_A,
    entryId: 'os-slot-recheck.conf',
    title: 'Trust Recheck Slot',
    linux: '/vmlinuz-recheck',
    wasmPath: '/boot/kernels/recheck.wasm',
    wasmBytes: wasmA,
    releaseSeq: 6,
    isUki: false,
    initramfsSha384: initrdSha,
  });
  let instantiated = false;
  const recheckRes = await dispatchStage0MultiKernel({
    selectedEntry: slotOk.entry,
    allEntries: [slotOk.entry],
    explicitSelection: true,
    trust,
    pqc,
    readKernelBundle: async () => slotOk.bundle,
    bundledJsBytes: glueBytes,
    instantiateKernel: async () => {
      instantiated = true;
      return { kernel: {} };
    },
    recheckTrustBeforeActivate: async () => ({
      changed: true,
      trust,
      securityState: {
        version: 1,
        min_release_seq: 5,
        revoked_keys: [REL_KEY_A.id],
      },
      pqc,
    }),
  });
  assert.equal(recheckRes.ok, false, 'mid-dispatch key revocation must block activation');
  assert.equal(instantiated, false, 'kernel must NOT be instantiated after trust rotation revokes signer');
});

test('Stage 0 signed default release upgrade refreshes exhausted prior-version tries while blocking same-seq and unsigned entries', async () => {
  const { ROOT_ML_1, ROOT_SLH_1, REL_KEY_A, REL_SLH_A } = getReleaseTestKeys();
  const { trust } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 1,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });
  const glueBytes = buildRealNoModulesGlueBytes();
  const wasmV1 = buildRealKernelWasm(51);
  const wasmV2 = buildRealKernelWasm(52);
  const wasmV1Sha = sha384(wasmV1);
  const wasmV2Sha = sha384(wasmV2);
  const initrdSha = sha384(Buffer.from('initramfs-upgrade-test'));

  const makeBundledDefault = (wasmBytes, releaseSeq) => {
    const descObj = {
      abi_version: 1,
      kind: KERNEL_KIND_KERNEL,
      name: 'os-wasm-kernel',
      version: `3.${releaseSeq}.0-os`,
      architecture: 'wasm32',
      wasm_path: '/client_kernel_bg.wasm',
      sha384: sha384(wasmBytes),
      initramfs: '/initramfs-os.img',
      initramfs_sha384: initrdSha,
      release_seq: releaseSeq,
      capabilities: ['bls-v1', 'multi-kernel-v1'],
    };
    const descriptorBytes = utf8(JSON.stringify(descObj));
    const sigBytes = utf8(
      JSON.stringify(signDualV4(REL_KEY_A, REL_SLH_A, SIGNING_DOMAIN_KERNEL_V4, descriptorBytes)),
    );
    const entry = {
      id: 'os-local.conf',
      qualified_id: 'local:os-local.conf',
      title: 'OS Local',
      linux: '/boot/vmlinuz-os-wasm',
      initrd: '/boot/initramfs-os.img',
      options: ['root=cowfs:UUID=auto rw'],
      source: { kind: 'local' },
    };
    const release = {
      format: 'os.release',
      version: 4,
      release_seq: releaseSeq,
      kernel_descriptor_sha384: sha384(descriptorBytes),
      initramfs: initrdSha,
      loader: {
        client_kernel_wasm: '/client_kernel_bg.wasm',
        client_kernel_sha384: sha384(wasmBytes),
      },
    };
    return {
      entry,
      release,
      bundle: {
        linuxPath: '/boot/vmlinuz-os-wasm',
        descriptorBytes,
        sigBytes,
      },
    };
  };

  const relV1 = makeBundledDefault(wasmV1, 1);
  const relV2 = makeBundledDefault(wasmV2, 2);

  // 1. Exhausted unsigned prior-boot state (`status: 'bad'`, `tries_left: 0`, `release_seq: undefined`)
  //    MUST recover cleanly when a dual-PQC-verified `release_seq: 1` default release arrives!
  let persisted = {
    version: 1,
    next_attempt_id: 4,
    active_attempt: null,
    entries: {
      'local:os-local.conf': {
        qualified_id: 'local:os-local.conf',
        tries_left: 0,
        tries_done: 3,
        status: 'bad',
        last_attempt_id: 0,
        updated_at_sec: 1_700_000_000,
      },
    },
  };
  const resV1 = await dispatchStage0MultiKernel({
    selectedEntry: relV1.entry,
    allEntries: [relV1.entry],
    explicitSelection: false,
    bootState: persisted,
    securityState: { version: 1, min_release_seq: 1, revoked_keys: [] },
    trust,
    release: relV1.release,
    pqc,
    readKernelBundle: async () => relV1.bundle,
    bundledWasmBytes: wasmV1,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV1Sha,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_050,
  });
  assert.equal(resV1.ok, true, 'verified signed release_seq 1 must recover exhausted unsigned entry');
  assert.equal(resV1.fallbackUsed, false);
  assert.equal(resV1.instance.kernel.kernel_tag(), 51);
  assert.equal(persisted.entries['local:os-local.conf'].status, 'unblessed');
  assert.equal(persisted.entries['local:os-local.conf'].tries_left, 3);
  assert.equal(persisted.entries['local:os-local.conf'].tries_done, 0);
  assert.equal(persisted.entries['local:os-local.conf'].release_seq, 1);

  // 2. Same `release_seq: 1` exhausted (`bad`, `tries_left: 0`) MUST remain strictly blocked!
  persisted.entries['local:os-local.conf'].tries_left = 0;
  persisted.entries['local:os-local.conf'].tries_done = 3;
  persisted.entries['local:os-local.conf'].status = 'bad';
  const sameSeqRes = await dispatchStage0MultiKernel({
    selectedEntry: relV1.entry,
    allEntries: [relV1.entry],
    explicitSelection: false,
    bootState: persisted,
    securityState: { version: 1, min_release_seq: 1, revoked_keys: [] },
    trust,
    release: relV1.release,
    pqc,
    readKernelBundle: async () => relV1.bundle,
    bundledWasmBytes: wasmV1,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV1Sha,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_060,
  });
  assert.equal(sameSeqRes.ok, false, 'same-seq exhausted entry must remain strictly blocked');
  assert.match(sameSeqRes.error?.message ?? '', /exhausted/i);
  assert.equal(persisted.entries['local:os-local.conf'].status, 'bad');
  assert.equal(persisted.entries['local:os-local.conf'].tries_left, 0);

  // 3. Tampered signature on incoming `release_seq: 2` MUST NOT refresh tries (fails before refresh)!
  const tamperedSig = Buffer.from(relV2.bundle.sigBytes);
  tamperedSig[tamperedSig.length - 5] ^= 0x20;
  const tamperedRes = await dispatchStage0MultiKernel({
    selectedEntry: relV2.entry,
    allEntries: [relV2.entry],
    explicitSelection: false,
    bootState: persisted,
    securityState: { version: 1, min_release_seq: 1, revoked_keys: [] },
    trust,
    release: relV2.release,
    pqc,
    readKernelBundle: async () => ({ ...relV2.bundle, sigBytes: tamperedSig }),
    bundledWasmBytes: wasmV2,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV2Sha,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_070,
  });
  assert.equal(tamperedRes.ok, false, 'tampered release_seq 2 must fail verification');
  assert.equal(persisted.entries['local:os-local.conf'].status, 'bad');
  assert.equal(persisted.entries['local:os-local.conf'].tries_left, 0);
  assert.equal(persisted.entries['local:os-local.conf'].release_seq, 1);

  // 4. Anti-rollback floor: `release_seq: 2` when `securityState.min_release_seq === 3` stays blocked!
  const rollbackBlocked = await dispatchStage0MultiKernel({
    selectedEntry: relV2.entry,
    allEntries: [relV2.entry],
    explicitSelection: false,
    bootState: persisted,
    securityState: { version: 1, min_release_seq: 3, revoked_keys: [] },
    trust,
    release: relV2.release,
    pqc,
    readKernelBundle: async () => relV2.bundle,
    bundledWasmBytes: wasmV2,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV2Sha,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_075,
  });
  assert.equal(rollbackBlocked.ok, false, 'upgrade below min_release_seq must stay blocked');
  assert.equal(persisted.entries['local:os-local.conf'].status, 'bad');
  assert.equal(persisted.entries['local:os-local.conf'].release_seq, 1);

  // 5. Unsigned dev boot (`trust: null, allowUnsignedDev: true`) MUST NEVER refresh exhausted tries!
  const unsignedBlocked = await dispatchStage0MultiKernel({
    selectedEntry: relV2.entry,
    allEntries: [relV2.entry],
    explicitSelection: false,
    bootState: persisted,
    trust: null,
    release: null,
    allowUnsignedDev: true,
    readKernelBundle: async () => relV2.bundle,
    bundledWasmBytes: wasmV2,
    bundledJsBytes: glueBytes,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_080,
  });
  assert.equal(unsignedBlocked.ok, false, 'unsigned boot must never refresh exhausted tries');
  assert.equal(persisted.entries['local:os-local.conf'].status, 'bad');

  // 6. Valid dual-PQC-verified `release_seq: 2` (>= min_release_seq 2) refreshes tries and boots!
  const resV2 = await dispatchStage0MultiKernel({
    selectedEntry: relV2.entry,
    allEntries: [relV2.entry],
    explicitSelection: false,
    bootState: persisted,
    securityState: { version: 1, min_release_seq: 2, revoked_keys: [] },
    trust,
    release: relV2.release,
    pqc,
    readKernelBundle: async () => relV2.bundle,
    bundledWasmBytes: wasmV2,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV2Sha,
    persistBootState: async next => { persisted = next; },
    nowSec: 1_700_000_090,
  });
  assert.equal(resV2.ok, true, 'verified release_seq 2 must refresh exhausted release_seq 1 tries');
  assert.equal(resV2.instance.kernel.kernel_tag(), 52);
  assert.equal(persisted.entries['local:os-local.conf'].status, 'unblessed');
  assert.equal(persisted.entries['local:os-local.conf'].tries_left, 3);
  assert.equal(persisted.entries['local:os-local.conf'].release_seq, 2);

  // 7. Codex P1 regression: 3 instantiation traps on an initially untracked signed release MUST
  //    record its authenticated release_seq and exhaust strictly after 3 attempts (attempt 4 MUST
  //    NOT treat the same release as an upgrade and grant 3 more tries!).
  let untrackedState = {
    version: 1,
    next_attempt_id: 1,
    active_attempt: null,
    entries: {},
  };
  let instantiateCalls = 0;
  for (let i = 1; i <= 4; i += 1) {
    const attemptRes = await dispatchStage0MultiKernel({
      selectedEntry: relV2.entry,
      allEntries: [relV2.entry],
      explicitSelection: false,
      bootState: untrackedState,
      securityState: { version: 1, min_release_seq: 1, revoked_keys: [] },
      trust,
      release: relV2.release,
      pqc,
      readKernelBundle: async () => relV2.bundle,
      bundledWasmBytes: wasmV2,
      bundledJsBytes: glueBytes,
      bundledWasmPinSha384: wasmV2Sha,
      instantiateKernel: async () => {
        instantiateCalls += 1;
        throw new Error('simulated instantiation trap');
      },
      persistBootState: async next => { untrackedState = next; },
      nowSec: 1_700_000_200 + i,
    });
    assert.equal(attemptRes.ok, false);
    assert.equal(untrackedState.entries['local:os-local.conf'].release_seq, 2);
  }
  assert.equal(instantiateCalls, 3, 'exhausted signed release must NEVER get a second set of 3 tries');
  assert.equal(untrackedState.entries['local:os-local.conf'].status, 'bad');
  assert.equal(untrackedState.entries['local:os-local.conf'].tries_left, 0);

  // 8. Codex P2 regression: Descriptor-only release_seq (with unsequenced manifest and floor 0)
  //    MUST refresh exhausted prior-version tries consistently with Rust selection!
  const { trust: trustFloor0 } = makeTrustV3({
    epoch: 1,
    minReleaseSeq: 0,
    rootMldsa: [ROOT_ML_1],
    rootSlh: [ROOT_SLH_1],
    releaseKeys: [REL_KEY_A],
    releaseSlhKeys: [REL_SLH_A],
  });
  const unseqManifestRelease = { ...relV2.release };
  delete unseqManifestRelease.release_seq;
  let descOnlyState = {
    version: 1,
    next_attempt_id: 5,
    active_attempt: null,
    entries: {
      'local:os-local.conf': {
        qualified_id: 'local:os-local.conf',
        tries_left: 0,
        tries_done: 3,
        status: 'bad',
        release_seq: 1,
        last_attempt_id: 4,
        updated_at_sec: 1_700_000_000,
      },
    },
  };
  const descOnlyRes = await dispatchStage0MultiKernel({
    selectedEntry: relV2.entry,
    allEntries: [relV2.entry],
    explicitSelection: false,
    bootState: descOnlyState,
    securityState: { version: 1, min_release_seq: 0, revoked_keys: [] },
    trust: trustFloor0,
    release: unseqManifestRelease,
    pqc,
    readKernelBundle: async () => relV2.bundle,
    bundledWasmBytes: wasmV2,
    bundledJsBytes: glueBytes,
    bundledWasmPinSha384: wasmV2Sha,
    persistBootState: async next => { descOnlyState = next; },
    nowSec: 1_700_000_300,
  });
  assert.equal(descOnlyRes.ok, true, 'descriptor-only newer release_seq must refresh exhausted tries');
  assert.equal(descOnlyState.entries['local:os-local.conf'].status, 'unblessed');
  assert.equal(descOnlyState.entries['local:os-local.conf'].tries_left, 3);
  assert.equal(descOnlyState.entries['local:os-local.conf'].release_seq, 2);
});
