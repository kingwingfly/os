// Stage 0 Dynamic Multi-Kernel Dispatch (Track 4A).
//
// Resolves the selected `/boot/loader/entries/*.conf` BLS entry's `WasmKernelDescriptor`
// (`os.wasm.kernel` / `os.wasm.uki`) and its `wasm_path` binary bytes (bundled release, staged
// release, or ESP-resident alternative kernel), enforces fail-closed cryptographic & ABI checks
// strictly BEFORE `WebAssembly.compile` / `wasm_bindgen` instantiation:
//   1. Rejects unsigned raw `\0asm` descriptors (`ENOEXEC`).
//   2. Strictly parses and validates `WasmKernelDescriptor` (`abi_version === 1`, `wasm32`,
//      sanitized `wasm_path`, paired `js_glue_path` / `js_glue_sha384`, `release_seq >= 1`).
//   3. Verifies mandatory dual-PQC signature (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384,
//      `os.kernel.v4`) against committed Stage 0 trust anchors merged with out-of-`/var`
//      `security-state` revocations and floors.
//   4. Enforces monotonic `min_release_seq` anti-rollback from `security-state` & `trust`.
//   5. Copies payload bytes into private owned buffers, validates `\0asm\x01\0\0\0` header +
//      25 MiB ceiling, and verifies exact SHA-384 digest equality against `descriptor.sha384`
//      (plus B1/release integrity pins for the default bundled kernel).
//   6. Compiles `WebAssembly.Module` and checks ABI & JS-glue import/export compatibility
//      BEFORE instantiating a fresh isolated `wasm_bindgen` closure.
//   7. Automatically decrements tries in out-of-`/var` `boot_state` (never touching/wiping user
//      data) and falls back cleanly to the highest-priority same-source blessed `Good` entry if
//      an unblessed A/B kernel fails verification, instantiation, or Stage 1 boot before blessing.

import {
  DIGITS_RE,
  EMPTY_SHA384,
  EXPECTED_ROOT_KIND_COWFS_ROOT,
  HEX96,
  KERNEL_KIND_KERNEL,
  KERNEL_KIND_UKI,
  MAX_KERNEL_JS_GLUE_BYTES,
  SIGNING_DOMAIN_KERNEL_V4,
  applySecurityStateToTrust,
  cloneOwnedBytes,
  cmdlineParam,
  effectiveKernelReleaseSeq,
  extractReleaseSeq,
  isBundledKernelWasmPath,
  isNodeRuntime,
  parseStrictJsonBytes,
  rejectRawWasmDescriptor,
  resolveKernelWasmLocation,
  sha384Hex,
  validateWasmBinaryHeader,
  validateWasmKernelDescriptor,
  verifyDualSignatureV4With,
} from './release-core.js';

export const BOOT_DEFAULT_KERNEL_PATH = '/boot/vmlinuz-os-wasm';
export const DEFAULT_BOOT_TRIES = 3;
export const MAX_BOOT_ENTRIES_TRACKED = 256;

const REQUIRED_STANDARD_WASM_EXPORTS = [
  { name: 'memory', kind: 'memory' },
  { name: '__wbindgen_start', kind: 'function' },
  { name: 'kernel_new', kind: 'function' },
  { name: 'kernel_boot_cowfs_root', kind: 'function' },
  { name: 'kernel_boot_status', kind: 'function' },
  { name: 'kernel_init', kind: 'function' },
];

const ALLOWED_STANDARD_WASM_IMPORT_MODULES = new Set([
  './client_kernel_bg.js',
  'wbg',
]);

const REQUIRED_KERNEL_METHODS = [
  'boot_cowfs_root',
  'boot_status',
  'init',
  'stage0_inspect',
  'close_clean_root',
];

const dynamicImport = new Function('u', 'return import(u)');

function stage0Error(message, { errno = 'EACCES', kind = 'kernel_verify_failed', cause = undefined } = {}) {
  const err = new Error(message, cause !== undefined ? { cause } : undefined);
  err.errno = errno;
  err.stage0FailureKind = kind;
  return err;
}

export function normalizeBootArtifactPath(path) {
  const raw = typeof path === 'string' ? path.trim() : '';
  if (!raw) return BOOT_DEFAULT_KERNEL_PATH;
  if (raw === '/boot' || raw.startsWith('/boot/')) return raw;
  return `/boot/${raw.replace(/^\/+/, '')}`;
}

export function entryQualifiedId(entry) {
  if (!entry || typeof entry !== 'object') return '';
  if (typeof entry.qualified_id === 'string' && entry.qualified_id) return entry.qualified_id;
  const id = typeof entry.id === 'string' ? entry.id : '';
  if (entry.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return `cloud:${entry.source.tenant}/${entry.source.volume_id}/${id}`;
  }
  return `local:${id}`;
}

export function entrySourceKey(entry) {
  if (!entry || typeof entry !== 'object') return 'local';
  if (entry.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return `cloud:${entry.source.tenant}/${entry.source.volume_id}`;
  }
  const qid = entryQualifiedId(entry);
  if (qid.startsWith('cloud:')) {
    const parts = qid.slice('cloud:'.length).split('/');
    if (parts.length === 3) return `cloud:${parts[0]}/${parts[1]}`;
  }
  return 'local';
}

export function normalizeBootStateStore(bootState) {
  if (bootState && typeof bootState === 'object' && !Array.isArray(bootState)) {
    return {
      version: Number.isSafeInteger(bootState.version) ? bootState.version : 1,
      next_attempt_id: Number.isSafeInteger(bootState.next_attempt_id) && bootState.next_attempt_id >= 1
        ? bootState.next_attempt_id
        : 1,
      active_attempt: bootState.active_attempt ? structuredClone(bootState.active_attempt) : null,
      entries: bootState.entries && typeof bootState.entries === 'object'
        ? structuredClone(bootState.entries)
        : {},
    };
  }
  return {
    version: 1,
    next_attempt_id: 1,
    active_attempt: null,
    entries: {},
  };
}

export function isBootStateEntryBlocked(bootState, qualifiedId) {
  const rec = bootState?.entries?.[qualifiedId];
  if (!rec || typeof rec !== 'object') return false;
  const status = String(rec.status || '').toLowerCase();
  if (status === 'bad') return true;
  if (status !== 'good' && Number(rec.tries_left ?? 0) <= 0) return true;
  return false;
}

export function isBootStateEntryBlessed(bootState, qualifiedId) {
  const rec = bootState?.entries?.[qualifiedId];
  return Boolean(rec && String(rec.status || '').toLowerCase() === 'good');
}

export function canRefreshExhaustedEntryForSignedUpgrade(
  bootState,
  qualifiedId,
  newReleaseSeq,
  minReleaseSeq = 0,
) {
  if (!Number.isSafeInteger(newReleaseSeq) || newReleaseSeq < 1) return false;
  const floor = Number.isSafeInteger(minReleaseSeq) && minReleaseSeq > 0 ? minReleaseSeq : 0;
  if (newReleaseSeq < floor) return false;
  const rec = bootState?.entries?.[qualifiedId];
  if (!rec || typeof rec !== 'object') return false;
  const status = String(rec.status || '').toLowerCase();
  const exhausted = status === 'bad' || (status !== 'good' && Number(rec.tries_left ?? 0) <= 0);
  if (!exhausted) return false;
  const prevSeq = Number.isSafeInteger(rec.release_seq) && rec.release_seq > 0 ? rec.release_seq : null;
  return prevSeq === null || newReleaseSeq > prevSeq;
}

export function refreshExhaustedEntryForSignedUpgrade(
  bootState,
  qualifiedId,
  newReleaseSeq,
  minReleaseSeq = 0,
  nowSec = Math.floor(Date.now() / 1000),
) {
  const next = normalizeBootStateStore(bootState);
  if (!canRefreshExhaustedEntryForSignedUpgrade(next, qualifiedId, newReleaseSeq, minReleaseSeq)) {
    return { bootState: next, refreshed: false };
  }
  const rec = next.entries[qualifiedId];
  const prevUpdated = Number.isSafeInteger(rec.updated_at_sec) ? rec.updated_at_sec : 0;
  rec.tries_left = DEFAULT_BOOT_TRIES;
  rec.tries_done = 0;
  rec.status = 'unblessed';
  rec.release_seq = newReleaseSeq;
  delete rec.last_blessed_attempt_id;
  rec.updated_at_sec = Math.max(nowSec, prevUpdated + 1);
  return { bootState: next, refreshed: true };
}

export function recordUnblessedBootFailure(bootState, qualifiedId, releaseSeq = null, nowSec = Math.floor(Date.now() / 1000), { alreadyDecremented = false } = {}) {
  const next = normalizeBootStateStore(bootState);
  const existing = next.entries[qualifiedId];
  if (existing && typeof existing === 'object') {
    const status = String(existing.status || '').toLowerCase();
    if (status !== 'good') {
      if (!alreadyDecremented) {
        existing.tries_left = Math.max(0, Number(existing.tries_left ?? 0) - 1);
        existing.tries_done = Number(existing.tries_done ?? 0) + 1;
      }
      existing.status = Number(existing.tries_left ?? 0) <= 0 ? 'bad' : 'unblessed';
      if (releaseSeq !== null && releaseSeq !== undefined) {
        existing.release_seq = releaseSeq;
      }
      existing.updated_at_sec = nowSec;
    }
  } else if (Object.keys(next.entries).length < MAX_BOOT_ENTRIES_TRACKED) {
    next.entries[qualifiedId] = {
      qualified_id: qualifiedId,
      tries_left: Math.max(0, DEFAULT_BOOT_TRIES - 1),
      tries_done: 1,
      status: 'unblessed',
      ...(releaseSeq !== null && releaseSeq !== undefined ? { release_seq: releaseSeq } : {}),
      last_attempt_id: 0,
      updated_at_sec: nowSec,
    };
  }
  return next;
}

export function resolveCandidateReleaseSeq(entry, descriptor = null, bootState = null, primaryReleaseSeq = null) {
  const signedSeq = effectiveKernelReleaseSeq(descriptor);
  if (signedSeq !== null) return signedSeq;
  // Alternative non-bundled kernels (ESP-resident or staged) MUST carry authenticated sequence
  // evidence bound directly to their signed descriptor; never inherit an unrelated slot's
  // previous boot-state record, unsigned BLS options, or the active release bundle sequence.
  if (descriptor && !isBundledKernelWasmPath(descriptor.wasm_path)) {
    return null;
  }
  if (typeof primaryReleaseSeq === 'number' && Number.isSafeInteger(primaryReleaseSeq) && primaryReleaseSeq > 0) {
    return primaryReleaseSeq;
  }
  const qid = entryQualifiedId(entry);
  const trackedSeq = bootState?.entries?.[qid]?.release_seq;
  if (typeof trackedSeq === 'number' && Number.isSafeInteger(trackedSeq) && trackedSeq > 0) {
    return trackedSeq;
  }
  const opts = Array.isArray(entry?.options) ? entry.options.join(' ') : String(entry?.options ?? '');
  const optRaw = cmdlineParam(opts, 'os.release_seq');
  if (optRaw && DIGITS_RE.test(optRaw)) {
    const parsed = Number(optRaw);
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
  }
  return null;
}

export function orderSameSourceFallbackEntries(allEntries, failedEntry, bootState) {
  const failedQid = entryQualifiedId(failedEntry);
  const failedSource = entrySourceKey(failedEntry);
  const sameSource = [];
  const seen = new Set([failedQid]);
  for (const e of Array.isArray(allEntries) ? allEntries : []) {
    if (!e || typeof e !== 'object') continue;
    if (entrySourceKey(e) !== failedSource) continue;
    const qid = entryQualifiedId(e);
    if (!qid || seen.has(qid)) continue;
    seen.add(qid);
    if (isBootStateEntryBlocked(bootState, qid)) continue;
    sameSource.push(e);
  }
  const tier1Good = sameSource.filter(e => isBootStateEntryBlessed(bootState, entryQualifiedId(e)));
  const tier2Untracked = sameSource.filter(e => !bootState?.entries?.[entryQualifiedId(e)]);
  return [...tier1Good, ...tier2Untracked];
}

export function validateWasmKernelAbi(compiledModule, { customGlue = false, requireStandardKernelExports = true } = {}) {
  if (!(compiledModule instanceof WebAssembly.Module)) {
    throw stage0Error('Expected compiled WebAssembly.Module for ABI verification.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  const exportsList = WebAssembly.Module.exports(compiledModule);
  const exportMap = new Map(exportsList.map(ex => [ex.name, ex.kind]));
  if (exportsList.length === 0) {
    throw stage0Error('Kernel WASM module has no exports.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  if (exportMap.get('memory') !== 'memory') {
    throw stage0Error('Kernel WASM module missing required exported WebAssembly memory.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  if (!customGlue && requireStandardKernelExports) {
    for (const req of REQUIRED_STANDARD_WASM_EXPORTS) {
      if (exportMap.get(req.name) !== req.kind) {
        throw stage0Error(
          `Kernel WASM module incompatible with host ABI v1: missing ${req.kind} export '${req.name}'.`,
          { errno: 'ENOEXEC', kind: 'kernel_compat_failed' },
        );
      }
    }
    const importsList = WebAssembly.Module.imports(compiledModule);
    for (const imp of importsList) {
      if (!ALLOWED_STANDARD_WASM_IMPORT_MODULES.has(imp.module)) {
        throw stage0Error(
          `Kernel WASM module requires unsupported import module '${imp.module}' ('${imp.name}') without paired js_glue_path.`,
          { errno: 'ENOEXEC', kind: 'kernel_compat_failed' },
        );
      }
    }
  }
  return { exports: exportsList, imports: WebAssembly.Module.imports(compiledModule) };
}

export function checkWasmGlueImportsCompatible(compiledModule, bindgen) {
  if (typeof bindgen?.__os_get_imports !== 'function') return;
  const provided = bindgen.__os_get_imports();
  if (!provided || typeof provided !== 'object') {
    throw stage0Error('Kernel JS glue returned invalid import table.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  const importsList = WebAssembly.Module.imports(compiledModule);
  for (const imp of importsList) {
    const modObj = provided[imp.module];
    if (!modObj || !(imp.name in modObj)) {
      throw stage0Error(
        `Kernel WASM import '${imp.module}.${imp.name}' is not provided by paired JS glue.`,
        { errno: 'ENOEXEC', kind: 'kernel_compat_failed' },
      );
    }
  }
}

export async function verifyKernelCandidateBeforeCompile({
  entry,
  bundle,
  trust = null,
  securityState = null,
  release = null,
  pqc = null,
  bootState = null,
  bundledWasmBytes = null,
  bundledJsBytes = null,
  bundledWasmPinSha384 = null,
  bundledJsPinSha384 = null,
  isDefaultBundledPrimary = false,
  allowUnsignedDev = false,
  readStagedAsset = null,
  requireStandardKernelExports = true,
  nowSec = Math.floor(Date.now() / 1000),
  cryptoApi = globalThis.crypto,
}) {
  if (!bundle || !(bundle.descriptorBytes instanceof Uint8Array || ArrayBuffer.isView(bundle.descriptorBytes))) {
    throw stage0Error(`Missing kernel descriptor bytes for '${entry?.linux ?? 'unknown'}'.`, {
      errno: 'ENOENT',
      kind: 'kernel_verify_failed',
    });
  }
  const descriptorBytes = cloneOwnedBytes(bundle.descriptorBytes);
  // 1. Strictly reject raw unsigned `\0asm` descriptors before JSON parsing or compilation.
  rejectRawWasmDescriptor(descriptorBytes, 'kernel');

  // 2. Strict JSON parse + WasmKernelDescriptor schema & ABI v1 check.
  let desc;
  try {
    desc = parseStrictJsonBytes(descriptorBytes, 'WasmKernelDescriptor');
    validateWasmKernelDescriptor(desc, [KERNEL_KIND_KERNEL, KERNEL_KIND_UKI], 'WasmKernelDescriptor');
  } catch (err) {
    throw stage0Error(err.message, {
      errno: err.errno || 'ENOEXEC',
      kind: err.kind || 'kernel_compat_failed',
      cause: err,
    });
  }

  // 3. Merge committed trust with monotonic out-of-/var security-state floors & revocations.
  const effectiveTrust = trust ? applySecurityStateToTrust(trust, securityState) : null;
  const effectiveMinReleaseSeq = Math.max(
    Number(effectiveTrust?.min_release_seq ?? 0),
    Number(securityState?.min_release_seq ?? 0),
  );

  // 4. Dual-PQC signature verification (`os.kernel.v4`: ML-DSA-87 + SLH-DSA-SHA2-256s, SHA-384).
  let signers = null;
  if (effectiveTrust) {
    if (!pqc) {
      throw stage0Error('Stage 0 pqc-verify module unavailable for kernel verification.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
    if (!bundle.sigBytes || !(bundle.sigBytes instanceof Uint8Array || ArrayBuffer.isView(bundle.sigBytes))) {
      throw stage0Error(`Missing detached signature '${bundle.linuxPath || entry?.linux}.sig'.`, {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
    const sigBytes = cloneOwnedBytes(bundle.sigBytes);
    let sigObj;
    try {
      sigObj = parseStrictJsonBytes(sigBytes, 'kernel.sig');
      signers = verifyDualSignatureV4With(
        pqc,
        SIGNING_DOMAIN_KERNEL_V4,
        descriptorBytes,
        sigObj,
        effectiveTrust,
        { nowSec },
      );
    } catch (err) {
      throw stage0Error(`Kernel dual-PQC signature verification failed: ${err.message}`, {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
        cause: err,
      });
    }
  } else if (!allowUnsignedDev || release !== null) {
    throw stage0Error('Refusing unsigned kernel boot without committed Stage 0 trust anchor.', {
      errno: 'EACCES',
      kind: 'kernel_verify_failed',
    });
  }

  // 5. Resolve location & enforce monotonic anti-rollback against out-of-/var `security-state` & `trust.min_release_seq`.
  const location = resolveKernelWasmLocation(desc.wasm_path);
  let bundledMatchesRelease = false;
  if (location.kind === 'bundled' && isDefaultBundledPrimary && release) {
    const descSha = await sha384Hex(descriptorBytes, cryptoApi);
    if (release.kernel_descriptor_sha384 && descSha !== release.kernel_descriptor_sha384) {
      throw stage0Error('Primary bundled kernel descriptor SHA-384 does not match release.kernel_descriptor_sha384.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
    if (release.loader?.client_kernel_sha384 && desc.sha384 !== release.loader.client_kernel_sha384) {
      throw stage0Error('Bundled kernel descriptor sha384 does not match release.loader.client_kernel_sha384.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
    bundledMatchesRelease = true;
  }
  const primaryRelSeq = bundledMatchesRelease && release ? extractReleaseSeq(release) : null;
  const candidateReleaseSeq = resolveCandidateReleaseSeq(entry, desc, bootState, primaryRelSeq);
  if (effectiveMinReleaseSeq > 0) {
    if (candidateReleaseSeq === null || candidateReleaseSeq < effectiveMinReleaseSeq) {
      throw stage0Error(
        `Kernel rollback refused: release_seq ${candidateReleaseSeq ?? 'missing'} < min_release_seq ${effectiveMinReleaseSeq}.`,
        { errno: 'EACCES', kind: 'kernel_rollback_blocked' },
      );
    }
  }

  // 6. Resolve & copy `wasm_path` binary bytes BEFORE SHA-384 verification & WebAssembly.compile.
  let wasmBytes = null;
  if (location.kind === 'bundled') {
    if (!bundledWasmBytes) {
      throw stage0Error('Bundled client_kernel_bg.wasm bytes unavailable for Stage 0 verification.', {
        errno: 'ENOENT',
        kind: 'kernel_verify_failed',
      });
    }
    wasmBytes = cloneOwnedBytes(bundledWasmBytes);
  } else if (location.kind === 'esp') {
    if (bundle.wasmError) {
      throw stage0Error(`Cannot read ESP kernel binary '${desc.wasm_path}': ${bundle.wasmError}.`, {
        errno: bundle.wasmError === 'ELOOP' ? 'ELOOP' : bundle.wasmError === 'EFBIG' ? 'EFBIG' : 'ENOENT',
        kind: 'kernel_verify_failed',
      });
    }
    if (!bundle.wasmBytes) {
      throw stage0Error(`ESP kernel binary '${desc.wasm_path}' not found on /boot ESP.`, {
        errno: 'ENOENT',
        kind: 'kernel_verify_failed',
      });
    }
    wasmBytes = cloneOwnedBytes(bundle.wasmBytes);
  } else if (location.kind === 'staged') {
    if (typeof readStagedAsset !== 'function') {
      throw stage0Error(`Staged release loader unavailable for '${desc.wasm_path}'.`, {
        errno: 'ENOENT',
        kind: 'kernel_verify_failed',
      });
    }
    const raw = await readStagedAsset(location.releaseId, location.assetPath);
    if (!raw) {
      throw stage0Error(`Staged release kernel binary '${desc.wasm_path}' not found.`, {
        errno: 'ENOENT',
        kind: 'kernel_verify_failed',
      });
    }
    wasmBytes = cloneOwnedBytes(raw);
  } else {
    throw stage0Error(`Unsupported kernel wasm_path location '${desc.wasm_path}'.`, {
      errno: 'EINVAL',
      kind: 'kernel_verify_failed',
    });
  }

  // 7. Enforce WebAssembly v1 binary header, 25 MiB ceiling, and exact SHA-384 digest match
  //    STRICTLY BEFORE `WebAssembly.compile`.
  //    On an explicitly permitted unanchored loopback dev boot (`allowUnsignedDev`, no trust,
  //    no release), `open_or_create_esp_with_seed` seeds the default bundled descriptor with
  //    `EMPTY_SHA384`; allow only that exact bundled loopback placeholder while keeping strict
  //    digest pinning for all authenticated releases, non-placeholder digests, and ESP/staged slots.
  validateWasmBinaryHeader(wasmBytes);
  const actualWasmSha = await sha384Hex(wasmBytes, cryptoApi);
  const isUnsignedLoopbackPlaceholder = allowUnsignedDev
    && !effectiveTrust
    && !release
    && location.kind === 'bundled'
    && isDefaultBundledPrimary
    && desc.sha384 === EMPTY_SHA384;
  if (!isUnsignedLoopbackPlaceholder && actualWasmSha !== desc.sha384) {
    throw stage0Error(
      `Kernel WASM binary '${desc.wasm_path}' SHA-384 mismatch before WebAssembly.compile (expected ${desc.sha384}, got ${actualWasmSha}).`,
      { errno: 'EACCES', kind: 'kernel_verify_failed' },
    );
  }
  if (location.kind === 'bundled') {
    if (release?.loader?.client_kernel_sha384 && actualWasmSha !== release.loader.client_kernel_sha384) {
      throw stage0Error('Bundled kernel WASM SHA-384 does not match release.loader.client_kernel_sha384.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
    if (bundledWasmPinSha384 && HEX96.test(bundledWasmPinSha384) && actualWasmSha !== bundledWasmPinSha384) {
      throw stage0Error('Bundled kernel WASM SHA-384 does not match compile-time Stage 0 pin.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
  }

  // 8. Enforce Stage 1 release initramfs & root-template bindings strictly BEFORE compilation
  //    (matching Rust `WasmKernelDescriptor::validate_multi_kernel_payload` required-field parity).
  if (release) {
    if (release.initramfs && desc.initramfs_sha384 !== release.initramfs) {
      throw stage0Error(
        desc.initramfs_sha384
          ? 'Kernel descriptor initramfs_sha384 does not match active release.initramfs.'
          : 'Kernel descriptor missing required initramfs_sha384 binding for active release.',
        { errno: 'EACCES', kind: 'kernel_verify_failed' },
      );
    }
    if (release.root_template) {
      if (desc.expected_root_kind === EXPECTED_ROOT_KIND_COWFS_ROOT) {
        if (!desc.expected_root_sha384) {
          throw stage0Error(
            'Kernel descriptor expected_root_kind=os.cowfs.root.sha384 missing expected_root_sha384.',
            { errno: 'EACCES', kind: 'kernel_verify_failed' },
          );
        }
      } else if (desc.expected_root_sha384) {
        if (desc.expected_root_sha384 !== release.root_template) {
          throw stage0Error('Kernel descriptor expected_root_sha384 does not match active release.root_template.', {
            errno: 'EACCES',
            kind: 'kernel_verify_failed',
          });
        }
      } else if (desc.kind === KERNEL_KIND_UKI) {
        throw stage0Error('UKI descriptor missing required expected_root_sha384 binding for active release.', {
          errno: 'EACCES',
          kind: 'kernel_verify_failed',
        });
      }
    }
  }

  // 9. Resolve & verify optional paired `js_glue_path` (or bundled verified `client_kernel.js`).
  let jsGlueBytes = null;
  let jsGlueSha384 = null;
  if (desc.js_glue_path) {
    const glueLoc = resolveKernelWasmLocation(desc.js_glue_path);
    if (glueLoc.kind === 'esp') {
      if (bundle.jsGlueError || !bundle.jsGlueBytes) {
        throw stage0Error(`Cannot read ESP kernel JS glue '${desc.js_glue_path}': ${bundle.jsGlueError || 'ENOENT'}.`, {
          errno: 'ENOENT',
          kind: 'kernel_verify_failed',
        });
      }
      jsGlueBytes = cloneOwnedBytes(bundle.jsGlueBytes);
    } else if (glueLoc.kind === 'staged') {
      if (typeof readStagedAsset !== 'function') {
        throw stage0Error(`Staged release loader unavailable for '${desc.js_glue_path}'.`, {
          errno: 'ENOENT',
          kind: 'kernel_verify_failed',
        });
      }
      jsGlueBytes = cloneOwnedBytes(await readStagedAsset(glueLoc.releaseId, glueLoc.assetPath));
    } else if (bundledJsBytes) {
      jsGlueBytes = cloneOwnedBytes(bundledJsBytes);
    }
    if (!jsGlueBytes || jsGlueBytes.byteLength === 0 || jsGlueBytes.byteLength > MAX_KERNEL_JS_GLUE_BYTES) {
      throw stage0Error(`Kernel JS glue '${desc.js_glue_path}' missing or exceeds 4 MiB bound.`, {
        errno: 'EFBIG',
        kind: 'kernel_verify_failed',
      });
    }
    jsGlueSha384 = await sha384Hex(jsGlueBytes, cryptoApi);
    if (jsGlueSha384 !== desc.js_glue_sha384) {
      throw stage0Error(`Kernel JS glue '${desc.js_glue_path}' SHA-384 mismatch.`, {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
  } else if (bundledJsBytes) {
    jsGlueBytes = cloneOwnedBytes(bundledJsBytes);
    if (jsGlueBytes.byteLength > MAX_KERNEL_JS_GLUE_BYTES) {
      throw stage0Error('Bundled client_kernel.js exceeds 4 MiB bound.', {
        errno: 'EFBIG',
        kind: 'kernel_verify_failed',
      });
    }
    jsGlueSha384 = await sha384Hex(jsGlueBytes, cryptoApi);
    if (bundledJsPinSha384 && HEX96.test(bundledJsPinSha384) && jsGlueSha384 !== bundledJsPinSha384) {
      throw stage0Error('Bundled client_kernel.js SHA-384 does not match compile-time Stage 0 pin.', {
        errno: 'EACCES',
        kind: 'kernel_verify_failed',
      });
    }
  }

  // 10. Compile WebAssembly module and validate ABI & import/export contract BEFORE instantiation.
  let compiledModule;
  try {
    compiledModule = await WebAssembly.compile(wasmBytes);
  } catch (err) {
    throw stage0Error(`WebAssembly.compile rejected kernel '${desc.wasm_path}': ${err.message}`, {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
      cause: err,
    });
  }
  const abiInspection = validateWasmKernelAbi(compiledModule, {
    customGlue: Boolean(desc.js_glue_path),
    requireStandardKernelExports,
  });

  return {
    entry,
    qualifiedId: entryQualifiedId(entry),
    linuxPath: bundle.linuxPath || normalizeBootArtifactPath(entry?.linux),
    descriptor: desc,
    descriptorBytes,
    location,
    wasmBytes,
    wasmSha384: actualWasmSha,
    unsignedLoopbackPlaceholder: isUnsignedLoopbackPlaceholder,
    jsGlueBytes,
    jsGlueSha384,
    releaseSeq: candidateReleaseSeq,
    signers,
    compiledModule,
    abiInspection,
  };
}

let freshBindgenNonce = 0;

export async function evaluateFreshKernelBindgen(jsGlueBytes) {
  if (!jsGlueBytes || !(jsGlueBytes instanceof Uint8Array)) {
    throw stage0Error('Verified kernel JS glue bytes are required for dynamic kernel instantiation.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  const rawText = new TextDecoder('utf-8', { fatal: true }).decode(jsGlueBytes);
  const instanceTag = `// os-stage0-dispatch-instance: ${++freshBindgenNonce}-${Date.now().toString(36)}`;
  let moduleSource;
  if (/\bexport\s+default\b/.test(rawText)) {
    moduleSource = `${rawText}\n${instanceTag}\n`;
  } else {
    const patched = rawText.replace(
      'return Object.assign(__wbg_init, { initSync }, exports);',
      'return Object.assign(__wbg_init, { initSync, __os_get_imports: __wbg_get_imports }, exports);',
    );
    moduleSource = `${patched}\nexport default wasm_bindgen;\n${instanceTag}\n`;
  }
  let mod;
  if (isNodeRuntime() && typeof Buffer !== 'undefined') {
    const b64 = Buffer.from(moduleSource, 'utf8').toString('base64');
    mod = await dynamicImport(`data:text/javascript;base64,${b64}`);
  } else if (typeof URL?.createObjectURL === 'function' && typeof Blob === 'function') {
    const blobUrl = URL.createObjectURL(new Blob([moduleSource], { type: 'application/javascript' }));
    try {
      mod = await dynamicImport(blobUrl);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  } else {
    throw stage0Error('Dynamic kernel instantiation requires Blob URL or Node data: ESM import support.', {
      errno: 'ENOTSUP',
      kind: 'kernel_compat_failed',
    });
  }
  const bindgen = mod?.default ?? mod?.wasm_bindgen;
  if (typeof bindgen !== 'function' || typeof bindgen.Kernel !== 'function') {
    throw stage0Error('Kernel JS glue does not export a valid wasm_bindgen Kernel constructor.', {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
    });
  }
  return bindgen;
}

export async function instantiateVerifiedKernelModule({
  verified,
  currentActive = null,
  kernelId = '',
  instantiateKernel = null,
}) {
  if (
    currentActive
    && currentActive.kernel
    && currentActive.wasmSha384 === verified.wasmSha384
    && currentActive.glueSha384 === (verified.jsGlueSha384 ?? null)
  ) {
    return {
      wasmBindgen: currentActive.wasmBindgen ?? null,
      kernel: currentActive.kernel,
      wasmSha384: verified.wasmSha384,
      glueSha384: verified.jsGlueSha384 ?? null,
      reused: true,
    };
  }

  if (typeof instantiateKernel === 'function') {
    const res = await instantiateKernel(verified);
    if (!res || !res.kernel) {
      throw stage0Error('Dynamic kernel instantiator did not return a valid kernel instance.', {
        errno: 'ENOEXEC',
        kind: 'kernel_compat_failed',
      });
    }
    return {
      wasmBindgen: res.wasmBindgen ?? null,
      kernel: res.kernel,
      wasmSha384: verified.wasmSha384,
      glueSha384: verified.jsGlueSha384 ?? null,
      reused: false,
    };
  }

  const freshBindgen = await evaluateFreshKernelBindgen(verified.jsGlueBytes);
  checkWasmGlueImportsCompatible(verified.compiledModule, freshBindgen);
  try {
    await freshBindgen({ module_or_path: verified.compiledModule });
  } catch (err) {
    throw stage0Error(`Failed to instantiate verified kernel WASM '${verified.descriptor.wasm_path}': ${err.message}`, {
      errno: 'ENOEXEC',
      kind: 'kernel_compat_failed',
      cause: err,
    });
  }
  const kernel = new freshBindgen.Kernel('', kernelId);
  for (const method of REQUIRED_KERNEL_METHODS) {
    if (typeof kernel?.[method] !== 'function') {
      throw stage0Error(`Instantiated kernel missing required ABI v1 method '${method}'.`, {
        errno: 'ENOEXEC',
        kind: 'kernel_compat_failed',
      });
    }
  }
  return {
    wasmBindgen: freshBindgen,
    kernel,
    wasmSha384: verified.wasmSha384,
    glueSha384: verified.jsGlueSha384 ?? null,
    reused: false,
  };
}

export async function dispatchStage0MultiKernel({
  selectedEntry,
  allEntries = [],
  explicitSelection = false,
  bootState = null,
  securityState = null,
  trust = null,
  release = null,
  pqc = null,
  readKernelBundle,
  bundledWasmBytes = null,
  bundledJsBytes = null,
  bundledWasmPinSha384 = null,
  bundledJsPinSha384 = null,
  allowUnsignedDev = false,
  readStagedAsset = null,
  requireStandardKernelExports = true,
  currentActive = null,
  kernelId = '',
  instantiateKernel = null,
  persistBootState = null,
  recheckTrustBeforeActivate = null,
  nowSec = Math.floor(Date.now() / 1000),
  cryptoApi = globalThis.crypto,
}) {
  if (!selectedEntry) {
    throw stage0Error('No Stage 0 boot entry selected for kernel dispatch.', {
      errno: 'ENOENT',
      kind: 'not_bootable',
    });
  }
  let state = normalizeBootStateStore(bootState);
  let activeTrust = trust;
  let activeSecurityState = securityState;
  const primaryQid = entryQualifiedId(selectedEntry);
  const primaryBlocked = isBootStateEntryBlocked(state, primaryQid);

  const tryVerifyCandidate = async (entry, isDefaultBundledPrimary) => {
    const linuxPath = normalizeBootArtifactPath(entry.linux);
    const bundle = await readKernelBundle(entry, linuxPath);
    let verified = await verifyKernelCandidateBeforeCompile({
      entry,
      bundle,
      trust: activeTrust,
      securityState: activeSecurityState,
      release,
      pqc,
      bootState: state,
      bundledWasmBytes,
      bundledJsBytes,
      bundledWasmPinSha384,
      bundledJsPinSha384,
      isDefaultBundledPrimary,
      allowUnsignedDev,
      readStagedAsset,
      requireStandardKernelExports,
      nowSec,
      cryptoApi,
    });
    if (typeof recheckTrustBeforeActivate === 'function') {
      const fresh = await recheckTrustBeforeActivate({
        trust: activeTrust,
        securityState: activeSecurityState,
        verified,
      });
      if (fresh && fresh.changed) {
        activeTrust = fresh.trust ?? null;
        activeSecurityState = fresh.securityState ?? activeSecurityState;
        verified = await verifyKernelCandidateBeforeCompile({
          entry,
          bundle,
          trust: activeTrust,
          securityState: activeSecurityState,
          release,
          pqc: fresh.pqc ?? pqc,
          bootState: state,
          bundledWasmBytes,
          bundledJsBytes,
          bundledWasmPinSha384,
          bundledJsPinSha384,
          isDefaultBundledPrimary,
          allowUnsignedDev: fresh.allowUnsignedDev ?? (allowUnsignedDev && !activeTrust),
          readStagedAsset,
          requireStandardKernelExports,
          nowSec,
          cryptoApi,
        });
      }
    }
    return verified;
  };

  const tryVerifyAndInstantiate = async (entry, isDefaultBundledPrimary) => {
    const verified = await tryVerifyCandidate(entry, isDefaultBundledPrimary);
    const instance = await instantiateVerifiedKernelModule({
      verified,
      currentActive,
      kernelId,
      instantiateKernel,
    });
    return { verified, instance };
  };

  let primaryError = null;
  const primaryIsDefaultBundled = normalizeBootArtifactPath(selectedEntry.linux) === BOOT_DEFAULT_KERNEL_PATH;
  const preCheckMinSeq = Math.max(
    Number(activeTrust?.min_release_seq ?? 0),
    Number(activeSecurityState?.min_release_seq ?? 0),
  );
  const incomingReleaseSeq = release ? extractReleaseSeq(release) : null;
  // Allow verifying a blocked default bundled entry when dual-PQC trust + release are present
  // and either `release.release_seq` is strictly newer OR unsequenced (so descriptor-only
  // `effectiveKernelReleaseSeq` is checked consistently with Rust).
  const eligibleForSignedUpgradeRefresh = primaryBlocked
    && primaryIsDefaultBundled
    && Boolean(activeTrust && release)
    && (
      incomingReleaseSeq === null
      || canRefreshExhaustedEntryForSignedUpgrade(state, primaryQid, incomingReleaseSeq, preCheckMinSeq)
    );

  if (!primaryBlocked || eligibleForSignedUpgradeRefresh) {
    let refreshedBeforeInstantiate = false;
    let verifiedPrimary = null;
    try {
      verifiedPrimary = await tryVerifyCandidate(selectedEntry, primaryIsDefaultBundled);
      if (eligibleForSignedUpgradeRefresh) {
        const postVerifyMinSeq = Math.max(
          Number(activeTrust?.min_release_seq ?? 0),
          Number(activeSecurityState?.min_release_seq ?? 0),
        );
        const verifiedSeq = effectiveKernelReleaseSeq(verifiedPrimary.descriptor) ?? incomingReleaseSeq;
        if (
          !activeTrust
          || !verifiedPrimary.signers
          || verifiedPrimary.location?.kind !== 'bundled'
          || !canRefreshExhaustedEntryForSignedUpgrade(state, primaryQid, verifiedSeq, postVerifyMinSeq)
        ) {
          throw stage0Error('Primary boot entry tries exhausted (marked bad).', {
            errno: 'EACCES',
            kind: 'not_bootable',
          });
        }
        const refreshed = refreshExhaustedEntryForSignedUpgrade(
          state,
          primaryQid,
          verifiedSeq,
          postVerifyMinSeq,
          nowSec,
        );
        state = refreshed.bootState;
        refreshedBeforeInstantiate = refreshed.refreshed;
        if (refreshed.refreshed && typeof persistBootState === 'function') {
          await persistBootState(state);
        }
      }
      const instance = await instantiateVerifiedKernelModule({
        verified: verifiedPrimary,
        currentActive,
        kernelId,
        instantiateKernel,
      });
      return {
        ok: true,
        entry: selectedEntry,
        qualifiedId: primaryQid,
        verified: verifiedPrimary,
        instance,
        fallbackUsed: false,
        fallbackFrom: null,
        fallbackReason: null,
        bootState: state,
      };
    } catch (err) {
      primaryError = err;
      if (explicitSelection) {
        return {
          ok: false,
          entry: selectedEntry,
          qualifiedId: primaryQid,
          error: err,
          errno: err?.errno || 'EACCES',
          failureKind: err?.stage0FailureKind || 'kernel_verify_failed',
          bootState: state,
        };
      }
      if (!primaryBlocked || refreshedBeforeInstantiate) {
        const authenticatedSeq = verifiedPrimary?.signers ? verifiedPrimary.releaseSeq : null;
        const trackedSeq = authenticatedSeq ?? resolveCandidateReleaseSeq(selectedEntry, null, state, null);
        state = recordUnblessedBootFailure(state, primaryQid, trackedSeq, nowSec);
      } else if (state.entries[primaryQid]) {
        state.entries[primaryQid].status = 'bad';
        state.entries[primaryQid].tries_left = 0;
        state.entries[primaryQid].updated_at_sec = nowSec;
      }
      if (typeof persistBootState === 'function') {
        await persistBootState(state);
      }
    }
  } else {
    primaryError = stage0Error('Primary boot entry tries exhausted (marked bad).', {
      errno: 'EACCES',
      kind: 'not_bootable',
    });
    if (state.entries[primaryQid]) {
      state.entries[primaryQid].status = 'bad';
      state.entries[primaryQid].tries_left = 0;
      state.entries[primaryQid].updated_at_sec = nowSec;
      if (typeof persistBootState === 'function') {
        await persistBootState(state);
      }
    }
  }

  // Automatic same-source fallback (Tier 1: blessed Good, Tier 2: untracked).
  const fallbackCandidates = orderSameSourceFallbackEntries(allEntries, selectedEntry, state);
  const fallbackReason = primaryError?.message || 'primary kernel verification or instantiation failed';
  for (const cand of fallbackCandidates) {
    try {
      const { verified, instance } = await tryVerifyAndInstantiate(cand, false);
      return {
        ok: true,
        entry: cand,
        qualifiedId: entryQualifiedId(cand),
        verified,
        instance,
        fallbackUsed: true,
        fallbackFrom: primaryQid,
        fallbackReason,
        bootState: state,
      };
    } catch {
      // Try next eligible same-source fallback candidate.
    }
  }

  return {
    ok: false,
    entry: selectedEntry,
    qualifiedId: primaryQid,
    error: primaryError,
    errno: primaryError?.errno || 'EACCES',
    failureKind: primaryError?.stage0FailureKind || 'kernel_verify_failed',
    bootState: state,
  };
}

export async function fallbackAfterStage1BootFailure({
  failedEntry,
  allEntries = [],
  reason = 'Stage 1 boot failed before blessing',
  bootState = null,
  alreadyDecremented = true,
  securityState = null,
  trust = null,
  release = null,
  pqc = null,
  readKernelBundle,
  bundledWasmBytes = null,
  bundledJsBytes = null,
  bundledWasmPinSha384 = null,
  bundledJsPinSha384 = null,
  allowUnsignedDev = false,
  readStagedAsset = null,
  requireStandardKernelExports = true,
  currentActive = null,
  kernelId = '',
  instantiateKernel = null,
  persistBootState = null,
  recheckTrustBeforeActivate = null,
  nowSec = Math.floor(Date.now() / 1000),
  cryptoApi = globalThis.crypto,
}) {
  const failedQid = entryQualifiedId(failedEntry);
  let activeTrust = trust;
  let activeSecurityState = securityState;
  let state = recordUnblessedBootFailure(
    bootState,
    failedQid,
    resolveCandidateReleaseSeq(failedEntry, null, bootState, null),
    nowSec,
    { alreadyDecremented },
  );
  if (typeof persistBootState === 'function') {
    await persistBootState(state);
  }
  const candidates = orderSameSourceFallbackEntries(allEntries, failedEntry, state);
  for (const cand of candidates) {
    try {
      const linuxPath = normalizeBootArtifactPath(cand.linux);
      const bundle = await readKernelBundle(cand, linuxPath);
      let verified = await verifyKernelCandidateBeforeCompile({
        entry: cand,
        bundle,
        trust: activeTrust,
        securityState: activeSecurityState,
        release,
        pqc,
        bootState: state,
        bundledWasmBytes,
        bundledJsBytes,
        bundledWasmPinSha384,
        bundledJsPinSha384,
        isDefaultBundledPrimary: false,
        allowUnsignedDev,
        readStagedAsset,
        requireStandardKernelExports,
        nowSec,
        cryptoApi,
      });
      if (typeof recheckTrustBeforeActivate === 'function') {
        const fresh = await recheckTrustBeforeActivate({
          trust: activeTrust,
          securityState: activeSecurityState,
          verified,
        });
        if (fresh && fresh.changed) {
          activeTrust = fresh.trust ?? null;
          activeSecurityState = fresh.securityState ?? activeSecurityState;
          verified = await verifyKernelCandidateBeforeCompile({
            entry: cand,
            bundle,
            trust: activeTrust,
            securityState: activeSecurityState,
            release,
            pqc: fresh.pqc ?? pqc,
            bootState: state,
            bundledWasmBytes,
            bundledJsBytes,
            bundledWasmPinSha384,
            bundledJsPinSha384,
            isDefaultBundledPrimary: false,
            allowUnsignedDev: fresh.allowUnsignedDev ?? (allowUnsignedDev && !activeTrust),
            readStagedAsset,
            requireStandardKernelExports,
            nowSec,
            cryptoApi,
          });
        }
      }
      const instance = await instantiateVerifiedKernelModule({
        verified,
        currentActive,
        kernelId,
        instantiateKernel,
      });
      return {
        ok: true,
        entry: cand,
        qualifiedId: entryQualifiedId(cand),
        verified,
        instance,
        fallbackUsed: true,
        fallbackFrom: failedQid,
        fallbackReason: reason,
        bootState: state,
      };
    } catch {
      // Try next eligible same-source fallback candidate.
    }
  }
  return {
    ok: false,
    entry: failedEntry,
    qualifiedId: failedQid,
    reason,
    bootState: state,
  };
}
