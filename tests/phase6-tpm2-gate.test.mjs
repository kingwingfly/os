import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BROWSER_VAULT_ATTESTATION,
  ML_DSA_87_PK_BYTES,
  ML_KEM_1024_PK_BYTES,
  VAULT_BUNDLE_BYTES,
  createVaultHost,
} from '../web/kernel/vault-host.js';
import {
  FORBIDDEN_WASM_GUI_RE,
  FORBIDDEN_WASM_NATIVE_NET_DB_RE,
  FORBIDDEN_WASM_TPM2_RE,
  WASM_TPM2_ISOLATION_CHECKS,
  checkPqcDependencyIsolation,
  checkWasmAssetSizes,
  checkWasmTpm2DependencyIsolation,
  findForbiddenNativeGuiCrates,
  findForbiddenNativeNetDbCrates,
  findForbiddenNativeTpm2Crates,
  parseCargoTreeDepthEntries,
} from '../scripts/conformance/check-browser.mjs';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(HERE, '..');

function b64urlOf(byteLen, fillByte) {
  return Buffer.from(new Uint8Array(byteLen).fill(fillByte)).toString('base64url');
}

test('vault-host.js exposes honest software-vault attestation (has_tpm2: false) when locked and unlocked', async () => {
  assert.deepEqual(BROWSER_VAULT_ATTESTATION, {
    has_tpm2: false,
    backend: 'software-vault',
  });
  assert.equal(Object.isFrozen(BROWSER_VAULT_ATTESTATION), true);

  const host = createVaultHost({
    requirePortalGrant: false,
    BroadcastChannel: class NoopBroadcastChannel {
      postMessage() {}
      close() {}
    },
    loadPqcAuth: async () => ({
      wasm_unwrap_and_verify_user_bundle_bytes: () => new Uint8Array(VAULT_BUNDLE_BYTES).fill(0x5a),
    }),
  });

  try {
    // Locked vault_status reports honest non-TPM2 software-vault attestation.
    const lockedStatus = await host.handleRpc('vault_status', {});
    assert.equal(lockedStatus.unlocked, false);
    assert.deepEqual(lockedStatus.attestation, {
      has_tpm2: false,
      backend: 'software-vault',
    });

    // Mutating the returned attestation object must not poison subsequent status replies.
    lockedStatus.attestation.has_tpm2 = true;
    lockedStatus.attestation.backend = 'spoofed-tpm2';
    const freshLockedStatus = await host.handleRpc('vault_status', {});
    assert.deepEqual(freshLockedStatus.attestation, {
      has_tpm2: false,
      backend: 'software-vault',
    });

    // Unlocked vault_status must continue reporting honest software-vault attestation (never spoofing TPM2).
    const unlockReply = await host.handleRpc('vault_unwrap_and_install', {
      password: 'phase6-test-password',
      userId: 'u_phase6_vault_attest',
      kdfParamsJson: '{}',
      pwWrappedJson: '{}',
      keyVersion: 1,
      expectedKemPkB64: b64urlOf(ML_KEM_1024_PK_BYTES, 0x11),
      expectedDsaPkB64: b64urlOf(ML_DSA_87_PK_BYTES, 0x22),
      persistReload: false,
    });
    assert.equal(unlockReply.unlocked, true);
    assert.deepEqual(unlockReply.attestation, {
      has_tpm2: false,
      backend: 'software-vault',
    });

    const unlockedStatus = await host.handleRpc('vault_status', {});
    assert.equal(unlockedStatus.unlocked, true);
    assert.equal(unlockedStatus.userId, 'u_phase6_vault_attest');
    assert.deepEqual(unlockedStatus.attestation, {
      has_tpm2: false,
      backend: 'software-vault',
    });

    const lockedAgain = await host.handleRpc('vault_lock', { wipeIdb: false, broadcast: false });
    assert.equal(lockedAgain.unlocked, false);
    assert.deepEqual(lockedAgain.attestation, {
      has_tpm2: false,
      backend: 'software-vault',
    });
  } finally {
    host.close();
  }
});

test('check-browser.mjs native-TPM2 ban regex and depth-aware workspace matcher enforce strict isolation', () => {
  const bannedNames = [
    'os-tpm2',
    'OS-TPM2',
    'tss-esapi',
    'tss-esapi-sys',
    'TSS-ESAPI-SYS',
    'tpm2',
    'tpm2-tss',
    'tpm2-protocol',
    'tpm-protocol',
    'tcti',
    'tcti-device',
    'TCTI-swtpm',
  ];
  for (const name of bannedNames) {
    assert.equal(
      FORBIDDEN_WASM_TPM2_RE.test(name),
      true,
      `expected native TPM2 crate '${name}' to match FORBIDDEN_WASM_TPM2_RE`,
    );
  }

  const allowedNames = [
    'os-abi',
    'os-client-kernel',
    'os-utilities',
    'os-services',
    'os-vfs',
    'os-varlink',
    'pqc-auth',
    'sha2',
    'zeroize',
  ];
  for (const name of allowedNames) {
    assert.equal(
      FORBIDDEN_WASM_TPM2_RE.test(name),
      false,
      `expected WASM-safe crate '${name}' not to match FORBIDDEN_WASM_TPM2_RE`,
    );
  }

  // Workspace tree with native-only `os-tpm2` at depth 0 ONLY (zero wasm32 dependency edges) passes.
  const cleanWorkspaceTree = parseCargoTreeDepthEntries([
    '0os-client-kernel v0.1.0 (/repo/crates/client-kernel)',
    '1os-abi v0.1.0 (/repo/crates/abi)',
    '0os-native v0.1.0 (/repo/crates/os-native)',
    '1os-abi v0.1.0 (/repo/crates/abi)',
    '0os-tpm2 v0.1.0 (/repo/crates/os-tpm2)',
    '1os-abi v0.1.0 (/repo/crates/abi)',
  ].join('\n'));
  assert.deepEqual(
    findForbiddenNativeTpm2Crates(cleanWorkspaceTree, { allowWorkspaceRootOsTpm2: true }),
    [],
  );

  // Without `allowWorkspaceRootOsTpm2` (shipped WASM crate trees), even depth-0 `os-tpm2` fails.
  assert.deepEqual(
    findForbiddenNativeTpm2Crates(cleanWorkspaceTree, { allowWorkspaceRootOsTpm2: false }),
    ['os-tpm2'],
  );

  // Any dependency edge (`depth >= 1`) to `os-tpm2` MUST fail even on `--workspace`.
  const leakedOsTpm2Tree = parseCargoTreeDepthEntries([
    '0os-native v0.1.0 (/repo/crates/os-native)',
    '1os-tpm2 v0.1.0 (/repo/crates/os-tpm2)',
    '0os-client-kernel v0.1.0 (/repo/crates/client-kernel)',
    '1os-abi v0.1.0 (/repo/crates/abi)',
  ].join('\n'));
  assert.deepEqual(
    findForbiddenNativeTpm2Crates(leakedOsTpm2Tree, { allowWorkspaceRootOsTpm2: true }),
    ['os-tpm2'],
  );

  // Any third-party native TPM2 crate (`tss-esapi`, `tcti-device`, `tpm-protocol`, etc.) MUST fail
  // at any depth.
  const leakedThirdPartyTree = parseCargoTreeDepthEntries([
    '0os-utilities v0.1.0 (/repo/crates/utilities)',
    '1tss-esapi v7.5.1',
    '2tss-esapi-sys v0.5.0',
    '1tcti-device v0.1.0',
    '1tpm-protocol v0.2.0',
  ].join('\n'));
  assert.deepEqual(
    findForbiddenNativeTpm2Crates(leakedThirdPartyTree, { allowWorkspaceRootOsTpm2: true }),
    ['tcti-device', 'tpm-protocol', 'tss-esapi', 'tss-esapi-sys'],
  );

  // Verify the configured gate checks cover both wasm32 targets and shipped crates.
  const specs = WASM_TPM2_ISOLATION_CHECKS.map(c => c.args.join(' '));
  assert.ok(specs.includes('--workspace --target wasm32-unknown-unknown'));
  assert.ok(specs.includes('--workspace --target wasm32-wasip1'));
  assert.ok(specs.some(s => s.includes('--target wasm32-unknown-unknown') && s.includes('-p os-client-kernel')));
  assert.ok(specs.some(s => s.includes('--target wasm32-wasip1') && s.includes('-p os-utilities')));
  assert.ok(specs.some(s => s.includes('--target wasm32-wasip1') && s.includes('-p os-services')));
});

test('check-browser.mjs isolation gate functions and --require-dist behavior pass cleanly', async () => {
  const tpm2Result = checkWasmTpm2DependencyIsolation();
  assert.equal(tpm2Result.checked, WASM_TPM2_ISOLATION_CHECKS.length);

  await checkPqcDependencyIsolation();

  const missingDistDir = join(REPO_ROOT, '.nonexistent-dist-phase6-check');
  const skipped = await checkWasmAssetSizes({ distDir: missingDistDir, requireDist: false });
  assert.equal(skipped.skipped, true);
  assert.equal(skipped.reason, 'dist-missing');

  await assert.rejects(
    () => checkWasmAssetSizes({ distDir: missingDistDir, requireDist: true }),
    /WASM size gate failed/,
  );
});

test('node scripts/conformance/check-browser.mjs executes and passes end-to-end', () => {
  const out = execFileSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/conformance/check-browser.mjs')],
    { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 16 << 20 },
  );
  assert.match(out, /native-tpm2=0/);
  assert.match(out, /native-gui=0/);
  assert.match(out, /native-net-db=0/);
  assert.match(out, /aws-lc-sys=0/);
  assert.match(out, /ed25519=0/);
});

test('check-browser.mjs native-GUI ban regex enforces strict WASM isolation (#148)', () => {
  for (const name of ['os-native-gui', 'tao', 'wry', 'wgpu', 'softbuffer', 'winit', 'gtk4', 'gdk4', 'webkit2gtk', 'javascriptcore']) {
    assert.equal(FORBIDDEN_WASM_GUI_RE.test(name), true, `expected '${name}' to match FORBIDDEN_WASM_GUI_RE`);
  }
  for (const name of ['os-gui-proto', 'os-client-kernel', 'os-services', 'os-native']) {
    assert.equal(FORBIDDEN_WASM_GUI_RE.test(name), false, `expected '${name}' not to match FORBIDDEN_WASM_GUI_RE`);
  }
  const cleanTree = parseCargoTreeDepthEntries([
    '0os-native-gui v0.1.0 (/repo/crates/os-native-gui)',
    '0os-client-kernel v0.1.0 (/repo/crates/client-kernel)',
    '1os-gui-proto v0.1.0 (/repo/crates/gui-proto)',
  ].join('\n'));
  assert.deepEqual(findForbiddenNativeGuiCrates(cleanTree, { allowWorkspaceRootOsNativeGui: true }), []);
  assert.deepEqual(findForbiddenNativeGuiCrates(cleanTree, { allowWorkspaceRootOsNativeGui: false }), ['os-native-gui']);
  const leakedTree = parseCargoTreeDepthEntries([
    '0os-native v0.1.0 (/repo/crates/os-native)',
    '1wgpu v25.0.0',
    '1wry v0.50.0',
  ].join('\n'));
  assert.deepEqual(findForbiddenNativeGuiCrates(leakedTree, { allowWorkspaceRootOsNativeGui: true }), ['wgpu', 'wry']);
});

test('check-browser.mjs native net/db ban regex enforces strict WASM isolation', () => {
  for (const name of [
    'rusqlite',
    'libsqlite3-sys',
    'hyper',
    'hyper-util',
    'http-body-util',
    'tungstenite',
    'tokio-tungstenite',
    'tonic',
    'tonic-prost',
    'prost',
    'h2',
  ]) {
    assert.equal(FORBIDDEN_WASM_NATIVE_NET_DB_RE.test(name), true, `expected '${name}' to match FORBIDDEN_WASM_NATIVE_NET_DB_RE`);
  }
  for (const name of ['os-cowfs', 'os-client-kernel', 'os-abi', 'serde', 'url']) {
    assert.equal(FORBIDDEN_WASM_NATIVE_NET_DB_RE.test(name), false, `expected '${name}' not to match FORBIDDEN_WASM_NATIVE_NET_DB_RE`);
  }
  const leakedTree = parseCargoTreeDepthEntries([
    '0os-cowfs v0.1.0 (/repo/crates/cowfs)',
    '1rusqlite v0.44.0',
    '1tonic v0.14.11',
  ].join('\n'));
  assert.deepEqual(findForbiddenNativeNetDbCrates(leakedTree), ['rusqlite', 'tonic']);
});
