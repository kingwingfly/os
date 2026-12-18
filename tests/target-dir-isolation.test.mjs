// Automated regression guard for the unified Cargo target-dir layout (`<TARGET_DIR>/os/*`).
// Verifies that zero compiled outputs, Worker bundles, `cf` state/outputs, dev secrets, or build
// caches target the repository working tree or `$HOME/.cache`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, rmSync, mkdtempSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import {
  REPO_ROOT,
  abiCheckDir,
  cargoTargetDir,
  cfCacheDir,
  cfConfigDir,
  cfDir,
  cfDryRunDir,
  cfLogsDir,
  cfStateDir,
  cfWorkspaceDir,
  defaultDistDir,
  devDir,
  osOutDir,
  prepareCfWorkspace,
  shellCacheDir,
  testWasmDir,
  workerOutDir,
} from '../scripts/paths.mjs';
import cloudflareConfig from '../cloudflare.config.ts';
import wranglerConfig from '../wrangler.config.ts';

function isWithin(parent, child) {
  const rel = relative(resolve(parent), resolve(child));
  return rel === '' || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel));
}

async function listFilesRecursive(dir, out = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      await listFilesRecursive(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

test('all unified OS output paths resolve strictly inside <TARGET_DIR>/os and outside repo & $HOME/.cache', () => {
  const targetDir = cargoTargetDir();
  const osRoot = osOutDir();
  const homeCache = join(homedir(), '.cache');
  const allowInRepo = process.env.OS_ALLOW_IN_REPO_TARGET === '1';

  assert.ok(isAbsolute(targetDir), `cargoTargetDir must be absolute: ${targetDir}`);
  assert.equal(osRoot, join(targetDir, 'os'));

  const resolvedPaths = {
    dist: defaultDistDir(),
    worker: workerOutDir(),
    cf: cfDir(),
    cfWorkspace: cfWorkspaceDir(),
    cfDryRun: cfDryRunDir(),
    cfState: cfStateDir(),
    cfLogs: cfLogsDir(),
    cfConfig: cfConfigDir(),
    cfCache: cfCacheDir(),
    dev: devDir(),
    shellCache: shellCacheDir(),
    testWasm: testWasmDir(),
    abiCheck: abiCheckDir(),
  };

  for (const [label, p] of Object.entries(resolvedPaths)) {
    assert.ok(isAbsolute(p), `${label} must be absolute: ${p}`);
    if (label !== 'dist' || !process.env.OS_DIST_DIR) {
      assert.ok(isWithin(osRoot, p), `${label} (${p}) must live inside ${osRoot}`);
    }
    assert.ok(!isWithin(homeCache, p), `${label} (${p}) must never live inside ${homeCache}`);
    assert.ok(!isWithin(join(REPO_ROOT, 'dist'), p), `${label} (${p}) must never target <repo>/dist`);
    assert.ok(!isWithin(join(REPO_ROOT, 'crates/worker/build'), p), `${label} (${p}) must never target <repo>/crates/worker/build`);
    assert.ok(!isWithin(join(REPO_ROOT, '.wrangler'), p), `${label} (${p}) must never target <repo>/.wrangler`);
    assert.ok(!isWithin(join(REPO_ROOT, '.cloudflare'), p), `${label} (${p}) must never target <repo>/.cloudflare`);
    assert.ok(!isWithin(join(REPO_ROOT, '.cf'), p), `${label} (${p}) must never target <repo>/.cf`);
    if (!allowInRepo && (label !== 'dist' || !process.env.OS_DIST_DIR)) {
      assert.ok(!isWithin(REPO_ROOT, p), `${label} (${p}) must live outside repo root ${REPO_ROOT}`);
    }
  }
});

test('cloudflare.config.ts and wrangler.config.ts default to unified <TARGET_DIR>/os/{dist,worker/entry.js} paths', () => {
  for (const mode of [undefined, 'conformance']) {
    const cf = cloudflareConfig({ isPreview: false, mode });
    const wr = wranglerConfig({ isPreview: false, mode });
    assert.equal(cf.worker.entrypoint, join(workerOutDir(), 'entry.js'));
    assert.equal(wr.assetsDirectory, defaultDistDir());
    assert.notEqual(cf.worker.entrypoint, './crates/worker/entry.js');
    assert.notEqual(wr.assetsDirectory, './dist');
  }
});

test('obsolete JS build/setup/deploy scripts, legacy wrangler.toml, and forbidden in-repo outputs are absent', () => {
  for (const obsolete of [
    'scripts/build.mjs',
    'scripts/build-shell.mjs',
    'scripts/setup.mjs',
    'scripts/deploy.mjs',
    'wrangler.toml',
  ]) {
    assert.ok(!existsSync(join(REPO_ROOT, obsolete)), `obsolete file must be deleted: ${obsolete}`);
  }
  for (const forbidden of ['crates/worker/build', '.wrangler', '.cloudflare', '.cf']) {
    assert.ok(!existsSync(join(REPO_ROOT, forbidden)), `repo must not contain ${forbidden}`);
  }
});

test('zero hardcoded /home/ai/target, ~/.cache/os/build, or active crates/worker/build references remain', async () => {
  const scanRoots = ['scripts', 'xtask/src', 'tests', 'web'];
  const allowedWorkerBuildGuardFiles = new Set([
    'tests/target-dir-isolation.test.mjs',
    'xtask/src/paths.rs',
    'xtask/src/worker.rs',
    'xtask/src/deploy.rs',
  ]);
  const violations = [];

  for (const dir of scanRoots) {
    for (const file of await listFilesRecursive(join(REPO_ROOT, dir))) {
      const rel = relative(REPO_ROOT, file).split(sep).join('/');
      if (rel === 'tests/target-dir-isolation.test.mjs') continue;
      const src = await readFile(file, 'utf8');

      if (src.includes('/home/ai/target')) {
        violations.push(`${rel}: hardcoded /home/ai/target`);
      }
      if (src.includes('.cache/os/build')) {
        violations.push(`${rel}: forbidden ~/.cache/os/build reference`);
      }
      if (src.includes('crates/worker/build') && !allowedWorkerBuildGuardFiles.has(rel)) {
        violations.push(`${rel}: forbidden crates/worker/build reference`);
      }
      if (rel.startsWith('tests/') && src.includes('os-wasm-node-')) {
        violations.push(`${rel}: legacy /tmp/os-wasm-node-* harness reference`);
      }
    }
  }

  assert.deepEqual(violations, [], `target-dir isolation violations:\n${violations.join('\n')}`);
});

test('cloudflare.config.ts disables workers.dev & preview URLs and uses durable-object container scheduling', () => {
  for (const mode of [undefined, 'staging', 'conformance', 'oci-e2e']) {
    const cf = cloudflareConfig({ isPreview: false, mode });
    assert.equal(cf.worker.workersDev, false, `workersDev must be false in mode ${String(mode)}`);
    assert.equal(cf.worker.previewUrls, false, `previewUrls must be false in mode ${String(mode)}`);
    assert.equal(cf.worker.exports.JobRunner.container, undefined, 'legacy JobRunner must stay container-less');
    assert.equal(cf.worker.exports.ModuleCompiler.container, undefined, 'legacy ModuleCompiler must stay container-less');
    for (const container of cf.containers ?? []) {
      assert.equal(
        container.schedulingPolicy,
        'durable-object',
        `container ${container.name} must use durable-object scheduling (zero legacy scheduling)`,
      );
      assert.equal(container.image, undefined, `container ${container.name} must use named images, not legacy image`);
      assert.ok(container.images && Object.keys(container.images).length > 0, `container ${container.name} must declare images`);
    }
  }
});

test('prepareCfWorkspace rejects in-repo directories and stages isolated config wrappers outside repo', async () => {
  assert.throws(() => prepareCfWorkspace(REPO_ROOT), /overlapping repository root/);
  assert.throws(() => prepareCfWorkspace(join(REPO_ROOT, 'sub-cf-workspace')), /inside repository root/);
  const scratch = mkdtempSync(join(tmpdir(), 'os-cf-ws-test-'));
  try {
    const ws = prepareCfWorkspace(join(scratch, 'ws'));
    assert.ok(existsSync(join(ws, 'package.json')));
    assert.ok(existsSync(join(ws, 'cloudflare.config.ts')));
    assert.ok(existsSync(join(ws, 'wrangler.config.ts')));
    const cfShim = await readFile(join(ws, 'cloudflare.config.ts'), 'utf8');
    assert.match(cfShim, /export \{ default \} from "file:\/\//);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test('scripts/paths.mjs rejects in-repo and $HOME/.cache targets consistently with Rust paths.rs', async () => {
  const { validateIsolatedDefaultDir } = await import('../scripts/paths.mjs');
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, 'target/os/dist')), /inside repository root/);
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, 'dist'), { isOverride: true }), /forbidden in-repo/);
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, '.wrangler'), { isOverride: true }), /forbidden in-repo/);
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, '.cloudflare'), { isOverride: true }), /forbidden in-repo/);
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, '.cf'), { isOverride: true }), /forbidden in-repo/);
  assert.throws(() => validateIsolatedDefaultDir(REPO_ROOT, { isOverride: true }), /overlapping repository root/);
  assert.throws(() => validateIsolatedDefaultDir(join(homedir(), '.cache/os/build')), /\$HOME\/\.cache/);
});
