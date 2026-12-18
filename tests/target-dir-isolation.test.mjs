// Automated regression guard for the unified Cargo target-dir layout (`<TARGET_DIR>/os/*`).
// Verifies that zero compiled outputs, Worker bundles, Wrangler state, dev secrets, or build
// caches target the repository working tree or `$HOME/.cache`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import {
  REPO_ROOT,
  abiCheckDir,
  cargoTargetDir,
  defaultDistDir,
  devDir,
  osOutDir,
  shellCacheDir,
  testWasmDir,
  workerOutDir,
  wranglerConfigPath,
  wranglerDir,
  wranglerLogsDir,
  wranglerStateDir,
} from '../scripts/paths.mjs';
import { conformanceConfig } from '../scripts/conformance/fixtures.mjs';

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
    wrangler: wranglerDir(),
    wranglerConfig: wranglerConfigPath(),
    wranglerState: wranglerStateDir(),
    wranglerLogs: wranglerLogsDir(),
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
    if (!allowInRepo && (label !== 'dist' || !process.env.OS_DIST_DIR)) {
      assert.ok(!isWithin(REPO_ROOT, p), `${label} (${p}) must live outside repo root ${REPO_ROOT}`);
    }
  }
});

test('conformanceConfig defaults to unified <TARGET_DIR>/os/{dist,worker/entry.js} paths', async () => {
  const template = await readFile(join(REPO_ROOT, 'wrangler.toml'), 'utf8');
  const rendered = conformanceConfig(template, REPO_ROOT);
  assert.ok(rendered.includes(`directory = ${JSON.stringify(defaultDistDir())}`), 'conformanceConfig must point assets.directory to defaultDistDir()');
  assert.ok(rendered.includes(`main = ${JSON.stringify(join(workerOutDir(), 'entry.js'))}`), 'conformanceConfig must point main to workerOutDir()/entry.js');
  assert.ok(!rendered.includes('directory = "./dist"'));
});

test('obsolete JS build/setup/deploy scripts and forbidden in-repo build outputs are absent', () => {
  for (const obsolete of [
    'scripts/build.mjs',
    'scripts/build-shell.mjs',
    'scripts/setup.mjs',
    'scripts/deploy.mjs',
  ]) {
    assert.ok(!existsSync(join(REPO_ROOT, obsolete)), `obsolete script must be deleted: ${obsolete}`);
  }
  assert.ok(!existsSync(join(REPO_ROOT, 'crates/worker/build')), 'repo must not contain crates/worker/build');
  assert.ok(!existsSync(join(REPO_ROOT, '.wrangler')), 'repo must not contain .wrangler');
});

test('zero hardcoded /home/ai/target, ~/.cache/os/build, or active crates/worker/build references remain', async () => {
  const scanRoots = ['scripts', 'xtask/src', 'tests', 'web'];
  const allowedWorkerBuildGuardFiles = new Set([
    'tests/target-dir-isolation.test.mjs',
    'xtask/src/paths.rs',
    'xtask/src/worker.rs',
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

test('wrangler.toml disables workers.dev and preview URLs', async () => {
  const toml = await readFile(join(REPO_ROOT, 'wrangler.toml'), 'utf8');
  assert.match(toml, /^workers_dev\s*=\s*false$/m, 'wrangler.toml must set workers_dev = false');
  assert.doesNotMatch(toml, /^workers_dev\s*=\s*true$/m, 'wrangler.toml must not enable workers_dev');
  assert.match(toml, /^preview_urls\s*=\s*false$/m, 'wrangler.toml must keep preview_urls = false');
});

test('scripts/paths.mjs rejects in-repo and $HOME/.cache targets consistently with Rust paths.rs', async () => {
  const { validateIsolatedDefaultDir } = await import('../scripts/paths.mjs');
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, 'target/os/dist')), /inside repository root/);
  assert.throws(() => validateIsolatedDefaultDir(join(REPO_ROOT, 'dist'), { isOverride: true }), /forbidden in-repo/);
  assert.throws(() => validateIsolatedDefaultDir(REPO_ROOT, { isOverride: true }), /overlapping repository root/);
  assert.throws(() => validateIsolatedDefaultDir(join(homedir(), '.cache/os/build')), /\$HOME\/\.cache/);
});
