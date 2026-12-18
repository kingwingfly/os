// Shared `os-client-kernel` Node.js `wasm-bindgen` loader for unit/integration tests.
// Shares a single content-addressed cache under `<TARGET_DIR>/os/test-wasm/` across
// parallel test workers (zero `/tmp` copies, zero hardcoded user target paths, zero
// `CARGO_PROFILE_DEV_DEBUG` profile-splitting overrides, zero TOCTOU race).
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { REPO_ROOT, cargoTargetDir, testWasmDir } from '../scripts/paths.mjs';

let cachedModule = null;
const STALE_CACHE_AGE_MS = 60 * 60 * 1000;

export function loadClientKernelWasm() {
  if (cachedModule) return cachedModule;

  const targetDir = cargoTargetDir();
  const cargo = process.env.CARGO || 'cargo';
  const jobs = process.env.OS_CARGO_JOBS || '2';

  execFileSync(
    cargo,
    ['build', '--quiet', '--locked', '-j', jobs, '-p', 'os-client-kernel', '--target', 'wasm32-unknown-unknown'],
    { cwd: REPO_ROOT, stdio: 'inherit' },
  );

  // Snapshot the exact compiled WASM bytes into memory once so hashing and wasm-bindgen
  // operate on identical immutable bytes even under concurrent rebuilds.
  const wasmPath = join(targetDir, 'wasm32-unknown-unknown/debug/os_client_kernel.wasm');
  const wasmBytes = readFileSync(wasmPath);
  const wasmHash = createHash('sha256').update(wasmBytes).digest('hex').slice(0, 16);

  const cacheRoot = testWasmDir();
  mkdirSync(cacheRoot, { recursive: true });
  const finalDir = join(cacheRoot, `client-kernel-${wasmHash}`);
  const readyMarker = join(finalDir, '.ready');

  if (!existsSync(readyMarker)) {
    const stagingDir = join(cacheRoot, `.staging-${process.pid}-${randomBytes(4).toString('hex')}`);
    mkdirSync(stagingDir, { recursive: true });
    try {
      const snapshotWasm = join(stagingDir, 'input.wasm');
      writeFileSync(snapshotWasm, wasmBytes);
      writeFileSync(join(stagingDir, 'package.json'), '{"type":"commonjs"}\n');
      execFileSync(
        'wasm-bindgen',
        [
          '--target', 'nodejs',
          '--no-typescript',
          '--out-dir', stagingDir,
          '--out-name', 'client_kernel',
          snapshotWasm,
        ],
        { cwd: REPO_ROOT, stdio: 'inherit' },
      );
      rmSync(snapshotWasm, { force: true });
      writeFileSync(join(stagingDir, '.ready'), `${wasmHash}\n`);
      try {
        renameSync(stagingDir, finalDir);
      } catch (err) {
        if (!existsSync(readyMarker)) throw err;
      }
    } finally {
      try { rmSync(stagingDir, { recursive: true, force: true }); } catch {}
    }

    // Best-effort prune of only genuinely stale caches (>1h old) so concurrent worktrees
    // or overlapping test runs sharing `<TARGET_DIR>` never delete each other's active cache.
    const cutoff = Date.now() - STALE_CACHE_AGE_MS;
    try {
      for (const name of readdirSync(cacheRoot)) {
        if (name.startsWith('client-kernel-') && name !== `client-kernel-${wasmHash}`) {
          const entryPath = join(cacheRoot, name);
          try {
            if (statSync(entryPath).mtimeMs < cutoff) {
              rmSync(entryPath, { recursive: true, force: true });
            }
          } catch {}
        }
      }
    } catch {}
  }

  const require = createRequire(import.meta.url);
  cachedModule = require(join(finalDir, 'client_kernel.js'));
  return cachedModule;
}
