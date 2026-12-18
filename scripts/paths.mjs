// Single Node.js target-directory resolver mirroring `xtask/src/paths.rs`.
// Strictly resolves `<TARGET_DIR>` from Cargo metadata (`~/.cargo/config.toml` or `CARGO_TARGET_DIR`),
// enforcing the exact same repository and `$HOME/.cache` isolation invariants as `xtask/src/paths.rs`.
import { execFileSync } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

let cachedTargetDir = null;

function resolveExistingPrefix(p) {
  const normalized = resolve(p);
  const tail = [];
  let cursor = normalized;
  for (;;) {
    if (existsSync(cursor)) {
      try {
        return join(realpathSync(cursor), ...tail.reverse());
      } catch {
        return normalized;
      }
    }
    const parent = dirname(cursor);
    if (parent === cursor) return normalized;
    tail.push(cursor.slice(parent.length).replace(/^\/+/, ''));
    cursor = parent;
  }
}

function isWithin(parent, child) {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel));
}

export function validateIsolatedDefaultDir(candidate, { isOverride = false } = {}) {
  const resolved = resolveExistingPrefix(candidate);
  const repo = resolveExistingPrefix(REPO_ROOT);
  if (!isAbsolute(resolved)) {
    throw new Error(`Output directory must be absolute, got: ${resolved}`);
  }
  if (isOverride && (resolved === repo || isWithin(resolved, repo))) {
    throw new Error(`Refusing output override overlapping repository root: ${resolved}`);
  }
  for (const forbidden of [
    ['dist'],
    ['crates', 'worker', 'build'],
    ['.wrangler'],
    ['.dev.vars'],
    ['.local-password'],
  ]) {
    if (isWithin(join(repo, ...forbidden), resolved)) {
      throw new Error(`Refusing forbidden in-repo artifact path: ${resolved}`);
    }
  }
  if (!isOverride && process.env.OS_ALLOW_IN_REPO_TARGET !== '1' && isWithin(repo, resolved)) {
    throw new Error(
      `Default output directory ${resolved} resolves inside repository root ${repo}; configure [build] target-dir in ~/.cargo/config.toml or CARGO_TARGET_DIR outside the repo (or set OS_ALLOW_IN_REPO_TARGET=1).`,
    );
  }
  if (process.env.HOME) {
    const homeCache = resolveExistingPrefix(join(process.env.HOME, '.cache'));
    if (isWithin(homeCache, resolved)) {
      throw new Error(`Refusing output directory inside $HOME/.cache: ${resolved}`);
    }
  }
  return resolve(candidate);
}

export function cargoTargetDir() {
  if (cachedTargetDir) return cachedTargetDir;
  const cargo = process.env.CARGO || 'cargo';
  try {
    const raw = execFileSync(cargo, ['metadata', '--format-version=1', '--no-deps', '--offline'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      maxBuffer: 32 << 20,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const dir = JSON.parse(raw).target_directory;
    if (typeof dir === 'string' && dir.length > 0) {
      cachedTargetDir = isAbsolute(dir) ? resolve(dir) : resolve(REPO_ROOT, dir);
      return cachedTargetDir;
    }
  } catch { /* fall through to explicit CARGO_TARGET_DIR check */ }
  if (process.env.CARGO_TARGET_DIR) {
    cachedTargetDir = resolve(REPO_ROOT, process.env.CARGO_TARGET_DIR);
    return cachedTargetDir;
  }
  throw new Error('Failed to resolve Cargo target_directory via `cargo metadata --format-version=1 --no-deps --offline` and CARGO_TARGET_DIR is unset.');
}

export const osOutDir = () => validateIsolatedDefaultDir(join(cargoTargetDir(), 'os'));
export const defaultDistDir = () => (
  process.env.OS_DIST_DIR
    ? validateIsolatedDefaultDir(resolve(process.env.OS_DIST_DIR), { isOverride: true })
    : validateIsolatedDefaultDir(join(osOutDir(), 'dist'))
);
export const workerOutDir = () => validateIsolatedDefaultDir(join(osOutDir(), 'worker'));
export const wranglerDir = () => validateIsolatedDefaultDir(join(osOutDir(), 'wrangler'));
export const wranglerConfigPath = () => join(wranglerDir(), 'wrangler.toml');
export const wranglerStateDir = () => join(wranglerDir(), 'state');
export const wranglerLogsDir = () => join(wranglerDir(), 'logs');
export const wranglerConfigDir = () => join(wranglerDir(), 'config');
export const wranglerCacheDir = () => join(wranglerDir(), 'cache');
export const devDir = () => validateIsolatedDefaultDir(join(osOutDir(), 'dev'));
export const shellCacheDir = () => (
  process.env.OS_BUILD_CACHE
    ? validateIsolatedDefaultDir(resolve(process.env.OS_BUILD_CACHE), { isOverride: true })
    : validateIsolatedDefaultDir(join(osOutDir(), 'cache', 'shell'))
);
export const testWasmDir = () => validateIsolatedDefaultDir(join(osOutDir(), 'test-wasm'));
export const abiCheckDir = () => validateIsolatedDefaultDir(join(osOutDir(), 'abi-check'));
