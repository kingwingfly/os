import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { rm, mkdir, readFile, writeFile, readdir, stat, realpath, rename } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { resolve, dirname, join, relative, isAbsolute, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { build } from 'esbuild';
import { LOCAL_FORMAT, transformImage } from '../web/kernel/transform.js';
const { values } = parseArgs({ options: { content: { type: 'string' }, 'out-dir': { type: 'string' }, 'web-only': { type: 'boolean' } } });
const caller = process.cwd();
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(caller, values['out-dir'] || join(root, 'dist'));
const webOnly = values['web-only'] === true;
const configPath = values.content && resolve(caller, values.content);
process.chdir(root);
const config = configPath ? JSON.parse(await readFile(configPath, 'utf8')) : {};
const branding = { name: 'OS', subtitle: '', heading: 'Your OS, in the browser.', description: 'A browser OS with processes, a filesystem, accounts, and applications.', ...config.branding };
for (const value of Object.values(branding)) if (typeof value !== 'string') throw new Error('Branding values must be strings');
const games = {};
let assets;
function containsPath(directory, path) {
  const rel = relative(directory, path);
  return rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
}
if (config.assets) {
  assets = await realpath(resolve(dirname(configPath), config.assets));
  if (containsPath(assets, out)) throw new Error('Output directory cannot be inside the content assets directory');
}
for (const [entry, path] of Object.entries(config.games || {})) {
  if (!assets || typeof path !== 'string' || !/^[a-zA-Z0-9_./-]+\.html$/.test(path) || path.startsWith('/') || path.split('/').includes('..')) throw new Error('Game entries must be relative HTML paths inside content assets');
  const actual = await realpath(join(assets, path));
  const rel = relative(assets, actual);
  if (rel.startsWith('..') || isAbsolute(rel) || !(await stat(actual)).isFile()) throw new Error('Game entry escapes the content assets directory');
  Object.defineProperty(games, entry, { value: '/content/' + path, enumerable: true });
}
const run = (command, args) => execFileSync(command, args, { stdio: 'inherit' });
const copy = async (from, to) => writeFile(to, await readFile(from));
const fileSha384 = async relPath => createHash('sha384').update(await readFile(join(out, relPath))).digest('hex');
const fileVersion = async relPath => (await fileSha384(relPath)).slice(0, 16);

const wasmSectionDecoder = new TextDecoder('utf-8', { fatal: true });
function readWasmLebU32(bytes, state) {
  let value = 0;
  let shift = 0;
  for (;;) {
    if (state.at >= bytes.length || shift > 28) throw new Error('Invalid WebAssembly LEB128 u32');
    const byte = bytes[state.at++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value >>> 0;
    shift += 7;
  }
}

// S1: Spec-compliant stripper removing `custom:name`, `producers`, `sourceMappingURL`, and
// DWARF `.debug_*` custom sections from shipped WebAssembly binaries without touching code/data.
function stripWasmCustomSections(bytes) {
  if (bytes.byteLength < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new Error('Expected a valid WebAssembly binary header');
  }
  const kept = [bytes.subarray(0, 8)];
  const state = { at: 8 };
  let removed = 0;
  while (state.at < bytes.length) {
    const secStart = state.at;
    const id = bytes[state.at++];
    const len = readWasmLebU32(bytes, state);
    const bodyStart = state.at;
    const secEnd = bodyStart + len;
    if (secEnd > bytes.length) throw new Error('Truncated WebAssembly section');
    let drop = false;
    if (id === 0) {
      const nameState = { at: bodyStart };
      const nameLen = readWasmLebU32(bytes, nameState);
      if (nameState.at + nameLen <= secEnd) {
        const name = wasmSectionDecoder.decode(bytes.subarray(nameState.at, nameState.at + nameLen));
        if (name === 'name' || name === 'producers' || name === 'sourceMappingURL' || name.startsWith('.debug_')) {
          drop = true;
        }
      }
    }
    if (drop) {
      removed += secEnd - secStart;
    } else {
      kept.push(bytes.subarray(secStart, secEnd));
    }
    state.at = secEnd;
  }
  if (removed === 0) {
    if (!WebAssembly.validate(bytes)) {
      throw new Error('WebAssembly validation failed');
    }
    return bytes;
  }
  const stripped = new Uint8Array(bytes.byteLength - removed);
  let off = 0;
  for (const part of kept) {
    stripped.set(part, off);
    off += part.byteLength;
  }
  if (!WebAssembly.validate(stripped)) {
    throw new Error('WebAssembly validation failed after custom section stripping');
  }
  return stripped;
}

async function stripWasmFile(filePath) {
  const raw = new Uint8Array(await readFile(filePath));
  const stripped = stripWasmCustomSections(raw);
  if (stripped !== raw) {
    await writeFile(filePath, stripped);
  }
}

let resolvedWasmOptCache = undefined;
function resolveWasmOpt() {
  if (resolvedWasmOptCache !== undefined) return resolvedWasmOptCache;
  const candidates = [join(root, 'node_modules/.bin/wasm-opt')];
  try {
    const req = createRequire(import.meta.url);
    candidates.push(req.resolve('binaryen/bin/wasm-opt'));
  } catch { /* check worktree parent or PATH */ }
  try {
    const gitPath = join(root, '.git');
    if (existsSync(gitPath)) {
      const gitText = readFileSync(gitPath, 'utf8').trim();
      const match = /^gitdir:\s*(.+)$/.exec(gitText);
      if (match) {
        const commonParent = resolve(dirname(resolve(root, match[1])), '../..');
        candidates.push(join(commonParent, 'node_modules/.bin/wasm-opt'));
      }
    }
  } catch { /* ignore */ }
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      // npm `binaryen` ships `wasm-opt` as a Node JS script (`#!/usr/bin/env node`).
      let viaNode = false;
      try {
        const head = readFileSync(candidate, 'utf8').slice(0, 64);
        viaNode = head.startsWith('#!') && head.includes('node');
      } catch { /* assume native binary */ }
      resolvedWasmOptCache = { command: viaNode ? process.execPath : candidate, prefixArgs: viaNode ? [candidate] : [] };
      return resolvedWasmOptCache;
    }
  }
  resolvedWasmOptCache = { command: 'wasm-opt', prefixArgs: [] };
  return resolvedWasmOptCache;
}

// Standard WebAssembly 2.0 browser-supported features (avoid `--all-features`, which in
// Binaryen >= 132 enables experimental `compact-imports` (`0x7f`) rejected by V8/browsers).
const WASM_OPT_BROWSER_FEATURES = [
  '--enable-bulk-memory',
  '--enable-sign-ext',
  '--enable-mutable-globals',
  '--enable-nontrapping-float-to-int',
  '--enable-reference-types',
  '--enable-multivalue',
  '--enable-simd',
];

function runWasmOpt(wasmPath, label, optFlags = ['-Oz']) {
  const tool = resolveWasmOpt();
  const args = [
    ...tool.prefixArgs,
    ...optFlags,
    ...WASM_OPT_BROWSER_FEATURES,
    '--strip-debug',
    '--strip-producers',
    '-o',
    wasmPath,
    wasmPath,
  ];
  const res = spawnSync(tool.command, args, { stdio: 'inherit' });
  if (res.error) {
    if (res.error.code === 'ENOENT' && tool.command === 'wasm-opt') return false;
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(`wasm-opt failed on ${label} (status ${res.status})`);
  }
  if (!WebAssembly.validate(readFileSync(wasmPath))) {
    throw new Error(`wasm-opt produced invalid WebAssembly for ${label}`);
  }
  return true;
}
async function copyTree(from, to) {
  await mkdir(to, { recursive: true });
  for (const item of await readdir(from, { withFileTypes: true })) {
    if (item.isSymbolicLink()) throw new Error('Content assets cannot contain symlinks');
    if (item.isDirectory()) await copyTree(join(from, item.name), join(to, item.name));
    else await copy(join(from, item.name), join(to, item.name));
  }
}
const serviceBins = ['supervise', 'init', 'early_init', 'mountd', 'exportd', 'kubelet', 'netd', 'compositor', 'desktop-shell', 'greeter', 'gui-sample-doc', 'gui-sample-pixel', 'osh', 'terminal', 'files', 'mounts', 'settings', 'editor', 'preview', 'present-app', 'sysmon'];
const systemAssets = ['coreutils', 'utilities', 'dash', ...serviceBins.filter(name => name !== 'early_init')]
  .map(name => `/usr/bin/${name}.wasm`);
const previews = [
  ['pdf', 'release', ['preview_pdf']],
  ['archive', 'release', ['preview_archive']],
  ['diagram', 'size', ['preview_diagram']],
  ['code', 'release', ['preview_code_web', 'preview_code_systems', 'preview_code_apps', 'preview_code_scripts']],
];

async function collectRelFiles(base, current = base, outList = []) {
  for (const item of await readdir(current, { withFileTypes: true })) {
    const full = join(current, item.name);
    const rel = relative(base, full).split(sep).join('/');
    if (current === base && (item.name === 'boot' || item.name === 'build-provenance.json')) continue;
    if (item.isSymbolicLink()) throw new Error(`Refusing to modify symlink in output directory: ${rel}`);
    if (item.isDirectory()) await collectRelFiles(base, full, outList);
    else if (item.isFile()) outList.push(rel);
    else throw new Error(`Refusing to modify special file in output directory: ${rel}`);
  }
  return outList;
}
async function pruneEmptyDirs(base, current = base) {
  for (const item of await readdir(current, { withFileTypes: true })) {
    if (current === base && item.name === 'boot') continue;
    if (!item.isDirectory() || item.isSymbolicLink()) continue;
    const full = join(current, item.name);
    await pruneEmptyDirs(base, full);
    const left = await readdir(full);
    if (left.length === 0) await rm(full, { recursive: true, force: true });
  }
}
async function cleanOwnedOutput(dir, keepSet = new Set()) {
  const entries = await readdir(dir, { withFileTypes: true });
  const nonBoot = entries.filter(e => e.name !== 'boot');
  if (nonBoot.length === 0) return;
  const provPath = join(dir, 'build-provenance.json');
  let record;
  try {
    const info = await stat(provPath);
    if (!info.isFile()) throw new Error('not a regular file');
    record = JSON.parse(await readFile(provPath, 'utf8'));
  } catch {
    throw new Error(`Refusing to overwrite non-empty output directory without valid build-provenance.json: ${dir}`);
  }
  if (!record || record.format !== 'os.build' || (record.version !== 1 && record.version !== 2) || !record.files || typeof record.files !== 'object' || Array.isArray(record.files)) {
    throw new Error(`Refusing to overwrite non-empty output directory with invalid build-provenance.json: ${dir}`);
  }
  const existing = await collectRelFiles(dir);
  for (const rel of existing) {
    if (!Object.hasOwn(record.files, rel)) {
      throw new Error(`Refusing to delete unowned file in output directory: ${rel}`);
    }
  }
  await rm(provPath, { force: true });
  for (const rel of existing) {
    if (keepSet.has(rel)) continue;
    await rm(join(dir, rel), { force: true });
  }
  await pruneEmptyDirs(dir);
}

if (webOnly) {
  const required = [
    'pkg/frontend.js', 'pkg/frontend_bg.wasm', 'client_kernel.js', 'client_kernel_bg.wasm',
    'pqc-verify.js', 'pqc_verify_bg.wasm',
    'pqc-auth.js', 'pqc_auth_bg.wasm',
    'pqc-tunnel.js', 'pqc_tunnel_bg.wasm',
    'usr/bin/early_init.wasm', ...systemAssets.flatMap(asset => [asset.slice(1), asset.slice(1) + '.rv1']),
    ...previews.flatMap(([, , bins]) => bins.flatMap(bin => [bin + '.js', bin + '_bg.wasm'])),
  ];
  for (const asset of required) {
    const info = await stat(join(out, asset)).catch(err => {
      if (err.code !== 'ENOENT') throw err;
      return null;
    });
    if (!info?.isFile() || !info.size) {
      throw new Error(`Missing prebuilt artifact ${asset} in ${out}. Run a full build before --web-only.`);
    }
  }
  const destination = await realpath(out);
  for (const dir of ['chunks', 'content']) {
    const path = join(destination, dir);
    if ([assets, configPath].some(input => input && containsPath(path, input))) {
      throw new Error('Build output would overwrite content inputs');
    }
  }
  const hasProv = await stat(join(out, 'build-provenance.json')).then(s => s.isFile()).catch(() => false);
  if (hasProv) {
    await cleanOwnedOutput(out, new Set(required));
  } else {
    for (const dir of ['chunks', 'content']) await rm(join(out, dir), { recursive: true, force: true });
  }
} else {
  await mkdir(out, { recursive: true });
  const destination = await realpath(out);
  for (const input of [root, assets, configPath].filter(Boolean)) {
    if (containsPath(destination, await realpath(input))) {
      throw new Error('Build output would overwrite source inputs');
    }
  }
  if (containsPath(root, destination) && await stat(join(root, '.git')).catch(() => null)) {
    const repoPath = relative(root, destination);
    if (containsPath(join(root, '.git'), destination) || execFileSync('git', ['ls-files', '--', repoPath]).length) {
      throw new Error('Build output would overwrite version-controlled sources');
    }
  }
  await cleanOwnedOutput(out);
  const target = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] })).target_directory;
  await mkdir(join(out, 'pkg'), { recursive: true });
  run('cargo', ['build', '--locked', '-p', 'os-ui', '--target', 'wasm32-unknown-unknown', '--release']);
  run('wasm-bindgen', ['--target', 'web', '--remove-name-section', '--out-dir', join(out, 'pkg'), '--out-name', 'frontend', join(target, 'wasm32-unknown-unknown/release/os_ui.wasm')]);
  await stripWasmFile(join(out, 'pkg/frontend_bg.wasm'));
  // Pin frontend.js -> frontend_bg.wasm by content hash so a browser or proxy cache can never
  // pair a freshly fetched JS glue file with a stale cached Wasm binary (WebAssembly.LinkError).
  const frontendWasmV = await fileVersion('pkg/frontend_bg.wasm');
  const frontendJsPath = join(out, 'pkg/frontend.js');
  const frontendJsSrc = await readFile(frontendJsPath, 'utf8');
  const patchedFrontendJs = frontendJsSrc.replace(
    "new URL('frontend_bg.wasm', import.meta.url)",
    `new URL('frontend_bg.wasm?v=${frontendWasmV}', import.meta.url)`,
  );
  if (patchedFrontendJs === frontendJsSrc) {
    throw new Error('Expected frontend.js to reference frontend_bg.wasm via import.meta.url');
  }
  await writeFile(frontendJsPath, patchedFrontendJs);

  for (const [feature, profile, bins] of previews) {
    run('cargo', ['build', '--locked', '-p', 'os-preview', '--target', 'wasm32-unknown-unknown', '--profile', profile, '--features', feature + ',worker', ...bins.flatMap(bin => ['--bin', bin])]);
    for (const bin of bins) {
      run('wasm-bindgen', ['--target', 'no-modules', '--no-typescript', '--remove-name-section', '--out-dir', out, '--out-name', bin, join(target, 'wasm32-unknown-unknown', profile, bin + '.wasm')]);
      await stripWasmFile(join(out, bin + '_bg.wasm'));
    }
  }
  run('cargo', ['build', '--locked', '--release', '--target', 'wasm32-wasip1', '--manifest-path', 'crates/coreutils/Cargo.toml', '--target-dir', join(target, 'coreutils')]);
  await mkdir(join(out, 'usr/bin'), { recursive: true });
  await copy(join(target, 'coreutils/wasm32-wasip1/release/coreutils.wasm'), join(out, 'usr/bin/coreutils.wasm'));
  run('cargo', ['build', '--locked', '--release', '--target', 'wasm32-wasip1', '-p', 'os-utilities']);
  await copy(join(target, 'wasm32-wasip1/release/utilities.wasm'), join(out, 'usr/bin/utilities.wasm'));
  run('cargo', ['build', '--locked', '--release', '--target', 'wasm32-wasip1', '-p', 'os-services']);
  for (const name of serviceBins) {
    await copy(join(target, `wasm32-wasip1/release/${name}.wasm`), join(out, `usr/bin/${name}.wasm`));
  }
  run(process.execPath, ['scripts/build-shell.mjs', '--out-dir', out]);
  run('cargo', ['build', '--locked', '-p', 'os-client-kernel', '--target', 'wasm32-unknown-unknown', '--profile', 'size']);
  run('wasm-bindgen', ['--target', 'no-modules', '--no-typescript', '--remove-name-section', '--out-dir', out, '--out-name', 'client_kernel', join(target, 'wasm32-unknown-unknown/size/os_client_kernel.wasm')]);
  await stripWasmFile(join(out, 'client_kernel_bg.wasm'));
  run('cargo', ['build', '--locked', '-p', 'pqc-verify', '--target', 'wasm32-unknown-unknown', '--profile', 'size']);
  run('wasm-bindgen', ['--target', 'web', '--no-typescript', '--remove-name-section', '--out-dir', out, '--out-name', 'pqc_verify', join(target, 'wasm32-unknown-unknown/size/pqc_verify.wasm')]);
  const pqcVerifyWasmPath = join(out, 'pqc_verify_bg.wasm');
  runWasmOpt(pqcVerifyWasmPath, 'pqc_verify_bg.wasm', ['-Oz']);
  await stripWasmFile(pqcVerifyWasmPath);
  await rename(join(out, 'pqc_verify.js'), join(out, 'pqc-verify.js'));
  run('cargo', ['build', '--locked', '-p', 'pqc-auth', '--target', 'wasm32-unknown-unknown', '--profile', 'size']);
  run('wasm-bindgen', ['--target', 'web', '--no-typescript', '--remove-name-section', '--out-dir', out, '--out-name', 'pqc_auth', join(target, 'wasm32-unknown-unknown/size/pqc_auth.wasm')]);
  const pqcAuthWasmPath = join(out, 'pqc_auth_bg.wasm');
  runWasmOpt(pqcAuthWasmPath, 'pqc_auth_bg.wasm', ['-Oz']);
  await stripWasmFile(pqcAuthWasmPath);
  await rename(join(out, 'pqc_auth.js'), join(out, 'pqc-auth.js'));
  run('cargo', ['build', '--locked', '-p', 'pqc-tunnel', '--target', 'wasm32-unknown-unknown', '--profile', 'size', '--features', 'wasm']);
  run('wasm-bindgen', ['--target', 'web', '--no-typescript', '--remove-name-section', '--out-dir', out, '--out-name', 'pqc_tunnel', join(target, 'wasm32-unknown-unknown/size/pqc_tunnel.wasm')]);
  const pqcTunnelWasmPath = join(out, 'pqc_tunnel_bg.wasm');
  runWasmOpt(pqcTunnelWasmPath, 'pqc_tunnel_bg.wasm', ['-Oz']);
  await stripWasmFile(pqcTunnelWasmPath);
  await rename(join(out, 'pqc_tunnel.js'), join(out, 'pqc-tunnel.js'));

  const { default: binaryen } = await import('binaryen');
  for (const asset of systemAssets) {
    const assetPath = join(out, asset);
    const raw = new Uint8Array(await readFile(assetPath));
    const rv1 = stripWasmCustomSections(await transformImage(binaryen, raw, 'resources-v1'));
    await writeFile(assetPath + '.rv1', rv1);
    const strippedRaw = stripWasmCustomSections(raw);
    if (strippedRaw !== raw) {
      await writeFile(assetPath, strippedRaw);
    }
  }
  await stripWasmFile(join(out, 'usr/bin/early_init.wasm'));
}
const frontendJsV = await fileVersion('pkg/frontend.js');
for (const [, , bins] of previews) {
  for (const bin of bins) {
    await writeFile(join(out, bin + '_loader.js'), `importScripts('./${bin}.js');wasm_bindgen('./${bin}_bg.wasm').catch(e=>postMessage([0,false,String(e&&e.message||e)]));\n`);
  }
}
const pqcVerifyJsSha384 = await fileSha384('pqc-verify.js');
const pqcVerifyWasmSha384 = await fileSha384('pqc_verify_bg.wasm');
const pqcVerifyJsV = pqcVerifyJsSha384.slice(0, 16);
const pqcVerifyWasmV = pqcVerifyWasmSha384.slice(0, 16);
const pqcVerifyDefine = {
  __OS_PQC_VERIFY_JS_V__: JSON.stringify(pqcVerifyJsV),
  __OS_PQC_VERIFY_WASM_V__: JSON.stringify(pqcVerifyWasmV),
  __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(pqcVerifyJsSha384),
  __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(pqcVerifyWasmSha384),
  __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
};
const pqcAuthJsSha384 = await fileSha384('pqc-auth.js');
const pqcAuthWasmSha384 = await fileSha384('pqc_auth_bg.wasm');
const pqcAuthJsV = pqcAuthJsSha384.slice(0, 16);
const pqcAuthWasmV = pqcAuthWasmSha384.slice(0, 16);
const pqcAuthDefine = {
  __OS_PQC_AUTH_JS_V__: JSON.stringify(pqcAuthJsV),
  __OS_PQC_AUTH_WASM_V__: JSON.stringify(pqcAuthWasmV),
  __OS_PQC_AUTH_JS_SHA384__: JSON.stringify(pqcAuthJsSha384),
  __OS_PQC_AUTH_WASM_SHA384__: JSON.stringify(pqcAuthWasmSha384),
};
const pqcTunnelJsSha384 = await fileSha384('pqc-tunnel.js');
const pqcTunnelWasmSha384 = await fileSha384('pqc_tunnel_bg.wasm');
const pqcTunnelJsV = pqcTunnelJsSha384.slice(0, 16);
const pqcTunnelWasmV = pqcTunnelWasmSha384.slice(0, 16);
const pqcTunnelDefine = {
  __OS_PQC_TUNNEL_JS_V__: JSON.stringify(pqcTunnelJsV),
  __OS_PQC_TUNNEL_WASM_V__: JSON.stringify(pqcTunnelWasmV),
  __OS_PQC_TUNNEL_JS_SHA384__: JSON.stringify(pqcTunnelJsSha384),
  __OS_PQC_TUNNEL_WASM_SHA384__: JSON.stringify(pqcTunnelWasmSha384),
};
// The WASI engine's process, a Worker of its own (web/wasi/process.js), and /usr/bin's binary:
// uutils' coreutils, built for wasm32-wasip1 (rustup target add wasm32-wasip1).
await build({ absWorkingDir: root, entryPoints: { 'wasi-process': 'web/wasi/process.js' }, bundle: true, format: 'iife', outdir: out, minify: true, define: { ...pqcVerifyDefine, 'import.meta.url': 'self.location.href' } });
const wasiProcessV = await fileVersion('wasi-process.js');
// Local-only images must never use the container compiler. Binaryen is embedded in this
// separate Worker and loaded only for a local launch, not by the page or cloud loader.
await build({ absWorkingDir: root, entryPoints: { 'local-compiler': 'web/kernel/local-compiler.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true });
await build({ absWorkingDir: root, entryPoints: { 'login-session': 'web/kernel/login.js' }, bundle: true, format: 'esm', outdir: out, minify: true, define: pqcVerifyDefine });
const loginSessionV = await fileVersion('login-session.js');
const pqcVerifyIife = await build({
  absWorkingDir: root,
  entryPoints: [join(out, 'pqc-verify.js')],
  bundle: true,
  format: 'iife',
  globalName: '__OS_BUNDLED_PQC_VERIFY_GLUE',
  minify: true,
  write: false,
  define: { 'import.meta.url': 'self.location.href' },
});
const rawPqcVerifyIife = pqcVerifyIife.outputFiles[0].text.trim();
const pqcIifePrefix = 'var __OS_BUNDLED_PQC_VERIFY_GLUE=';
if (!rawPqcVerifyIife.startsWith(pqcIifePrefix)) {
  throw new Error('Expected esbuild IIFE output for pqc-verify.js to start with var __OS_BUNDLED_PQC_VERIFY_GLUE=');
}
// Bind bundled PQC glue as an immutable lexical script-scope const (NEVER on mutable globalThis!).
const pqcVerifySwBanner = `const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze(${rawPqcVerifyIife.slice(pqcIifePrefix.length).replace(/;$/, '')});\n`;
await build({ absWorkingDir: root, entryPoints: { 'image-pager': 'web/kernel/image-pager.js' }, bundle: true, format: 'esm', outdir: out, minify: true, define: pqcVerifyDefine });
await build({ absWorkingDir: root, entryPoints: { 'offline-installer': 'web/kernel/offline-installer.js' }, bundle: true, format: 'esm', outdir: out, minify: true, define: pqcVerifyDefine });
await build({
  absWorkingDir: root,
  entryPoints: { 'offline-sw': 'web/kernel/offline-installer.js' },
  bundle: true,
  format: 'iife',
  outdir: out,
  minify: true,
  banner: { js: pqcVerifySwBanner },
  define: { ...pqcVerifyDefine, __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'true', 'import.meta.url': 'self.location.href' },
});
await build({ absWorkingDir: root, entryPoints: { 'sandbox-worker': 'web/kernel/sandbox-worker.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true });
await build({ absWorkingDir: root, entryPoints: { 'kubelet-agent': 'web/kernel/kubelet-agent.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true });
await build({ absWorkingDir: root, entryPoints: { 'netd-host': 'web/kernel/netd-host.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true });
await build({ absWorkingDir: root, entryPoints: { 'ws-host': 'web/kernel/ws-host.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true });
const wsHostV = await fileVersion('ws-host.js');
await build({ absWorkingDir: root, entryPoints: { 'overlay-transport': 'web/kernel/overlay-transport.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pqcTunnelDefine });
await build({ absWorkingDir: root, entryPoints: { 'varlink-bridge': 'web/kernel/varlink-bridge.js' }, external: ['node:*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pqcTunnelDefine });
const varlinkBridgeV = await fileVersion('varlink-bridge.js');
// Digest the actual sidecars in both full and web-only builds.
const transformedDigests = {};
for (const asset of systemAssets) {
  transformedDigests[asset] = createHash('sha384').update(await readFile(join(out, asset + '.rv1'))).digest('hex');
}
const tooltipCss = await readFile('web/gui/tooltip.css', 'utf8');
const tooltipJs = await readFile('web/gui/tooltip.js', 'utf8');
const docAsset = '/usr/share/gui/samples/doc-view.json';
await mkdir(dirname(join(out, docAsset)), { recursive: true });
await writeFile(join(out, docAsset), JSON.stringify({
  html: '',
  css: tooltipCss + '\n' + (await readFile('web/gui/samples/doc-view.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/samples/doc-view.js', 'utf8')),
}));
const terminalAsset = '/usr/share/gui/terminal/terminal.json';
await mkdir(dirname(join(out, terminalAsset)), { recursive: true });
await writeFile(join(out, terminalAsset), JSON.stringify({
  html: await readFile('web/gui/terminal/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/terminal/terminal.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/terminal/terminal.js', 'utf8')),
}));
const filesAsset = '/usr/share/gui/files/files.json';
await mkdir(dirname(join(out, filesAsset)), { recursive: true });
await writeFile(join(out, filesAsset), JSON.stringify({
  html: await readFile('web/gui/files/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/files/files.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/files/files.js', 'utf8')),
}));
const mountsAsset = '/usr/share/gui/mounts/mounts.json';
await mkdir(dirname(join(out, mountsAsset)), { recursive: true });
await writeFile(join(out, mountsAsset), JSON.stringify({
  html: await readFile('web/gui/mounts/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/mounts/mounts.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/mounts/mounts.js', 'utf8')),
}));
const settingsAsset = '/usr/share/gui/settings/settings.json';
await mkdir(dirname(join(out, settingsAsset)), { recursive: true });
await writeFile(join(out, settingsAsset), JSON.stringify({
  html: await readFile('web/gui/settings/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/settings/settings.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/settings/settings.js', 'utf8')),
}));
const editorAsset = '/usr/share/gui/editor/editor.json';
const editorJsBuild = await build({
  absWorkingDir: root,
  entryPoints: ['web/gui/editor/editor.mjs'],
  bundle: true,
  format: 'iife',
  minify: true,
  write: false,
});
await mkdir(dirname(join(out, editorAsset)), { recursive: true });
await writeFile(join(out, editorAsset), JSON.stringify({
  html: await readFile('web/gui/editor/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/editor/editor.css', 'utf8')),
  js: tooltipJs + '\n' + editorJsBuild.outputFiles[0].text,
}));
const previewAsset = '/usr/share/gui/preview/preview.json';
await mkdir(dirname(join(out, previewAsset)), { recursive: true });
await writeFile(join(out, previewAsset), JSON.stringify({
  html: await readFile('web/gui/preview/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/preview/preview.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/preview/preview.js', 'utf8')),
}));
const presentAsset = '/usr/share/gui/present/present.json';
await mkdir(dirname(join(out, presentAsset)), { recursive: true });
await writeFile(join(out, presentAsset), JSON.stringify({
  html: await readFile('web/gui/present/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/present/present.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/present/present.js', 'utf8')),
}));
const sysmonAsset = '/usr/share/gui/sysmon/sysmon.json';
await mkdir(dirname(join(out, sysmonAsset)), { recursive: true });
await writeFile(join(out, sysmonAsset), JSON.stringify({
  html: await readFile('web/gui/sysmon/index.html', 'utf8'),
  css: tooltipCss + '\n' + (await readFile('web/gui/sysmon/sysmon.css', 'utf8')),
  js: tooltipJs + '\n' + (await readFile('web/gui/sysmon/sysmon.js', 'utf8')),
}));
const osConfigAsset = '/usr/share/os/config.json';
await mkdir(dirname(join(out, osConfigAsset)), { recursive: true });
await writeFile(join(out, osConfigAsset), JSON.stringify({ version: 1, games }));
const associationsAsset = '/usr/share/desktop/associations.json';
await mkdir(dirname(join(out, associationsAsset)), { recursive: true });
await copy('web/desktop/associations.json', join(out, associationsAsset));
const transformed = { format: LOCAL_FORMAT, digests: transformedDigests };
// What the kernel's /usr says of its binaries (crates/worker/src/usr.rs), which it cannot ask the
// assets: their sizes, plus pre-transformed sidecar integrity metadata.
const sizes = {};
for (const asset of [...systemAssets, docAsset, terminalAsset, filesAsset, mountsAsset, settingsAsset, editorAsset, previewAsset, presentAsset, sysmonAsset, osConfigAsset, associationsAsset, '/pkg/frontend_bg.wasm']) sizes[asset] = (await stat(join(out, asset))).size;
await writeFile(join(out, 'usr/manifest.json'), JSON.stringify({ ...sizes, transformed }));
await build({
  absWorkingDir: root,
  entryPoints: { 'executor-host': 'web/kernel/executor.js' },
  bundle: true,
  format: 'esm',
  outdir: out,
  minify: true,
  define: {
    __OS_BUILD_TRANSFORMED__: JSON.stringify(transformed),
    __OS_WASI_PROCESS_V__: JSON.stringify(wasiProcessV),
    ...pqcVerifyDefine,
    ...pqcTunnelDefine,
  },
});
const executorHostV = await fileVersion('executor-host.js');
// The client kernel (crates/client-kernel), a classic dedicated Worker: no-modules wasm-bindgen,
// imported by web/kernel/client.js, with the page's protocol module bundled into the bridge.
const clientKernelJsV = await fileVersion('client_kernel.js');
const clientKernelWasmV = await fileVersion('client_kernel_bg.wasm');
await build({
  absWorkingDir: root,
  entryPoints: { 'client-kernel': 'web/kernel/client.js' },
  bundle: true,
  format: 'iife',
  outdir: out,
  minify: true,
  define: {
    __OS_BUILD_ASSET_SIZES__: JSON.stringify(sizes),
    __OS_CLIENT_KERNEL_JS_V__: JSON.stringify(clientKernelJsV),
    __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(clientKernelWasmV),
    __OS_EXECUTOR_HOST_V__: JSON.stringify(executorHostV),
    __OS_WS_HOST_V__: JSON.stringify(wsHostV),
    __OS_LOGIN_SESSION_V__: JSON.stringify(loginSessionV),
    __OS_VARLINK_BRIDGE_V__: JSON.stringify(varlinkBridgeV),
    'import.meta.url': 'self.location.href',
    ...pqcVerifyDefine,
    ...pqcAuthDefine,
    ...pqcTunnelDefine,
  },
});
await build({
  absWorkingDir: root,
  entryPoints: { 'vault-worker': 'web/kernel/vault-worker.js' },
  bundle: true,
  format: 'iife',
  outdir: out,
  minify: true,
  define: {
    'import.meta.url': 'self.location.href',
    ...pqcAuthDefine,
  },
});
await build({
  absWorkingDir: root,
  entryPoints: { 'sframe-transform': 'web/gui/sframe-transform.js' },
  bundle: true,
  format: 'esm',
  outdir: out,
  minify: true,
});
const sframeWorkerSha384 = await fileSha384('sframe-transform.js');
const sframeWorkerV = sframeWorkerSha384.slice(0, 16);
const vaultWorkerV = await fileVersion('vault-worker.js');
const clientKernelWorkerV = await fileVersion('client-kernel.js');
const pageWorkerDefine = {
  __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(clientKernelWorkerV),
  __OS_VAULT_WORKER_V__: JSON.stringify(vaultWorkerV),
  __OS_SFRAME_WORKER_V__: JSON.stringify(sframeWorkerV),
  __OS_SFRAME_WORKER_SHA384__: JSON.stringify(sframeWorkerSha384),
  ...pqcVerifyDefine,
  ...pqcAuthDefine,
  ...pqcTunnelDefine,
};
const bridgeBuild = await build({ absWorkingDir: root, entryPoints: { bridge: 'web/app.js' },
  splitting: true, metafile: true,
  chunkNames: 'chunks/[name]-[hash]', bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
const bridgeStaticPreloads = [];
for (const [outputRel, info] of Object.entries(bridgeBuild.metafile?.outputs ?? {})) {
  if (!outputRel.endsWith('/bridge.js') && outputRel !== 'bridge.js') continue;
  for (const imp of info.imports ?? []) {
    if (imp.kind !== 'import-statement') continue;
    const relChunk = relative(out, resolve(root, imp.path)).split(sep).join('/');
    if (relChunk.startsWith('chunks/') && relChunk.endsWith('.js')) {
      bridgeStaticPreloads.push(`./${relChunk}`);
    }
  }
}
await build({ absWorkingDir: root, entryPoints: { 'console-window': 'web/console-window.js' }, external: ['./pkg/*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
await build({ absWorkingDir: root, entryPoints: { 'gui-session': 'web/gui/session.js' }, bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
for (const name of ['greeter', 'shell-session']) await build({ absWorkingDir: root, entryPoints: { [name]: 'web/' + name + '.js' }, external: ['./pkg/*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
for (const name of ['console-window.js', 'greeter.js', 'shell-session.js']) {
  const bundlePath = join(out, name);
  const src = await readFile(bundlePath, 'utf8');
  const pinned = src.replace(/(['"])\.\/pkg\/frontend\.js\1/g, `$1./pkg/frontend.js?v=${frontendJsV}$1`);
  if (pinned === src) throw new Error(`Expected ${name} to reference ./pkg/frontend.js`);
  await writeFile(bundlePath, pinned);
}
await mkdir(join(out, 'gui'), { recursive: true });
await copy('web/gui/tooltip.css', join(out, 'gui/tooltip.css'));
await copy('web/gui/tooltip.js', join(out, 'gui/tooltip.js'));
for (const name of ['style.css', '_headers']) await copy('web/' + name, join(out, name));
const assetVersions = {
  './gui/tooltip.css': await fileVersion('gui/tooltip.css'),
  './gui/tooltip.js': await fileVersion('gui/tooltip.js'),
  './style.css': await fileVersion('style.css'),
  './bridge.js': await fileVersion('bridge.js'),
  './pkg/frontend.js': frontendJsV,
  './shell-session.js': await fileVersion('shell-session.js'),
  './greeter.js': await fileVersion('greeter.js'),
  './console-window.js': await fileVersion('console-window.js'),
  './gui-session.js': await fileVersion('gui-session.js'),
};
for (const name of ['index.html', 'console.html', 'login.html', 'shell.html', 'gui-session.html']) {
  let html = await readFile('web/' + name, 'utf8');
  for (const [ref, version] of Object.entries(assetVersions)) {
    html = html.replaceAll(`"${ref}"`, `"${ref}?v=${version}"`).replaceAll(`'${ref}'`, `'${ref}?v=${version}'`);
  }
  if (name === 'index.html' && bridgeStaticPreloads.length > 0) {
    const chunkPreloadTags = bridgeStaticPreloads
      .map(href => `<link rel="modulepreload" href="${href}">`)
      .join('');
    html = html.replace('</head>', `${chunkPreloadTags}</head>`);
  }
  await writeFile(join(out, name), html);
}
if (assets) await copyTree(assets, join(out, 'content'));
await writeFile(join(out, 'os-config.json'), JSON.stringify({ branding, games }));
console.log('OS built: ' + out);

