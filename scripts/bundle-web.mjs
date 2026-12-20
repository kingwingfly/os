// Lean JS-only web bundler invoked by `cargo xtask build`.
// Owns ONLY: optional Binaryen `.rv1` WASI transforms, esbuild JS/CSS/HTML bundling,
// GUI app JSON packaging, and content-hash query cache-busting.
// All Cargo builds, wasm-bindgen, wasm-opt, dash WASI-SDK, ownership cleanup, and
// build-provenance verification live strictly in `xtask/src/{build,shell,worker}.rs`.
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile, readdir, stat, realpath } from 'node:fs/promises';
import { resolve, dirname, join, relative, isAbsolute, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { build } from 'esbuild';
import { LOCAL_FORMAT, transformImage } from '../web/kernel/transform.js';
import { defaultDistDir } from './paths.mjs';

const { values } = parseArgs({
  options: {
    content: { type: 'string' },
    'out-dir': { type: 'string' },
    'transform-wasi': { type: 'boolean', default: false },
  },
});

const caller = process.cwd();
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(caller, values['out-dir'] || defaultDistDir());
const transformWasi = values['transform-wasi'] === true;
const configPath = values.content && resolve(caller, values.content);
process.chdir(root);

const config = configPath ? JSON.parse(await readFile(configPath, 'utf8')) : {};
const branding = {
  name: 'OS',
  subtitle: '',
  heading: 'Your OS, in the browser.',
  description: 'A browser OS with processes, a filesystem, accounts, and applications.',
  ...config.branding,
};
for (const value of Object.values(branding)) {
  if (typeof value !== 'string') throw new Error('Branding values must be strings');
}

function containsPath(directory, target) {
  const rel = relative(directory, target);
  return rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
}

const games = {};
let assets;
if (config.assets) {
  assets = await realpath(resolve(dirname(configPath), config.assets));
  if (containsPath(assets, out)) throw new Error('Output directory cannot be inside the content assets directory');
}
for (const [entry, path] of Object.entries(config.games || {})) {
  if (!assets || typeof path !== 'string' || !/^[a-zA-Z0-9_./-]+\.html$/.test(path) || path.startsWith('/') || path.split('/').includes('..')) {
    throw new Error('Game entries must be relative HTML paths inside content assets');
  }
  const actual = await realpath(join(assets, path));
  const rel = relative(assets, actual);
  if (rel.startsWith('..') || isAbsolute(rel) || !(await stat(actual)).isFile()) {
    throw new Error('Game entry escapes the content assets directory');
  }
  Object.defineProperty(games, entry, { value: '/content/' + path, enumerable: true });
}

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
    if (drop) removed += secEnd - secStart;
    else kept.push(bytes.subarray(secStart, secEnd));
    state.at = secEnd;
  }
  if (removed === 0) {
    if (!WebAssembly.validate(bytes)) throw new Error('WebAssembly validation failed');
    return bytes;
  }
  const stripped = new Uint8Array(bytes.byteLength - removed);
  let off = 0;
  for (const part of kept) {
    stripped.set(part, off);
    off += part.byteLength;
  }
  if (!WebAssembly.validate(stripped)) throw new Error('WebAssembly validation failed after custom section stripping');
  return stripped;
}

async function copyTree(from, to) {
  await mkdir(to, { recursive: true });
  for (const item of await readdir(from, { withFileTypes: true })) {
    if (item.isSymbolicLink()) throw new Error('Content assets cannot contain symlinks');
    if (item.isDirectory()) await copyTree(join(from, item.name), join(to, item.name));
    else await copy(join(from, item.name), join(to, item.name));
  }
}

const SYSTEM_BINS = [
  'coreutils', 'utilities', 'dash', 'supervise', 'init', 'mountd', 'exportd',
  'kubelet', 'netd', 'compositor', 'desktop-shell', 'greeter',
  'gui-sample-doc', 'gui-sample-pixel', 'osh', 'terminal', 'files', 'mounts',
  'settings', 'editor', 'preview', 'present-app', 'sysmon',
];
const systemAssets = SYSTEM_BINS.map(name => `/usr/bin/${name}.wasm`);
const PREVIEW_BINS = [
  'preview_pdf', 'preview_archive', 'preview_diagram',
  'preview_code_web', 'preview_code_systems', 'preview_code_apps', 'preview_code_scripts',
];

if (transformWasi) {
  const { default: binaryen } = await import('binaryen');
  for (const asset of systemAssets) {
    const assetPath = join(out, asset);
    const raw = new Uint8Array(await readFile(assetPath));
    const rv1 = stripWasmCustomSections(await transformImage(binaryen, raw, 'resources-v1'));
    await writeFile(assetPath + '.rv1', rv1);
    const strippedRaw = stripWasmCustomSections(raw);
    if (strippedRaw !== raw) await writeFile(assetPath, strippedRaw);
  }
}

// Pre-create chunks/ with 0o777 (umask-governed) so Go's esbuild never masks inherited ACLs to 0755.
await mkdir(join(out, 'chunks'), { recursive: true });

const frontendJsV = await fileVersion('pkg/frontend.js');
for (const bin of PREVIEW_BINS) {
  await writeFile(
    join(out, bin + '_loader.js'),
    `importScripts('./${bin}.js');wasm_bindgen('./${bin}_bg.wasm').catch(e=>postMessage([0,false,String(e&&e.message||e)]));\n`,
  );
}

const pqcVerifyJsSha384 = await fileSha384('pqc-verify.js');
const pqcVerifyWasmSha384 = await fileSha384('pqc_verify_bg.wasm');
const pqcVerifyDefine = {
  __OS_PQC_VERIFY_JS_V__: JSON.stringify(pqcVerifyJsSha384.slice(0, 16)),
  __OS_PQC_VERIFY_WASM_V__: JSON.stringify(pqcVerifyWasmSha384.slice(0, 16)),
  __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(pqcVerifyJsSha384),
  __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(pqcVerifyWasmSha384),
  __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
};
const pqcAuthJsSha384 = await fileSha384('pqc-auth.js');
const pqcAuthWasmSha384 = await fileSha384('pqc_auth_bg.wasm');
const pqcAuthDefine = {
  __OS_PQC_AUTH_JS_V__: JSON.stringify(pqcAuthJsSha384.slice(0, 16)),
  __OS_PQC_AUTH_WASM_V__: JSON.stringify(pqcAuthWasmSha384.slice(0, 16)),
  __OS_PQC_AUTH_JS_SHA384__: JSON.stringify(pqcAuthJsSha384),
  __OS_PQC_AUTH_WASM_SHA384__: JSON.stringify(pqcAuthWasmSha384),
};
const pqcTunnelJsSha384 = await fileSha384('pqc-tunnel.js');
const pqcTunnelWasmSha384 = await fileSha384('pqc_tunnel_bg.wasm');
const pqcTunnelDefine = {
  __OS_PQC_TUNNEL_JS_V__: JSON.stringify(pqcTunnelJsSha384.slice(0, 16)),
  __OS_PQC_TUNNEL_WASM_V__: JSON.stringify(pqcTunnelWasmSha384.slice(0, 16)),
  __OS_PQC_TUNNEL_JS_SHA384__: JSON.stringify(pqcTunnelJsSha384),
  __OS_PQC_TUNNEL_WASM_SHA384__: JSON.stringify(pqcTunnelWasmSha384),
};

await build({ absWorkingDir: root, entryPoints: { 'wasi-process': 'web/wasi/process.js' }, bundle: true, format: 'iife', outdir: out, minify: true, define: { ...pqcVerifyDefine, 'import.meta.url': 'self.location.href' } });
const wasiProcessV = await fileVersion('wasi-process.js');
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

const transformedDigests = {};
for (const asset of systemAssets) {
  transformedDigests[asset] = createHash('sha384').update(await readFile(join(out, asset + '.rv1'))).digest('hex');
}

const tooltipCss = await readFile('web/gui/tooltip.css', 'utf8');
const tooltipJs = await readFile('web/gui/tooltip.js', 'utf8');
const guiBundleAssets = [];
async function writeGuiBundle(relOut, htmlPath, cssPath, jsText) {
  await mkdir(dirname(join(out, relOut)), { recursive: true });
  await writeFile(join(out, relOut), JSON.stringify({
    html: htmlPath ? await readFile(htmlPath, 'utf8') : '',
    css: tooltipCss + '\n' + (await readFile(cssPath, 'utf8')),
    js: tooltipJs + '\n' + jsText,
  }));
  guiBundleAssets.push(relOut);
}

await writeGuiBundle('/usr/share/gui/samples/doc-view.json', null, 'web/gui/samples/doc-view.css', await readFile('web/gui/samples/doc-view.js', 'utf8'));
for (const app of ['terminal', 'files', 'mounts', 'settings', 'preview', 'present', 'sysmon']) {
  await writeGuiBundle(
    `/usr/share/gui/${app}/${app}.json`,
    `web/gui/${app}/index.html`,
    `web/gui/${app}/${app}.css`,
    await readFile(`web/gui/${app}/${app}.js`, 'utf8'),
  );
}
const editorJsBuild = await build({
  absWorkingDir: root,
  entryPoints: ['web/gui/editor/editor.mjs'],
  bundle: true,
  format: 'iife',
  minify: true,
  write: false,
});
await writeGuiBundle('/usr/share/gui/editor/editor.json', 'web/gui/editor/index.html', 'web/gui/editor/editor.css', editorJsBuild.outputFiles[0].text);

const osConfigAsset = '/usr/share/os/config.json';
await mkdir(dirname(join(out, osConfigAsset)), { recursive: true });
await writeFile(join(out, osConfigAsset), JSON.stringify({ version: 1, games }));
const associationsAsset = '/usr/share/desktop/associations.json';
await mkdir(dirname(join(out, associationsAsset)), { recursive: true });
await copy('web/desktop/associations.json', join(out, associationsAsset));

const transformed = { format: LOCAL_FORMAT, digests: transformedDigests };
const sizes = {};
for (const asset of [...systemAssets, ...guiBundleAssets, osConfigAsset, associationsAsset, '/pkg/frontend_bg.wasm']) {
  sizes[asset] = (await stat(join(out, asset))).size;
}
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
const clientKernelJsSha384 = await fileSha384('client_kernel.js');
const clientKernelWasmSha384 = await fileSha384('client_kernel_bg.wasm');
const clientKernelJsV = clientKernelJsSha384.slice(0, 16);
const clientKernelWasmV = clientKernelWasmSha384.slice(0, 16);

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
    __OS_CLIENT_KERNEL_JS_SHA384__: JSON.stringify(clientKernelJsSha384),
    __OS_CLIENT_KERNEL_WASM_SHA384__: JSON.stringify(clientKernelWasmSha384),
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
  define: { 'import.meta.url': 'self.location.href', ...pqcAuthDefine },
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
const pageWorkerDefine = {
  __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(await fileVersion('client-kernel.js')),
  __OS_VAULT_WORKER_V__: JSON.stringify(await fileVersion('vault-worker.js')),
  __OS_SFRAME_WORKER_V__: JSON.stringify(sframeWorkerSha384.slice(0, 16)),
  __OS_SFRAME_WORKER_SHA384__: JSON.stringify(sframeWorkerSha384),
  ...pqcVerifyDefine,
  ...pqcAuthDefine,
  ...pqcTunnelDefine,
};

const bridgeBuild = await build({
  absWorkingDir: root,
  entryPoints: { bridge: 'web/app.js' },
  splitting: true,
  metafile: true,
  chunkNames: 'chunks/[name]-[hash]',
  bundle: true,
  format: 'esm',
  outdir: out,
  minify: true,
  define: pageWorkerDefine,
});
const bridgeStaticPreloads = [];
for (const [outputRel, info] of Object.entries(bridgeBuild.metafile?.outputs ?? {})) {
  if (!outputRel.endsWith('/bridge.js') && outputRel !== 'bridge.js') continue;
  for (const imp of info.imports ?? []) {
    if (imp.kind !== 'import-statement') continue;
    const relChunk = relative(out, resolve(root, imp.path)).split(sep).join('/');
    if (relChunk.startsWith('chunks/') && relChunk.endsWith('.js')) bridgeStaticPreloads.push(`./${relChunk}`);
  }
}

await build({ absWorkingDir: root, entryPoints: { 'console-window': 'web/console-window.js' }, external: ['./pkg/*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
await build({ absWorkingDir: root, entryPoints: { 'gui-session': 'web/gui/session.js' }, bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
for (const name of ['greeter', 'shell-session']) {
  await build({ absWorkingDir: root, entryPoints: { [name]: `web/${name}.js` }, external: ['./pkg/*'], bundle: true, format: 'esm', outdir: out, minify: true, define: pageWorkerDefine });
}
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
for (const name of ['style.css', '_headers']) await copy(`web/${name}`, join(out, name));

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
  let html = await readFile(`web/${name}`, 'utf8');
  for (const [ref, version] of Object.entries(assetVersions)) {
    html = html.replaceAll(`"${ref}"`, `"${ref}?v=${version}"`).replaceAll(`'${ref}'`, `'${ref}?v=${version}'`);
  }
  if (name === 'index.html' && bridgeStaticPreloads.length > 0) {
    const chunkPreloadTags = bridgeStaticPreloads.map(href => `<link rel="modulepreload" href="${href}">`).join('');
    html = html.replace('</head>', `${chunkPreloadTags}</head>`);
  }
  await writeFile(join(out, name), html);
}

if (assets) {
  await mkdir(join(out, 'content'), { recursive: true });
  await copyTree(assets, join(out, 'content'));
}
await writeFile(join(out, 'os-config.json'), JSON.stringify({ branding, games }));
