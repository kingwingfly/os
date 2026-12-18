// Lazy loader for the standalone CNSA 2.0 / Pure-PQC authenticated tunnel & SFrame
// WASM module (`dist/pqc-tunnel.js` + `dist/pqc_tunnel_bg.wasm`).
//
// Shared by Shared Mounts (`web/mount-transport.js`), Tenant L3 Overlay
// (`web/kernel/overlay-transport.js`), and Live Audio SFrame E2EE (`web/gui/media-broker.js`).
//
// Security invariants:
// - NEVER statically imports `/pqc-tunnel.js` or `/pqc_tunnel_bg.wasm`; loads strictly on demand.
// - Verifies compile-time SHA-384 integrity pins (`__OS_PQC_TUNNEL_JS_SHA384__` and
//   `__OS_PQC_TUNNEL_WASM_SHA384__`) before evaluating glue JS or instantiating WASM.

const HEX96 = /^[a-f0-9]{96}$/;

const PQC_TUNNEL_JS_V = typeof __OS_PQC_TUNNEL_JS_V__ === 'string' && __OS_PQC_TUNNEL_JS_V__
  ? `?v=${__OS_PQC_TUNNEL_JS_V__}` : '';
const PQC_TUNNEL_WASM_V = typeof __OS_PQC_TUNNEL_WASM_V__ === 'string' && __OS_PQC_TUNNEL_WASM_V__
  ? `?v=${__OS_PQC_TUNNEL_WASM_V__}` : '';
const PQC_TUNNEL_JS_SHA384 = typeof __OS_PQC_TUNNEL_JS_SHA384__ === 'string' && HEX96.test(__OS_PQC_TUNNEL_JS_SHA384__)
  ? __OS_PQC_TUNNEL_JS_SHA384__ : null;
const PQC_TUNNEL_WASM_SHA384 = typeof __OS_PQC_TUNNEL_WASM_SHA384__ === 'string' && HEX96.test(__OS_PQC_TUNNEL_WASM_SHA384__)
  ? __OS_PQC_TUNNEL_WASM_SHA384__ : null;

let pqcTunnelPromise = null;

function isNodeRuntime() {
  return typeof process !== 'undefined'
    && Boolean(process.versions?.node)
    && typeof window === 'undefined'
    && typeof WorkerGlobalScope === 'undefined';
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function sha384Hex(bytes, cryptoApi) {
  const api = cryptoApi ?? globalThis.crypto;
  if (!api?.subtle?.digest) {
    throw new Error('WebCrypto subtle.digest is unavailable for pqc-tunnel integrity verification.');
  }
  const digest = await api.subtle.digest('SHA-384', bytes);
  return bytesToHex(new Uint8Array(digest));
}

function releaseAssetPrefix() {
  const m = globalThis.location?.pathname?.match(/^(\/boot\/releases\/[a-f0-9]{96}\/assets)(?:\/|$)/);
  return m ? m[1] : '';
}

/**
 * Lazily load and instantiate `dist/pqc-tunnel.js` + `dist/pqc_tunnel_bg.wasm`.
 *
 * Works in browser Window, Dedicated Worker, and Node test environments.
 */
export async function loadPqcTunnel(options = {}) {
  if (options.wasmModule) return options.wasmModule;
  if (!pqcTunnelPromise) {
    pqcTunnelPromise = (async () => {
      if (isNodeRuntime() && !options.fetchFn) {
        const nodeMod = name => `node:${name}`;
        const [{ readFile }, pathMod, urlMod] = await Promise.all([
          import(nodeMod('fs/promises')),
          import(nodeMod('path')),
          import(nodeMod('url')),
        ]);
        const here = pathMod.dirname(urlMod.fileURLToPath(import.meta.url));
        const distDir = options.distDir
          ? pathMod.resolve(options.distDir)
          : (await import(urlMod.pathToFileURL(pathMod.resolve(here, '..', 'scripts', 'paths.mjs')).href)).defaultDistDir();
        const jsPath = pathMod.join(distDir, 'pqc-tunnel.js');
        const wasmPath = pathMod.join(distDir, 'pqc_tunnel_bg.wasm');
        const [wasmBytes, mod] = await Promise.all([
          readFile(wasmPath),
          import(urlMod.pathToFileURL(jsPath).href),
        ]);
        await mod.default({ module_or_path: wasmBytes });
        return mod;
      }

      const fetchFn = options.fetchFn ?? globalThis.fetch;
      if (typeof fetchFn !== 'function') {
        throw new Error('fetch is unavailable for loading pqc-tunnel WASM.');
      }
      const prefix = typeof options.assetPrefix === 'string' ? options.assetPrefix : releaseAssetPrefix();
      const jsUrl = options.jsUrl ?? `${prefix}/pqc-tunnel.js${prefix ? '' : PQC_TUNNEL_JS_V}`;
      const wasmUrl = options.wasmUrl ?? `${prefix}/pqc_tunnel_bg.wasm${prefix ? '' : PQC_TUNNEL_WASM_V}`;
      const [jsRes, wasmRes] = await Promise.all([
        fetchFn(jsUrl, { credentials: 'same-origin' }),
        fetchFn(wasmUrl, { credentials: 'same-origin' }),
      ]);
      if (!jsRes.ok) throw new Error(`Failed to fetch pqc-tunnel.js (HTTP ${jsRes.status})`);
      if (!wasmRes.ok) throw new Error(`Failed to fetch pqc_tunnel_bg.wasm (HTTP ${wasmRes.status})`);
      const [jsBytes, wasmBytes] = await Promise.all([
        jsRes.arrayBuffer().then(b => new Uint8Array(b)),
        wasmRes.arrayBuffer().then(b => new Uint8Array(b)),
      ]);
      const expectedJsPin = options.jsSha384 ?? PQC_TUNNEL_JS_SHA384;
      const expectedWasmPin = options.wasmSha384 ?? PQC_TUNNEL_WASM_SHA384;
      if (expectedJsPin) {
        const actual = await sha384Hex(jsBytes, options.cryptoApi);
        if (actual !== expectedJsPin) {
          throw new Error('pqc-tunnel.js SHA-384 integrity pin mismatch.');
        }
      }
      if (expectedWasmPin) {
        const actual = await sha384Hex(wasmBytes, options.cryptoApi);
        if (actual !== expectedWasmPin) {
          throw new Error('pqc_tunnel_bg.wasm SHA-384 integrity pin mismatch.');
        }
      }
      let mod;
      if (typeof URL?.createObjectURL === 'function' && typeof Blob === 'function') {
        const blobUrl = URL.createObjectURL(new Blob([jsBytes], { type: 'text/javascript' }));
        try {
          mod = await import(/* @vite-ignore */ blobUrl);
        } finally {
          URL.revokeObjectURL(blobUrl);
        }
      } else {
        mod = await import(/* @vite-ignore */ jsUrl);
      }
      await mod.default({ module_or_path: wasmBytes });
      return mod;
    })().catch(err => {
      pqcTunnelPromise = null;
      throw err;
    });
  }
  return pqcTunnelPromise;
}

export function resetPqcTunnelLoaderForTests() {
  pqcTunnelPromise = null;
}
