// Shared pure-JS browser environment mocks and artifact loaders for Node unit tests.
// Not matched by `tests/*.test.mjs`.
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

// Minimal spec-faithful in-memory IndexedDB mock supporting CryptoKey structured storage.
export function createMockIdbFactory({ defaultDbName, defaultStoreName } = {}) {
  const dbs = new Map();
  return {
    _dbs: dbs,
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let stores = dbs.get(name);
        const isNew = !stores;
        if (!stores) {
          stores = new Map();
          dbs.set(name, stores);
        }
        const db = {
          objectStoreNames: {
            contains: storeName => stores.has(storeName),
          },
          createObjectStore(storeName) {
            if (!stores.has(storeName)) stores.set(storeName, new Map());
          },
          transaction(storeName) {
            const storeMap = stores.get(storeName);
            const tx = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              objectStore() {
                return {
                  get(key) {
                    const gReq = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      gReq.result = storeMap.get(key);
                      gReq.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return gReq;
                  },
                  put(val, key) {
                    storeMap.set(key, val);
                  },
                  clear() {
                    storeMap.clear();
                  },
                };
              },
            };
            queueMicrotask(() => tx.oncomplete?.());
            return tx;
          },
          close() {},
        };
        req.result = db;
        if (isNew) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
    dump(name = defaultDbName, store = defaultStoreName) {
      return dbs.get(name)?.get(store) ?? new Map();
    },
  };
}

export function createMockStorage({ failWrites = false, initial = null } = {}) {
  const map = new Map(initial ? Object.entries(initial) : []);
  return {
    getItem: key => (map.has(key) ? map.get(key) : null),
    setItem: (key, val) => {
      if (failWrites) {
        const err = new Error('QuotaExceededError: storage write disabled');
        err.name = 'QuotaExceededError';
        throw err;
      }
      map.set(key, String(val));
    },
    removeItem: key => {
      if (failWrites) {
        const err = new Error('SecurityError: storage remove disabled');
        err.name = 'SecurityError';
        throw err;
      }
      map.delete(key);
    },
    clear: () => {
      if (failWrites) {
        const err = new Error('SecurityError: storage clear disabled');
        err.name = 'SecurityError';
        throw err;
      }
      map.clear();
    },
    _map: map,
  };
}

// Simulated in-memory BroadcastChannel hub for cross-tab vault sync tests.
export function createMockBroadcastHub() {
  const channelsByName = new Map();
  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      this.closed = false;
      if (!channelsByName.has(name)) channelsByName.set(name, new Set());
      channelsByName.get(name).add(this);
    }
    postMessage(data) {
      if (this.closed) return;
      const peers = channelsByName.get(this.name);
      if (!peers) return;
      const cloned = structuredClone(data);
      for (const peer of peers) {
        if (peer === this || peer.closed) continue;
        peer.onmessage?.({ data: structuredClone(cloned) });
      }
    }
    close() {
      this.closed = true;
      channelsByName.get(this.name)?.delete(this);
    }
  }
  return { BroadcastChannel: MockBroadcastChannel };
}

export function createMockBroadcastChannelFactory() {
  return createMockBroadcastHub().BroadcastChannel;
}

let cachedEsbuild = null;
export async function loadEsbuild(repoRoot = REPO_ROOT) {
  if (cachedEsbuild) return cachedEsbuild;
  try {
    cachedEsbuild = await import('esbuild');
    return cachedEsbuild;
  } catch { /* check worktree parent repo node_modules */ }
  try {
    const gitRef = (await readFile(join(repoRoot, '.git'), 'utf8')).trim();
    const match = /^gitdir:\s*(.+)$/.exec(gitRef);
    if (match) {
      const commonParent = resolve(dirname(resolve(repoRoot, match[1])), '../..');
      cachedEsbuild = await import(pathToFileURL(join(commonParent, 'node_modules/esbuild/lib/main.js')).href);
      return cachedEsbuild;
    }
  } catch { /* fall through */ }
  throw new Error('esbuild is required to test production compiled bundles.');
}

export async function loadDistPqcAuth(repoRoot = REPO_ROOT) {
  const distDir = join(repoRoot, 'dist');
  const [wasmBytes, mod] = await Promise.all([
    readFile(join(distDir, 'pqc_auth_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-auth.js')).href),
  ]);
  await mod.default({ module_or_path: wasmBytes });
  return mod;
}

export async function loadDistPqcVerify(repoRoot = REPO_ROOT) {
  const distDir = join(repoRoot, 'dist');
  const [wasmBytes, mod] = await Promise.all([
    readFile(join(distDir, 'pqc_verify_bg.wasm')),
    import(pathToFileURL(join(distDir, 'pqc-verify.js')).href),
  ]);
  await mod.default({ module_or_path: wasmBytes });
  return mod;
}
