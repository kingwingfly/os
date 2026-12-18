// The loader (owner's design, issue #20 phase 2): what an exec's image becomes. A module is
// compiled once per immutable content (the exec's `version`, the file's content id; an asset's
// path for /usr), concurrent compiles sharing one promise, and validated: only the imports the
// engine provides (WASI preview 1, os.sys, WASIX), a `_start`, and a memory. Anything
// else cannot execute, as Linux's loader says (ENOEXEC); what the kernel checked (the X rule)
// is not asked again: its exec token is the leave to read the image.
//
// A load is what instantiation needs: the compiled module, and, for a module that imports its
// memory (WASIX's do, as env.memory), the memory's declared limits and shared flag, so every
// process creates one of exactly that type. A module of its own exports `memory`.
//
// Cloud images use the container compiler. Private local pins use a separate, on-device
// compiler Worker and never fall back to any server route.
import { localImage } from './local-mounts.js';
import { LOCAL_FORMAT } from './transform.js';
import { transformLocal } from './local-transform.js';

// How many modules stay compiled at once; the oldest goes past that (LRU).
// Sized so system daemons + desktop apps + coreutils + utilities + shells never evict each other.
const CACHE_MAX = 32;
// The import namespaces a process may ask for (web/wasi/process.js, the WASIX runtime): WASI
// preview 1 and the kernel's own os.sys; WASIX's (what a process here has no words for,
// threads and sockets, answers ENOSYS). env's memory, which WASIX modules import.
const NAMESPACES = new Set(['wasi_snapshot_preview1', 'os', 'wasix_32v1']);
const MEMORY = { module: 'env', name: 'memory' };
// The imports that unwind the stack, which asyncify is for.
const UNWINDS = new Set(['proc_fork', 'stack_checkpoint', 'stack_restore']);
// The server transform version; change with compiler::VERSION.
const FORKABLE = 'fork-v4';

const compiled = new Map();
const localCompiled = new Map();
// For the tests: how many modules were really compiled (a cache hit compiles none).
export const stats = { compiled: 0 };
globalThis.loaderStats = stats;

let loaderActivityListener = null;
let loaderActivitySeq = 0;
export function setLoaderActivityListener(fn) {
  loaderActivityListener = typeof fn === 'function' ? fn : null;
}

// The module the exec result `image` loads, compiling it once per content: an asset path for
// /usr, or an uploaded file read by its exec token with the process's token.
export function load(image) {
  const key = `${image.pid === 1 ? 'init' : 'resources-v1'}:${image.version ?? image.asset}`;
  const known = compiled.get(key);
  if (known) {
    // A cache hit is the newest: an image just run is not the one evicted next.
    compiled.delete(key);
    compiled.set(key, known);
    return known;
  }
  const notify = loaderActivityListener ?? globalThis.onWasmBinaryLoading;
  const notifyId = (!image.prewarm && typeof notify === 'function') ? `load:${++loaderActivitySeq}` : null;
  if (notifyId) {
    try {
      notify({
        id: notifyId,
        active: true,
        asset: image.asset || image.path || '',
        command: image.invokedCommand || '',
      });
    } catch {}
  }
  const promise = compile(image).finally(() => {
    const endNotify = loaderActivityListener ?? globalThis.onWasmBinaryLoading;
    if (notifyId && typeof endNotify === 'function') {
      try {
        endNotify({
          id: notifyId,
          active: false,
          asset: image.asset || image.path || '',
          command: image.invokedCommand || '',
        });
      } catch {}
    }
  });
  // A failed compile leaves nothing behind, and takes only its own entry with it: a later load
  // of the same content may already have replaced this promise.
  promise.catch(() => {
    if (compiled.get(key) === promise) compiled.delete(key);
  });
  compiled.set(key, promise);
  while (compiled.size > CACHE_MAX) compiled.delete(compiled.keys().next().value);
  return promise;
}

// Pre-fetch & pre-compile a list of `/usr/bin/*.wasm` assets concurrently in the background.
// Shares the exact `compiled` promise map with `load()`, so real execs immediately join or hit cache.
export function prewarmAssets(assetPaths) {
  if (!Array.isArray(assetPaths)) return;
  for (const asset of assetPaths) {
    if (typeof asset === 'string' && asset) {
      void load({ asset, pid: 0, prewarm: true }).catch(() => {});
    }
  }
}

// This prepares an image, not a process or an execution credential. The execution host
// must still admit it with explicit resource grants before instantiation. Neither local
// digests nor filenames can be passed to the server as image-based authority.
export async function loadLocal(pin) {
  const { bytes, check } = await localImage(pin);
  return loadLocalBytes(pin.digest, bytes, check);
}

let localCompilation = Promise.resolve();

const TRANSFORM_CACHE_DB = 'os-wasm-transform-cache-v2';
const TRANSFORM_CACHE_STORE = 'modules';
let transformDbPromise = null;
let transformDbIdb = null;

function openTransformCacheDb() {
  const idb = globalThis.indexedDB;
  if (!idb) return Promise.resolve(null);
  if (transformDbIdb !== idb) {
    transformDbIdb = idb;
    transformDbPromise = null;
  }
  transformDbPromise ??= new Promise(resolve => {
    try {
      const req = idb.open(TRANSFORM_CACHE_DB, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(TRANSFORM_CACHE_STORE)) {
          req.result.createObjectStore(TRANSFORM_CACHE_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  return transformDbPromise;
}

async function readTransformCache(key) {
  try {
    const db = await openTransformCacheDb();
    if (!db) return null;
    return await new Promise(resolve => {
      const tx = db.transaction(TRANSFORM_CACHE_STORE, 'readonly');
      const req = tx.objectStore(TRANSFORM_CACHE_STORE).get(key);
      req.onsuccess = () => {
        const val = req.result;
        if (val instanceof Uint8Array) resolve(val);
        else if (val instanceof ArrayBuffer) resolve(new Uint8Array(val));
        else resolve(null);
      };
      req.onerror = () => resolve(null);
    });
  } catch {
    return null;
  }
}

async function writeTransformCache(key, bytes) {
  try {
    const db = await openTransformCacheDb();
    if (!db) return;
    await new Promise(resolve => {
      const tx = db.transaction(TRANSFORM_CACHE_STORE, 'readwrite');
      tx.objectStore(TRANSFORM_CACHE_STORE).put(bytes.slice(), key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
      tx.onabort = () => resolve();
    });
  } catch { /* best-effort cache */ }
}

async function sha384Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-384', bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function buildTransformedManifest() {
  const manifest = typeof __OS_BUILD_TRANSFORMED__ !== 'undefined'
    ? __OS_BUILD_TRANSFORMED__
    : globalThis.__OS_BUILD_TRANSFORMED__;
  return manifest && typeof manifest === 'object' ? manifest : null;
}

async function tryLoadPretransformedAsset(assetPath) {
  const manifest = buildTransformedManifest();
  if (!manifest || manifest.format !== LOCAL_FORMAT || !manifest.digests) return null;
  const expected = manifest.digests[assetPath];
  if (typeof expected !== 'string' || !/^[0-9a-f]{96}$/i.test(expected)) return null;
  try {
    const response = await fetch(`${assetPath}.rv1`);
    if (!response.ok) return null;
    const contentType = (response.headers?.get?.('Content-Type') ?? '').trim().toLowerCase();
    const canStream = typeof WebAssembly.compileStreaming === 'function'
      && contentType.startsWith('application/wasm')
      && typeof response.clone === 'function';
    let actual, module, header;
    if (canStream) {
      const streamResponse = response.clone();
      const streamedPromise = WebAssembly.compileStreaming(streamResponse).catch(() => null);
      const transformed = new Uint8Array(await response.arrayBuffer());
      const [digestHex, parsedHeader, streamedModule] = await Promise.all([
        sha384Hex(transformed),
        heading(transformed),
        streamedPromise,
      ]);
      actual = digestHex;
      header = parsedHeader;
      // Strictly verify SHA-384 BEFORE returning, caching, or falling back to buffered compile.
      if (actual.toLowerCase() !== expected.toLowerCase()) return null;
      module = streamedModule ?? await WebAssembly.compile(transformed);
    } else {
      const transformed = new Uint8Array(await response.arrayBuffer());
      [actual, module, header] = await Promise.all([
        sha384Hex(transformed),
        WebAssembly.compile(transformed),
        heading(transformed),
      ]);
      if (actual.toLowerCase() !== expected.toLowerCase()) return null;
    }
    const { memory, memories } = header;
    const imported = WebAssembly.Module.imports(module).some(
      entry => entry.kind === 'memory' && entry.module === MEMORY.module && entry.name === MEMORY.name,
    );
    if (imported && !memory) return null;
    stats.compiled++;
    return Object.freeze({
      module,
      memory: imported ? Object.freeze(memory) : undefined,
      memoryBytes: memories.reduce((sum, value) => sum + value.initial * 65536, 0),
      startSection: false,
    });
  } catch {
    return null;
  }
}

export async function loadLocalBytes(digest, bytes, check = async () => {}) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 8) {
    throw formatError(new Error('not a wasm module'));
  }
  const key = `${LOCAL_FORMAT}:${digest}`;
  let promise = localCompiled.get(key);
  if (promise) localCompiled.delete(key);
  else {
    promise = localCompilation.then(() => compileLocal(bytes, digest));
    localCompilation = promise.catch(() => {});
    promise.catch(() => { if (localCompiled.get(key) === promise) localCompiled.delete(key); });
  }
  localCompiled.set(key, promise);
  while (localCompiled.size > CACHE_MAX) localCompiled.delete(localCompiled.keys().next().value);
  const result = await promise;
  // Cached code is not a capability. In particular, detach/revocation during a transform
  // must not let a launch continue just because another mount has the same digest.
  await check();
  return result;
}

async function compileLocal(bytes, knownDigest = null) {
  try {
    if (
      bytes.byteLength < 8
      || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d
      || bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00
    ) {
      fail('not a wasm module');
    }
    let cacheKey = null;
    let transformed = null;
    if (knownDigest || globalThis.crypto?.subtle) {
      try {
        const digest = knownDigest ?? await sha384Hex(bytes);
        if (digest) {
          cacheKey = `${LOCAL_FORMAT}:${digest}`;
          transformed = await readTransformCache(cacheKey);
        }
      } catch {
        transformed = null;
      }
    }
    if (transformed) {
      // Cache hit: avoid compiling the untransformed Wasm binary; validate cached transformed module.
      try {
        const [module, { memory, memories }] = await Promise.all([
          WebAssembly.compile(transformed),
          heading(transformed),
        ]);
        const imported = validateTransformedImports(WebAssembly.Module.imports(module));
        validateTransformedExports(module, imported);
        if (imported && !memory) fail('no env.memory type');
        stats.compiled++;
        return Object.freeze({
          module,
          memory: imported ? Object.freeze(memory) : undefined,
          memoryBytes: memories.reduce((sum, value) => sum + value.initial * 65536, 0),
          startSection: false,
        });
      } catch {
        // Corrupted or incompatible cache entry: fall through to validate & re-transform.
        transformed = null;
      }
    }
    const original = await WebAssembly.compile(bytes);
    const imported = validateImports(WebAssembly.Module.imports(original));
    validateExports(original, imported);
    const { memory } = await heading(bytes);
    if (imported && !memory) fail('no env.memory type');
    transformed = await transformLocal(bytes);
    if (cacheKey) void writeTransformCache(cacheKey, transformed);
    const [module, { memories }] = await Promise.all([
      WebAssembly.compile(transformed),
      heading(transformed),
    ]);
    stats.compiled++;
    return Object.freeze({ module, memory: imported ? Object.freeze(memory) : undefined,
      memoryBytes: memories.reduce((sum, value) => sum + value.initial * 65536, 0), startSection: false });
  } catch (error) {
    if (error?.errno) throw error;
    throw formatError(error);
  }
}

// The image's bytes, as its exec allows them to be read.
const read = image => image.asset
  ? fetch(image.asset)
  : fetch(`/api/file?token=${encodeURIComponent(image.token_read)}`, {
    headers: {
      'X-Process-Token': image.token,
      'X-Process-Pid': String(image.pid),
      ...(image.instance_id ? { 'X-OS-Instance': image.instance_id } : {}),
    },
  });

async function compile(image) {
  let module;
  // System `/usr/bin/*.wasm` assets prefer verified build-time `.rv1` transforms (zero Binaryen)
  // and fall back to local IDB-cached `/local-compiler.js` so local execution issues ZERO
  // `/api/file?...&compile=...` RPCs (#54 L3a).
  if (image.asset && image.pid !== 1) {
    const pretransformed = await tryLoadPretransformedAsset(image.asset);
    if (pretransformed) return pretransformed;
    const response = await read(image);
    if (!response.ok) throw await refusal(response);
    const rawBytes = new Uint8Array(await response.arrayBuffer());
    const promise = localCompilation.then(() => compileLocal(rawBytes));
    localCompilation = promise.catch(() => {});
    return promise;
  }
  const response = await read(image);
  if (!response.ok) throw await refusal(response);
  const streamed = response.headers.get('Content-Type') === 'application/wasm';
  let prefix;
  if (streamed) {
    prefix = response.clone();
    module = await WebAssembly.compileStreaming(response).catch(error => { throw formatError(error); });
  } else {
    prefix = new Uint8Array(await response.arrayBuffer());
    module = await WebAssembly.compile(prefix).catch(error => { throw formatError(error); });
  }
  const imports = WebAssembly.Module.imports(module);
  const memoryImport = validateImports(imports);
  const { memory, start } = await heading(prefix).catch(error => {
    throw formatError(error);
  });
  if (memoryImport) {
    if (!memory) throw formatError(new Error('no env.memory type'));
    if (memory.shared && memory.maximum == null) {
      throw formatError(new Error('shared memory without a maximum'));
    }
  }
  validateExports(module, memoryImport);
  const unwinding = imports.filter(entry => entry.module === 'wasix_32v1' && UNWINDS.has(entry.name)).map(entry => `${entry.module}.${entry.name}`);
  let memoryBytes;
  if (image.pid !== 1 || unwinding.length) {
    if (image.asset) {
      const rawBytes = prefix instanceof Uint8Array ? prefix : new Uint8Array(await (await fetch(image.asset)).arrayBuffer());
      const promise = localCompilation.then(() => compileLocal(rawBytes));
      localCompilation = promise.catch(() => {});
      return promise;
    }
    const transformed = await forkable(image, image.pid === 1 ? FORKABLE : 'resources-v1');
    module = transformed.module;
    if (image.pid !== 1) memoryBytes = transformed.memoryBytes;
  }
  stats.compiled++;
  return { module, memory: memoryImport ? memory : undefined, memoryBytes, startSection: image.pid !== 1 || unwinding.length ? false : start };
}

// The server caches the transform by immutable content. Authorization is checked on every
// request before a cached output is returned; no Binaryen bundle reaches the browser.
async function forkable(image, profile) {
  const query = image.asset ? `path=${encodeURIComponent(image.path)}` : `token=${encodeURIComponent(image.token_read)}`;
  const response = await fetch(`/api/file?${query}&compile=${profile}`, {
    headers: {
      'X-Process-Token': image.token,
      'X-Process-Pid': String(image.pid),
      ...(image.instance_id ? { 'X-OS-Instance': image.instance_id } : {}),
    },
  });
  if (!response.ok) throw await refusal(response);
  const prefix = response.clone();
  const module = await WebAssembly.compileStreaming(response).catch(error => { throw formatError(error); });
  const { memories } = await heading(prefix);
  return { module, memoryBytes: memories.reduce((n, m) => n + m.initial * 65536, 0) };
}

// What may not run, said as the kernel would: ENOEXEC, with what was wrong. The caller names
// the file, as the shell says it.
function formatError(error) {
  return Object.assign(
    new Error(`cannot execute binary file: Exec format error (${error?.message ?? error})`),
    { errno: 'ENOEXEC' },
  );
}
const fail = why => {
  throw formatError(new Error(why));
};

// The imports a process may ask for, as their kinds too: WASI, os.sys and WASIX are
// functions; the only memory is WASIX's env.memory. Returns whether the image imports one.
function validateImports(imports) {
  let memory = false;
  for (const entry of imports) {
    if (entry.kind === 'function' && NAMESPACES.has(entry.module)) continue;
    if (entry.kind === 'function' && entry.module === 'wasi' && entry.name === 'thread-spawn') continue;
    if (entry.kind === 'memory' && entry.module === MEMORY.module && entry.name === MEMORY.name) {
      if (memory) fail(`duplicate import ${entry.module}.${entry.name}`);
      memory = true;
      continue;
    }
    fail(`unknown import ${entry.module}.${entry.name}`);
  }
  return memory;
}

const RUNTIME_IMPORTS = new Set(['memory_grow_pre', 'memory_grow_post']);

function validateTransformedImports(imports) {
  let memory = false;
  for (const entry of imports) {
    if (entry.kind === 'function' && NAMESPACES.has(entry.module)) continue;
    if (entry.kind === 'function' && entry.module === 'wasi' && entry.name === 'thread-spawn') continue;
    if (entry.kind === 'function' && entry.module === 'os_runtime' && RUNTIME_IMPORTS.has(entry.name)) continue;
    if (entry.kind === 'memory' && entry.module === MEMORY.module && entry.name === MEMORY.name) {
      if (memory) fail(`duplicate import ${entry.module}.${entry.name}`);
      memory = true;
      continue;
    }
    fail(`unknown import ${entry.module}.${entry.name}`);
  }
  return memory;
}

function validateTransformedExports(module, memoryImport) {
  const exports = WebAssembly.Module.exports(module);
  if (!exports.some(entry => entry.name === '_start' && entry.kind === 'function')) fail('no _start');
  if (!memoryImport && !exports.some(entry => entry.name === 'memory' && entry.kind === 'memory')) {
    fail('no memory');
  }
}

function validateExports(module, memoryImport) {
  const exports = WebAssembly.Module.exports(module);
  if (exports.some(entry => entry.name.startsWith('__tw_'))) fail('reserved runtime export');
  if (!exports.some(entry => entry.name === '_start' && entry.kind === 'function')) fail('no _start');
  if (!memoryImport && !exports.some(entry => entry.name === 'memory' && entry.kind === 'memory')) {
    fail('no memory');
  }
}

// Why the kernel refused to serve the image, as it said it: its errno and words, not one made
// up from the HTTP status. A reply without them (a proxy's, a device's) still gets a status's.
async function refusal(response) {
  let body;
  try {
    body = await response.json();
  } catch {
    // Not the kernel's JSON: the status is all it said.
  }
  const errno = typeof body?.errno === 'string'
    ? body.errno
    : response.status === 409 ? 'EBADF' : response.status === 404 ? 'ENOENT' : response.status >= 400 && response.status < 500 ? 'EACCES' : 'EIO';
  const message = typeof body?.error === 'string' ? body.error : errno;
  throw Object.assign(new Error(message), { errno });
}

// What the image's sections before its code say: the memory `env.memory` declares, as its
// import section has it ({initial, maximum, shared}), and whether it has a start section. Only
// that prefix is read, the sections' contents skipped but the imports'.
async function heading(prefix) {
  const { pull, close } = sourceOf(prefix);
  const cursor = new Cursor(pull);
  let memory, start = false;
  const memories = [];
  try {
    const magic = await cursor.bytes(4);
    if (magic[0] !== 0x00 || magic[1] !== 0x61 || magic[2] !== 0x73 || magic[3] !== 0x6d) {
      throw new Error('not a wasm module');
    }
    const version = await cursor.bytes(4);
    if (version[0] !== 1 || version[1] !== 0 || version[2] !== 0 || version[3] !== 0) {
      throw new Error('not wasm version 1');
    }
    for (;;) {
      let id;
      try {
        id = await cursor.u8();
      } catch {
        // The sections ended.
        return { memory, start, memories };
      }
      // Sections ascend (custom ones, 0, anywhere): past the start section (8), the elements,
      // data count, code and data follow, and nothing this asks of.
      if (id > 8) return { memory, start, memories };
      const size = await cursor.u32();
      if (id === 8) start = true;
      if (id === 5) {
        const count = await cursor.u32();
        for (let i = 0; i < count; i++) memories.push(await limits(cursor));
        continue;
      }
      if (id !== 2) {
        await cursor.skip(size);
        continue;
      }
      const count = await cursor.u32();
      for (let index = 0; index < count; index++) {
        const module = await cursor.string();
        const name = await cursor.string();
        const kind = await cursor.u8();
        if (kind === 0) {
          await cursor.u32();
        } else if (kind === 1) {
          await cursor.u8();
          await limits(cursor);
        } else if (kind === 2) {
          const type = await limits(cursor);
          memories.push(type);
          if (module === MEMORY.module && name === MEMORY.name) memory = type;
        } else if (kind === 3) {
          await cursor.u8();
          await cursor.u8();
        } else if (kind === 4) {
          await cursor.u8();
          await cursor.u32();
        } else {
          throw new Error(`unknown import kind ${kind}`);
        }
      }
    }
  } finally {
    close();
  }
}

// A memory's limits from the binary: flags (0x1 maximum, 0x2 shared), minimum, then maximum.
async function limits(cursor) {
  const flags = await cursor.u32();
  if (flags & ~3) throw new Error('unknown memory limits flags');
  const initial = await cursor.u32();
  const maximum = flags & 1 ? await cursor.u32() : undefined;
  return { initial, maximum, shared: (flags & 2) !== 0 };
}

// The prefix's bytes, chunk by chunk: a Response's stream, or bytes already read.
function sourceOf(prefix) {
  if (prefix instanceof Response) {
    const reader = prefix.body.getReader();
    return {
      pull: async () => {
        const { value, done } = await reader.read();
        return done ? null : value;
      },
      close: () => reader.cancel().catch(() => { /* the compiler is done with it */ }),
    };
  }
  let at = 0;
  return {
    pull: async () => {
      if (at >= prefix.length) return null;
      const chunk = prefix.subarray(at, at + 65536);
      at += chunk.length;
      return chunk;
    },
    close: () => {},
  };
}

// A cursor over a pull source, with the binary format's integers and strings.
class Cursor {
  constructor(pull) {
    this.pull = pull;
    this.buf = new Uint8Array(0);
    this.at = 0;
    this.ended = false;
  }

  async need(length) {
    while (this.buf.length - this.at < length) {
      if (this.ended) throw new Error('truncated wasm');
      const chunk = await this.pull();
      const rest = this.buf.subarray(this.at);
      if (!chunk) {
        this.ended = true;
        if (rest.length < length) throw new Error('truncated wasm');
      } else {
        const next = new Uint8Array(rest.length + chunk.length);
        next.set(rest);
        next.set(chunk, rest.length);
        this.buf = next;
        this.at = 0;
      }
    }
  }

  async bytes(length) {
    await this.need(length);
    const bytes = this.buf.subarray(this.at, this.at + length);
    this.at += length;
    return bytes;
  }

  async u8() {
    await this.need(1);
    return this.buf[this.at++];
  }

  async u32() {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = await this.u8();
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      if (shift >= 28) throw new Error('malformed wasm integer');
    }
  }

  async skip(length) {
    await this.need(length);
    this.at += length;
  }

  async string() {
    const length = await this.u32();
    return new TextDecoder().decode(await this.bytes(length));
  }
}
