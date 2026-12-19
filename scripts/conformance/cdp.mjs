// Zero-dependency Chromium CDP driver over `--remote-debugging-pipe` (fds 3/4),
// mirroring `xtask/src/cdp/` for the Node conformance runner and browser gate.
import { spawnSync } from 'node:child_process';
import { closeSync, existsSync, openSync, readdirSync, readSync, realpathSync, statSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { groupMembers, start } from '../process.mjs';

const COMMAND_TIMEOUT = 30000;
const EVAL_TIMEOUT = 300000;
const CLOSE_TIMEOUT = 1500;
const MAX_FRAME_BYTES = 32 * 1024 * 1024;
const STDERR_LIMIT = 8192;

const CONTEXT_GONE_PATTERNS = [
  'Cannot find context',
  'Cannot find default execution context',
  'Cannot find object',
  'Execution context was destroyed',
  'Inspected target navigated',
  'Session with given id not found',
];

function timeoutError(message) {
  return Object.assign(new Error(message), { name: 'TimeoutError' });
}

function isContextGone(error) {
  return error?.cdpCode !== undefined && CONTEXT_GONE_PATTERNS.some(s => String(error.message).includes(s));
}

function isExecutable(filePath) {
  try {
    const info = statSync(filePath);
    return info.isFile() && (info.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function isShebangScript(filePath) {
  let fd;
  try {
    fd = openSync(filePath, 'r');
    const magic = Buffer.alloc(2);
    return readSync(fd, magic, 0, 2, 0) === 2 && magic[0] === 0x23 && magic[1] === 0x21;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

function usablePathBinary(filePath) {
  if (!isExecutable(filePath)) return false;
  if (!isShebangScript(filePath)) return true;
  // Distro launcher scripts can outlive their installation directory.
  const env = { ...process.env };
  delete env.DISPLAY;
  const result = spawnSync(filePath, ['--version'], {
    env,
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: 3000,
    encoding: 'utf8',
  });
  if (result.error || result.status !== 0) return false;
  return (result.stdout || '').split(/\s+/).some(word => /^\d/.test(word));
}

function newestCachedChromium(cacheDir) {
  let entries;
  try {
    entries = readdirSync(cacheDir);
  } catch {
    return null;
  }
  let best = null;
  for (const name of entries) {
    const match = /^chromium-(\d+)$/.exec(name);
    if (!match) continue;
    const rev = Number(match[1]);
    if (!Number.isSafeInteger(rev)) continue;
    const candidate = join(cacheDir, name, 'chrome-linux64', 'chrome');
    if (!isExecutable(candidate)) continue;
    if (!best || rev > best.rev) best = { rev, path: candidate };
  }
  return best?.path ?? null;
}

export function discoverChromium({
  explicit = process.env.OS_CHROMIUM_BIN,
  home = process.env.HOME || homedir(),
  pathEnv = process.env.PATH,
} = {}) {
  if (explicit && isExecutable(explicit)) return explicit;
  if (home) {
    const cached = newestCachedChromium(join(home, '.cache', 'ms-playwright'));
    if (cached) return cached;
  }
  if (pathEnv) {
    const dirs = pathEnv.split(delimiter).filter(Boolean);
    for (const name of ['chromium', 'chromium-browser', 'google-chrome-stable', 'google-chrome']) {
      for (const dir of dirs) {
        const candidate = join(dir, name);
        if (usablePathBinary(candidate)) return candidate;
      }
    }
  }
  throw new Error('no executable Chromium found in OS_CHROMIUM_BIN, ~/.cache/ms-playwright, or PATH');
}

function canonicalGrantPath(targetPath) {
  const abs = resolve(targetPath);
  try {
    return realpathSync(abs);
  } catch {
    try {
      return join(realpathSync(dirname(abs)), basename(abs));
    } catch {
      return abs;
    }
  }
}

function chromeTimestampMicros(nowMs = Date.now()) {
  // Windows FILETIME microseconds since 1601-01-01T00:00:00Z, used by Chromium content settings.
  return String((BigInt(nowMs) + 11644473600000n) * 1000n);
}

export async function writeDirectoryPermissionsPrefs(profileDir, options = undefined) {
  // Full Chromium's persistent profile grants selected real directory handles;
  // incognito contexts and headless-shell deny File System Access write grants.
  // When explicit origin/path grants are supplied, seed strictly Chromium's
  // origin-scoped extended-permission + file_system_access_chooser_data entries
  // (omitting legacy global read/write guard defaults so ungranted directories
  // stay gated across Chromium versions). Retain the legacy guard defaults only
  // when callers omit explicit grants.
  const defaultDir = join(profileDir, 'Default');
  await mkdir(defaultDir, { recursive: true });
  const grants = [];
  if (options?.origin && Array.isArray(options?.paths) && options.paths.length > 0) {
    grants.push({ origin: options.origin, paths: options.paths });
  }
  if (Array.isArray(options?.grants)) {
    for (const grant of options.grants) {
      if (grant?.origin && Array.isArray(grant?.paths) && grant.paths.length > 0) {
        grants.push(grant);
      } else if (grant?.origin && typeof grant?.path === 'string') {
        grants.push({ origin: grant.origin, paths: [grant.path] });
      }
    }
  }
  const prefs = { profile: {} };
  if (grants.length > 0) {
    const lastModified = chromeTimestampMicros();
    const extendedPermissions = {};
    const chooserData = {};
    for (const grant of grants) {
      const pattern = `${new URL(grant.origin).origin},*`;
      extendedPermissions[pattern] = { last_modified: lastModified, setting: 1 };
      const existing = chooserData[pattern]?.setting?.['chosen-objects'] ?? [];
      const seenPaths = new Set(existing.map(entry => entry.path));
      for (const rawPath of grant.paths) {
        const resolvedPath = canonicalGrantPath(rawPath);
        if (seenPaths.has(resolvedPath)) continue;
        seenPaths.add(resolvedPath);
        existing.push({
          'display-name': basename(resolvedPath),
          'is-directory': true,
          path: resolvedPath,
          readable: true,
          writable: true,
        });
      }
      chooserData[pattern] = {
        last_modified: lastModified,
        setting: { 'chosen-objects': existing },
      };
    }
    prefs.profile.content_settings = {
      exceptions: {
        file_system_access_extended_permission: extendedPermissions,
        file_system_access_chooser_data: chooserData,
      },
    };
  } else {
    prefs.profile.default_content_setting_values = {
      file_system_read_guard: 1,
      file_system_write_guard: 1,
    };
  }
  await writeFile(join(defaultDir, 'Preferences'), JSON.stringify(prefs));
  return profileDir;
}

function remoteText(object) {
  if (!object || typeof object !== 'object') return '';
  if (Object.hasOwn(object, 'value')) {
    return typeof object.value === 'string' ? object.value : JSON.stringify(object.value);
  }
  return object.description || object.unserializableValue || object.type || '';
}

function exceptionText(details) {
  const base = remoteText(details?.exception) || details?.text || 'JavaScript exception';
  if (details?.url) return `${base} at ${details.url}:${(details.lineNumber ?? 0) + 1}`;
  return base;
}

function decodeRemoteValue(result) {
  if (!result || typeof result !== 'object') return undefined;
  if (Object.hasOwn(result, 'value')) return result.value;
  switch (result.unserializableValue) {
    case 'NaN': return Number.NaN;
    case 'Infinity': return Number.POSITIVE_INFINITY;
    case '-Infinity': return Number.NEGATIVE_INFINITY;
    case '-0': return -0;
    default: return undefined;
  }
}

function compileExpression(fnOrExpr, arg) {
  if (typeof fnOrExpr === 'string') return fnOrExpr;
  if (typeof fnOrExpr !== 'function') throw new TypeError('CDP evaluate expects a function or expression string');
  const serialized = arg === undefined ? '' : JSON.stringify(arg);
  return `(${fnOrExpr.toString()})(${serialized})`;
}

function compileScriptSource(fnOrSource) {
  if (typeof fnOrSource === 'string') return fnOrSource;
  if (typeof fnOrSource === 'function') return `(${fnOrSource.toString()})()`;
  throw new TypeError('addInitScript expects a function or source string');
}

function urlPatternToRegex(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
  return new RegExp('^' + escaped + '$');
}

export class CdpTransport {
  constructor(reader, writer, { maxFrameBytes = MAX_FRAME_BYTES } = {}) {
    this.reader = reader;
    this.writer = writer;
    this.maxFrameBytes = maxFrameBytes;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Set();
    this.closeListeners = new Set();
    this.closed = false;
    this.closeError = null;
    this._chunks = [];
    this._bufferedBytes = 0;
    this._writeChain = Promise.resolve();

    reader.on('data', chunk => this._onData(chunk));
    reader.on('end', () => this._failAll(new Error('Chromium closed the debugging pipe')));
    reader.on('close', () => this._failAll(new Error('Chromium closed the debugging pipe')));
    reader.on('error', err => this._failAll(err));
    writer.on('error', err => this._failAll(err));
  }

  _onData(chunk) {
    if (this.closed) return;
    let offset = 0;
    while (offset < chunk.length) {
      const nul = chunk.indexOf(0, offset);
      if (nul === -1) {
        const tail = offset === 0 ? chunk : chunk.subarray(offset);
        this._bufferedBytes += tail.length;
        if (this._bufferedBytes > this.maxFrameBytes) {
          this._failAll(new Error(`CDP frame exceeds ${this.maxFrameBytes} bytes`));
          return;
        }
        this._chunks.push(tail);
        return;
      }
      const part = chunk.subarray(offset, nul);
      if (this._bufferedBytes + part.length > this.maxFrameBytes) {
        this._failAll(new Error(`CDP frame exceeds ${this.maxFrameBytes} bytes`));
        return;
      }
      let frame;
      if (this._chunks.length === 0) {
        frame = part;
      } else {
        if (part.length > 0) this._chunks.push(part);
        frame = Buffer.concat(this._chunks, this._bufferedBytes + part.length);
        this._chunks = [];
        this._bufferedBytes = 0;
      }
      offset = nul + 1;
      let parsed;
      try {
        parsed = JSON.parse(frame.toString('utf8'));
      } catch (error) {
        this._failAll(new Error(`invalid CDP JSON frame: ${error.message}`));
        return;
      }
      this._dispatch(parsed);
      if (this.closed) return;
    }
  }

  _dispatch(message) {
    if (typeof message.id === 'number') {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      if (entry.timer) clearTimeout(entry.timer);
      if (message.error) {
        const err = Object.assign(
          new Error(`CDP error ${message.error.code ?? ''}: ${message.error.message ?? 'unknown protocol error'}`.trim()),
          { cdpCode: message.error.code ?? -1 },
        );
        entry.reject(err);
      } else if (Object.hasOwn(message, 'result')) {
        entry.resolve(message.result);
      } else {
        entry.reject(new Error(`CDP reply ${message.id} has neither result nor error`));
      }
      return;
    }
    if (typeof message.method === 'string') {
      const event = {
        sessionId: message.sessionId ?? null,
        method: message.method,
        params: message.params ?? {},
      };
      for (const listener of [...this.listeners]) {
        try {
          listener(event);
        } catch {}
      }
    }
  }

  _failAll(error) {
    if (this.closed) return;
    this.closed = true;
    this.closeError = error;
    for (const entry of this.pending.values()) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.reject(error);
    }
    this.pending.clear();
    this.listeners.clear();
    for (const listener of [...this.closeListeners]) {
      try { listener(error); } catch {}
    }
    this.closeListeners.clear();
    this._chunks = [];
    this._bufferedBytes = 0;
  }

  onEvent(listener) {
    if (this.closed) return () => {};
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  onClose(listener) {
    if (this.closed) {
      listener(this.closeError || new Error('CDP transport closed'));
      return () => {};
    }
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  send(sessionId, method, params = {}, timeoutMs = COMMAND_TIMEOUT) {
    if (this.closed) return Promise.reject(this.closeError || new Error('CDP transport closed'));
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    const frame = Buffer.from(JSON.stringify(payload) + '\0', 'utf8');

    return new Promise((resolve, reject) => {
      const entry = { resolve, reject, timer: null };
      if (timeoutMs > 0) {
        entry.timer = setTimeout(() => {
          if (!this.pending.delete(id)) return;
          reject(timeoutError(`CDP ${method} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        entry.timer.unref?.();
      }
      this.pending.set(id, entry);

      this._writeChain = this._writeChain.then(() => this._writeFrame(frame)).catch(err => {
        const pending = this.pending.get(id);
        if (pending) {
          this.pending.delete(id);
          if (pending.timer) clearTimeout(pending.timer);
          pending.reject(err);
        }
      });
    });
  }

  _writeFrame(frame) {
    if (this.closed) return Promise.reject(this.closeError || new Error('CDP transport closed'));
    return new Promise((resolve, reject) => {
      const onError = err => { cleanup(); reject(err); };
      const onClose = () => { cleanup(); reject(this.closeError || new Error('CDP pipe closed')); };
      const onDrain = () => { cleanup(); resolve(); };
      const cleanup = () => {
        this.writer.off('error', onError);
        this.writer.off('close', onClose);
        this.writer.off('drain', onDrain);
      };
      this.writer.once('error', onError);
      this.writer.once('close', onClose);
      try {
        if (this.writer.write(frame)) {
          cleanup();
          resolve();
        } else {
          this.writer.once('drain', onDrain);
        }
      } catch (err) {
        cleanup();
        reject(err);
      }
    });
  }

  close() {
    this._failAll(new Error('CDP transport closed'));
    try { this.writer.end(); } catch {}
    try { this.writer.destroy(); } catch {}
    try { this.reader.destroy(); } catch {}
  }
}

class OpaqueFrame {
  constructor(page, frameId, selector) {
    this.page = page;
    this.frameId = frameId;
    this.selector = selector;
  }

  async evaluate(fnOrExpr, arg = undefined, { timeout = EVAL_TIMEOUT } = {}) {
    const target = this.page._findFrameContext(this.frameId);
    if (!target) throw new Error(`no execution context for frame ${this.selector}`);
    const expression = compileExpression(fnOrExpr, arg);
    const result = await this.page._runtimeEvaluate(target.sessionId, target.contextId, expression, {
      returnByValue: true,
      timeout,
    });
    return decodeRemoteValue(result);
  }

  async waitForFunction(fnOrExpr, arg = undefined, timeoutOrOptions = {}) {
    const opts = typeof timeoutOrOptions === 'number' ? { timeout: timeoutOrOptions } : (timeoutOrOptions || {});
    const timeout = opts.timeout ?? COMMAND_TIMEOUT;
    const interval = opts.interval ?? 50;
    const deadline = Date.now() + timeout;
    let lastError = null;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        const suffix = lastError ? `; last error: ${lastError.message}` : '';
        throw timeoutError(`waitForFunction timed out after ${timeout}ms in ${this.selector}${suffix}`);
      }
      const target = this.page._findFrameContext(this.frameId);
      if (target) {
        try {
          const expression = compileExpression(fnOrExpr, arg);
          const result = await this.page._runtimeEvaluate(target.sessionId, target.contextId, expression, {
            returnByValue: true,
            timeout: Math.min(remaining, COMMAND_TIMEOUT),
          });
          const value = decodeRemoteValue(result);
          if (value) return value;
          lastError = null;
        } catch (error) {
          if (error.name === 'TimeoutError' || isContextGone(error)) lastError = error;
          else throw error;
        }
      }
      const sleepMs = Math.min(interval, Math.max(1, deadline - Date.now()));
      await new Promise(resolve => setTimeout(resolve, sleepMs));
    }
  }
}

export class Page {
  constructor(context, targetId, sessionId) {
    this.context = context;
    this.transport = context.browser.transport;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.closed = false;
    this._sessions = new Map([[sessionId, { kind: 'frame', parent: null, targetId, worlds: new Map() }]]);
    this._headerRules = [];
    this._loadedLoaders = new Set();
    this._loadWaiters = new Map();
    this._unsubscribe = this.transport.onEvent(event => this._onEvent(event));
    this._unsubscribeClose = this.transport.onClose(err => this._rejectLoadWaiters(err));
  }

  _rejectLoadWaiters(error) {
    for (const waiters of this._loadWaiters.values()) {
      for (const waiter of waiters) waiter.reject(error);
    }
    this._loadWaiters.clear();
  }

  static async attach(context, targetId) {
    const transport = context.browser.transport;
    const { sessionId } = await transport.send(null, 'Target.attachToTarget', { targetId, flatten: true });
    const page = new Page(context, targetId, sessionId);
    try {
      for (const method of ['Page.enable', 'Runtime.enable', 'DOM.enable', 'Network.enable']) {
        await page.send(method);
      }
      await page.send('Page.setLifecycleEventsEnabled', { enabled: true });
      await page.send('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      });
      const { width, height } = context.viewport;
      await page.send('Emulation.setDeviceMetricsOverride', {
        width,
        height,
        deviceScaleFactor: 1,
        mobile: false,
      });
      await page.send('Emulation.setFocusEmulationEnabled', { enabled: true });
      for (const source of context.initScripts) {
        await page.send('Page.addScriptToEvaluateOnNewDocument', { source });
      }
      return page;
    } catch (error) {
      await page.close().catch(() => {});
      throw error;
    }
  }

  send(method, params = {}, timeoutMs = COMMAND_TIMEOUT) {
    return this.transport.send(this.sessionId, method, params, timeoutMs);
  }

  _onEvent(event) {
    const source = event.sessionId;
    if (!source) return;
    const session = this._sessions.get(source);
    if (!session) return;
    const p = event.params;

    switch (event.method) {
      case 'Page.lifecycleEvent':
        if (source === this.sessionId && p.name === 'load' && typeof p.loaderId === 'string') {
          this._loadedLoaders.add(p.loaderId);
          if (this._loadedLoaders.size > 64) {
            this._loadedLoaders.delete(this._loadedLoaders.values().next().value);
          }
          const waiters = this._loadWaiters.get(p.loaderId);
          if (waiters) {
            this._loadWaiters.delete(p.loaderId);
            for (const waiter of waiters) waiter.resolve();
          }
        }
        break;
      case 'Target.attachedToTarget': {
        const childSession = p.sessionId;
        const type = p.targetInfo?.type;
        const targetId = p.targetInfo?.targetId;
        if (!childSession) break;
        if (type === 'iframe' && targetId) {
          this._sessions.set(childSession, { kind: 'frame', parent: source, targetId, worlds: new Map() });
          void this._configureChildFrame(childSession, Boolean(p.waitingForDebugger));
        } else if (p.waitingForDebugger) {
          void this.transport.send(childSession, 'Runtime.runIfWaitingForDebugger', {}, COMMAND_TIMEOUT).catch(() => {});
        }
        break;
      }
      case 'Target.detachedFromTarget':
        if (p.sessionId) this._detachSession(p.sessionId);
        break;
      case 'Runtime.executionContextCreated': {
        const ctx = p.context;
        const frameId = ctx?.auxData?.frameId;
        if (typeof ctx?.id === 'number' && typeof frameId === 'string') {
          let list = session.worlds.get(frameId);
          if (!list) {
            list = [];
            session.worlds.set(frameId, list);
          }
          list.push({ id: ctx.id, isDefault: ctx.auxData?.isDefault === true });
        }
        break;
      }
      case 'Runtime.executionContextDestroyed':
        if (typeof p.executionContextId === 'number') {
          for (const [frameId, list] of session.worlds) {
            const filtered = list.filter(w => w.id !== p.executionContextId);
            if (filtered.length) session.worlds.set(frameId, filtered);
            else session.worlds.delete(frameId);
          }
        }
        break;
      case 'Runtime.executionContextsCleared':
        session.worlds.clear();
        break;
      case 'Fetch.requestPaused':
        if (typeof p.requestId === 'string') {
          void this._handlePausedRequest(source, p);
        }
        break;
      default:
        break;
    }
  }

  _detachSession(sessionId) {
    this._sessions.delete(sessionId);
    for (const [id, info] of [...this._sessions]) {
      if (info.parent === sessionId) this._detachSession(id);
    }
  }

  async _configureChildFrame(childSession, waitingForDebugger) {
    try {
      await this.transport.send(childSession, 'Runtime.enable', {}, COMMAND_TIMEOUT);
      await this.transport.send(childSession, 'Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      }, COMMAND_TIMEOUT);
      if (this._headerRules.length > 0) {
        await this.transport.send(childSession, 'Fetch.enable', {
          patterns: this._headerRules.map(r => ({ urlPattern: r.urlPattern, requestStage: 'Request' })),
        }, COMMAND_TIMEOUT);
      }
    } catch {} finally {
      if (waitingForDebugger) {
        await this.transport.send(childSession, 'Runtime.runIfWaitingForDebugger', {}, COMMAND_TIMEOUT).catch(() => {});
      }
    }
  }

  async _handlePausedRequest(sessionId, params) {
    const url = params.request?.url || '';
    const matching = this._headerRules.filter(rule => rule.regex.test(url));
    try {
      if (matching.length === 0) {
        await this.transport.send(sessionId, 'Fetch.continueRequest', { requestId: params.requestId }, COMMAND_TIMEOUT);
        return;
      }
      const headers = new Map();
      for (const [name, value] of Object.entries(params.request?.headers || {})) {
        headers.set(name.toLowerCase(), { name, value: String(value) });
      }
      for (const rule of matching) {
        headers.set(rule.name.toLowerCase(), { name: rule.name, value: rule.value });
      }
      await this.transport.send(sessionId, 'Fetch.continueRequest', {
        requestId: params.requestId,
        headers: [...headers.values()],
      }, COMMAND_TIMEOUT);
    } catch {}
  }

  _findFrameContext(frameId) {
    let best = null;
    for (const [sessionId, session] of this._sessions) {
      const worlds = session.worlds.get(frameId);
      if (!worlds?.length) continue;
      const world = worlds.find(w => w.isDefault) || worlds[0];
      const score = (world.isDefault ? 2 : 0) + (session.targetId === frameId ? 1 : 0);
      if (!best || score > best.score) best = { score, sessionId, contextId: world.id };
    }
    return best ? { sessionId: best.sessionId, contextId: best.contextId } : null;
  }

  async _runtimeEvaluate(sessionId, contextId, expression, { returnByValue = true, userGesture = false, timeout = EVAL_TIMEOUT } = {}) {
    const params = { expression, returnByValue, awaitPromise: true };
    if (contextId !== null && contextId !== undefined) params.contextId = contextId;
    if (userGesture) params.userGesture = true;
    const reply = await this.transport.send(sessionId, 'Runtime.evaluate', params, timeout);
    if (reply.exceptionDetails) {
      throw new Error(exceptionText(reply.exceptionDetails));
    }
    return reply.result;
  }

  async addInitScript(fnOrSource) {
    const source = compileScriptSource(fnOrSource);
    await this.send('Page.addScriptToEvaluateOnNewDocument', { source });
  }

  async setRequestHeader(urlPattern, name, value) {
    this._headerRules.push({ urlPattern, regex: urlPatternToRegex(urlPattern), name, value });
    const patterns = this._headerRules.map(r => ({ urlPattern: r.urlPattern, requestStage: 'Request' }));
    for (const sessionId of [...this._sessions.keys()]) {
      await this.transport.send(sessionId, 'Fetch.enable', { patterns }, COMMAND_TIMEOUT).catch(() => {});
    }
  }

  async navigate(url, { timeout = COMMAND_TIMEOUT } = {}) {
    const reply = await this.send('Page.navigate', { url }, timeout);
    if (reply.errorText) throw new Error(`navigating to ${url}: ${reply.errorText}`);
    const loaderId = reply.loaderId;
    if (!loaderId || this._loadedLoaders.has(loaderId)) return;
    let waiter, timer;
    const loaded = new Promise((resolve, reject) => { waiter = { resolve, reject }; });
    let waiters = this._loadWaiters.get(loaderId);
    if (!waiters) {
      waiters = new Set();
      this._loadWaiters.set(loaderId, waiters);
    }
    waiters.add(waiter);
    try {
      await Promise.race([
        loaded,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(timeoutError(`navigation to ${url} timed out after ${timeout}ms`)), timeout);
          timer.unref?.();
        }),
      ]);
    } finally {
      clearTimeout(timer);
      waiters.delete(waiter);
      if (waiters.size === 0) this._loadWaiters.delete(loaderId);
    }
  }

  goto(url, options) {
    return this.navigate(url, options);
  }

  async evaluate(fnOrExpr, arg = undefined, { timeout = EVAL_TIMEOUT, userGesture = false } = {}) {
    const expression = compileExpression(fnOrExpr, arg);
    const result = await this._runtimeEvaluate(this.sessionId, null, expression, {
      returnByValue: true,
      userGesture,
      timeout,
    });
    return decodeRemoteValue(result);
  }

  async waitForFunction(fnOrExpr, arg = undefined, timeoutOrOptions = {}) {
    const opts = typeof timeoutOrOptions === 'number' ? { timeout: timeoutOrOptions } : (timeoutOrOptions || {});
    const timeout = opts.timeout ?? COMMAND_TIMEOUT;
    const interval = opts.interval ?? 50;
    const deadline = Date.now() + timeout;
    let lastError = null;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        const suffix = lastError ? `; last error: ${lastError.message}` : '';
        throw timeoutError(`waitForFunction timed out after ${timeout}ms${suffix}`);
      }
      try {
        const expression = compileExpression(fnOrExpr, arg);
        const result = await this._runtimeEvaluate(this.sessionId, null, expression, {
          returnByValue: true,
          timeout: Math.min(remaining, COMMAND_TIMEOUT),
        });
        const value = decodeRemoteValue(result);
        if (value) return value;
        lastError = null;
      } catch (error) {
        if (error.name === 'TimeoutError' || isContextGone(error)) lastError = error;
        else throw error;
      }
      const sleepMs = Math.min(interval, Math.max(1, deadline - Date.now()));
      await new Promise(resolve => setTimeout(resolve, sleepMs));
    }
  }

  async dispatchDragFiles(x, y, paths) {
    const data = { items: [], files: paths, dragOperationsMask: 1 };
    for (const type of ['dragEnter', 'dragOver', 'drop']) {
      await this.send('Input.dispatchDragEvent', { type, x, y, data });
    }
  }

  async clickPoint(x, y) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    await this.send('Input.dispatchMouseEvent', {
      type: 'mousePressed',
      x,
      y,
      button: 'left',
      buttons: 1,
      clickCount: 1,
    });
    await this.send('Input.dispatchMouseEvent', {
      type: 'mouseReleased',
      x,
      y,
      button: 'left',
      buttons: 0,
      clickCount: 1,
    });
  }

  async clickSelector(selector) {
    const point = await this.evaluate(sel => {
      const el = document.querySelector(sel);
      if (!el) throw new Error('missing element ' + sel);
      el.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
      const rect = el.getBoundingClientRect();
      if (!rect.width || !rect.height) throw new Error('empty bounds for ' + sel);
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    }, selector);
    await this.clickPoint(point.x, point.y);
  }

  async clearCookies() {
    await this.send('Network.clearBrowserCookies');
  }

  async _iframeFrameId(selector, timeout) {
    const expression = `document.querySelector(${JSON.stringify(selector)})`;
    const remote = await this._runtimeEvaluate(this.sessionId, null, expression, {
      returnByValue: false,
      timeout,
    });
    const objectId = remote?.objectId;
    if (!objectId) return null;
    try {
      const { node } = await this.send('DOM.describeNode', { objectId, depth: 0 }, timeout);
      return node?.contentDocument?.frameId || node?.frameId || null;
    } finally {
      await this.send('Runtime.releaseObject', { objectId }, COMMAND_TIMEOUT).catch(() => {});
    }
  }

  async opaqueFrame(iframeSelector, timeout = COMMAND_TIMEOUT) {
    const deadline = Date.now() + timeout;
    let lastError = null;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        const suffix = lastError ? `; last error: ${lastError.message}` : '';
        throw timeoutError(`opaqueFrame(${iframeSelector}) timed out after ${timeout}ms${suffix}`);
      }
      try {
        const frameId = await this._iframeFrameId(iframeSelector, Math.min(remaining, COMMAND_TIMEOUT));
        if (frameId && this._findFrameContext(frameId)) {
          return new OpaqueFrame(this, frameId, iframeSelector);
        }
        lastError = null;
      } catch (error) {
        if (error.name === 'TimeoutError' || isContextGone(error)) lastError = error;
        else throw error;
      }
      await new Promise(resolve => setTimeout(resolve, Math.min(50, Math.max(1, deadline - Date.now()))));
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    this._unsubscribe();
    this._unsubscribeClose();
    this._rejectLoadWaiters(new Error('page closed'));
    this.context.pages.delete(this);
    await this.transport.send(null, 'Target.closeTarget', { targetId: this.targetId }, CLOSE_TIMEOUT).catch(() => {});
  }
}

export class BrowserContext {
  constructor(browser, id, { viewport } = {}) {
    this.browser = browser;
    this.id = id;
    this.viewport = viewport || browser.viewport;
    this.initScripts = [];
    this.pages = new Set();
    this.closed = false;
  }

  addInitScript(fnOrSource) {
    const source = compileScriptSource(fnOrSource);
    if (!this.initScripts.includes(source)) this.initScripts.push(source);
    return Promise.resolve();
  }

  async newPage() {
    const params = { url: 'about:blank' };
    if (this.id) params.browserContextId = this.id;
    const { targetId } = await this.browser.transport.send(null, 'Target.createTarget', params);
    const page = await Page.attach(this, targetId);
    this.pages.add(page);
    return page;
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    if (this.id === null) {
      await this.browser.close();
      return;
    }
    for (const page of [...this.pages]) await page.close().catch(() => {});
    await this.browser.transport
      .send(null, 'Target.disposeBrowserContext', { browserContextId: this.id }, CLOSE_TIMEOUT)
      .catch(() => {});
  }
}

async function stopBrowserGroup(child, { gracefulMs = 3000, termMs = 2000, killMs = 3000 } = {}) {
  if (!child?.pid) return;
  const pid = child.pid;
  const leaderExited = () => child.exitCode !== null || child.signalCode !== null;
  const exited = leaderExited() ? Promise.resolve() : new Promise(resolve => child.once('exit', resolve));
  const waitLeader = ms => Promise.race([
    exited.then(() => true),
    new Promise(resolve => { const t = setTimeout(() => resolve(false), ms); t.unref?.(); }),
  ]);

  const ours = () => !child.groupGone && (!leaderExited() || !existsSync('/proc/' + pid));
  const liveMembers = () => {
    if (!ours()) {
      child.groupGone = true;
      return [];
    }
    try {
      return groupMembers(pid).filter(m => m.state !== 'Z');
    } catch {
      return [];
    }
  };
  const signalGroup = signal => {
    if (!ours()) {
      child.groupGone = true;
      return false;
    }
    try {
      process.kill(-pid, signal);
      return true;
    } catch (error) {
      if (error.code === 'ESRCH') {
        child.groupGone = true;
        return false;
      }
      throw error;
    }
  };

  // Let Chromium exit cleanly after Browser.close so it reaps its own children first.
  if (gracefulMs > 0 && !leaderExited()) {
    await waitLeader(gracefulMs);
  }

  for (const [signal, waitMs] of [['SIGTERM', termMs], ['SIGKILL', killMs]]) {
    const alive = !leaderExited() || liveMembers().length > 0;
    if (!alive) break;
    signalGroup(signal);
    const deadline = Date.now() + waitMs;
    while ((!leaderExited() || liveMembers().length > 0) && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 25));
    }
  }

  const survivors = liveMembers();
  if (survivors.length > 0) {
    const listed = survivors.map(s => `${s.pid} (${s.state})`).join(', ');
    throw Object.assign(
      new Error(`browser process group ${pid} still running after SIGKILL: ${listed}`),
      { survivors, retainDependents: true },
    );
  }
  await exited;
}

export class Browser {
  constructor({ child, transport, version, viewport, profileDir, ownsProfileDir }) {
    this.child = child;
    this.pid = child.pid;
    this.transport = transport;
    this._version = version;
    this.viewport = viewport;
    this.profileDir = profileDir;
    this.ownsProfileDir = ownsProfileDir;
    this.defaultContext = new BrowserContext(this, null, { viewport });
    this._closing = null;
  }

  version() {
    return this._version;
  }

  async newContext({ viewport } = {}) {
    const { browserContextId } = await this.transport.send(null, 'Target.createBrowserContext', {
      disposeOnDetach: true,
    });
    return new BrowserContext(this, browserContextId, { viewport: viewport || this.viewport });
  }

  newPage() {
    return this.defaultContext.newPage();
  }

  close() {
    if (this._closing) return this._closing;
    this._closing = (async () => {
      await this.transport.send(null, 'Browser.close', {}, CLOSE_TIMEOUT).catch(() => {});
      this.transport.close();
      try {
        await stopBrowserGroup(this.child);
      } finally {
        if (this.ownsProfileDir && this.profileDir) {
          await rm(this.profileDir, { recursive: true, force: true }).catch(() => {});
        }
      }
    })();
    return this._closing;
  }
}

export async function launchBrowser(options = {}) {
  const {
    executablePath,
    userDataDir,
    viewport = { width: 1440, height: 1000 },
    args = [],
    headless = true,
  } = options;
  const bin = executablePath || discoverChromium();
  const ownsProfileDir = !userDataDir;
  const profileDir = userDataDir || await mkdtemp(join(tmpdir(), 'os-conformance-cdp-'));
  if (!existsSync(join(profileDir, 'Default', 'Preferences'))) {
    await writeDirectoryPermissionsPrefs(profileDir);
  }
  const xdgConfig = join(profileDir, '.xdg-config');
  const xdgCache = join(profileDir, '.xdg-cache');
  await Promise.all([
    mkdir(xdgConfig, { recursive: true }),
    mkdir(xdgCache, { recursive: true }),
  ]);

  let resolved = bin;
  try { resolved = realpathSync(bin); } catch {}
  const isHeadlessShell = basename(bin) === 'chrome-headless-shell' || basename(resolved) === 'chrome-headless-shell';

  const chromeArgs = [
    ...(headless && !isHeadlessShell ? ['--headless=new'] : []),
    '--no-sandbox',
    '--ozone-platform=headless',
    '--use-gl=angle',
    '--use-angle=swiftshader',
    '--enable-unsafe-swiftshader',
    '--allow-loopback-in-peer-connection',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-default-apps',
    '--disable-extensions',
    '--disable-sync',
    '--mute-audio',
    '--remote-debugging-pipe',
    `--user-data-dir=${profileDir}`,
  ];
  for (const extra of args) {
    if (!chromeArgs.includes(extra)) chromeArgs.push(extra);
  }

  const env = { ...process.env, XDG_CONFIG_HOME: xdgConfig, XDG_CACHE_HOME: xdgCache };
  delete env.DISPLAY;

  let stderrTail = '';
  const child = start(bin, chromeArgs, {
    detached: true,
    env,
    stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'],
  });
  child.stderr.on('data', chunk => {
    stderrTail = (stderrTail + chunk.toString('utf8')).slice(-STDERR_LIMIT);
  });

  const transport = new CdpTransport(child.stdio[4], child.stdio[3]);
  try {
    const info = await Promise.race([
      transport.send(null, 'Browser.getVersion', {}, COMMAND_TIMEOUT),
      new Promise((_, reject) => {
        child.once('error', reject);
        child.once('exit', (code, signal) => {
          reject(new Error(`Chromium exited during startup (${signal ?? 'code ' + code})${stderrTail ? ': ' + stderrTail.trim() : ''}`));
        });
      }),
    ]);
    const product = String(info?.product || '');
    const version = product.includes('/') ? product.split('/').slice(1).join('/') : product;
    return new Browser({ child, transport, version, viewport, profileDir, ownsProfileDir });
  } catch (error) {
    transport.close();
    await stopBrowserGroup(child, { gracefulMs: 0 }).catch(() => {});
    if (ownsProfileDir) await rm(profileDir, { recursive: true, force: true }).catch(() => {});
    const detail = stderrTail.trim();
    throw new Error(`launching Chromium (${bin}): ${error.message}${detail && !error.message.includes(detail) ? '\n' + detail : ''}`, { cause: error });
  }
}
