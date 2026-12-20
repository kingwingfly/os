import {
  isValidCloudTenant,
  isValidCloudVolumeId,
  matchesBootScope,
  validStage0Scope,
} from './boot-target.js';
import { asset as releaseAsset, resetLegacyOfflineState } from '../release.js';
import { imageBlobRead } from './image-pager.js';
import { createStage1CrypttabBroker, PORTAL_BOUND_VAULT_RPCS, VAULT_HOST_RPCS } from './vault-host.js';
import { buildPid1BootOptions } from './stage1-boot.js';
import { initLifecycle } from './client/lifecycle.js';
import { initSoftReboot } from './client/soft-reboot.js';
import { initBoot } from './client/boot.js';
import { initGuiSession } from './client/gui-session.js';
import { initPortalMint } from './client/portal-mint.js';
import { initRpcDispatch } from './client/rpc-dispatch.js';

const kernelCtx = {};
kernelCtx.execPid1Init = (exec, pid1BootParams) => exec([['init']], buildPid1BootOptions(pid1BootParams));

// The client kernel: a classic dedicated Worker (one isolated OS instance per tab), so it can
// importScripts the no-modules wasm-bindgen build. The Rust kernel (crates/client-kernel) owns
// this instance's LocalProcessTable, persistent local `os-cowfs` root volume, local accounts
// (`/etc/{passwd,group,shadow,sudoers}`), local `/proc`, instance-local `/run` and `/tmp`,
// local cgroup v2 policy, and explicit remote `ServiceAuth v2` credentials. Boot, PID 1 `/usr/bin/init`,
// exec, fork, wait, kill, pipe, setsid, PTYs, `AF_UNIX`, and `/proc` run 100% locally offline
// with ZERO network RPCs; optional CloudFs (`/mnt/cloud`) and remote devices attach only after
// explicit Cloud Sign-In.
//
// A process belongs exclusively to its port's host identity (never the public tab label). Only
// that port forks it, replaces its image, ends it, waits for its children, or signals as it;
// another tab runs its own isolated Worker instance and cannot observe or address its processes.
const VERSIONED_ASSETS = {
  '/executor-host.js': typeof __OS_EXECUTOR_HOST_V__ === 'string' && __OS_EXECUTOR_HOST_V__ ? `?v=${__OS_EXECUTOR_HOST_V__}` : '',
  '/ws-host.js': typeof __OS_WS_HOST_V__ === 'string' && __OS_WS_HOST_V__ ? `?v=${__OS_WS_HOST_V__}` : '',
  '/login-session.js': typeof __OS_LOGIN_SESSION_V__ === 'string' && __OS_LOGIN_SESSION_V__ ? `?v=${__OS_LOGIN_SESSION_V__}` : '',
  '/varlink-bridge.js': typeof __OS_VARLINK_BRIDGE_V__ === 'string' && __OS_VARLINK_BRIDGE_V__ ? `?v=${__OS_VARLINK_BRIDGE_V__}` : '',
};
const asset = path => releaseAsset(path) + (VERSIONED_ASSETS[path] ?? '');
kernelCtx.asset = asset;
const CLIENT_KERNEL_JS_V = typeof __OS_CLIENT_KERNEL_JS_V__ === 'string' && __OS_CLIENT_KERNEL_JS_V__ ? `?v=${__OS_CLIENT_KERNEL_JS_V__}` : '';
const CLIENT_KERNEL_WASM_V = typeof __OS_CLIENT_KERNEL_WASM_V__ === 'string' && __OS_CLIENT_KERNEL_WASM_V__ ? `?v=${__OS_CLIENT_KERNEL_WASM_V__}` : '';
const CLIENT_KERNEL_JS_SHA384 = typeof __OS_CLIENT_KERNEL_JS_SHA384__ === 'string' && __OS_CLIENT_KERNEL_JS_SHA384__ ? __OS_CLIENT_KERNEL_JS_SHA384__ : null;
const CLIENT_KERNEL_WASM_SHA384 = typeof __OS_CLIENT_KERNEL_WASM_SHA384__ === 'string' && __OS_CLIENT_KERNEL_WASM_SHA384__ ? __OS_CLIENT_KERNEL_WASM_SHA384__ : null;
kernelCtx.CLIENT_KERNEL_JS_V = CLIENT_KERNEL_JS_V;
kernelCtx.CLIENT_KERNEL_WASM_V = CLIENT_KERNEL_WASM_V;
kernelCtx.CLIENT_KERNEL_JS_SHA384 = CLIENT_KERNEL_JS_SHA384;
kernelCtx.CLIENT_KERNEL_WASM_SHA384 = CLIENT_KERNEL_WASM_SHA384;
kernelCtx.activeKernelWasmSha384 = null;
kernelCtx.activeKernelGlueSha384 = null;
kernelCtx.activeWasmBindgen = null;
kernelCtx.bundledKernelWasmBytes = null;
kernelCtx.bundledKernelJsBytes = null;
kernelCtx.activeDispatchedKernel = null;
importScripts(releaseAsset('/client_kernel.js') + CLIENT_KERNEL_JS_V);
const VERSION = 2;
kernelCtx.VERSION = VERSION;
const ports = new Set();
kernelCtx.ports = ports;
kernelCtx.kernel = undefined;
kernelCtx.starting = undefined;
kernelCtx.login = undefined;
kernelCtx.cowfsStore = undefined;
kernelCtx.bootProfileStore = undefined;
kernelCtx.localInitView = null;
kernelCtx.localInitState = 'starting';
kernelCtx.localInitFailures = 0;
kernelCtx.localInitAttempts = 0;
kernelCtx.localInitError = '';
kernelCtx.localInitRunning = false;
kernelCtx.localInitProof = '';
kernelCtx.localInitOwner = null;
kernelCtx.localInitJob = null;
kernelCtx.localInitAbort = false;
kernelCtx.localInitRunId = 0;
kernelCtx.localInitPromise = null;
kernelCtx.machineRebootInFlight = false;
kernelCtx.rootLifecycleInFlight = 0;
kernelCtx.loginRefreshTail = Promise.resolve();
kernelCtx.loginRefreshActive = false;
kernelCtx.loginRefreshPending = 0;
kernelCtx.pendingWorkspaceShellStop = null;
kernelCtx.loginRefreshTeardownPromise = null;
kernelCtx.softRebootCutoverPromise = null;
kernelCtx.sessionBeginSeq = 0;
// This instance's unique local identifier (never shared across tabs).
const kernelId = self.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random()}`;
kernelCtx.kernelId = kernelId;
// Each port's host: an identity of its own, made here, and the tab it first said it was.
const hosts = new WeakMap();
// What the kernel does, one thing at a time for serialized lifecycle ops.
let queue = Promise.resolve();
const serially = task => {
  const done = queue.then(task);
  queue = done.catch(() => {});
  return done;
};
kernelCtx.serially = serially;
// ServiceAuth v2 transport: POST /api/service-auth (lazy first-remote-use only; NEVER X-Registry).
self.serviceAuthPost = async (body, signal) => {
  const response = await fetch('/api/service-auth', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
    signal,
  });
  return JSON.stringify({ status: response.status, text: await response.text() });
};
// Surface version mismatch notices without auto-reloading (docs/architecture/contract.md §2.10).
self.onProtocolMismatch = value => {
  kernelCtx.broadcast({ v: VERSION, type: 'event', event: 'protocol-mismatch', value });
};
// Cookie-authenticated authority batch transport for page VFS calls (NEVER X-Registry).
self.pageSysPost = async (body, extraHeaders = {}) => {
  const response = await fetch('/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(extraHeaders ?? {}) },
    body,
  });
  return JSON.stringify({ status: response.status, text: await response.text() });
};
self.pagePwrite = async (fd, index, bytes, extraHeaders = {}) => {
  const response = await fetch(`/api/pwrite?fd=${Number(fd)}&index=${Number(index)}`, {
    method: 'PUT',
    headers: extraHeaders ?? {},
    body: bytes,
  });
  return JSON.stringify({ status: response.status, text: await response.text() });
};
self.pageFileRead = async (path, offset, len) => {
  const start = Number(offset);
  const count = Number(len);
  if (count <= 0) return { status: 200, body: new Uint8Array(0), etag: '' };
  const end = start + count - 1;
  const response = await fetch('/api/file?path=' + encodeURIComponent(path), {
    headers: { Range: `bytes=${start}-${end}` },
  });
  const etag = response.headers.get('ETag') ?? '';
  if (response.status === 416) return { status: 416, body: new Uint8Array(0), etag };
  const raw = response.status === 200 || response.status === 206
    ? new Uint8Array(await response.arrayBuffer())
    : new Uint8Array(0);
  const body = response.status === 200 ? raw.subarray(start, start + count) : raw;
  return { status: response.status, body, etag };
};
self.imageBlobRead = imageBlobRead;
self.onKernelMountsChanged = value => {
  kernelCtx.broadcast({ v: VERSION, type: 'event', event: 'mounts-changed', value });
};
self.onKernelBootStateChanged = bootStateJson => {
  void kernelCtx.persistBootStateJson(bootStateJson);
};
self.onKernelSecurityStateChanged = securityStateJson => {
  void kernelCtx.persistSecurityStateJson(securityStateJson);
};
self.onKernelSoftReboot = execRespJson => {
  if (typeof execRespJson === 'string' && execRespJson.trim()) {
    try {
      kernelCtx.pendingSoftRebootEvent = JSON.parse(execRespJson);
    } catch {
      kernelCtx.pendingSoftRebootEvent = null;
    }
  }
};
self.cloudFactoryResetVolume = async reqJson => {
  const req = typeof reqJson === 'string' ? JSON.parse(reqJson) : (reqJson ?? {});
  if (req?.confirm !== 'FACTORY-RESET') {
    throw Object.assign(new Error('cloudFactoryResetVolume requires confirm === "FACTORY-RESET".'), { errno: 'EINVAL' });
  }
  const tenant = typeof req?.tenant === 'string' ? req.tenant.trim() : '';
  const volumeId = typeof req?.volume_id === 'string' ? req.volume_id.trim() : '';
  if (!tenant || !volumeId) {
    throw Object.assign(new Error('cloudFactoryResetVolume requires tenant and volume_id.'), { errno: 'EINVAL' });
  }
  const payload = {
    volume_id: volumeId,
    confirm: 'FACTORY-RESET',
    tenant,
    force_evict_readers: req.force_evict_readers !== false,
  };
  const headers = {
    'Content-Type': 'application/json',
    'X-OS-Tenant': tenant,
    'X-OS-Volume': volumeId,
    'X-OS-Instance': typeof req?.instance_id === 'string' && req.instance_id ? req.instance_id : kernelId,
  };
  const token = typeof req?.process_token === 'string' && req.process_token
    ? req.process_token
    : null;
  if (token) headers['X-Process-Token'] = token;
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  const reply = await self.remoteVolumeFetch('POST', '/api/volumes/factory-reset', headers, bytes);
  const text = new TextDecoder().decode(reply?.body ?? new Uint8Array());
  if (!reply || reply.status < 200 || reply.status >= 300) {
    let parsedErr = null;
    try { parsedErr = JSON.parse(text); } catch {}
    throw Object.assign(
      new Error(parsedErr?.error || parsedErr?.detail || `Cloud /var factory reset failed (HTTP ${reply?.status ?? 0})`),
      { errno: parsedErr?.errno || 'EIO', status: reply?.status ?? 0 },
    );
  }
  return text || JSON.stringify({ ok: true, purged_wraps: 0, purged_snapshots: 0, purged_keyrings: 0, new_incarnation: 1 });
};
self.remoteVolumeFetch = async (method, path, headers, bytes) => {
  const useKeepalive = method === 'POST'
    && path === '/api/volumes/rpc'
    && bytes instanceof Uint8Array
    && bytes.byteLength <= 16_384;
  const response = await fetch(path, {
    method, headers, credentials: 'same-origin', redirect: 'error',
    ...(useKeepalive ? { keepalive: true } : {}),
    body: method === 'POST' || method === 'PUT' ? bytes : undefined,
  });
  const length = response.headers.get('Content-Length');
  const limit = method === 'GET' ? 1024 * 1024 : 8 * 1024 * 1024;
  let body = new Uint8Array();
  if (method === 'HEAD' && !response.ok) {
    body = new TextEncoder().encode(JSON.stringify({ errno: response.headers.get('X-OS-Errno') }));
  } else if (method !== 'HEAD' && response.body) {
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > limit) {
          await reader.cancel();
          throw new RangeError('remote volume response exceeds the negotiated limit');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    body = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }
  return { status: response.status, length: length === null ? null : Number(length), body };
};
self.ociRegistryFetch = async (method, url, headers, bytes) => {
  const resolved = new URL(url, self.location.origin);
  if (resolved.origin !== self.location.origin || (resolved.pathname !== '/v2' && !resolved.pathname.startsWith('/v2/'))) {
    throw new Error('OCI registry fetch blocked off-origin or non-/v2 URL');
  }
  const reqHeaders = kernelCtx.buildOciRegistryRequestHeaders(headers);
  const response = await fetch(resolved.href, {
    method, headers: reqHeaders, credentials: 'same-origin', redirect: 'error',
    body: method === 'POST' || method === 'PUT' || method === 'PATCH' ? bytes : undefined,
  });
  const limit = 16 * 1024 * 1024;
  let body = new Uint8Array();
  if (method !== 'HEAD' && response.body) {
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > limit) {
          await reader.cancel();
          throw new RangeError('OCI registry response exceeds the 16 MiB bound');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    body = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }
  return {
    status: response.status,
    headers: Array.from(response.headers.entries()),
    body,
  };
};
self.cloudFsPost = async (path, headers, body) => {
  const response = await fetch(path, { method: 'POST', headers, body });
  return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
};
self.publicSrvFetch = async (url, method, range) => {
  const headers = {};
  if (range) headers.Range = range;
  const response = await fetch(url, { method: method || 'GET', credentials: 'same-origin', headers });
  return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
};
self.cloudApiFetch = async (method, path, headers, body) => {
  const init = { method, headers };
  if (body != null && method !== 'GET' && method !== 'HEAD') {
    init.body = body;
  }
  const response = await fetch(path, init);
  return { status: response.status, text: await response.text() };
};
self.cloudFsSleep = ms => new Promise(resolve => setTimeout(resolve, ms));
self.cloudFsTicket = () => self.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
kernelCtx.stage0ReadyResolve = undefined;
kernelCtx.stage0ReadyReject = undefined;
function newStage0Ready() {
  const ready = new Promise((resolve, reject) => {
    kernelCtx.stage0ReadyResolve = resolve;
    kernelCtx.stage0ReadyReject = reject;
  });
  ready.catch(() => {});
  return ready;
}
kernelCtx.newStage0Ready = newStage0Ready;
kernelCtx.stage0Ready = newStage0Ready();
kernelCtx.currentBootStage = 'stage0';
kernelCtx.lastBootRes = null;
kernelCtx.stage0BootInFlight = false;
kernelCtx.stage0SelectionWait = null;
kernelCtx.stage0PausedState = null;
kernelCtx.stage0CachedProfile = null;
const STAGE0_RPCS = new Set([
  'stage0_status',
  'stage0_boot',
  'stage0_esp_set_default',
  'stage0_esp_save_entry',
  'stage0_cloud_sign_in',
  'stage0_load_cloud_esp',
  'stage0_reset_legacy_profile',
  'stage0_reset_legacy_root',
  'stage0_factory_reset',
  'stage1_crypttab_reply',
]);
// Phase 3 (#134): Interactive Stage 1 `crypttab` passphrase prompt broker.
const stage1CrypttabBroker = createStage1CrypttabBroker({
  broadcast: (event, value) => kernelCtx.broadcast({ v: VERSION, type: 'event', event, value }),
});
kernelCtx.stage1CrypttabBroker = stage1CrypttabBroker;
self.stage1_prompt_crypttab = async reqJson => await stage1CrypttabBroker.prompt(reqJson);
// Wave C Decision 3 + Codex H4/H5/H6/H7: dedicated Worker-side PQC vault custody host.
// All UserSecretBundle generation-for-custody, unwrap, public-key verification, and split-share
// IDB reload encrypt/decrypt run strictly inside this dedicated kernel Worker; plaintext seeds
// are held ONLY as raw `Uint8Array(96)` (never base64 strings) and NEVER cross to the main page.
const VAULT_RPCS = VAULT_HOST_RPCS;
// Strictly Worker-local Wave E CowFS volume DEK host callbacks invoked exclusively by
// `crates/client-kernel/src/remote_volume_bridge.rs` (NEVER exposed over `MessagePort` RPC!).
self.volume_dek_identity = () => {
  const id = kernelCtx.vaultHost.getPublicVolumeIdentity();
  return id ? JSON.stringify(id) : null;
};
self.volume_dek_unwrap = async (
  wrapJson,
  expectedGranterVkB64,
  expectedLineageIdHex,
  expectedKeyEpoch,
) => await kernelCtx.vaultHost.unwrapVolumeDek({
  wrapJson,
  expectedGranterVkB64,
  expectedLineageIdHex,
  expectedKeyEpoch: Number(expectedKeyEpoch),
});
self.volume_dek_wrap = async (
  dekBytes,
  originLineageIdHex,
  keyEpoch,
  recipientEkB64,
) => {
  try {
    const wrapped = await kernelCtx.vaultHost.wrapVolumeDek({
      dekBytes,
      originLineageIdHex,
      keyEpoch: Number(keyEpoch),
      recipientEkB64,
    });
    return JSON.stringify(wrapped);
  } finally {
    if (dekBytes instanceof Uint8Array) {
      try { dekBytes.fill(0); } catch {}
    }
  }
};
self.volume_members_keys = async (volumeId, headers) => {
  const vol = String(volumeId ?? '');
  if (!vol) {
    throw Object.assign(new Error('volume_members_keys requires non-empty volumeId'), { errno: 'EINVAL' });
  }
  const reqHeaders = new Headers(headers ?? {});
  reqHeaders.set('X-OS-Volume', vol);
  const path = `/api/volumes/members-keys?volume=${encodeURIComponent(vol)}`;
  const response = await fetch(path, {
    method: 'GET',
    headers: reqHeaders,
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
  });
  const limit = 4 * 1024 * 1024;
  let body = new Uint8Array();
  if (response.body) {
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > limit) {
          await reader.cancel();
          throw new RangeError('volume members-keys response exceeds the 4 MiB limit');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    body = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }
  return { status: response.status, body };
};
const pendingMountTransports = new Map();
kernelCtx.pendingMountTransports = pendingMountTransports;
let nextMountTransportId = 1;
kernelCtx.mountTransportReady = false;
self.openWindowMountTransport = (kind, options = {}) => {
  if (ports.size === 0 || !kernelCtx.mountTransportReady) return Promise.resolve(null);
  const id = nextMountTransportId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingMountTransports.delete(id);
      reject({ errno: 'ETIMEDOUT', detail: 'window mount transport timed out' });
    }, 5000);
    pendingMountTransports.set(id, {
      resolve: port => { clearTimeout(timer); pendingMountTransports.delete(id); resolve(port); },
      reject: err => { clearTimeout(timer); pendingMountTransports.delete(id); reject(err); },
    });
    kernelCtx.broadcast({ v: VERSION, type: 'event', event: 'mount-transport-open', value: { id, kind, p2p: options.p2p !== false } });
  });
};

initLifecycle(kernelCtx);
initSoftReboot(kernelCtx);
initBoot(kernelCtx);
initGuiSession(kernelCtx);
initPortalMint(kernelCtx);
initRpcDispatch(kernelCtx);

const isConcurrentCall = type => (
  type.startsWith('cloud_') ||
  type.startsWith('kfd_') ||
  type.startsWith('proc_') ||
  type.startsWith('sys_') ||
  type.startsWith('vfs_') ||
  type.startsWith('pty_') ||
  type.startsWith('session_') ||
  type.startsWith('varlink_') ||
  (type.startsWith('login_') && type !== 'login_service_attach') ||
  type.startsWith('machine_init_') ||
  [
    'boot_vfs', 'boot_status', 'flush_root', 'flush_pending_cloud_revocations',
    'system_power_action', 'machine_reboot',
    'revoke_cloud_tokens_only',
    'portal_cloud_api',
    'portal_verify_catalog',
    'gui_portal_cloud_access',
    'overlay_webrtc_port', 'overlay_debug_state',
    'set_active_session',
    'list_mounts', 'take_local_exec_bytes', 'release_exec_ticket',
  ].includes(type)
);
kernelCtx.isConcurrentCall = isConcurrentCall;
async function handle(port, message) {
  if (message?.type === 'hello') {
    const versions = Array.isArray(message.versions) ? message.versions : [];
    const boundary = message.boundary ?? 'host-adapter';
    if (boundary !== 'host-adapter' || !versions.includes(VERSION)) {
      const err = { errno: 'EPROTONOSUPPORT', detail: `HostAdapter v${VERSION} required` };
      port.postMessage({ v: VERSION, id: message.id, err });
      port.postMessage({ v: VERSION, type: 'event', event: 'protocol-mismatch', value: { boundary: 'host-adapter', ...err } });
      return;
    }
    port.postMessage({ v: VERSION, id: message.id, ok: { boundary: 'host-adapter', version: VERSION } });
    return;
  }
  if (message?.v !== VERSION) {
    const err = { errno: 'EPROTONOSUPPORT', detail: `HostAdapter v${VERSION} required (received v${message?.v})` };
    port.postMessage({ v: VERSION, id: message?.id, err });
    port.postMessage({ v: VERSION, type: 'event', event: 'protocol-mismatch', value: { boundary: 'host-adapter', ...err } });
    return;
  }
  ports.add(port);
  // A port's authority is an identity of its own, not the tab it names: another port that says
  // the same tab is still another host. The tab it first said it was cannot change.
  if (!hosts.has(port)) hosts.set(port, {
    id: `port-${self.crypto?.randomUUID?.() ?? Math.random()}`,
    tab: message.tab,
  });
  const host = hosts.get(port);
  if (message.tab != null) {
    if (host.tab == null) host.tab = message.tab;
    else if (message.tab !== host.tab) {
      port.postMessage({ v: VERSION, id: message.id, err: { errno: 'EPERM', detail: 'a port speaks for the tab it first said it was' } });
      return;
    }
  }
  try {
    self.kernel = kernelCtx.kernel;
    self.kernelRequest = async (type, args) => {
      const run = () => kernelCtx.dispatch({ type, args }, host.id, host.tab, true);
      return await (isConcurrentCall(type) ? run() : serially(run)).catch(error => {
        const refused = kernelCtx.failure(error);
        throw Object.assign(new Error(refused.detail ?? refused.errno), refused);
      });
    };
    if (message.bootOverride && typeof message.bootOverride === 'object' && !kernelCtx.starting) {
      if (!kernelCtx.queuedBootOverride || typeof kernelCtx.queuedBootOverride !== 'object') {
        kernelCtx.queuedBootOverride = { ...message.bootOverride };
      } else {
        kernelCtx.queuedBootOverride = {
          ...kernelCtx.queuedBootOverride,
          forceBootMenu: Boolean(kernelCtx.queuedBootOverride.forceBootMenu || message.bootOverride.forceBootMenu),
        };
      }
    }
    if (VAULT_RPCS.has(message.type)) {
      const rawArgs = message.args && typeof message.args === 'object' && !Array.isArray(message.args)
        ? message.args
        : (message.args ?? {});
      let cleanArgs = rawArgs;
      let internalCtx = null;
      const isPortalBoundRpc = PORTAL_BOUND_VAULT_RPCS.has(message.type);
      const hasPortalTag = Boolean(rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) && '__portalRequest' in rawArgs);
      if (isPortalBoundRpc || hasPortalTag) {
        const portalReqId = hasPortalTag ? rawArgs.__portalRequest : null;
        if (hasPortalTag) {
          const { __portalRequest: _reqId, ...rest } = rawArgs;
          cleanArgs = rest;
        }
        const portal = Number.isInteger(portalReqId) ? kernelCtx.guiPortals.get(portalReqId) : null;
        // B1: Synchronously take & clear the single-use Worker-internal grant token BEFORE any
        // check or await so a portal authorization can NEVER be replayed or probed twice.
        const grantToken = portal?.vaultGrantToken ?? null;
        if (portal) portal.vaultGrantToken = null;
        const curCloudGen = kernelCtx.portalCloudMint.getSessionGen();
        if (
          !isPortalBoundRpc
          || !portal
          || portal.kind !== 'account'
          || !portal.cloudAccess
          || !kernelCtx.currentPortal(portal)
          || portal.cloudSessionGen !== curCloudGen
          || !grantToken
        ) {
          if (grantToken) kernelCtx.vaultHost.revokePortalVaultGrant(grantToken);
          throw Object.assign(new Error('Account portal request is unauthorized, expired, or already consumed.'), { errno: 'EACCES' });
        }
        const liveCloud = kernelCtx.stage0CloudStatus();
        const liveUid = liveCloud?.signed_in === true && Number.isInteger(liveCloud.cloud_uid) && liveCloud.cloud_uid >= 0
          ? liveCloud.cloud_uid
          : null;
        internalCtx = {
          pid: portal.pid,
          expectedUid: liveUid,
          cloudSessionGen: curCloudGen,
          portalGrantToken: grantToken,
        };
      }
      const value = await kernelCtx.vaultHost.handleRpc(message.type, cleanArgs, internalCtx);
      port.postMessage({ v: VERSION, id: message.id, ok: value });
      return;
    }
    if (STAGE0_RPCS.has(message.type)) {
      // Phase 3 R3 H14: Handle `{ clear: true }` synchronously and capture BOTH
      // `portalCloudMint` session generation AND `cloudEspEpoch` synchronously at RPC entry
      // BEFORE `await stage0Ready`, so any clear/lock/sign-out/account-switch while Stage 0
      // initializes immediately fences out pending `stage0_load_cloud_esp` calls.
      if (message.type === 'stage0_load_cloud_esp' && message.args?.clear === true) {
        kernelCtx.clearStage0CloudEsps();
        port.postMessage({ v: VERSION, id: message.id, ok: { ok: true, cleared: true, entries: [] } });
        return;
      }
      const rpcEspSessionGen = kernelCtx.portalCloudMint.getSessionGen();
      const rpcStartEspEpoch = kernelCtx.cloudEspEpoch;
      if (!kernelCtx.starting) void kernelCtx.boot(message.bootOverride ?? null).catch(() => {});
      await kernelCtx.stage0Ready;
      self.kernel = kernelCtx.kernel;
      const a = message.args ?? {};
      let value;
      if (message.type === 'stage0_status') {
        const paused = kernelCtx.stage0PausedState;
        if (paused) {
          try {
            const freshEsp = JSON.parse(await kernelCtx.kernel.stage0_inspect(
              kernelCtx.cowfsStore,
              kernelCtx.stage0CachedProfile ? JSON.stringify(kernelCtx.stage0CachedProfile) : undefined,
              kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined,
            ));
            if (kernelCtx.stage0PausedState === paused) {
              kernelCtx.stage0PausedState = { ...paused, esp: freshEsp, cloudEntries: kernelCtx.getCachedCloudEspEntries() };
            }
          } catch {}
        }
        value = {
          ...(kernelCtx.stage0PausedState ?? { paused: false }),
          cloudEntries: kernelCtx.getCachedCloudEspEntries(),
          cloudSignedIn: kernelCtx.stage0CloudStatus()?.signed_in === true,
          ...(kernelCtx.activeDispatchedKernel ? { activeKernel: kernelCtx.activeDispatchedKernel } : {}),
        };
      } else if (message.type === 'stage0_boot') {
        if (!kernelCtx.stage0SelectionWait) {
          if (kernelCtx.stage0BootInFlight) {
            throw Object.assign(new Error('Stage 0 boot attempt already in progress'), { errno: 'EBUSY' });
          }
          value = {
            ok: kernelCtx.currentBootStage === 'stage2',
            stage: kernelCtx.currentBootStage,
            ...(kernelCtx.lastBootRes ? { boot: kernelCtx.lastBootRes } : {}),
            ...(kernelCtx.activeDispatchedKernel ? { activeKernel: kernelCtx.activeDispatchedKernel } : {}),
          };
        } else {
          const resultPromise = new Promise((resolve, reject) => {
            kernelCtx.stage0BootInFlight = true;
            const waiter = kernelCtx.stage0SelectionWait;
            kernelCtx.stage0SelectionWait = null;
            waiter.resolve({ ...a, onAttemptResult: result => result.error ? reject(result.error) : resolve(result) });
          });
          value = await resultPromise;
        }
      } else if (message.type === 'stage0_esp_set_default') {
        value = JSON.parse(await kernelCtx.kernel.esp_set_default(kernelCtx.cowfsStore, String(a.entryId ?? '')));
      } else if (message.type === 'stage0_esp_save_entry') {
        value = JSON.parse(await kernelCtx.kernel.esp_save_entry(
          kernelCtx.cowfsStore,
          typeof a.entry === 'string' ? a.entry : JSON.stringify(a.entry ?? {}),
          Boolean(a.setDefault),
        ));
      } else if (message.type === 'stage0_cloud_sign_in') {
        const scope = a.scope;
        if (!validStage0Scope(scope)) {
          throw Object.assign(new Error('Invalid Stage 0 Cloud boot scope'), { errno: 'EINVAL' });
        }
        kernelCtx.clearStage0CloudEsps();
        const stage0Uid = Number(a.cloudUid ?? 0);
        kernelCtx.kernelCloudSignInSeq += 1;
        kernelCtx.stage0TransientBootSignInSeq = kernelCtx.kernelCloudSignInSeq;
        kernelCtx.lastKernelCloudSignInUid = stage0Uid;
        kernelCtx.lastKernelCloudSignInScope = scope;
        value = JSON.parse(await kernelCtx.kernel.cloud_sign_in(
          String(a.cloudUser ?? ''),
          stage0Uid,
          Number(a.cloudGid ?? a.cloudUid ?? 0),
          JSON.stringify(Array.isArray(a.cloudGroups) ? a.cloudGroups : []),
          JSON.stringify(scope),
        ));
        kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
      } else if (message.type === 'stage0_load_cloud_esp') {
        if (a.clear === true) {
          kernelCtx.clearStage0CloudEsps();
          value = { ok: true, cleared: true, entries: [] };
        } else {
          // Phase 3 R2 H17 + R3 H14: Use `rpcEspSessionGen` and `rpcStartEspEpoch` captured
          // synchronously BEFORE `await stage0Ready`, and roll back any transient `cloud_sign_in`
          // committed mid-flight if clear/lock/sign-out/account-switch fires before completion.
          const espSessionGen = rpcEspSessionGen;
          let startEspEpoch = rpcStartEspEpoch;
          const espFenceStale = () => (
            kernelCtx.portalCloudMint.getSessionGen() !== espSessionGen
            || kernelCtx.cloudEspEpoch !== startEspEpoch
          );
          if (espFenceStale()) {
            throw Object.assign(new Error('Cloud session or ESP state changed before loading Cloud /boot ESP.'), { errno: 'ESTALE' });
          }
          const tenant = typeof a.tenant === 'string' ? a.tenant.trim() : '';
          const volumeId = typeof a.volumeId === 'string' ? a.volumeId.trim() : '';
          const expectedPublicRoot = typeof a.expectedPublicRoot === 'string' && a.expectedPublicRoot.trim()
            ? a.expectedPublicRoot.trim().toLowerCase()
            : null;
          if (!/^[a-z0-9-]{1,64}$/.test(tenant) || !/^[A-Za-z0-9._-]{1,128}$/.test(volumeId) || volumeId === '.' || volumeId === '..') {
            throw Object.assign(new Error('stage0_load_cloud_esp requires valid tenant and volumeId.'), { errno: 'EINVAL' });
          }
          if (expectedPublicRoot !== null && !/^[a-f0-9]{96}$/.test(expectedPublicRoot)) {
            throw Object.assign(new Error('expectedPublicRoot must be a 96-character lowercase SHA-384 hex digest.'), { errno: 'EINVAL' });
          }
          if (globalThis.navigator?.onLine === false) {
            throw Object.assign(new Error('Offline — Cloud /boot ESP loading requires network access; local ESP remains active.'), { errno: 'ENETUNREACH' });
          }
          // Phase 3 R2 H11: Enforce exact minimal read-only RemoteScope scoped strictly to `[volumeId]`
          // with all unrelated capabilities explicitly `false` (never retaining prior `cloud_fs: true`).
          const roScope = {
            cloud_fs: false,
            volumes: true,
            volume_ids: [volumeId],
            volumes_ro: true,
            devices: [],
            containers: false,
            relay: false,
            registry_pull: false,
            sysroot_ro: true,
          };
          if (!validStage0Scope(roScope)) {
            throw Object.assign(new Error('Invalid read-only Cloud ESP scope.'), { errno: 'EINVAL' });
          }
          const curCloud = kernelCtx.stage0CloudStatus();
          let espStartUid = curCloud?.signed_in === true ? (curCloud.cloud_uid ?? null) : null;
          let didTransientSignIn = false;
          let mySignInSeq = 0;
          let signedInUid = null;
          const rollbackStaleEspSignIn = async () => {
            if (!didTransientSignIn) return;
            didTransientSignIn = false;
            const post = kernelCtx.stage0CloudStatus();
            const newerSignInStarted = kernelCtx.kernelCloudSignInSeq !== mySignInSeq;
            const clobberedNewer = Boolean(
              newerSignInStarted
              && post?.signed_in === true
              && post.cloud_uid === signedInUid
              && matchesBootScope(post.scope, roScope)
              && (kernelCtx.lastKernelCloudSignInUid !== signedInUid
                || !kernelCtx.lastKernelCloudSignInScope
                || !matchesBootScope(kernelCtx.lastKernelCloudSignInScope, roScope)),
            );
            if (newerSignInStarted && !clobberedNewer) return;
            kernelCtx.clearKernelVolumeKeyMaterial();
            if (post?.signed_in === true) {
              try {
                if (typeof kernelCtx.kernel?.cloud_sign_out === 'function') {
                  await kernelCtx.kernel.cloud_sign_out();
                } else if (typeof kernelCtx.kernel?.cloud_revoke_tokens_only === 'function') {
                  await kernelCtx.kernel.cloud_revoke_tokens_only();
                }
              } catch {}
            }
            if (clobberedNewer) {
              kernelCtx.clearStage0CloudEsps();
            }
          };
          if (curCloud?.signed_in !== true || !matchesBootScope(curCloud.scope, roScope)) {
            let ctx = null;
            const res = await fetch('/api/cloud/context', { credentials: 'same-origin', redirect: 'error', cache: 'no-store' });
            if (espFenceStale()) {
              throw Object.assign(new Error('Cloud session or ESP state changed while loading Cloud /boot ESP.'), { errno: 'ESTALE' });
            }
            if (res.ok) ctx = await res.json();
            if (espFenceStale()) {
              throw Object.assign(new Error('Cloud session or ESP state changed while loading Cloud /boot ESP.'), { errno: 'ESTALE' });
            }
            if (ctx?.signed_in !== true) {
              throw Object.assign(new Error('Sign in to Cloud first to load a Cloud /boot ESP.'), { errno: 'EACCES' });
            }
            const nextUser = String(ctx.username ?? 'root');
            const nextUid = Number(ctx.uid);
            if (curCloud?.signed_in === true && (curCloud.cloud_uid !== nextUid || curCloud.cloud_user !== nextUser)) {
              kernelCtx.clearKernelVolumeKeyMaterial();
              startEspEpoch = kernelCtx.clearStage0CloudEsps();
            }
            espStartUid = nextUid;
            signedInUid = nextUid;
            mySignInSeq = ++kernelCtx.kernelCloudSignInSeq;
            kernelCtx.lastKernelCloudSignInUid = nextUid;
            kernelCtx.lastKernelCloudSignInScope = roScope;
            didTransientSignIn = true;
            try {
              await kernelCtx.kernel.cloud_sign_in(
                nextUser,
                nextUid,
                Number(ctx.gid ?? ctx.uid),
                JSON.stringify(Array.isArray(ctx.groups) ? ctx.groups : []),
                JSON.stringify(roScope),
              );
            } catch (err) {
              if (espFenceStale()) {
                await rollbackStaleEspSignIn();
                throw Object.assign(new Error('Cloud session or ESP state changed during Cloud /boot ESP sign-in.'), { errno: 'ESTALE' });
              }
              didTransientSignIn = false;
              throw err;
            }
            if (espFenceStale()) {
              await rollbackStaleEspSignIn();
              throw Object.assign(new Error('Cloud session or ESP state changed during Cloud /boot ESP sign-in.'), { errno: 'ESTALE' });
            }
          }
          if (typeof kernelCtx.kernel?.stage0_inspect_cloud_esp !== 'function') {
            throw Object.assign(new Error('Kernel does not support stage0_inspect_cloud_esp.'), { errno: 'ENOSYS' });
          }
          let parsed;
          try {
            parsed = JSON.parse(await kernelCtx.kernel.stage0_inspect_cloud_esp(
              tenant,
              volumeId,
              expectedPublicRoot ?? undefined,
            ));
          } catch (err) {
            if (espFenceStale()) {
              await rollbackStaleEspSignIn();
              throw Object.assign(new Error('Cloud session or ESP state changed while inspecting Cloud /boot ESP.'), { errno: 'ESTALE' });
            }
            // Roll back any transient read-only sign-in performed solely for this failed probe
            // so the kernel is not left trapped in a read-only Cloud session on local fallback.
            await rollbackStaleEspSignIn();
            throw err;
          }
          if (didTransientSignIn && mySignInSeq !== 0) {
            kernelCtx.stage0TransientBootSignInSeq = mySignInSeq;
          }
          if (espFenceStale()) {
            await rollbackStaleEspSignIn();
            throw Object.assign(new Error('Cloud session or ESP state changed while inspecting Cloud /boot ESP.'), { errno: 'ESTALE' });
          }
          const postCloud = kernelCtx.stage0CloudStatus();
          if (
            postCloud?.signed_in !== true
            || (espStartUid !== null && postCloud?.cloud_uid !== espStartUid)
          ) {
            await rollbackStaleEspSignIn();
            kernelCtx.clearStage0CloudEsps();
            throw Object.assign(new Error('Cloud session changed while inspecting Cloud /boot ESP.'), { errno: 'ESTALE' });
          }
          const entries = Array.isArray(parsed?.entries) ? parsed.entries : [];
          kernelCtx.stage0CloudEsps.set(`${tenant}/${volumeId}`, {
            tenant,
            volumeId,
            expectedPublicRoot,
            esp: parsed,
            entries,
          });
          if (kernelCtx.stage0PausedState) {
            kernelCtx.stage0PausedState = { ...kernelCtx.stage0PausedState, cloudEntries: kernelCtx.getCachedCloudEspEntries() };
          }
          value = parsed;
        }
      } else if (message.type === 'stage1_crypttab_reply') {
        value = stage1CrypttabBroker.reply(a);
      } else if (message.type === 'stage0_reset_legacy_profile') {
        const nextProfile = kernelCtx.bootProfileStore ? await kernelCtx.bootProfileStore.resetLegacyGeneration() : null;
        if (kernelCtx.offlineInstaller?.resetLegacyProfile) {
          await kernelCtx.offlineInstaller.resetLegacyProfile();
        } else {
          await resetLegacyOfflineState();
        }
        kernelCtx.stage0CachedProfile = nextProfile;
        if (kernelCtx.stage0PausedState?.failure?.kind === 'legacy_profile') {
          kernelCtx.stage0PausedState = { ...kernelCtx.stage0PausedState, failure: null };
        }
        value = { ok: true, reset: true, profile: nextProfile };
      } else if (message.type === 'stage0_reset_legacy_root') {
        // Phase 4 R2 H9: Strictly gate legacy root deletion on active
        // `amutable_legacy_etc_reset_required` recovery AND exact `recovery.volume_uuid` match!
        const activeFailure = kernelCtx.stage0PausedState?.failure ?? null;
        const expectedUuid = typeof activeFailure?.volume_uuid === 'string'
          ? activeFailure.volume_uuid.trim()
          : '';
        if (activeFailure?.kind !== 'amutable_legacy_etc_reset_required' || !expectedUuid) {
          throw Object.assign(
            new Error('Legacy root reset is only permitted during amutable_legacy_etc_reset_required recovery.'),
            { errno: 'EPERM' },
          );
        }
        const requestedUuid = typeof a?.volumeUuid === 'string' ? a.volumeUuid.trim() : '';
        if (requestedUuid && requestedUuid !== expectedUuid) {
          throw Object.assign(
            new Error('Requested volume UUID does not match the active legacy root recovery volume.'),
            { errno: 'EPERM' },
          );
        }
        const volumeUuid = expectedUuid;
        if (!volumeUuid || volumeUuid === 'os-esp-boot-v1' || volumeUuid.includes('\0') || volumeUuid.includes('/')) {
          throw Object.assign(new Error('Missing or invalid legacy root volume UUID.'), { errno: 'EINVAL' });
        }
        if (typeof kernelCtx.kernel?.boot_reset_root_volume !== 'function') {
          throw Object.assign(new Error('Kernel does not support boot_reset_root_volume.'), { errno: 'ENOSYS' });
        }
        const statusJson = await kernelCtx.kernel.boot_reset_root_volume(volumeUuid);
        const status = typeof statusJson === 'string' ? JSON.parse(statusJson) : statusJson;
        let nextProfile = kernelCtx.stage0CachedProfile;
        if (kernelCtx.bootProfileStore) {
          // Phase 4 R2 B9: Reset `default_user` to `'root'` alongside clearing `volume_uuid`
          // so upgraded Phase 3 browser profiles (`default_user: 'user'`) boot cleanly!
          nextProfile = await kernelCtx.bootProfileStore.update(p => {
            if (p.root && typeof p.root === 'object' && p.root.cow_fs) {
              p.root.cow_fs.volume_uuid = null;
            }
            p.default_user = 'root';
            p.recovery = false;
            return p;
          });
        }
        kernelCtx.stage0CachedProfile = nextProfile;
        if (kernelCtx.stage0PausedState?.failure?.kind === 'amutable_legacy_etc_reset_required') {
          kernelCtx.stage0PausedState = { ...kernelCtx.stage0PausedState, failure: null };
        }
        value = { ok: true, reset: true, volume_uuid: volumeUuid, profile: nextProfile, status };
      } else if (message.type === 'stage0_factory_reset') {
        if (kernelCtx.stage0PausedState?.paused !== true) {
          throw Object.assign(
            new Error('Stage 0 factory reset is only permitted while paused in the Stage 0 Boot Menu.'),
            { errno: 'EPERM' },
          );
        }
        if (a?.confirm !== 'FACTORY-RESET') {
          throw Object.assign(
            new Error('Explicit confirmation "FACTORY-RESET" is required for factory reset.'),
            { errno: 'EINVAL' },
          );
        }
        const includeCloud = a?.scope === 'local_and_cloud_var' || a?.includeCloud === true;
        const cloudTenant = typeof (a?.cloud_var?.tenant ?? a?.cloudTenant) === 'string'
          ? String(a?.cloud_var?.tenant ?? a?.cloudTenant).trim()
          : '';
        const cloudVolumeId = typeof (a?.cloud_var?.volume_id ?? a?.cloudVolumeId) === 'string'
          ? String(a?.cloud_var?.volume_id ?? a?.cloudVolumeId).trim()
          : '';
        if (includeCloud && (!isValidCloudTenant(cloudTenant) || !isValidCloudVolumeId(cloudVolumeId))) {
          throw Object.assign(
            new Error('Cloud /var factory reset requires valid cloud_var.tenant and cloud_var.volume_id.'),
            { errno: 'EINVAL' },
          );
        }
        if (typeof kernelCtx.kernel?.stage0_factory_reset !== 'function') {
          throw Object.assign(new Error('Kernel does not support stage0_factory_reset.'), { errno: 'ENOSYS' });
        }
        // Phase 5 R2 H2: Authenticate a short-lived RW cloud session scoped strictly to
        // `[cloudVolumeId]` BEFORE calling `kernel.stage0_factory_reset` so Cloud `/var`
        // `POST /api/volumes/factory-reset` carries a valid RW `X-Process-Token`, and revoke
        // the transient RW session in `finally` so Stage 0 never retains write authority.
        const resetSessionGen = rpcEspSessionGen;
        const resetFenceStale = () => kernelCtx.portalCloudMint.getSessionGen() !== resetSessionGen;
        let didTransientCloudResetSignIn = false;
        let resetSignInSeq = 0;
        let resetSignedInUid = null;
        let resetRwScope = null;
        const cleanupTransientResetSignIn = async () => {
          if (!didTransientCloudResetSignIn) return;
          didTransientCloudResetSignIn = false;
          const post = kernelCtx.stage0CloudStatus();
          const newerSignInStarted = kernelCtx.kernelCloudSignInSeq !== resetSignInSeq;
          const clobberedNewer = Boolean(
            newerSignInStarted
            && post?.signed_in === true
            && post.cloud_uid === resetSignedInUid
            && resetRwScope
            && matchesBootScope(post.scope, resetRwScope)
            && (kernelCtx.lastKernelCloudSignInUid !== resetSignedInUid
              || !kernelCtx.lastKernelCloudSignInScope
              || !matchesBootScope(kernelCtx.lastKernelCloudSignInScope, resetRwScope)),
          );
          if (newerSignInStarted && !clobberedNewer) return;
          kernelCtx.clearKernelVolumeKeyMaterial();
          if (post?.signed_in === true) {
            try {
              if (typeof kernelCtx.kernel?.cloud_sign_out === 'function') {
                await kernelCtx.kernel.cloud_sign_out();
              } else if (typeof kernelCtx.kernel?.cloud_revoke_tokens_only === 'function') {
                await kernelCtx.kernel.cloud_revoke_tokens_only();
              }
            } catch {}
          }
          kernelCtx.clearStage0CloudEsps();
        };
        if (includeCloud) {
          if (resetFenceStale()) {
            throw Object.assign(
              new Error('Cloud session changed before starting Cloud /var factory reset.'),
              { errno: 'ESTALE' },
            );
          }
          if (globalThis.navigator?.onLine === false) {
            throw Object.assign(
              new Error('Offline — Cloud /var factory reset requires network access.'),
              { errno: 'ENETUNREACH' },
            );
          }
          resetRwScope = {
            cloud_fs: false,
            volumes: true,
            volume_ids: [cloudVolumeId],
            volumes_ro: false,
            devices: [],
            containers: false,
            relay: false,
            registry_pull: false,
            sysroot_ro: false,
          };
          if (!validStage0Scope(resetRwScope)) {
            throw Object.assign(new Error('Invalid read-write Cloud /var factory reset scope.'), { errno: 'EINVAL' });
          }
          const curCloud = kernelCtx.stage0CloudStatus();
          if (curCloud?.signed_in !== true || !matchesBootScope(curCloud.scope, resetRwScope)) {
            let ctx = null;
            const res = await fetch('/api/cloud/context', { credentials: 'same-origin', redirect: 'error', cache: 'no-store' });
            if (resetFenceStale()) {
              throw Object.assign(
                new Error('Cloud session changed while preparing Cloud /var factory reset.'),
                { errno: 'ESTALE' },
              );
            }
            if (res.ok) ctx = await res.json();
            if (resetFenceStale()) {
              throw Object.assign(
                new Error('Cloud session changed while preparing Cloud /var factory reset.'),
                { errno: 'ESTALE' },
              );
            }
            if (ctx?.signed_in !== true) {
              throw Object.assign(
                new Error('Sign in to Cloud first to purge Cloud /var.'),
                { errno: 'EACCES' },
              );
            }
            const nextUser = String(ctx.username ?? 'root');
            const nextUid = Number(ctx.uid);
            if (curCloud?.signed_in === true && (curCloud.cloud_uid !== nextUid || curCloud.cloud_user !== nextUser)) {
              kernelCtx.clearKernelVolumeKeyMaterial();
              kernelCtx.clearStage0CloudEsps();
            }
            resetSignedInUid = nextUid;
            resetSignInSeq = ++kernelCtx.kernelCloudSignInSeq;
            kernelCtx.lastKernelCloudSignInUid = nextUid;
            kernelCtx.lastKernelCloudSignInScope = resetRwScope;
            didTransientCloudResetSignIn = true;
            try {
              await kernelCtx.kernel.cloud_sign_in(
                nextUser,
                nextUid,
                Number(ctx.gid ?? ctx.uid),
                JSON.stringify(Array.isArray(ctx.groups) ? ctx.groups : []),
                JSON.stringify(resetRwScope),
              );
            } catch (err) {
              if (resetFenceStale()) {
                await cleanupTransientResetSignIn();
                throw Object.assign(
                  new Error('Cloud session changed during Cloud /var factory reset sign-in.'),
                  { errno: 'ESTALE' },
                );
              }
              didTransientCloudResetSignIn = false;
              throw err;
            }
            if (resetFenceStale()) {
              await cleanupTransientResetSignIn();
              throw Object.assign(
                new Error('Cloud session changed during Cloud /var factory reset sign-in.'),
                { errno: 'ESTALE' },
              );
            }
          }
        }
        const resetReq = {
          confirm: 'FACTORY-RESET',
          scope: includeCloud ? 'local_and_cloud_var' : 'local_var_only',
          ...(includeCloud ? { cloud_var: { tenant: cloudTenant, volume_id: cloudVolumeId } } : {}),
          reboot: false,
        };
        let rawResp;
        try {
          rawResp = await kernelCtx.kernel.stage0_factory_reset(kernelCtx.cowfsStore, JSON.stringify(resetReq));
        } finally {
          await cleanupTransientResetSignIn();
        }
        const parsedResp = typeof rawResp === 'string' ? JSON.parse(rawResp) : rawResp;
        await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
        let refreshedEsp = kernelCtx.stage0PausedState?.esp ?? null;
        try {
          refreshedEsp = JSON.parse(await kernelCtx.kernel.stage0_inspect(
            kernelCtx.cowfsStore,
            kernelCtx.stage0CachedProfile ? JSON.stringify(kernelCtx.stage0CachedProfile) : undefined,
            kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined,
          ));
          if (kernelCtx.stage0PausedState) {
            kernelCtx.stage0PausedState = {
              ...kernelCtx.stage0PausedState,
              esp: refreshedEsp,
              cloudEntries: kernelCtx.getCachedCloudEspEntries(),
            };
          }
        } catch {}
        value = { ok: true, ...parsedResp, esp: refreshedEsp };
      }
      port.postMessage({ v: VERSION, id: message.id, ok: value });
      return;
    }
    try { await kernelCtx.boot(message.bootOverride ?? null); self.kernel = kernelCtx.kernel; } catch (error) {
      if (message.type === 'mount_overlay') {
        port.postMessage({ v: VERSION, id: message.id, ok: null }); return;
      }
      throw error;
    }
    let value;
    if (message.type.startsWith('gui_') || message.type.startsWith('overlay_')) value = await kernelCtx.guiRequest(message.type, message.args ?? {});
    else if (message.type === 'run' || message.type === 'unix_rpc' || message.type.startsWith('source_') || message.type.startsWith('mount_') || message.type.startsWith('run_') || message.type.startsWith('console_') || message.type.startsWith('attachment_') || message.type.startsWith('seat_') || ['deliver_signal', 'reconcile'].includes(message.type)) {
      if (message.type.startsWith('mount_')) await kernelCtx.awaitLoginRefresh();
      const executor = await import(asset('/executor-host.js'));
      executor.setLoginRefreshWaiter?.(kernelCtx.awaitLoginRefresh);
      if (message.type === 'console_grant') await kernelCtx.login.tick();
      executor.setSharingPolicy(() => kernelCtx.login.current());
      value = await executor.request(message.type, message.args ?? {}, value => port.postMessage({ v: VERSION, type: 'event', event: message.type.startsWith('attachment_') ? 'attachment' : 'run', value }), value => kernelCtx.broadcast({ v: VERSION, type: 'event', event: 'seat', value }));
    } else if (isConcurrentCall(message.type)) value = await kernelCtx.dispatch(message, host.id, host.tab);
    else value = await serially(() => kernelCtx.dispatch(message, host.id, host.tab));
    port.postMessage({ v: VERSION, id: message.id, ok: value });
  } catch (error) {
    port.postMessage({ v: VERSION, id: message.id, err: kernelCtx.failure(error) });
  }
}
// Exactly one host owns this dedicated Worker instance.
self.onmessage = ({ data }) => handle(self, data);
// Renew local login session leases (zero network RPCs) and remote ServiceAuth v2 / CloudFs leases
// only when explicitly signed in to Cloud.
setInterval(() => {
  if (kernelCtx.login && !kernelCtx.loginRefreshActive && kernelCtx.loginRefreshPending === 0 && !kernelCtx.softRebootCutoverPromise) void kernelCtx.login.tick().catch(() => {});
}, 5000);
setInterval(() => { if (kernelCtx.kernel) void kernelCtx.kernel.cloud_renew().catch(() => {}); }, 30000);
