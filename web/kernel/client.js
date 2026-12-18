import {
  bootCloudScope,
  bootVolumeOptions,
  findBootSysroot,
  isBootOverrideRootReplaced,
  isValidCloudTenant,
  isValidCloudVolumeId,
  matchesBootScope,
  mergeCloudEspBootScope,
  parseBootCmdline,
  parseCloudQualifiedBootEntryId,
  validateExplicitBootOverride,
  validStage0Scope,
} from './boot-target.js';
import { enqueueSeat } from '../gui/seat-queue.js';
import {
  asset as releaseAsset,
  authenticateOnlineReleaseV3,
  decodeBase64UrlStrict,
  isLegacyProfileError,
  loadPqcVerify,
  parseStrictJsonText,
  releaseId,
  resetLegacyOfflineState,
  verifyReleaseArtifactsAgainstTrust,
  verifyTrustRotationV3,
} from '../release.js';
import { imageBlobRead } from './image-pager.js';
import { createBootProfileStore, provisionedCowfsTransition } from './boot-profile.js';
import { createCowfsStore } from './cowfs-store.js';
import {
  buildCatalogDdiV4Transcript,
  CATALOG_DDI_V4_DOMAIN,
  createKernelRemoteSyncHandler,
  createPortalCloudMintCoalescer,
  createStage1CrypttabBroker,
  createVaultHost,
  encodeFields,
  executeKernelCloudSignOut,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  PORTAL_BOUND_VAULT_RPCS,
  SLH_DSA_SHA2_256S_PK_BYTES,
  SLH_DSA_SHA2_256S_SIG_BYTES,
  VAULT_HOST_RPCS,
} from './vault-host.js';
import { runPreviewJob, cancelPreviewJobsForSurface, resetAllPreviewWorkers, setPreviewActivityListener } from './preview-workers.js';
import {
  buildPid1BootOptions,
  claimPid1Owner,
  createStage1SwitchRootWaiter,
  execPid1Boot,
  isStage2AfterSwitchRoot,
  readKernelBootStatus,
  releasePid1Owner,
  waitForPid1BootHealthy,
} from './stage1-boot.js';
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
const CLIENT_KERNEL_JS_V = typeof __OS_CLIENT_KERNEL_JS_V__ === 'string' && __OS_CLIENT_KERNEL_JS_V__ ? `?v=${__OS_CLIENT_KERNEL_JS_V__}` : '';
const CLIENT_KERNEL_WASM_V = typeof __OS_CLIENT_KERNEL_WASM_V__ === 'string' && __OS_CLIENT_KERNEL_WASM_V__ ? `?v=${__OS_CLIENT_KERNEL_WASM_V__}` : '';
importScripts(releaseAsset('/client_kernel.js') + CLIENT_KERNEL_JS_V);

const VERSION = 2;
const ports = new Set();
let kernel;
let starting;
let login;
let cowfsStore;
let bootProfileStore;
let localInitView = null;
let localInitState = 'starting';
let localInitFailures = 0;
let localInitAttempts = 0;
let localInitError = '';
let localInitRunning = false;
let localInitProof = '';
let localInitOwner = null;
let localInitJob = null;
let localInitAbort = false;
let localInitRunId = 0;
let localInitPromise = null;
let machineRebootInFlight = false;
let rootLifecycleInFlight = 0;
let loginRefreshTail = Promise.resolve();
let loginRefreshActive = false;
let loginRefreshPending = 0;
let pendingWorkspaceShellStop = null;
let loginRefreshTeardownPromise = null;
let softRebootCutoverPromise = null;
let sessionBeginSeq = 0;

async function awaitLoginRefresh() {
  while (loginRefreshPending > 0 || loginRefreshActive || softRebootCutoverPromise) {
    if (softRebootCutoverPromise) {
      await softRebootCutoverPromise.catch(() => {});
    }
    if (loginRefreshPending > 0 || loginRefreshActive) {
      await loginRefreshTail;
    }
  }
}

async function beforeEndWorkspace(sid) {
  if (!sid) return;
  while (loginRefreshTeardownPromise) {
    await loginRefreshTeardownPromise;
  }
  if (loginRefreshActive || loginRefreshPending > 0) return;
  if (!activeDesktopShell || activeDesktopShell.sid !== sid) return;
  const stopTarget = activeDesktopShell;
  const task = (async () => {
    try {
      const executor = guiExecutor ?? await import(asset('/executor-host.js'));
      guiExecutor = executor;
      await stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
      if (activeDesktopShell === stopTarget) activeDesktopShell = null;
    } catch (err) {
      console.warn('beforeEndWorkspace desktop-shell stop failed:', err);
    }
  })();
  pendingWorkspaceShellStop = task;
  try {
    await task;
  } finally {
    if (pendingWorkspaceShellStop === task) pendingWorkspaceShellStop = null;
  }
}

self.__osWaitLoginRefresh = awaitLoginRefresh;
self.__osBeforeEndWorkspace = beforeEndWorkspace;
let offlineInstaller;
let bootedOfflineReleaseId = null;
let bootedOfflinePinned = false;
let bootHealthMarked = false;
let bootHealthEpoch = 0;
let activeBootHealthWait = null;
let stage1SwitchRootVerified = false;
let stage1HandoffWait = null;
let bootOptsCached = null;
let kubeletHostLoaded = false;
let netdHostLoaded = false;
let wsHostLoaded = false;

async function ensureKubeletHostIfNeeded() {
  kubeletHostLoaded = true;
  const [{ ensureKubeletHost }, executor] = await Promise.all([
    import(asset('/kubelet-agent.js')),
    import(asset('/executor-host.js')),
  ]);
  await ensureKubeletHost({
    kernel,
    asset,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
    getTrustPolicy: () => ({
      trustJson: typeof bootOptsCached?.trustJson === 'string' ? bootOptsCached.trustJson : null,
      allowUnsignedDev:
        releaseId === 'legacy'
        && isLoopbackHost()
        && !bootOptsCached?.trustJson
        && bootOptsCached?.allowUnsignedKernel === true,
    }),
  });
}

async function resetKubeletHostIfLoaded() {
  if (!kubeletHostLoaded) return;
  const { resetKubeletHost } = await import(asset('/kubelet-agent.js'));
  await resetKubeletHost();
}

async function ensureNetdHostIfNeeded() {
  netdHostLoaded = true;
  const [{ ensureNetdHost }, executor] = await Promise.all([
    import(asset('/netd-host.js')),
    import(asset('/executor-host.js')),
  ]);
  await ensureNetdHost({
    kernel,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
  });
}

async function resetNetdHostIfLoaded() {
  if (!netdHostLoaded) return;
  const { resetNetdHost } = await import(asset('/netd-host.js'));
  await resetNetdHost();
}

async function ensureWsHostIfNeeded() {
  wsHostLoaded = true;
  const [{ ensureWsHost }, executor] = await Promise.all([
    import(asset('/ws-host.js')),
    import(asset('/executor-host.js')),
  ]);
  await ensureWsHost({
    kernel,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
  });
}

async function resetWsHostIfLoaded() {
  if (!wsHostLoaded) return;
  const { resetWsHost } = await import(asset('/ws-host.js'));
  await resetWsHost();
}

self.ensureWsHost = ensureWsHostIfNeeded;

// Lazy overlay transport bridge (`Phase 10b #87`): ZERO imports or network calls at boot.
// `/overlay-transport.js` is imported strictly on first `ioctl(/dev/net/tun, TUNSETIFF, ...)`.
let overlayMod = null;
let overlayWakeFn = null;
const pendingOverlayRtc = new Map();
let nextOverlayRtcId = 1;
let varlinkBridgeMod = null;
const VARLINK_HOST_ORG_ID_RE = /^org:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
// Phase 6 B1: Host-owned pinned Varlink responder identity (`{ orgId, hostId }`).
// NEVER derived from untrusted remote RPC arguments (`args.hostOrgId`, `args.hostId`,
// `args.orgId`, `args.targetHost`, or `args.resourceId`). Cleared on cloud sign-out,
// token revocation, instance detach, account switch, poweroff/reboot, and soft-reboot.
let pinnedVarlinkHost = null;

function resetPinnedVarlinkHost() {
  pinnedVarlinkHost = null;
}

function normalizeVarlinkHostOrgId(raw) {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  return VARLINK_HOST_ORG_ID_RE.test(trimmed) ? trimmed : null;
}

function normalizeVarlinkHostId(raw) {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || trimmed.length > 256 || /[\x00-\x20\x7f]/.test(trimmed)) return null;
  return trimmed;
}

function resolvePinnedVarlinkHost() {
  let sessionOrgId = null;
  try {
    const cloud = kernel ? JSON.parse(kernel.cloud_status()) : null;
    if (cloud?.signed_in === true) {
      sessionOrgId = normalizeVarlinkHostOrgId(cloud?.scope?.org_id);
    }
  } catch { /* fail closed */ }

  if (pinnedVarlinkHost?.orgId && pinnedVarlinkHost?.hostId) {
    // Never allow a stale manual pin to contradict an active org-scoped Cloud session.
    if (sessionOrgId && pinnedVarlinkHost.orgId !== sessionOrgId) {
      return null;
    }
    return pinnedVarlinkHost;
  }
  if (sessionOrgId) {
    return { orgId: sessionOrgId, hostId: 'browser-local' };
  }
  return null;
}

// Read-only `AnyUid` Varlink methods safe for non-root local callers (matches `os-varlink` AUTHZ_MATRIX).
const VARLINK_LOCAL_ANY_UID_METHODS = new Set([
  'org.varlink.service.GetInfo',
  'org.varlink.service.GetInterfaceDescription',
  'io.systemd.Manager.ListUnits',
  'io.systemd.Manager.GetUnitStatus',
  'io.systemd.Manager.Describe',
  'io.systemd.Boot.GetStatus',
  'io.systemd.Boot.GetSecurityState',
  'io.systemd.Boot.SoftRebootCheck',
  'io.systemd.SysUpdate.List',
  'io.systemd.SysUpdate.Check',
  'io.systemd.Sysext.Status',
  'io.systemd.Sysext.List',
  'io.systemd.Confext.Status',
  'io.systemd.Confext.List',
  'io.systemd.Home.List',
  'io.systemd.Credentials.HasTpm2',
  'io.systemd.Credentials.List',
  'io.systemd.Repart.List',
  'io.systemd.Repart.Inspect',
]);

async function ensureVarlinkBridgeLoaded() {
  if (!varlinkBridgeMod) {
    varlinkBridgeMod = await import(asset('/varlink-bridge.js'));
  }
  return varlinkBridgeMod;
}

function validateSameOriginAuthorizeUrl(rawUrl) {
  const candidate = typeof rawUrl === 'string' && rawUrl.trim() ? rawUrl.trim() : '/api/varlink/authorize';
  const resolved = new URL(candidate, self.location.href);
  if (resolved.origin !== self.location.origin) {
    throw { errno: 'EACCES', detail: 'Varlink authorizeUrl must be same-origin.' };
  }
  return resolved.toString();
}

async function ensureOverlayTransportLoaded() {
  if (overlayMod) return overlayMod;
  const [mod, executor] = await Promise.all([
    import(asset('/overlay-transport.js')),
    import(asset('/executor-host.js')),
  ]);
  overlayWakeFn = () => {
    try { executor.wakeSocketWaiters?.(); } catch {}
  };
  mod.configureOverlayTransport({
    kernel,
    wake: overlayWakeFn,
    openWebRtcBroker: role => openWindowOverlayWebRtc(role),
  });
  overlayMod = mod;
  return mod;
}

function openWindowOverlayWebRtc(role) {
  if (ports.size === 0 || !mountTransportReady) return Promise.resolve(null);
  const id = nextOverlayRtcId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingOverlayRtc.delete(id);
      reject({ errno: 'ETIMEDOUT', detail: 'window overlay webrtc broker timed out' });
    }, 5000);
    pendingOverlayRtc.set(id, {
      resolve: port => { clearTimeout(timer); pendingOverlayRtc.delete(id); resolve(port); },
      reject: err => { clearTimeout(timer); pendingOverlayRtc.delete(id); reject(err); },
    });
    broadcast({ v: VERSION, type: 'event', event: 'overlay-webrtc-open', value: { id, role } });
  });
}

self.overlayHost = {
  async attach(req) {
    const mod = await ensureOverlayTransportLoaded();
    return await mod.attachOverlay(req);
  },
  bindTunId(endpointId, tunId) {
    overlayMod?.bindTunId(endpointId, tunId);
  },
  sendTx(tunId, pktBytes) {
    if (!overlayMod) return false;
    return overlayMod.sendOverlayTx(tunId, pktBytes);
  },
  wake() {
    overlayWakeFn?.();
  },
  onClose(tunId, endpointId) {
    overlayMod?.closeOverlayTun(tunId, endpointId);
  },
  detachAll() {
    overlayMod?.detachAllOverlays();
  },
  flushDetaches() {
    return overlayMod ? overlayMod.flushOverlayDetaches() : Promise.resolve();
  },
};
// This instance's unique local identifier (never shared across tabs).
const kernelId = self.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random()}`;
// Each port's host: an identity of its own, made here, and the tab it first said it was.
const hosts = new WeakMap();
// What the kernel does, one thing at a time for serialized lifecycle ops.
let queue = Promise.resolve();
const serially = task => {
  const done = queue.then(task);
  queue = done.catch(() => {});
  return done;
};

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
  broadcast({ v: VERSION, type: 'event', event: 'protocol-mismatch', value });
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
  broadcast({ v: VERSION, type: 'event', event: 'mounts-changed', value });
};

let pendingSoftRebootEvent = null;

async function persistBootStateJson(rawJson) {
  if (!bootProfileStore || typeof bootProfileStore.saveBootState !== 'function') return;
  if (typeof rawJson !== 'string' || !rawJson.trim()) return;
  try {
    await bootProfileStore.saveBootState(JSON.parse(rawJson));
  } catch {}
}

async function persistSecurityStateJson(rawJson) {
  if (!bootProfileStore || typeof bootProfileStore.saveSecurityState !== 'function') return;
  if (typeof rawJson !== 'string' || !rawJson.trim()) return;
  try {
    await bootProfileStore.saveSecurityState(JSON.parse(rawJson));
  } catch {}
}

async function hydrateKernelBootAndSecurityState(targetKernel) {
  if (!targetKernel || !bootProfileStore) return;
  if (typeof bootProfileStore.loadBootState === 'function' && typeof targetKernel.set_boot_state_json === 'function') {
    try {
      const st = await bootProfileStore.loadBootState();
      if (st) targetKernel.set_boot_state_json(JSON.stringify(st));
    } catch {}
  }
  if (typeof bootProfileStore.loadSecurityState === 'function' && typeof targetKernel.set_security_state_json === 'function') {
    try {
      const sec = await bootProfileStore.loadSecurityState();
      if (sec) targetKernel.set_security_state_json(JSON.stringify(sec));
    } catch {}
  }
}

async function flushPendingBootAndSecurityState(targetKernel = kernel) {
  if (!targetKernel || !bootProfileStore) return;
  if (typeof targetKernel.take_pending_boot_state_json === 'function') {
    try {
      const pendingBoot = targetKernel.take_pending_boot_state_json();
      if (typeof pendingBoot === 'string' && pendingBoot.trim()) {
        await persistBootStateJson(pendingBoot);
      }
    } catch {}
  }
  if (typeof targetKernel.take_pending_security_state_json === 'function') {
    try {
      const pendingSec = targetKernel.take_pending_security_state_json();
      if (typeof pendingSec === 'string' && pendingSec.trim()) {
        await persistSecurityStateJson(pendingSec);
      }
    } catch {}
  }
}

self.onKernelBootStateChanged = bootStateJson => {
  void persistBootStateJson(bootStateJson);
};

self.onKernelSecurityStateChanged = securityStateJson => {
  void persistSecurityStateJson(securityStateJson);
};

self.onKernelSoftReboot = execRespJson => {
  if (typeof execRespJson === 'string' && execRespJson.trim()) {
    try {
      pendingSoftRebootEvent = JSON.parse(execRespJson);
    } catch {
      pendingSoftRebootEvent = null;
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

// Phase 3 R4-B1: Normalize OCI registry request headers while strictly preserving and validating
// `X-OS-Tenant` on both `/v2/...` and `/v2/token` token-exchange requests.
function buildOciRegistryRequestHeaders(headers) {
  const out = {};
  let tenant = null;
  const entries = (typeof Headers !== 'undefined' && headers instanceof Headers)
    ? Array.from(headers.entries())
    : Array.isArray(headers)
      ? headers
      : (headers && typeof headers === 'object' ? Object.entries(headers) : []);
  for (const entry of entries) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const key = String(entry[0] ?? '').trim();
    const rawVal = entry[1];
    if (!key || rawVal === undefined || rawVal === null) continue;
    const val = String(rawVal);
    if (key.toLowerCase() === 'x-os-tenant') {
      const trimmed = val.trim();
      // Phase 3 R5-L10: Reject explicitly present blank `X-OS-Tenant` headers (matching Worker
      // registry.rs:309, 834) instead of silently stripping them to an omitted header.
      if (!trimmed || !isValidCloudTenant(trimmed)) {
        throw new Error('Invalid X-OS-Tenant header on OCI registry request');
      }
      if (tenant !== null && tenant !== trimmed) {
        throw new Error('Conflicting X-OS-Tenant headers on OCI registry request');
      }
      tenant = trimmed;
      continue;
    }
    out[key] = val;
  }
  if (tenant !== null) {
    out['X-OS-Tenant'] = tenant;
  }
  return out;
}

self.ociRegistryFetch = async (method, url, headers, bytes) => {
  const resolved = new URL(url, self.location.origin);
  if (resolved.origin !== self.location.origin || (resolved.pathname !== '/v2' && !resolved.pathname.startsWith('/v2/'))) {
    throw new Error('OCI registry fetch blocked off-origin or non-/v2 URL');
  }
  const reqHeaders = buildOciRegistryRequestHeaders(headers);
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

const SEAT_POLICY_DB = 'os-seat-policy-v1';
const SEAT_POLICY_STORE = 'policies';
let seatPolicyDbPromise = null;

function openSeatPolicyDb() {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null);
  seatPolicyDbPromise ??= new Promise(resolve => {
    try {
      const req = indexedDB.open(SEAT_POLICY_DB, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(SEAT_POLICY_STORE)) {
          req.result.createObjectStore(SEAT_POLICY_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
  return seatPolicyDbPromise;
}

async function readSeatPolicy(uid) {
  try {
    const db = await openSeatPolicyDb();
    if (!db) return null;
    return await new Promise(resolve => {
      const tx = db.transaction(SEAT_POLICY_STORE, 'readonly');
      const req = tx.objectStore(SEAT_POLICY_STORE).get(uid);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => resolve(null);
    });
  } catch {
    return null;
  }
}

async function writeSeatPolicy(uid, sharing, revision) {
  try {
    const db = await openSeatPolicyDb();
    if (!db) return;
    await new Promise(resolve => {
      const tx = db.transaction(SEAT_POLICY_STORE, 'readwrite');
      tx.objectStore(SEAT_POLICY_STORE).put({ sharing, revision }, uid);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
      tx.onabort = () => resolve();
    });
  } catch { /* best-effort persistence */ }
}

async function restoreSeatPolicyForAccount() {
  if (!kernel) return;
  try {
    const creds = JSON.parse(kernel.workspace_credentials());
    if (typeof creds?.uid !== 'number') return;
    const saved = await readSeatPolicy(creds.uid);
    if (saved && typeof saved.sharing === 'string' && typeof saved.revision === 'number') {
      kernel.restore_seat_policy(creds.uid, saved.sharing, BigInt(saved.revision));
    }
  } catch { /* ignore unavailable IDB */ }
}

function buildAssetSizesOption() {
  const raw = typeof __OS_BUILD_ASSET_SIZES__ !== 'undefined'
    ? __OS_BUILD_ASSET_SIZES__
    : globalThis.__OS_BUILD_ASSET_SIZES__;
  if (!raw || typeof raw !== 'object') return null;
  const sizes = {};
  for (const name of ['coreutils', 'utilities', 'dash', 'supervise', 'init', 'mountd', 'exportd', 'kubelet', 'netd']) {
    const value = raw[`/usr/bin/${name}.wasm`] ?? raw[name];
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      sizes[name] = value;
    }
  }
  const guiAssetSizes = Object.fromEntries(Object.entries(raw).filter(([path]) =>
    [
      '/usr/bin/compositor.wasm',
      '/usr/bin/desktop-shell.wasm',
      '/usr/bin/greeter.wasm',
      '/usr/bin/gui-sample-doc.wasm',
      '/usr/bin/gui-sample-pixel.wasm',
      '/usr/bin/osh.wasm',
      '/usr/bin/terminal.wasm',
      '/usr/bin/files.wasm',
      '/usr/bin/mounts.wasm',
      '/usr/bin/settings.wasm',
      '/usr/bin/sysmon.wasm',
      '/usr/bin/editor.wasm',
      '/usr/bin/preview.wasm',
      '/usr/bin/present-app.wasm',
      '/usr/share/gui/samples/doc-view.json',
      '/usr/share/gui/terminal/terminal.json',
      '/usr/share/gui/files/files.json',
      '/usr/share/gui/mounts/mounts.json',
      '/usr/share/gui/settings/settings.json',
      '/usr/share/gui/sysmon/sysmon.json',
      '/usr/share/gui/editor/editor.json',
      '/usr/share/gui/preview/preview.json',
      '/usr/share/gui/present/present.json',
      '/usr/share/os/config.json',
      '/usr/share/desktop/associations.json',
    ].includes(path)));
  return Object.keys(sizes).length > 0 ? { buildAssetSizes: sizes, guiAssetSizes } : null;
}

function randomHex32() {
  return [...crypto.getRandomValues(new Uint8Array(32))].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function currentInitStatus() {
  return {
    host: kernelId,
    init: localInitView,
    connected: true,
    coordinator: !localInitAbort && !!localInitOwner,
    reaper: {
      state: localInitState,
      pid: 1,
      failures: localInitFailures,
      attempts: localInitAttempts,
      error: localInitError,
    },
  };
}

function broadcastInitStatus() {
  broadcast({ v: VERSION, type: 'event', event: 'machine_init', value: currentInitStatus() });
}

function settleStage1Handoff(runId, outcome) {
  if (!stage1HandoffWait) return;
  if (runId == null || stage1HandoffWait.runId === 0 || stage1HandoffWait.runId === runId) {
    const waiter = stage1HandoffWait;
    stage1HandoffWait = null;
    waiter.settle(outcome);
  }
}

async function releaseLocalInitOwner() {
  const owner = localInitOwner;
  localInitOwner = null;
  const released = await releasePid1Owner(kernel, kernelId, owner);
  if (released) localInitView = released;
}

async function abortUnhealthyOfflineBoot() {
  if (bootedOfflineReleaseId && !bootHealthMarked) {
    const releaseIdToAbort = bootedOfflineReleaseId;
    bootedOfflineReleaseId = null;
    await offlineInstaller?.abortOfflineBoot(releaseIdToAbort).catch(() => {});
  }
}

async function waitForPid1BootHealthyAndMark(runId) {
  if (!kernel) return;
  const epoch = bootHealthEpoch;
  if (bootHealthMarked && runId === localInitRunId) return;
  if (activeBootHealthWait && activeBootHealthWait.runId === runId && activeBootHealthWait.epoch === epoch) {
    return activeBootHealthWait.promise;
  }
  const entry = { runId, epoch, promise: null };
  entry.promise = (async () => {
    const targetReleaseId = bootedOfflineReleaseId;
    const shouldMarkOffline = Boolean(targetReleaseId && !bootedOfflinePinned && !bootHealthMarked);
    const res = await waitForPid1BootHealthy({
      kernel,
      timeoutMs: 20_000,
      pollMs: 40,
      shouldStop: () => runId !== localInitRunId || epoch !== bootHealthEpoch || localInitAbort || !localInitRunning || !kernel,
      requireStage2: true,
      isStage2Verified: () => (
        readKernelBootStatus(kernel)?.stage === 'stage2'
        && (!bootOptsCached?.executeStage1Init || stage1SwitchRootVerified)
      ),
    });
    if (res.aborted) return;
    if (res.healthy) {
      if (runId !== localInitRunId || epoch !== bootHealthEpoch || localInitAbort || !localInitRunning) return;
      if (shouldMarkOffline && bootedOfflineReleaseId === targetReleaseId && !bootHealthMarked) {
        // Codex Finding #10 + WEB-R3-P1-02: bind health acknowledgement strictly to the boot attempt's
        // own release ID, and ONLY after real Stage 1 `/init` -> `switch_root` -> Stage 2 PID 1
        // writes `/run/os/boot-healthy` (multi-user + user-session active).
        await offlineInstaller.markBootHealthy(targetReleaseId);
      }
      bootHealthMarked = true;
      await flushPendingBootAndSecurityState(kernel);
      broadcast({ v: VERSION, type: 'event', event: 'boot-healthy', value: { releaseId: targetReleaseId ?? releaseId } });
      return;
    }
    if (shouldMarkOffline && runId === localInitRunId && epoch === bootHealthEpoch && bootedOfflineReleaseId === targetReleaseId) {
      await abortUnhealthyOfflineBoot();
    }
  })().finally(() => {
    if (activeBootHealthWait === entry) activeBootHealthWait = null;
  });
  activeBootHealthWait = entry;
  return entry.promise;
}

function collectActiveSessionIds() {
  const ids = new Set();
  const curId = login?.current()?.session?.id;
  if (typeof curId === 'string' && curId) ids.add(curId);
  const viewId = login?.view?.id;
  if (typeof viewId === 'string' && viewId) ids.add(viewId);
  if (typeof activeDesktopShell?.sid === 'string' && activeDesktopShell.sid) {
    ids.add(activeDesktopShell.sid);
  }
  return [...ids];
}

function extractSoftRebootStrayPids(softInfo) {
  const raw = Array.isArray(softInfo?.stray_pids)
    ? softInfo.stray_pids
    : (Array.isArray(softInfo?.strayPids) ? softInfo.strayPids : []);
  const pids = [];
  for (const item of raw) {
    const pid = typeof item === 'number' ? item : item?.pid;
    if (Number.isInteger(pid) && pid > 1) pids.push(pid);
  }
  return [...new Set(pids)];
}

function takePendingSoftRebootEvent() {
  let softInfo = pendingSoftRebootEvent;
  pendingSoftRebootEvent = null;
  if (typeof kernel?.take_soft_reboot_event === 'function') {
    try {
      const raw = kernel.take_soft_reboot_event();
      if (!softInfo && typeof raw === 'string' && raw.trim()) {
        softInfo = JSON.parse(raw);
      }
    } catch {}
  }
  return softInfo;
}

async function terminateRetiredSoftRebootWorkers(executor, softInfo) {
  stopLingeringGuiJobs(9);
  const strayPids = extractSoftRebootStrayPids(softInfo);
  for (const pid of strayPids) {
    const entry = guiJobs.get(pid);
    if (entry) {
      try { entry.job?.signal?.(9); } catch {}
    }
  }
  if (typeof executor?.reconcile === 'function') {
    // Run a back-to-back reconcile pair so any in-flight pre-cutover `sync` snapshot can
    // never mask retired `stray_pids` killed & reaped by `execute_soft_reboot_cutover_core`.
    await executor.reconcile().catch(() => {});
    await executor.reconcile().catch(() => {});
  }
  if (strayPids.length > 0 && typeof executor?.request === 'function') {
    for (const pid of strayPids) {
      await executor.request('deliver_signal', { pid }).catch(() => {});
    }
  }
}

async function reestablishSessionAfterSoftReboot(executor, prevSessionIds = []) {
  const evicted = new Set(prevSessionIds.filter(id => typeof id === 'string' && id));
  const curSid = login?.current()?.session?.id;
  if (typeof curSid === 'string' && curSid) evicted.add(curSid);
  for (const sid of evicted) {
    if (typeof executor?.endWorkspace === 'function') {
      await executor.endWorkspace(sid).catch(() => {});
    } else if (kernel && typeof kernel.session_end === 'function') {
      await kernel.session_end(sid).catch(() => {});
    }
  }
  await restoreSeatPolicyForAccount().catch(() => {});
  let refreshedLogin = null;
  if (login && typeof login.reset === 'function') {
    refreshedLogin = await login.reset().catch(() => null);
  }
  const postResetSid = refreshedLogin?.session?.id ?? login?.current()?.session?.id ?? null;
  if (typeof postResetSid === 'string' && postResetSid && !evicted.has(postResetSid)) {
    evicted.add(postResetSid);
    if (typeof executor?.endWorkspace === 'function') {
      await executor.endWorkspace(postResetSid).catch(() => {});
    } else if (kernel && typeof kernel.session_end === 'function') {
      await kernel.session_end(postResetSid).catch(() => {});
    }
  }
  const sessionBeginBefore = sessionBeginSeq;
  let workspace = null;
  if (typeof executor?.currentWorkspace === 'function') {
    workspace = await executor.currentWorkspace({ skipLoginRefreshWait: true }).catch(() => null);
  }
  const sessionState = refreshedLogin?.session ?? login?.current()?.session ?? null;
  const targetSid = workspace?.id ?? sessionState?.id ?? null;
  if (
    targetSid
    && !sessionState?.shutdown
    && sessionBeginSeq === sessionBeginBefore
    && typeof kernel?.session_begin === 'function'
  ) {
    let creds = null;
    if (typeof kernel.workspace_credentials === 'function') {
      try { creds = JSON.parse(kernel.workspace_credentials()); } catch {}
    }
    const uid = workspace?.identity?.uid ?? creds?.uid ?? sessionState?.uid;
    if (typeof uid === 'number') {
      const gid = workspace?.identity?.gid ?? creds?.gid ?? sessionState?.gid ?? uid;
      const groups = Array.isArray(workspace?.identity?.groups)
        ? workspace.identity.groups
        : (Array.isArray(creds?.groups) ? creds.groups : []);
      await kernel.session_begin(targetSid, uid, gid, new Uint32Array(groups));
      sessionBeginSeq += 1;
      if (typeof kernel.set_active_session === 'function') {
        kernel.set_active_session(targetSid);
      }
    }
  }
  const targetUid = workspace?.identity?.uid ?? sessionState?.uid ?? null;
  if (
    targetSid
    && !sessionState?.shutdown
    && typeof targetUid === 'number'
    && targetUid !== 0
    && typeof kernel?.ensure_user_session_rpc === 'function'
    && executor?.mountSocketOp
  ) {
    await kernel.ensure_user_session_rpc(targetSid, executor.mountSocketOp).catch(() => {});
  }
}

async function finalizeSoftRebootCutover(softInfo, {
  runId = null,
  prevSessionIds = [],
  relaunchPid1 = false,
  releaseCutoverGate = null,
} = {}) {
  await flushPendingBootAndSecurityState(kernel);
  const executor = guiExecutor ?? await import(asset('/executor-host.js'));
  guiExecutor = executor;
  await resetKubeletHostIfLoaded().catch(() => {});
  await resetNetdHostIfLoaded().catch(() => {});
  await resetWsHostIfLoaded().catch(() => {});
  await executor.resetMountHost?.().catch(() => {});
  await terminateRetiredSoftRebootWorkers(executor, softInfo);
  if (relaunchPid1) {
    void launchLocalInit();
    const nextRunId = localInitRunId;
    const startDeadline = Date.now() + 10_000;
    while (localInitState === 'starting' && localInitRunId === nextRunId && !localInitAbort && Date.now() < startDeadline) {
      await new Promise(r => setTimeout(r, 10));
    }
    if (localInitRunning && localInitRunId === nextRunId && typeof kernel?.proc_statat === 'function') {
      await waitForPid1BootHealthyAndMark(nextRunId);
    }
  } else if (localInitRunning && (runId == null || runId === localInitRunId) && typeof kernel?.proc_statat === 'function') {
    await waitForPid1BootHealthyAndMark(runId ?? localInitRunId);
  }
  lastBootRes = readKernelBootStatus(kernel) ?? lastBootRes;
  await flushPendingBootAndSecurityState(kernel);
  await reestablishSessionAfterSoftReboot(executor, prevSessionIds).catch(err => {
    console.warn('Stage 2 soft-reboot session re-establishment failed:', err);
  });
  releaseCutoverGate?.();
  broadcast({
    v: VERSION,
    type: 'event',
    event: 'system-soft-reboot',
    value: { ...(softInfo ?? {}), workerInstanceId: kernelId, clean: true },
  });
}

const CLOUD_DEVICE_UNITS = ['archive', 'media', 'snd'];

async function driveCloudOnlineTarget(action, scope = null) {
  if (!globalThis.crossOriginIsolated || !kernel) return;
  // Wait briefly if PID 1 is still starting (e.g. /login.html -> / Cloud handoff right after boot).
  const deadline = Date.now() + 6000;
  while (localInitState === 'starting' && Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 25));
  }
  if (localInitState !== 'running' || !kernel) return;
  try {
    const executor = guiExecutor ?? await import(asset('/executor-host.js'));
    const sendCtl = (op, unit) => kernel.cloud_service_control_rpc(
      JSON.stringify({ op, unit }),
      executor.mountSocketOp,
    ).catch(() => null);

    if (action === 'stop') {
      await sendCtl('stop', 'cloud-online.target');
      await Promise.all([
        sendCtl('stop', 'cloud.mount'),
        ...CLOUD_DEVICE_UNITS.map(dev => sendCtl('stop', `devattach@${dev}.service`)),
      ]);
      return;
    }

    const wantsCloudFs = scope ? Boolean(scope.cloud_fs) : true;
    const devSet = new Set(
      Array.isArray(scope?.devices)
        ? scope.devices.filter(d => CLOUD_DEVICE_UNITS.includes(d))
        : (scope ? [] : CLOUD_DEVICE_UNITS),
    );
    // Phase 2 (#133): implicit default `cloud.mount` (/mnt/cloud) is retired — never auto-mount
    // `cloud.mount` on login even when `scope.cloud_fs === true` (and avoid `cloud-online.target`,
    // whose `WantedBy` pulls in `cloud.mount`). Explicit named claims attach via `sysrootctl attach`
    // or Settings -> Storage Claims.
    const ops = [];
    if (!wantsCloudFs) {
      ops.push(sendCtl('stop', 'cloud.mount'));
    }
    for (const dev of CLOUD_DEVICE_UNITS) {
      ops.push(sendCtl(devSet.has(dev) ? 'start' : 'stop', `devattach@${dev}.service`));
    }
    await Promise.all(ops);
  } catch { /* fallback to direct kernel mount/detach already applied */ }
}

async function launchStage1InitAndWaitSwitchRoot(timeoutMs = 30_000) {
  if (!globalThis.crossOriginIsolated) {
    await abortUnhealthyOfflineBoot();
    localInitState = 'unavailable';
    localInitError = 'Cross-origin isolation is required to execute Stage 1 /init and PID 1 /usr/bin/init.';
    currentBootStage = 'stage1';
    broadcastInitStatus();
    return { ok: false, stage: 'stage1', error: localInitError };
  }
  const waiter = createStage1SwitchRootWaiter(timeoutMs, () => {
    if (localInitJob) {
      try { localInitJob.signal(9); } catch {}
    }
  });
  stage1HandoffWait = { runId: 0, settle: waiter.settle };
  void launchLocalInit({ stage1: true });
  const outcome = await waiter.promise;
  if (stage1HandoffWait?.settle === waiter.settle) stage1HandoffWait = null;
  return outcome;
}

async function remountRootForReboot() {
  await resetKubeletHostIfLoaded();
  await resetNetdHostIfLoaded();
  await resetWsHostIfLoaded();
  const executor = await import(asset('/executor-host.js'));
  await executor.resetMountHost();
  await kernel.boot_vfs(bootOptsCached ? JSON.stringify(bootOptsCached) : undefined);
  stage1SwitchRootVerified = false;
  const prof = bootProfileStore ? await bootProfileStore.load() : null;
  let rbBootRes = { stage: 'stage2' };
  if (cowfsStore) {
    const rbOptsJson = bootOptsCached ? JSON.stringify(bootOptsCached) : undefined;
    if (bootProfileStore && !prof?.root?.cow_fs?.volume_uuid) {
      rbBootRes = await bootProfileStore.withProvisionLock(async () => {
        const freshProfile = await bootProfileStore.load();
        const res = JSON.parse(await kernel.boot_cowfs_root(
          cowfsStore,
          freshProfile ? JSON.stringify(freshProfile) : undefined,
          rbOptsJson,
        ));
        const transition = provisionedCowfsTransition(freshProfile, res);
        if (transition) {
          const claim = await bootProfileStore.claimVolumeUuid(transition.volumeUuid, {
            locked: true,
            writerMode: transition.writerMode,
          });
          if (claim.profile) stage0CachedProfile = claim.profile;
          if (!claim.won && claim.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
            await kernel.close_clean_root().catch(() => {});
            await kernel.boot_vfs(rbOptsJson);
            return JSON.parse(await kernel.boot_cowfs_root(
              cowfsStore,
              claim.profile ? JSON.stringify(claim.profile) : undefined,
              rbOptsJson,
            ));
          }
        }
        return res;
      });
    } else {
      rbBootRes = JSON.parse(await kernel.boot_cowfs_root(
        cowfsStore,
        prof ? JSON.stringify(prof) : undefined,
        rbOptsJson,
      ));
    }
  }
  await flushPendingBootAndSecurityState(kernel);
  return { executor, rbBootRes };
}

async function launchLocalInit({ stage1 = false } = {}) {
  const stageAllowed = stage1 ? currentBootStage === 'stage1' : currentBootStage === 'stage2';
  if (!stageAllowed || !kernel || localInitRunning || localInitAbort) {
    if (stage1) {
      settleStage1Handoff(null, {
        ok: false,
        stage: 'stage1_recovery',
        error: 'Unable to launch Stage 1 /init in current kernel state.',
      });
    }
    return;
  }
  const runId = ++localInitRunId;
  if (stage1 && stage1HandoffWait && stage1HandoffWait.runId === 0) {
    stage1HandoffWait.runId = runId;
  }
  const previous = localInitPromise;
  localInitRunning = true;
  localInitState = 'starting';
  localInitError = '';
  localInitAttempts++;
  const runPromise = (async () => {
    try {
      if (previous) {
        await Promise.race([previous.catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
      }
      if (runId !== localInitRunId || localInitAbort || !kernel) {
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch aborted.' });
        }
        return;
      }
      if (!localInitProof) localInitProof = randomHex32();
      const { claimed, owner } = await claimPid1Owner(kernel, kernelId, localInitProof);
      if (runId !== localInitRunId || localInitAbort) {
        await releasePid1Owner(kernel, kernelId, owner);
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch canceled.' });
        }
        return;
      }
      localInitView = claimed;
      localInitOwner = owner;
      broadcastInitStatus();
      if (!globalThis.crossOriginIsolated) {
        // Without cross-origin isolation, PID 1 cannot execute. Release ownership, abort any
        // unverified offline boot attempt, and NEVER report `localInitState = 'running'`.
        localInitRunning = false;
        await releaseLocalInitOwner();
        await abortUnhealthyOfflineBoot();
        localInitState = 'unavailable';
        localInitError = 'Cross-origin isolation is required to execute PID 1 /usr/bin/init.';
        currentBootStage = 'stage1';
        broadcastInitStatus();
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1', error: localInitError });
        }
        return;
      }
      const { exec } = await import(asset('/executor-host.js'));
      if (runId !== localInitRunId || localInitAbort) {
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch canceled.' });
        }
        return;
      }
      let error = '';
      const token = randomHex32();
      const pid1BootParams = {
        kernelRequest: self.kernelRequest,
        owner,
        token,
        cancelled: () => runId !== localInitRunId || localInitAbort,
        onJob: job => {
          if (runId !== localInitRunId || localInitAbort) {
            job.signal(9);
            return;
          }
          localInitJob = job;
          // In Stage 1, keep `localInitState = 'starting'` until `/bin/switch_root` -> `reexec`
          // actually transitions the kernel to `stage2` (WEB-R3-P1-02).
          if (!stage1 && job.started && job.pids.includes(1) && localInitState !== 'running') {
            localInitState = 'running';
            broadcastInitStatus();
            void waitForPid1BootHealthyAndMark(runId);
          }
        },
        onOutput: (fd, text) => {
          if (fd === 2) error = (error + text).slice(-4096);
        },
      };
      const result = stage1
        ? await execPid1Boot({ exec, ...pid1BootParams, stage1: true })
        : await exec([['init']], buildPid1BootOptions(pid1BootParams));
      if (runId !== localInitRunId) return;
      localInitJob = null;
      localInitRunning = false;
      if (localInitAbort) {
        await releaseLocalInitOwner();
        localInitState = 'stopped';
        broadcastInitStatus();
        rejectPendingPowerAction({ errno: 'ECANCELED', detail: 'PID 1 shutdown was aborted.' });
        if (stage1 && !stage1SwitchRootVerified) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init aborted before switch_root.' });
        }
        return;
      }
      if (stage1 && !stage1SwitchRootVerified) {
        await releaseLocalInitOwner();
        localInitFailures++;
        localInitError = error.trim() || `Stage 1 /init exited before switch_root (status ${result?.status ?? 'unknown'})`;
        localInitState = 'failed';
        broadcastInitStatus();
        await abortUnhealthyOfflineBoot();
        settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: localInitError });
        return;
      }
      if (result?.status === 0) {
        await releaseLocalInitOwner();
        localInitState = 'stopped';
        broadcastInitStatus();
        // Ordered shutdown completed cleanly: flush & close `os-cowfs` root volume (Codex #15 & #21).
        let closed = null;
        try {
          closed = JSON.parse(await kernel.close_clean_root());
        } catch (closeErr) {
          localInitError = `clean root close failed: ${closeErr?.message ?? String(closeErr)}`;
          localInitState = 'failed';
          broadcastInitStatus();
          rejectPendingPowerAction({ errno: failure(closeErr).errno, detail: localInitError });
          return;
        }
        if (closed?.shutdown?.clean === false) {
          localInitError = 'PID 1 reported unclean shutdown / unmount failure';
          localInitState = 'failed';
          broadcastInitStatus();
          rejectPendingPowerAction({ errno: 'EIO', detail: localInitError });
          return;
        }
        const shutdownMode = closed?.shutdown?.mode;
        await flushPendingBootAndSecurityState(kernel);
        if (shutdownMode === 'soft_reboot') {
          let softInfo = takePendingSoftRebootEvent();
          if (!softInfo && typeof kernel?.stage2_soft_reboot_exec === 'function') {
            try {
              softInfo = JSON.parse(await kernel.stage2_soft_reboot_exec());
              takePendingSoftRebootEvent();
            } catch (srErr) {
              localInitError = `Stage 2 soft-reboot cutover failed: ${srErr?.message ?? String(srErr)}`;
              localInitState = 'failed';
              broadcastInitStatus();
              rejectPendingPowerAction({ errno: failure(srErr).errno, detail: localInitError });
              return;
            }
          }
          const prevSessionIds = collectActiveSessionIds();
          bootHealthMarked = false;
          bootHealthEpoch += 1;
          lastBootRes = readKernelBootStatus(kernel) ?? lastBootRes;
          desktopActive = false;
          activeDesktopShell = null;
          guiActivation = null;
          stopLingeringGuiJobs(9);
          resetPortalCloudSessionState({ retireAccountPortals: false });
          if (localInitPromise === runPromise) localInitPromise = null;
          let resolveSoftReboot;
          const cutoverPromise = new Promise(resolve => { resolveSoftReboot = resolve; });
          softRebootCutoverPromise = cutoverPromise;
          try {
            await finalizeSoftRebootCutover(softInfo ?? {}, {
              runId: null,
              prevSessionIds,
              relaunchPid1: true,
              releaseCutoverGate: () => {
                if (softRebootCutoverPromise === cutoverPromise) softRebootCutoverPromise = null;
                resolveSoftReboot();
              },
            });
          } finally {
            if (softRebootCutoverPromise === cutoverPromise) softRebootCutoverPromise = null;
            resolveSoftReboot();
          }
          return;
        }
        if (shutdownMode === 'poweroff') {
          pendingRebootBootMenu = false;
          // Codex H5: Normal PID 1 poweroff MUST immediately zeroize volatile vault custody.
          resetPinnedVarlinkHost();
          zeroizeVaultCustody({ broadcastType: 'vault-locked' });
          desktopActive = false;
          activeDesktopShell = null;
          stopLingeringGuiJobs();
          broadcast({ v: VERSION, type: 'event', event: 'system-poweroff', value: { clean: true } });
          if (pendingPowerAction) {
            const p = pendingPowerAction;
            pendingPowerAction = null;
            p.releaseLifecycle?.();
            p.resolve({ ok: true, action: 'poweroff', clean: true, closed });
          }
          return;
        }
        // Honor `service reboot` / `reboot` / `reboot --factory-reset` cleanly after durable root close (Codex Finding #21, #128, #136).
        if (shutdownMode === 'reboot') {
          resetPinnedVarlinkHost();
          clearKernelVolumeKeyMaterial();
          clearStage0CloudEsps();
          const bootMenu = Boolean(closed?.reboot_menu || pendingPowerAction?.bootMenu || pendingRebootBootMenu);
          const factoryResetArmed = Boolean(closed?.factory_reset);
          pendingRebootBootMenu = false;
          desktopActive = false;
          activeDesktopShell = null;
          stopLingeringGuiJobs();
          let timedOutPowerAction = (() => {
            if (!pendingPowerAction) return null;
            const p = pendingPowerAction;
            pendingPowerAction = null;
            if (!p.timedOut) {
              p.releaseLifecycle?.();
              p.resolve({ ok: true, action: 'reboot', clean: true, bootMenu, factoryReset: factoryResetArmed, closed });
              return false;
            }
            return p;
          })();
          if (timedOutPowerAction === false) {
            return;
          }
          if (desktopAttached && ports.size > 0) {
            timedOutPowerAction?.releaseLifecycle?.();
            broadcast({ v: VERSION, type: 'event', event: 'system-reboot', value: { clean: true, bootMenu, factoryReset: factoryResetArmed } });
            return;
          }
          try {
            const inspected = JSON.parse(await kernel.machine_init_action(JSON.stringify({ op: 'inspect' }), kernelId));
            // H1: Reload latest committed Trust v3 root from IndexedDB on warm reboot and fail
            // closed if this release was retired or revoked post-boot!
            await refreshAuthenticatedBootTrustForReboot();
            // Remount root fresh through the same profile loading and Stage 1 transitions as cold boot.
            const { executor, rbBootRes } = await remountRootForReboot();
            lastBootRes = rbBootRes;
            currentBootStage = rbBootRes?.stage ?? 'stage1_recovery';
            if (currentBootStage !== 'stage2' && currentBootStage !== 'stage1') {
              await abortUnhealthyOfflineBoot();
              localInitState = currentBootStage === 'stage1_recovery' ? 'recovery' : 'stopped';
              localInitError = rbBootRes?.recovery?.message ?? rbBootRes?.stage1_failure?.message ?? 'Reboot did not reach Stage 2.';
              broadcastInitStatus();
              broadcast({ v: VERSION, type: 'event', event: 'stage0-booted', value: rbBootRes });
              return;
            }
            const rebooted = JSON.parse(await kernel.machine_init_action(
              JSON.stringify({ op: 'reboot', boot: inspected.boot }),
              kernelId,
            ));
            localInitView = rebooted;
            void executor.reconcile().catch(() => {});
            localInitFailures = 0;
            localInitError = '';
            if (localInitPromise === runPromise) localInitPromise = null;
            if (currentBootStage === 'stage1') {
              const handoff = await launchStage1InitAndWaitSwitchRoot(30_000);
              if (!handoff.ok || currentBootStage !== 'stage2') {
                await abortUnhealthyOfflineBoot();
                currentBootStage = handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery';
                localInitError = handoff.error || 'Reboot Stage 1 /init failed before switch_root.';
                localInitState = currentBootStage === 'stage1' ? 'unavailable' : 'recovery';
                broadcastInitStatus();
                return;
              }
              lastBootRes = handoff.boot ?? readKernelBootStatus(kernel) ?? lastBootRes;
              await login?.reset?.();
            } else {
              await login?.reset?.();
              void launchLocalInit();
            }
          } catch (rbErr) {
            await abortUnhealthyOfflineBoot();
            currentBootStage = 'stage1_recovery';
            localInitError = `reboot after clean close failed: ${rbErr?.message ?? String(rbErr)}`;
            localInitState = 'failed';
            broadcastInitStatus();
          } finally {
            timedOutPowerAction?.releaseLifecycle?.();
          }
          return;
        }
        if (pendingPowerAction) {
          rejectPendingPowerAction({
            errno: 'EIO',
            detail: `PID 1 exited cleanly without recording ${pendingPowerAction.action} shutdown mode.`,
          });
        }
        return;
      }
      await releaseLocalInitOwner();
      localInitFailures++;
      localInitError = error.trim() || `init exited with status ${result?.status ?? 'unknown'}`;
      localInitState = 'failed';
      broadcastInitStatus();
      const hadPendingPowerExit = Boolean(pendingPowerAction);
      rejectPendingPowerAction({ errno: 'EIO', detail: localInitError });
      if (error.trim()) console.warn('local PID 1 init exited:', error.trim());
      if (!hadPendingPowerExit && runId === localInitRunId && !localInitAbort && localInitFailures <= 3) {
        setTimeout(() => {
          if (runId === localInitRunId && !localInitAbort) void launchLocalInit();
        }, 250);
      }
    } catch (err) {
      if (runId !== localInitRunId) return;
      localInitJob = null;
      localInitRunning = false;
      await releaseLocalInitOwner();
      localInitFailures++;
      localInitError = String(err?.message ?? err ?? 'init launch failed');
      localInitState = 'failed';
      broadcastInitStatus();
      const hadPendingPowerErr = Boolean(pendingPowerAction);
      rejectPendingPowerAction({ errno: failure(err).errno, detail: localInitError });
      console.warn('local PID 1 init launch failed:', err);
      if (stage1 && !stage1SwitchRootVerified) {
        await abortUnhealthyOfflineBoot();
        settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: localInitError });
        return;
      }
      if (!hadPendingPowerErr && runId === localInitRunId && !localInitAbort && localInitFailures <= 3) {
        setTimeout(() => {
          if (runId === localInitRunId && !localInitAbort) void launchLocalInit();
        }, 250);
      }
    } finally {
      if (runId === localInitRunId && !localInitRunning && (localInitState !== 'failed' || localInitFailures > 3)) {
        await abortUnhealthyOfflineBoot();
      }
      if (localInitPromise === runPromise) localInitPromise = null;
      if (pendingPowerAction && pendingPowerAction.initPromise === runPromise) {
        const p = pendingPowerAction;
        pendingPowerAction = null;
        pendingRebootBootMenu = false;
        p.releaseLifecycle?.();
        p.reject({ errno: 'EIO', detail: localInitError || 'PID 1 exited before completing power action.' });
      }
    }
  })();
  localInitPromise = runPromise;
  return runPromise;
}

let stage0ReadyResolve, stage0ReadyReject;
function newStage0Ready() {
  const ready = new Promise((resolve, reject) => {
    stage0ReadyResolve = resolve;
    stage0ReadyReject = reject;
  });
  ready.catch(() => {});
  return ready;
}
let stage0Ready = newStage0Ready();
let currentBootStage = 'stage0';
let lastBootRes = null;
let stage0BootInFlight = false;
let stage0SelectionWait = null;
let stage0PausedState = null;
let stage0CachedProfile = null;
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

function isAmutableLegacyEtcRecovery(bootRes) {
  const reason = bootRes?.recovery?.reason;
  if (reason && typeof reason === 'object' && reason.kind === 'amutable_legacy_etc_reset_required') {
    return true;
  }
  const msg = typeof bootRes?.recovery?.message === 'string' ? bootRes.recovery.message : '';
  return msg.startsWith('amutable_legacy_etc_reset_required');
}

function buildAmutableLegacyEtcFailure(recovery, profile) {
  const reason = recovery?.reason && typeof recovery.reason === 'object' ? recovery.reason : {};
  const foundLayout = typeof reason.found_layout === 'string' && reason.found_layout
    ? reason.found_layout
    : 'none/legacy';
  const expectedLayout = typeof reason.expected_layout === 'string' && reason.expected_layout
    ? reason.expected_layout
    : 'amutable-v1';
  const volumeUuid = typeof recovery?.volume_uuid === 'string' && recovery.volume_uuid.trim()
    ? recovery.volume_uuid.trim()
    : (typeof profile?.root?.cow_fs?.volume_uuid === 'string' && profile.root.cow_fs.volume_uuid.trim()
      ? profile.root.cow_fs.volume_uuid.trim()
      : null);
  const baseMsg = typeof recovery?.message === 'string' && recovery.message.trim()
    ? recovery.message.trim()
    : 'amutable_legacy_etc_reset_required: legacy mutable /etc root is incompatible with strict RO layout — reset root volume to continue.';
  return {
    kind: 'amutable_legacy_etc_reset_required',
    errno: 'EPROTONOSUPPORT',
    message: baseMsg,
    detail: `Detected layout "${foundLayout}" (expected "${expectedLayout}"${volumeUuid ? `, root volume ${volumeUuid}` : ''}). Reset the legacy root volume to provision a clean immutable root-only OS (create human accounts via homectl and /etc overrides via signed confext DDIs, or pass systemd.volatile=yes for ephemeral testing).`,
    volume_uuid: volumeUuid,
    found_layout: reason.found_layout ?? null,
    expected_layout: expectedLayout,
  };
}

// Phase 3 (#134) + R2 H17: Transient read-only Cloud `/boot` ESP entries keyed by
// `<tenant>/<volumeId>`, fenced by monotonic `cloudEspEpoch` incremented on clear, vault lock,
// cloud sign-out, account switch, reboot, and detach so stale in-flight loads never repopulate.
const stage0CloudEsps = new Map();
let cloudEspEpoch = 0;
// Phase 3 R3 H14: Track every kernel `cloud_sign_in` sequence & intent so a stale
// `stage0_load_cloud_esp` sign-in rolls back its own transient session without tearing
// down a newer legitimate sign-in.
let kernelCloudSignInSeq = 0;
let lastKernelCloudSignInUid = null;
let lastKernelCloudSignInScope = null;
// Track whether the latest kernel Cloud sign-in was an automatic/narrow Stage 0 boot or
// Cloud-ESP probe scope so falling back to a purely local OS boot never traps the user
// in a locked-down read-only Stage 0 Cloud session.
let stage0TransientBootSignInSeq = 0;
function getCachedCloudEspEntries() {
  const out = [];
  for (const rec of stage0CloudEsps.values()) {
    if (Array.isArray(rec?.entries)) {
      for (const e of rec.entries) out.push(e);
    }
  }
  return out;
}
function clearStage0CloudEsps() {
  cloudEspEpoch += 1;
  stage0CloudEsps.clear();
  if (stage0PausedState) {
    stage0PausedState = { ...stage0PausedState, cloudEntries: [] };
  }
  return cloudEspEpoch;
}

// Phase 3 (#134): Interactive Stage 1 `crypttab` passphrase prompt broker.
const stage1CrypttabBroker = createStage1CrypttabBroker({
  broadcast: (event, value) => broadcast({ v: VERSION, type: 'event', event, value }),
});
self.stage1_prompt_crypttab = async reqJson => await stage1CrypttabBroker.prompt(reqJson);

// Wave C Decision 3 + Codex H4/H5/H6/H7: dedicated Worker-side PQC vault custody host.
// All UserSecretBundle generation-for-custody, unwrap, public-key verification, and split-share
// IDB reload encrypt/decrypt run strictly inside this dedicated kernel Worker; plaintext seeds
// are held ONLY as raw `Uint8Array(96)` (never base64 strings) and NEVER cross to the main page.
const VAULT_RPCS = VAULT_HOST_RPCS;
const handleRemoteVaultSync = createKernelRemoteSyncHandler({
  getCloudStatus: () => (kernel ? JSON.parse(kernel.cloud_status()) : null),
  serially,
  driveCloudOnlineTarget,
  cloudSignOut: () => {
    resetPortalCloudSessionState({ retireAccountPortals: true });
    return kernel?.cloud_sign_out?.();
  },
  notifyPage: value => {
    broadcast({
      v: VERSION,
      type: 'event',
      event: 'vault-session-invalidated',
      value,
    });
  },
});

function clearKernelVolumeKeyMaterial() {
  try { kernel?.clear_volume_key_material?.(); } catch {}
  try { globalThis.wasm_bindgen?.clear_volume_key_material?.(); } catch {}
}

async function unlockKernelSameIdentityVolumeMounts() {
  try {
    if (typeof kernel?.unlock_same_identity_mounts === 'function') {
      return await kernel.unlock_same_identity_mounts();
    }
    if (typeof globalThis.wasm_bindgen?.unlock_same_identity_volume_mounts === 'function') {
      return await globalThis.wasm_bindgen.unlock_same_identity_volume_mounts();
    }
  } catch { /* fail closed: mismatched/locked mounts stay locked */ }
  return 0;
}

const vaultHost = createVaultHost({
  asset: releaseAsset,
  requirePortalGrant: true,
  getKernelCloudIdentity: () => {
    try { return kernel ? JSON.parse(kernel.cloud_status()) : null; } catch { return null; }
  },
  getCloudAuthHeaders: async ({ kind, pid, expectedUid, volumeId, forceRefresh }) => {
    if (!kernel || typeof kernel.cloud_mint_portal_auth !== 'function') {
      throw Object.assign(new Error('Kernel portal auth bridge is unavailable.'), { errno: 'ENOSYS' });
    }
    const raw = await kernel.cloud_mint_portal_auth(
      String(kind || 'cloud_control'),
      Number.isInteger(pid) ? pid >>> 0 : undefined,
      Number.isInteger(expectedUid) && expectedUid >= 0 ? expectedUid >>> 0 : undefined,
      typeof volumeId === 'string' && volumeId ? volumeId : undefined,
      Boolean(forceRefresh),
    );
    const minted = JSON.parse(raw);
    if (!minted || minted.ok !== true) {
      const status = Number.isInteger(minted?.status) ? minted.status : 403;
      const errMsg = typeof minted?.error === 'string' && minted.error
        ? minted.error
        : 'Failed to mint scoped process credential.';
      const err = new Error(errMsg);
      err.status = status;
      err.code = status === 409 ? 'cloud_session_changed' : (minted?.code || 'auth_mint_failed');
      err.errno = status === 409 ? 'ESTALE' : (minted?.errno || 'EACCES');
      throw err;
    }
    const headers = {
      'X-Process-Token': minted.token,
      'X-OS-Instance': minted.instance_id,
    };
    const boundUid = Number.isInteger(expectedUid) && expectedUid >= 0
      ? expectedUid
      : (Number.isInteger(minted.uid) && minted.uid >= 0 ? minted.uid : null);
    if (boundUid !== null) {
      headers['X-OS-Expected-Uid'] = String(boundUid);
    }
    return {
      headers,
      release: minted.ephemeral && typeof kernel?.cloud_release_portal_token === 'function'
        ? async () => {
            try { await kernel.cloud_release_portal_token(minted.token); } catch {}
          }
        : undefined,
    };
  },
  onVaultLocked: () => {
    // Wave E: Synchronously drop & zeroize cached remote volume DEKs and keyrings in client-kernel
    // whenever the vault locks, logs out, switches users, rotates identity, or powers off.
    clearKernelVolumeKeyMaterial();
    clearStage0CloudEsps();
    stage1CrypttabBroker.cancelAll('vault_locked');
  },
  onVaultUnlocked: () => {
    // Wave E Round-4b (#5): Re-resolve crypto contexts & reconcile any preserved pending commit
    // `op_id` receipts on live encrypted mounts opened by the exact same `user_id` (cross-user
    // mounts remain strictly refused fail-closed with `EACCES`).
    void unlockKernelSameIdentityVolumeMounts();
  },
  onRemoteSync: msg => {
    // Codex New High 1 + `@tester` #800 + M4 + Additional High 3:
    // Only detach when kernel is actually cloud signed in, serialized against `cloud_sign_in`,
    // and notify the page with `{ remote: true, suppressBroadcast: true }` so there is ZERO
    // cross-tab logout feedback loop and ZERO `ESTALE` race against a fresh `cloud_sign_in`.
    void handleRemoteVaultSync(msg);
  },
});

function zeroizeVaultCustody(opts = undefined) {
  vaultHost.zeroizeCustody(opts);
}

// Strictly Worker-local Wave E CowFS volume DEK host callbacks invoked exclusively by
// `crates/client-kernel/src/remote_volume_bridge.rs` (NEVER exposed over `MessagePort` RPC!).
self.volume_dek_identity = () => {
  const id = vaultHost.getPublicVolumeIdentity();
  return id ? JSON.stringify(id) : null;
};

self.volume_dek_unwrap = async (
  wrapJson,
  expectedGranterVkB64,
  expectedLineageIdHex,
  expectedKeyEpoch,
) => await vaultHost.unwrapVolumeDek({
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
    const wrapped = await vaultHost.wrapVolumeDek({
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

function stage0CloudStatus() {
  try { return JSON.parse(kernel.cloud_status()); } catch { return null; }
}

function waitForStage0Choice(state) {
  currentBootStage = 'stage0_menu';
  stage0BootInFlight = false;
  stage0PausedState = {
    ...state,
    cloudEntries: getCachedCloudEspEntries(),
    cloudSignedIn: stage0CloudStatus()?.signed_in === true,
  };
  const choice = new Promise((resolve, reject) => { stage0SelectionWait = { resolve, reject }; });
  broadcast({ v: VERSION, type: 'event', event: 'stage0-menu', value: stage0PausedState });
  return choice;
}

function parseCloudQualifiedEntryId(raw) {
  return parseCloudQualifiedBootEntryId(raw);
}

function findEntryForQualifiedOrBareId(espInfo, rawId) {
  const localEntries = Array.isArray(espInfo?.entries) ? espInfo.entries : [];
  const cloudEntries = getCachedCloudEspEntries();
  if (!rawId) return espInfo?.selected ?? null;
  if (rawId.startsWith('cloud:')) {
    const parsed = parseCloudQualifiedEntryId(rawId);
    if (!parsed) return null;
    return cloudEntries.find(
      e => e?.source?.kind === 'cloud'
        && e.source.tenant === parsed.tenant
        && e.source.volume_id === parsed.volumeId
        && e.id === parsed.id
        && (!e.qualified_id || e.qualified_id === parsed.qualifiedId),
    ) ?? null;
  }
  if (rawId.startsWith('local:')) {
    const bare = rawId.slice(6);
    return localEntries.find(
      e => e?.source?.kind !== 'cloud'
        && e?.id === bare
        && (!e.qualified_id || e.qualified_id === rawId),
    ) ?? null;
  }
  if (rawId.includes(':')) return null;
  // Legacy bare `<name>.conf` resolves STRICTLY to Local (never matching Cloud ESP entries!).
  return localEntries.find(
    e => e?.source?.kind !== 'cloud' && e?.id === rawId && (!e.qualified_id || e.qualified_id === `local:${rawId}`),
  ) ?? null;
}

function extractEntryCmdline(espInfo, choice) {
  const id = typeof choice.bootEntry === 'string' ? choice.bootEntry.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '') : '';
  const entry = choice.bootEntryOverride ?? findEntryForQualifiedOrBareId(espInfo, id);
  return Array.isArray(entry?.options) ? entry.options.join(' ') : String(entry?.options ?? '');
}

async function prepareCloudForCmdline(cmdline, choice, espOpts = null) {
  const target = parseBootCmdline(cmdline);
  const cloudEspVolumeId = typeof espOpts?.cloudEspVolumeId === 'string' && espOpts.cloudEspVolumeId.trim()
    ? espOpts.cloudEspVolumeId.trim()
    : null;
  if (!target.backing && !cloudEspVolumeId) return {};
  const current = stage0CloudStatus();
  let volume = {};
  if (target.backing) {
    try {
      volume = bootVolumeOptions(target, choice?.cloudVolumeId, choice?.cloudTenant);
    } catch (err) {
      return { failure: { kind: 'volume_missing', message: err.message } };
    }
  }
  const alreadyScoped = scope => current?.signed_in === true && matchesBootScope(current.scope, scope);
  let scope = null;
  if (!target.backing) {
    // Phase 3 R2 H11: Cloud ESP entry targeting a local root keeps exact RO scope for the ESP volume.
    try {
      scope = mergeCloudEspBootScope(null, cloudEspVolumeId);
    } catch (err) {
      return { failure: { kind: 'not_bootable', message: err.message } };
    }
    if (alreadyScoped(scope)) return {};
  } else if (target.backing !== 'oci') {
    try {
      scope = mergeCloudEspBootScope(
        bootCloudScope(target, volume.cloudVolumeId, choice?.cloudImageRef),
        cloudEspVolumeId,
      );
    } catch (err) {
      if (choice?.cloudImageRef || choice?.cloudVolumeId) {
        return { failure: { kind: 'not_bootable', message: err.message } };
      }
      scope = null;
    }
    if (scope && alreadyScoped(scope)) return volume;
  }

  // Phase 3 R3 B2: For `oci` roots (including volume-backed claims whose `image_ref` is `ddi:...`),
  // ALWAYS query `/api/cloud/context` to resolve authoritative `(volume_id, tenant, image_ref,
  // catalog_id)` before rejecting a `ddi:` ref or reusing a prior Cloud scope.
  let ctx;
  try {
    const res = await fetch('/api/cloud/context');
    if (res.ok) ctx = await res.json();
    else if (res.status !== 401 && res.status !== 403) throw new Error(`HTTP ${res.status}`);
  } catch (err) {
    return { failure: { kind: 'cloud_offline', message: `Cannot load Cloud context: ${err.message}` } };
  }
  if (ctx?.signed_in !== true) {
    return { failure: { kind: 'cloud_auth_required', message: 'Sign in to boot the selected Cloud sysroot.' } };
  }
  let resolvedImageRef = typeof choice?.cloudImageRef === 'string' && choice.cloudImageRef.trim()
    ? choice.cloudImageRef.trim()
    : null;
  let resolvedCatalogId = typeof choice?.cloudCatalogId === 'string' && choice.cloudCatalogId.trim()
    ? choice.cloudCatalogId.trim()
    : null;
  if (target.backing) {
    const sr = findBootSysroot(target, ctx.sysroots);
    if (sr) {
      try {
        if (target.backing === 'oci') {
          const srVol = typeof sr.volume_id === 'string' && sr.volume_id.trim() ? sr.volume_id.trim() : null;
          const srTenant = typeof sr.tenant === 'string' && sr.tenant.trim() ? sr.tenant.trim() : null;
          const srImg = typeof sr.image_ref === 'string' && sr.image_ref.trim() ? sr.image_ref.trim() : null;
          const srCat = typeof sr.catalog_id === 'string' && sr.catalog_id.trim() ? sr.catalog_id.trim() : null;
          const reqVol = typeof choice?.cloudVolumeId === 'string' && choice.cloudVolumeId.trim()
            ? choice.cloudVolumeId.trim()
            : null;
          const reqTenant = typeof choice?.cloudTenant === 'string' && choice.cloudTenant.trim()
            ? choice.cloudTenant.trim()
            : null;
          if (reqVol !== null && srVol !== null && reqVol !== srVol) {
            throw new Error('OCI catalog volume ID conflicts with the selected sysroot.');
          }
          if (reqTenant !== null && srTenant !== null && reqTenant !== srTenant) {
            throw new Error('OCI catalog tenant conflicts with the selected sysroot.');
          }
          if (reqVol !== null && srVol === null) {
            throw new Error('OCI catalog volume ID is not present on the selected sysroot.');
          }
          if (reqTenant !== null && srTenant === null) {
            throw new Error('OCI catalog tenant is not present on the selected sysroot.');
          }
          if (resolvedCatalogId !== null && srCat !== null && resolvedCatalogId !== srCat) {
            throw new Error('OCI catalog ID conflicts with the selected sysroot.');
          }
          // Phase 3 R3-H20: Never overwrite an explicitly requested `cloudImageRef` with a
          // different (or missing) `/api/cloud/context` sysroot `image_ref`.
          if (resolvedImageRef !== null && srImg !== null && resolvedImageRef !== srImg) {
            return { failure: { kind: 'not_bootable', message: 'OCI image reference conflicts with the selected sysroot.' } };
          }
          if (resolvedImageRef !== null && srImg === null) {
            return { failure: { kind: 'not_bootable', message: 'OCI image reference is not present on the selected sysroot.' } };
          }
          volume = bootVolumeOptions(target, srVol, srTenant);
          resolvedImageRef = resolvedImageRef ?? srImg;
          resolvedCatalogId = resolvedCatalogId ?? srCat;
        } else {
          bootVolumeOptions(target, sr.volume_id, sr.tenant);
        }
      } catch (err) {
        return { failure: { kind: 'volume_missing', message: err.message } };
      }
    } else if (target.backing === 'oci' && !resolvedImageRef && !choice?.cloudVolumeId) {
      return { failure: { kind: 'not_bootable', message: 'The selected OCI sysroot was not found in Cloud context.' } };
    }
    try {
      scope = mergeCloudEspBootScope(
        bootCloudScope(target, volume.cloudVolumeId, resolvedImageRef, sr),
        cloudEspVolumeId,
      );
    } catch (err) {
      return { failure: { kind: 'not_bootable', message: err.message } };
    }
  } else {
    try {
      scope = mergeCloudEspBootScope(null, cloudEspVolumeId);
    } catch (err) {
      return { failure: { kind: 'not_bootable', message: err.message } };
    }
  }
  if (!validStage0Scope(scope)) {
    return { failure: { kind: 'not_bootable', message: 'Could not construct a valid Stage 0 Cloud boot scope.' } };
  }
  if (!alreadyScoped(scope)) {
    const nextUser = String(ctx.username ?? 'root');
    const nextUid = Number(ctx.uid);
    if (current?.signed_in === true && (current.cloud_uid !== nextUid || current.cloud_user !== nextUser)) {
      clearKernelVolumeKeyMaterial();
      clearStage0CloudEsps();
    }
    try {
      kernelCloudSignInSeq += 1;
      stage0TransientBootSignInSeq = kernelCloudSignInSeq;
      lastKernelCloudSignInUid = nextUid;
      lastKernelCloudSignInScope = scope;
      await kernel.cloud_sign_in(
        nextUser,
        nextUid,
        Number(ctx.gid ?? ctx.uid),
        JSON.stringify(Array.isArray(ctx.groups) ? ctx.groups : []),
        JSON.stringify(scope),
      );
    } catch (err) {
      return { failure: { kind: 'cloud_auth_required', message: `Cloud sign-in failed: ${failure(err).detail}` } };
    }
  }
  return {
    ...volume,
    ...(target.backing === 'oci' && resolvedImageRef ? { cloudImageRef: resolvedImageRef } : {}),
    ...(target.backing === 'oci' && resolvedCatalogId ? { cloudCatalogId: resolvedCatalogId } : {}),
  };
}

function isLoopbackHost() {
  const host = globalThis.location?.hostname ?? '';
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

// B2 + H2: Explicit allowlist of safe non-security caller options for `boot_cowfs_root` RPC.
// Every privileged security/artifact/composition field (camelCase OR snake_case Rust aliases)
// is excluded by default and may ONLY come from the worker's own authenticated `bootOptsCached`.
const ALLOWED_CALLER_BOOT_OPT_KEYS = new Set([
  'bootEntry',
  'bootEntryOverride',
  'cmdlineOverride',
  'cloudVolumeId',
  'cloudTenant',
  'cloudEspTenant',
  'cloudEspVolumeId',
  'cloudEspExpectedPublicRoot',
  'cloudImageRef',
  'cloudCatalogId',
]);

function mergeAuthenticatedBootOpts(callerOpts, cachedOpts) {
  const merged = {};
  if (callerOpts && typeof callerOpts === 'object' && !Array.isArray(callerOpts)) {
    for (const key of ALLOWED_CALLER_BOOT_OPT_KEYS) {
      if (Object.hasOwn(callerOpts, key) && callerOpts[key] !== undefined) {
        merged[key] = callerOpts[key];
      }
    }
  }
  if (cachedOpts && typeof cachedOpts === 'object') {
    for (const [key, value] of Object.entries(cachedOpts)) {
      if (key === 'allowUnsignedKernel' || value === undefined) continue;
      merged[key] = value;
    }
    if (cachedOpts.trustJson) {
      merged.allowUnsignedKernel = false;
    } else if (cachedOpts.allowUnsignedKernel === true && releaseId === 'legacy' && isLoopbackHost()) {
      merged.allowUnsignedKernel = true;
    }
  }
  return merged;
}

// H3: Cross-tab trust-rotation sync state. Subscribed BEFORE `wasm_bindgen` initialization so
// early broadcasts during Wasm download/init are buffered and applied immediately once `kernel`
// exists; any IDB reread failure fails closed via `kernel.clear_trust()` with a bounded retry.
let trustSyncPending = false;
let trustSyncInFlight = null;
let trustSyncRetryTimer = null;

async function syncCommittedTrustFromIdb() {
  if (typeof indexedDB === 'undefined') return null;
  if (!kernel) {
    trustSyncPending = true;
    return null;
  }
  if (trustSyncInFlight) {
    trustSyncPending = true;
    return trustSyncInFlight;
  }
  const failClosedKernelTrust = () => {
    if (kernel && typeof kernel.clear_trust === 'function') {
      kernel.clear_trust();
    } else if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
      kernel.set_allow_unsigned_oci_dev(false);
    }
    if (bootOptsCached) {
      bootOptsCached = {
        ...bootOptsCached,
        trustJson: undefined,
        allowUnsignedKernel: false,
      };
    }
  };
  let latestSyncedTrustJson = null;
  const run = (async () => {
    do {
      trustSyncPending = false;
      if (trustSyncRetryTimer !== null) {
        clearTimeout(trustSyncRetryTimer);
        trustSyncRetryTimer = null;
      }
      try {
        const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
        offlineInstaller ??= createOfflineInstaller();
        const st = await offlineInstaller.getState();
        if (!st?.trustRoot?.rawTrustB64) {
          failClosedKernelTrust();
          latestSyncedTrustJson = null;
          continue;
        }
        const committedTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
          decodeBase64UrlStrict(st.trustRoot.rawTrustB64),
        );
        if (kernel && typeof kernel.set_trust === 'function') {
          kernel.set_trust(committedTrustJson);
        }
        if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
          kernel.set_allow_unsigned_oci_dev(false);
        }
        if (bootOptsCached) {
          bootOptsCached = {
            ...bootOptsCached,
            trustJson: committedTrustJson,
            allowUnsignedKernel: false,
          };
        }
        latestSyncedTrustJson = committedTrustJson;
      } catch {
        // H3: Never leave a potentially revoked OCI signer authorized on IDB reread error.
        failClosedKernelTrust();
        latestSyncedTrustJson = null;
        trustSyncPending = true;
        if (typeof setTimeout === 'function' && trustSyncRetryTimer === null) {
          trustSyncRetryTimer = setTimeout(() => {
            trustSyncRetryTimer = null;
            if (trustSyncPending && kernel) {
              void syncCommittedTrustFromIdb();
            }
          }, 1000);
          trustSyncRetryTimer?.unref?.();
        }
        break;
      }
    } while (trustSyncPending);
    return latestSyncedTrustJson;
  })();
  trustSyncInFlight = run;
  try {
    return await run;
  } finally {
    if (trustSyncInFlight === run) trustSyncInFlight = null;
  }
}

function ensureTrustSyncSubscription() {
  if (typeof BroadcastChannel !== 'function' || self.__osTrustSyncChannel) return;
  try {
    const trustCh = new BroadcastChannel('os-trust-sync');
    trustCh.onmessage = ({ data: msg }) => {
      if (msg?.type !== 'trust-updated') return;
      trustSyncPending = true;
      if (kernel) {
        void syncCommittedTrustFromIdb();
      }
    };
    self.__osTrustSyncChannel = trustCh;
  } catch { /* BroadcastChannel unavailable */ }
}

// H1: Reload the latest committed Trust v3 root from IndexedDB on reboot / alternate-entry boot
// and re-verify the target release against the latest signed `min_release_seq` floor & revocations.
async function refreshAuthenticatedBootTrustForReboot() {
  if (typeof indexedDB === 'undefined') return;
  const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
  offlineInstaller ??= createOfflineInstaller();
  const targetReleaseId = bootedOfflineReleaseId ?? (releaseId !== 'legacy' ? releaseId : null);
  const decodeRawTrust = rawB64 => new TextDecoder('utf-8', { fatal: true }).decode(
    decodeBase64UrlStrict(rawB64),
  );

  for (let attempt = 0; attempt < 3; attempt += 1) {
    const st = await offlineInstaller.getState();

    if (targetReleaseId && st?.generations?.[targetReleaseId]) {
      const beforeRawB64 = st?.trustRoot?.rawTrustB64 ?? null;
      const verified = await offlineInstaller.verifyInstalledOffline(targetReleaseId, {
        verifyAllBlobs: false,
        verifyCache: false,
      });
      // B3/H1: Re-read committed IDB trust head AFTER async verification so we NEVER overwrite
      // a newer committed IDB trust head/floor with an older trust!
      const afterSt = await offlineInstaller.getState();
      const afterRawB64 = afterSt?.trustRoot?.rawTrustB64 ?? null;
      if (!afterRawB64) {
        throw new Error('Committed publisher trust root disappeared during reboot verification.');
      }
      if (
        afterRawB64 !== beforeRawB64
        || (afterSt?.trustRoot?.minReleaseSeq ?? 0) !== (st?.trustRoot?.minReleaseSeq ?? 0)
        || Boolean(afterSt?.trustRoot?.requireExplicitSeq) !== Boolean(st?.trustRoot?.requireExplicitSeq)
        || decodeRawTrust(afterRawB64) !== verified.trustText
      ) {
        continue;
      }
      bootOptsCached = {
        ...(bootOptsCached ?? {}),
        trustJson: verified.trustText,
        releaseJson: verified.manifestText,
        releaseSig: verified.signatureText,
        kernelJson: verified.kernelText,
        kernelSig: verified.kernelSigText,
        initramfsDescJson: verified.initramfsDescText,
        initramfsSig: verified.initramfsSigText,
        allowUnsignedKernel: false,
      };
      if (verified.images?.initramfs) {
        bootOptsCached.initramfs = verified.imagesRaw?.[1] ?? JSON.stringify(verified.images.initramfs);
        bootOptsCached.executeStage1Init = true;
      }
      if (verified.images?.root_template) {
        bootOptsCached.rootTemplate = verified.imagesRaw?.[2] ?? JSON.stringify(verified.images.root_template);
      }
      if (verified.images?.base) {
        bootOptsCached.baseImage = verified.imagesRaw?.[3] ?? JSON.stringify(verified.images.base);
        bootOptsCached.extensionImages = verified.imagesRaw
          ? verified.imagesRaw.slice(4)
          : [...(verified.images.sysext ?? []), ...(verified.images.confext ?? [])].map(img => JSON.stringify(img));
      }
      if (kernel && typeof kernel.set_trust === 'function') {
        kernel.set_trust(verified.trustText);
      }
      if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
        kernel.set_allow_unsigned_oci_dev(false);
      }
      return;
    }

    if (st?.trustRoot?.rawTrustB64) {
      const beforeRawB64 = st.trustRoot.rawTrustB64;
      const latestTrustText = decodeRawTrust(beforeRawB64);
      if (targetReleaseId && bootOptsCached?.releaseJson && bootOptsCached?.releaseSig) {
        const verified = await verifyReleaseArtifactsAgainstTrust({
          releaseId: targetReleaseId,
          releaseText: bootOptsCached.releaseJson,
          releaseSigText: bootOptsCached.releaseSig,
          kernelText: bootOptsCached.kernelJson ?? null,
          kernelSigText: bootOptsCached.kernelSig ?? null,
          initramfsDescText: bootOptsCached.initramfsDescJson ?? null,
          initramfsSigText: bootOptsCached.initramfsSig ?? null,
          trustText: latestTrustText,
        });
        const profileFloor = Number.isSafeInteger(st.trustRoot.minReleaseSeq) && st.trustRoot.minReleaseSeq >= 0
          ? st.trustRoot.minReleaseSeq
          : 0;
        const requireExplicitSeq = Boolean(st.trustRoot.requireExplicitSeq) || profileFloor > 0;
        if (verified.explicitSeq !== null) {
          if (verified.explicitSeq < profileFloor) {
            throw new Error(`Release downgrade refused (seq ${verified.explicitSeq} < minReleaseSeq ${profileFloor}).`);
          }
        } else if (requireExplicitSeq) {
          throw new Error('Release downgrade refused: missing release_seq after sequenced release.');
        }
        // B3/H1: Re-read committed IDB trust head AFTER async verification — NEVER overwrite a
        // newer committed IDB trust head/floor with an older trust from before the await!
        const afterSt = await offlineInstaller.getState();
        const afterRawB64 = afterSt?.trustRoot?.rawTrustB64 ?? null;
        if (!afterRawB64) {
          throw new Error('Committed publisher trust root disappeared during reboot verification.');
        }
        if (
          afterRawB64 !== beforeRawB64
          || (afterSt?.trustRoot?.minReleaseSeq ?? 0) !== (st?.trustRoot?.minReleaseSeq ?? 0)
          || Boolean(afterSt?.trustRoot?.requireExplicitSeq) !== Boolean(st?.trustRoot?.requireExplicitSeq)
        ) {
          continue;
        }
        bootOptsCached = {
          ...(bootOptsCached ?? {}),
          trustJson: latestTrustText,
          allowUnsignedKernel: false,
        };
        if (kernel && typeof kernel.set_trust === 'function') {
          kernel.set_trust(latestTrustText);
        }
        if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
          kernel.set_allow_unsigned_oci_dev(false);
        }
        return;
      }
      // Anchored trust root exists in IDB, so unsigned legacy/dev reboot is strictly disallowed!
      if (bootOptsCached) {
        bootOptsCached.trustJson = latestTrustText;
        bootOptsCached.allowUnsignedKernel = false;
      }
      if (kernel && typeof kernel.set_trust === 'function') {
        kernel.set_trust(latestTrustText);
      }
      if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
        kernel.set_allow_unsigned_oci_dev(false);
      }
      throw new Error('Cannot reboot unverified release when an anchored publisher trust root is present.');
    }

    return;
  }

  throw new Error('Committed publisher trust root changed concurrently during reboot verification.');
}

function boot(bootOverride = null) {
  if (starting) return starting;
  if (bootOverride && queuedBootOverride && typeof bootOverride === 'object' && typeof queuedBootOverride === 'object') {
    const overwroteCmdline = Object.prototype.hasOwnProperty.call(bootOverride, 'cmdlineOverride');
    bootOverride = {
      ...queuedBootOverride,
      ...bootOverride,
      ...(overwroteCmdline && bootOverride.cmdlineFromUrl !== true
        ? { cmdlineFromUrl: false, storedCmdlineOverride: undefined }
        : {}),
      forceBootMenu: Boolean(queuedBootOverride.forceBootMenu || bootOverride.forceBootMenu),
    };
  } else {
    bootOverride = bootOverride ?? queuedBootOverride;
  }
  queuedBootOverride = null;
  pendingRebootBootMenu = false;
  let pendingChoice = null;
  currentBootStage = 'stage0';
  lastBootRes = null;
  stage0CachedProfile = null;
  starting = Promise.resolve().then(async () => {
    // H3: Subscribe to cross-tab trust-rotation broadcasts BEFORE reading trust or initializing
    // `wasm_bindgen` so no concurrent revocation broadcast during cold boot can be missed!
    ensureTrustSyncSubscription();
    const bootOpts = { ...(buildAssetSizesOption() ?? {}) };
    const testStores = bootOverride?.testStores ?? self.__osTestStores;
    const hasTestStores = Boolean(testStores?.bootProfileStore && testStores?.cowfsStore);
    const hasIdb = typeof indexedDB !== 'undefined';
    bootProfileStore = hasTestStores ? testStores.bootProfileStore : createBootProfileStore();
    cowfsStore = hasTestStores ? testStores.cowfsStore : createCowfsStore();

    // Resolve and cryptographically authenticate any installed Release v3 BEFORE
    // instantiating `client_kernel_bg.wasm` (WEB-R2-P1-01).
    let profile = null;
    let profileLoadErr = null;
    let legacyProfileErr = null;
    let verifiedWasmBytes = null;
    let resolvedOffline = null;
    let hasAnchoredTrustOrInstall = false;
    bootedOfflineReleaseId = null;
    bootedOfflinePinned = false;
    bootHealthMarked = false;
    stage1SwitchRootVerified = false;
    stage1HandoffWait = null;
    if (hasIdb || hasTestStores) {
      try {
        profile = await bootProfileStore.load();
        stage0CachedProfile = profile;
      } catch (err) {
        if (isLegacyProfileError(err)) {
          legacyProfileErr = err;
          profile = null;
        } else if (failure(err).errno === 'EPROTONOSUPPORT') {
          throw err;
        } else {
          profileLoadErr = err;
        }
      }
      if (hasIdb && !legacyProfileErr) {
        try {
          const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
          offlineInstaller ??= createOfflineInstaller();
          const st = await offlineInstaller.getState();
          hasAnchoredTrustOrInstall = Boolean(
            st && (st.trustRoot || st.active || st.previous || Object.keys(st.generations ?? {}).length > 0),
          );
          if (st && (st.active || st.previous || st.generations?.[profile?.generation ?? releaseId])) {
            // W1: Skip redundant 228 MiB full-cache SHA-384 sweep on Stage 0 boot; Stage 0
            // directly verifies `client_kernel_bg.wasm` and `pqc_verify_bg.wasm` below and
            // `/offline-sw.js` verifies every other cached boot asset on serve.
            let resolved = await offlineInstaller.resolveInstalledForBoot({
              generation: profile?.generation ?? (releaseId !== 'legacy' ? releaseId : null),
              trackActiveBoot: !profile?.generation,
              verifyAllBlobs: false,
              verifyCache: false,
            });
            bootedOfflineReleaseId = resolved.releaseId;
            if (releaseId !== 'legacy' && resolved.releaseId !== releaseId) {
              throw new Error(`Verified /usr generation ${resolved.releaseId} differs from kernel release ${releaseId}.`);
            }
            bootedOfflinePinned = Boolean(resolved.pinnedGeneration);
            resolvedOffline = resolved;
            const [rawKernelBytes, rawPqcBytes] = await Promise.all([
              offlineInstaller.readVerifiedBootAsset(resolved, resolved.release.loader.client_kernel_wasm),
              offlineInstaller.readVerifiedBootAsset(resolved, resolved.release.loader.pqc_verify_wasm),
            ]);
            verifiedWasmBytes = new Uint8Array(rawKernelBytes);
            const verifiedPqcBytes = new Uint8Array(rawPqcBytes);
            const [kernelDigestBuf, pqcDigestBuf] = await Promise.all([
              crypto.subtle.digest('SHA-384', verifiedWasmBytes),
              crypto.subtle.digest('SHA-384', verifiedPqcBytes),
            ]);
            const actualSha = [...new Uint8Array(kernelDigestBuf)]
              .map(b => b.toString(16).padStart(2, '0')).join('');
            if (actualSha !== resolved.release.loader.client_kernel_sha384) {
              throw new Error('Client kernel Wasm SHA-384 mismatch before instantiation.');
            }
            const actualPqcSha = [...new Uint8Array(pqcDigestBuf)]
              .map(b => b.toString(16).padStart(2, '0')).join('');
            if (actualPqcSha !== resolved.release.loader.pqc_verify_sha384) {
              throw new Error('pqc-verify Wasm SHA-384 mismatch before instantiation.');
            }
            // B3/H1: Re-read committed IDB trust head RIGHT AFTER reading `client_kernel_bg.wasm`
            // (and `pqc_verify_bg.wasm`), immediately before `wasm_bindgen`, so any concurrent
            // trust rotation, key revocation, or signed floor increase during asset reads is enforced!
            let seenLocalFloor = st?.trustRoot?.minReleaseSeq ?? 0;
            let seenRequireExplicitSeq = Boolean(st?.trustRoot?.requireExplicitSeq);
            for (let trustAttempt = 0; trustAttempt < 3; trustAttempt += 1) {
              const postReadState = await offlineInstaller.getState();
              const committedRawB64 = postReadState?.trustRoot?.rawTrustB64 ?? null;
              if (!committedRawB64) {
                throw new Error('Committed publisher trust root disappeared before Wasm instantiation.');
              }
              const committedTrustText = new TextDecoder('utf-8', { fatal: true }).decode(
                decodeBase64UrlStrict(committedRawB64),
              );
              const postFloor = postReadState?.trustRoot?.minReleaseSeq ?? 0;
              const postRequireExplicitSeq = Boolean(postReadState?.trustRoot?.requireExplicitSeq);
              if (
                committedTrustText === resolved.trustText
                && postFloor === seenLocalFloor
                && postRequireExplicitSeq === seenRequireExplicitSeq
              ) {
                break;
              }
              if (trustAttempt === 2) {
                throw new Error('Committed publisher trust root changed concurrently before Wasm instantiation.');
              }
              resolved = await offlineInstaller.verifyInstalledOffline(resolved.releaseId, {
                verifyAllBlobs: false,
                verifyCache: false,
                allowAuthorizedRollback: Boolean(resolved.rolledBack),
              });
              if (actualSha !== resolved.release.loader.client_kernel_sha384) {
                throw new Error('Client kernel Wasm SHA-384 mismatch after trust refresh.');
              }
              if (actualPqcSha !== resolved.release.loader.pqc_verify_sha384) {
                throw new Error('pqc-verify Wasm SHA-384 mismatch after trust refresh.');
              }
              seenLocalFloor = postFloor;
              seenRequireExplicitSeq = postRequireExplicitSeq;
              resolvedOffline = resolved;
            }
            if (typeof resolved.trustText === 'string') bootOpts.trustJson = resolved.trustText;
            if (typeof resolved.manifestText === 'string') bootOpts.releaseJson = resolved.manifestText;
            if (typeof resolved.signatureText === 'string') bootOpts.releaseSig = resolved.signatureText;
            if (typeof resolved.kernelText === 'string') bootOpts.kernelJson = resolved.kernelText;
            if (typeof resolved.kernelSigText === 'string') bootOpts.kernelSig = resolved.kernelSigText;
            if (typeof resolved.initramfsDescText === 'string') bootOpts.initramfsDescJson = resolved.initramfsDescText;
            if (typeof resolved.initramfsSigText === 'string') bootOpts.initramfsSig = resolved.initramfsSigText;
            if (resolved.images?.initramfs) {
              bootOpts.initramfs = resolved.imagesRaw?.[1] ?? JSON.stringify(resolved.images.initramfs);
              bootOpts.executeStage1Init = true;
            }
            if (resolved.images?.root_template) {
              bootOpts.rootTemplate = resolved.imagesRaw?.[2] ?? JSON.stringify(resolved.images.root_template);
            }
            if (resolved.images?.base) {
              bootOpts.baseImage = resolved.imagesRaw?.[3] ?? JSON.stringify(resolved.images.base);
              bootOpts.extensionImages = resolved.imagesRaw
                ? resolved.imagesRaw.slice(4)
                : [
                    ...(resolved.images.sysext ?? []),
                    ...(resolved.images.confext ?? []),
                  ].map(img => JSON.stringify(img));
            }
          }
        } catch (err) {
          if (isLegacyProfileError(err)) {
            legacyProfileErr = err;
            resolvedOffline = null;
            verifiedWasmBytes = null;
            bootedOfflineReleaseId = null;
          } else {
            throw err;
          }
        }
      }
      // B2: Unsigned dev gate ONLY on legacy unanchored zero-generation loopback hosts (NEVER via testStores!).
      if (
        releaseId === 'legacy'
        && !resolvedOffline
        && !hasAnchoredTrustOrInstall
        && !legacyProfileErr
        && isLoopbackHost()
      ) {
        bootOpts.allowUnsignedKernel = true;
      }
    }

    // B2: On a pinned Release v3 URL with a legacy pre-PQC profile, NEVER instantiate unverified
    // `client_kernel_bg.wasm`! Pause directly in Stage 0 recovery / legacy reset menu until the
    // user resets the legacy profile, then proceed to full online authentication before WASM init.
    let preWasmLegacyChoice = null;
    if (legacyProfileErr && releaseId !== 'legacy') {
      stage0ReadyResolve();
      preWasmLegacyChoice = await waitForStage0Choice({
        paused: true,
        esp: null,
        failure: {
          kind: 'legacy_profile',
          message: 'Pre-PQC legacy release profile detected.',
          detail: legacyProfileErr.message,
        },
        timeout: { seconds: 0 },
        forced: true,
      });
      if (!profile && stage0CachedProfile) profile = stage0CachedProfile;
      legacyProfileErr = null;
    }

    // B2 + F1 + F2: First online Release v3 boot — cryptographically authenticate
    // `/boot/entries`, `manifest.json`, `signature.json`, `kernel.{json,sig}`, `initramfs.{json,sig}`,
    // trust reconciliation (B3), signed `min_release_seq`, AND `client_kernel_bg.wasm` SHA-384
    // via Stage 0 `pqc-verify` BEFORE calling `wasm_bindgen(...)`!
    if (!resolvedOffline && releaseId !== 'legacy') {
      let auth = await authenticateOnlineReleaseV3(releaseId);
      const wasmUrl = releaseAsset(auth.release.loader.client_kernel_wasm);
      const wasmRes = await fetch(wasmUrl, { cache: 'no-store' });
      if (!wasmRes.ok) {
        throw new Error(`Failed to fetch ${wasmUrl} (HTTP ${wasmRes.status}).`);
      }
      const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());
      const actualSha = [...new Uint8Array(await crypto.subtle.digest('SHA-384', wasmBytes))]
        .map(b => b.toString(16).padStart(2, '0')).join('');
      if (actualSha !== auth.release.loader.client_kernel_sha384) {
        throw new Error('Client kernel Wasm SHA-384 mismatch before instantiation.');
      }
      // B3/H1: Re-read & re-verify committed IDB trust head RIGHT AFTER downloading
      // `client_kernel_bg.wasm` (immediately before `wasm_bindgen`) so any concurrent rotation,
      // revocation, or signed floor increase during the download is enforced!
      if (typeof indexedDB !== 'undefined') {
        const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
        offlineInstaller ??= createOfflineInstaller();
        const postDownloadState = await offlineInstaller.getState();
        const committedRawB64 = postDownloadState?.trustRoot?.rawTrustB64 ?? null;
        if (committedRawB64 !== (auth.committedTrustRawB64 ?? null)) {
          auth = await authenticateOnlineReleaseV3(releaseId);
          if (actualSha !== auth.release.loader.client_kernel_sha384) {
            throw new Error('Client kernel Wasm SHA-384 mismatch after trust refresh.');
          }
        }
      }
      verifiedWasmBytes = wasmBytes;
      bootOpts.trustJson = auth.trustText;
      bootOpts.releaseJson = auth.releaseText;
      bootOpts.releaseSig = auth.releaseSigText;
      bootOpts.kernelJson = auth.kernelText;
      bootOpts.kernelSig = auth.kernelSigText;
      bootOpts.initramfsDescJson = auth.initramfsDescText;
      bootOpts.initramfsSig = auth.initramfsSigText;
      delete bootOpts.allowUnsignedKernel;
    }

    if (verifiedWasmBytes) {
      await wasm_bindgen({ module_or_path: verifiedWasmBytes });
    } else if (releaseId === 'legacy') {
      await wasm_bindgen(asset('/client_kernel_bg.wasm') + CLIENT_KERNEL_WASM_V);
    } else {
      throw new Error('Refusing to instantiate unverified client_kernel_bg.wasm for Release v3 boot.');
    }
    self.wasm_bindgen = wasm_bindgen;
    kernel = new wasm_bindgen.Kernel('', kernelId);
    await hydrateKernelBootAndSecurityState(kernel);
    if (bootOpts.trustJson && typeof kernel.set_trust === 'function') {
      kernel.set_trust(bootOpts.trustJson);
    } else if (bootOpts.allowUnsignedKernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
      kernel.set_allow_unsigned_oci_dev(true);
    }
    // H3: Apply any cross-tab trust-rotation broadcast received while `wasm_bindgen` was initializing.
    if (trustSyncPending) {
      const syncedTrustJson = await syncCommittedTrustFromIdb();
      if (typeof syncedTrustJson === 'string') {
        bootOpts.trustJson = syncedTrustJson;
        delete bootOpts.allowUnsignedKernel;
      } else {
        delete bootOpts.trustJson;
        delete bootOpts.allowUnsignedKernel;
      }
    }
    self.kernel = kernel;
    if (typeof kernel.set_cgroup_effect_handler === 'function') {
      kernel.set_cgroup_effect_handler(payload => {
        try {
          const effects = JSON.parse(payload);
          if (typeof guiExecutor?.applyCgroupEffects === 'function') {
            guiExecutor.applyCgroupEffects(effects);
          } else if (typeof globalThis.onKernelCgroupEffects === 'function') {
            globalThis.onKernelCgroupEffects(effects);
          } else {
            void import(asset('/executor-host.js'))
              .then(exec => exec?.applyCgroupEffects?.(effects))
              .catch(() => {});
          }
          if (effects?.signals?.length) scheduleKillReconcile();
        } catch { /* ignore malformed effect payload */ }
      });
    }
    if (!self.kernelRequest) {
      self.kernelRequest = async (type, args) => {
        const run = () => dispatch({ type, args }, kernelId, '', true);
        return await (isConcurrentCall(type) ? run() : serially(run)).catch(error => {
          const refused = failure(error);
          throw Object.assign(new Error(refused.detail ?? refused.errno), refused);
        });
      };
    }
    stage0ReadyResolve();
    let bootRes = null;
    try {
      if (profileLoadErr) throw profileLoadErr;
      if (!hasIdb && !hasTestStores) {
        if (testStores?.allowEphemeralTestMode !== true) {
          throw Object.assign(new Error('IndexedDB is unavailable. Refusing ephemeral boot fallback.'), { errno: 'ENOTSUP' });
        }
        currentBootStage = 'stage1';
        stage0BootInFlight = true;
        bootOptsCached = Object.keys(bootOpts).length > 0 ? bootOpts : null;
        if (bootOptsCached) await kernel.boot_vfs(JSON.stringify(bootOptsCached));
        currentBootStage = 'stage2';
      } else {
        bootOptsCached = Object.keys(bootOpts).length > 0 ? { ...bootOpts } : null;

        // Stage 0: inspect the independent local `/boot` ESP (`os-esp-boot-v1`) BEFORE touching
        // any root volume (#128). 0 network RPCs offline!
        const cachedOptsJson = bootOptsCached ? JSON.stringify(bootOptsCached) : undefined;
        let espInfo = null;
        let stage0InspectErr = null;
        try {
          espInfo = JSON.parse(await kernel.stage0_inspect(
            cowfsStore,
            profile ? JSON.stringify(profile) : undefined,
            cachedOptsJson,
          ));
        } catch (err) {
          stage0InspectErr = err;
          espInfo = null;
        }

        const runBoot = async (currentProfile, attemptOpts) => {
          const optsJson = Object.keys(attemptOpts).length > 0 ? JSON.stringify(attemptOpts) : undefined;
          const raw = await kernel.boot_cowfs_root(
            cowfsStore,
            currentProfile ? JSON.stringify(currentProfile) : undefined,
            optsJson,
          );
          await flushPendingBootAndSecurityState(kernel);
          return JSON.parse(raw);
        };

        const initialOverrideFailure = validateExplicitBootOverride(bootOverride);
        const forceMenu = Boolean(bootOverride?.forceBootMenu);
        const hasExplicitOverride = Boolean(
          bootOverride?.bootEntry
          || bootOverride?.bootEntryOverride
          || bootOverride?.cmdlineOverride
          || initialOverrideFailure,
        );
        const shouldPauseFirst = forceMenu
          || (Boolean(bootOverride?.supportsStage0Menu) && !hasExplicitOverride && Boolean(espInfo?.should_show_menu));

        if (preWasmLegacyChoice) {
          pendingChoice = preWasmLegacyChoice;
        } else if (legacyProfileErr) {
          pendingChoice = await waitForStage0Choice({
            paused: true,
            esp: espInfo,
            failure: {
              kind: 'legacy_profile',
              message: 'Pre-PQC legacy release profile detected.',
              detail: legacyProfileErr.message,
            },
            timeout: { seconds: 0 },
            forced: true,
          });
          if (!profile && stage0CachedProfile) profile = stage0CachedProfile;
        } else if (shouldPauseFirst && (espInfo || forceMenu)) {
          pendingChoice = await waitForStage0Choice({
            paused: true,
            esp: espInfo,
            failure: initialOverrideFailure ?? (espInfo ? null : {
              kind: 'stage0_inspect_failed',
              message: 'Failed to inspect /boot ESP entries.',
              detail: stage0InspectErr ? (failure(stage0InspectErr).detail || String(stage0InspectErr?.message ?? stage0InspectErr)) : '',
            }),
            ...(typeof bootOverride?.cmdlineOverride === 'string' ? { cmdlineOverride: bootOverride.cmdlineOverride } : {}),
            timeout: espInfo?.loader?.timeout ?? { seconds: 0 },
            forced: forceMenu,
          });
        }

        let needsVfsResetBeforeRetry = false;
        for (;;) {
          if (stage0CachedProfile) profile = stage0CachedProfile;
          if (needsVfsResetBeforeRetry) {
            needsVfsResetBeforeRetry = false;
            await kernel.boot_vfs(bootOptsCached ? JSON.stringify(bootOptsCached) : undefined);
          }
          currentBootStage = 'stage1';
          stage0BootInFlight = true;
          stage0PausedState = null;
          const effectiveOverride = pendingChoice ?? bootOverride ?? {};
          if (pendingChoice) {
            await refreshAuthenticatedBootTrustForReboot();
          }
          if (pendingChoice && !pendingChoice.bootEntryOverride && typeof pendingChoice.cmdlineOverride !== 'string') {
            // The loader default, one-shot, or ESP entry may have changed while the menu was open.
            try {
              espInfo = JSON.parse(await kernel.stage0_inspect(
                cowfsStore,
                profile ? JSON.stringify(profile) : undefined,
                bootOptsCached ? JSON.stringify(bootOptsCached) : undefined,
              ));
            } catch { /* retain prior espInfo */ }
          }
          // Phase 3 R5-H21: Surface malformed explicit URL/stored/interactive boot selections as
          // typed Stage 0 boot-menu errors before touching Cloud sign-in or falling back to defaults.
          const overrideFailure = validateExplicitBootOverride(effectiveOverride);
          const entryCmdline = extractEntryCmdline(espInfo, effectiveOverride);
          const defaultEntryCmdline = Array.isArray(espInfo?.selected?.options)
            ? espInfo.selected.options.join(' ')
            : String(espInfo?.selected?.options ?? '');
          const cmdline = typeof effectiveOverride.cmdlineOverride === 'string' ? effectiveOverride.cmdlineOverride : entryCmdline;
          const target = parseBootCmdline(cmdline);
          // Phase 3 R4-H24: Only treat `cmdlineOverride` as superseding stored Cloud metadata/pins
          // when it came from a higher-precedence URL `cmdline` query param (`cmdlineFromUrl === true`),
          // NOT when `stored.cmdlineOverride` was saved alongside `stored.cloudImageRef`.
          const replacedRoot = isBootOverrideRootReplaced(effectiveOverride, entryCmdline, {
            interactive: Boolean(pendingChoice),
            defaultEntryCmdline,
          });
          // Phase 3 R2 H11: Resolve Cloud ESP coordinates BEFORE preparing Stage 0 Cloud scope
          // so a distinct Cloud root volume unions both volume IDs and preserves ESP reopen access.
          const cloudEspParsed = parseCloudQualifiedEntryId(effectiveOverride.bootEntry);
          const overrideEspSrc = effectiveOverride.bootEntryOverride?.source?.kind === 'cloud'
            ? effectiveOverride.bootEntryOverride.source
            : null;
          const cloudEspTenant = typeof effectiveOverride.cloudEspTenant === 'string' && effectiveOverride.cloudEspTenant.trim()
            ? effectiveOverride.cloudEspTenant.trim()
            : (cloudEspParsed?.tenant ?? overrideEspSrc?.tenant ?? null);
          const cloudEspVolumeId = typeof effectiveOverride.cloudEspVolumeId === 'string' && effectiveOverride.cloudEspVolumeId.trim()
            ? effectiveOverride.cloudEspVolumeId.trim()
            : (cloudEspParsed?.volumeId ?? overrideEspSrc?.volume_id ?? null);
          const cachedCloudEsp = cloudEspTenant && cloudEspVolumeId
            ? stage0CloudEsps.get(`${cloudEspTenant}/${cloudEspVolumeId}`) ?? null
            : null;
          const cloudMeta = overrideFailure
            ? { failure: overrideFailure }
            : await prepareCloudForCmdline(
                cmdline,
                replacedRoot ? null : effectiveOverride,
                { cloudEspVolumeId },
              );
          // If the user fell back from a failed Cloud boot/ESP attempt to a purely local OS
          // entry, sign out any leftover narrow Stage 0 transient Cloud scope so the booted
          // local desktop is not trapped in a read-only (`volumes_ro`/`sysroot_ro`) session.
          if (
            !overrideFailure
            && !target.backing
            && !cloudEspVolumeId
            && stage0TransientBootSignInSeq !== 0
            && stage0TransientBootSignInSeq === kernelCloudSignInSeq
          ) {
            stage0TransientBootSignInSeq = 0;
            clearKernelVolumeKeyMaterial();
            clearStage0CloudEsps();
            try {
              if (typeof kernel?.cloud_sign_out === 'function') {
                await kernel.cloud_sign_out();
              } else if (typeof kernel?.cloud_revoke_tokens_only === 'function') {
                await kernel.cloud_revoke_tokens_only();
              }
            } catch {}
          }
          const rawEspRoot = typeof effectiveOverride.cloudEspExpectedPublicRoot === 'string'
            ? effectiveOverride.cloudEspExpectedPublicRoot.trim().toLowerCase()
            : (cachedCloudEsp?.expectedPublicRoot ?? null);
          const cloudEspExpectedPublicRoot = rawEspRoot && /^[a-f0-9]{96}$/.test(rawEspRoot) ? rawEspRoot : null;
          const explicitImageRef = !replacedRoot
            && typeof effectiveOverride.cloudImageRef === 'string'
            && effectiveOverride.cloudImageRef.trim()
            ? effectiveOverride.cloudImageRef.trim()
            : null;
          const explicitCatalogId = !replacedRoot
            && typeof effectiveOverride.cloudCatalogId === 'string'
            && effectiveOverride.cloudCatalogId.trim()
            ? effectiveOverride.cloudCatalogId.trim()
            : null;
          const effectiveImageRef = explicitImageRef ?? cloudMeta.cloudImageRef ?? null;
          const effectiveCatalogId = explicitCatalogId ?? cloudMeta.cloudCatalogId ?? null;
          const attemptOpts = {
            ...(bootOptsCached ?? {}),
            ...(effectiveOverride.bootEntry ? { bootEntry: effectiveOverride.bootEntry } : {}),
            ...(effectiveOverride.bootEntryOverride ? { bootEntryOverride: effectiveOverride.bootEntryOverride } : {}),
            ...(typeof effectiveOverride.cmdlineOverride === 'string' ? { cmdlineOverride: effectiveOverride.cmdlineOverride } : {}),
            ...(cloudMeta.cloudVolumeId ? { cloudVolumeId: cloudMeta.cloudVolumeId } : {}),
            ...(cloudMeta.cloudTenant ? { cloudTenant: cloudMeta.cloudTenant } : {}),
            ...(cloudEspTenant ? { cloudEspTenant } : {}),
            ...(cloudEspVolumeId ? { cloudEspVolumeId } : {}),
            ...(cloudEspExpectedPublicRoot ? { cloudEspExpectedPublicRoot } : {}),
            ...(effectiveImageRef ? { cloudImageRef: effectiveImageRef } : {}),
            ...(effectiveCatalogId ? { cloudCatalogId: effectiveCatalogId } : {}),
          };

          // Phase 3 R4-H19: Gate provisioning lock on the absence of a persisted `cow_fs.volume_uuid`
          // (not on `profile.root.cow_fs` already existing) so locked writable `UUID=auto` UKI boots
          // that convert `ephemeral`, `snapshot`, or `cloud_opt_in` profiles persist `{ cow_fs: { volume_uuid, writer_mode } }`.
          const needsFirstUuid = !profile?.root?.cow_fs?.volume_uuid;
          if (cloudMeta.failure) {
            bootRes = {
              stage: 'stage0_menu',
              stage1_failure: {
                ...cloudMeta.failure,
                root_spec: cloudMeta.failure.root_spec ?? target.root,
                entry_id: cloudMeta.failure.entry_id
                  ?? effectiveOverride.bootEntryOverride?.qualified_id
                  ?? effectiveOverride.bootEntryOverride?.id
                  ?? effectiveOverride.bootEntry
                  ?? espInfo?.selected?.qualified_id
                  ?? espInfo?.selected?.id,
              },
            };
          } else if (needsFirstUuid && !target.backing) {
            bootRes = await bootProfileStore.withProvisionLock(async () => {
              const freshProfile = await bootProfileStore.load();
              const res = await runBoot(freshProfile, attemptOpts);
              const transition = provisionedCowfsTransition(freshProfile, res);
              if (transition) {
                const claim = await bootProfileStore.claimVolumeUuid(transition.volumeUuid, {
                  locked: true,
                  writerMode: transition.writerMode,
                });
                if (claim.profile) {
                  profile = claim.profile;
                  stage0CachedProfile = claim.profile;
                }
                if (!claim.won && claim.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
                  // Another tab won first-boot provisioning: close our unexposed volume & reopen winner.
                  await kernel.close_clean_root().catch(() => {});
                  const optsJson = Object.keys(attemptOpts).length > 0 ? JSON.stringify(attemptOpts) : undefined;
                  await kernel.boot_vfs(optsJson);
                  return runBoot(claim.profile, attemptOpts);
                }
              }
              return res;
            });
          } else {
            bootRes = await runBoot(profile, attemptOpts);
          }

          lastBootRes = bootRes;
          const legacyEtcResetRequired = bootRes?.stage === 'stage1_recovery' && isAmutableLegacyEtcRecovery(bootRes);
          if (bootRes?.stage === 'stage0_menu' || legacyEtcResetRequired) {
            let stage0Failure = bootRes.stage1_failure ?? null;
            if (legacyEtcResetRequired) {
              // Keep the kernel in `stage1_recovery` while paused in Stage 0 so
              // `stage0_reset_legacy_root` -> `kernel.boot_reset_root_volume(uuid)` is permitted.
              needsVfsResetBeforeRetry = true;
              stage0Failure = buildAmutableLegacyEtcFailure(bootRes.recovery, profile);
            } else {
              await kernel.boot_vfs(bootOptsCached ? JSON.stringify(bootOptsCached) : undefined);
            }
            try {
              espInfo = JSON.parse(await kernel.stage0_inspect(
                cowfsStore,
                profile ? JSON.stringify(profile) : undefined,
                bootOptsCached ? JSON.stringify(bootOptsCached) : undefined,
              ));
            } catch { /* retain prior espInfo */ }
            if (pendingChoice?.onAttemptResult) {
              pendingChoice.onAttemptResult({
                ok: false,
                stage: 'stage0_menu',
                failure: stage0Failure,
                esp: espInfo,
              });
            }
            pendingChoice = await waitForStage0Choice({
              paused: true,
              esp: espInfo,
              failure: stage0Failure,
              bootEntryOverride: effectiveOverride.bootEntryOverride,
              cmdlineOverride: effectiveOverride.cmdlineOverride,
              timeout: espInfo?.loader?.timeout ?? { seconds: 0 },
              forced: true,
            });
            continue;
          }

          break;
        }
      }
    } catch (err) {
      const e = failure(err);
      stage0SelectionWait?.reject(err);
      stage0SelectionWait = null;
      if (e.errno === 'EPROTONOSUPPORT') {
        pendingChoice?.onAttemptResult({ ok: false, error: err });
        pendingChoice = null;
        throw err;
      }
      bootRes = {
        stage: 'stage1_recovery',
        recovery: {
          reason: { kind: 'io_error', errno: e.errno, detail: e.detail },
          message: `Boot failed and entered Stage 1 recovery: ${e.detail}`,
          available_snapshots: [],
        },
      };
    }
    lastBootRes = bootRes;
    const value = JSON.parse(await kernel.init());
    let pid1AlreadyLaunched = false;
    if (bootRes?.stage === 'stage1') {
      // Signed Release v2 desktop boot: execute real packaged Stage 1 `/init` (`early_init.wasm`)
      // -> `/bin/switch_root` -> Stage 2 `/usr/bin/init` before establishing login sessions or
      // reporting `stage2` (WEB-R3-P1-02).
      currentBootStage = 'stage1';
      const handoff = await launchStage1InitAndWaitSwitchRoot(30_000);
      if (handoff.ok && currentBootStage === 'stage2') {
        pid1AlreadyLaunched = true;
        bootRes = handoff.boot ?? readKernelBootStatus(kernel) ?? { ...bootRes, stage: 'stage2' };
        lastBootRes = bootRes;
      } else {
        currentBootStage = handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery';
        if (currentBootStage === 'stage1_recovery') {
          bootRes = {
            ...(bootRes ?? {}),
            stage: 'stage1_recovery',
            recovery: {
              reason: { kind: 'stage1_init_failed', detail: handoff.error || 'Stage 1 /init failed before switch_root.' },
              message: handoff.error || 'Stage 1 /init failed before switch_root.',
              available_snapshots: [],
            },
          };
          lastBootRes = bootRes;
        }
        await abortUnhealthyOfflineBoot();
      }
    } else if (bootRes?.stage === 'stage1_recovery') {
      currentBootStage = bootRes.stage;
      stage0BootInFlight = false;
      pendingChoice?.onAttemptResult({ ok: false, stage: 'stage1_recovery', boot: bootRes, recovery: bootRes.recovery });
      pendingChoice = null;
      await abortUnhealthyOfflineBoot();
    }
    await restoreSeatPolicyForAccount();
    const { LoginCoordinator } = await import(asset('/login-session.js'));
    const proof = randomHex32();
    let lastLogin;
    login = new LoginCoordinator({ host: kernelId, proof,
      changed: value => {
        for (const pick of guiPicks.values()) if (pick.session !== guiSession()) retirePick(pick, true);
        const id = value.session?.id;
        if (id && id !== lastLogin) {
          const previous = lastLogin;
          lastLogin = id;
          if (previous) void import(asset('/executor-host.js')).then(async executor => {
            await awaitLoginRefresh();
            if (lastLogin !== previous) return executor.endWorkspace(previous);
          }).catch(() => {});
        }
        broadcast({ v: VERSION, type: 'event', event: 'login', value: { ...value, services: null } });
      },
      call: async action => {
        try {
          return JSON.parse(await kernel.login_session_action(JSON.stringify(action), kernelId));
        } catch (error) {
          throw failure(error);
        }
      },
    });
    await login.tick();
    currentBootStage = bootRes?.stage ?? (currentBootStage === 'stage1' ? 'stage1' : 'stage2');
    stage0BootInFlight = false;
    pendingChoice?.onAttemptResult({
      ok: currentBootStage === 'stage2',
      stage: currentBootStage,
      boot: bootRes,
      ...(bootRes?.recovery ? { recovery: bootRes.recovery } : {}),
    });
    pendingChoice = null;
    if (currentBootStage === 'stage2' && !pid1AlreadyLaunched) {
      void launchLocalInit();
    } else if (currentBootStage !== 'stage2') {
      if (localInitState !== 'unavailable') localInitState = 'recovery';
      localInitError = bootRes?.recovery?.message ?? localInitError;
      broadcastInitStatus();
    }
    if (bootRes) broadcast({ v: VERSION, type: 'event', event: 'stage0-booted', value: bootRes });
    broadcast({ v: VERSION, type: 'event', event: 'started', value });
    return value;
  }).catch(async error => {
    stage0ReadyReject(error);
    stage0SelectionWait?.reject(error);
    stage0SelectionWait = null;
    stage0PausedState = null;
    stage0BootInFlight = false;
    pendingChoice?.onAttemptResult({ ok: false, error });
    try {
      await abortUnhealthyOfflineBoot();
    } finally {
      kernel = undefined;
      starting = undefined;
      stage0Ready = newStage0Ready();
    }
    throw error;
  });
  return starting;
}

const guiPorts = new Map(), guiPicks = new Map(), guiJobs = new Map();
const guiRangeAssets = new Map(); // `${surface_id}:${asset_id}` -> { surface_id, pin_id, size, mime, inFlight }
const guiMapWaiters = new Map(); // owner_pid -> Set<fn>
const authorizedVoiceStreams = new Map(); // surface_id -> Set<stream_id>
const previewSurfacePids = new Map(); // surface_id -> owner_pid
let guiExecutor, guiActivation;
const guiSession = () => {
  const state = login?.current(), session = state?.session;
  return state?.connected && session?.id && Number.isSafeInteger(session.generation)
    ? JSON.stringify([session.id, session.uid, session.generation, login.epoch]) : null;
};
const bindingFor = id => JSON.parse(kernel.gui_surface_binding(BigInt(id)));
const guiCanvases = new Map();
let seatEpoch = 0, inputQueue = Promise.resolve();
let desktopStarting = null, desktopActive = false, desktopAttached = false, desktopActionsStarting = null;
let pendingPowerAction = null;
let pendingRebootBootMenu = false;
let queuedBootOverride = null;
let killReconcileQueued = false;
const POWER_ACTION_TIMEOUT_MS = 20_000;

function rejectPendingPowerAction(err) {
  if (!pendingPowerAction) return;
  const p = pendingPowerAction;
  pendingPowerAction = null;
  pendingRebootBootMenu = false;
  p.releaseLifecycle?.();
  p.reject(err);
}

function stopLingeringGuiJobs(signal = 15) {
  try { closeDesktopActionsServer(); } catch {}
  try { resetAllPreviewWorkers(); } catch {}
  try { clearAllGuiLoading(); } catch {}
  for (const entry of [...guiJobs.values()]) {
    try { entry.job.signal(signal); } catch {}
  }
}

// PID 1 and per-user `init` deliver reverse-shutdown signals via `os_posix::batch([Call::Kill])`
// (`proc_sys`), which otherwise waits up to 5s for the background `reconcile()` timer in
// `executor.js`. Coalesce an immediate follow-up `reconcile()` pair so signals land right away.
function scheduleKillReconcile() {
  if (killReconcileQueued) return;
  killReconcileQueued = true;
  setTimeout(() => {
    killReconcileQueued = false;
    void (guiExecutor ? Promise.resolve(guiExecutor) : import(asset('/executor-host.js')))
      .then(async exec => {
        if (typeof exec?.reconcile !== 'function') return;
        await exec.reconcile();
        await exec.reconcile();
      })
      .catch(() => {});
  }, 0);
}
let desktopActionsSrv = null, desktopActionSeq = 0, desktopActionsGen = 0, desktopActionsChain = Promise.resolve();
const desktopActionClients = new Map();
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder();
function bytesToBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function base64ToBytes(str) {
  if (!str) return new Uint8Array(0);
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sendSocketBytes(pid, sockId, bytes) {
  let sent = 0;
  while (sent < bytes.length) {
    try {
      const chunk = bytes.subarray(sent, Math.min(bytes.length, sent + 4096));
      const r = await guiExecutor.mountSocketOp({ pid, args: { op: 'sendmsg', sockId, fds: [], data: bytesToBase64(chunk) } });
      if (!r?.sent) throw { errno: 'EPIPE' };
      sent += r.sent;
    } catch (err) {
      if (err?.errno === 'EAGAIN') { await new Promise(r => setTimeout(r, 5)); continue; }
      throw err;
    }
  }
}
function enqueueDesktopActionsOp(fn) {
  const next = desktopActionsChain.then(fn, fn);
  desktopActionsChain = next.catch(() => {});
  return next;
}
function closeDesktopActionsServer({ preserveStarting = false } = {}) {
  desktopActionsGen++;
  if (!preserveStarting) desktopActionsStarting = null;
  const srv = desktopActionsSrv;
  desktopActionsSrv = null;
  for (const [id, entry] of desktopActionClients) {
    entry.closed = true;
    desktopActionClients.delete(id);
    if (guiExecutor?.mountSocketOp) {
      void guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
    }
  }
  if (!srv || srv.closed) return;
  srv.closed = true;
  void enqueueDesktopActionsOp(async () => {
    if (srv.sockId != null && guiExecutor?.mountSocketOp) {
      await guiExecutor.mountSocketOp({ pid: srv.pid, args: { op: 'close', sockId: srv.sockId } }).catch(() => {});
    }
    if (srv.path && kernel) {
      await kernel.proc_unlinkat(srv.pid, 0x7ffffffd, srv.path, false).catch(() => {});
    }
  });
}
const MAX_DESKTOP_ACTION_BYTES = 64 * 1024;
const MAX_DESKTOP_ACTION_CONNS = 32;
const MAX_TERMINAL_CTRL_REPLY_BYTES = 8192;

async function ensureDesktopActionsServer(pid, uid, session, gen, epoch, gid = null) {
  const srv = await enqueueDesktopActionsOp(async () => {
    const stillValid = () =>
      desktopActive && seatEpoch === epoch && desktopActionsGen === gen && Boolean(session) && session === guiSession();
    if (!stillValid()) return null;
    if (desktopActionsSrv && !desktopActionsSrv.closed && desktopActionsSrv.session === session) return null;
    if (desktopActionsSrv && !desktopActionsSrv.closed) {
      const old = desktopActionsSrv;
      desktopActionsSrv = null;
      old.closed = true;
      for (const [id, entry] of desktopActionClients) {
        entry.closed = true;
        desktopActionClients.delete(id);
        if (guiExecutor?.mountSocketOp) {
          void guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
        }
      }
      if (old.sockId != null && guiExecutor?.mountSocketOp) {
        await guiExecutor.mountSocketOp({ pid: old.pid, args: { op: 'close', sockId: old.sockId } }).catch(() => {});
      }
      if (old.path && kernel) {
        await kernel.proc_unlinkat(old.pid, 0x7ffffffd, old.path, false).catch(() => {});
      }
      if (!stillValid()) return null;
    }
    const dir = `/run/user/${uid}`;
    const path = `${dir}/desktop-actions.sock`;
    try { await kernel.proc_mkdirat(pid, 0x7ffffffd, '/run/user', 0o755); } catch {}
    try { await kernel.proc_mkdirat(pid, 0x7ffffffd, dir, 0o700); } catch {}
    const chmodDirRes = JSON.parse(await kernel.proc_sys(pid, JSON.stringify({ calls: [{ chmod: { path: dir, mode: 0o700 } }] })));
    if (chmodDirRes?.results?.[0]?.err) throw { errno: chmodDirRes.results[0].err.errno || 'EACCES' };
    const dirStat = await kernel.proc_statat(pid, 0x7ffffffd, dir, false);
    if (!dirStat || (dirStat.mode & 0o170000) !== 0o040000 || dirStat.uid !== uid || (dirStat.mode & 0o7777) !== 0o700) {
      throw { errno: 'EACCES', detail: `invalid runtime dir ${dir}` };
    }
    if (!stillValid()) throw { errno: 'ESTALE', detail: 'session or seat changed before bind' };
    try { await kernel.proc_unlinkat(pid, 0x7ffffffd, path, false); } catch {}
    const sockOp = args => guiExecutor.mountSocketOp({ pid, args });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const nextSrv = { pid, uid, gid, sockId, path, session, closed: false, activeConns: 0 };
    let bound = false;
    try {
      await sockOp({ op: 'bind', sockId, path });
      bound = true;
      const chmodSockRes = JSON.parse(await kernel.proc_sys(pid, JSON.stringify({ calls: [{ chmod: { path, mode: 0o600 } }] })));
      if (chmodSockRes?.results?.[0]?.err) throw { errno: chmodSockRes.results[0].err.errno || 'EACCES' };
      const sockStat = await kernel.proc_statat(pid, 0x7ffffffd, path, false);
      if (!sockStat || (sockStat.mode & 0o170000) !== 0o140000 || sockStat.uid !== uid || (sockStat.mode & 0o7777) !== 0o600) {
        throw { errno: 'EACCES', detail: `invalid socket mode on ${path}` };
      }
      await sockOp({ op: 'listen', sockId, backlog: 16 });
      await sockOp({ op: 'set_nonblock', sockId, nonblock: true });
      if (!stillValid()) {
        throw { errno: 'ESTALE', detail: 'session or seat changed during desktop-actions setup' };
      }
    } catch (err) {
      await sockOp({ op: 'close', sockId }).catch(() => {});
      if (bound) await kernel.proc_unlinkat(pid, 0x7ffffffd, path, false).catch(() => {});
      throw err;
    }
    desktopActionsSrv = nextSrv;
    return nextSrv;
  });
  if (!srv || srv.closed) return;
  const sockOp = args => guiExecutor.mountSocketOp({ pid, args });
  const sockId = srv.sockId;

  const handleClient = async (clientSockId, acceptedCred) => {
    let entry = null;
    if (srv.activeConns >= MAX_DESKTOP_ACTION_CONNS) {
      await sockOp({ op: 'close', sockId: clientSockId }).catch(() => {});
      return;
    }
    srv.activeConns++;
    try {
      if (srv.closed || srv.session !== guiSession()) {
        return;
      }
      const cred = acceptedCred ?? await sockOp({ op: 'peercred', sockId: clientSockId });
      if (cred?.uid !== uid) {
        return;
      }
      let buf = '';
      let bufBytes = 0;
      let actionId = null;
      while (!srv.closed && srv.session === guiSession() && (!entry || !entry.closed)) {
        const r = await sockOp({ op: 'recvmsg', sockId: clientSockId, sabStream: true, bufLen: 4096, maxFds: 0 });
        if (srv.closed || srv.session !== guiSession() || entry?.closed) break;
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) {
          if (actionId != null && desktopActionClients.has(actionId) && srv.session === guiSession()) {
            const current = desktopActionClients.get(actionId);
            if (current?.onCancel) current.onCancel();
            else broadcast({ v: VERSION, type: 'event', event: 'desktop-action-cancel', value: { id: actionId } });
          }
          break;
        }
        bufBytes += chunk.length;
        if (bufBytes > MAX_DESKTOP_ACTION_BYTES) {
          break;
        }
        buf += textDecoder.decode(chunk, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          bufBytes = textEncoder.encode(buf).length;
          if (!line) continue;
          if (srv.closed || srv.session !== guiSession()) break;
          let msg;
          try { msg = JSON.parse(line); } catch { continue; }
          if (actionId == null) {
            actionId = ++desktopActionSeq;
            entry = { id: actionId, pid, sockId: clientSockId, session, closed: false, onCancel: null };
            desktopActionClients.set(actionId, entry);
            if (msg?.op === 'vim') {
              void handleWorkerDesktopVim(entry, msg);
            } else if (msg?.op === 'present') {
              void handleWorkerDesktopPresent(entry, msg);
            } else if (
              (msg?.op === 'open' && !(typeof msg.path === 'string' && msg.path.startsWith('/dev/snd/')))
              || msg?.op === 'man'
            ) {
              void handleWorkerDesktopPreview(entry, msg);
            } else {
              broadcast({ v: VERSION, type: 'event', event: 'desktop-action', value: { id: actionId, req: msg } });
            }
          } else if (msg?.op === 'cancel') {
            if (entry?.onCancel) entry.onCancel();
            else broadcast({ v: VERSION, type: 'event', event: 'desktop-action-cancel', value: { id: actionId } });
          }
        }
      }
    } catch { /* peer closed */ }
    finally {
      srv.activeConns = Math.max(0, srv.activeConns - 1);
      if (entry && !entry.closed) {
        entry.closed = true;
        desktopActionClients.delete(entry.id);
      }
      await sockOp({ op: 'close', sockId: clientSockId }).catch(() => {});
    }
  };

  void (async () => {
    while (!srv.closed) {
      try {
        const res = await sockOp({ op: 'accept', sockId });
        if (srv.closed) break;
        if (res?.wouldBlock) { await new Promise(r => setTimeout(r, 25)); continue; }
        if (res?.sockId != null) void handleClient(res.sockId, res.peerCred);
      } catch {
        if (srv.closed) break;
        await new Promise(r => setTimeout(r, 50));
      }
    }
  })();
}
let activeDesktopShell = null;

function assertServiceControlOk(resp, context) {
  if (!resp || typeof resp !== 'object') {
    throw { errno: 'EIO', detail: `${context}: empty service manager response` };
  }
  if (resp.status === 'error') {
    throw {
      errno: typeof resp.errno === 'string' && resp.errno ? resp.errno : 'EIO',
      detail: resp.message || `${context}: service manager returned error`,
    };
  }
  if (resp.status !== 'ok' && resp.status !== 'unit') {
    throw { errno: 'EIO', detail: `${context}: unexpected service manager status '${resp.status}'` };
  }
  return resp;
}

async function sendUserManagerControlRpc(helperPid, uid, reqObj, mountSocketOp, timeoutMs = 5000, expectedGid = null) {
  const sockPath = `/run/user/${uid}/manager.sock`;
  const frameBytes = textEncoder.encode(`${JSON.stringify(reqObj)}\n`);
  const call = args => mountSocketOp({ pid: helperPid, args });
  const created = await call({ op: 'create', sockType: 1 });
  const sockId = created?.sockId;
  if (sockId == null) throw { errno: 'EIO', detail: 'failed to create user manager socket' };
  const deadline = Date.now() + timeoutMs;
  try {
    let conn = null;
    for (;;) {
      try {
        conn = await call({ op: 'connect', sockId, path: sockPath });
        break;
      } catch (err) {
        if (Date.now() >= deadline) throw err;
        if (err?.errno === 'ENOENT' || err?.errno === 'ECONNREFUSED' || err?.errno === 'EAGAIN') {
          await new Promise(r => setTimeout(r, 15));
          continue;
        }
        throw err;
      }
    }
    const peerCred = conn?.peerCred ?? await call({ op: 'peercred', sockId });
    if (
      !peerCred
      || peerCred.uid !== uid
      || (typeof expectedGid === 'number' && peerCred.gid !== expectedGid)
      || !Number.isInteger(peerCred.pid)
      || peerCred.pid <= 0
    ) {
      throw { errno: 'EACCES', detail: 'user manager control socket peer credentials mismatch' };
    }
    let sent = 0;
    while (sent < frameBytes.length) {
      const chunk = frameBytes.subarray(sent, Math.min(frameBytes.length, sent + 4096));
      try {
        const r = await call({ op: 'sendmsg', sockId, fds: [], data: bytesToBase64(chunk) });
        if (!r?.sent) throw { errno: 'EPIPE' };
        sent += r.sent;
      } catch (err) {
        if (err?.errno === 'EAGAIN' && Date.now() < deadline) {
          await new Promise(r => setTimeout(r, 10));
          continue;
        }
        throw err;
      }
    }
    let response = '';
    for (;;) {
      if (Date.now() >= deadline) throw { errno: 'ETIMEDOUT' };
      const r = await call({ op: 'recvmsg', sockId, sabStream: true, bufLen: 4096, maxFds: 0 });
      if (r?.wouldBlock) {
        await new Promise(r2 => setTimeout(r2, 10));
        continue;
      }
      const chunk = base64ToBytes(r?.data || '');
      if (!chunk.length) throw { errno: 'ECONNRESET' };
      response += textDecoder.decode(chunk, { stream: true });
      if (response.endsWith('\n')) {
        return JSON.parse(response.trim());
      }
      if (response.length > MAX_DESKTOP_ACTION_BYTES) throw { errno: 'E2BIG' };
    }
  } finally {
    await call({ op: 'close', sockId }).catch(() => {});
  }
}

async function queryDesktopShellUnitStatus(owner, unit, mountSocketOp, useHelperOnly = false) {
  const isSystem = owner.uid === 0;
  const expectedGid = typeof owner.gid === 'number' ? owner.gid : null;
  if (isSystem) {
    return await kernel.gui_service_control_rpc(
      true,
      owner.sid || '',
      JSON.stringify({ op: 'status', unit }),
      mountSocketOp,
    );
  }
  let sidErr = null;
  if (!useHelperOnly && owner.sid) {
    try {
      return await kernel.gui_service_control_rpc(
        false,
        owner.sid,
        JSON.stringify({ op: 'status', unit }),
        mountSocketOp,
      );
    } catch (err) {
      sidErr = err;
      if (owner.helperPid == null) throw err;
    }
  }
  if (owner.helperPid != null) {
    if (typeof kernel?.getcreds_proc === 'function') {
      const helperCreds = JSON.parse(await kernel.getcreds_proc(owner.helperPid, 'gui-session-helper'));
      if (
        !helperCreds
        || helperCreds.uid !== owner.uid
        || (expectedGid !== null && helperCreds.gid !== expectedGid)
      ) {
        throw { errno: 'EACCES', detail: 'desktop-shell fallback helper credentials mismatch' };
      }
    }
    return await sendUserManagerControlRpc(
      owner.helperPid,
      owner.uid,
      { op: 'status', unit },
      mountSocketOp,
      5000,
      expectedGid,
    );
  }
  throw sidErr ?? { errno: 'ESRCH', detail: `no session or helper available to inspect ${unit}` };
}

async function waitDesktopShellStopped(owner, unit, mountSocketOp, useHelperOnly = false, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let resp;
    try {
      resp = await queryDesktopShellUnitStatus(owner, unit, mountSocketOp, useHelperOnly);
    } catch (err) {
      if (isTransientServiceControlError(err) && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
        continue;
      }
      throw err;
    }
    if (resp?.status === 'unit') {
      const state = resp.unit?.state;
      if (state === 'inactive' || state === 'failed') return resp.unit;
    } else if (resp?.status === 'error') {
      throw {
        errno: resp.errno || 'EIO',
        detail: resp.message || `status ${unit} failed while waiting for stop`,
      };
    }
    if (Date.now() >= deadline) {
      throw { errno: 'ETIMEDOUT', detail: `timed out waiting for ${unit} to stop` };
    }
    await new Promise(r => setTimeout(r, 12));
  }
}

async function stopDesktopShellForOwner(owner, mountSocketOp, timeoutMs = 5000) {
  if (!owner || typeof owner.uid !== 'number') {
    throw { errno: 'EINVAL', detail: 'missing desktop-shell owner' };
  }
  const expectedGid = typeof owner.gid === 'number' ? owner.gid : null;
  if (owner.uid === 0) {
    const resp = await kernel.gui_service_control_rpc(
      true,
      owner.sid || '',
      JSON.stringify({ op: 'stop', unit: 'desktop-shell-root.service' }),
      mountSocketOp,
    );
    assertServiceControlOk(resp, 'stop desktop-shell-root.service');
    scheduleKillReconcile();
    return await waitDesktopShellStopped(owner, 'desktop-shell-root.service', mountSocketOp, false, timeoutMs);
  }
  let sidErr = null;
  let usedHelperFallback = false;
  if (owner.sid) {
    try {
      const resp = await kernel.gui_service_control_rpc(
        false,
        owner.sid,
        JSON.stringify({ op: 'stop', unit: 'desktop-shell.service' }),
        mountSocketOp,
      );
      assertServiceControlOk(resp, 'stop desktop-shell.service');
    } catch (err) {
      sidErr = err;
      if (owner.helperPid == null) throw err;
      usedHelperFallback = true;
    }
  } else {
    usedHelperFallback = true;
  }
  if (usedHelperFallback) {
    if (owner.helperPid == null) {
      throw sidErr ?? { errno: 'ESRCH', detail: 'no session or helper available to stop desktop-shell.service' };
    }
    if (typeof kernel?.getcreds_proc === 'function') {
      const helperCreds = JSON.parse(await kernel.getcreds_proc(owner.helperPid, 'gui-session-helper'));
      if (
        !helperCreds
        || helperCreds.uid !== owner.uid
        || (expectedGid !== null && helperCreds.gid !== expectedGid)
      ) {
        throw { errno: 'EACCES', detail: 'desktop-shell fallback helper credentials mismatch' };
      }
    }
    const resp = await sendUserManagerControlRpc(
      owner.helperPid,
      owner.uid,
      { op: 'stop', unit: 'desktop-shell.service' },
      mountSocketOp,
      5000,
      expectedGid,
    );
    assertServiceControlOk(resp, 'stop desktop-shell.service (helper fallback)');
  }
  scheduleKillReconcile();
  return await waitDesktopShellStopped(owner, 'desktop-shell.service', mountSocketOp, usedHelperFallback, timeoutMs);
}

const TRANSIENT_SERVICE_CONTROL_ERRNOS = new Set([
  'ECONNRESET', 'ENOENT', 'ECONNREFUSED', 'EAGAIN', 'EPIPE',
]);

function isTransientServiceControlError(err) {
  const errno = err?.errno;
  if (typeof errno === 'string' && TRANSIENT_SERVICE_CONTROL_ERRNOS.has(errno)) return true;
  const msg = String(err?.detail ?? err?.message ?? '');
  return /Connection reset by peer|No such file or directory|Connection refused|Resource temporarily unavailable|Broken pipe/i.test(msg);
}

async function waitUnitActive(isSystem, sid, unit, timeoutMs = 12000, mountSocketOp = guiExecutor.mountSocketOp) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let resp;
    try {
      resp = await kernel.gui_service_control_rpc(
        isSystem, sid, JSON.stringify({ op: 'status', unit }), mountSocketOp,
      );
    } catch (err) {
      if (isTransientServiceControlError(err) && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
        continue;
      }
      throw err;
    }
    if (resp?.status === 'unit' && resp.unit?.state === 'active') return resp.unit;
    if (resp?.status === 'unit' && resp.unit?.state === 'failed') {
      throw { errno: 'EIO', detail: resp.unit.last_error || `${unit} failed` };
    }
    if (Date.now() >= deadline) throw { errno: 'ETIMEDOUT', detail: `timed out waiting for ${unit}` };
    await new Promise(r => setTimeout(r, 12));
  }
}

async function startAndWaitDesktopShell({
  uid,
  gid = null,
  sid,
  helperPid = null,
  op = 'start',
  startUnit,
  context,
  mountSocketOp,
  waitTimeoutMs = 12000,
}) {
  const isSystem = uid === 0;
  const waitUnit = isSystem ? 'desktop-shell-root.service' : 'desktop-shell.service';
  const startResp = await kernel.gui_service_control_rpc(
    isSystem,
    sid,
    JSON.stringify({ op, unit: startUnit }),
    mountSocketOp,
  );
  assertServiceControlOk(startResp, context);
  const resolvedHelperPid = isSystem ? null : (() => {
    try { return kernel.gui_session_helper(sid); } catch { return helperPid ?? null; }
  })();
  const owner = {
    uid,
    gid: isSystem ? 0 : gid,
    sid,
    helperPid: resolvedHelperPid,
  };
  let unit;
  try {
    // Phase 4 R6 (E2E #4 `mounts-manager-ui`): When re-switching back to a user whose
    // `graphical.target` remained active after an earlier `stop desktop-shell.service`,
    // explicitly start `desktop-shell.service` if it is not already `active` or `starting`.
    if (!isSystem && startUnit === 'graphical.target' && op === 'start') {
      const statusDeadline = Date.now() + Math.min(waitTimeoutMs, 3000);
      let shellStatus = null;
      for (;;) {
        try {
          shellStatus = await kernel.gui_service_control_rpc(
            false,
            sid,
            JSON.stringify({ op: 'status', unit: waitUnit }),
            mountSocketOp,
          );
          break;
        } catch (err) {
          if (isTransientServiceControlError(err) && Date.now() < statusDeadline) {
            await new Promise(r => setTimeout(r, 25));
            continue;
          }
          throw err;
        }
      }
      const shellUnitInfo = shellStatus?.status === 'unit' ? shellStatus.unit : null;
      const shellState = shellUnitInfo?.state ?? null;
      const explicitlyDisabled = shellUnitInfo?.enabled === false;
      if (explicitlyDisabled && shellState !== 'active' && shellState !== 'starting') {
        throw { errno: 'EACCES', detail: `${waitUnit} is disabled` };
      }
      if (!explicitlyDisabled && shellState !== 'active' && shellState !== 'starting') {
        const explicitResp = await kernel.gui_service_control_rpc(
          false,
          sid,
          JSON.stringify({ op: 'start', unit: waitUnit }),
          mountSocketOp,
        );
        assertServiceControlOk(explicitResp, `start ${waitUnit}`);
      }
    }
    unit = await waitUnitActive(isSystem, sid, waitUnit, waitTimeoutMs, mountSocketOp);
  } catch (waitErr) {
    // Phase 4 R5 (R4-H10) + R6 (R5-H8): Once `start`/`restart` succeeded via `assertServiceControlOk`,
    // validate compensating teardown (waiting for `inactive`/`failed`) via `stopDesktopShellForOwner`.
    // Clear `activeDesktopShell` ONLY when stop + inactive confirmation succeeds; if stop/wait fails
    // (the shell may still be running!), preserve `activeDesktopShell = owner` so subsequent switches
    // never skip teardown.
    try {
      await stopDesktopShellForOwner(owner, mountSocketOp);
      activeDesktopShell = null;
    } catch (stopErr) {
      activeDesktopShell = owner;
      console.warn(`failed to stop ${waitUnit} after wait failure; keeping owner tracked:`, stopErr);
    }
    throw waitErr;
  }
  activeDesktopShell = owner;
  return { owner, unit };
}
async function ensureSessionDesktopActions(expectedSession = null, options = {}) {
  if (!desktopActive) return;
  const initialSession = expectedSession ?? guiSession();
  const epoch = seatEpoch;
  const gen = desktopActionsGen;
  if (desktopActionsSrv && !desktopActionsSrv.closed && initialSession && desktopActionsSrv.session === initialSession) {
    return;
  }
  if (
    desktopActionsStarting
    && desktopActionsStarting.gen === gen
    && desktopActionsStarting.epoch === epoch
    && initialSession
    && desktopActionsStarting.session === initialSession
  ) {
    return desktopActionsStarting.promise;
  }
  const starting = { session: initialSession, gen, epoch, promise: null };
  starting.promise = (async () => {
    guiExecutor ??= await import(asset('/executor-host.js'));
    const workspace = await guiExecutor.currentWorkspace({
      skipLoginRefreshWait: Boolean(options?.skipLoginRefreshWait),
    });
    if (!desktopActive || seatEpoch !== epoch || desktopActionsGen !== gen) return;
    const session = guiSession();
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    const gid = workspace?.identity?.gid ?? login?.current()?.session?.gid ?? null;
    if (!session || !sid || typeof uid !== 'number') return;
    if (expectedSession && session !== expectedSession) return;
    starting.session = session;
    const pid = kernel.gui_session_helper(sid);
    await ensureDesktopActionsServer(pid, uid, session, gen, epoch, gid);
  })();
  desktopActionsStarting = starting;
  starting.promise.finally(() => {
    if (desktopActionsStarting === starting) desktopActionsStarting = null;
  });
  return starting.promise;
}
async function startOrRestartDesktop(restart) {
  if (!globalThis.crossOriginIsolated) return { supported: false };
  if (desktopStarting && !restart) return desktopStarting;
  const task = (async () => {
    guiExecutor ??= await import(asset('/executor-host.js'));
    // Pre-fetch & compile core desktop binaries concurrently while PID 1 finishes multi-user boot
    // so compositor, desktop-shell, files, terminal, and osh start with zero serial waterfall.
    if (!restart && typeof guiExecutor.prewarmAssets === 'function') {
      guiExecutor.prewarmAssets([
        '/usr/bin/compositor.wasm',
        '/usr/bin/desktop-shell.wasm',
        '/usr/bin/files.wasm',
        '/usr/bin/terminal.wasm',
        '/usr/bin/osh.wasm',
      ]);
    }
    const deadline = Date.now() + 15000;
    while ((!login?.current()?.session?.id || localInitState === 'starting') && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 10));
    }
    const workspace = await guiExecutor.currentWorkspace();
    await guiExecutor.syncMountSession?.(workspace).catch(() => {});
    const sid = workspace?.id || login?.current()?.session?.id;
    const activeUid = workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 0;
    const activeGid = workspace?.identity?.gid ?? login?.current()?.session?.gid ?? null;
    const isRootSeat = activeUid === 0;
    const shellIsSystem = isRootSeat;
    const shellStartUnit = isRootSeat ? 'desktop-shell-root.service' : 'graphical.target';
    const shellUnit = isRootSeat ? 'desktop-shell-root.service' : 'desktop-shell.service';
    if (!sid) throw { errno: 'EACCES', detail: 'login session unavailable' };
    if (!isRootSeat) {
      await kernel.ensure_user_session_rpc(sid, guiExecutor.mountSocketOp).catch(() => {});
    }
    let compositor;
    let shell;
    desktopAttached = true;
    if (restart) {
      desktopActive = false;
      closeDesktopActionsServer();
      // Phase 4 R6 (R5-H8): Never clear `activeDesktopShell` before tearing down the existing
      // shell (waiting for `inactive`/`failed`). If teardown fails or times out, retain
      // `activeDesktopShell` so subsequent switches/restarts still stop the live shell.
      if (activeDesktopShell) {
        await stopDesktopShellForOwner(activeDesktopShell, guiExecutor.mountSocketOp);
        activeDesktopShell = null;
      }
      // Cleanly terminate GUI client processes bound to the previous compositor seat so
      // replacement `files` / `terminal` windows bind cleanly to the restarted compositor (#128).
      const priorGui = [...guiJobs.values()];
      const stopping = [];
      for (const entry of priorGui) {
        try { entry.job.signal(15); } catch {}
        if (entry.done) stopping.push(entry.done);
      }
      if (stopping.length) {
        await Promise.race([
          Promise.allSettled(stopping),
          new Promise(r => setTimeout(r, 800)),
        ]);
        for (const entry of priorGui) {
          if ([...guiJobs.values()].includes(entry)) {
            try { entry.job.signal(9); } catch {}
          }
        }
      }
      const compResp = await kernel.gui_service_control_rpc(
        true, sid, JSON.stringify({ op: 'restart', unit: 'compositor.service' }), guiExecutor.mountSocketOp,
      );
      assertServiceControlOk(compResp, 'restart compositor.service');
      compositor = await waitUnitActive(true, sid, 'compositor.service');
      ({ unit: shell } = await startAndWaitDesktopShell({
        uid: activeUid,
        gid: activeGid,
        sid,
        op: 'restart',
        startUnit: shellUnit,
        context: `restart ${shellUnit}`,
        mountSocketOp: guiExecutor.mountSocketOp,
      }));
    } else {
      // Start system `graphical.target` (compositor) and desktop-shell concurrently
      // (per-user `graphical.target` for non-zero UIDs; `desktop-shell-root.service` for uid 0).
      let shellRes;
      [compositor, shellRes] = await Promise.all([
        kernel.gui_service_control_rpc(
          true, sid, JSON.stringify({ op: 'start', unit: 'graphical.target' }), guiExecutor.mountSocketOp,
        ).then(resp => {
          assertServiceControlOk(resp, 'start graphical.target');
          return waitUnitActive(true, sid, 'compositor.service');
        }),
        startAndWaitDesktopShell({
          uid: activeUid,
          gid: activeGid,
          sid,
          startUnit: shellStartUnit,
          context: `start ${shellStartUnit}`,
          mountSocketOp: guiExecutor.mountSocketOp,
        }),
      ]);
      shell = shellRes.unit;
    }
    desktopActive = true;
    await ensureSessionDesktopActions().catch(err => {
      console.warn('desktop-actions.sock setup failed:', err);
    });
    return { supported: true, compositor, shell, seatEpoch };
  })();
  if (!restart) {
    desktopStarting = task;
    const clear = () => { if (desktopStarting === task) desktopStarting = null; };
    task.then(clear, clear);
  }
  return task;
}
function guiInput(eventOrBuilder) {
  const epoch = seatEpoch, session = guiSession();
  const opHint = typeof eventOrBuilder === 'function' ? '' : eventOrBuilder.op;
  const sent = inputQueue.then(() => enqueueSeat(() => {
    if (epoch !== seatEpoch) throw { errno: 'ESTALE' };
    const event = typeof eventOrBuilder === 'function' ? eventOrBuilder() : eventOrBuilder;
    kernel.gui_host_event(JSON.stringify(event));
    if (event.op === 'pointer_down' || event.op === 'key' || event.op === 'paste') guiActivation = { surface: event.surface_id, session };
    if (event.op === 'host_focus' || (event.op === 'seat_active' && !event.active)) guiActivation = null;
  }, () => guiExecutor?.wakeGuiSeat(), opHint === 'document_message' ? 0 : 32));
  inputQueue = sent.catch(() => {});
  return sent;
}
function revokePort(id) { guiPorts.get(id)?.close(); guiPorts.delete(id); }
function currentPick(pick) {
  if (!pick || guiPicks.get(pick.request) !== pick || !pick.session || pick.session !== guiSession()) return false;
  try {
    const b = bindingFor(pick.surface), live = login.current().session;
    const job = guiJobs.get(b.pid);
    return b.pid === pick.pid && b.endpoint === pick.endpoint && b.session === live.id &&
      b.loginGeneration === live.generation && (!job || job.session === pick.session);
  } catch { return false; }
}
self.onGuiPickCurrent = request => currentPick(guiPicks.get(request));
const guiPortals = new Map();
// Single-use host-side follow-up grants for multi-step Settings AccountPortal::CloudApi flows
// whose first step already consumed `guiActivation` (SA key commit, bootable sysroot PATCH,
// paired tag-key + tag-value creation). Strictly bound to `(surface, session, method, path)`.
const guiCloudApiGrants = [];
const SAFE_GRANT_SEG_RE = /^[A-Za-z0-9._-]{1,64}$/;
function pruneGuiCloudApiGrants(now = Date.now()) {
  for (let i = guiCloudApiGrants.length - 1; i >= 0; i--) {
    if (guiCloudApiGrants[i].expiresAt <= now) guiCloudApiGrants.splice(i, 1);
  }
}
function addGuiCloudApiGrant(surface, session, method, path, ttlMs) {
  if (!session || typeof method !== 'string' || typeof path !== 'string') return;
  const now = Date.now();
  pruneGuiCloudApiGrants(now);
  while (guiCloudApiGrants.length >= 8) guiCloudApiGrants.shift();
  guiCloudApiGrants.push({ surface, session, method, path, expiresAt: now + ttlMs });
}
function consumeGuiCloudApiGrant(surface, session, method, path) {
  if (!session) return false;
  const now = Date.now();
  pruneGuiCloudApiGrants(now);
  const idx = guiCloudApiGrants.findIndex(
    g => g.surface === surface && g.session === session && g.method === method && g.path === path,
  );
  if (idx < 0) return false;
  guiCloudApiGrants.splice(idx, 1);
  return true;
}
function clearGuiCloudApiGrants(surface = null) {
  if (surface === null) {
    guiCloudApiGrants.length = 0;
    return;
  }
  for (let i = guiCloudApiGrants.length - 1; i >= 0; i--) {
    if (guiCloudApiGrants[i].surface === surface) guiCloudApiGrants.splice(i, 1);
  }
}
const pendingMountTransports = new Map();
let nextMountTransportId = 1;
let mountTransportReady = false;
self.openWindowMountTransport = (kind, options = {}) => {
  if (ports.size === 0 || !mountTransportReady) return Promise.resolve(null);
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
    broadcast({ v: VERSION, type: 'event', event: 'mount-transport-open', value: { id, kind, p2p: options.p2p !== false } });
  });
};
const ACCOUNT_LOCAL_ONLY_ACTIONS = new Set(['status', 'switch_local_user', 'open_mounts', 'cloud_sign_out']);
// H17: Coalesce concurrent `cloud_mint_portal_auth` calls per `(sessionGen, pid, expectedUid)` so
// parallel `portal_cloud_api` bursts (e.g. `loadIamOrgData`) do not self-revoke each other's
// freshly minted credentials mid-flight, while clearing and fencing caches across sign-out,
// account changes, and token revocation.
const portalCloudMint = createPortalCloudMintCoalescer({
  mintFn: async ({ pid, expectedUid, forceRefresh, kind = 'cloud_control' }) => {
    const raw = await kernel.cloud_mint_portal_auth(
      kind,
      pid >>> 0,
      expectedUid !== null ? expectedUid >>> 0 : undefined,
      undefined,
      forceRefresh,
    );
    return JSON.parse(raw);
  },
});
function resetPortalCloudSessionState({ retireAccountPortals = false } = {}) {
  resetPinnedVarlinkHost();
  portalCloudMint.invalidate();
  vaultHost.clearPortalVaultGrants();
  clearStage0CloudEsps();
  for (const portal of [...guiPortals.values()]) {
    portal.selfSignOutGen = null;
    if (retireAccountPortals && portal.kind === 'account' && accountActionRequiresCloudAccess(portal.action)) {
      retirePortal(portal, true, true);
    }
  }
}
async function coalescePortalCloudMint(
  pid,
  expectedUid,
  forceRefresh,
  failedToken,
  expectedGen = portalCloudMint.getSessionGen(),
  kind = 'cloud_control',
) {
  return await portalCloudMint.coalesce(pid, expectedUid, forceRefresh, failedToken, expectedGen, kind);
}
function accountActionRequiresCloudAccess(action) {
  const name = action?.action;
  if (ACCOUNT_LOCAL_ONLY_ACTIONS.has(name)) return false;
  // Allow aborting/purging a pending local SA key dialog if cloud access was dropped mid-flight.
  if (name === 'finalize_sa_key' && action?.committed === false) return false;
  return true;
}
function portalAuthorized(kind, binding) {
  if (kind === 'mounts') return binding.isMounts === true;
  if (kind === 'account' || kind === 'desktop') return binding.isSettings === true;
  return false;
}
function portalMatchesLive(portal) {
  if (!portal || !portal.session || portal.session !== guiSession()) return false;
  try {
    const b = bindingFor(portal.surface), live = login.current().session;
    const job = guiJobs.get(b.pid);
    const cloudOk = portal.kind !== 'account'
      || !accountActionRequiresCloudAccess(portal.action)
      || Boolean(b.cloudAccess);
    return b.pid === portal.pid && b.endpoint === portal.endpoint && b.uid === live.uid &&
      portalAuthorized(portal.kind, b) && cloudOk && b.session === live.id && b.loginGeneration === live.generation &&
      (!job || job.session === portal.session);
  } catch { return false; }
}
function livePortalCloudAccess(portal, { requireSameSessionGen = true, expectedSessionGen = null } = {}) {
  if (!portal || !currentPortal(portal)) return false;
  const curGen = portalCloudMint.getSessionGen();
  if (Number.isInteger(expectedSessionGen)) {
    // R7 H3 (#1087/#1088): `selfSignOutGen` is stamped only on a live `cloud_sign_out` portal
    // whose `binding.cloudAccess` was verified `true` right before `kernel.cloud_sign_out()`.
    // That call clears `p.cred.cloud_access = false` on Settings's own PID via
    // `drop_revoked_remote_token()` whenever Settings held a cached remote credential; allow the
    // matching `expectedSessionGen` while `currentPortal(portal)` and `curGen` still match.
    return portal.kind === 'account'
      && portal.action?.action === 'cloud_sign_out'
      && portal.selfSignOutGen === expectedSessionGen
      && curGen === expectedSessionGen;
  }
  try {
    if (!Boolean(bindingFor(portal.surface).cloudAccess)) return false;
  } catch {
    return false;
  }
  if (requireSameSessionGen && portal.cloudSessionGen !== curGen) {
    return false;
  }
  return true;
}
function redactAccountPortalResponse(portal, response) {
  if (
    portal.kind !== 'account'
    || response?.outcome?.status !== 'state'
    || !response.outcome.cloud
    || typeof response.outcome.cloud !== 'object'
  ) {
    return response;
  }
  // R6 M5: Only `cloud_sign_in` and `cloud_register` legitimately advance `cloudSessionGen`
  // themselves; `vault_action` and all other account actions must match the generation that
  // produced the response so a same-seat account switch cannot leak prior cloud context.
  const isSignInOrRegister = portal.action?.action === 'cloud_sign_in'
    || portal.action?.action === 'cloud_register';
  const requireSameGen = !isSignInOrRegister;
  const liveBinding = livePortalCloudAccess(portal, { requireSameSessionGen: false });
  const liveCloud = livePortalCloudAccess(portal, { requireSameSessionGen: requireSameGen });
  if (!portal.cloudAccess || !liveCloud) {
    const {
      context: _ctx,
      user_id: _uid,
      key_version: _kv,
      keyless: _kl,
      recovery_key_verified_at: _rk,
      vault_status_error: _vse,
      vault_status_code: _vsc,
      ...localCloud
    } = response.outcome.cloud;
    if (!portal.cloudAccess || !liveBinding) {
      localCloud.registration_mode = 'closed';
      localCloud.registration_enabled = false;
    }
    return {
      ...response,
      outcome: { ...response.outcome, cloud: localCloud },
    };
  }
  return response;
}
function currentPortal(portal) {
  return Boolean(portal && guiPortals.get(portal.request) === portal && portalMatchesLive(portal));
}
function canceledPortalResponse(kind, sessionChanged = false, action = null) {
  if (kind === 'mounts') {
    const isCapabilities = action?.action === 'capabilities';
    return {
      portal: 'mounts',
      outcome: sessionChanged && !isCapabilities
        ? { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Choose the folder again.' }
        : { status: 'canceled', errno: 'ECANCELED' },
    };
  }
  if (kind === 'account') {
    return {
      portal: 'account',
      outcome: sessionChanged
        ? { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Try again.' }
        : { status: 'canceled', errno: 'ECANCELED' },
    };
  }
  return {
    portal: 'desktop',
    outcome: { status: 'canceled', errno: 'ECANCELED' },
  };
}
function forbiddenPortalResponse(kind) {
  const safeKind = ['mounts', 'account', 'desktop'].includes(kind) ? kind : 'mounts';
  return {
    portal: safeKind,
    outcome: { status: 'error', errno: 'EACCES', detail: 'Permission denied.' },
  };
}
function retirePortal(portal, notify, sessionChanged = false, customResponse = null) {
  if (guiPortals.get(portal.request) !== portal) return;
  guiPortals.delete(portal.request);
  if (portal.vaultGrantToken) {
    vaultHost.revokePortalVaultGrant(portal.vaultGrantToken);
    portal.vaultGrantToken = null;
  }
  if (notify) {
    let response = customResponse;
    if (!response && portal.kind === 'account' && (portal.action?.action === 'cloud_api' || portal.action?.action === 'verify_catalog')) {
      const reqId = Number.isInteger(portal.action.request_id) ? portal.action.request_id >>> 0 : 0;
      response = {
        portal: 'account',
        outcome: {
          status: 'cloud_api_result',
          request_id: reqId,
          http_status: sessionChanged ? 409 : 499,
          body_json: JSON.stringify({ error: sessionChanged ? 'cloud_session_changed' : 'Request cancelled (ECANCELED).' }),
        },
      };
    }
    void guiInput({
      op: 'portal_result',
      request_id: portal.request,
      surface_id: portal.surface,
      response: response ?? canceledPortalResponse(portal.kind, sessionChanged, portal.action),
    }).catch(reportGui);
  }
}
let nextDropRequestId = 0x400000000000;
const pickerInput = (pick, chosen, meta = {}) => guiInput({
  op: 'picker_result',
  request_id: pick.request,
  surface_id: pick.surface,
  chosen,
  ...(meta.name != null ? { name: meta.name } : {}),
  ...(meta.size != null ? { size: meta.size } : {}),
  ...(meta.index != null ? { index: meta.index } : {}),
  ...(meta.total != null ? { total: meta.total } : {}),
});
function retirePick(pick, notify) {
  if (guiPicks.get(pick.request) !== pick) return;
  guiPicks.delete(pick.request);
  if (pick.createdPaths?.size) void unlinkPick(pick).catch(reportGui);
  if (notify) {
    broadcast({ v: VERSION, type: 'event', event: 'gui-display', value: { op: 'cancel_picker', request_id: pick.request } });
    void pickerInput(pick, false).catch(reportGui);
  }
}
async function unlinkPick(pick) {
  const paths = pick.createdPaths ? [...pick.createdPaths] : [pick.path];
  pick.createdPaths?.clear();
  for (const p of paths) {
    try { await kernel.proc_unlinkat(1, -100, p, false); }
    catch (e) { if (e.errno !== 'ENOENT') throw e; }
  }
}
async function streamFilesToPick(pick, files) {
  const check = () => { if (!currentPick(pick)) throw { errno: 'ECANCELED' }; };
  pick.copying = true;
  const total = files.length;
  try {
    check();
    for (let index = 0; index < total; index++) {
      const file = files[index];
      if (!(file instanceof File)) throw { errno: 'EINVAL' };
      const stagePath = total > 1 ? `/run/gui/pick-${pick.request}-${index}` : pick.path;
      const fd = await kernel.proc_openat(1, -100, stagePath, 1 | 64 | 128, 0o400, true);
      pick.createdPaths.add(stagePath);
      try {
        for (let offset = 0; offset < file.size; offset += 65536) {
          check();
          const chunk = new Uint8Array(await file.slice(offset, offset + 65536).arrayBuffer());
          check();
          if (await kernel.kfd_write(1, fd.kfd, chunk) !== chunk.length) throw { errno: 'EIO' };
        }
      } finally { await kernel.kfd_close(1, fd.kfd); }
      check();
      await pickerInput(pick, true, {
        name: file.name,
        size: file.size,
        index,
        total,
      });
    }
    // The SCM_RIGHTS commit retires the record via PickerDelivered. Reset/unmap can still cancel.
  } catch (error) {
    if (pick.createdPaths.size) await unlinkPick(pick);
    retirePick(pick, true);
    throw error;
  }
}
function releaseRangeAssetsFor(surfaceId, assetId = null) {
  for (const [key, entry] of [...guiRangeAssets.entries()]) {
    if ((surfaceId === 0 || entry.surface_id === surfaceId) && (assetId == null || entry.asset_id === assetId)) {
      guiRangeAssets.delete(key);
      if (kernel) {
        void Promise.resolve().then(() => kernel.gui_release_pinned(BigInt(entry.pin_id))).catch(() => {});
      }
    }
  }
}

async function streamBlobAssetToSurface(cmd) {
  const { surface_id, asset_id, mime, pin_id } = cmd;
  try {
    let offset = 0n;
    const CHUNK = 256 * 1024;
    for (;;) {
      const port = guiPorts.get(surface_id);
      if (!port) return;
      const part = await kernel.gui_read_pinned(BigInt(pin_id), offset, CHUNK);
      const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
      if (!bytes.byteLength) break;
      const livePort = guiPorts.get(surface_id);
      if (!livePort) return;
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      livePort.postMessage({ type: 'asset-chunk', asset_id, mime, bytes: copy }, [copy.buffer]);
      offset += BigInt(bytes.byteLength);
    }
    const endPort = guiPorts.get(surface_id);
    if (endPort) endPort.postMessage({ type: 'asset-eof', asset_id, mime });
  } catch (err) {
    const errPort = guiPorts.get(surface_id);
    if (errPort) errPort.postMessage({ type: 'asset-eof', asset_id, mime, error: String(err?.detail ?? err?.message ?? err) });
  } finally {
    if (kernel) {
      try { await kernel.gui_release_pinned(BigInt(pin_id)); } catch {}
    }
  }
}

async function exportPinnedFileToHost(cmd) {
  try {
    const chunks = [];
    let total = 0;
    let offset = 0n;
    const CHUNK = 512 * 1024;
    for (;;) {
      const part = await kernel.gui_read_pinned(BigInt(cmd.pin_id), offset, CHUNK);
      const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
      if (!bytes.byteLength) break;
      total += bytes.byteLength;
      if (total > 128 * 1024 * 1024) return;
      chunks.push(bytes);
      offset += BigInt(bytes.byteLength);
    }
    const data = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) { data.set(c, pos); pos += c.byteLength; }
    broadcast({ v: VERSION, type: 'event', event: 'gui-display', value: { ...cmd, data } });
  } catch (err) {
    reportGui(err);
  } finally {
    if (kernel) {
      try { await kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
    }
  }
}

const GUI_APP_LOADING_LABELS = {
  terminal: 'Opening Terminal…',
  files: 'Opening Files…',
  mounts: 'Opening Mounts…',
  settings: 'Opening Settings…',
  sysmon: 'Opening System Monitor…',
  editor: 'Opening Editor…',
  preview: 'Opening Preview…',
  'present-app': 'Opening Present…',
};
const guiLoadingActivities = new Map(); // id -> { id, appId, label, pid }
let guiLoadingSeq = 0;

function broadcastGuiLoading() {
  const items = [...guiLoadingActivities.values()].map(({ id, appId, label }) => ({ id, appId, label }));
  broadcast({ v: VERSION, type: 'event', event: 'gui-loading', value: { items } });
}
function setGuiLoadingActivity(id, appId, label, pid = null) {
  guiLoadingActivities.set(id, { id, appId, label, pid });
  broadcastGuiLoading();
}
function clearGuiLoadingActivity(id) {
  if (!guiLoadingActivities.delete(id)) return;
  broadcastGuiLoading();
}
function clearGuiLoadingForPid(pid) {
  let changed = false;
  for (const [id, item] of guiLoadingActivities) {
    if (item.pid === pid) {
      guiLoadingActivities.delete(id);
      changed = true;
    }
  }
  if (changed) broadcastGuiLoading();
}
function clearAllGuiLoading() {
  if (!guiLoadingActivities.size) return;
  guiLoadingActivities.clear();
  broadcastGuiLoading();
}
setPreviewActivityListener(({ id, appId, active, label }) => {
  if (active && label) setGuiLoadingActivity(id, appId || 'preview', label, null);
  else clearGuiLoadingActivity(id);
});

const SILENT_WASM_BINARIES = new Set([
  'init', 'early-init', 'mountd', 'exportd', 'netd', 'kubelet', 'devattach',
  'compositor', 'desktop-shell', 'greeter',
  'terminal', 'files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app',
  'gui-sample-doc', 'gui-sample-pixel',
]);
const cliLoadingActivities = new Map(); // id -> label
function broadcastCliLoading() {
  const labels = [...cliLoadingActivities.values()];
  const label = labels.length ? labels[labels.length - 1] : '';
  broadcast({ v: VERSION, type: 'event', event: 'cli-loading', value: { active: labels.length > 0, label } });
}
self.onWasmBinaryLoading = ({ id, active, asset: assetPath, command }) => {
  if (!id) return;
  if (!active) {
    if (cliLoadingActivities.delete(id)) broadcastCliLoading();
    return;
  }
  const rawBin = String(assetPath || '').split('/').pop().replace(/\.wasm(\.rv1)?$/i, '');
  if (!rawBin || SILENT_WASM_BINARIES.has(rawBin)) return;
  const cmdName = String(command || '').split('/').pop().trim();
  const label = (cmdName && cmdName !== rawBin)
    ? `Loading ${cmdName} (${rawBin})…`
    : `Loading ${rawBin}…`;
  cliLoadingActivities.set(id, label);
  broadcastCliLoading();
};

const guiModalSurfaces = new Set();
let guiModalClearWaiters = [];
function notifyModalCleared() {
  if (guiModalSurfaces.size > 0 || !guiModalClearWaiters.length) return;
  const waiters = guiModalClearWaiters;
  guiModalClearWaiters = [];
  for (const fn of waiters) fn();
}
function waitForModalClear(timeoutMs = 2500) {
  if (guiModalSurfaces.size === 0) return Promise.resolve();
  return new Promise(resolve => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      guiModalClearWaiters = guiModalClearWaiters.filter(fn => fn !== finish);
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    guiModalClearWaiters.push(finish);
  });
}
let pendingDeferredSessionRebind = null;

function reportGui(e) { if (!['ESTALE','ENODEV'].includes(e.errno)) console.error('GUI seat', e); }
self.onGuiDisplayCmd = raw => {
  const cmd = JSON.parse(raw);
  if (cmd.op === 'seat_reset') {
    seatEpoch++;
    inputQueue = Promise.resolve();
    desktopActive = false;
    guiModalSurfaces.clear();
    notifyModalCleared();
    closeDesktopActionsServer();
    resetAllPreviewWorkers();
    clearAllGuiLoading();
    releaseRangeAssetsFor(0);
    authorizedVoiceStreams.clear();
    if (kernel) {
      try { kernel.gui_release_surface_pins(0n); } catch {}
    }
    previewSurfacePids.clear();
  }
  if (cmd.op === 'seat_reset' || cmd.op === 'unmap') {
    if (cmd.op === 'unmap') {
      if (guiModalSurfaces.delete(cmd.surface_id)) notifyModalCleared();
      cancelPreviewJobsForSurface(cmd.surface_id);
      releaseRangeAssetsFor(cmd.surface_id);
      authorizedVoiceStreams.delete(cmd.surface_id);
      previewSurfacePids.delete(cmd.surface_id);
      if (kernel) { try { kernel.gui_release_surface_pins(BigInt(cmd.surface_id)); } catch {} }
    }
    for (const id of guiPorts.keys()) if (cmd.op === 'seat_reset' || id === cmd.surface_id) revokePort(id);
    for (const pick of guiPicks.values()) if (cmd.op === 'seat_reset' || pick.surface === cmd.surface_id) retirePick(pick, false);
    for (const portal of guiPortals.values()) if (cmd.op === 'seat_reset' || portal.surface === cmd.surface_id) retirePortal(portal, false);
    if (cmd.op === 'seat_reset' || guiActivation?.surface === cmd.surface_id) guiActivation = null;
    clearGuiCloudApiGrants(cmd.op === 'seat_reset' ? null : cmd.surface_id);
  }
  if (cmd.op === 'map') {
    if (cmd.role === 'greeter' || cmd.role === 'lock') {
      guiModalSurfaces.add(cmd.surface_id);
    }
    if (cmd.owner_pid != null) {
      clearGuiLoadingForPid(cmd.owner_pid);
      const waiters = guiMapWaiters.get(cmd.owner_pid);
      if (waiters) {
        guiMapWaiters.delete(cmd.owner_pid);
        for (const fn of waiters) fn(cmd.surface_id);
      }
    }
  }
  if (['unmap','seat_reset','recreate_pixel_canvas'].includes(cmd.op)) {
    const retainSize = cmd.op === 'recreate_pixel_canvas';
    for (const [id, binding] of guiCanvases) if (cmd.op === 'seat_reset' || id === cmd.surface_id) {
      guiExecutor?.disposeGuiCanvas(binding.pid, id, binding.generation, retainSize); guiCanvases.delete(id);
    }
  }
  if (cmd.op === 'document_reply') { guiPorts.get(cmd.surface_id)?.postMessage({ text: cmd.text }); return; }
  if (cmd.op === 'stream_asset') {
    if (cmd.mode === 'blob') {
      void streamBlobAssetToSurface(cmd);
    } else if (cmd.mode === 'range_pull') {
      const key = `${cmd.surface_id}:${cmd.asset_id}`;
      releaseRangeAssetsFor(cmd.surface_id, cmd.asset_id);
      guiRangeAssets.set(key, {
        surface_id: cmd.surface_id,
        asset_id: cmd.asset_id,
        pin_id: cmd.pin_id,
        size: cmd.size,
        mime: cmd.mime,
        inFlight: 0,
      });
      guiPorts.get(cmd.surface_id)?.postMessage({
        type: 'asset-ready',
        asset_id: cmd.asset_id,
        mime: cmd.mime,
        size: cmd.size,
      });
    }
    return;
  }
  if (cmd.op === 'release_asset') {
    releaseRangeAssetsFor(cmd.surface_id, cmd.asset_id ?? null);
    return;
  }
  if (cmd.op === 'preview_job') {
    void runPreviewJob({
      kernel,
      surfaceId: cmd.surface_id,
      pinId: cmd.pin_id ?? null,
      kind: cmd.kind,
      portForSurface: id => guiPorts.get(id),
    }).then(output => guiInput({
      op: 'preview_job_result',
      surface_id: cmd.surface_id,
      job_id: cmd.job_id,
      output,
    })).catch(reportGui);
    return;
  }
  if (cmd.op === 'picker_delivered' || cmd.op === 'cancel_picker') {
    const pick = guiPicks.get(cmd.request_id);
    if (pick && !(cmd.op === 'cancel_picker' && pick.cloudDest && pick.streaming)) {
      retirePick(pick, false);
    }
    if (cmd.op === 'picker_delivered') return;
  }
  if (cmd.op === 'pick_file') {
    const session = guiActivation?.surface === cmd.surface_id ? guiActivation.session : null;
    guiActivation = null;
    const pick = {
      session,
      request: cmd.request_id,
      surface: cmd.surface_id,
      path: '/run/gui/pick-' + cmd.request_id,
      createdPaths: new Set(),
      cloudDest: cmd.cloud_dest ?? null,
    };
    try { const binding = bindingFor(pick.surface); pick.pid = binding.pid; pick.endpoint = binding.endpoint; }
    catch { /* The next check cancels a retired endpoint. */ }
    guiPicks.set(pick.request, pick);
    if (!currentPick(pick)) { retirePick(pick, true); return; }
  }
  if (cmd.op === 'portal') {
    const kind = cmd.request?.portal;
    const action = cmd.request?.action;
    // Match PortalRequest::is_mutating in crates/gui-proto/src/portal.rs:410-429.
    const isCloudApiGet = kind === 'account'
      && action?.action === 'cloud_api'
      && action?.method === 'GET';
    const mutating = !(
      (kind === 'mounts' && action?.action === 'capabilities') ||
      (kind === 'account' && (
        action?.action === 'status' ||
        action?.action === 'finalize_sa_key' ||
        action?.action === 'verify_catalog' ||
        isCloudApiGet
      )) ||
      (kind === 'desktop' && action?.action === 'get_preferences')
    );
    const liveSess = guiSession();
    let usedFollowUpGrant = false;
    let session;
    if (!mutating) {
      session = liveSess;
    } else if (guiActivation?.surface === cmd.surface_id) {
      session = guiActivation.session;
    } else if (
      kind === 'account'
      && action?.action === 'cloud_api'
      && typeof action?.method === 'string'
      && typeof action?.path === 'string'
      && consumeGuiCloudApiGrant(cmd.surface_id, liveSess, action.method, action.path)
    ) {
      session = liveSess;
      usedFollowUpGrant = true;
    } else {
      session = null;
    }
    if (mutating && !usedFollowUpGrant) guiActivation = null;
    const portalCloudSnap = stage0CloudStatus();
    const portalExpectedUid = portalCloudSnap?.signed_in === true
      && Number.isInteger(portalCloudSnap.cloud_uid)
      && portalCloudSnap.cloud_uid >= 0
      ? portalCloudSnap.cloud_uid
      : null;
    const portal = {
      session,
      request: cmd.request_id,
      surface: cmd.surface_id,
      kind,
      mutating,
      action,
      cloudAccess: false,
      cloudSessionGen: portalCloudMint.getSessionGen(),
      expectedUid: portalExpectedUid,
      vaultGrantToken: null,
      isMounts: false,
      isSettings: false,
    };
    try {
      const binding = bindingFor(portal.surface);
      portal.pid = binding.pid;
      portal.endpoint = binding.endpoint;
      portal.uid = binding.uid;
      portal.cloudAccess = Boolean(binding.cloudAccess);
      portal.isMounts = Boolean(binding.isMounts);
      portal.isSettings = Boolean(binding.isSettings);
    } catch { /* The next check cancels a retired endpoint. */ }
    guiPortals.set(portal.request, portal);
    const forbidden = !portalAuthorized(kind, portal)
      || (kind === 'mounts' && Boolean(action?.cloud) && !portal.cloudAccess)
      || (kind === 'account' && accountActionRequiresCloudAccess(action) && !portal.cloudAccess);
    if (forbidden || !currentPortal(portal)) {
      const customResp = forbidden && kind === 'account' && (action?.action === 'cloud_api' || action?.action === 'verify_catalog')
        ? {
            portal: 'account',
            outcome: {
              status: 'cloud_api_result',
              request_id: Number.isInteger(action.request_id) ? action.request_id >>> 0 : 0,
              http_status: 403,
              body_json: JSON.stringify({ error: 'Permission denied.' }),
            },
          }
        : (forbidden ? forbiddenPortalResponse(kind) : null);
      retirePortal(portal, true, false, customResp);
      return;
    }
    // B1: Bind a single-use Worker-internal vault authorization grant strictly to canonical
    // `portal.action` fields (incl. Worker-generated `publisherKeyId` & `slug`).
    if (kind === 'account' && portal.cloudAccess) {
      try {
        portal.vaultGrantToken = vaultHost.issuePortalVaultGrant(action, {
          pid: portal.pid,
          expectedUid: portal.expectedUid,
          cloudSessionGen: portal.cloudSessionGen,
        });
      } catch (err) {
        retirePortal(portal, true, false, {
          portal: 'account',
          outcome: {
            status: 'error',
            errno: typeof err?.errno === 'string' ? err.errno : 'EINVAL',
            detail: String(err?.message ?? err),
          },
        });
        return;
      }
    }
    // H8: Advertise live portal cloudAccess so the host bridge runs local-only for `!cloudAccess`.
    cmd.cloud_access = Boolean(portal.cloudAccess);
    // Issue scoped single-use follow-up grants for activated two-step Settings mutations.
    if (mutating && !usedFollowUpGrant && kind === 'account' && action?.action === 'cloud_api' && action.method === 'POST' && typeof action.path === 'string' && typeof action.body_json === 'string') {
      try {
        const parsedBody = JSON.parse(action.body_json);
        const srMatch = action.path.match(/^\/api\/cloud\/orgs\/([^/]+)\/namespaces\/([^/]+)\/sysroots$/);
        if (srMatch && typeof parsedBody?.slug === 'string' && SAFE_GRANT_SEG_RE.test(parsedBody.slug)) {
          addGuiCloudApiGrant(portal.surface, portal.session, 'PATCH', `${action.path}/${parsedBody.slug}`, 60_000);
        }
        const tagMatch = action.path.match(/^\/api\/cloud\/orgs\/([^/]+)\/tags\/keys$/);
        if (tagMatch && typeof parsedBody?.short_name === 'string' && SAFE_GRANT_SEG_RE.test(parsedBody.short_name)) {
          addGuiCloudApiGrant(portal.surface, portal.session, 'POST', `${action.path}/${parsedBody.short_name}/values`, 15_000);
        }
      } catch { /* ignore malformed body JSON */ }
    }
  }
  if (cmd.op === 'export_file') {
    const valid = guiActivation?.surface === cmd.surface_id && guiActivation.session === guiSession();
    guiActivation = null;
    try {
      const binding = bindingFor(cmd.surface_id);
      if (!valid || binding.pid !== cmd.owner_pid || binding.session !== login?.current()?.session?.id) {
        if (cmd.pin_id != null && kernel) {
          try { kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
        }
        return;
      }
    } catch {
      if (cmd.pin_id != null && kernel) {
        try { kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
      }
      return;
    }
    if (cmd.pin_id != null) {
      void exportPinnedFileToHost(cmd);
      return;
    }
  }
  if (cmd.op === 'media_control') {
    const op = cmd.control;
    const action = op?.action;
    const isPreviewAction = action === 'open_speaker' || action === 'broadcast_present';
    const isPresentAction = [
      'go_live',
      'listen_sdp',
      'stop_listen',
      'capture_mic_offer',
      'capture_mic_answer',
      'stop_capture',
    ].includes(action);
    const needsGesture = action === 'open_speaker' || action === 'go_live';
    const gestureOk = !needsGesture || (guiActivation?.surface === cmd.surface_id && guiActivation.session === guiSession());
    if (needsGesture) guiActivation = null;
    let binding;
    try { binding = bindingFor(cmd.surface_id); } catch { return; }
    const live = login?.current()?.session;
    const appAuthorized = (isPreviewAction && binding.isPreview === true)
      || (isPresentAction && binding.isPresent === true);
    if (
      !live ||
      !appAuthorized ||
      binding.pid !== cmd.owner_pid ||
      binding.session !== live.id ||
      binding.loginGeneration !== live.generation ||
      binding.uid !== live.uid ||
      !gestureOk
    ) {
      return;
    }
    if (action === 'go_live' && !binding.cloudAccess) {
      return;
    }
    if (action === 'capture_mic_offer') {
      const streamId = String(op?.stream_id ?? '');
      const allowedSet = authorizedVoiceStreams.get(cmd.surface_id);
      if (allowedSet?.has(streamId)) {
        allowedSet.delete(streamId);
      } else {
        const micGesture = guiActivation?.surface === cmd.surface_id && guiActivation.session === guiSession();
        if (!micGesture) return;
        guiActivation = null;
      }
    }
    if (action === 'stop_capture' && typeof op?.stream_id === 'string') {
      authorizedVoiceStreams.get(cmd.surface_id)?.delete(op.stream_id);
    }
    previewSurfacePids.set(cmd.surface_id, binding.pid);
  }
  if (cmd.op === 'session_events') {
    const op = cmd.control;
    const action = op?.action;
    let binding;
    try { binding = bindingFor(cmd.surface_id); } catch { return; }
    const live = login?.current()?.session;
    if (
      !live ||
      binding.isPreview !== true ||
      binding.pid !== cmd.owner_pid ||
      binding.session !== live.id ||
      binding.loginGeneration !== live.generation ||
      binding.uid !== live.uid
    ) {
      return;
    }
    if ((action === 'subscribe' || action === 'send') && !binding.cloudAccess) {
      return;
    }
    previewSurfacePids.set(cmd.surface_id, binding.pid);
  }
  broadcast({ v: VERSION, type: 'event', event: 'gui-display', value: cmd });
};

function sanitizePreviewDeviceName(raw, prefix) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.startsWith(prefix + '/') ? raw.slice(prefix.length + 1) : raw;
  if (!trimmed || trimmed === '.' || trimmed === '..' || /[/\\\0]/.test(trimmed)) return null;
  return trimmed;
}

async function tryPreviewControlRpc(reqObj) {
  guiExecutor ??= await import(asset('/executor-host.js'));
  const workspace = await guiExecutor.currentWorkspace();
  const sid = workspace?.id || login?.current()?.session?.id;
  const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
  if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
  const pid = kernel.gui_session_helper(sid);
  const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
  const created = await sockOp({ op: 'create', sockType: 1 });
  const sockId = created.sockId;
  try {
    const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/preview.sock` });
    const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
    if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'preview control socket peer UID mismatch' };
    const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
    await sendSocketBytes(pid, sockId, reqLine);
    const deadline = Date.now() + 10_000;
    let buf = '';
    let bufBytes = 0;
    while (Date.now() < deadline && !buf.includes('\n')) {
      const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
      if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
      const chunk = typeof r?.data === 'string'
        ? base64ToBytes(r.data)
        : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
      if (!chunk.length) break;
      bufBytes += chunk.length;
      if (bufBytes > 65_536) throw { errno: 'E2BIG', detail: 'preview control reply too large' };
      buf += textDecoder.decode(chunk, { stream: true });
    }
    const nl = buf.indexOf('\n');
    if (nl < 0) throw { errno: 'EIO', detail: 'preview control socket closed without reply' };
    return JSON.parse(buf.slice(0, nl));
  } finally {
    await sockOp({ op: 'close', sockId }).catch(() => {});
  }
}

async function launchPreviewAndAwaitStart(argv, { waitForExit = false, waitForStdoutLine = false } = {}) {
  const pid = await guiRequest('gui_start', { program: 'preview', argv });
  const job = guiJobs.get(pid);
  if (!job) return { status: 0, stdout: '', stderr: '' };
  if (waitForExit) {
    const res = await job.result;
    return { status: res?.status ?? 0, stdout: res?.stdout ?? '', stderr: res?.stderr ?? '' };
  }
  const mapped = new Promise(resolve => {
    let set = guiMapWaiters.get(pid);
    if (!set) { set = new Set(); guiMapWaiters.set(pid, set); }
    set.add(surfaceId => resolve({ mapped: true, surfaceId }));
  });
  const exited = job.result.then(res => ({ exited: true, res }));
  const first = await Promise.race([mapped, exited]);
  if (first.exited) {
    const waiters = guiMapWaiters.get(pid);
    if (waiters) guiMapWaiters.delete(pid);
    return { status: first.res?.status ?? 1, stdout: first.res?.stdout ?? '', stderr: first.res?.stderr ?? '' };
  }
  if (waitForStdoutLine && !job.getStdout().includes('\n')) {
    await Promise.race([
      new Promise(resolve => { job.onStdoutLine = resolve; }),
      new Promise(resolve => setTimeout(resolve, 1000)),
    ]);
  }
  return { status: 0, stdout: job.getStdout(), stderr: '', pid, surfaceId: first.surfaceId };
}

async function tryPresentControlRpc(reqObj) {
  guiExecutor ??= await import(asset('/executor-host.js'));
  const workspace = await guiExecutor.currentWorkspace();
  const sid = workspace?.id || login?.current()?.session?.id;
  const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
  if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
  const pid = kernel.gui_session_helper(sid);
  const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
  const created = await sockOp({ op: 'create', sockType: 1 });
  const sockId = created.sockId;
  try {
    const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/present.sock` });
    const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
    if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'present control socket peer UID mismatch' };
    const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
    await sendSocketBytes(pid, sockId, reqLine);
    const deadline = Date.now() + 10_000;
    let buf = '';
    let bufBytes = 0;
    while (Date.now() < deadline && !buf.includes('\n')) {
      const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
      if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
      const chunk = typeof r?.data === 'string'
        ? base64ToBytes(r.data)
        : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
      if (!chunk.length) break;
      bufBytes += chunk.length;
      if (bufBytes > 65_536) throw { errno: 'E2BIG', detail: 'present control reply too large' };
      buf += textDecoder.decode(chunk, { stream: true });
    }
    const nl = buf.indexOf('\n');
    if (nl < 0) throw { errno: 'EIO', detail: 'present control socket closed without reply' };
    return JSON.parse(buf.slice(0, nl));
  } finally {
    await sockOp({ op: 'close', sockId }).catch(() => {});
  }
}

async function launchPresentAndAwaitStart(argv, { waitForStdoutLine = false } = {}) {
  const pid = await guiRequest('gui_start', { program: 'present-app', argv });
  const job = guiJobs.get(pid);
  if (!job) return { status: 0, stdout: '', stderr: '' };
  const mapped = new Promise(resolve => {
    let set = guiMapWaiters.get(pid);
    if (!set) { set = new Set(); guiMapWaiters.set(pid, set); }
    set.add(surfaceId => resolve({ mapped: true, surfaceId }));
  });
  const exited = job.result.then(res => ({ exited: true, res }));
  const first = await Promise.race([mapped, exited]);
  if (first.exited) {
    const waiters = guiMapWaiters.get(pid);
    if (waiters) guiMapWaiters.delete(pid);
    return { status: first.res?.status ?? 1, stdout: first.res?.stdout ?? '', stderr: first.res?.stderr ?? '' };
  }
  if (waitForStdoutLine && !job.getStdout().includes('\n')) {
    const second = await Promise.race([
      new Promise(resolve => { job.onStdoutLine = () => resolve({ stdout: true }); }),
      exited,
      new Promise(resolve => setTimeout(() => resolve({ timeout: true }), 8000)),
    ]);
    if (second?.exited) {
      return { status: second.res?.status ?? 1, stdout: second.res?.stdout ?? '', stderr: second.res?.stderr ?? '' };
    }
  }
  return { status: 0, stdout: job.getStdout(), stderr: '', pid, surfaceId: first.surfaceId };
}

async function handleWorkerDesktopPresent(entry, req) {
  const sendReply = async reply => {
    await guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  try {
    const mode = typeof req.mode === 'string' ? req.mode : (req.room && !req.path ? 'join' : req.path ? 'host' : 'lobby');
    let ctrlReq;
    let argv;
    let waitForStdoutLine = false;
    if (mode === 'join') {
      const room = String(req.room ?? '').trim();
      if (!room) {
        await sendReply({ done: true, status: 2, stderr: 'present: room name required\n' });
        return;
      }
      ctrlReq = { op: 'join', room };
      argv = ['--join', room];
      waitForStdoutLine = true;
    } else if (mode === 'host') {
      const path = req.path;
      if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
        await sendReply({ done: true, status: 2, stderr: 'present: invalid path\n' });
        return;
      }
      const room = typeof req.room === 'string' && req.room.trim() ? req.room.trim() : null;
      const access = typeof req.access === 'string' && req.access.trim() ? req.access.trim() : null;
      ctrlReq = { op: 'host', path, ...(room ? { room } : {}), ...(access ? { access } : {}) };
      argv = ['--host', path];
      if (room) argv.push('--room', room);
      if (access) argv.push('--access', access);
      waitForStdoutLine = true;
    } else {
      ctrlReq = { op: 'lobby' };
      argv = [];
    }

    try {
      const rep = await tryPresentControlRpc(ctrlReq);
      if (rep?.ok) {
        await sendReply({ done: true, status: 0, ...(rep.stdout ? { stdout: rep.stdout + (rep.stdout.endsWith('\n') ? '' : '\n') } : {}) });
      } else {
        await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'present failed'}\n` });
      }
      return;
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    const res = await launchPresentAndAwaitStart(argv, { waitForStdoutLine });
    await sendReply({
      done: true,
      status: res.status,
      ...(res.stdout ? { stdout: res.stdout } : {}),
      ...(res.stderr ? { stderr: res.stderr } : {}),
    });
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `${err?.detail || err?.message || err?.errno || err}\n` });
  }
}

async function handleWorkerDesktopPreview(entry, req) {
  const sendReply = async reply => {
    await guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  try {
    if (req.op === 'open') {
      const path = req.path;
      if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
        await sendReply({ done: true, status: 2, stderr: 'open: invalid path\n' });
        return;
      }
      try {
        const rep = await tryPreviewControlRpc({ op: 'open', path });
        if (rep?.ok) {
          await sendReply({ done: true, status: 0, ...(rep.stdout ? { stdout: rep.stdout } : {}) });
        } else {
          await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'open failed'}\n` });
        }
        return;
      } catch (err) {
        if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      }
      const res = await launchPreviewAndAwaitStart(['--', path]);
      await sendReply({
        done: true,
        status: res.status,
        ...(res.stdout ? { stdout: res.stdout } : {}),
        ...(res.stderr ? { stderr: res.stderr } : {}),
      });
      return;
    }
    if (req.op === 'man') {
      if (req.command != null && (typeof req.command !== 'string' || req.command.includes('\0'))) {
        await sendReply({ done: true, status: 2, stderr: 'man: invalid command\n' });
        return;
      }
      const command = req.command || null;
      try {
        const rep = await tryPreviewControlRpc({ op: 'manual', command });
        if (rep?.ok) {
          await sendReply({ done: true, status: 0 });
        } else {
          await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'man failed'}\n` });
        }
        return;
      } catch (err) {
        if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      }
      const argv = command ? ['--manual', command] : ['--manual'];
      const res = await launchPreviewAndAwaitStart(argv);
      await sendReply({
        done: true,
        status: res.status,
        ...(res.stderr ? { stderr: res.stderr } : {}),
      });
      return;
    }
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `${err?.detail || err?.message || err?.errno || err}\n` });
  }
}

async function handleWorkerDesktopVim(entry, req) {
  const sendReply = async reply => {
    await guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  const path = req?.path;
  if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
    await sendReply({ done: true, status: 2, stderr: 'vim: invalid path\n' });
    return;
  }
  let editorPid = null;
  let canceled = false;
  entry.onCancel = () => {
    canceled = true;
    if (editorPid != null) {
      const job = guiJobs.get(editorPid);
      if (job && job.session === entry.session) job.job.signal(15);
    }
  };
  try {
    editorPid = await guiRequest('gui_start', { program: 'editor', argv: ['--wait', '--', path] });
    const job = guiJobs.get(editorPid);
    if (canceled && job && job.session === entry.session) {
      job.job.signal(15);
    }
    if (job?.done) await job.done;
    await sendReply({ done: true, status: canceled ? 130 : 0 });
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `vim: ${err?.detail || err?.message || err?.errno || err}\n` });
  }
}
async function guiRequest(type, args) {
  guiExecutor ??= await import(asset('/executor-host.js'));
  if (type === 'gui_start_desktop') return startOrRestartDesktop(false);
  if (type === 'gui_restart_desktop') return startOrRestartDesktop(true);
  if (type === 'gui_desktop_action_reply') {
    const entry = desktopActionClients.get(args.id);
    if (!entry || entry.closed) return null;
    if (entry.session !== guiSession()) {
      entry.closed = true;
      desktopActionClients.delete(args.id);
      await guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
      return null;
    }
    const payload = textEncoder.encode(JSON.stringify(args.reply ?? { done: true, status: 0 }) + '\n');
    try {
      await sendSocketBytes(entry.pid, entry.sockId, payload);
    } finally {
      if (args.reply?.done) {
        entry.closed = true;
        desktopActionClients.delete(args.id);
        await guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
      }
    }
    return null;
  }
  if (type === 'gui_terminal_open_tab') {
    guiExecutor ??= await import(asset('/executor-host.js'));
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernel.gui_session_helper(sid);
    const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/terminal.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'terminal control socket peer UID mismatch' };
      const reqLine = textEncoder.encode(JSON.stringify({
        op: 'open_tab',
        argv: Array.isArray(args.argv) && args.argv.length ? args.argv : null,
        cwd: typeof args.cwd === 'string' && args.cwd ? args.cwd : null,
      }) + '\n');
      await sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'terminal control reply too large' };
        buf += textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'terminal control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed terminal control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'terminal open_tab failed' };
      }
      return { ok: true, reused: true, tab: reply.tab };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      const launchArgv = [];
      if (typeof args.cwd === 'string' && args.cwd) launchArgv.push('--cwd', args.cwd);
      if (Array.isArray(args.argv) && args.argv.length) launchArgv.push('--', ...args.argv);
      const spawned = await guiRequest('gui_start', {
        program: 'terminal',
        argv: launchArgv,
        cwd: args.cwd ?? undefined,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_files_open_dir' || type === 'gui_files_refresh' || type === 'gui_files_trigger_upload') {
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernel.gui_session_helper(sid);
    const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const reqObj = type === 'gui_files_open_dir'
      ? { op: 'open_dir', path: String(args.path ?? '/') }
      : type === 'gui_files_trigger_upload'
      ? { op: 'trigger_upload' }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/files.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'files control socket peer UID mismatch' };
      const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'files control reply too large' };
        buf += textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'files control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed files control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'files control request failed' };
      }
      return { ok: true, reused: true };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type === 'gui_files_refresh') return { ok: true, reused: false };
      const launchArgv = type === 'gui_files_open_dir'
        ? ['--dir', String(args.path ?? '/')]
        : ['--upload'];
      const spawned = await guiRequest('gui_start', {
        program: 'files',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_mounts_focus' || type === 'gui_mounts_refresh') {
    const workspace = await guiExecutor.currentWorkspace();
    await guiExecutor.syncMountSession?.(workspace).catch(() => {});
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernel.gui_session_helper(sid);
    const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const tab = typeof args.tab === 'string' && args.tab ? args.tab : null;
    const reqObj = type === 'gui_mounts_focus'
      ? { op: 'focus', ...(tab ? { tab } : {}) }
      : { op: 'refresh', ...(args.reset ? { reset: true } : {}) };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/mounts.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'mounts control socket peer UID mismatch' };
      const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'mounts control reply too large' };
        buf += textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'mounts control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed mounts control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'mounts control request failed' };
      }
      return { ok: true, reused: true, tab: reply.tab ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type === 'gui_mounts_refresh') return { ok: true, reused: false };
      const launchArgv = tab ? ['--tab', tab] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'mounts',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_settings_focus' || type === 'gui_settings_refresh' || type === 'gui_settings_sync_prefs') {
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernel.gui_session_helper(sid);
    const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const section = typeof args.section === 'string' && args.section ? args.section : null;
    const reqObj = type === 'gui_settings_focus'
      ? { op: 'focus', ...(section ? { section } : {}) }
      : type === 'gui_settings_sync_prefs'
      ? {
          op: 'sync_preferences',
          theme: args.theme === 'dark' ? 'dark' : 'light',
          dock_autohide: Boolean(args.dock_autohide),
          fullscreen: Boolean(args.fullscreen),
        }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/settings.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'settings control socket peer UID mismatch' };
      const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'settings control reply too large' };
        buf += textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'settings control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed settings control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'settings control request failed' };
      }
      return { ok: true, reused: true, section: reply.section ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type !== 'gui_settings_focus') return { ok: true, reused: false };
      const launchArgv = section ? ['--section', section] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'settings',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_sysmon_focus' || type === 'gui_sysmon_refresh') {
    await awaitLoginRefresh();
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernel.gui_session_helper(sid);
    const sockOp = a => guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const tab = typeof args?.tab === 'string' && args.tab ? args.tab : null;
    const reqObj = type === 'gui_sysmon_focus'
      ? { op: 'focus', ...(tab ? { tab } : {}) }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/sysmon.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'sysmon control socket peer UID mismatch' };
      const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'sysmon control reply too large' };
        buf += textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'sysmon control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed sysmon control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'sysmon control request failed' };
      }
      return { ok: true, reused: true, tab: reply.tab ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type !== 'gui_sysmon_focus') return { ok: true, reused: false };
      const launchArgv = tab ? ['--tab', tab] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'sysmon',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_user_settings_read') {
    await awaitLoginRefresh();
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    if (!sid) return null;
    const raw = await kernel.gui_read_user_settings(sid);
    try { return raw ? JSON.parse(raw) : null; } catch { return null; }
  }
  if (type === 'gui_user_settings_write') {
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    const theme = args.theme === 'dark' ? 'dark' : 'light';
    const dockAutohide = Boolean(args.dock_autohide);
    await kernel.gui_write_user_settings(sid, theme, dockAutohide);
    return { ok: true, theme, dock_autohide: dockAutohide };
  }
  if (type === 'gui_portal_cloud_access') {
    const reqId = Number(args?.request_id);
    const portal = Number.isInteger(reqId) ? guiPortals.get(reqId) : null;
    if (!portal || portal.surface !== args?.surface_id || !currentPortal(portal)) {
      return { alive: false, cloud_access: false, cloud_session_gen: portalCloudMint.getSessionGen() };
    }
    const expectedSessionGen = Number.isInteger(args?.expected_session_gen)
      ? args.expected_session_gen
      : null;
    const cloudAccess = livePortalCloudAccess(portal, {
      requireSameSessionGen: true,
      expectedSessionGen,
    });
    return { alive: true, cloud_access: cloudAccess, cloud_session_gen: portalCloudMint.getSessionGen() };
  }
  if (type === 'gui_portal_result') {
    const { request_id, surface_id, response } = args;
    if (
      response?.portal === 'mounts' &&
      (response?.outcome?.status === 'granted' || response?.outcome?.status === 'renewed')
    ) {
      throw { errno: 'EACCES', detail: 'grant outcomes must commit atomically through gui_portal_commit' };
    }
    const portal = guiPortals.get(request_id);
    if (!portal || portal.delivering || portal.surface !== surface_id || response?.portal !== portal.kind || !currentPortal(portal)) {
      if (portal && !portal.delivering) {
        retirePortal(portal, true, Boolean(portal.session && portal.session !== guiSession()));
      }
      throw { errno: 'ECANCELED' };
    }
    portal.delivering = true;
    if (portal.vaultGrantToken) {
      vaultHost.revokePortalVaultGrant(portal.vaultGrantToken);
      portal.vaultGrantToken = null;
    }
    // R5 H8→M / R6 M6 & L3: Retain `portal` until `enqueueSeat` actually admits the event so any
    // backoff retry re-evaluates live `binding.cloudAccess` + cloud-session generation and strips
    // remote fields immediately before `kernel.gui_host_event`. If the portal became stale during
    // backoff while its compositor surface is still alive, deliver a sanitized cancellation so the
    // compositor's outstanding request slot never stays stranded (`EBUSY`).
    let deliveredCanceled = false;
    try {
      await guiInput(() => {
        if (!currentPortal(portal)) {
          let surfaceAlive = false;
          try {
            const b = bindingFor(portal.surface);
            surfaceAlive = Boolean(b && b.pid === portal.pid && b.endpoint === portal.endpoint);
          } catch {
            surfaceAlive = false;
          }
          if (!surfaceAlive) throw { errno: 'ECANCELED' };
          deliveredCanceled = true;
          const sessionChanged = Boolean(portal.session && portal.session !== guiSession());
          return {
            op: 'portal_result',
            request_id,
            surface_id,
            response: canceledPortalResponse(portal.kind, sessionChanged, portal.action),
          };
        }
        return {
          op: 'portal_result',
          request_id,
          surface_id,
          response: redactAccountPortalResponse(portal, response),
        };
      });
      if (deliveredCanceled) {
        throw { errno: 'ECANCELED' };
      }
      if (
        portal.kind === 'account'
        && portal.action?.action === 'create_sa_key'
        && response?.outcome?.status === 'sa_key_generated'
        && typeof portal.action.org_slug === 'string' && SAFE_GRANT_SEG_RE.test(portal.action.org_slug)
        && typeof portal.action.sa_id === 'string' && SAFE_GRANT_SEG_RE.test(portal.action.sa_id)
      ) {
        addGuiCloudApiGrant(
          portal.surface,
          portal.session,
          'POST',
          `/api/cloud/orgs/${portal.action.org_slug}/service-accounts/${portal.action.sa_id}/keys`,
          15_000,
        );
      }
    } finally {
      if (guiPortals.get(request_id) === portal) guiPortals.delete(request_id);
    }
    return null;
  }
  if (type === 'gui_portal_commit') {
    const { request_id, surface_id, handle } = args;
    const portal = guiPortals.get(request_id);
    if (!portal || portal.kind !== 'mounts' || !portal.mutating || portal.surface !== surface_id || !currentPortal(portal)) {
      if (portal) retirePortal(portal, true, Boolean(portal.session && portal.session !== guiSession()));
      throw { errno: 'ECANCELED' };
    }
    guiPortals.delete(request_id);
    const action = portal.action;
    const VALID_CONSENT_ERRNOS = new Set([
      'EACCES', 'EPERM', 'ENOENT', 'EEXIST', 'EINVAL', 'EBUSY', 'ECANCELED', 'EIO',
      'ENODEV', 'ENOSYS', 'EOPNOTSUPP', 'ENOTCONN', 'ESTALE', 'E2BIG', 'EAGAIN', 'ETIMEDOUT',
    ]);
    const failOutcome = err => {
      const code = err?.errno === 'ENOTSUP'
        ? 'EOPNOTSUPP'
        : (typeof err?.errno === 'string' && VALID_CONSENT_ERRNOS.has(err.errno) ? err.errno : 'EIO');
      return { status: 'error', errno: code, detail: String(err?.detail ?? err?.message ?? err?.errno ?? err) };
    };
    let outcome;
    try {
      if (action?.cloud && !portal.cloudAccess) {
        outcome = { status: 'error', errno: 'EACCES', detail: 'Cloud access not permitted for this process.' };
      } else {
        const local = await guiExecutor.request('source_session', {}, () => {}, () => {});
        if (!portalMatchesLive(portal) || local.uid !== portal.uid) {
          outcome = { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Choose the folder again.' };
        } else if (action.action === 'pick_host_folder') {
          const res = await guiExecutor.request('source_register_host', {
            loginEpoch: local.loginEpoch,
            handle,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
            save: Boolean(action.save),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: handle?.name || 'Host folder',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'renew_host_folder') {
          await guiExecutor.request('source_renew', {
            source_id: action.source_id,
            loginEpoch: local.loginEpoch,
          }, () => {}, () => {});
          outcome = { status: 'renewed', source_id: action.source_id };
        } else if (action.action === 'register_opfs') {
          const res = await guiExecutor.request('source_register_opfs', {
            loginEpoch: local.loginEpoch,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: 'Browser storage',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'register_helper') {
          const res = await guiExecutor.request('source_register_helper', {
            loginEpoch: local.loginEpoch,
            url: action.url,
            token: action.token,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: 'Local helper',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'register_share') {
          const shareRest = typeof action.address === 'string' && action.address.startsWith('osfs:')
            ? action.address.slice(5)
            : '';
          const dotIdx = shareRest.indexOf('.');
          const shareId = dotIdx >= 0 ? shareRest.slice(0, dotIdx) : shareRest;
          if (shareId && !kernel.local_export_available(shareId) && local.relayUid == null) {
            outcome = {
              status: 'error',
              errno: 'ENOTCONN',
              detail: 'Not found in this tab. Sign in to Cloud with Shared-mount relay enabled to connect across tabs.',
            };
          } else {
            const res = await guiExecutor.request('source_register_share', {
              loginEpoch: local.loginEpoch,
              address: action.address,
              password: action.password,
              writable: Boolean(action.writable),
              execute: Boolean(action.execute),
            }, () => {}, () => {});
            outcome = {
              status: 'granted',
              source_id: res.source_id,
              label: 'Shared directory',
              writable: Boolean(action.writable),
            };
          }
        } else {
          outcome = { status: 'error', errno: 'EOPNOTSUPP', detail: 'Unsupported mount consent action.' };
        }
      }
    } catch (err) {
      outcome = failOutcome(err);
    }
    await guiInput({
      op: 'portal_result',
      request_id,
      surface_id,
      response: { portal: 'mounts', outcome },
    });
    return null;
  }
  if (type === 'gui_mount_transport_ready') {
    mountTransportReady = true;
    return null;
  }
  if (type === 'gui_mount_transport_port') {
    const entry = pendingMountTransports.get(args.id);
    if (!entry) {
      args.port?.postMessage?.({ type: 'close' });
      args.port?.close?.();
      return null;
    }
    if (args.error || !(args.port instanceof MessagePort)) {
      entry.reject({ errno: args.error || 'ENOTCONN' });
      return null;
    }
    entry.resolve(args.port);
    return null;
  }
  if (type === 'overlay_webrtc_port') {
    const entry = pendingOverlayRtc.get(args.id);
    if (!entry) {
      args.port?.postMessage?.({ type: 'close' });
      args.port?.close?.();
      return null;
    }
    if (args.error || !(args.port instanceof MessagePort)) {
      entry.reject({ errno: args.error || 'ENOTCONN' });
      return null;
    }
    entry.resolve(args.port);
    return null;
  }
  if (type === 'overlay_debug_state') {
    return overlayMod ? overlayMod.getOverlayDebugState() : { loaded: false, activeCount: 0, endpoints: [] };
  }
  if (type === 'gui_greeter_status') {
    return kernel.gui_local_lock_status();
  }
  if (type === 'gui_greeter_switch_user') {
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    const prevUid = workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 0;
    const prevGid = workspace?.identity?.gid
      ?? (desktopActionsSrv?.uid === prevUid ? desktopActionsSrv.gid : null)
      ?? (activeDesktopShell?.uid === prevUid ? activeDesktopShell.gid : null)
      ?? login?.current()?.session?.gid
      ?? null;
    const prevUser = workspace?.identity?.user ?? login?.current()?.session?.user ?? null;
    const prevHelperPid = desktopActionsSrv?.uid === prevUid
      ? desktopActionsSrv.pid
      : (activeDesktopShell?.uid === prevUid ? activeDesktopShell.helperPid : null);
    const username = typeof args?.username === 'string' ? args.username.trim() : '';
    const password = typeof args?.password === 'string' ? args.password : '';
    if (!username) throw { errno: 'EINVAL', message: 'Select a local account.' };
    // Codex Additional High 3: Explicitly wipe Worker vault custody BEFORE switching local UID
    // or refreshing the login session so a previous user's vault can never survive user switch!
    await vaultHost.handleRpc('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: true });
    // Phase 4 R2 H11 + R3 R2-H15 + R4 R3-H11: Stop any active outgoing desktop shell BEFORE
    // `gui_local_switch_user` rotates `state.account` so `sid` is still live and authorized
    // across `root <-> homed` AND `homed1 -> homed2` transitions. Never swallow teardown errors
    // when an outgoing shell is active; restore it on auth error.
    let stoppedShellOwner = null;
    if (activeDesktopShell && (!prevUser || username !== prevUser || activeDesktopShell.uid !== prevUid)) {
      const stopTarget = activeDesktopShell.uid === prevUid
        ? {
            uid: prevUid,
            gid: prevGid ?? activeDesktopShell.gid ?? null,
            sid: sid || activeDesktopShell.sid || null,
            helperPid: prevHelperPid ?? activeDesktopShell.helperPid ?? null,
          }
        : activeDesktopShell;
      await stopDesktopShellForOwner(stopTarget, guiExecutor.mountSocketOp);
      stoppedShellOwner = stopTarget;
      activeDesktopShell = null;
    }
    let switched;
    try {
      switched = await kernel.gui_local_switch_user(username, password);
    } catch (err) {
      if (stoppedShellOwner && desktopActive) {
        const restoreIsSystem = stoppedShellOwner.uid === 0;
        const restoreUnit = restoreIsSystem ? 'desktop-shell-root.service' : 'desktop-shell.service';
        try {
          await startAndWaitDesktopShell({
            uid: stoppedShellOwner.uid,
            gid: stoppedShellOwner.gid,
            sid: stoppedShellOwner.sid || sid,
            helperPid: stoppedShellOwner.helperPid,
            startUnit: restoreUnit,
            context: `restore ${restoreUnit} after switch error`,
            mountSocketOp: guiExecutor.mountSocketOp,
          });
        } catch (restoreErr) {
          console.warn(`failed to restore ${restoreUnit} after switch error:`, restoreErr);
        }
      }
      throw err;
    }
    // Tear down the prior UID's apps while `greeter.service` still masks the screen,
    // then stop `greeter.service` and wait for its modal surface to unmap BEFORE
    // relaunching the new UID's Files/Terminal so the compositor never rejects their
    // initial `{"t":"ready"}` DocumentMessage with EACCES.
    await self.kernelRequest('login_refresh', {
      fromServer: false,
      relaunchTerminal: true,
      deferSessionRebind: true,
      skipDesktopShellSync: true,
    });
    // Phase 4 R3 (#1358 #3): Ensure the new login session's VFS namespace and `active_session_id`
    // are initialized (`session_begin`) BEFORE calling `gui_service_control_rpc(false, nextSid, ...)`,
    // which invokes `gui_session_helper(nextSid)`.
    const nextWorkspace = await guiExecutor.currentWorkspace().catch(err => {
      console.warn('currentWorkspace failed during user switch:', err);
      return null;
    });
    const nextSid = nextWorkspace?.id || login?.current()?.session?.id || sid;
    const nextUid = nextWorkspace?.identity?.uid
      ?? login?.current()?.session?.uid
      ?? (Number.isInteger(switched?.uid) ? switched.uid : prevUid);
    const nextGid = nextWorkspace?.identity?.gid
      ?? (Number.isInteger(switched?.gid) ? switched.gid : null);
    if (activeDesktopShell && activeDesktopShell.uid !== nextUid) {
      await stopDesktopShellForOwner(activeDesktopShell, guiExecutor.mountSocketOp);
      activeDesktopShell = null;
    }
    if (desktopActive) {
      if (!activeDesktopShell && (prevUid !== nextUid || stoppedShellOwner)) {
        if (nextUid !== 0) {
          await kernel.ensure_user_session_rpc(nextSid, guiExecutor.mountSocketOp);
          const startUnit = prevUid === nextUid ? 'desktop-shell.service' : 'graphical.target';
          await startAndWaitDesktopShell({
            uid: nextUid,
            gid: nextGid,
            sid: nextSid,
            startUnit,
            context: `start user ${startUnit}`,
            mountSocketOp: guiExecutor.mountSocketOp,
          });
        } else {
          await startAndWaitDesktopShell({
            uid: 0,
            gid: 0,
            sid: nextSid,
            startUnit: 'desktop-shell-root.service',
            context: 'start desktop-shell-root.service',
            mountSocketOp: guiExecutor.mountSocketOp,
          });
        }
      }
    }
    await kernel.gui_service_control_rpc(
      true,
      nextSid,
      JSON.stringify({ op: 'stop', unit: 'greeter.service' }),
      guiExecutor.mountSocketOp,
    );
    await waitForModalClear(2500);
    const rebind = pendingDeferredSessionRebind;
    pendingDeferredSessionRebind = null;
    if (typeof rebind === 'function') {
      await rebind().catch(() => {});
    }
    return switched;
  }
  if (type === 'gui_greeter_start' || type === 'gui_greeter_stop') {
    const workspace = await guiExecutor.currentWorkspace();
    const sid = workspace?.id || login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    if (type === 'gui_greeter_stop') {
      const password = typeof args?.password === 'string' ? args.password : '';
      await kernel.gui_local_unlock_verify(password);
    }
    return kernel.gui_service_control_rpc(
      true,
      sid,
      JSON.stringify({ op: type === 'gui_greeter_start' ? 'start' : 'stop', unit: 'greeter.service' }),
      guiExecutor.mountSocketOp,
    );
  }
  if (type === 'gui_start') {
    // Only this immutable system image can receive the host's explicit seat grant.
    const name = args.program;
    if (!['compositor', 'gui-sample-doc', 'gui-sample-pixel', 'terminal', 'files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app'].includes(name)) throw { errno: 'EINVAL' };
    const compositor = name === 'compositor';
    const workspace = await guiExecutor.currentWorkspace();
    await guiExecutor.syncMountSession?.(workspace).catch(() => {});
    // The host can designate a verified modal client for this login's compositor.
    // Its command line is fixed and the compositor also checks SO_PEERCRED.uid.
    const modal = args.securityRole;
    if (modal != null && (name !== 'gui-sample-doc' || !['lock','greeter'].includes(modal))) throw { errno: 'EINVAL' };
    const shell = args.shellPid == null ? null : guiJobs.get(args.shellPid);
    if (args.shellPid != null && (!compositor || !shell?.modal || shell.session !== guiSession())) throw { errno: 'EPERM' };
    const argv = [name, ...(compositor ? (shell ? ['--shell-pid', String(args.shellPid)] : []) : modal ? ['--role', modal] : args.argv ?? [])];
    const session = guiSession();
    if (!session || workspace.id !== login.current().session.id) throw { errno: 'EACCES' };
    const defaultCwd = args.cwd || login.current()?.session?.home || '/';
    const isCliOnly = Array.isArray(args.argv) && args.argv.includes('--stop-present');
    const loadingId = (!isCliOnly && Object.hasOwn(GUI_APP_LOADING_LABELS, name))
      ? `launch:${++guiLoadingSeq}`
      : null;
    if (loadingId) {
      setGuiLoadingActivity(loadingId, name, GUI_APP_LOADING_LABELS[name], null);
    }
    return new Promise((resolve, reject) => {
      let pid, stderr = '', stdout = '', resolveDone, resolveResult;
      const done = new Promise(r => { resolveDone = r; });
      const result = new Promise(r => { resolveResult = r; });
      let jobEntry = null;
      guiExecutor.exec([{ path: '/usr/bin/' + name, argv }], {
        workspace, cwd: defaultCwd, stdin: '', sudo: compositor || !!modal, guiSystemImage: (compositor || modal) ? name : undefined,
        ...(compositor ? { serviceGrant: { mountNamespace: 'system', devices: ['display','input'] } } : {}),
        ...(shell ? { beforeStart(_pid, image) {
          // Image admission can yield. Only the job originally nominated may receive the seat role.
          if (guiJobs.get(args.shellPid) !== shell || shell.session !== guiSession()) image.resolvedArgv = [name];
        } } : {}),
        onJob(job) {
          if (pid || !job.pids.length) return;
          pid = job.pids[0];
          if (loadingId) {
            const act = guiLoadingActivities.get(loadingId);
            if (act) act.pid = pid;
          }
          jobEntry = {
            job, modal, session, compositor, program: name, done, result,
            getStdout: () => stdout,
            onStdoutLine: null,
          };
          guiJobs.set(pid, jobEntry);
          resolve(pid);
        },
        onStdoutChunk(text) {
          stdout = (stdout + text).slice(-8192);
          if (stdout.includes('\n') && jobEntry?.onStdoutLine) {
            const fn = jobEntry.onStdoutLine;
            jobEntry.onStdoutLine = null;
            fn(stdout);
          }
        },
        onOutput(fd, text) {
          if (fd === 2) stderr = (stderr + text).slice(-2048);
          else if (fd === 1) {
            stdout = (stdout + text).slice(-8192);
            if (stdout.includes('\n') && jobEntry?.onStdoutLine) {
              const fn = jobEntry.onStdoutLine;
              jobEntry.onStdoutLine = null;
              fn(stdout);
            }
          }
        },
      }).then(res => {
        if (loadingId) clearGuiLoadingActivity(loadingId);
        guiJobs.delete(pid);
        const value = { program: name, pid, status: res.status, stderr, stdout: res.stdout || stdout };
        resolveResult(value);
        resolveDone();
        broadcast({ v: VERSION, type: 'event', event: 'gui-exit', value });
        if (!pid) reject({ errno: 'ENOEXEC', detail: stderr || 'GUI process failed to launch' });
      }, error => {
        if (loadingId) clearGuiLoadingActivity(loadingId);
        guiJobs.delete(pid);
        resolveResult({ status: 1, stderr: String(error?.detail ?? error?.message ?? error), stdout });
        resolveDone();
        reject(error);
      });
    });
  }
  if (type === 'gui_stop' || type === 'gui_worker_metrics') {
    const entry = guiJobs.get(args.pid);
    if (!entry || entry.session !== guiSession()) throw { errno: 'ESRCH' };
    if (type === 'gui_stop') { entry.job.signal(9); return; }
    if (!entry.compositor) throw { errno: 'EINVAL' };
    return guiExecutor.guiWorkerMetrics(args.pid, args.start === true);
  }
  if (type === 'gui_close_app') {
    const prog = String(args.program ?? '');
    if (!['preview', 'editor', 'present-app'].includes(prog)) throw { errno: 'EINVAL' };
    const curSession = guiSession();
    const stopping = [];
    for (const entry of guiJobs.values()) {
      if (entry.program === prog && entry.session === curSession) {
        try { entry.job.signal(15); } catch {}
        if (entry.done) stopping.push(entry.done);
      }
    }
    if (stopping.length) {
      await Promise.race([Promise.allSettled(stopping), new Promise(r => setTimeout(r, 1500))]);
    }
    return { ok: true };
  }
  if (type === 'gui_present_open') {
    const reqObj = args.req && typeof args.req === 'object' ? args.req : { op: 'lobby' };
    try {
      const rep = await tryPresentControlRpc(reqObj);
      if (!rep?.ok) throw { errno: 'EIO', detail: rep?.error || 'present request failed' };
      return { ok: true, reused: true, room: rep.room ?? null, stdout: rep.stdout ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    let argv = [];
    let waitForStdoutLine = false;
    if (reqObj.op === 'host' && typeof reqObj.path === 'string') {
      argv = ['--host', reqObj.path];
      if (reqObj.room) argv.push('--room', String(reqObj.room));
      if (reqObj.access) argv.push('--access', String(reqObj.access));
      waitForStdoutLine = true;
    } else if (reqObj.op === 'join' && typeof reqObj.room === 'string') {
      argv = ['--join', reqObj.room];
      waitForStdoutLine = true;
    }
    const res = await launchPresentAndAwaitStart(argv, { waitForStdoutLine });
    if (res.status !== 0) {
      throw { errno: 'EACCES', detail: (res.stderr || 'present failed').trim() };
    }
    return { ok: true, reused: false, pid: res.pid ?? null, stdout: res.stdout || null };
  }
  if (type === 'gui_preview_open') {
    const reqObj = args.req;
    if (!reqObj || typeof reqObj !== 'object' || typeof reqObj.op !== 'string') throw { errno: 'EINVAL' };
    if (args.speaker && reqObj.op === 'open' && typeof reqObj.path === 'string') {
      const pid = await guiRequest('gui_start', { program: 'preview', argv: ['--speaker', '--', reqObj.path] });
      return { ok: true, reused: false, pid };
    }
    try {
      const rep = await tryPreviewControlRpc(reqObj);
      if (!rep?.ok) throw { errno: 'EIO', detail: rep?.error || 'preview request failed' };
      return { ok: true, reused: true, stdout: rep.stdout ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    let argv;
    if (reqObj.op === 'manual') {
      argv = reqObj.command ? ['--manual', String(reqObj.command)] : ['--manual'];
    } else if (reqObj.op === 'open') {
      argv = ['--', String(reqObj.path ?? '')];
    } else {
      throw { errno: 'EINVAL' };
    }
    const res = await launchPreviewAndAwaitStart(argv);
    if (res.status !== 0) {
      throw { errno: 'EACCES', detail: (res.stderr || 'preview failed').trim() };
    }
    return { ok: true, reused: false, pid: res.pid ?? null, stdout: res.stdout || null };
  }
  if (type === 'gui_fullscreen_result') {
    return guiInput({
      op: 'fullscreen_changed',
      surface_id: args.surface_id ?? null,
      active: Boolean(args.active),
      ...(args.error ? { error: String(args.error) } : {}),
    });
  }
  if (type === 'gui_media_event') {
    return guiInput({
      op: 'media_event',
      surface_id: args.surface_id ?? null,
      payload: args.payload,
    });
  }
  if (type === 'gui_session_event') {
    const evJson = String(args.event_json ?? '');
    const sid = args.surface_id ?? null;
    if (sid != null && evJson) {
      try {
        const parsed = JSON.parse(evJson);
        const askId = parsed?.granted?.id;
        if (typeof askId === 'string' && askId) {
          let set = authorizedVoiceStreams.get(sid);
          if (!set) { set = new Set(); authorizedVoiceStreams.set(sid, set); }
          set.add(`voice-${askId}`);
        }
      } catch {}
    }
    return guiInput({
      op: 'session_event',
      surface_id: sid,
      event_json: evJson,
    });
  }
  if (type === 'gui_viewport') return guiInput({ op: 'viewport', bounds: args.bounds, mode: args.mode });
  if (type === 'gui_host_event') {
    if (['picker_result', 'external_drop', 'upload_progress', 'portal_result', 'preview_job_result', 'fullscreen_changed', 'media_event', 'session_event'].includes(args.event?.op)) throw { errno: 'EACCES' };
    return guiInput(args.event);
  }
  if (type === 'gui_pixel_canvas') {
    const binding = bindingFor(args.surface_id);
    guiExecutor.transferGuiCanvas(args.surface_id, args.generation, args.canvas, args.backend, args.decoration);
    guiCanvases.set(args.surface_id, binding);
    return;
  }
  if (type === 'gui_revoke_port') return revokePort(args.surface_id);
  if (type === 'gui_surface_port') {
    const id = args.surface_id, port = args.port;
    const binding = JSON.parse(kernel.gui_surface_binding(BigInt(id)));
    if (binding.pixel || !(port instanceof MessagePort) || guiPorts.has(id)) throw { errno: 'EACCES' };
    guiPorts.set(id, port);
    port.onmessage = ({ data }) => {
      if (guiPorts.get(id) !== port) return;
      try {
        const current = JSON.parse(kernel.gui_surface_binding(BigInt(id)));
        if (current.endpoint !== binding.endpoint || current.pid !== binding.pid) return;
        if (data?.type === 'asset-read') {
          const assetId = data.asset_id;
          const reqId = data.req_id;
          const offset = Number(data.offset ?? 0);
          const length = Number(data.length ?? 0);
          const key = `${id}:${assetId}`;
          const entry = guiRangeAssets.get(key);
          if (!entry || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length <= 0 || length > 1048576 || entry.inFlight >= 4) {
            port.postMessage({ type: 'asset-range', req_id: reqId, error: 'EINVAL' });
            return;
          }
          entry.inFlight++;
          void kernel.gui_read_pinned(BigInt(entry.pin_id), BigInt(offset), length).then(
            part => {
              entry.inFlight = Math.max(0, entry.inFlight - 1);
              if (guiPorts.get(id) !== port) return;
              const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
              const copy = new Uint8Array(bytes.byteLength);
              copy.set(bytes);
              port.postMessage({ type: 'asset-range', req_id: reqId, bytes: copy }, [copy.buffer]);
            },
            err => {
              entry.inFlight = Math.max(0, entry.inFlight - 1);
              if (guiPorts.get(id) !== port) return;
              port.postMessage({ type: 'asset-range', req_id: reqId, error: err?.errno || 'EIO' });
            },
          );
          return;
        }
        if (data?.type !== 'message' || typeof data.text !== 'string') return;
        if (new TextEncoder().encode(data.text).length > 4096) { port.postMessage({ text: 'E2BIG' }); return; }
        void guiInput({ op: 'document_message', surface_id: id, text: data.text })
          .catch(e => port.postMessage({ text: e.errno || 'EIO' }));
      } catch { /* closed socket or stale seat */ }
    };
    return;
  }
  if (type === 'gui_verify_cloud_upload') {
    const surfaceId = args.surface_id;
    const ownerPid = Number(args.owner_pid ?? 0);
    const dest = String(args.dest ?? '');
    if (surfaceId == null || !Number.isInteger(ownerPid) || ownerPid <= 0 || !dest) return false;
    return Boolean(await kernel.gui_verify_cloud_upload(BigInt(surfaceId), ownerPid, dest));
  }
  if (type === 'gui_upload_progress') {
    const { request_id, surface_id, text, done, error } = args;
    const pick = guiPicks.get(request_id);
    if (!pick || pick.surface !== surface_id || !currentPick(pick)) throw { errno: 'ECANCELED' };
    if (!done) pick.streaming = true;
    await guiInput({
      op: 'upload_progress',
      request_id,
      surface_id,
      text: String(text ?? ''),
      done: Boolean(done),
      ...(error != null ? { error: String(error) } : {}),
    });
    if (done) retirePick(pick, false);
    return;
  }
  if (type === 'gui_external_drop') {
    const { surface_id, files } = args;
    if (!Array.isArray(files) || !files.length) return;
    if (guiPicks.size > 0) throw { errno: 'EBUSY', detail: 'An upload is already in progress' };
    const session = guiSession();
    if (!session) throw { errno: 'EACCES' };
    const binding = bindingFor(surface_id);
    const request_id = nextDropRequestId++;
    const pick = {
      session,
      request: request_id,
      surface: surface_id,
      path: '/run/gui/pick-' + request_id,
      pid: binding.pid,
      endpoint: binding.endpoint,
      createdPaths: new Set(),
      cloudDest: null,
    };
    guiPicks.set(request_id, pick);
    if (!currentPick(pick)) {
      guiPicks.delete(request_id);
      throw { errno: 'ECANCELED' };
    }
    try {
      await guiInput({ op: 'external_drop', surface_id, request_id });
    } catch (err) {
      guiPicks.delete(request_id);
      throw err;
    }
    await streamFilesToPick(pick, files);
    return;
  }
  if (type === 'gui_picker_result') {
    const { request_id, surface_id, file, files } = args, pick = guiPicks.get(request_id);
    if (!pick || pick.surface !== surface_id || pick.copying) throw { errno: 'ECANCELED' };
    const list = Array.isArray(files) ? files : (file != null ? [file] : []);
    if (!list.length) {
      retirePick(pick, true);
      return;
    }
    await streamFilesToPick(pick, list);
    return;
  }
  throw { errno: 'EOPNOTSUPP' };
}

function broadcast(message) {
  for (const port of ports) port.postMessage(message);
}

// execve of a pipeline's stages locally inside this instance's LocalProcessTable.
async function execs(args, seat, host) {
  const stages = (args.stages ?? []).map(stage => ({
    path: stage.path,
    local: stage.local,
    runtime: stage.runtime,
    parentPid: stage.parentPid,
    sessionId: stage.sessionId,
    serviceGrant: stage.serviceGrant,
    guiSystemImage: stage.guiSystemImage,
    ...(stage.remote !== undefined ? { remote: stage.remote } : {}),
    argv: stage.argv ?? [],
    env: stage.env ?? [],
    cwd: stage.cwd ?? '/',
    cgroup: stage.cgroup ?? '',
  }));
  const results = JSON.parse(await kernel.execs(JSON.stringify(stages), !!args.sudo, seat ?? '', host));
  if (Array.isArray(results) && results.some(r => r?.ok?.pid != null && kernel.is_service_image(r.ok.pid, 'kubelet'))) {
    await ensureKubeletHostIfNeeded();
  }
  if (Array.isArray(results) && results.some(r => r?.ok?.pid != null && kernel.is_service_image(r.ok.pid, 'netd'))) {
    await ensureNetdHostIfNeeded();
  }
  return results;
}
// execve of one image: a pipeline of one stage.
async function exec(args, seat, host) {
  const [result] = await execs({ stages: [args], sudo: args.sudo }, seat, host);
  if (result.err) throw result.err;
  return result.ok;
}

function failure(error) {
  if (typeof error === 'string') {
    try { return JSON.parse(error); } catch { /* not our envelope */ }
  }
  // Structured cloning an Error keeps its message, but drops errno and detail. The
  // protocol carries a plain record so loader failures survive the worker boundary.
  if (error && typeof error === 'object' && error.errno) {
    return { errno: error.errno, detail: error.detail ?? error.message ?? error.errno,
      ...(error.execCommitted ? { execCommitted: true } : {}) };
  }
  return { errno: 'EIO', detail: String(error?.message ?? error) };
}

async function dispatch(message, host, tab, internal = false) {
  const { type, args = {} } = message;
  if (!internal && ['vfs_open_read', 'vfs_read_stream_chunk', 'vfs_close_read_stream'].includes(type)) {
    const executor = await import(asset('/executor-host.js'));
    const { id } = await executor.currentWorkspace();
    return dispatch({ type, args: { ...args, sessionId: id } }, host, tab, true);
  }
  if (!internal && (type.startsWith('proc_') || type.startsWith('kfd_') ||
      ['sys_mount', 'sys_umount2', 'session_begin', 'session_end', 'set_active_session'].includes(type))) throw { errno: 'EPERM' };
  switch (type) {
    case 'init': return boot();
    case 'version': return kernel.version();
    case 'instance_id': return kernel.instance_id();
    case 'namespace': return kernel.namespace();
    case 'workspace_credentials': return JSON.parse(kernel.workspace_credentials());
    case 'sync_account': {
      // Phase 4 R7 (R6-M24): Guard account mutation against in-flight machine reboot /
      // root lifecycle transitions so `machine_init_action(reboot)` never fails EPERM post-close.
      if (machineRebootInFlight || pendingPowerAction || rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      let prevUid = null;
      try { prevUid = JSON.parse(kernel.workspace_credentials())?.uid ?? null; } catch {}
      const value = JSON.parse(kernel.sync_account(typeof args === 'string' ? args : JSON.stringify(args)));
      if (prevUid !== null && typeof value?.uid === 'number' && value.uid !== prevUid) {
        resetPinnedVarlinkHost();
        clearKernelVolumeKeyMaterial();
        clearStage0CloudEsps();
      }
      await restoreSeatPolicyForAccount();
      return value;
    }
    case 'machine_init_action': {
      const action = args.action ?? args;
      if (action?.op === 'reboot') {
        // Phase 4 R6 (R5-M20): Serialize direct `machine_init_action` reboot against in-flight
        // `machine_reboot`, `system_power_action`, and root lifecycle transitions so a direct
        // reboot can never advance `state.boot` out from under `machine_reboot`.
        if (machineRebootInFlight || pendingPowerAction || rootLifecycleInFlight > 0) {
          throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
        }
        machineRebootInFlight = true;
        try {
          await refreshAuthenticatedBootTrustForReboot();
          return JSON.parse(await kernel.machine_init_action(JSON.stringify(action), host));
        } finally {
          machineRebootInFlight = false;
        }
      }
      return JSON.parse(await kernel.machine_init_action(JSON.stringify(action), host));
    }
    case 'login_session_action': {
      const action = args.action ?? args;
      const value = JSON.parse(await kernel.login_session_action(JSON.stringify(action), host));
      if (action?.op === 'seat_policy' && typeof value?.uid === 'number' && value?.seat_policy) {
        await writeSeatPolicy(value.uid, value.seat_policy.sharing, value.seat_policy.revision);
      }
      return value;
    }
    case 'boot_status': {
      await flushPendingBootAndSecurityState(kernel);
      const status = JSON.parse(kernel.boot_status());
      const base = currentBootStage === 'stage1_recovery' ? { ...status, ...lastBootRes } : status;
      return {
        ...base,
        ...(currentBootStage !== 'stage2' ? { stage: currentBootStage } : {}),
        init_state: localInitState,
        boot_healthy: bootHealthMarked,
        worker_instance_id: kernelId,
        workerInstanceId: kernelId,
      };
    }
    case 'boot_menu_inspect': return JSON.parse(await kernel.boot_menu_inspect());
    case 'set_trust': {
      // H3 / F4: Propagate post-boot dual-signed trust rotation into the running kernel
      // (authorizing against committed IndexedDB trust head when available).
      let trustJson = typeof args?.trustJson === 'string' && args.trustJson ? args.trustJson : null;
      if (typeof indexedDB !== 'undefined') {
        const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
        offlineInstaller ??= createOfflineInstaller();
        const st = await offlineInstaller.getState();
        if (st?.trustRoot?.rawTrustB64) {
          const committedTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
            decodeBase64UrlStrict(st.trustRoot.rawTrustB64),
          );
          if (trustJson && trustJson !== committedTrustJson) {
            throw { errno: 'EPERM', detail: 'set_trust rejected: trustJson does not match committed IndexedDB trust head.' };
          }
          trustJson = committedTrustJson;
        } else if (bootOptsCached?.trustJson) {
          throw { errno: 'EPERM', detail: 'set_trust rejected: no committed IndexedDB trust head to authorize trust replacement.' };
        }
      }
      if (!trustJson) {
        throw { errno: 'EINVAL', detail: 'set_trust requires non-empty trustJson.' };
      }
      if (typeof kernel.set_trust === 'function') {
        kernel.set_trust(trustJson);
      }
      if (typeof kernel.set_allow_unsigned_oci_dev === 'function') {
        kernel.set_allow_unsigned_oci_dev(false);
      }
      bootOptsCached = {
        ...(bootOptsCached ?? {}),
        trustJson,
        allowUnsignedKernel: false,
      };
      return { ok: true };
    }
    case 'boot_cowfs_root': {
      if (machineRebootInFlight || pendingPowerAction || rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or power transition is in progress.' };
      }
      rootLifecycleInFlight++;
      try {
        await refreshAuthenticatedBootTrustForReboot();
        const store = args.store ?? cowfsStore ?? createCowfsStore();
        const callerOpts = args.opts != null
          ? (typeof args.opts === 'string' ? JSON.parse(args.opts) : args.opts)
          : {};
        const mergedOpts = mergeAuthenticatedBootOpts(callerOpts, bootOptsCached);
        const optsJson = Object.keys(mergedOpts).length > 0 ? JSON.stringify(mergedOpts) : undefined;
        const raw = await kernel.boot_cowfs_root(
          store,
          args.profile != null ? (typeof args.profile === 'string' ? args.profile : JSON.stringify(args.profile)) : undefined,
          optsJson,
        );
        lastBootRes = JSON.parse(raw);
        currentBootStage = lastBootRes.stage;
        if (currentBootStage === 'stage1_recovery') await abortUnhealthyOfflineBoot();
        return lastBootRes;
      } finally {
        rootLifecycleInFlight--;
      }
    }
    case 'close_clean_root': {
      if (machineRebootInFlight || pendingPowerAction || rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or power transition is in progress.' };
      }
      rootLifecycleInFlight++;
      try {
        return JSON.parse(await kernel.close_clean_root());
      } finally {
        rootLifecycleInFlight--;
      }
    }
    case 'system_power_action': {
      const action = args.action === 'poweroff' ? 'poweroff' : args.action === 'reboot' ? 'reboot' : null;
      if (!action) throw { errno: 'EINVAL', detail: 'expected action reboot or poweroff' };
      const bootMenu = action === 'reboot' && Boolean(args.bootMenu);
      if (pendingPowerAction) {
        if (pendingPowerAction.timedOut) {
          throw { errno: 'EBUSY', detail: `PID 1 ${pendingPowerAction.action} teardown is still in progress after timeout` };
        }
        if (pendingPowerAction.action !== action) {
          throw { errno: 'EBUSY', detail: `a system ${pendingPowerAction.action} is already in progress` };
        }
        if (bootMenu) {
          pendingPowerAction.bootMenu = true;
          pendingRebootBootMenu = true;
        }
        return pendingPowerAction.promise;
      }
      if (machineRebootInFlight || rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      // Phase 4 R6 (R5-M12) + R7 (R6-M25, R6-L8, R6-M26): Claim `pendingPowerAction` and
      // `rootLifecycleInFlight` synchronously BEFORE any `await`, never create a floating
      // rejected `.finally()` promise, and keep lifecycle guards held on timeout while PID 1
      // teardown is still active.
      if (bootMenu) pendingRebootBootMenu = true;
      else if (action === 'poweroff') pendingRebootBootMenu = false;
      let resolveWait, rejectWait, timer = null;
      const done = new Promise((res, rej) => { resolveWait = res; rejectWait = rej; });
      const tracked = new Promise((res, rej) => {
        done.then(
          val => { if (timer) clearTimeout(timer); res(val); },
          err => { if (timer) clearTimeout(timer); rej(err); },
        );
      });
      tracked.catch(() => {});
      let releasedLifecycle = false;
      const releaseLifecycle = () => {
        if (releasedLifecycle) return;
        releasedLifecycle = true;
        rootLifecycleInFlight--;
      };
      const powerEntry = {
        action,
        bootMenu,
        timedOut: false,
        initPromise: null,
        resolve: resolveWait,
        reject: rejectWait,
        releaseLifecycle,
        promise: tracked,
      };
      pendingPowerAction = powerEntry;
      rootLifecycleInFlight++;
      try {
        guiExecutor ??= await import(asset('/executor-host.js'));
        if (localInitState === 'starting') {
          const startDeadline = Date.now() + 4000;
          while (localInitState === 'starting' && Date.now() < startDeadline) {
            await new Promise(r => setTimeout(r, 25));
          }
        }
        if (pendingPowerAction !== powerEntry) {
          try {
            return await tracked;
          } finally {
            releaseLifecycle();
          }
        }
        if (localInitState === 'starting' && (localInitJob || localInitRunning || localInitPromise)) {
          throw { errno: 'EBUSY', detail: 'PID 1 is still starting; cannot close root storage while /init is active.' };
        }
        if (localInitState === 'running' && localInitJob) {
          powerEntry.initPromise = localInitPromise;
          timer = setTimeout(() => {
            if (pendingPowerAction === powerEntry) {
              const pid1Active = Boolean(localInitRunning || localInitJob || localInitPromise);
              if (pid1Active) {
                powerEntry.timedOut = true;
              } else {
                pendingPowerAction = null;
                pendingRebootBootMenu = false;
                releaseLifecycle();
              }
              rejectWait({ errno: 'ETIMEDOUT', detail: `timed out waiting for PID 1 ${action}` });
            }
          }, POWER_ACTION_TIMEOUT_MS);
          let rpcAcceptedAndExited = false;
          try {
            const rpcRes = await kernel.system_power_control_rpc(action, guiExecutor.mountSocketOp);
            if (rpcRes && rpcRes.status === 'error') {
              throw {
                errno: rpcRes.errno || 'EIO',
                detail: rpcRes.message || `PID 1 rejected ${action}`,
              };
            }
            scheduleKillReconcile();
          } catch (err) {
            const e = failure(err);
            if (e.errno === 'ECONNRESET' || e.errno === 'EPIPE') {
              // PID 1 may have accepted the request and exited immediately before draining its reply.
              await new Promise(r => setTimeout(r, 50));
              if (pendingPowerAction !== powerEntry || !localInitRunning || localInitState === 'stopped') {
                rpcAcceptedAndExited = true;
              }
            }
            if (!rpcAcceptedAndExited) {
              if (timer) clearTimeout(timer);
              if (pendingPowerAction === powerEntry) pendingPowerAction = null;
              pendingRebootBootMenu = false;
              rejectWait(err);
              releaseLifecycle();
              throw err;
            }
          }
          try {
            return await tracked;
          } finally {
            if (!powerEntry.timedOut || (!localInitRunning && !localInitJob && !localInitPromise)) {
              if (pendingPowerAction === powerEntry) pendingPowerAction = null;
              releaseLifecycle();
            }
          }
        }
        // Fallback when PID 1 is not running (e.g., Stage 0 / recovery / already stopped): flush & close root directly.
        const closed = JSON.parse(await kernel.close_clean_root());
        if (closed?.clean === false || closed?.shutdown?.clean === false) {
          pendingRebootBootMenu = false;
          const err = { errno: 'EIO', detail: 'Root volume did not close cleanly.' };
          if (pendingPowerAction === powerEntry) pendingPowerAction = null;
          rejectWait(err);
          releaseLifecycle();
          throw err;
        }
        const effectiveBootMenu = action === 'reboot' && Boolean(powerEntry.bootMenu || closed?.reboot_menu || pendingRebootBootMenu);
        pendingRebootBootMenu = false;
        desktopActive = false;
        activeDesktopShell = null;
        stopLingeringGuiJobs();
        if (action === 'poweroff') {
          resetPinnedVarlinkHost();
          zeroizeVaultCustody({ broadcastType: 'vault-locked' });
          broadcast({ v: VERSION, type: 'event', event: 'system-poweroff', value: { clean: true } });
        } else {
          resetPinnedVarlinkHost();
          clearKernelVolumeKeyMaterial();
        }
        stage1CrypttabBroker.cancelAll('power_action');
        clearStage0CloudEsps();
        const result = { ok: true, action, bootMenu: effectiveBootMenu, clean: true, closed };
        if (pendingPowerAction === powerEntry) pendingPowerAction = null;
        resolveWait(result);
        releaseLifecycle();
        return result;
      } catch (err) {
        if (timer) clearTimeout(timer);
        const keepLockedForActivePid1 = Boolean(
          powerEntry.timedOut && (localInitRunning || localInitJob || localInitPromise),
        );
        if (!keepLockedForActivePid1) {
          if (pendingPowerAction === powerEntry) pendingPowerAction = null;
          pendingRebootBootMenu = false;
          rejectWait(err);
          releaseLifecycle();
        }
        throw err;
      }
    }
    case 'flush_root': return JSON.parse(await kernel.flush_root());
    case 'flush_pending_cloud_revocations': return JSON.parse(await kernel.flush_pending_cloud_revocations());
    case 'cloud_status': return JSON.parse(kernel.cloud_status());
    case 'cloud_sign_in': {
      const prevCloud = stage0CloudStatus();
      const nextCloudUser = String(args.cloudUser ?? '');
      const nextCloudUid = Number(args.cloudUid ?? 0);
      if (
        prevCloud?.signed_in === true
        && (prevCloud.cloud_uid !== nextCloudUid || prevCloud.cloud_user !== nextCloudUser)
      ) {
        clearKernelVolumeKeyMaterial();
      }
      // Phase 2 R8 (#1094) hardening: unconditionally bump/reset portal cloud session state before
      // awaiting `kernel.cloud_sign_in` to close the narrow same-UID concurrent sign-out race.
      resetPortalCloudSessionState({ retireAccountPortals: false });
      kernelCloudSignInSeq += 1;
      lastKernelCloudSignInUid = nextCloudUid;
      lastKernelCloudSignInScope = null;
      const res = JSON.parse(await kernel.cloud_sign_in(
        nextCloudUser,
        nextCloudUid,
        Number(args.cloudGid ?? 0),
        JSON.stringify(args.cloudGroups ?? []),
        args.scope != null ? (typeof args.scope === 'string' ? args.scope : JSON.stringify(args.scope)) : undefined,
      ));
      resetPortalCloudSessionState({ retireAccountPortals: false });
      // Codex Finding #27: drive `cloud-online.target` / scoped `cloud.mount` + `devattach@*` through PID 1.
      if (res?.signed_in) {
        await driveCloudOnlineTarget('start', res.scope ?? null);
      }
      return res;
    }
    case 'cloud_sign_out': {
      // H17 + B1 + R5 H6: Capture any currently authorized `cloud_sign_out` account portal before
      // bumping `cloud_session_gen`, so `POST /api/cloud-auth/logout` can confirm live authorization
      // right before `kernel.cloud_sign_out()` and verify no newer sign-in/switch occurred.
      let eligibleSignOutPortals = [];
      for (const p of guiPortals.values()) {
        if (
          p.kind === 'account'
          && p.action?.action === 'cloud_sign_out'
          && livePortalCloudAccess(p, { requireSameSessionGen: true })
        ) {
          eligibleSignOutPortals.push(p);
        }
      }
      stage1CrypttabBroker.cancelAll('cloud_sign_out');
      resetPortalCloudSessionState({ retireAccountPortals: true });
      const signOutSessionGen = portalCloudMint.getSessionGen();
      // Zeroize any unlocked PQC secret bundle immediately on cloud logout and notify sibling tabs (H5),
      // EXCEPT when invoked for a remote BroadcastChannel invalidation (Codex New High 1: no feedback loop).
      // R6 H3 (#1081) + R7 H3 (#1087/#1088): Skip teardown stages if a newer sign-in already bumped
      // `portalCloudMint`'s generation; otherwise re-verify `binding.cloudAccess` right before
      // `kernel.cloud_sign_out()`, advance `portalCloudMint` once on completion, and stamp
      // `selfSignOutGen` to that exact post-`invalidate()` generation.
      let invalidated = false;
      let ranKernelSignOut = false;
      try {
        const res = await executeKernelCloudSignOut({
          args,
          zeroizeVaultCustody,
          getCloudStatus: () => (kernel ? JSON.parse(kernel.cloud_status()) : null),
          driveCloudOnlineTarget: async (action) => {
            if (portalCloudMint.getSessionGen() !== signOutSessionGen) return;
            return await driveCloudOnlineTarget(action);
          },
          cloudSignOut: async () => {
            if (portalCloudMint.getSessionGen() !== signOutSessionGen) {
              eligibleSignOutPortals = [];
              return kernel ? JSON.parse(kernel.cloud_status()) : null;
            }
            eligibleSignOutPortals = eligibleSignOutPortals.filter(
              p => livePortalCloudAccess(p, { requireSameSessionGen: false }),
            );
            ranKernelSignOut = true;
            return JSON.parse(await kernel.cloud_sign_out());
          },
        });
        const unchanged = portalCloudMint.getSessionGen() === signOutSessionGen;
        const postGen = (unchanged || ranKernelSignOut) ? portalCloudMint.invalidate() : null;
        invalidated = true;
        if (unchanged && ranKernelSignOut) {
          for (const p of eligibleSignOutPortals) {
            p.selfSignOutGen = postGen;
          }
        }
        return {
          ...(res && typeof res === 'object' ? res : {}),
          cloud_session_gen: unchanged && ranKernelSignOut ? postGen : null,
        };
      } finally {
        if (!invalidated) portalCloudMint.invalidate();
      }
    }
    case 'revoke_cloud_tokens_only': {
      stage1CrypttabBroker.cancelAll('cloud_tokens_revoked');
      resetPortalCloudSessionState({ retireAccountPortals: true });
      zeroizeVaultCustody({ broadcastType: 'vault-logout' });
      try {
        return JSON.parse(await kernel.revoke_cloud_tokens_only());
      } finally {
        portalCloudMint.invalidate();
      }
    }
    case 'portal_cloud_api': {
      // B2 & B3: Dispatch AccountPortal Cloud API requests strictly inside the kernel Worker
      // using the live surface PID's scoped `X-Process-Token` + `X-OS-Instance` and atomic
      // `X-OS-Expected-Uid` binding (never leaking raw process tokens to page JS or falling back
      // to uncredentialed browser-cookie scope).
      const reqId = args?.portalRequest;
      const portal = Number.isInteger(reqId) ? guiPortals.get(reqId) : null;
      if (!portal || portal.kind !== 'account' || !portal.cloudAccess || !currentPortal(portal)) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Permission denied.' }) };
      }
      const method = typeof args?.method === 'string' ? args.method : '';
      const path = typeof args?.path === 'string' ? args.path : '';
      const bodyJson = args?.bodyJson === undefined || args?.bodyJson === null ? null : args.bodyJson;
      const expectedUid = args?.expectedUid === undefined || args?.expectedUid === null ? null : args.expectedUid;
      const pAct = portal.action;
      const matchesCloudApi = pAct?.action === 'cloud_api'
        && pAct.method === method
        && pAct.path === path
        && (pAct.body_json ?? null) === bodyJson
        && (pAct.expected_uid ?? null) === expectedUid;
      const matchesRewrapList = pAct?.action === 'rewrap_publisher_key'
        && method === 'GET'
        && bodyJson === null
        && expectedUid === null
        && typeof pAct.org_slug === 'string'
        && pAct.org_slug.length > 0
        && path === `/api/cloud/orgs/${encodeURIComponent(pAct.org_slug.trim())}/publisher-keys`;
      if (!matchesCloudApi && !matchesRewrapList) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Portal request mismatch.' }) };
      }
      const MAX_PATH_BYTES = 1024;
      const MAX_REQ_BYTES = 256 * 1024;
      const MAX_RESP_BYTES = 512 * 1024;
      const enc = new TextEncoder();
      const qIdx = path.indexOf('?');
      const pathname = qIdx >= 0 ? path.slice(0, qIdx) : path;
      const isVolumePortalPath = pathname === '/api/volumes/members-keys'
        || /^\/api\/volumes\/[A-Za-z0-9._-]{1,128}\/dek-requests(?:\/[A-Za-z0-9._-]{1,128}(?:\/(?:approve|deny))?)?$/.test(pathname);
      const pathOk = typeof path === 'string'
        && path.startsWith('/')
        && enc.encode(path).length <= MAX_PATH_BYTES
        && !/[\x00-\x20\x7f\\#]/.test(path)
        && !pathname.includes('..')
        && !pathname.includes('//')
        && !/%(2e|2f|5c|00)/i.test(pathname)
        && (
          pathname === '/api/cloud'
          || pathname.startsWith('/api/cloud/')
          || isVolumePortalPath
        );
      // Phase 3 R3-H19 + R4-H11: `/api/volumes/*` portal routes require unstripped
      // `ServiceMintKind::Volumes`. `/api/cloud/*` (including sysroot `DELETE`/`PATCH` and
      // `PUT .../posix`) stays on `cloud_control` to match `/dev/cloud-ctl` (`#1180`/`#1189`):
      // eligible desktop sessions strip only `volumes`/`volume_ids` while keeping standalone
      // `ro_volume_ids` intact across `RemoteScope::attenuate`/`contains` and Worker
      // `sysroot_forced_ro`/`require_iam`, blocking RO ESP mutations without breaking create+delete
      // of scratch sysroots outside `volume_ids` or triggering single-PID token displacement.
      const mintKind = isVolumePortalPath ? 'volumes' : 'cloud_control';
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || !pathOk) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid Cloud API method or path.' }) };
      }
      if (method === 'GET' && bodyJson !== null) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'GET requests cannot carry a body.' }) };
      }
      if (bodyJson !== null && (typeof bodyJson !== 'string' || bodyJson.includes('\0') || enc.encode(bodyJson).length > MAX_REQ_BYTES)) {
        return { http_status: 413, body_json: JSON.stringify({ error: 'Cloud API request body is invalid or exceeds limit.' }) };
      }
      if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid expected_uid on Cloud API request.' }) };
      }
      const readBounded = async response => {
        if (response?.body && typeof response.body.getReader === 'function') {
          const reader = response.body.getReader();
          const chunks = [];
          let total = 0;
          try {
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength) {
                total += value.byteLength;
                if (total > MAX_RESP_BYTES) {
                  await reader.cancel().catch(() => {});
                  return { tooLarge: true, text: '' };
                }
                chunks.push(value);
              }
            }
          } finally {
            try { reader.releaseLock(); } catch {}
          }
          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            merged.set(c, off);
            off += c.byteLength;
          }
          return { tooLarge: false, text: new TextDecoder().decode(merged) };
        }
        const raw = await response.text();
        if (enc.encode(raw).length > MAX_RESP_BYTES) {
          return { tooLarge: true, text: '' };
        }
        return { tooLarge: false, text: raw };
      };
      try {
        const startCloudGen = portalCloudMint.getSessionGen();
        const portalCloudStillValid = () => (
          currentPortal(portal)
          && Boolean(portal.cloudAccess)
          && portal.cloudSessionGen === startCloudGen
          && portalCloudMint.getSessionGen() === startCloudGen
        );
        let failedToken = null;
        for (let attempt = 0; attempt < 2; attempt++) {
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          const minted = await coalescePortalCloudMint(
            portal.pid >>> 0,
            expectedUid,
            attempt > 0,
            failedToken,
            startCloudGen,
            mintKind,
          );
          // H17: Re-verify live portal, cloudAccess, and session generation AFTER awaiting mint
          // and immediately BEFORE dispatching `fetch`.
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          if (!minted || minted.ok !== true) {
            const st = Number.isInteger(minted?.status) ? minted.status : 403;
            return {
              http_status: st,
              body_json: JSON.stringify({ error: minted?.error || 'Permission denied.' }),
            };
          }
          const beforeUid = Number.isInteger(minted.uid) ? minted.uid : null;
          const reqHeaders = {
            Accept: 'application/json',
            'X-Process-Token': minted.token,
            'X-OS-Instance': minted.instance_id,
          };
          if (expectedUid !== null) {
            reqHeaders['X-OS-Expected-Uid'] = String(expectedUid);
          }
          const fetchOpts = {
            method,
            credentials: 'same-origin',
            redirect: 'error',
            cache: 'no-store',
            headers: reqHeaders,
          };
          if (bodyJson !== null) {
            reqHeaders['Content-Type'] = 'application/json';
            fetchOpts.body = bodyJson;
          }
          const resp = await fetch(path, fetchOpts);
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          if (resp.status >= 300 && resp.status < 400) {
            return { http_status: 502, body_json: JSON.stringify({ error: 'Upstream Cloud API redirect rejected.' }) };
          }
          const read = await readBounded(resp);
          if (read.tooLarge) {
            return { http_status: 502, body_json: JSON.stringify({ error: 'Upstream response exceeded Cloud API portal limit.' }) };
          }
          let afterCloud = null;
          try { afterCloud = JSON.parse(kernel.cloud_status()); } catch {}
          const afterUid = afterCloud?.signed_in && typeof afterCloud.cloud_uid === 'number'
            ? afterCloud.cloud_uid
            : null;
          if (
            !portalCloudStillValid()
            || (expectedUid !== null && afterUid !== expectedUid)
            || (expectedUid === null && beforeUid !== null && afterUid !== beforeUid)
          ) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          const trimmed = read.text.trim();
          let outBody = trimmed ? read.text : '{}';
          let httpStatus = resp.status;
          let parsedErr = null;
          try {
            const p = JSON.parse(outBody);
            if (typeof p?.error === 'string') parsedErr = p.error;
          } catch {
            if (httpStatus >= 200 && httpStatus < 300) {
              httpStatus = 502;
              outBody = JSON.stringify({ error: 'Upstream Cloud API returned malformed JSON.' });
            } else {
              outBody = JSON.stringify({ error: read.text.slice(0, 512) || `HTTP ${httpStatus}` });
            }
          }
          if (
            attempt === 0
            && httpStatus === 401
            && parsedErr
            && /policy epoch is stale|invalid or expired service credential/i.test(parsedErr)
          ) {
            failedToken = minted.token;
            continue;
          }
          return { http_status: httpStatus, body_json: outBody };
        }
        return { http_status: 401, body_json: JSON.stringify({ error: 'Service credential policy epoch is stale.' }) };
      } catch (err) {
        return { http_status: 502, body_json: JSON.stringify({ error: String(err?.message ?? err ?? 'Cloud API request failed.') }) };
      }
    }
    case 'portal_verify_catalog': {
      // Phase 3 (#134): Fetch catalog items + independent trust anchors (`/api/cloud/trust/publisher-pins`
      // and `/api/cloud/trust/delegations`) strictly inside the Worker using the live portal's scoped
      // `X-Process-Token` + `X-OS-Instance` + `X-OS-Expected-Uid` (`redirect: 'error'`), then verify
      // BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` via lazy compile-time-pinned `dist/pqc_verify_bg.wasm`.
      // Never trusts raw pubkeys embedded in catalog metadata!
      const reqId = args?.portalRequest;
      const portal = Number.isInteger(reqId) ? guiPortals.get(reqId) : null;
      if (!portal || portal.kind !== 'account' || !portal.cloudAccess || !currentPortal(portal)) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Permission denied.' }) };
      }
      const pAct = portal.action;
      const scope = args?.scope === undefined || args?.scope === null || args?.scope === '' ? null : String(args.scope);
      const kind = args?.kind === undefined || args?.kind === null || args?.kind === '' ? null : String(args.kind);
      const org = args?.org === undefined || args?.org === null || args?.org === '' ? null : String(args.org);
      const targetScopeOrg = args?.targetScopeOrg === undefined || args?.targetScopeOrg === null || args?.targetScopeOrg === ''
        ? null
        : String(args.targetScopeOrg);
      const includeRevoked = Boolean(args?.includeRevoked);
      const expectedUid = args?.expectedUid === undefined || args?.expectedUid === null ? null : args.expectedUid;
      if (
        pAct?.action !== 'verify_catalog'
        || (pAct.scope ?? null) !== scope
        || (pAct.kind ?? null) !== kind
        || (pAct.org ?? null) !== org
        || (pAct.target_scope_org ?? null) !== targetScopeOrg
        || Boolean(pAct.include_revoked) !== includeRevoked
        || (pAct.expected_uid ?? null) !== expectedUid
      ) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Portal request mismatch.' }) };
      }
      if (scope !== null && !['official_public', 'private', 'org'].includes(scope)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid catalog scope filter.' }) };
      }
      if (kind !== null && !['rootfs', 'boot', 'sysext', 'confext', 'home'].includes(kind)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid DDI kind filter.' }) };
      }
      if (org !== null && (!/^[A-Za-z0-9._-]{1,64}$/.test(org) || org === '.' || org === '..')) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid organization slug filter.' }) };
      }
      if (targetScopeOrg !== null && (!/^[A-Za-z0-9._-]{1,64}$/.test(targetScopeOrg) || targetScopeOrg === '.' || targetScopeOrg === '..')) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid target_scope_org slug.' }) };
      }
      if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid expected_uid.' }) };
      }
      const startCloudGen = portalCloudMint.getSessionGen();
      const portalCloudStillValid = () => (
        currentPortal(portal)
        && Boolean(portal.cloudAccess)
        && portal.cloudSessionGen === startCloudGen
        && portalCloudMint.getSessionGen() === startCloudGen
      );
      const enc = new TextEncoder();
      const readTextMax = async (response, maxBytes) => {
        if (response?.body && typeof response.body.getReader === 'function') {
          const reader = response.body.getReader();
          const chunks = [];
          let total = 0;
          try {
            for (;;) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength) {
                total += value.byteLength;
                if (total > maxBytes) {
                  await reader.cancel().catch(() => {});
                  return { tooLarge: true, text: '' };
                }
                chunks.push(value);
              }
            }
          } finally {
            try { reader.releaseLock(); } catch {}
          }
          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
          return { tooLarge: false, text: new TextDecoder().decode(merged) };
        }
        const raw = await response.text();
        if (enc.encode(raw).length > maxBytes) return { tooLarge: true, text: '' };
        return { tooLarge: false, text: raw };
      };
      const scopedGet = async (urlPath, maxBytes = 2 * 1024 * 1024) => {
        let failedToken = null;
        for (let attempt = 0; attempt < 2; attempt++) {
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          const minted = await coalescePortalCloudMint(portal.pid >>> 0, expectedUid, attempt > 0, failedToken, startCloudGen);
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          if (!minted || minted.ok !== true) {
            return { status: Number.isInteger(minted?.status) ? minted.status : 403, data: { error: minted?.error || 'Permission denied.' } };
          }
          const headers = {
            Accept: 'application/json',
            'X-Process-Token': minted.token,
            'X-OS-Instance': minted.instance_id,
            ...(expectedUid !== null ? { 'X-OS-Expected-Uid': String(expectedUid) } : {}),
          };
          const resp = await fetch(urlPath, { method: 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store', headers });
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          if (resp.status >= 300 && resp.status < 400) return { status: 502, data: { error: 'Upstream redirect rejected.' } };
          const bodyRead = await readTextMax(resp, maxBytes);
          if (bodyRead.tooLarge) return { status: 502, data: { error: 'Upstream catalog response exceeded Worker limit.' } };
          let parsed = {};
          try { parsed = bodyRead.text.trim() ? JSON.parse(bodyRead.text) : {}; } catch {
            return { status: resp.ok ? 502 : resp.status, data: { error: resp.ok ? 'Malformed JSON from server.' : `HTTP ${resp.status}` } };
          }
          if (attempt === 0 && resp.status === 401 && typeof parsed?.error === 'string' && /policy epoch is stale|invalid or expired service credential/i.test(parsed.error)) {
            failedToken = minted.token;
            continue;
          }
          return { status: resp.status, data: parsed };
        }
        return { status: 401, data: { error: 'Service credential policy epoch is stale.' } };
      };
      const ctEqStr = (a, b) => {
        if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
        return diff === 0;
      };
      const hexFromBytes = bytes => {
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
        return s;
      };
      const u32Be = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; };
      const u64Be = n => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), false); return b; };
      const HEX96_RE = /^[a-f0-9]{96}$/;
      const ALLOWED_MANIFEST_KEYS = new Set([
        'schema_version', 'publisher', 'scope', 'kind', 'slug', 'version',
        'publisher_key_id', 'key_epoch', 'root_digest_sha384', 'encryption_mode',
        'oci_ref', 'volume_id', 'tenant', 'description', 'architecture', 'size_bytes', 'created_at',
      ]);
      const ALLOWED_DEL_KEYS = new Set([
        'version', 'delegation_id', 'scope', 'publisher', 'publisher_key_id', 'key_epoch',
        'ml_dsa_87_pk_b64', 'dsa_kid_hex', 'slh_dsa_sha2_256s_pk_b64', 'slh_kid_hex',
        'not_before', 'expires_at', 'revocation_seq',
      ]);
      try {
        const qs = new URLSearchParams();
        if (scope) qs.set('scope', scope);
        if (kind) qs.set('kind', kind);
        if (org) qs.set('org', org);
        if (includeRevoked) qs.set('include_revoked', '1');
        const catPath = qs.toString() ? `/api/cloud/catalog?${qs.toString()}` : '/api/cloud/catalog';
        const catRes = await scopedGet(catPath, 24 * 1024 * 1024);
        if (catRes.status < 200 || catRes.status >= 300) {
          return { http_status: catRes.status, body_json: JSON.stringify(catRes.data) };
        }
        const rawItems = Array.isArray(catRes.data?.items) ? catRes.data.items : [];
        const VALID_SCOPES = new Set(['official_public', 'private', 'org']);
        const VALID_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);
        const ORG_SEG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
        const parseOptLocator = v => {
          if (v === undefined || v === null) return { ok: true, value: null };
          if (typeof v !== 'string' || v.length === 0) return { ok: false, value: null };
          return { ok: true, value: v };
        };
        const canonicalIdForManifest = m => {
          if (!m || typeof m !== 'object' || typeof m.slug !== 'string' || !m.slug || typeof m.version !== 'string' || !m.version) {
            return null;
          }
          if (m.scope === 'official_public') {
            return m.publisher === 'root' ? `ddi:official_public:${m.slug}:${m.version}` : null;
          }
          if ((m.scope === 'private' || m.scope === 'org') && typeof m.publisher === 'string' && m.publisher.startsWith('org:')) {
            const seg = m.publisher.slice(4);
            return ORG_SEG_RE.test(seg) ? `ddi:${seg}:${m.slug}:${m.version}` : null;
          }
          return null;
        };

        // Phase 3 R2 H14: Keep publisher pins strictly partitioned by `scope_org_id` — NEVER
        // pool personal pins and arbitrary organization pins together into one flat array!
        const pinsByScopeOrg = new Map();
        const pinFetchErrors = new Map();
        const uniquePinIds = new Set();
        const storeScopedPins = (expectedScopeOrgId, res) => {
          if (res.status < 200 || res.status >= 300) {
            if (expectedScopeOrgId) {
              pinFetchErrors.set(
                expectedScopeOrgId,
                `Failed to load publisher pins for '${expectedScopeOrgId}' (HTTP ${res.status}).`,
              );
            }
            return;
          }
          const respScope = typeof res.data?.scope_org_id === 'string' && res.data.scope_org_id.startsWith('org:')
            ? res.data.scope_org_id
            : null;
          if (expectedScopeOrgId && respScope && respScope !== expectedScopeOrgId) {
            pinFetchErrors.set(
              expectedScopeOrgId,
              `Server returned publisher pins for unexpected scope_org_id '${respScope}'.`,
            );
            return;
          }
          const scopeKey = expectedScopeOrgId || respScope;
          if (!scopeKey) return;
          const bucket = pinsByScopeOrg.get(scopeKey) ?? [];
          const seenInBucket = new Set(bucket.map(p => p.id));
          if (Array.isArray(res.data?.pins)) {
            for (const p of res.data.pins) {
              if (
                p && typeof p === 'object'
                && p.revoked_at == null
                && p.scope_org_id === scopeKey
                && typeof p.subject_org_id === 'string'
                && typeof p.publisher_key_id === 'string'
                && !seenInBucket.has(p.id)
              ) {
                seenInBucket.add(p.id);
                uniquePinIds.add(`${scopeKey}:${p.id}`);
                bucket.push(p);
              }
            }
          }
          pinsByScopeOrg.set(scopeKey, bucket);
        };

        let needDelegations = scope === 'official_public';
        let needPersonalPins = false;
        const orgSlugsToFetch = new Set();
        // Phase 3 R3 H15: When caller provides explicit consuming workspace `targetScopeOrg`,
        // fetch and enforce pins strictly for `org:<targetScopeOrg>` (independent of browse filter `org`).
        if (targetScopeOrg !== null) {
          orgSlugsToFetch.add(targetScopeOrg);
        } else if (org !== null) {
          orgSlugsToFetch.add(org);
        } else {
          for (const it of rawItems) {
            if (it?.scope === 'official_public') {
              needDelegations = true;
            } else if (it?.scope === 'private') {
              needPersonalPins = true;
              if (typeof it.publisher_org_id === 'string' && it.publisher_org_id.startsWith('org:')) {
                const s = it.publisher_org_id.slice(4);
                if (ORG_SEG_RE.test(s)) orgSlugsToFetch.add(s);
              }
            } else if (it?.scope === 'org' && typeof it.publisher_org_id === 'string' && it.publisher_org_id.startsWith('org:')) {
              const s = it.publisher_org_id.slice(4);
              if (ORG_SEG_RE.test(s) && !s.startsWith('personal-')) orgSlugsToFetch.add(s);
            }
          }
          if (rawItems.length === 0) needPersonalPins = true;
        }
        for (const it of rawItems) {
          if (it?.scope === 'official_public') needDelegations = true;
        }
        if (needPersonalPins) {
          try {
            const personalPinsRes = await scopedGet('/api/cloud/trust/publisher-pins');
            if (personalPinsRes.status === 409) return { http_status: 409, body_json: JSON.stringify(personalPinsRes.data) };
            storeScopedPins(null, personalPinsRes);
          } catch { /* fail closed: missing personal pin bucket leaves private items unpinned */ }
        }
        for (const s of orgSlugsToFetch) {
          const scopeKey = `org:${s}`;
          if (pinsByScopeOrg.has(scopeKey)) continue;
          try {
            const oPins = await scopedGet(`/api/cloud/trust/publisher-pins?scope_org=${encodeURIComponent(s)}`);
            if (oPins.status === 409) return { http_status: 409, body_json: JSON.stringify(oPins.data) };
            storeScopedPins(scopeKey, oPins);
          } catch (err) {
            pinFetchErrors.set(scopeKey, `Failed to load publisher pins for '${scopeKey}': ${String(err?.message ?? err)}`);
          }
        }

        // Phase 3 R2 H16 + R3 H17: Fail closed on ANY non-2xx (including 503) / network / parse /
        // malformed active trust snapshot from `/api/cloud/trust/delegations` (require non-null
        // `anchor_trust_sha384`, `pinned_trust_sha384`, `trust_sha384`, `trust_epoch`, `revoked_keys`,
        // `min_delegation_revocation_seq`, `revoked_delegations`, `rotations`, `delegations`).
        let delData = null;
        let delFetchErr = null;
        if (needDelegations || rawItems.length === 0) {
          try {
            const dRes = await scopedGet('/api/cloud/trust/delegations');
            if (dRes.status === 409) return { http_status: 409, body_json: JSON.stringify(dRes.data) };
            if (dRes.status >= 200 && dRes.status < 300) {
              const dd = dRes.data;
              const isValidRotationEntry = r => Boolean(
                r && typeof r === 'object' && !Array.isArray(r)
                && typeof r.payload_b64 === 'string' && r.payload_b64.length > 0
                && r.signature && typeof r.signature === 'object' && !Array.isArray(r.signature),
              );
              if (
                !dd || typeof dd !== 'object' || Array.isArray(dd)
                || typeof dd.anchor_trust_sha384 !== 'string' || !HEX96_RE.test(dd.anchor_trust_sha384)
                || typeof dd.pinned_trust_sha384 !== 'string' || !HEX96_RE.test(dd.pinned_trust_sha384)
                || typeof dd.trust_sha384 !== 'string' || !HEX96_RE.test(dd.trust_sha384)
                || !Number.isSafeInteger(dd.trust_epoch) || dd.trust_epoch < 1
                || !Array.isArray(dd.revoked_keys)
                || !dd.revoked_keys.every(k => typeof k === 'string' && HEX96_RE.test(k))
                || !Number.isSafeInteger(dd.min_delegation_revocation_seq) || dd.min_delegation_revocation_seq < 0
                || !Array.isArray(dd.revoked_delegations)
                || !dd.revoked_delegations.every(id => typeof id === 'string' && id.length > 0 && id.length <= 128)
                || !Array.isArray(dd.rotations) || !dd.rotations.every(isValidRotationEntry)
                || !Array.isArray(dd.delegations)
              ) {
                delFetchErr = 'Malformed /api/cloud/trust/delegations active trust snapshot.';
              } else {
                delData = dd;
              }
            } else {
              delFetchErr = `Failed to load cold-root delegation revocation state (HTTP ${dRes.status}${dRes.data?.error ? `: ${dRes.data.error}` : ''}).`;
            }
          } catch (err) {
            delFetchErr = `Failed to load cold-root delegation revocation state: ${String(err?.message ?? err)}`;
          }
        }
        // Anchor official_public strictly to the Worker's own locally authenticated trustJson!
        const localTrustJson = typeof bootOptsCached?.trustJson === 'string' && bootOptsCached.trustJson ? bootOptsCached.trustJson : null;
        const localTrustBytes = localTrustJson ? enc.encode(localTrustJson) : null;
        let localTrustSha = null;
        let localTrust = null;
        if (localTrustBytes) {
          localTrustSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', localTrustBytes)));
          try {
            const parsedTrust = parseStrictJsonText(localTrustJson, 'os.trust');
            if (
              parsedTrust?.format === 'os.trust'
              && parsedTrust?.version === 4
              && Number.isSafeInteger(parsedTrust?.epoch)
              && parsedTrust.epoch >= 1
            ) {
              localTrust = parsedTrust;
            }
          } catch { localTrust = null; }
        }
        let pqc = null;
        let pqcErr = null;
        if (rawItems.length > 0) {
          try { pqc = await loadPqcVerify(); } catch (err) { pqcErr = String(err?.message ?? err); }
        }
        if (!portalCloudStillValid()) {
          return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
        }
        // Phase 3 R3 H17: Resolve authenticated active trust bundle once per call by verifying
        // `trust_sha384` / `trust_epoch` continuity from `localTrustBytes` (stepping strictly via
        // dual-signed `os.trust.rotation.v3` entries when the server has rotated ahead).
        let effectiveTrust = null;
        let effectiveTrustSha = null;
        let activeTrustErr = null;
        const acceptedRowTrustShas = new Set();
        if (needDelegations && localTrust && localTrustSha && delData && pqc) {
          try {
            const dec = new TextDecoder('utf-8', { fatal: true });
            const parsedRots = [];
            for (let i = 0; i < delData.rotations.length; i++) {
              const r = delData.rotations[i];
              const rotBytes = decodeBase64UrlStrict(r.payload_b64);
              const payload = parseStrictJsonText(dec.decode(rotBytes), 'os.trust.rotation v3');
              if (
                !payload || typeof payload !== 'object' || Array.isArray(payload)
                || payload.format !== 'os.trust.rotation' || payload.version !== 3
                || !Number.isSafeInteger(payload.epoch) || payload.epoch < 2
                || typeof payload.previous_trust_sha384 !== 'string' || !HEX96_RE.test(payload.previous_trust_sha384)
                || typeof payload.trust_b64 !== 'string' || !payload.trust_b64
              ) {
                throw new Error('Malformed os.trust.rotation v3 step in delegations snapshot.');
              }
              const nextBytes = decodeBase64UrlStrict(payload.trust_b64);
              const nextSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', nextBytes)));
              if (i > 0) {
                const prev = parsedRots[i - 1];
                if (payload.epoch !== prev.payload.epoch + 1 || !ctEqStr(payload.previous_trust_sha384, prev.nextSha)) {
                  throw new Error('Discontinuous trust rotation chain in delegations snapshot.');
                }
              }
              parsedRots.push({ rotBytes, signature: r.signature, payload, nextSha });
            }
            if (ctEqStr(localTrustSha, delData.trust_sha384)) {
              if (localTrust.epoch !== delData.trust_epoch) {
                activeTrustErr = 'Server trust_epoch disagrees with local authenticated trust bundle.';
              } else if (parsedRots.length === 0 && !ctEqStr(delData.trust_sha384, delData.pinned_trust_sha384)) {
                activeTrustErr = 'Server pinned_trust_sha384 disagrees with unrotated active trust_sha384.';
              } else if (
                parsedRots.length > 0
                && (!ctEqStr(parsedRots[parsedRots.length - 1].nextSha, delData.trust_sha384)
                  || parsedRots[parsedRots.length - 1].payload.epoch !== delData.trust_epoch)
              ) {
                activeTrustErr = 'Server trust rotation chain tip disagrees with active trust_sha384.';
              } else {
                effectiveTrust = localTrust;
                effectiveTrustSha = localTrustSha;
                acceptedRowTrustShas.add(effectiveTrustSha);
                acceptedRowTrustShas.add(delData.anchor_trust_sha384);
                acceptedRowTrustShas.add(delData.pinned_trust_sha384);
                for (const pr of parsedRots) acceptedRowTrustShas.add(pr.nextSha);
              }
            } else if (delData.trust_epoch <= localTrust.epoch) {
              activeTrustErr = 'Server active trust_sha384/trust_epoch lags behind or diverges from local authenticated trust bundle.';
            } else if (parsedRots.length === 0) {
              activeTrustErr = 'Server active trust_sha384 advanced without a verified os.trust.rotation.v3 chain.';
            } else {
              let startIdx = -1;
              if (
                ctEqStr(parsedRots[0].payload.previous_trust_sha384, localTrustSha)
                && parsedRots[0].payload.epoch === localTrust.epoch + 1
              ) {
                startIdx = 0;
              } else {
                for (let i = 0; i < parsedRots.length; i++) {
                  if (parsedRots[i].payload.epoch === localTrust.epoch && ctEqStr(parsedRots[i].nextSha, localTrustSha)) {
                    startIdx = i + 1;
                    break;
                  }
                }
              }
              if (startIdx < 0 || startIdx >= parsedRots.length) {
                activeTrustErr = 'Server trust rotation chain does not connect to local authenticated trust bundle.';
              } else {
                let curBytes = localTrustBytes;
                let curTrust = localTrust;
                let curSha = localTrustSha;
                acceptedRowTrustShas.add(curSha);
                for (let i = startIdx; i < parsedRots.length; i++) {
                  const step = await verifyTrustRotationV3(
                    curBytes,
                    curTrust,
                    parsedRots[i].rotBytes,
                    parsedRots[i].signature,
                    pqc,
                    self.crypto,
                  );
                  curBytes = step.rawTrustBytes;
                  curTrust = step.trust;
                  curSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', curBytes)));
                  acceptedRowTrustShas.add(curSha);
                }
                if (!ctEqStr(curSha, delData.trust_sha384) || curTrust.epoch !== delData.trust_epoch) {
                  activeTrustErr = 'Verified trust rotation chain tip disagrees with server trust_sha384/trust_epoch.';
                } else {
                  effectiveTrust = curTrust;
                  effectiveTrustSha = curSha;
                  acceptedRowTrustShas.add(delData.anchor_trust_sha384);
                  acceptedRowTrustShas.add(delData.pinned_trust_sha384);
                }
              }
            }
          } catch (err) {
            activeTrustErr = `Active trust rotation verification failed: ${String(err?.message ?? err)}`;
          }
        }
        const nowSec = Math.floor(Date.now() / 1000);
        // Phase 3 R2 H15/H16 + R3 H16/H17: Verify inner signed ColdRootDelegationV4 fields strictly
        // against outer remote row metadata (when present), inner signed manifest, required non-empty
        // `expectedDelegationId` (no wildcard!), and active rotated `revoked_keys`.
        const verifyDel = (signed, trustObj, { manifest: targetManifest, expectedDelegationId, outerRow = null }) => {
          if (!delData) {
            return { ok: false, reason: delFetchErr || 'Cold-root delegation revocation state unavailable.' };
          }
          if (typeof expectedDelegationId !== 'string' || !expectedDelegationId || expectedDelegationId.length > 128) {
            return { ok: false, reason: 'official_public catalog item requires an explicit non-empty delegation_id.' };
          }
          if (!signed || typeof signed !== 'object' || Array.isArray(signed) || Object.keys(signed).length !== 2 || !signed.delegation || !signed.signature) {
            return { ok: false, reason: 'Malformed ColdRootDelegationV4 envelope.' };
          }
          const d = signed.delegation;
          const sig = signed.signature;
          if (!d || typeof d !== 'object' || Array.isArray(d)) {
            return { ok: false, reason: 'Malformed ColdRootDelegationV4 payload.' };
          }
          const dKeys = Object.keys(d);
          if (dKeys.length !== ALLOWED_DEL_KEYS.size || dKeys.some(k => !ALLOWED_DEL_KEYS.has(k))) {
            return { ok: false, reason: 'Missing or unknown ColdRootDelegationV4 field.' };
          }
          if (d.version !== 4 || d.scope !== 'official_public' || d.publisher !== 'root') {
            return { ok: false, reason: 'Delegation not scoped to v4 official_public root.' };
          }
          if (
            typeof d.delegation_id !== 'string' || !d.delegation_id || d.delegation_id.length > 128
            || typeof d.publisher_key_id !== 'string' || !d.publisher_key_id || d.publisher_key_id.length > 128
            || !Number.isInteger(d.key_epoch) || d.key_epoch < 1 || d.key_epoch > 0xffffffff
            || typeof d.dsa_kid_hex !== 'string' || !HEX96_RE.test(d.dsa_kid_hex)
            || typeof d.slh_kid_hex !== 'string' || !HEX96_RE.test(d.slh_kid_hex)
          ) {
            return { ok: false, reason: 'Invalid inner ColdRootDelegationV4 identity fields.' };
          }
          if (outerRow) {
            if (
              outerRow.delegation_id !== d.delegation_id
              || outerRow.scope !== d.scope
              || outerRow.publisher !== d.publisher
              || outerRow.publisher_key_id !== d.publisher_key_id
              || !Number.isInteger(outerRow.key_epoch) || outerRow.key_epoch !== d.key_epoch
              || outerRow.dsa_kid_hex !== d.dsa_kid_hex
              || outerRow.slh_kid_hex !== d.slh_kid_hex
              || (outerRow.ml_dsa_87_pk_b64 !== undefined && outerRow.ml_dsa_87_pk_b64 !== d.ml_dsa_87_pk_b64)
              || (outerRow.slh_dsa_sha2_256s_pk_b64 !== undefined && outerRow.slh_dsa_sha2_256s_pk_b64 !== d.slh_dsa_sha2_256s_pk_b64)
              || (outerRow.not_before !== undefined && outerRow.not_before !== d.not_before)
              || (outerRow.expires_at !== undefined && outerRow.expires_at !== d.expires_at)
              || (outerRow.revocation_seq !== undefined && outerRow.revocation_seq !== d.revocation_seq)
            ) {
              return { ok: false, reason: 'Remote delegation outer row metadata does not match inner signed ColdRootDelegationV4.' };
            }
          }
          if (
            d.scope !== targetManifest.scope
            || d.publisher !== targetManifest.publisher
            || d.publisher_key_id !== targetManifest.publisher_key_id
            || d.key_epoch !== targetManifest.key_epoch
            || d.delegation_id !== expectedDelegationId
          ) {
            return { ok: false, reason: 'Inner signed ColdRootDelegationV4 does not match manifest publisher_key_id, key_epoch, or delegation_id.' };
          }
          if (!Number.isSafeInteger(d.not_before) || !Number.isSafeInteger(d.expires_at) || d.not_before >= d.expires_at || nowSec < d.not_before || nowSec >= d.expires_at) {
            return { ok: false, reason: 'Cold-root delegation is expired or not yet valid.' };
          }
          const localFloor = localTrust?.min_delegation_revocation_seq === undefined ? 0 : localTrust.min_delegation_revocation_seq;
          const trustFloor = trustObj?.min_delegation_revocation_seq === undefined ? 0 : trustObj.min_delegation_revocation_seq;
          if (!Number.isSafeInteger(localFloor) || localFloor < 0 || !Number.isSafeInteger(trustFloor) || trustFloor < 0) {
            return { ok: false, reason: 'Invalid trust bundle min_delegation_revocation_seq.' };
          }
          const floor = Math.max(delData.min_delegation_revocation_seq, localFloor, trustFloor);
          if (!Number.isSafeInteger(d.revocation_seq) || d.revocation_seq < floor) {
            return { ok: false, reason: 'Cold-root delegation revocation_seq below minimum floor.' };
          }
          const revDels = new Set([
            ...delData.revoked_delegations,
            ...(Array.isArray(localTrust?.revoked_delegations) ? localTrust.revoked_delegations : []),
            ...(Array.isArray(trustObj?.revoked_delegations) ? trustObj.revoked_delegations : []),
          ]);
          if (revDels.has(d.delegation_id)) return { ok: false, reason: 'Cold-root delegation revoked.' };
          const revKids = new Set([
            ...(Array.isArray(localTrust?.revoked) ? localTrust.revoked : []),
            ...(Array.isArray(trustObj?.revoked) ? trustObj.revoked : []),
            ...delData.revoked_keys,
          ]);
          if (revKids.has(d.dsa_kid_hex) || revKids.has(d.slh_kid_hex)) return { ok: false, reason: 'Delegate key revoked in active trust snapshot.' };
          let delDsaPk, delSlhPk, rootDsaPk, rootSlhPk, rootDsaSig, rootSlhSig;
          try {
            delDsaPk = decodeBase64UrlStrict(d.ml_dsa_87_pk_b64, ML_DSA_87_PK_BYTES);
            delSlhPk = decodeBase64UrlStrict(d.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PK_BYTES);
            if (pqc.key_id_hex('ml-dsa-87', delDsaPk) !== d.dsa_kid_hex || pqc.key_id_hex('slh-dsa-sha2-256s', delSlhPk) !== d.slh_kid_hex) {
              return { ok: false, reason: 'Delegate KID mismatch.' };
            }
            if (sig.version !== 4 || sig.domain !== 'os.delegation.v4' || sig.mldsa?.alg !== 'ml-dsa-87' || sig.slh?.alg !== 'slh-dsa-sha2-256s' || sig.mldsa?.format !== 'os.signature' || sig.slh?.format !== 'os.signature' || sig.mldsa?.version !== 4 || sig.slh?.version !== 4) {
              return { ok: false, reason: 'Invalid DualSignatureV4 on delegation.' };
            }
            if (revKids.has(sig.mldsa.key) || revKids.has(sig.slh.key)) return { ok: false, reason: 'Cold-root signer revoked.' };
            const rD = trustObj?.root_mldsa_keys?.[sig.mldsa.key];
            const rS = trustObj?.root_slh_keys?.[sig.slh.key];
            if (!rD || !rS) return { ok: false, reason: 'Cold-root signer not in pinned trust bundle.' };
            rootDsaPk = decodeBase64UrlStrict(rD.public_key, ML_DSA_87_PK_BYTES);
            rootSlhPk = decodeBase64UrlStrict(rS.public_key, SLH_DSA_SHA2_256S_PK_BYTES);
            if (pqc.key_id_hex('ml-dsa-87', rootDsaPk) !== sig.mldsa.key || pqc.key_id_hex('slh-dsa-sha2-256s', rootSlhPk) !== sig.slh.key) {
              return { ok: false, reason: 'Cold-root signer KID mismatch.' };
            }
            rootDsaSig = decodeBase64UrlStrict(sig.mldsa.signature, ML_DSA_87_SIG_BYTES);
            rootSlhSig = decodeBase64UrlStrict(sig.slh.signature, SLH_DSA_SHA2_256S_SIG_BYTES);
          } catch {
            return { ok: false, reason: 'Invalid cold-root delegation key or signature encoding.' };
          }
          const dt = encodeFields([
            'os.delegation.v4', '4', d.delegation_id, d.scope, d.publisher, d.publisher_key_id,
            u32Be(d.key_epoch), d.dsa_kid_hex, d.slh_kid_hex,
            u64Be(d.not_before), u64Be(d.expires_at), u64Be(d.revocation_seq),
            delDsaPk, delSlhPk,
          ]);
          if (!pqc.verify_ml_dsa_87('os.delegation.v4', dt, rootDsaPk, rootDsaSig) || !pqc.verify_slh_dsa_sha2_256s('os.delegation.v4', dt, rootSlhPk, rootSlhSig)) {
            return { ok: false, reason: 'Cold-root delegation dual signature verification failed.' };
          }
          return {
            ok: true,
            delegationId: d.delegation_id,
            publisherKeyId: d.publisher_key_id,
            keyEpoch: d.key_epoch,
            delDsaPk,
            delSlhPk,
            dsaKidHex: d.dsa_kid_hex,
            slhKidHex: d.slh_kid_hex,
          };
        };

        const verifiedItems = [];
        for (const item of rawItems) {
          let manifest = null;
          let manifestBound = false;
          let canonicalId = null;
          let boundTenant = null;
          let boundVolumeId = null;
          let boundOciRef = null;
          let boundEnc = null;
          let computedManifestShaHex = null;
          let verification;
          const makeInvalid = reason => ({ status: 'invalid', badge: 'Invalid Signature / Tampered', reason, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' });
          const makeUnpinned = reason => ({ status: 'unpinned', badge: 'Unpinned', reason, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' });
          try {
            if (!VALID_SCOPES.has(item?.scope)) {
              verification = makeInvalid('Forbidden catalog scope (3rd-party public images disabled).');
            } else if (!VALID_KINDS.has(item?.kind)) {
              verification = makeInvalid('Invalid catalog DDI kind.');
            } else if (typeof item?.manifest_json !== 'string' || !item.manifest_json) {
              verification = makeInvalid('Missing canonical manifest_json.');
            } else {
              manifest = parseStrictJsonText(item.manifest_json, 'CatalogDdiManifestV4');
              const badKey = !manifest || typeof manifest !== 'object' || Array.isArray(manifest) || Object.keys(manifest).some(k => !ALLOWED_MANIFEST_KEYS.has(k));
              // Phase 3 R2 H13: Cross-check EVERY outer row field (id, publisher, publisher_org_id,
              // scope, kind, slug, version, publisher_key_id, key_epoch, root_digest_sha384,
              // encryption_mode, tenant, volume_id, oci_ref) strictly against inner signed manifest!
              canonicalId = badKey ? null : canonicalIdForManifest(manifest);
              const expPubOrgId = !badKey
                ? (manifest.scope === 'official_public' ? 'official:root' : manifest.publisher)
                : null;
              const expEnc = !badKey
                ? (manifest.scope === 'official_public' ? 'public_unencrypted' : 'encrypted')
                : null;
              const mTenant = parseOptLocator(manifest?.tenant);
              const iTenant = parseOptLocator(item?.tenant);
              const mVol = parseOptLocator(manifest?.volume_id);
              const iVol = parseOptLocator(item?.volume_id);
              const mOci = parseOptLocator(manifest?.oci_ref);
              const iOci = parseOptLocator(item?.oci_ref);
              const outerDelId = parseOptLocator(item?.delegation_id);
              const validOuterBindings = !badKey
                && manifest.schema_version === 4
                && VALID_SCOPES.has(manifest.scope)
                && VALID_KINDS.has(manifest.kind)
                && canonicalId !== null
                && item.id === canonicalId
                && item.publisher === manifest.publisher
                && item.publisher_org_id === expPubOrgId
                && item.scope === manifest.scope
                && item.kind === manifest.kind
                && item.slug === manifest.slug
                && item.version === manifest.version
                && typeof manifest.publisher_key_id === 'string' && manifest.publisher_key_id.length > 0
                && item.publisher_key_id === manifest.publisher_key_id
                && Number.isInteger(manifest.key_epoch) && manifest.key_epoch >= 1 && manifest.key_epoch <= 0xffffffff
                && Number.isInteger(item.key_epoch) && item.key_epoch === manifest.key_epoch
                && typeof manifest.root_digest_sha384 === 'string' && HEX96_RE.test(manifest.root_digest_sha384)
                && item.root_digest_sha384 === manifest.root_digest_sha384
                && item.encryption_mode === expEnc
                && (manifest.encryption_mode === undefined || manifest.encryption_mode === expEnc)
                && mTenant.ok && iTenant.ok && mTenant.value === iTenant.value
                && mVol.ok && iVol.ok && mVol.value === iVol.value
                && Boolean(mTenant.value) === Boolean(mVol.value)
                && mOci.ok && iOci.ok && mOci.value === iOci.value
                && outerDelId.ok
                && (manifest.scope === 'official_public'
                  ? (outerDelId.value !== null && outerDelId.value.length <= 128)
                  : outerDelId.value === null);
              if (!validOuterBindings) {
                verification = makeInvalid('Outer catalog row metadata does not match inner signed CatalogDdiManifestV4 bindings.');
              } else {
                manifestBound = true;
                boundTenant = mTenant.value;
                boundVolumeId = mVol.value;
                boundOciRef = mOci.value;
                boundEnc = manifest.encryption_mode ?? expEnc;
                const mldsaSig = decodeBase64UrlStrict(item.mldsa_sig_b64, ML_DSA_87_SIG_BYTES);
                const slhSig = decodeBase64UrlStrict(item.slh_sig_b64, SLH_DSA_SHA2_256S_SIG_BYTES);
                const mShaRaw = new Uint8Array(await self.crypto.subtle.digest('SHA-384', enc.encode(item.manifest_json)));
                computedManifestShaHex = hexFromBytes(mShaRaw);
                if (typeof item.manifest_sha384 === 'string' && item.manifest_sha384 && !ctEqStr(computedManifestShaHex, item.manifest_sha384)) {
                  verification = makeInvalid('manifest_sha384 does not match SHA-384(manifest_json).');
                } else if (!pqc) {
                  verification = makeUnpinned(`Dual-sig verifier unavailable: ${pqcErr || 'not loaded'}`);
                } else {
                  const transcript = buildCatalogDdiV4Transcript(manifest, mShaRaw);
                  if (manifest.scope === 'official_public') {
                    if (!localTrust || !localTrustSha) {
                      verification = makeUnpinned('No locally authenticated OS_IMAGE_TRUST_SHA384 v4 trust bundle loaded.');
                    } else if (!delData) {
                      // Phase 3 R2 H16 + R3 H17: Never fall back to embedded delegations without a verified active trust snapshot!
                      verification = makeUnpinned(delFetchErr || 'Cold-root delegation revocation lookup failed.');
                    } else if (activeTrustErr || !effectiveTrust) {
                      verification = makeInvalid(activeTrustErr || 'Failed to authenticate active cold-root trust snapshot.');
                    } else {
                      const expectedDelegationId = outerDelId.value;
                      const cands = [];
                      for (const row of delData.delegations) {
                        if (!row || typeof row !== 'object' || row.revoked_at != null) continue;
                        if (
                          typeof row.trust_sha384 === 'string'
                          && (!HEX96_RE.test(row.trust_sha384)
                            || ![...acceptedRowTrustShas].some(s => ctEqStr(row.trust_sha384, s)))
                        ) {
                          continue;
                        }
                        const outerMatch = (
                          row.delegation_id === expectedDelegationId
                          && row.publisher_key_id === manifest.publisher_key_id
                          && row.key_epoch === manifest.key_epoch
                        );
                        let parsedRowDel = null;
                        let parseFailed = false;
                        if (typeof row.delegation_json === 'string' && row.delegation_json) {
                          try {
                            parsedRowDel = parseStrictJsonText(row.delegation_json, 'ColdRootDelegationV4');
                          } catch {
                            parseFailed = true;
                          }
                        } else {
                          parseFailed = true;
                        }
                        const innerD = parsedRowDel?.delegation;
                        const innerMatch = Boolean(
                          innerD && typeof innerD === 'object'
                          && innerD.delegation_id === expectedDelegationId
                          && innerD.publisher_key_id === manifest.publisher_key_id
                          && innerD.key_epoch === manifest.key_epoch,
                        );
                        if (!outerMatch && !innerMatch) continue;
                        if (parseFailed) {
                          cands.push({ invalidReason: 'Malformed remote delegation_json.' });
                        } else {
                          cands.push({ signed: parsedRowDel, outerRow: row });
                        }
                      }
                      for (const signed of (Array.isArray(effectiveTrust.delegations) ? effectiveTrust.delegations : [])) {
                        const d = signed?.delegation;
                        if (!d || typeof d !== 'object') continue;
                        if (d.delegation_id !== expectedDelegationId) continue;
                        if (d.publisher_key_id !== manifest.publisher_key_id || d.key_epoch !== manifest.key_epoch) continue;
                        cands.push({ signed, outerRow: null });
                      }
                      if (cands.length === 0) {
                        verification = makeUnpinned('No active cold-root delegation found in independent trust store.');
                      } else {
                        let okDel = null;
                        let lastErr = 'Cold-root delegation verification failed.';
                        for (const c of cands) {
                          if (c.invalidReason) { lastErr = c.invalidReason; continue; }
                          const chk = verifyDel(c.signed, effectiveTrust, {
                            manifest,
                            expectedDelegationId,
                            outerRow: c.outerRow,
                          });
                          if (!chk.ok) { lastErr = chk.reason; continue; }
                          if (pqc.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, chk.delDsaPk, mldsaSig) && pqc.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, chk.delSlhPk, slhSig)) {
                            okDel = chk; break;
                          }
                          lastErr = 'Dual signature failed against verified cold-root delegate key.';
                        }
                        verification = okDel
                          ? { status: 'verified', badge: 'Verified (Pinned Dual-Sig)', reason: `Verified via cold-root delegation ${okDel.delegationId}.`, delegation_id: okDel.delegationId, dsa_kid_hex: okDel.dsaKidHex, slh_kid_hex: okDel.slhKidHex, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' }
                          : makeInvalid(lastErr);
                      }
                    }
                  } else {
                    // Phase 3 R2 H14 + R3 H15: Match strictly against the consuming destination
                    // workspace `targetScopeOrg` (falling back to browse filter `org` or `manifest.publisher`)
                    // AND `subject_org_id === manifest.publisher` — never cross-org or pooled pins!
                    const effectiveScopeSlug = targetScopeOrg ?? org;
                    const targetScopeOrgId = effectiveScopeSlug !== null ? `org:${effectiveScopeSlug}` : manifest.publisher;
                    if (pinFetchErrors.has(targetScopeOrgId)) {
                      verification = { ...makeUnpinned(pinFetchErrors.get(targetScopeOrgId)), scope_org_id: targetScopeOrgId };
                    } else {
                      const scopedPins = pinsByScopeOrg.get(targetScopeOrgId) ?? [];
                      const matchedPins = scopedPins.filter(
                        p => p.scope_org_id === targetScopeOrgId
                          && p.subject_org_id === manifest.publisher
                          && p.publisher_key_id === manifest.publisher_key_id,
                      );
                      if (matchedPins.length === 0) {
                        verification = {
                          ...makeUnpinned(`Publisher key '${manifest.publisher_key_id}' is not pinned in trust scope '${targetScopeOrgId}'.`),
                          scope_org_id: targetScopeOrgId,
                        };
                      } else {
                        let okPin = null;
                        let lastErr = 'Dual ML-DSA-87 + SLH-DSA-SHA2-256s signature failed against pinned publisher key.';
                        for (const pin of matchedPins) {
                          let dPk, sPk;
                          try {
                            dPk = decodeBase64UrlStrict(pin.ml_dsa_87_pk_b64, ML_DSA_87_PK_BYTES);
                            sPk = decodeBase64UrlStrict(pin.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PK_BYTES);
                          } catch { lastErr = 'Pinned publisher key bytes are malformed.'; continue; }
                          const dKid = pqc.key_id_hex('ml-dsa-87', dPk);
                          const sKid = pqc.key_id_hex('slh-dsa-sha2-256s', sPk);
                          if (dKid !== pin.dsa_kid_hex || sKid !== pin.slh_kid_hex) { lastErr = 'Pinned publisher key KID mismatch.'; continue; }
                          const dOk = Boolean(pqc.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, dPk, mldsaSig));
                          const sOk = Boolean(pqc.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, sPk, slhSig));
                          if (dOk && sOk) { okPin = { id: pin.id, scopeOrgId: targetScopeOrgId, dKid, sKid }; break; }
                          lastErr = !dOk && !sOk ? 'Both ML-DSA-87 and SLH-DSA-SHA2-256s failed against pin.' : (!dOk ? 'ML-DSA-87 signature failed against pin.' : 'SLH-DSA-SHA2-256s signature failed against pin.');
                        }
                        verification = okPin
                          ? { status: 'verified', badge: 'Verified (Pinned Dual-Sig)', reason: `Verified against independent pin ${okPin.id} (${okPin.scopeOrgId}).`, pin_id: okPin.id, scope_org_id: okPin.scopeOrgId, dsa_kid_hex: okPin.dKid, slh_kid_hex: okPin.sKid, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' }
                          : { ...makeInvalid(lastErr), scope_org_id: targetScopeOrgId };
                      }
                    }
                  }
                }
              }
            }
          } catch (err) {
            verification = makeInvalid(String(err?.message ?? 'Malformed manifest or signature.'));
          }
          if (item?.revoked === true || item?.revoked_at != null) {
            verification = { ...verification, signature_status: verification.status, status: 'revoked', badge: 'Revoked', reason: `Revoked (${verification.badge}).` };
          }
          // Phase 3 R2 H13: Emit EXCLUSIVELY the verified inner signed manifest fields for
          // bound/verified rows — never echo unverified outer row id, publisher, tenant, volume_id, or oci_ref!
          if (manifestBound && manifest) {
            const verifiedPubOrgId = manifest.scope === 'official_public' ? 'official:root' : manifest.publisher;
            const isSigVerified = verification.status === 'verified' || verification.signature_status === 'verified';
            verifiedItems.push({
              id: canonicalId,
              slug: manifest.slug,
              version: manifest.version,
              kind: manifest.kind,
              scope: manifest.scope,
              publisher: manifest.publisher,
              publisher_org_id: verifiedPubOrgId,
              publisher_key_id: manifest.publisher_key_id,
              key_epoch: manifest.key_epoch,
              tenant: boundTenant,
              volume_id: boundVolumeId,
              oci_ref: boundOciRef,
              root_digest_sha384: manifest.root_digest_sha384,
              manifest_sha384: computedManifestShaHex ?? '',
              delegation_id: isSigVerified ? (verification.delegation_id ?? null) : null,
              encryption_mode: boundEnc,
              description: typeof manifest.description === 'string' ? manifest.description : null,
              architecture: typeof manifest.architecture === 'string' ? manifest.architecture : null,
              size_bytes: Number.isSafeInteger(manifest.size_bytes) ? manifest.size_bytes : null,
              created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
              created_at: Number.isSafeInteger(manifest.created_at)
                ? manifest.created_at
                : (Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null),
              revoked_at: item?.revoked_at ?? null,
              revoked: Boolean(item?.revoked || item?.revoked_at != null),
              verification,
            });
          } else {
            verifiedItems.push({
              id: String(item?.id ?? ''),
              slug: String(item?.slug ?? ''),
              version: String(item?.version ?? ''),
              kind: String(item?.kind ?? ''),
              scope: String(item?.scope ?? ''),
              publisher: String(item?.publisher ?? ''),
              publisher_org_id: String(item?.publisher_org_id ?? ''),
              publisher_key_id: String(item?.publisher_key_id ?? ''),
              key_epoch: Number.isInteger(item?.key_epoch) ? item.key_epoch : 0,
              tenant: null,
              volume_id: null,
              oci_ref: null,
              root_digest_sha384: String(item?.root_digest_sha384 ?? ''),
              manifest_sha384: '',
              delegation_id: null,
              encryption_mode: String(item?.encryption_mode ?? ''),
              description: typeof manifest?.description === 'string' ? manifest.description : null,
              architecture: typeof manifest?.architecture === 'string' ? manifest.architecture : null,
              size_bytes: Number.isSafeInteger(manifest?.size_bytes) ? manifest.size_bytes : null,
              created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
              created_at: Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null,
              revoked_at: item?.revoked_at ?? null,
              revoked: Boolean(item?.revoked || item?.revoked_at != null),
              verification,
            });
          }
        }
        if (!portalCloudStillValid()) {
          return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
        }
        return {
          http_status: 200,
          body_json: JSON.stringify({
            items: verifiedItems,
            pins_count: uniquePinIds.size,
            target_scope_org: targetScopeOrg,
            trust_scope_org_id: (targetScopeOrg ?? org) !== null ? `org:${targetScopeOrg ?? org}` : null,
            local_trust_sha384: localTrustSha,
            effective_trust_sha384: effectiveTrustSha ?? localTrustSha,
            pinned_trust_sha384: delData?.pinned_trust_sha384 ?? null,
            trust_sha384: delData?.trust_sha384 ?? null,
            trust_epoch: delData?.trust_epoch ?? null,
            min_delegation_revocation_seq: delData ? delData.min_delegation_revocation_seq : null,
            delegations_error: delFetchErr ?? activeTrustErr,
            verified_at: nowSec,
          }),
        };
      } catch (err) {
        return { http_status: 502, body_json: JSON.stringify({ error: String(err?.message ?? err ?? 'Catalog verification failed.') }) };
      }
    }
    case 'attach_cloud_sysroot': {
      const payload = typeof args === 'string' ? args : JSON.stringify(args ?? {});
      return JSON.parse(await kernel.attach_cloud_sysroot(payload));
    }
    case 'machine_init_status': return currentInitStatus();
    case 'machine_init_leave': {
      await abortUnhealthyOfflineBoot();
      localInitAbort = true;
      localInitRunId++;
      // Host loss terminates the PID 1 Worker abruptly (SIGKILL), NEVER triggering
      // clean Poweroff / `umount2("/usr")` teardown of the live OS root.
      localInitJob?.signal(9);
      localInitJob = null;
      const prev = localInitPromise;
      await releaseLocalInitOwner();
      if (prev) await Promise.race([prev.catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
      localInitRunning = false;
      localInitState = 'stopped';
      broadcastInitStatus();
      return null;
    }
    case 'machine_init_resume': {
      localInitAbort = false;
      localInitRunning = false;
      localInitFailures = 0;
      localInitError = '';
      void launchLocalInit();
      return currentInitStatus();
    }
    case 'machine_reboot': {
      // Codex Finding #21: authorize UID 0 + active boot identity BEFORE mutating abort flags,
      // advancing run ID, or signalling PID 1 so rejected requests have ZERO side effects!
      const requestedBoot = String(args.boot ?? '');
      kernel.authorize_machine_reboot(requestedBoot);
      if (machineRebootInFlight || pendingPowerAction || rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      machineRebootInFlight = true;
      try {
        // H1: Re-check latest committed IDB trust root & min_release_seq floor before rebooting!
        await refreshAuthenticatedBootTrustForReboot();
        localInitAbort = true;
        localInitRunId++;
        // Prefer ordered PID 1 teardown (`SIGTERM`) with short grace before `SIGKILL`.
        if (localInitJob) {
          const job = localInitJob;
          localInitJob = null;
          job.signal(15);
          const prevWait = localInitPromise;
          if (prevWait) {
            await Promise.race([prevWait.catch(() => {}), new Promise(r => setTimeout(r, 1000))]);
          }
          job.signal(9);
        }
        localInitOwner = null;
        const prev = localInitPromise;
        if (prev) await Promise.race([prev.catch(() => {}), new Promise(r => setTimeout(r, 1500))]);
        localInitPromise = null;
        // Phase 4 R6 (R5-H9) + R7 (R6-H5): Signal & drain ALL live user processes
        // (including children spawned by shutdown traps) BEFORE `close_clean_root()`,
        // escalate survivors to SIGKILL + bounded reap after 1000ms grace, and fail closed
        // (`EBUSY`) WITHOUT calling `close_clean_root()` if any writer PID survives!
        const preExecutor = await import(asset('/executor-host.js'));
        const readLiveUserPids = () => {
          if (typeof kernel.live_user_pids !== 'function') return [];
          const parsed = JSON.parse(kernel.live_user_pids());
          return Array.isArray(parsed) ? parsed : [];
        };
        if (typeof kernel.machine_drain_for_reboot === 'function') {
          const drained = JSON.parse(kernel.machine_drain_for_reboot(requestedBoot));
          const signalledPids = new Set(Array.isArray(drained?.pids) ? drained.pids : []);
          await preExecutor.reconcile().catch(() => {});
          let alive = readLiveUserPids();
          const drainDeadline = Date.now() + 1000;
          while (alive.length > 0 && Date.now() < drainDeadline) {
            if (alive.some(p => !signalledPids.has(p))) {
              const extra = JSON.parse(kernel.machine_drain_for_reboot(requestedBoot));
              for (const p of (Array.isArray(extra?.pids) ? extra.pids : [])) {
                signalledPids.add(p);
              }
              await preExecutor.reconcile().catch(() => {});
              alive = readLiveUserPids();
              if (alive.length === 0) break;
            }
            const remaining = drainDeadline - Date.now();
            if (remaining <= 0) break;
            await new Promise(r => setTimeout(r, Math.min(25, remaining)));
            await preExecutor.reconcile().catch(() => {});
            alive = readLiveUserPids();
          }
          if (alive.length > 0) {
            const killDeadline = Date.now() + 500;
            const killedPids = new Set();
            if (typeof kernel.machine_force_kill_for_reboot === 'function') {
              while (alive.length > 0) {
                if (killedPids.size === 0 || alive.some(p => !killedPids.has(p))) {
                  const killed = JSON.parse(kernel.machine_force_kill_for_reboot(requestedBoot));
                  for (const p of (Array.isArray(killed?.pids) ? killed.pids : [])) {
                    killedPids.add(p);
                  }
                }
                await preExecutor.reconcile().catch(() => {});
                alive = readLiveUserPids();
                if (alive.length === 0) break;
                const remaining = killDeadline - Date.now();
                if (remaining <= 0) break;
                await new Promise(r => setTimeout(r, Math.min(25, remaining)));
              }
            }
            if (alive.length > 0) {
              localInitError = `reboot blocked: ${alive.length} live user process(es) survived SIGKILL (${alive.join(', ')})`;
              localInitState = 'failed';
              broadcastInitStatus();
              throw { errno: 'EBUSY', detail: localInitError };
            }
          }
        }
        // Phase 4 R3 (E2E #15) + R4 (R3-H14) + R5 (R4-M19): Flush/close the prior root durably
        // and fail closed on any close rejection or unclean shutdown marker BEFORE rotating
        // boot/login identity via `machine_init_action({ op: 'reboot' })`, clearing keys, or
        // remounting so transient close failures preserve retry authorization with `args.boot`.
        let closed = null;
        try {
          closed = JSON.parse(await kernel.close_clean_root());
        } catch (closeErr) {
          localInitError = `clean root close failed: ${closeErr?.message ?? String(closeErr)}`;
          localInitState = 'failed';
          broadcastInitStatus();
          throw { errno: failure(closeErr).errno, detail: localInitError };
        }
        if (closed?.closed === false || closed?.clean === false || closed?.shutdown?.clean === false) {
          localInitError = 'PID 1 reported unclean shutdown / unmount failure';
          localInitState = 'failed';
          broadcastInitStatus();
          throw { errno: 'EIO', detail: localInitError };
        }
        // Rotate boot/session identity and revoke tokens AFTER `close_clean_root()` succeeds.
        const value = JSON.parse(await kernel.machine_init_action(
          JSON.stringify({ op: 'reboot', boot: requestedBoot }),
          kernelId,
        ));
        localInitView = value;
        await preExecutor.reconcile().catch(() => {});
        resetPinnedVarlinkHost();
        clearKernelVolumeKeyMaterial();
        clearStage0CloudEsps();
        desktopActive = false;
        activeDesktopShell = null;
        stopLingeringGuiJobs();
        const { executor, rbBootRes } = await remountRootForReboot();
        lastBootRes = rbBootRes;
        currentBootStage = rbBootRes?.stage ?? 'stage1_recovery';
        if (currentBootStage !== 'stage2' && currentBootStage !== 'stage1') {
          await abortUnhealthyOfflineBoot();
          localInitState = currentBootStage === 'stage1_recovery' ? 'recovery' : 'stopped';
          localInitError = rbBootRes?.recovery?.message ?? rbBootRes?.stage1_failure?.message ?? 'Reboot did not reach Stage 2.';
          broadcastInitStatus();
          broadcast({ v: VERSION, type: 'event', event: 'stage0-booted', value: rbBootRes });
          throw { errno: 'EIO', detail: localInitError };
        }
        void executor.reconcile().catch(() => {});
        localInitAbort = false;
        localInitRunning = false;
        localInitFailures = 0;
        localInitError = '';
        if (currentBootStage === 'stage1') {
          const handoff = await launchStage1InitAndWaitSwitchRoot(30_000);
          if (!handoff.ok || currentBootStage !== 'stage2') {
            await abortUnhealthyOfflineBoot();
            currentBootStage = handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery';
            localInitError = handoff.error || 'Reboot Stage 1 /init failed before switch_root.';
            localInitState = currentBootStage === 'stage1' ? 'unavailable' : 'recovery';
            broadcastInitStatus();
            throw { errno: 'EIO', detail: localInitError };
          }
          lastBootRes = handoff.boot ?? readKernelBootStatus(kernel) ?? lastBootRes;
          await login.reset();
        } else {
          await login.reset();
          void launchLocalInit();
        }
        return value;
      } finally {
        machineRebootInFlight = false;
      }
    }
    case 'machine_inspect': return JSON.parse(await kernel.machine_init_action(JSON.stringify({ op: 'inspect' }), kernelId));
    case 'login_lifecycle': {
      if (!['end', 'restart', 'inspect'].includes(args.op)) throw { errno: 'EINVAL' };
      const value = await login.call({ op: args.op, ...(args.op === 'inspect' ? {} : { session: args.session }) });
      if (args.op !== 'inspect') {
        const executor = await import(asset('/executor-host.js'));
        void executor.reconcile().catch(() => {});
        await executor.endWorkspace(args.session);
        await login.reset();
      }
      return value;
    }
    case 'login_status': {
      if (login.view?.shutdown && !login.view.shutdown.complete) {
        try {
          const fresh = JSON.parse(await kernel.login_session_action(JSON.stringify({ op: 'inspect' }), kernelId));
          if (fresh?.id === login.view.id) login.view = fresh;
        } catch { /* keep cached view */ }
      }
      const value = login.current();
      return { ...value, services: null };
    }
    case 'login_configure': return login.control('configure', { file: args.file }, args.expected);
    case 'login_seat_policy': {
      const value = await login.call({ op: 'seat_policy', session: args.session, expected: args.expected, sharing: args.sharing });
      if (typeof value?.uid === 'number' && value?.seat_policy) {
        await writeSeatPolicy(value.uid, value.seat_policy.sharing, value.seat_policy.revision);
      }
      await login.tick();
      const executor = await import(asset('/executor-host.js'));
      executor.setSharingPolicy(() => login.current());
      return value;
    }
    case 'login_refresh': {
      const runRefresh = async () => {
        // Phase 4 R6 (R5-M19): Include `Boolean(activeDesktopShell)` in `hadDesktop` so a
        // partially started desktop shell (e.g. parallel startup where compositor failed) is
        // always torn down before `login.reset()`.
        const hadActiveDesktop = Boolean(
          desktopActive
          || (desktopActionsSrv && !desktopActionsSrv.closed)
          || desktopActionsStarting,
        );
        const hadDesktop = Boolean(hadActiveDesktop || activeDesktopShell);
        const prevState = login?.current()?.session ?? null;
        const prevUid = prevState?.uid ?? activeDesktopShell?.uid ?? null;
        const prevGid = prevState?.gid
          ?? (desktopActionsSrv?.uid === prevUid ? desktopActionsSrv.gid : null)
          ?? (activeDesktopShell?.uid === prevUid ? activeDesktopShell.gid : null)
          ?? null;
        const prevSid = prevState?.id ?? activeDesktopShell?.sid ?? null;
        const prevHelperPid = desktopActionsSrv?.uid === prevUid
          ? desktopActionsSrv.pid
          : (activeDesktopShell?.uid === prevUid ? activeDesktopShell.helperPid : null);
        const prevSession = guiSession();
        guiActivation = null;
        // Phase 4 R2 H11 + R3 R2-H15 + R4 R3-H11 + R5 R4-H10 + R6 R5-M19: On non-greeter
        // `login_refresh` (e.g. terminal `login` or `os:login-changed`), fail closed if
        // `gui_local_lock_status` errors before `login.reset()` tears down `prevHelperPid`,
        // and stop any active outgoing (or orphaned partially-started) desktop shell BEFORE
        // rotating sessions.
        if (pendingWorkspaceShellStop) {
          await pendingWorkspaceShellStop;
        }
        let stoppedOutgoingShell = false;
        if (hadDesktop && !args?.skipDesktopShellSync && activeDesktopShell && typeof kernel?.gui_local_lock_status === 'function') {
          let resolveTeardown;
          const teardownDone = new Promise(resolve => { resolveTeardown = resolve; });
          loginRefreshTeardownPromise = teardownDone;
          try {
            const curLock = await kernel.gui_local_lock_status();
            if (typeof curLock?.uid !== 'number') {
              throw { errno: 'EIO', detail: 'failed to determine current local account before login_refresh' };
            }
            if (curLock.uid !== activeDesktopShell.uid || (!hadActiveDesktop && desktopStarting == null)) {
              const executor = guiExecutor ?? await import(asset('/executor-host.js'));
              guiExecutor = executor;
              const stopTarget = activeDesktopShell.uid === prevUid
                ? {
                    uid: prevUid,
                    gid: prevGid ?? activeDesktopShell.gid ?? null,
                    sid: prevSid || activeDesktopShell.sid || null,
                    helperPid: prevHelperPid ?? activeDesktopShell.helperPid ?? null,
                  }
                : activeDesktopShell;
              await stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
              activeDesktopShell = null;
              stoppedOutgoingShell = true;
            }
          } finally {
            if (loginRefreshTeardownPromise === teardownDone) loginRefreshTeardownPromise = null;
            resolveTeardown();
          }
        }
        // Tear down the prior UID's `/run/user/<old_uid>/desktop-actions.sock` immediately before
        // switching sessions so surviving processes from the prior UID can never invoke desktop
        // actions under the new account.
        closeDesktopActionsServer();
        await restoreSeatPolicyForAccount();
        const res = await login.reset();
        const postResetSession = guiSession();
        for (const portal of [...guiPortals.values()]) {
          if (portal.session !== postResetSession) {
            retirePortal(portal, true, true);
          }
        }
        const nextState = res?.session ?? login?.current()?.session ?? null;
        const nextUid = nextState?.uid ?? null;
        const uidChanged = prevUid !== null && nextUid !== null && prevUid !== nextUid;
        const sameLiveLogin = !uidChanged
          && postResetSession
          && prevState?.id && nextState?.id === prevState.id
          && prevState?.generation === nextState?.generation;
        if (sameLiveLogin) {
          for (const entry of guiJobs.values()) {
            if (entry.session === prevSession) entry.session = postResetSession;
          }
        } else {
          resetPortalCloudSessionState({ retireAccountPortals: false });
        }
        let hadFiles = false;
        let hadTerminal = false;
        if (uidChanged) {
          const killPrograms = args?.relaunchTerminal
            ? ['files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app', 'terminal']
            : ['files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app'];
          const priorEntries = [];
          const stopping = [];
          for (const entry of guiJobs.values()) {
            if (entry.session === prevSession && killPrograms.includes(entry.program)) {
              if (entry.program === 'files') hadFiles = true;
              if (entry.program === 'terminal') hadTerminal = true;
              priorEntries.push(entry);
              try { entry.job.signal(15); } catch {}
              if (entry.done) stopping.push(entry.done);
            }
          }
          if (stopping.length) {
            await Promise.race([
              Promise.allSettled(stopping),
              new Promise(r => setTimeout(r, 1500)),
            ]);
            const survivors = [];
            for (const entry of priorEntries) {
              if ([...guiJobs.values()].includes(entry)) {
                try { entry.job.signal(9); } catch {}
                if (entry.done) survivors.push(entry.done);
              }
            }
            if (survivors.length) {
              await Promise.race([
                Promise.allSettled(survivors),
                new Promise(r => setTimeout(r, 300)),
              ]);
            }
          }
        }
        const needsDesktopShellSync = hadDesktop
          && !args?.skipDesktopShellSync
          && (
            stoppedOutgoingShell
            || (activeDesktopShell && (activeDesktopShell.uid !== nextUid || (!hadActiveDesktop && desktopStarting == null)))
          );
        if ((uidChanged || needsDesktopShellSync) && nextState?.id) {
          const executor = guiExecutor ?? await import(asset('/executor-host.js'));
          guiExecutor = executor;
          if (hadDesktop && !args?.skipDesktopShellSync) {
            if (
              !stoppedOutgoingShell
              && activeDesktopShell
              && (activeDesktopShell.uid !== nextUid || (!hadActiveDesktop && desktopStarting == null))
            ) {
              const stopTarget = activeDesktopShell.uid === prevUid
                ? {
                    uid: prevUid,
                    gid: prevGid ?? activeDesktopShell.gid ?? null,
                    sid: prevSid || activeDesktopShell.sid || null,
                    helperPid: prevHelperPid ?? activeDesktopShell.helperPid ?? null,
                  }
                : activeDesktopShell;
              await stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
              activeDesktopShell = null;
              stoppedOutgoingShell = true;
            }
            if (hadActiveDesktop) {
              if (nextUid !== 0) {
                let nextSid = nextState.id;
                let nextGid = nextState?.gid ?? null;
                if (!args?.skipSessionRebind) {
                  const nextWs = await executor.currentWorkspace({ skipLoginRefreshWait: true }).catch(() => null);
                  if (nextWs) await executor.syncMountSession?.(nextWs).catch(() => {});
                  if (nextWs?.id) nextSid = nextWs.id;
                  if (typeof nextWs?.identity?.gid === 'number') nextGid = nextWs.identity.gid;
                }
                await kernel.ensure_user_session_rpc(nextSid, executor.mountSocketOp);
                await startAndWaitDesktopShell({
                  uid: nextUid,
                  gid: nextGid,
                  sid: nextSid,
                  startUnit: 'graphical.target',
                  context: 'start user graphical.target on login_refresh',
                  mountSocketOp: executor.mountSocketOp,
                });
              } else {
                await startAndWaitDesktopShell({
                  uid: 0,
                  gid: 0,
                  sid: nextState.id,
                  startUnit: 'desktop-shell-root.service',
                  context: 'start desktop-shell-root.service on login_refresh',
                  mountSocketOp: executor.mountSocketOp,
                });
              }
            } else if (nextUid !== 0) {
              await kernel.ensure_user_session_rpc(nextState.id, executor.mountSocketOp).catch(err => {
                console.warn('ensure_user_session_rpc failed on non-desktop login_refresh:', err);
              });
            }
          } else if (nextUid !== 0 && !args?.skipDesktopShellSync) {
            await kernel.ensure_user_session_rpc(nextState.id, executor.mountSocketOp).catch(err => {
              console.warn('ensure_user_session_rpc failed on non-desktop login_refresh:', err);
            });
          }
        }
        if (hadDesktop && desktopActive && desktopStarting == null) {
          const rebindSession = guiSession();
          const rebindEpoch = seatEpoch;
          const doRebind = async (inRefresh = false) => {
            if (!desktopActive || seatEpoch !== rebindEpoch || !rebindSession || guiSession() !== rebindSession) return;
            await ensureSessionDesktopActions(rebindSession, { skipLoginRefreshWait: inRefresh });
            if (desktopActive && seatEpoch === rebindEpoch && guiSession() === rebindSession) {
              broadcast({ v: VERSION, type: 'event', event: 'gui-session-rebind', value: { uidChanged, hadFiles, hadTerminal } });
            }
          };
          if (args?.deferSessionRebind) {
            pendingDeferredSessionRebind = () => doRebind(false);
          } else if (args?.skipSessionRebind) {
            void doRebind(false).catch(() => {});
          } else {
            await doRebind(true).catch(() => {});
          }
        }
        return res;
      };
      if (args?.skipSessionRebind && loginRefreshActive) {
        return await runRefresh();
      }
      loginRefreshPending += 1;
      const queued = loginRefreshTail.then(async () => {
        loginRefreshActive = true;
        try {
          return await runRefresh();
        } finally {
          loginRefreshActive = false;
          loginRefreshPending = Math.max(0, loginRefreshPending - 1);
        }
      });
      loginRefreshTail = queued.catch(() => {});
      return await queued;
    }
    case 'login_leave': await login.stop(); return null;
    case 'login_service_check': login.capture(args.expected); return null;
    case 'login_service_attach': {
      const ticket = login.capture(args.expected);
      const view = JSON.parse(await kernel.login_attach(args.pid, JSON.stringify(ticket.member), BigInt(ticket.generation), args.launch ? JSON.stringify(args.launch) : undefined, host));
      return login.checked(ticket, view);
    }
    case 'login_service_signal': return login.control('signal', { pid: args.pid, signal: args.signal }, args.expected);
    case 'reserve_memory': kernel.reserve_memory(args.pid, BigInt(args.bytes ?? 0), host); return null;
    case 'getcreds_proc': return JSON.parse(await kernel.getcreds_proc(args.pid, host));
    case 'set_proc_cred': return JSON.parse(await kernel.set_proc_cred(args.pid, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []), args.remote != null ? JSON.stringify(args.remote) : undefined, host));
    case 'attach_remote_device': return JSON.parse(await kernel.attach_remote_device(args.driver, args.pid ?? undefined, host));
    case 'detach_remote_device': kernel.detach_remote_device(args.driver); return null;
    case 'service_auth_hello': return JSON.parse(await kernel.service_auth_hello(args.versions ? JSON.stringify(args.versions) : undefined));
    case 'service_auth_attach': return JSON.parse(await kernel.service_auth_attach());
    case 'mint_remote_cred': return JSON.parse(await kernel.mint_remote_cred(args.pid, args.scope ? JSON.stringify(args.scope) : undefined, !!args.sudo, host));
    case 'detach_instance': {
      // Phase 2 R8 (#1094) hardening: reset portal cloud session state on instance detach.
      stage1CrypttabBroker.cancelAll('detach_instance');
      resetPortalCloudSessionState({ retireAccountPortals: true });
      return JSON.parse(await kernel.detach_instance());
    }
    case 'exec':
      if (args.serviceGrant && !internal) throw { errno: 'EPERM' };
      return exec(args, tab, host);
    case 'execs':
      if (!internal && args.stages?.some(stage => stage.serviceGrant)) throw { errno: 'EPERM' };
      return execs(args, tab, host);
    // A process's own execve: its image replaced, its pid, credentials and descriptors kept.
    case 'reexec': {
      const image = JSON.parse(await kernel.reexec(args.pid, JSON.stringify(args.local ?? null), args.path, JSON.stringify(args.argv ?? []), JSON.stringify(args.env ?? []), args.cwd ?? '/', tab ?? '', host));
      if (args.pid === 1 && currentBootStage === 'stage1' && isStage2AfterSwitchRoot(kernel, args.pid)) {
        stage1SwitchRootVerified = true;
        currentBootStage = 'stage2';
        lastBootRes = readKernelBootStatus(kernel) ?? lastBootRes;
        if (localInitRunning && localInitState !== 'running') {
          localInitState = 'running';
          broadcastInitStatus();
          void waitForPid1BootHealthyAndMark(localInitRunId);
        }
        settleStage1Handoff(localInitRunId, { ok: true, stage: 'stage2', boot: lastBootRes });
      } else if (args.pid === 1 && currentBootStage === 'stage2') {
        const softInfo = takePendingSoftRebootEvent();
        if (softInfo) {
          bootHealthMarked = false;
          bootHealthEpoch += 1;
          lastBootRes = readKernelBootStatus(kernel) ?? lastBootRes;
          const prevSessionIds = collectActiveSessionIds();
          desktopActive = false;
          activeDesktopShell = null;
          guiActivation = null;
          stopLingeringGuiJobs(9);
          resetPortalCloudSessionState({ retireAccountPortals: false });
          const runId = localInitRunId;
          let resolveSoftReboot;
          const cutoverPromise = new Promise(resolve => { resolveSoftReboot = resolve; });
          softRebootCutoverPromise = cutoverPromise;
          // Run post-cutover worker reconciliation, PID 1 Stage 2 readiness wait, and session
          // re-establishment right after `reexec` returns so `serially` unlocks and PID 1
          // immediately loads the new `/usr/bin/init` image on the SAME Web Worker.
          setTimeout(() => {
            void finalizeSoftRebootCutover(softInfo, {
              runId,
              prevSessionIds,
              relaunchPid1: false,
              releaseCutoverGate: () => {
                if (softRebootCutoverPromise === cutoverPromise) softRebootCutoverPromise = null;
                resolveSoftReboot();
              },
            }).catch(err => {
              console.warn('Stage 2 soft-reboot cutover finalization failed:', err);
            }).finally(() => {
              if (softRebootCutoverPromise === cutoverPromise) softRebootCutoverPromise = null;
              resolveSoftReboot();
            });
          }, 0);
        }
      }
      if (kernel.is_service_image(args.pid, 'mountd')) {
        const executor = await import(asset('/executor-host.js'));
        await executor.ensureMountHost();
      }
      if (kernel.is_service_image(args.pid, 'kubelet')) {
        await ensureKubeletHostIfNeeded();
      }
      if (kernel.is_service_image(args.pid, 'netd')) {
        await ensureNetdHostIfNeeded();
      }
      return image;
    }
    case 'fork': return JSON.parse(await kernel.fork(args.pid, host, args.emptyMemory === true));
    case 'session': return JSON.parse(await kernel.session(JSON.stringify(args.pids), host));
    case 'boot_init': return JSON.parse(await kernel.boot_init(JSON.stringify(args.owner), args.token, host));
    case 'process_call': return JSON.parse(await kernel.process_call(args.pid, JSON.stringify(args.call), host));
    case 'exit': return JSON.parse(await kernel.exit(args.pid, args.status ?? 0, args.signal ?? undefined, host));
    case 'wait': return JSON.parse(await kernel.wait(args.pid, host));
    // wait4 of a process for its children (`pid`, or any).
    case 'waitchild': return JSON.parse(await kernel.waitchild(args.ppid, args.pid ?? undefined, host));
    // kill(2): as the page's account, or `from` a process this port runs, as that process.
    case 'kill': return JSON.parse(await kernel.kill(args.pid, args.signal ?? undefined, args.from ?? undefined, host));
    case 'poll': return JSON.parse(await kernel.poll(JSON.stringify(args.pids ?? [])));
    case 'tty_fds': return kernel.terminal(args.pid, args.tty, JSON.stringify(args.fds), host);
    case 'sync': return JSON.parse(await kernel.sync(host, JSON.stringify(args?.acknowledged ?? {})));
    case 'getpid': return JSON.parse(await kernel.getpid(args.pid));
    case 'cgroup_create': return JSON.parse(await kernel.cgroup_create(args.path));
    case 'cgroup_set': return JSON.parse(await kernel.cgroup_set(args.path, args.key, args.value));
    case 'cgroup_attach': return JSON.parse(await kernel.cgroup_attach(args.pid, args.path));
    case 'cgroup_remove': return JSON.parse(await kernel.cgroup_remove(args.path));
    case 'cgroup_stat': return JSON.parse(await kernel.cgroup_stat(args.path));
    case 'cgroup_list': return JSON.parse(await kernel.cgroup_list(args.path ?? '/'));
    case 'ack_freeze': await kernel.ack_freeze(args.pid, BigInt(args.freeze_gen ?? 0), !!args.parked); return null;
    case 'request_cpu_slice': return JSON.parse(kernel.request_cpu_slice(args.pid, BigInt(args.quantum_usec ?? 4000)));
    case 'account_cpu_execution': kernel.account_cpu_execution(args.pid, BigInt(args.user_usec ?? 0), BigInt(args.system_usec ?? 0), BigInt(args.reserved_slice_usec ?? 0)); return null;
    case 'cloud_renew': await kernel.cloud_renew(); return null;
    case 'boot_vfs': {
      // B2: Check committed IDB trust/install state LIVE both BEFORE and AFTER async host resets
      // so unauthorized callers fail fast without tearing down hosts, and another tab anchoring
      // trust during the async resets can never slip caller `args.opts` into `kernel.boot_vfs`.
      const inspectLiveBootVfsGate = async () => {
        let hasCommittedTrustOrInstall = false;
        if (typeof indexedDB !== 'undefined') {
          const { createOfflineInstaller } = await import(asset('/offline-installer.js'));
          offlineInstaller ??= createOfflineInstaller();
          const liveState = await offlineInstaller.getState();
          hasCommittedTrustOrInstall = Boolean(
            liveState && (
              liveState.trustRoot
              || liveState.active
              || liveState.previous
              || Object.keys(liveState.generations ?? {}).length > 0
            ),
          );
          if (hasCommittedTrustOrInstall) {
            if (liveState?.trustRoot?.rawTrustB64) {
              const liveTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
                decodeBase64UrlStrict(liveState.trustRoot.rawTrustB64),
              );
              if (kernel && typeof kernel.set_trust === 'function') {
                kernel.set_trust(liveTrustJson);
              }
              if (kernel && typeof kernel.set_allow_unsigned_oci_dev === 'function') {
                kernel.set_allow_unsigned_oci_dev(false);
              }
              if (bootOptsCached) {
                bootOptsCached = {
                  ...bootOptsCached,
                  trustJson: liveTrustJson,
                  allowUnsignedKernel: false,
                };
              }
            } else if (bootOptsCached) {
              bootOptsCached = { ...bootOptsCached, allowUnsignedKernel: false };
            }
          }
        }
        const isLegacyUnanchoredDev = releaseId === 'legacy'
          && !hasCommittedTrustOrInstall
          && !bootOptsCached?.trustJson
          && bootOptsCached?.allowUnsignedKernel === true
          && isLoopbackHost();
        if (!isLegacyUnanchoredDev && args.opts != null) {
          throw { errno: 'EPERM', detail: 'boot_vfs options are forbidden on authenticated or non-loopback boots.' };
        }
        return isLegacyUnanchoredDev;
      };

      const preResetDev = await inspectLiveBootVfsGate();
      if (!preResetDev) {
        await refreshAuthenticatedBootTrustForReboot();
      }
      await resetKubeletHostIfLoaded();
      await resetNetdHostIfLoaded();
      await resetWsHostIfLoaded();
      await (await import(asset('/executor-host.js'))).resetMountHost();
      // Re-verify immediately before forwarding to `kernel.boot_vfs` (post-reset TOCTOU closure).
      const isLegacyUnanchoredDev = await inspectLiveBootVfsGate();
      if (!isLegacyUnanchoredDev) {
        await refreshAuthenticatedBootTrustForReboot();
      }
      const bootVfsOptsJson = isLegacyUnanchoredDev
        ? (args.opts != null ? (typeof args.opts === 'string' ? args.opts : JSON.stringify(args.opts)) : undefined)
        : (bootOptsCached ? JSON.stringify(bootOptsCached) : undefined);
      await kernel.boot_vfs(bootVfsOptsJson);
      return null;
    }
    case 'session_begin': {
      const res = await kernel.session_begin(args.sessionId, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []));
      sessionBeginSeq += 1;
      return res;
    }
    case 'set_active_session': kernel.set_active_session(args.sessionId ?? undefined); return null;
    case 'session_end': await kernel.session_end(args.sessionId); return null;
    case 'list_mounts': return await kernel.list_mounts(args.sessionId ?? '');
    case 'vfs_sys': return JSON.parse(await kernel.vfs_sys(args.sessionId ?? '', typeof args.batch === 'string' ? args.batch : JSON.stringify(args.batch), args.fdEpoch));
    case 'vfs_open_read': return await kernel.vfs_open_read(
      args.sessionId ?? '',
      args.path,
      args.rangeStart != null ? BigInt(args.rangeStart) : undefined,
      args.rangeEnd != null ? BigInt(args.rangeEnd) : undefined,
      !!args.headOnly,
      !!args.sudo,
    );
    case 'vfs_read_stream_chunk': return await kernel.vfs_read_stream_chunk(args.sessionId, args.streamId, args.maxBytes ?? undefined);
    case 'vfs_close_read_stream': await kernel.vfs_close_read_stream(args.sessionId, args.streamId); return null;
    case 'vfs_pwrite_chunk': {
      const r = await kernel.vfs_pwrite_chunk(
        args.sessionId ?? '',
        args.fd,
        BigInt(args.offset ?? 0),
        args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data),
        args.chunkIndex != null ? BigInt(args.chunkIndex) : undefined,
      );
      return typeof r === 'number' ? r : (r?.written ?? 0);
    }
    case 'proc_spawn_init': {
      const opts = typeof args.opts === 'string' ? JSON.parse(args.opts) : args.opts;
      if (!internal && opts.serviceGrant != null) throw { errno: 'EPERM' };
      return await kernel.proc_spawn_init(JSON.stringify(opts));
    }
    case 'proc_authorize_service_grant': return kernel.proc_authorize_service_grant(args.pid);
    case 'proc_apply_service_grant':
      if (!internal) throw { errno: 'EPERM' };
      return await kernel.proc_apply_service_grant(args.pid, args.parentPid, typeof args.grant === 'string' ? args.grant : JSON.stringify(args.grant));
    case 'proc_fork': return kernel.proc_fork(args.parentPid, args.childPid, args.cloneFlags ?? 0);
    case 'proc_exec_preserve': await kernel.proc_exec_preserve(args.pid); return null;
    case 'proc_set_creds': kernel.proc_set_creds(args.pid, args.uid, args.gid, new Uint32Array(args.groups ?? []), args.token ?? undefined, args.cloudAccess !== false); return null;
    case 'proc_set_umask': return kernel.proc_set_umask(args.pid, args.umask);
    case 'proc_close_server_fds': await kernel.proc_close_server_fds(args.pid); return null;
    case 'proc_exit': await kernel.proc_exit(args.pid); return null;
    case 'sys_chdir': await kernel.sys_chdir(args.pid, args.path); return null;
    case 'sys_fchdir': await kernel.sys_fchdir(args.pid, args.kfd); return null;
    case 'sys_chroot': await kernel.sys_chroot(args.pid, args.path); return null;
    case 'sys_getcwd': return await kernel.sys_getcwd(args.pid);
    case 'sys_mount': await kernel.sys_mount(args.pid, args.source ?? undefined, args.target, args.fstype ?? undefined, BigInt(args.flags ?? 0), args.data ?? undefined); return null;
    case 'sys_umount2': await kernel.sys_umount2(args.pid, args.target, args.flags ?? 0); return null;
    case 'sys_statfs': return await kernel.sys_statfs(args.pid, args.dirfd ?? 0x7ffffffe, args.path);
    case 'sys_fstatfs': return await kernel.sys_fstatfs(args.pid, args.kfd);
    case 'sys_unshare': kernel.sys_unshare(args.pid, args.flags ?? 0); return null;
    case 'sys_setns': kernel.sys_setns(args.pid, args.kfd, args.nstype ?? 0); return null;
    case 'proc_openat': return await kernel.proc_openat(args.pid, args.dirfd, args.path, args.oflags ?? 0, args.mode ?? 0, !!args.cloexec);
    case 'proc_statat': return await kernel.proc_statat(args.pid, args.dirfd, args.path, args.follow !== false);
    case 'proc_accessat': await kernel.proc_accessat(args.pid, args.dirfd, args.path, args.amode ?? 0, args.follow !== false); return null;
    case 'proc_mkdirat': await kernel.proc_mkdirat(args.pid, args.dirfd, args.path, args.mode ?? 0o777); return null;
    case 'proc_mknodat': await kernel.proc_mknodat(args.pid, args.dirfd, args.path, args.mode, args.rdev ?? undefined); return null;
    case 'proc_unlinkat': await kernel.proc_unlinkat(args.pid, args.dirfd, args.path, !!args.removedir); return null;
    case 'proc_renameat': await kernel.proc_renameat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, args.flags ?? 0); return null;
    case 'proc_linkat': await kernel.proc_linkat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, !!args.follow); return null;
    case 'proc_symlinkat': await kernel.proc_symlinkat(args.pid, args.target, args.newdirfd, args.linkpath); return null;
    case 'proc_readlinkat': return await kernel.proc_readlinkat(args.pid, args.dirfd, args.path);
    case 'proc_utimensat': {
      const encodeTime = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
      await kernel.proc_utimensat(args.pid, args.dirfd, args.path, encodeTime(args.atime), encodeTime(args.mtime), args.follow !== false);
      return null;
    }
    case 'proc_sys': {
      const batchStr = typeof args.batch === 'string' ? args.batch : JSON.stringify(args.batch);
      const res = JSON.parse(await kernel.proc_sys(args.pid, batchStr));
      if (batchStr.includes('"kill"') || pendingSoftRebootEvent) {
        scheduleKillReconcile();
      }
      return res;
    }
    case 'kfd_read': return await kernel.kfd_read(args.pid, args.kfd, args.len);
    case 'kfd_write': return await kernel.kfd_write(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data));
    case 'kfd_pread': return await kernel.kfd_pread(args.pid, args.kfd, args.len, BigInt(args.offset ?? 0));
    case 'kfd_pwrite': return await kernel.kfd_pwrite(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data), BigInt(args.offset ?? 0));
    case 'kfd_seek': return (await kernel.kfd_seek(args.pid, args.kfd, BigInt(args.offset ?? 0), args.whence ?? 0)).toString();
    case 'kfd_readdir': return await kernel.kfd_readdir(args.pid, args.kfd);
    case 'kfd_fstat': return await kernel.kfd_fstat(args.pid, args.kfd);
    case 'kfd_ftruncate': await kernel.kfd_ftruncate(args.pid, args.kfd, BigInt(args.size ?? 0)); return null;
    case 'kfd_futimens': {
      const encodeTime = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
      await kernel.kfd_futimens(args.pid, args.kfd, encodeTime(args.atime), encodeTime(args.mtime));
      return null;
    }
    case 'kfd_fsync': await kernel.kfd_fsync(args.pid, args.kfd, !!args.dataOnly); return null;
    case 'kfd_set_append': kernel.kfd_set_append(args.pid, args.kfd, !!args.append); return null;
    case 'kfd_is_append': return kernel.kfd_is_append(args.pid, args.kfd);
    case 'kfd_lock': await kernel.kfd_lock(args.pid, args.kfd, args.family, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined, !!args.wait); return null;
    case 'kfd_cancel': kernel.kfd_cancel(args.pid, args.kfd); return null;
    case 'kfd_unlock': await kernel.kfd_unlock(args.pid, args.kfd, args.family, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined); return null;
    case 'kfd_test_lock': return await kernel.kfd_test_lock(args.pid, args.kfd, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined);
    case 'kfd_dup': return kernel.kfd_dup(args.pid, args.kfd);
    case 'kfd_dup2': return await kernel.kfd_dup2(args.pid, args.oldKfd, args.newKfd);
    case 'kfd_set_cloexec': kernel.kfd_set_cloexec(args.pid, args.kfd, !!args.cloexec); return null;
    case 'kfd_is_cloexec': return kernel.kfd_is_cloexec(args.pid, args.kfd);
    case 'kfd_close': await kernel.kfd_close(args.pid, args.kfd); return null;
    case 'thread_spawn': return kernel.thread_spawn(args.tgid, args.clearChildTid ?? undefined, args.initialMask ?? 0);
    case 'thread_exit': return kernel.thread_exit(args.tgid, args.tid);
    case 'exit_group': return kernel.exit_group(args.tgid, args.callerTid, args.code ?? 0, args.signal ?? undefined);
    case 'tgkill': return kernel.tgkill(args.callerTgid, args.targetTgid, args.targetTid, args.signal);
    case 'addr_space': return kernel.addr_space(args.pid);
    case 'anon_poll': return kernel.anon_poll(args.pid, args.kfd);
    case 'uring_ring_meta': return kernel.uring_ring_meta(args.pid, args.ringKfd);
    case 'uring_enter': return await kernel.uring_enter(args.pid, args.ringKfd, typeof args.req === 'string' ? args.req : JSON.stringify(args.req));
    case 'pty_register': kernel.pty_register(args.index, args.uid ?? 0, args.gid ?? 0, args.mode ?? 0o600); return null;
    case 'pty_close': return kernel.pty_close(args.index);
    case 'proc_resolve_exec': return await kernel.proc_resolve_exec(args.pid, args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.pathEnv ?? undefined, !!args.searchPath);
    case 'session_resolve_exec': return await kernel.session_resolve_exec(args.sessionId ?? '', args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.cwd ?? '/', args.pathEnv ?? undefined, !!args.searchPath, !!args.sudo);
    case 'release_exec_ticket': kernel.release_exec_ticket(args.ticket); return null;
    case 'take_local_exec_bytes': return kernel.take_local_exec_bytes(args.ticket ?? args.digest, args.checkOnly);
    case 'varlink_local_call': {
      const [mod, executor] = await Promise.all([
        ensureVarlinkBridgeLoaded(),
        import(asset('/executor-host.js')),
      ]);
      const { socketInterface, qualifiedMethod } = mod.resolveQualifiedCall(args.interfaceName, args.method);
      const activeUid = login?.current?.()?.session?.uid ?? JSON.parse(kernel.boot_status())?.account?.uid ?? 0;
      if (activeUid !== 0 && !VARLINK_LOCAL_ANY_UID_METHODS.has(qualifiedMethod)) {
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason: `localCall requires uid 0 for '${qualifiedMethod}' (active uid=${activeUid})` },
          reason: `localCall requires uid 0 for '${qualifiedMethod}' (active uid=${activeUid})`,
        };
      }
      return await mod.localVarlinkSocketCall({
        socketOp: sockArgs => executor.mountSocketOp({ pid: 1, args: sockArgs }),
        interfaceName: socketInterface,
        method: qualifiedMethod,
        parameters: args.parameters ?? {},
        timeoutMs: args.timeoutMs ?? 15000,
      });
    }
    case 'varlink_configure_host': {
      const mod = await ensureVarlinkBridgeLoaded();
      const activeUid = login?.current?.()?.session?.uid ?? JSON.parse(kernel.boot_status())?.account?.uid ?? 0;
      if (activeUid !== 0) {
        const reason = `configureHost requires uid 0 (active uid=${activeUid})`;
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason },
          reason,
        };
      }
      if (args == null || args.clear === true || args.hostOrgId === null) {
        resetPinnedVarlinkHost();
        return { ok: true, configured: false, hostOrgId: null, hostId: null };
      }
      const orgId = normalizeVarlinkHostOrgId(args.hostOrgId);
      if (!orgId) {
        throw { errno: 'EINVAL', detail: 'Varlink configureHost requires a valid hostOrgId (org:<slug>).' };
      }
      const hostId = args.hostId === undefined ? 'browser-local' : normalizeVarlinkHostId(args.hostId);
      if (!hostId) {
        throw { errno: 'EINVAL', detail: 'Varlink configureHost requires a valid non-empty hostId.' };
      }
      try {
        const cloud = kernel ? JSON.parse(kernel.cloud_status()) : null;
        const sessionOrgId = cloud?.signed_in === true
          ? normalizeVarlinkHostOrgId(cloud?.scope?.org_id)
          : null;
        if (sessionOrgId && sessionOrgId !== orgId) {
          const reason = `hostOrgId '${orgId}' conflicts with active host Cloud session org '${sessionOrgId}'`;
          return {
            ok: false,
            error: mod.ERR_PERMISSION_DENIED,
            parameters: { reason },
            reason,
          };
        }
      } catch {}
      pinnedVarlinkHost = Object.freeze({ orgId, hostId });
      return {
        ok: true,
        configured: true,
        hostOrgId: pinnedVarlinkHost.orgId,
        hostId: pinnedVarlinkHost.hostId,
      };
    }
    case 'varlink_remote_pqc_call': {
      const [mod, executor] = await Promise.all([
        ensureVarlinkBridgeLoaded(),
        import(asset('/executor-host.js')),
      ]);
      const authorizeUrl = validateSameOriginAuthorizeUrl(args.authorizeUrl);
      const pinnedHost = resolvePinnedVarlinkHost();
      if (!pinnedHost) {
        const reason = 'Varlink responder host identity (hostOrgId/hostId) is not configured on this host (fail-closed)';
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason },
          reason,
          authz: { allowed: false, error: mod.ERR_PERMISSION_DENIED, reason },
        };
      }
      // B1 invariant: NEVER trust caller-supplied `args.hostOrgId`, `args.hostId`, or
      // `args.resourceId` on the responder side. Pass ONLY the host-pinned identity into
      // `BrowserVarlinkTunnelResponder`.
      return await mod.callRemotePqcTunnel({
        interfaceName: args.interfaceName ?? null,
        method: args.method,
        parameters: args.parameters ?? {},
        bearerJwt: args.bearerJwt,
        orgId: args.orgId,
        hostOrgId: pinnedHost.orgId,
        targetHost: args.targetHost ?? null,
        hostId: pinnedHost.hostId,
        authorizeUrl,
        channelId: args.channelId,
        timeoutMs: args.timeoutMs ?? 15000,
        socketOp: sockArgs => executor.mountSocketOp({ pid: 1, args: sockArgs }),
      });
    }
    default: throw { errno: 'ENOSYS', detail: `no client-kernel call ${type}` };
  }
}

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
    self.kernel = kernel;
    self.kernelRequest = async (type, args) => {
      const run = () => dispatch({ type, args }, host.id, host.tab, true);
      return await (isConcurrentCall(type) ? run() : serially(run)).catch(error => {
        const refused = failure(error);
        throw Object.assign(new Error(refused.detail ?? refused.errno), refused);
      });
    };
    if (message.bootOverride && typeof message.bootOverride === 'object' && !starting) {
      if (!queuedBootOverride || typeof queuedBootOverride !== 'object') {
        queuedBootOverride = { ...message.bootOverride };
      } else {
        queuedBootOverride = {
          ...queuedBootOverride,
          forceBootMenu: Boolean(queuedBootOverride.forceBootMenu || message.bootOverride.forceBootMenu),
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
        const portal = Number.isInteger(portalReqId) ? guiPortals.get(portalReqId) : null;
        // B1: Synchronously take & clear the single-use Worker-internal grant token BEFORE any
        // check or await so a portal authorization can NEVER be replayed or probed twice.
        const grantToken = portal?.vaultGrantToken ?? null;
        if (portal) portal.vaultGrantToken = null;
        const curCloudGen = portalCloudMint.getSessionGen();
        if (
          !isPortalBoundRpc
          || !portal
          || portal.kind !== 'account'
          || !portal.cloudAccess
          || !currentPortal(portal)
          || portal.cloudSessionGen !== curCloudGen
          || !grantToken
        ) {
          if (grantToken) vaultHost.revokePortalVaultGrant(grantToken);
          throw Object.assign(new Error('Account portal request is unauthorized, expired, or already consumed.'), { errno: 'EACCES' });
        }
        const liveCloud = stage0CloudStatus();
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
      const value = await vaultHost.handleRpc(message.type, cleanArgs, internalCtx);
      port.postMessage({ v: VERSION, id: message.id, ok: value });
      return;
    }
    if (STAGE0_RPCS.has(message.type)) {
      // Phase 3 R3 H14: Handle `{ clear: true }` synchronously and capture BOTH
      // `portalCloudMint` session generation AND `cloudEspEpoch` synchronously at RPC entry
      // BEFORE `await stage0Ready`, so any clear/lock/sign-out/account-switch while Stage 0
      // initializes immediately fences out pending `stage0_load_cloud_esp` calls.
      if (message.type === 'stage0_load_cloud_esp' && message.args?.clear === true) {
        clearStage0CloudEsps();
        port.postMessage({ v: VERSION, id: message.id, ok: { ok: true, cleared: true, entries: [] } });
        return;
      }
      const rpcEspSessionGen = portalCloudMint.getSessionGen();
      const rpcStartEspEpoch = cloudEspEpoch;
      if (!starting) void boot(message.bootOverride ?? null).catch(() => {});
      await stage0Ready;
      self.kernel = kernel;
      const a = message.args ?? {};
      let value;
      if (message.type === 'stage0_status') {
        const paused = stage0PausedState;
        if (paused) {
          try {
            const freshEsp = JSON.parse(await kernel.stage0_inspect(
              cowfsStore,
              stage0CachedProfile ? JSON.stringify(stage0CachedProfile) : undefined,
              bootOptsCached ? JSON.stringify(bootOptsCached) : undefined,
            ));
            if (stage0PausedState === paused) {
              stage0PausedState = { ...paused, esp: freshEsp, cloudEntries: getCachedCloudEspEntries() };
            }
          } catch {}
        }
        value = {
          ...(stage0PausedState ?? { paused: false }),
          cloudEntries: getCachedCloudEspEntries(),
          cloudSignedIn: stage0CloudStatus()?.signed_in === true,
        };
      } else if (message.type === 'stage0_boot') {
        if (!stage0SelectionWait) {
          if (stage0BootInFlight) {
            throw Object.assign(new Error('Stage 0 boot attempt already in progress'), { errno: 'EBUSY' });
          }
          value = { ok: currentBootStage === 'stage2', stage: currentBootStage, ...(lastBootRes ? { boot: lastBootRes } : {}) };
        } else {
          const resultPromise = new Promise((resolve, reject) => {
            stage0BootInFlight = true;
            const waiter = stage0SelectionWait;
            stage0SelectionWait = null;
            waiter.resolve({ ...a, onAttemptResult: result => result.error ? reject(result.error) : resolve(result) });
          });
          value = await resultPromise;
        }
      } else if (message.type === 'stage0_esp_set_default') {
        value = JSON.parse(await kernel.esp_set_default(cowfsStore, String(a.entryId ?? '')));
      } else if (message.type === 'stage0_esp_save_entry') {
        value = JSON.parse(await kernel.esp_save_entry(
          cowfsStore,
          typeof a.entry === 'string' ? a.entry : JSON.stringify(a.entry ?? {}),
          Boolean(a.setDefault),
        ));
      } else if (message.type === 'stage0_cloud_sign_in') {
        const scope = a.scope;
        if (!validStage0Scope(scope)) {
          throw Object.assign(new Error('Invalid Stage 0 Cloud boot scope'), { errno: 'EINVAL' });
        }
        clearStage0CloudEsps();
        const stage0Uid = Number(a.cloudUid ?? 0);
        kernelCloudSignInSeq += 1;
        stage0TransientBootSignInSeq = kernelCloudSignInSeq;
        lastKernelCloudSignInUid = stage0Uid;
        lastKernelCloudSignInScope = scope;
        value = JSON.parse(await kernel.cloud_sign_in(
          String(a.cloudUser ?? ''),
          stage0Uid,
          Number(a.cloudGid ?? a.cloudUid ?? 0),
          JSON.stringify(Array.isArray(a.cloudGroups) ? a.cloudGroups : []),
          JSON.stringify(scope),
        ));
        resetPortalCloudSessionState({ retireAccountPortals: false });
      } else if (message.type === 'stage0_load_cloud_esp') {
        if (a.clear === true) {
          clearStage0CloudEsps();
          value = { ok: true, cleared: true, entries: [] };
        } else {
          // Phase 3 R2 H17 + R3 H14: Use `rpcEspSessionGen` and `rpcStartEspEpoch` captured
          // synchronously BEFORE `await stage0Ready`, and roll back any transient `cloud_sign_in`
          // committed mid-flight if clear/lock/sign-out/account-switch fires before completion.
          const espSessionGen = rpcEspSessionGen;
          let startEspEpoch = rpcStartEspEpoch;
          const espFenceStale = () => (
            portalCloudMint.getSessionGen() !== espSessionGen
            || cloudEspEpoch !== startEspEpoch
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
          const curCloud = stage0CloudStatus();
          let espStartUid = curCloud?.signed_in === true ? (curCloud.cloud_uid ?? null) : null;
          let didTransientSignIn = false;
          let mySignInSeq = 0;
          let signedInUid = null;
          const rollbackStaleEspSignIn = async () => {
            if (!didTransientSignIn) return;
            didTransientSignIn = false;
            const post = stage0CloudStatus();
            const newerSignInStarted = kernelCloudSignInSeq !== mySignInSeq;
            const clobberedNewer = Boolean(
              newerSignInStarted
              && post?.signed_in === true
              && post.cloud_uid === signedInUid
              && matchesBootScope(post.scope, roScope)
              && (lastKernelCloudSignInUid !== signedInUid
                || !lastKernelCloudSignInScope
                || !matchesBootScope(lastKernelCloudSignInScope, roScope)),
            );
            if (newerSignInStarted && !clobberedNewer) return;
            clearKernelVolumeKeyMaterial();
            if (post?.signed_in === true) {
              try {
                if (typeof kernel?.cloud_sign_out === 'function') {
                  await kernel.cloud_sign_out();
                } else if (typeof kernel?.cloud_revoke_tokens_only === 'function') {
                  await kernel.cloud_revoke_tokens_only();
                }
              } catch {}
            }
            if (clobberedNewer) {
              clearStage0CloudEsps();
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
              clearKernelVolumeKeyMaterial();
              startEspEpoch = clearStage0CloudEsps();
            }
            espStartUid = nextUid;
            signedInUid = nextUid;
            mySignInSeq = ++kernelCloudSignInSeq;
            lastKernelCloudSignInUid = nextUid;
            lastKernelCloudSignInScope = roScope;
            didTransientSignIn = true;
            try {
              await kernel.cloud_sign_in(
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
          if (typeof kernel?.stage0_inspect_cloud_esp !== 'function') {
            throw Object.assign(new Error('Kernel does not support stage0_inspect_cloud_esp.'), { errno: 'ENOSYS' });
          }
          let parsed;
          try {
            parsed = JSON.parse(await kernel.stage0_inspect_cloud_esp(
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
            stage0TransientBootSignInSeq = mySignInSeq;
          }
          if (espFenceStale()) {
            await rollbackStaleEspSignIn();
            throw Object.assign(new Error('Cloud session or ESP state changed while inspecting Cloud /boot ESP.'), { errno: 'ESTALE' });
          }
          const postCloud = stage0CloudStatus();
          if (
            postCloud?.signed_in !== true
            || (espStartUid !== null && postCloud?.cloud_uid !== espStartUid)
          ) {
            await rollbackStaleEspSignIn();
            clearStage0CloudEsps();
            throw Object.assign(new Error('Cloud session changed while inspecting Cloud /boot ESP.'), { errno: 'ESTALE' });
          }
          const entries = Array.isArray(parsed?.entries) ? parsed.entries : [];
          stage0CloudEsps.set(`${tenant}/${volumeId}`, {
            tenant,
            volumeId,
            expectedPublicRoot,
            esp: parsed,
            entries,
          });
          if (stage0PausedState) {
            stage0PausedState = { ...stage0PausedState, cloudEntries: getCachedCloudEspEntries() };
          }
          value = parsed;
        }
      } else if (message.type === 'stage1_crypttab_reply') {
        value = stage1CrypttabBroker.reply(a);
      } else if (message.type === 'stage0_reset_legacy_profile') {
        const nextProfile = bootProfileStore ? await bootProfileStore.resetLegacyGeneration() : null;
        if (offlineInstaller?.resetLegacyProfile) {
          await offlineInstaller.resetLegacyProfile();
        } else {
          await resetLegacyOfflineState();
        }
        stage0CachedProfile = nextProfile;
        if (stage0PausedState?.failure?.kind === 'legacy_profile') {
          stage0PausedState = { ...stage0PausedState, failure: null };
        }
        value = { ok: true, reset: true, profile: nextProfile };
      } else if (message.type === 'stage0_reset_legacy_root') {
        // Phase 4 R2 H9: Strictly gate legacy root deletion on active
        // `amutable_legacy_etc_reset_required` recovery AND exact `recovery.volume_uuid` match!
        const activeFailure = stage0PausedState?.failure ?? null;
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
        if (typeof kernel?.boot_reset_root_volume !== 'function') {
          throw Object.assign(new Error('Kernel does not support boot_reset_root_volume.'), { errno: 'ENOSYS' });
        }
        const statusJson = await kernel.boot_reset_root_volume(volumeUuid);
        const status = typeof statusJson === 'string' ? JSON.parse(statusJson) : statusJson;
        let nextProfile = stage0CachedProfile;
        if (bootProfileStore) {
          // Phase 4 R2 B9: Reset `default_user` to `'root'` alongside clearing `volume_uuid`
          // so upgraded Phase 3 browser profiles (`default_user: 'user'`) boot cleanly!
          nextProfile = await bootProfileStore.update(p => {
            if (p.root && typeof p.root === 'object' && p.root.cow_fs) {
              p.root.cow_fs.volume_uuid = null;
            }
            p.default_user = 'root';
            p.recovery = false;
            return p;
          });
        }
        stage0CachedProfile = nextProfile;
        if (stage0PausedState?.failure?.kind === 'amutable_legacy_etc_reset_required') {
          stage0PausedState = { ...stage0PausedState, failure: null };
        }
        value = { ok: true, reset: true, volume_uuid: volumeUuid, profile: nextProfile, status };
      } else if (message.type === 'stage0_factory_reset') {
        if (stage0PausedState?.paused !== true) {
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
        if (typeof kernel?.stage0_factory_reset !== 'function') {
          throw Object.assign(new Error('Kernel does not support stage0_factory_reset.'), { errno: 'ENOSYS' });
        }
        // Phase 5 R2 H2: Authenticate a short-lived RW cloud session scoped strictly to
        // `[cloudVolumeId]` BEFORE calling `kernel.stage0_factory_reset` so Cloud `/var`
        // `POST /api/volumes/factory-reset` carries a valid RW `X-Process-Token`, and revoke
        // the transient RW session in `finally` so Stage 0 never retains write authority.
        const resetSessionGen = rpcEspSessionGen;
        const resetFenceStale = () => portalCloudMint.getSessionGen() !== resetSessionGen;
        let didTransientCloudResetSignIn = false;
        let resetSignInSeq = 0;
        let resetSignedInUid = null;
        let resetRwScope = null;
        const cleanupTransientResetSignIn = async () => {
          if (!didTransientCloudResetSignIn) return;
          didTransientCloudResetSignIn = false;
          const post = stage0CloudStatus();
          const newerSignInStarted = kernelCloudSignInSeq !== resetSignInSeq;
          const clobberedNewer = Boolean(
            newerSignInStarted
            && post?.signed_in === true
            && post.cloud_uid === resetSignedInUid
            && resetRwScope
            && matchesBootScope(post.scope, resetRwScope)
            && (lastKernelCloudSignInUid !== resetSignedInUid
              || !lastKernelCloudSignInScope
              || !matchesBootScope(lastKernelCloudSignInScope, resetRwScope)),
          );
          if (newerSignInStarted && !clobberedNewer) return;
          clearKernelVolumeKeyMaterial();
          if (post?.signed_in === true) {
            try {
              if (typeof kernel?.cloud_sign_out === 'function') {
                await kernel.cloud_sign_out();
              } else if (typeof kernel?.cloud_revoke_tokens_only === 'function') {
                await kernel.cloud_revoke_tokens_only();
              }
            } catch {}
          }
          clearStage0CloudEsps();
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
          const curCloud = stage0CloudStatus();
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
              clearKernelVolumeKeyMaterial();
              clearStage0CloudEsps();
            }
            resetSignedInUid = nextUid;
            resetSignInSeq = ++kernelCloudSignInSeq;
            lastKernelCloudSignInUid = nextUid;
            lastKernelCloudSignInScope = resetRwScope;
            didTransientCloudResetSignIn = true;
            try {
              await kernel.cloud_sign_in(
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
          rawResp = await kernel.stage0_factory_reset(cowfsStore, JSON.stringify(resetReq));
        } finally {
          await cleanupTransientResetSignIn();
        }
        const parsedResp = typeof rawResp === 'string' ? JSON.parse(rawResp) : rawResp;
        await flushPendingBootAndSecurityState(kernel);
        let refreshedEsp = stage0PausedState?.esp ?? null;
        try {
          refreshedEsp = JSON.parse(await kernel.stage0_inspect(
            cowfsStore,
            stage0CachedProfile ? JSON.stringify(stage0CachedProfile) : undefined,
            bootOptsCached ? JSON.stringify(bootOptsCached) : undefined,
          ));
          if (stage0PausedState) {
            stage0PausedState = {
              ...stage0PausedState,
              esp: refreshedEsp,
              cloudEntries: getCachedCloudEspEntries(),
            };
          }
        } catch {}
        value = { ok: true, ...parsedResp, esp: refreshedEsp };
      }
      port.postMessage({ v: VERSION, id: message.id, ok: value });
      return;
    }
    try { await boot(message.bootOverride ?? null); self.kernel = kernel; } catch (error) {
      if (message.type === 'mount_overlay') {
        port.postMessage({ v: VERSION, id: message.id, ok: null }); return;
      }
      throw error;
    }
    let value;
    if (message.type.startsWith('gui_') || message.type.startsWith('overlay_')) value = await guiRequest(message.type, message.args ?? {});
    else if (message.type === 'run' || message.type === 'unix_rpc' || message.type.startsWith('source_') || message.type.startsWith('mount_') || message.type.startsWith('run_') || message.type.startsWith('console_') || message.type.startsWith('attachment_') || message.type.startsWith('seat_') || ['deliver_signal', 'reconcile'].includes(message.type)) {
      if (message.type.startsWith('mount_')) await awaitLoginRefresh();
      const executor = await import(asset('/executor-host.js'));
      executor.setLoginRefreshWaiter?.(awaitLoginRefresh);
      if (message.type === 'console_grant') await login.tick();
      executor.setSharingPolicy(() => login.current());
      value = await executor.request(message.type, message.args ?? {}, value => port.postMessage({ v: VERSION, type: 'event', event: message.type.startsWith('attachment_') ? 'attachment' : 'run', value }), value => broadcast({ v: VERSION, type: 'event', event: 'seat', value }));
    } else if (isConcurrentCall(message.type)) value = await dispatch(message, host.id, host.tab);
    else value = await serially(() => dispatch(message, host.id, host.tab));
    port.postMessage({ v: VERSION, id: message.id, ok: value });
  } catch (error) {
    port.postMessage({ v: VERSION, id: message.id, err: failure(error) });
  }
}

// Exactly one host owns this dedicated Worker instance.
self.onmessage = ({ data }) => handle(self, data);
// Renew local login session leases (zero network RPCs) and remote ServiceAuth v2 / CloudFs leases
// only when explicitly signed in to Cloud.
setInterval(() => {
  if (login && !loginRefreshActive && loginRefreshPending === 0 && !softRebootCutoverPromise) void login.tick().catch(() => {});
}, 5000);
setInterval(() => { if (kernel) void kernel.cloud_renew().catch(() => {}); }, 30000);
