import { isValidCloudTenant } from '../boot-target.js';
import { releaseId } from '../../release.js';

export function initLifecycle(kernelCtx) {
async function awaitLoginRefresh() {
  while (kernelCtx.loginRefreshPending > 0 || kernelCtx.loginRefreshActive || kernelCtx.softRebootCutoverPromise) {
    if (kernelCtx.softRebootCutoverPromise) {
      await kernelCtx.softRebootCutoverPromise.catch(() => {});
    }
    if (kernelCtx.loginRefreshPending > 0 || kernelCtx.loginRefreshActive) {
      await kernelCtx.loginRefreshTail;
    }
  }
}
async function beforeEndWorkspace(sid) {
  if (!sid) return;
  while (kernelCtx.loginRefreshTeardownPromise) {
    await kernelCtx.loginRefreshTeardownPromise;
  }
  if (kernelCtx.loginRefreshActive || kernelCtx.loginRefreshPending > 0) return;
  if (!kernelCtx.activeDesktopShell || kernelCtx.activeDesktopShell.sid !== sid) return;
  const stopTarget = kernelCtx.activeDesktopShell;
  const task = (async () => {
    try {
      const executor = kernelCtx.guiExecutor ?? await import(kernelCtx.asset('/executor-host.js'));
      kernelCtx.guiExecutor = executor;
      await kernelCtx.stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
      if (kernelCtx.activeDesktopShell === stopTarget) kernelCtx.activeDesktopShell = null;
    } catch (err) {
      console.warn('beforeEndWorkspace desktop-shell stop failed:', err);
    }
  })();
  kernelCtx.pendingWorkspaceShellStop = task;
  try {
    await task;
  } finally {
    if (kernelCtx.pendingWorkspaceShellStop === task) kernelCtx.pendingWorkspaceShellStop = null;
  }
}
self.__osWaitLoginRefresh = awaitLoginRefresh;
self.__osBeforeEndWorkspace = beforeEndWorkspace;
kernelCtx.offlineInstaller = undefined;
kernelCtx.bootedOfflineReleaseId = null;
kernelCtx.bootedOfflinePinned = false;
kernelCtx.bootHealthMarked = false;
kernelCtx.bootHealthEpoch = 0;
kernelCtx.activeBootHealthWait = null;
kernelCtx.stage1SwitchRootVerified = false;
kernelCtx.stage1HandoffWait = null;
kernelCtx.bootOptsCached = null;
let kubeletHostLoaded = false;
let netdHostLoaded = false;
let wsHostLoaded = false;
async function ensureKubeletHostIfNeeded() {
  kubeletHostLoaded = true;
  const [{ ensureKubeletHost }, executor] = await Promise.all([
    import(kernelCtx.asset('/kubelet-agent.js')),
    import(kernelCtx.asset('/executor-host.js')),
  ]);
  await ensureKubeletHost({
    kernel: kernelCtx.kernel,
    asset: kernelCtx.asset,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
    getTrustPolicy: () => ({
      trustJson: typeof kernelCtx.bootOptsCached?.trustJson === 'string' ? kernelCtx.bootOptsCached.trustJson : null,
      allowUnsignedDev:
        releaseId === 'legacy'
        && kernelCtx.isLoopbackHost()
        && !kernelCtx.bootOptsCached?.trustJson
        && kernelCtx.bootOptsCached?.allowUnsignedKernel === true,
    }),
  });
}
async function resetKubeletHostIfLoaded() {
  if (!kubeletHostLoaded) return;
  const { resetKubeletHost } = await import(kernelCtx.asset('/kubelet-agent.js'));
  await resetKubeletHost();
}
async function ensureNetdHostIfNeeded() {
  netdHostLoaded = true;
  const [{ ensureNetdHost }, executor] = await Promise.all([
    import(kernelCtx.asset('/netd-host.js')),
    import(kernelCtx.asset('/executor-host.js')),
  ]);
  await ensureNetdHost({
    kernel: kernelCtx.kernel,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
  });
}
async function resetNetdHostIfLoaded() {
  if (!netdHostLoaded) return;
  const { resetNetdHost } = await import(kernelCtx.asset('/netd-host.js'));
  await resetNetdHost();
}
async function ensureWsHostIfNeeded() {
  wsHostLoaded = true;
  const [{ ensureWsHost }, executor] = await Promise.all([
    import(kernelCtx.asset('/ws-host.js')),
    import(kernelCtx.asset('/executor-host.js')),
  ]);
  await ensureWsHost({
    kernel: kernelCtx.kernel,
    socketOp: args => executor.mountSocketOp({ pid: 1, args }),
  });
}
async function resetWsHostIfLoaded() {
  if (!wsHostLoaded) return;
  const { resetWsHost } = await import(kernelCtx.asset('/ws-host.js'));
  await resetWsHost();
}
self.ensureWsHost = ensureWsHostIfNeeded;
// Lazy overlay transport bridge (`Phase 10b #87`): ZERO imports or network calls at boot.
// `/overlay-transport.js` is imported strictly on first `ioctl(/dev/net/tun, TUNSETIFF, ...)`.
kernelCtx.overlayMod = null;
let overlayWakeFn = null;
const pendingOverlayRtc = new Map();
let nextOverlayRtcId = 1;
let varlinkBridgeMod = null;
const VARLINK_HOST_ORG_ID_RE = /^org:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
// Phase 6 B1: Host-owned pinned Varlink responder identity (`{ orgId, hostId }`).
// NEVER derived from untrusted remote RPC arguments (`args.hostOrgId`, `args.hostId`,
// `args.orgId`, `args.targetHost`, or `args.resourceId`). Cleared on cloud sign-out,
// token revocation, instance detach, account switch, poweroff/reboot, and soft-reboot.
kernelCtx.pinnedVarlinkHost = null;
function resetPinnedVarlinkHost() {
  kernelCtx.pinnedVarlinkHost = null;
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
    const cloud = kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null;
    if (cloud?.signed_in === true) {
      sessionOrgId = normalizeVarlinkHostOrgId(cloud?.scope?.org_id);
    }
  } catch { /* fail closed */ }

  if (kernelCtx.pinnedVarlinkHost?.orgId && kernelCtx.pinnedVarlinkHost?.hostId) {
    // Never allow a stale manual pin to contradict an active org-scoped Cloud session.
    if (sessionOrgId && kernelCtx.pinnedVarlinkHost.orgId !== sessionOrgId) {
      return null;
    }
    return kernelCtx.pinnedVarlinkHost;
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
    varlinkBridgeMod = await import(kernelCtx.asset('/varlink-bridge.js'));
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
  if (kernelCtx.overlayMod) return kernelCtx.overlayMod;
  const [mod, executor] = await Promise.all([
    import(kernelCtx.asset('/overlay-transport.js')),
    import(kernelCtx.asset('/executor-host.js')),
  ]);
  overlayWakeFn = () => {
    try { executor.wakeSocketWaiters?.(); } catch {}
  };
  mod.configureOverlayTransport({
    kernel: kernelCtx.kernel,
    wake: overlayWakeFn,
    openWebRtcBroker: role => openWindowOverlayWebRtc(role),
  });
  kernelCtx.overlayMod = mod;
  return mod;
}
function openWindowOverlayWebRtc(role) {
  if (kernelCtx.ports.size === 0 || !kernelCtx.mountTransportReady) return Promise.resolve(null);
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
    kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'overlay-webrtc-open', value: { id, role } });
  });
}
self.overlayHost = {
  async attach(req) {
    const mod = await ensureOverlayTransportLoaded();
    return await mod.attachOverlay(req);
  },
  bindTunId(endpointId, tunId) {
    kernelCtx.overlayMod?.bindTunId(endpointId, tunId);
  },
  sendTx(tunId, pktBytes) {
    if (!kernelCtx.overlayMod) return false;
    return kernelCtx.overlayMod.sendOverlayTx(tunId, pktBytes);
  },
  wake() {
    overlayWakeFn?.();
  },
  onClose(tunId, endpointId) {
    kernelCtx.overlayMod?.closeOverlayTun(tunId, endpointId);
  },
  detachAll() {
    kernelCtx.overlayMod?.detachAllOverlays();
  },
  flushDetaches() {
    return kernelCtx.overlayMod ? kernelCtx.overlayMod.flushOverlayDetaches() : Promise.resolve();
  },
};
kernelCtx.pendingSoftRebootEvent = null;
async function persistBootStateJson(rawJson) {
  if (!kernelCtx.bootProfileStore || typeof kernelCtx.bootProfileStore.saveBootState !== 'function') return;
  if (typeof rawJson !== 'string' || !rawJson.trim()) return;
  try {
    await kernelCtx.bootProfileStore.saveBootState(JSON.parse(rawJson));
  } catch {}
}
async function persistSecurityStateJson(rawJson) {
  if (!kernelCtx.bootProfileStore || typeof kernelCtx.bootProfileStore.saveSecurityState !== 'function') return;
  if (typeof rawJson !== 'string' || !rawJson.trim()) return;
  try {
    await kernelCtx.bootProfileStore.saveSecurityState(JSON.parse(rawJson));
  } catch {}
}
async function hydrateKernelBootAndSecurityState(targetKernel) {
  if (!targetKernel || !kernelCtx.bootProfileStore) return;
  if (typeof kernelCtx.bootProfileStore.loadBootState === 'function' && typeof targetKernel.set_boot_state_json === 'function') {
    try {
      const st = await kernelCtx.bootProfileStore.loadBootState();
      if (st) targetKernel.set_boot_state_json(JSON.stringify(st));
    } catch {}
  }
  if (typeof kernelCtx.bootProfileStore.loadSecurityState === 'function' && typeof targetKernel.set_security_state_json === 'function') {
    try {
      const sec = await kernelCtx.bootProfileStore.loadSecurityState();
      if (sec) targetKernel.set_security_state_json(JSON.stringify(sec));
    } catch {}
  }
}
async function flushPendingBootAndSecurityState(targetKernel = kernelCtx.kernel) {
  if (!targetKernel || !kernelCtx.bootProfileStore) return;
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
  if (!kernelCtx.kernel) return;
  try {
    const creds = JSON.parse(kernelCtx.kernel.workspace_credentials());
    if (typeof creds?.uid !== 'number') return;
    const saved = await readSeatPolicy(creds.uid);
    if (saved && typeof saved.sharing === 'string' && typeof saved.revision === 'number') {
      kernelCtx.kernel.restore_seat_policy(creds.uid, saved.sharing, BigInt(saved.revision));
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

Object.assign(kernelCtx, {
  awaitLoginRefresh,
  ensureKubeletHostIfNeeded,
  resetKubeletHostIfLoaded,
  ensureNetdHostIfNeeded,
  resetNetdHostIfLoaded,
  resetWsHostIfLoaded,
  pendingOverlayRtc,
  resetPinnedVarlinkHost,
  normalizeVarlinkHostOrgId,
  normalizeVarlinkHostId,
  resolvePinnedVarlinkHost,
  VARLINK_LOCAL_ANY_UID_METHODS,
  ensureVarlinkBridgeLoaded,
  validateSameOriginAuthorizeUrl,
  persistBootStateJson,
  persistSecurityStateJson,
  hydrateKernelBootAndSecurityState,
  flushPendingBootAndSecurityState,
  buildOciRegistryRequestHeaders,
  writeSeatPolicy,
  restoreSeatPolicyForAccount,
  buildAssetSizesOption,
  randomHex32,
});
}
