// Thin host presentation bridge connecting the browser page to the supervised
// `compositor` and `desktop-shell` WASI processes over `/run/gui/seat0.sock` via `kernelPort()`.
// All desktop applications (`terminal`, `files`, `mounts`, `editor`, `preview`) run as ordinary
// unprivileged WASIX GUI processes (`#64` `L6c`). Zero Window compat apps remain.
import { kernelCall, kernelPort } from '../kernel/protocol.js';
import { HostPresentationAdapter } from './host-adapter.js';
import { createHostMediaBroker } from './media-broker.js';
import { inspectFaststart } from '../faststart.mjs';
import { uploadFile, Cancelled } from '../upload.mjs';
import { savedSourceStore } from '../kernel/source-registry.js';
import { getRecoveryKeyVerifiedAt, isStrictVolatileMode } from '../pqc-auth-client.js';
import { dismissOneTimeSecretDialogs } from '../pqc-bootstrap-modal.js';

const FILES_SAVED_KEY = 'os-files';
const SEAT_ID = 'seat0';

const VALID_ERRNOS = new Set([
  'EACCES', 'EPERM', 'ENOENT', 'EEXIST', 'EINVAL', 'EBUSY', 'ECANCELED', 'EIO',
  'ENODEV', 'ENOSYS', 'EOPNOTSUPP', 'ENOTCONN', 'ESTALE', 'E2BIG', 'EAGAIN', 'ETIMEDOUT',
]);
function normalizeErrno(code) {
  if (code === 'ENOTSUP') return 'EOPNOTSUPP';
  if (typeof code === 'string' && VALID_ERRNOS.has(code)) return code;
  return 'EIO';
}
function classifyConsentError(err) {
  if (err?.name === 'AbortError') return { status: 'canceled', errno: 'ECANCELED' };
  if (err?.name === 'SecurityError') {
    return {
      status: 'error',
      errno: 'EACCES',
      detail: 'Browser blocked this folder (system or protected path such as ~/Downloads or /run/media/...). Pick a subfolder or switch to Local helper.',
    };
  }
  if (['NotSupportedError', 'DataCloneError'].includes(err?.name)) {
    return {
      status: 'unsupported',
      origin: location.origin,
      detail: 'This browser could not provide a usable directory handle to OS.',
    };
  }
  return {
    status: 'error',
    errno: normalizeErrno(err?.errno),
    detail: String(err?.message ?? err?.detail ?? err?.errno ?? err),
  };
}

async function faststartWarning(file) {
  const fix = `to stream it, run faststart '${file.name.replaceAll("'", "'\\''")}' once it has uploaded`;
  try {
    if ((await inspectFaststart(file)).faststart) return null;
    return `not faststart: its index (moov) is after its media, so it plays only once the end has downloaded, and not until its upload completes; ${fix}`;
  } catch (error) {
    return `faststart could not be checked (${error.message}); if it does not play while downloading, ${fix}`;
  }
}

const $ = id => document.getElementById(id);

const MAX_CLOUD_API_PATH_BYTES = 1024;
const MAX_CLOUD_API_REQ_BODY_BYTES = 256 * 1024;
const MAX_CLOUD_API_RESP_BODY_BYTES = 512 * 1024;
const CLOUD_API_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const SAFE_PATH_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;

const PORTAL_UTF8_ENCODER = new TextEncoder();

export function isValidCloudApiPortalPath(path) {
  if (
    typeof path !== 'string'
    || !path.startsWith('/')
    || PORTAL_UTF8_ENCODER.encode(path).length > MAX_CLOUD_API_PATH_BYTES
  ) {
    return false;
  }
  if (/[\x00-\x20\x7f\\#]/.test(path)) {
    return false;
  }
  const qIdx = path.indexOf('?');
  const pathname = qIdx >= 0 ? path.slice(0, qIdx) : path;
  if (pathname.includes('..') || pathname.includes('//') || /%(2e|2f|5c|00)/i.test(pathname)) {
    return false;
  }
  if (pathname === '/api/cloud' || pathname.startsWith('/api/cloud/')) {
    return pathname.split('/').slice(1).every(seg => seg !== '.' && seg !== '..');
  }
  if (pathname === '/api/volumes/members-keys') {
    return true;
  }
  if (pathname.startsWith('/api/volumes/')) {
    const segs = pathname.slice('/api/volumes/'.length).split('/');
    const validSeg = s => SAFE_PATH_SEG_RE.test(s) && s !== '.' && s !== '..';
    if (segs.length === 2 && segs[1] === 'dek-requests') {
      return validSeg(segs[0]);
    }
    if (segs.length === 3 && segs[1] === 'dek-requests') {
      return validSeg(segs[0]) && validSeg(segs[2]);
    }
    if (segs.length === 4 && segs[1] === 'dek-requests' && (segs[3] === 'approve' || segs[3] === 'deny')) {
      return validSeg(segs[0]) && validSeg(segs[2]);
    }
  }
  return false;
}

export function installDesktopCompatBridge({
  onSessionEnded,
  onChanged,
  onCloudSignIn,
  onCloudRegister,
  onCloudSignOut,
  onCloudSudo,
  onCreateSaKey,
  onFinalizeSaKey,
  onGeneratePublisherKey,
  onRewrapPublisherKey,
  onPublishCatalogDdi,
  onApproveDekRequest,
  onRotateVolumeDek,
  onVaultAction,
  onLoginChanged,
} = {}) {
  let callbacks = {};
  let port = null;
  let adapter = null;
  let areaEl = null;
  let started = false;
  let desktopActive = false;
  let hadGraphicalSession = false;
  let bootPromise = null;
  let desktopReadyResolve = null;
  const desktopReady = new Promise(resolve => { desktopReadyResolve = resolve; });
  const waitDesktopReady = () => (bootPromise ?? desktopReady).catch(() => {});
  let supported = true;
  let focusedSurface = null;
  let focusedApp = null;
  let greeterSurfaces = new Set();
  let modalInert = false;
  const nativeAppToSurface = new Map();
  const nativeSurfaceToApp = new Map();
  let sessionEpoch = 0;
  let bootSeq = 0;
  let restartingGraphical = false;
  let powerActionInFlight = false;
  let systemPoweredOff = false;
  let reloadScheduled = false;

  function reloadPageForReboot(openBootMenu) {
    if (reloadScheduled) return;
    reloadScheduled = true;
    const wantBootMenu = Boolean(openBootMenu);
    let storedMenuFlag = false;
    if (wantBootMenu) {
      try {
        sessionStorage.setItem('os-open-boot-menu', '1');
        storedMenuFlag = sessionStorage.getItem('os-open-boot-menu') === '1';
      } catch {}
    }
    try {
      const url = new URL(window.location.href);
      if (wantBootMenu && !storedMenuFlag) {
        url.searchParams.set('boot_menu', '1');
        window.location.assign(url.toString());
        return;
      }
      if (!wantBootMenu && url.searchParams.has('boot_menu')) {
        url.searchParams.delete('boot_menu');
        window.location.replace(url.toString());
        return;
      }
    } catch {}
    window.location.reload();
  }
  const bootPendingApps = new Set();
  const pendingAppLaunches = new Map();
  const optimisticLaunchingApps = new Map(); // appId -> { label, timer }
  let kernelLoadingItems = []; // [{ id, appId, label }]
  const LAUNCH_PENDING_TIMEOUT_MS = 10000;
  const APP_LAUNCH_LABELS = {
    terminal: 'Opening Terminal…',
    files: 'Opening Files…',
    mounts: 'Opening Mounts…',
    settings: 'Opening Settings…',
    sysmon: 'Opening System Monitor…',
    editor: 'Opening Editor…',
    preview: 'Opening Preview…',
    present: 'Opening Present…',
    manual: 'Opening Manual…',
  };
  let loadingPillEl = null;

  function syncLoadingPill(label) {
    if (typeof document === 'undefined' || !document.body) return;
    if (!label) {
      if (loadingPillEl) {
        loadingPillEl.hidden = true;
        loadingPillEl.textContent = '';
      }
      return;
    }
    if (!loadingPillEl || !loadingPillEl.isConnected) {
      loadingPillEl = document.createElement('div');
      loadingPillEl.className = 'desktop-loading-pill';
      loadingPillEl.dataset.desktopLoadingPill = '1';
      loadingPillEl.setAttribute('role', 'status');
      loadingPillEl.setAttribute('aria-live', 'polite');
      const host = document.querySelector('.topbar-center')
        || document.querySelector('.topbar')
        || document.body;
      host.appendChild(loadingPillEl);
    }
    loadingPillEl.textContent = label;
    loadingPillEl.hidden = false;
  }

  function withEditorLauncherItem(shellState) {
    if (!shellState || typeof shellState !== 'object' || !Array.isArray(shellState.launcher_items)) {
      return shellState;
    }
    if (shellState.launcher_items.some(item => item?.app_id === 'editor')) {
      return shellState;
    }
    const items = [...shellState.launcher_items];
    const filesIdx = items.findIndex(item => item?.app_id === 'files');
    const editorItem = {
      app_id: 'editor',
      label: 'Editor',
      description: 'Write and edit text files',
    };
    if (filesIdx >= 0) items.splice(filesIdx + 1, 0, editorItem);
    else items.push(editorItem);
    return { ...shellState, launcher_items: items };
  }
  let initialTerminalMapped = false;
  let initialFilesMapped = false;
  let preferredBootFocusApp = null;
  let filesRefreshInFlight = false;
  let filesRefreshPending = false;
  let mountsRefreshInFlight = false;
  let mountsRefreshPending = false;
  let mountsRefreshReset = false;
  let settingsRefreshInFlight = false;
  let settingsRefreshPending = false;
  let sysmonRefreshInFlight = false;
  let sysmonRefreshPending = false;
  let loginChangeEpoch = 0;
  const savedHandles = new Map();
  let savedHandlesOwner = null;
  const activePickControllers = new Map();
  const pendingPickChoosers = new Map();
  let layoutReadyResolve = null;
  let listenersInstalled = false;
  let gameUrlResolver = () => null;

  const mediaBroker = createHostMediaBroker({
    sendMediaEvent: (surfaceId, payload) => {
      if (!port || !desktopActive) return;
      void port.request('gui_media_event', { surface_id: surfaceId, payload }).catch(() => {});
    },
    sendSessionEvent: (surfaceId, eventJson) => {
      if (!port || !desktopActive) return;
      void port.request('gui_session_event', { surface_id: surfaceId, event_json: eventJson }).catch(() => {});
    },
    onSessionEnded: () => onSessionEnded?.(),
    onChanged: () => onChanged?.(),
  });

  function setModalInert(active) {
    const next = Boolean(active);
    if (modalInert === next) return;
    modalInert = next;
    for (const el of [document.querySelector('.topbar'), document.querySelector('.dock')]) {
      if (el) el.inert = next;
    }
    if (next) {
      const overlay = document.querySelector('.greeter-modal-overlay');
      if (
        document.activeElement instanceof HTMLElement &&
        (!overlay || !overlay.contains(document.activeElement))
      ) {
        document.activeElement.blur();
      }
      requestAnimationFrame(() => {
        document
          .querySelector('.greeter-modal-overlay input, .greeter-modal-overlay button, .greeter-modal-overlay a')
          ?.focus?.({ preventScroll: true });
      });
    }
  }

  const sendHostInput = event => {
    const p = port && desktopActive
      ? port.request('gui_host_event', { event })
      : Promise.reject(new Error('Desktop input is unavailable'));
    p.catch(() => {});
    return p;
  };

  function areaBounds() {
    if (!areaEl) return { x: 0, y: 0, width: 1024, height: 640 };
    const r = areaEl.getBoundingClientRect();
    return {
      x: 0,
      y: 0,
      width: Math.max(1, Math.round(r.width)),
      height: Math.max(1, Math.round(r.height)),
    };
  }

  function sendViewport() {
    if (!desktopActive || !areaEl) return;
    const bounds = areaBounds();
    if (bounds.width <= 1 || bounds.height <= 1) return;
    void port.request('gui_viewport', { bounds, mode: 'local_lease' }).catch(() => {});
  }

  function applyStaticFallback() {
    callbacks.onFocus?.('terminal');
  }

  function focusNativeSurface(surfaceId) {
    if (modalInert || greeterSurfaces.size > 0) return;
    const s = adapter?.surfaces.get(surfaceId);
    if (!s) return;
    adapter.focus(s);
  }

  function emitLoadingState() {
    const items = [];
    const launchingApps = new Set();
    const seenKeys = new Set();
    for (const item of kernelLoadingItems) {
      if (!item || typeof item.label !== 'string' || !item.label) continue;
      items.push({ id: String(item.id || ''), appId: item.appId || null, label: item.label });
      seenKeys.add(`${item.appId || ''}:${item.label}`);
      if (item.appId && String(item.id || '').startsWith('launch:') && !nativeAppToSurface.has(item.appId)) {
        launchingApps.add(item.appId);
      }
    }
    for (const [appId, info] of optimisticLaunchingApps) {
      const targetApp = appId === 'manual' ? 'preview' : appId;
      if (nativeAppToSurface.has(targetApp)) continue;
      launchingApps.add(targetApp);
      const key = `${targetApp}:${info.label}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        items.push({ id: `opt:${appId}`, appId: targetApp, label: info.label });
      }
    }
    for (const appId of pendingAppLaunches.keys()) {
      if (nativeAppToSurface.has(appId)) continue;
      launchingApps.add(appId);
      const label = APP_LAUNCH_LABELS[appId] || `Opening ${appId}…`;
      const key = `${appId}:${label}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        items.push({ id: `pending:${appId}`, appId, label });
      }
    }
    const primary = items.length ? items[items.length - 1].label : null;
    syncLoadingPill(primary);
    callbacks.onLoading?.({
      label: primary,
      launchingApps: [...launchingApps],
      items,
    });
  }

  function markOptimisticLaunch(appId) {
    if (!appId || !Object.hasOwn(APP_LAUNCH_LABELS, appId)) return;
    const targetApp = appId === 'manual' ? 'preview' : appId;
    if (nativeAppToSurface.has(targetApp)) return;
    const prev = optimisticLaunchingApps.get(appId);
    if (prev?.timer != null) clearTimeout(prev.timer);
    const entry = {
      label: APP_LAUNCH_LABELS[appId],
      timer: setTimeout(() => {
        if (optimisticLaunchingApps.get(appId) === entry) {
          optimisticLaunchingApps.delete(appId);
          emitLoadingState();
        }
      }, LAUNCH_PENDING_TIMEOUT_MS),
    };
    optimisticLaunchingApps.set(appId, entry);
    emitLoadingState();
  }

  function clearOptimisticLaunch(appId) {
    let changed = false;
    for (const key of appId === 'preview' ? ['preview', 'manual'] : [appId]) {
      const prev = optimisticLaunchingApps.get(key);
      if (prev) {
        if (prev.timer != null) clearTimeout(prev.timer);
        optimisticLaunchingApps.delete(key);
        changed = true;
      }
    }
    if (changed) emitLoadingState();
  }

  function clearPendingAppLaunch(appId, entry = null) {
    const cur = pendingAppLaunches.get(appId);
    if (!cur || (entry && cur !== entry)) return;
    if (cur.timer != null) clearTimeout(cur.timer);
    pendingAppLaunches.delete(appId);
    clearOptimisticLaunch(appId);
    emitLoadingState();
  }

  function clearAllPendingAppLaunches() {
    for (const cur of pendingAppLaunches.values()) {
      if (cur.timer != null) clearTimeout(cur.timer);
    }
    for (const cur of optimisticLaunchingApps.values()) {
      if (cur.timer != null) clearTimeout(cur.timer);
    }
    pendingAppLaunches.clear();
    optimisticLaunchingApps.clear();
    kernelLoadingItems = [];
    bootPendingApps.clear();
    emitLoadingState();
  }

  function isAppLaunchPending(appId) {
    return bootPendingApps.has(appId) || pendingAppLaunches.has(appId);
  }

  function startTrackedAppLaunch(appId, startFn, { force = false } = {}) {
    if (!supported || !desktopActive || !port) return Promise.resolve(null);
    if (!force) {
      const existing = pendingAppLaunches.get(appId);
      if (existing) return existing.promise;
      if (bootPendingApps.has(appId)) {
        return waitForNativeSurface(appId, LAUNCH_PENDING_TIMEOUT_MS);
      }
    } else {
      clearPendingAppLaunch(appId);
    }
    const epoch = sessionEpoch;
    const entry = { promise: null, timer: null, epoch };
    entry.timer = setTimeout(() => {
      clearPendingAppLaunch(appId, entry);
    }, LAUNCH_PENDING_TIMEOUT_MS);
    pendingAppLaunches.set(appId, entry);
    emitLoadingState();
    entry.promise = Promise.resolve()
      .then(() => startFn())
      .then(result => {
        if (!result || epoch !== sessionEpoch || (result?.reused === true && nativeAppToSurface.has(appId))) {
          clearPendingAppLaunch(appId, entry);
        }
        return result;
      })
      .catch(err => {
        clearPendingAppLaunch(appId, entry);
        console.warn(`${appId} launch failed:`, err);
        return null;
      });
    return entry.promise;
  }

  function launchTerminal(argv = [], cwd = null, opts = {}) {
    return startTrackedAppLaunch('terminal', () =>
      port.request('gui_start', {
        program: 'terminal',
        ...(argv.length ? { argv } : {}),
        ...(cwd ? { cwd } : {}),
      }),
      opts,
    );
  }

  function launchFiles(argv = [], cwd = null, opts = {}) {
    return startTrackedAppLaunch('files', () =>
      port.request('gui_start', {
        program: 'files',
        ...(argv.length ? { argv } : {}),
        ...(cwd ? { cwd } : {}),
      }),
      opts,
    );
  }

  async function waitForNativeSurface(appId, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const id = nativeAppToSurface.get(appId);
      if (id != null) return id;
      await new Promise(r => setTimeout(r, 25));
    }
    return null;
  }

  async function openMounts(pane = 'mounted') {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = 'mounts';
    const normalized = pane === 'sharing' ? 'publish' : (typeof pane === 'string' && pane ? pane : 'mounted');
    let res = null;
    if (!nativeAppToSurface.has('mounts')) {
      if (pendingAppLaunches.has('mounts')) {
        await waitForNativeSurface('mounts', 5000);
        if (nativeAppToSurface.has('mounts')) {
          res = await port.request('gui_mounts_focus', { tab: normalized }).catch(err => {
            console.warn('openMounts failed:', err);
            return null;
          });
        }
      } else {
        res = await startTrackedAppLaunch('mounts', () =>
          port.request('gui_mounts_focus', { tab: normalized }),
        );
      }
    } else {
      res = await port.request('gui_mounts_focus', { tab: normalized }).catch(err => {
        console.warn('openMounts failed:', err);
        return null;
      });
    }
    const nativeId = nativeAppToSurface.get('mounts') ?? await waitForNativeSurface('mounts', 5000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  function refreshMounts(reset = false) {
    if (!supported || !desktopActive || !port || !nativeAppToSurface.has('mounts')) return;
    if (reset) mountsRefreshReset = true;
    if (mountsRefreshInFlight) {
      mountsRefreshPending = true;
      return;
    }
    mountsRefreshInFlight = true;
    void (async () => {
      try {
        do {
          mountsRefreshPending = false;
          const doReset = mountsRefreshReset;
          mountsRefreshReset = false;
          if (!desktopActive || !nativeAppToSurface.has('mounts')) break;
          await port.request('gui_mounts_refresh', { reset: doReset }).catch(() => {});
        } while (mountsRefreshPending);
      } finally {
        mountsRefreshInFlight = false;
      }
    })();
  }

  function makePrivateUntitledPath() {
    const now = new Date();
    const pad2 = n => String(n).padStart(2, '0');
    const stamp = `${now.getFullYear()}${pad2(now.getMonth() + 1)}${pad2(now.getDate())}-${pad2(now.getHours())}${pad2(now.getMinutes())}${pad2(now.getSeconds())}`;
    const rand = Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0');
    return `~/untitled-${stamp}-${rand}.txt`;
  }

  async function openEditor(path = null) {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = 'editor';
    const explicitPath = typeof path === 'string' && path.trim() ? path.trim() : null;
    const existingId = nativeAppToSurface.get('editor');
    if (existingId != null && !explicitPath) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: existingId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: existingId }).catch(() => {});
      focusNativeSurface(existingId);
      return existingId;
    }
    const targetPath = explicitPath || makePrivateUntitledPath();
    const res = await startTrackedAppLaunch('editor', () =>
      port.request('gui_start', {
        program: 'editor',
        argv: ['--', targetPath],
      }),
      { force: existingId != null },
    );
    const nativeId = nativeAppToSurface.get('editor') ?? await waitForNativeSurface('editor', 5000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  async function openPreviewRequest(req, { speaker = false } = {}) {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    const res = await port.request('gui_preview_open', { req, speaker });
    const nativeId = nativeAppToSurface.get('preview') ?? await waitForNativeSurface('preview', 5000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  async function openPreview(path) {
    return openPreviewRequest({ op: 'open', path });
  }

  async function openManual(command = null) {
    return openPreviewRequest({ op: 'manual', command: command || null });
  }

  async function openSpeaker(path) {
    return openPreviewRequest({ op: 'open', path }, { speaker: true });
  }

  async function openPresentRequest(req = { op: 'lobby' }) {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = 'present';
    const invoke = () => port.request('gui_present_open', { req });
    const res = !nativeAppToSurface.has('present')
      ? await startTrackedAppLaunch('present', invoke)
      : await invoke();
    const nativeId = nativeAppToSurface.get('present') ?? await waitForNativeSurface('present', 5000);
    if (nativeId != null) {
      void sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } });
      focusNativeSurface(nativeId);
    }
    return res;
  }

  async function openPresent() {
    return openPresentRequest({ op: 'lobby' });
  }

  async function presentFile(path, room = null, access = null) {
    return openPresentRequest({ op: 'host', path, room: room ?? null, access: access ?? null });
  }

  async function joinPresentation(room) {
    return openPresentRequest({ op: 'join', room: String(room ?? '') });
  }

  async function stopPresenting(room) {
    const safe = encodeURIComponent(String(room ?? '').trim());
    const response = await fetch(`/api/ws/channels/${safe}`, { method: 'DELETE', credentials: 'same-origin' });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body?.error || `Failed to stop presentation (${response.status})`);
    return body;
  }

  async function closePresent() {
    if (!port) return;
    await port.request('gui_close_app', { program: 'present-app' }).catch(() => {});
  }

  async function closePreview() {
    if (!port) return;
    await port.request('gui_close_app', { program: 'preview' }).catch(() => {});
  }

  async function openSettings(section = 'accounts') {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = 'settings';
    const normalized = ['accounts', 'iam', 'system', 'appearance'].includes(section) ? section : 'accounts';
    let res = null;
    if (!nativeAppToSurface.has('settings')) {
      if (pendingAppLaunches.has('settings')) {
        await waitForNativeSurface('settings', 5000);
        if (nativeAppToSurface.has('settings')) {
          res = await port.request('gui_settings_focus', { section: normalized }).catch(err => {
            console.warn('openSettings failed:', err);
            return null;
          });
        }
      } else {
        res = await startTrackedAppLaunch('settings', () =>
          port.request('gui_settings_focus', { section: normalized }),
        );
      }
    } else {
      res = await port.request('gui_settings_focus', { section: normalized }).catch(err => {
        console.warn('openSettings failed:', err);
        return null;
      });
    }
    const nativeId = nativeAppToSurface.get('settings') ?? await waitForNativeSurface('settings', 5000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  function refreshSettings() {
    if (!supported || !desktopActive || !port || !nativeAppToSurface.has('settings')) return;
    if (settingsRefreshInFlight) {
      settingsRefreshPending = true;
      return;
    }
    settingsRefreshInFlight = true;
    void (async () => {
      try {
        do {
          settingsRefreshPending = false;
          if (!desktopActive || !nativeAppToSurface.has('settings')) break;
          await port.request('gui_settings_refresh').catch(() => {});
        } while (settingsRefreshPending);
      } finally {
        settingsRefreshInFlight = false;
      }
    })();
  }

  async function openSysmon(tab = 'overview') {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = 'sysmon';
    const normalized = ['overview', 'services', 'updates', 'storage', 'api'].includes(tab) ? tab : 'overview';
    let res = null;
    if (!nativeAppToSurface.has('sysmon')) {
      if (pendingAppLaunches.has('sysmon')) {
        await waitForNativeSurface('sysmon', 5000);
        if (nativeAppToSurface.has('sysmon')) {
          res = await port.request('gui_sysmon_focus', { tab: normalized }).catch(err => {
            console.warn('openSysmon failed:', err);
            return null;
          });
        }
      } else {
        res = await startTrackedAppLaunch('sysmon', () =>
          port.request('gui_sysmon_focus', { tab: normalized }),
        );
      }
    } else {
      res = await port.request('gui_sysmon_focus', { tab: normalized }).catch(err => {
        console.warn('openSysmon failed:', err);
        return null;
      });
    }
    const nativeId = nativeAppToSurface.get('sysmon') ?? await waitForNativeSurface('sysmon', 5000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  function refreshSysmon() {
    if (!supported || !desktopActive || !port || !nativeAppToSurface.has('sysmon')) return;
    if (sysmonRefreshInFlight) {
      sysmonRefreshPending = true;
      return;
    }
    sysmonRefreshInFlight = true;
    void (async () => {
      try {
        do {
          sysmonRefreshPending = false;
          if (!desktopActive || !nativeAppToSurface.has('sysmon')) break;
          await port.request('gui_sysmon_refresh').catch(() => {});
        } while (sysmonRefreshPending);
      } finally {
        sysmonRefreshInFlight = false;
      }
    })();
  }

  function readHostPreferences() {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
    let dock_autohide = false;
    try { dock_autohide = localStorage.getItem('os-dock-autohide') === 'true'; } catch {}
    const fullscreen = Boolean(document.fullscreenElement);
    return { theme, dock_autohide, fullscreen };
  }

  function applyHostPreferences(theme, dockAutohide, source = 'portal') {
    const normalizedTheme = theme === 'dark' ? 'dark' : 'light';
    const normalizedDock = Boolean(dockAutohide);
    document.documentElement.dataset.theme = normalizedTheme;
    try { localStorage.setItem('os-theme', normalizedTheme); } catch {}
    try { localStorage.setItem('os-dock-autohide', normalizedDock ? 'true' : 'false'); } catch {}
    window.dispatchEvent(new CustomEvent('os:theme', { detail: normalizedTheme }));
    window.dispatchEvent(new CustomEvent('os:preferences-changed', {
      detail: { theme: normalizedTheme, dock_autohide: normalizedDock, source },
    }));
    return readHostPreferences();
  }

  function syncSettingsPreferences(prefs) {
    if (!supported || !desktopActive || !port || !nativeAppToSurface.has('settings')) return;
    void port.request('gui_settings_sync_prefs', {
      theme: prefs.theme === 'dark' ? 'dark' : 'light',
      dock_autohide: Boolean(prefs.dock_autohide),
      fullscreen: Boolean(document.fullscreenElement),
    }).catch(() => {});
  }

  async function loadUserSettingsFromDisk() {
    if (!supported || !desktopActive || !port) return;
    try {
      const saved = await port.request('gui_user_settings_read');
      if (saved && saved.version === 1 && (saved.theme === 'light' || saved.theme === 'dark')) {
        applyHostPreferences(saved.theme, Boolean(saved.dock_autohide), 'disk');
      }
    } catch { /* no saved settings yet */ }
  }

  async function gatherAccountPortalState(cloudOverride = null, { cloudAccess = true, checkCloudAccess = null } = {}) {
    const [boot, cloudRaw, vaultRaw] = await Promise.all([
      kernelCall('boot_status').catch(() => null),
      cloudOverride ? Promise.resolve(cloudOverride) : kernelCall('cloud_status').catch(() => null),
      kernelCall('vault_status').catch(() => null),
    ]);
    const isCloudLive = async () => {
      if (!cloudAccess) return false;
      if (typeof checkCloudAccess !== 'function') return true;
      try { return Boolean(await checkCloudAccess()); } catch { return false; }
    };
    const acct = boot?.account ?? {};
    const root = boot?.mounted_root ?? {};
    const local = {
      username: String(acct.user ?? 'root'),
      uid: Number.isInteger(acct.uid) ? acct.uid : 0,
      gid: Number.isInteger(acct.gid) ? acct.gid : 0,
      home: String(acct.home ?? '/root'),
      root_volume_uuid: typeof root.uuid === 'string' && root.uuid ? root.uuid : null,
      forked_from: typeof root.forked_from === 'string' && root.forked_from ? root.forked_from : null,
      ephemeral_if_unmodified: Boolean(root.ephemeral_if_unmodified),
      can_sudo: Boolean(acct.can_sudo),
      root_fstype: String(boot?.root_fstype ?? 'cowfs'),
    };
    const rawScope = cloudRaw?.scope ?? {};
    const signedIn = Boolean(cloudRaw?.signed_in);
    let context = null;
    let authStatus = null;
    let vaultStatusError = null;
    let vaultStatusCode = null;
    // H8 & R4 H9: Re-check live portal `cloudAccess` + cloud-session generation immediately before
    // and after ambient-cookie cloud fetches so a mid-flight drop cannot fetch or leak remote data.
    let liveCloudOk = await isCloudLive();
    if (signedIn && liveCloudOk) {
      const [ctxRes, authRes] = await Promise.all([
        fetch('/api/cloud/context').catch(() => null),
        fetch('/api/cloud-auth/status', { cache: 'no-store' }).catch(err => ({ _networkError: err })),
      ]);
      liveCloudOk = await isCloudLive();
      if (liveCloudOk) {
        if (ctxRes?.ok) {
          try {
            const parsed = await ctxRes.json();
            if (parsed && typeof parsed === 'object' && parsed.signed_in) {
              context = parsed;
            }
          } catch { /* ignore */ }
        }
        // Codex L1: Propagate non-2xx `/api/cloud-auth/status` errors (especially HTTP 500
        // `vault_storage_integrity_error`) so Settings renders an explicit storage-integrity error
        // banner instead of silently claiming "Unlocked in Kernel".
        if (authRes && authRes._networkError) {
          vaultStatusCode = 'vault_status_unreachable';
          vaultStatusError = String(authRes._networkError?.message ?? authRes._networkError ?? 'Unable to reach /api/cloud-auth/status.');
        } else if (authRes?.ok) {
          try {
            authStatus = await authRes.json();
          } catch {
            vaultStatusCode = 'vault_status_malformed';
            vaultStatusError = 'Malformed JSON response from /api/cloud-auth/status.';
          }
        } else if (authRes) {
          let errBody = null;
          try { errBody = await authRes.json(); } catch {}
          vaultStatusCode = typeof errBody?.code === 'string' && errBody.code
            ? errBody.code
            : (authRes.status >= 500 ? 'vault_storage_integrity_error' : `http_${authRes.status}`);
          vaultStatusError = typeof errBody?.error === 'string' && errBody.error
            ? errBody.error
            : `Cloud vault status check failed (HTTP ${authRes.status}).`;
        }
      }
    }
    let regStatus = null;
    if (!signedIn && liveCloudOk && (typeof navigator === 'undefined' || navigator.onLine !== false)) {
      // Best-effort read of server-advertised `registration_mode` while signed out so
      // Settings → Accounts & Cloud reflects `open` / `invite` / `closed` accurately
      // (failing closed to `closed` offline or on non-2xx without polluting vault error
      // state or populating signed-in `authStatus` identity fields from ambient cookies).
      const opts = { cache: 'no-store', credentials: 'omit' };
      if (typeof AbortSignal?.timeout === 'function') opts.signal = AbortSignal.timeout(3000);
      const pubRes = await fetch('/api/cloud-auth/status', opts).catch(() => null);
      if (pubRes?.ok && await isCloudLive()) {
        try {
          const parsed = await pubRes.json();
          if (parsed && typeof parsed === 'object') regStatus = parsed;
        } catch { /* fail closed */ }
      }
    }
    const regSource = signedIn ? authStatus : regStatus;
    const rawRegMode = typeof regSource?.registration_mode === 'string'
      ? regSource.registration_mode.trim().toLowerCase()
      : 'closed';
    const registrationMode = (rawRegMode === 'open' || rawRegMode === 'invite' || rawRegMode === 'closed')
      ? rawRegMode
      : 'closed';
    const registrationEnabled = registrationMode === 'open' && regSource?.registration_enabled === true;
    const rawVerifiedAt = (!authStatus?.keyless && typeof authStatus?.user_id === 'string' && typeof authStatus?.key_version === 'number')
      ? getRecoveryKeyVerifiedAt(authStatus.user_id, authStatus.key_version)
      : null;
    const recoveryKeyVerifiedAt = (typeof rawVerifiedAt === 'string' && rawVerifiedAt.length > 0 && rawVerifiedAt.length <= 64 && !/[\x00-\x1f\x7f]/.test(rawVerifiedAt))
      ? rawVerifiedAt
      : null;
    const bootPref = null;
    const cloud = {
      signed_in: signedIn,
      cloud_user: typeof cloudRaw?.cloud_user === 'string' && cloudRaw.cloud_user ? cloudRaw.cloud_user : null,
      scope: {
        cloud_fs: Boolean(rawScope.cloud_fs),
        devices: Array.isArray(rawScope.devices) ? rawScope.devices.map(String) : [],
        containers: Boolean(rawScope.containers),
        relay: Boolean(rawScope.relay),
        volumes: Boolean(rawScope.volumes),
        volume_ids: Array.isArray(rawScope.volume_ids) ? rawScope.volume_ids.map(String) : [],
        ...(Array.isArray(rawScope.ro_volume_ids) && rawScope.ro_volume_ids.length
          ? { ro_volume_ids: rawScope.ro_volume_ids.map(String) }
          : {}),
        volumes_ro: Boolean(rawScope.volumes_ro),
        registry_pull: Boolean(rawScope.registry_pull),
        registry_push: Boolean(rawScope.registry_push),
        registry_repos: Array.isArray(rawScope.registry_repos) ? rawScope.registry_repos.map(String) : [],
        cluster_read: Boolean(rawScope.cluster_read),
        cluster_write: Boolean(rawScope.cluster_write),
        cluster_watch: Boolean(rawScope.cluster_watch),
        cluster_lease: Boolean(rawScope.cluster_lease),
        cluster_compact: Boolean(rawScope.cluster_compact),
        cluster_prefixes: Array.isArray(rawScope.cluster_prefixes) ? rawScope.cluster_prefixes.map(String) : [],
        ...(typeof rawScope.cluster_node_id === 'string' ? { cluster_node_id: rawScope.cluster_node_id } : {}),
        ...(rawScope.net ? { net: rawScope.net } : {}),
        ...(rawScope.overlay ? { overlay: rawScope.overlay } : {}),
        ...(typeof rawScope.org_id === 'string' ? { org_id: rawScope.org_id } : {}),
        ...(typeof rawScope.namespace_id === 'string' ? { namespace_id: rawScope.namespace_id } : {}),
        ...(typeof rawScope.sysroot_id === 'string' ? { sysroot_id: rawScope.sysroot_id } : {}),
        ...(rawScope.sysroot_ro ? { sysroot_ro: true } : {}),
      },
      cloud_mount_active: Boolean(cloudRaw?.cloud_mounted),
      attached_devices: Array.isArray(cloudRaw?.attached_devices) ? cloudRaw.attached_devices.map(String) : [],
      ...(typeof authStatus?.user_id === 'string' ? { user_id: authStatus.user_id } : {}),
      ...(typeof authStatus?.key_version === 'number' ? { key_version: authStatus.key_version } : {}),
      keyless: Boolean(authStatus?.keyless),
      vault_unlocked: Boolean(vaultRaw?.unlocked),
      strict_volatile: isStrictVolatileMode(),
      ...(vaultStatusError ? { vault_status_error: vaultStatusError } : {}),
      ...(vaultStatusCode ? { vault_status_code: vaultStatusCode } : {}),
      ...(recoveryKeyVerifiedAt ? { recovery_key_verified_at: recoveryKeyVerifiedAt } : {}),
      registration_mode: registrationMode,
      registration_enabled: registrationEnabled,
      ...(context ? { context } : {}),
      ...(bootPref ? { boot_pref: bootPref } : {}),
    };
    return { local, cloud };
  }

  async function handleHostPortal(cmd) {
    if (!port || !desktopActive) return;
    const { request_id, surface_id, request } = cmd;
    const portalKind = request?.portal;
    const action = request?.action;
    const beforeEpoch = loginChangeEpoch;
    const sessionStale = () => beforeEpoch !== loginChangeEpoch;
    const sendResponse = response =>
      port.request('gui_portal_result', { request_id, surface_id, response }).catch(() => {});

    if (portalKind === 'mounts') {
      const sendOutcome = outcome => sendResponse({ portal: 'mounts', outcome });
      if (!action || typeof action.action !== 'string') {
        await sendOutcome({ status: 'error', errno: 'EINVAL', detail: 'Invalid mount consent request.' });
        return;
      }
      if (action.action === 'pick_host_folder') {
        if (typeof window.showDirectoryPicker !== 'function') {
          await sendOutcome({
            status: 'unsupported',
            origin: location.origin,
            detail: 'This browser does not expose the directory picker API that OS uses for direct host-folder mounts.',
          });
          return;
        }
        let selection;
        try {
          selection = window.showDirectoryPicker({ mode: action.writable ? 'readwrite' : 'read', id: 'os-host-folder' });
        } catch (err) {
          selection = Promise.reject(err);
        }
        try {
          const handle = await selection;
          if (sessionStale()) {
            await sendOutcome({ status: 'error', errno: 'ECANCELED', detail: 'Session changed. Choose the folder again.' });
            return;
          }
          try {
            await port.request('gui_portal_commit', { request_id, surface_id, handle });
          } catch (err) {
            if (['DataCloneError', 'NotSupportedError'].includes(err?.name)) {
              await sendOutcome(classifyConsentError(err));
            }
          }
        } catch (err) {
          await sendOutcome(classifyConsentError(err));
        }
        return;
      }
      if (action.action === 'renew_host_folder') {
        try {
          const cached = savedHandlesOwner ? savedHandles.get(action.source_id) : null;
          const cachedOwner = savedHandlesOwner;
          let permPromise;
          let usedCached = false;
          if (cached?.handle?.requestPermission && cachedOwner
            && cached.volume === cachedOwner.volume && cached.uid === cachedOwner.uid) {
            permPromise = cached.handle.requestPermission({ mode: action.writable ? 'readwrite' : 'read' });
            usedCached = true;
          }
          const local = await kernelCall('source_session');
          if (sessionStale()) {
            await sendOutcome({ status: 'error', errno: 'ECANCELED', detail: 'Session changed. Renew the folder again.' });
            return;
          }
          if (usedCached && (cached.volume !== local.volume || cached.uid !== local.uid)) {
            permPromise = null;
            usedCached = false;
          }
          if (!permPromise) {
            const store = savedSourceStore();
            const record = await store.get(local.volume, local.uid, action.source_id);
            if (sessionStale()) {
              await sendOutcome({ status: 'error', errno: 'ECANCELED', detail: 'Session changed. Renew the folder again.' });
              return;
            }
            if (!record || record.volume !== local.volume || record.uid !== local.uid) {
              await sendOutcome({ status: 'error', errno: 'ENOENT', detail: 'Saved folder unavailable.' });
              return;
            }
            permPromise = record.handle.requestPermission({ mode: action.writable ? 'readwrite' : 'read' });
          }
          const result = await permPromise;
          if (sessionStale()) {
            await sendOutcome({ status: 'error', errno: 'ECANCELED', detail: 'Session changed. Renew the folder again.' });
            return;
          }
          if (result !== 'granted') {
            await sendOutcome({ status: 'error', errno: 'EACCES', detail: 'Folder access denied.' });
            return;
          }
          await port.request('gui_portal_commit', { request_id, surface_id }).catch(() => {});
        } catch (err) {
          await sendOutcome(classifyConsentError(err));
        }
        return;
      }
      if (action.action === 'capabilities') {
        try {
          const host_picker = typeof window.showDirectoryPicker === 'function';
          const browser_label = /Firefox|FxiOS/.test(navigator.userAgent)
            ? 'Firefox'
            : /Safari/.test(navigator.userAgent) && !/Chrome|Chromium|CriOS|Edg|OPR/.test(navigator.userAgent)
            ? 'Safari'
            : 'This browser';
          const [local, cloud] = await Promise.all([
            kernelCall('source_session').catch(() => null),
            kernelCall('cloud_status').catch(() => null),
          ]);
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          savedHandles.clear();
          savedHandlesOwner = null;
          if (local?.volume && Number.isSafeInteger(local?.uid)) {
            try {
              const list = await savedSourceStore().list(local.volume, local.uid);
              if (sessionStale()) {
                await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
                return;
              }
              savedHandlesOwner = { volume: local.volume, uid: local.uid };
              for (const rec of list) {
                if (rec?.id && rec?.handle && rec.volume === local.volume && rec.uid === local.uid) {
                  savedHandles.set(rec.id, rec);
                }
              }
            } catch { /* IDB unavailable */ }
          }
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'capabilities',
            host_picker,
            origin: location.origin,
            browser_label,
            relay_ready: local?.relayUid != null,
            account_user: String(cloud?.cloud_user ?? ''),
            signed_in: Boolean(cloud?.signed_in),
          });
        } catch (err) {
          await sendOutcome(classifyConsentError(err));
        }
        return;
      }
      if (['register_opfs', 'register_helper', 'register_share'].includes(action.action)) {
        if (sessionStale()) {
          await sendOutcome({ status: 'error', errno: 'ECANCELED', detail: 'Session changed. Try again.' });
          return;
        }
        await port.request('gui_portal_commit', { request_id, surface_id }).catch(() => {});
        return;
      }
      await sendOutcome({ status: 'error', errno: 'EOPNOTSUPP', detail: 'Unsupported mount consent action.' });
      return;
    }

    if (portalKind === 'account') {
      const sendOutcome = outcome => sendResponse({ portal: 'account', outcome });
      // H8 & R4 H9: Fail closed to local-only when the kernel did not assert live `cloud_access: true`,
      // and re-query live `binding.cloudAccess` + cloud session gen across async awaits.
      const allowRemoteCloud = cmd.cloud_access === true;
      const checkLiveCloudAccess = async (expectedSessionGen = null) => {
        if (!allowRemoteCloud || sessionStale()) return false;
        try {
          const payload = Number.isInteger(expectedSessionGen)
            ? { request_id, surface_id, expected_session_gen: expectedSessionGen }
            : { request_id, surface_id };
          const res = await port.request('gui_portal_cloud_access', payload);
          return res?.alive === true && res?.cloud_access === true;
        } catch {
          return false;
        }
      };
      if (!action || typeof action.action !== 'string') {
        await sendOutcome({ status: 'error', errno: 'EINVAL', detail: 'Invalid account portal request.' });
        return;
      }
      if (action.action === 'status') {
        try {
          const { local, cloud } = await gatherAccountPortalState(null, {
            cloudAccess: allowRemoteCloud,
            checkCloudAccess: checkLiveCloudAccess,
          });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({ status: 'state', local, cloud, notice: null });
        } catch (err) {
          await sendOutcome({ status: 'error', errno: normalizeErrno(err?.errno), detail: String(err?.message ?? err) });
        }
        return;
      }
      if (action.action === 'cloud_sign_in') {
        if (typeof onCloudSignIn !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Cloud sign-in is unavailable.' });
          return;
        }
        try {
          const status = await onCloudSignIn(action.username, action.password, action.scope);
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          const { local, cloud } = await gatherAccountPortalState(status, { cloudAccess: allowRemoteCloud });
          await sendOutcome({
            status: 'state',
            local,
            cloud,
            notice: 'Signed in to Cloud.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'cloud_register') {
        if (typeof onCloudRegister !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Cloud account registration is unavailable.' });
          return;
        }
        try {
          const status = await onCloudRegister(action.username, action.password, action.scope);
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          const { local, cloud } = await gatherAccountPortalState(status, { cloudAccess: allowRemoteCloud });
          await sendOutcome({
            status: 'state',
            local,
            cloud,
            notice: 'Cloud account created and recovery key verified.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'cloud_sign_out') {
        if (typeof onCloudSignOut !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Cloud sign-out is unavailable.' });
          return;
        }
        try {
          // H8 & R4 H9: When `!cloud_access` (initially or dropped mid-flight), wipe only local
          // kernel/vault state without calling `DELETE /api/cloud-auth/unlock-share` or
          // `POST /api/cloud-auth/logout`.
          const status = await onCloudSignOut({
            remoteLogout: allowRemoteCloud,
            checkRemoteLogout: checkLiveCloudAccess,
          });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          const { local, cloud } = await gatherAccountPortalState(status, {
            cloudAccess: allowRemoteCloud && status?.local_only !== true,
            checkCloudAccess: () => checkLiveCloudAccess(
              Number.isInteger(status?.cloud_session_gen) ? status.cloud_session_gen : null,
            ),
          });
          await sendOutcome({
            status: 'state',
            local,
            cloud,
            notice: status?.pending_logout
              ? 'Signed out locally — remote revocation will retry when online.'
              : 'Signed out of Cloud.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'cloud_sudo') {
        if (typeof onCloudSudo !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Cloud step-up sudo is unavailable.' });
          return;
        }
        try {
          const result = await onCloudSudo(action);
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Cloud step-up sudo active.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'cloud_api') {
        const reqId = Number.isInteger(action.request_id) ? action.request_id >>> 0 : 0;
        const sendApiResult = (httpStatus, bodyObjOrStr) => {
          let bodyJson = typeof bodyObjOrStr === 'string'
            ? bodyObjOrStr
            : JSON.stringify(bodyObjOrStr ?? {});
          if (bodyJson.includes('\0')) {
            bodyJson = JSON.stringify({ error: 'Upstream response contained invalid NUL byte.' });
            httpStatus = 502;
          } else if (new TextEncoder().encode(bodyJson).length > MAX_CLOUD_API_RESP_BODY_BYTES) {
            bodyJson = JSON.stringify({ error: 'Upstream response exceeded Cloud API portal limit.' });
            httpStatus = 502;
          }
          return sendOutcome({
            status: 'cloud_api_result',
            request_id: reqId,
            http_status: httpStatus,
            body_json: bodyJson,
          });
        };
        const method = typeof action.method === 'string' ? action.method : '';
        const path = typeof action.path === 'string' ? action.path : '';
        if (!CLOUD_API_METHODS.has(method) || !isValidCloudApiPortalPath(path)) {
          await sendApiResult(400, { error: 'Invalid Cloud API method or path.' });
          return;
        }
        const hasBody = action.body_json != null;
        if (method === 'GET' && hasBody) {
          await sendApiResult(400, { error: 'GET requests cannot carry a body.' });
          return;
        }
        if (hasBody && (typeof action.body_json !== 'string' || action.body_json.includes('\0') || PORTAL_UTF8_ENCODER.encode(action.body_json).length > MAX_CLOUD_API_REQ_BODY_BYTES)) {
          await sendApiResult(413, { error: 'Cloud API request body is invalid or exceeds limit.' });
          return;
        }
        const expectedUid = action.expected_uid === undefined || action.expected_uid === null
          ? null
          : action.expected_uid;
        if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
          await sendApiResult(400, { error: 'Invalid expected_uid on Cloud API request.' });
          return;
        }
        try {
          if (sessionStale()) {
            await sendApiResult(409, { error: 'cloud_session_changed' });
            return;
          }
          // B2 & B3: Dispatch strictly through the kernel Worker's `portal_cloud_api` bridge so
          // the outgoing request carries the initiating Settings process's scoped `X-Process-Token`
          // + `X-OS-Instance` and atomic `X-OS-Expected-Uid` header (no cookie-only dispatch and no
          // split GET status probe TOCTOU; raw process tokens never enter page JS).
          const res = await kernelCall('portal_cloud_api', {
            portalRequest: request_id,
            method,
            path,
            bodyJson: hasBody ? action.body_json : null,
            expectedUid,
          });
          if (sessionStale()) {
            await sendApiResult(409, { error: 'cloud_session_changed' });
            return;
          }
          const httpStatus = Number.isInteger(res?.http_status) ? res.http_status : 502;
          const bodyJson = typeof res?.body_json === 'string' && res.body_json.trim()
            ? res.body_json
            : JSON.stringify({ error: 'Malformed kernel portal_cloud_api response.' });
          await sendApiResult(httpStatus, bodyJson);
        } catch (err) {
          await sendApiResult(502, { error: String(err?.message ?? err ?? 'Cloud API request failed.') });
        }
        return;
      }
      if (action.action === 'generate_publisher_key') {
        if (typeof onGeneratePublisherKey !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Publisher key generation is unavailable.' });
          return;
        }
        try {
          const result = await onGeneratePublisherKey(action, {
            portalRequest: request_id,
            loginEpoch: beforeEpoch,
            getLoginEpoch: () => loginChangeEpoch,
            sessionStale,
          });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Publisher key created.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'rewrap_publisher_key') {
        if (typeof onRewrapPublisherKey !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Publisher key rotation is unavailable.' });
          return;
        }
        try {
          const result = await onRewrapPublisherKey(action, {
            portalRequest: request_id,
            loginEpoch: beforeEpoch,
            getLoginEpoch: () => loginChangeEpoch,
            sessionStale,
          });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Publisher key rotated.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'verify_catalog') {
        const reqId = Number.isInteger(action.request_id) ? action.request_id : 0;
        const sendVerifyResult = async (httpStatus, payload) => {
          const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
          const bounded = PORTAL_UTF8_ENCODER.encode(raw).length > MAX_CLOUD_API_RESP_BODY_BYTES
            ? JSON.stringify({ error: 'Verified catalog response exceeded portal size limit.' })
            : raw;
          await sendOutcome({
            status: 'cloud_api_result',
            request_id: reqId,
            http_status: PORTAL_UTF8_ENCODER.encode(raw).length > MAX_CLOUD_API_RESP_BODY_BYTES ? 502 : httpStatus,
            body_json: bounded,
          });
        };
        if (!allowRemoteCloud) {
          await sendVerifyResult(403, { error: 'Permission denied (cloud access revoked).' });
          return;
        }
        const expectedUid = action.expected_uid === undefined || action.expected_uid === null
          ? null
          : action.expected_uid;
        if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
          await sendVerifyResult(400, { error: 'Invalid expected_uid on catalog verification request.' });
          return;
        }
        try {
          if (sessionStale()) {
            await sendVerifyResult(409, { error: 'cloud_session_changed' });
            return;
          }
          const res = await kernelCall('portal_verify_catalog', {
            portalRequest: request_id,
            scope: action.scope ?? null,
            kind: action.kind ?? null,
            org: action.org ?? null,
            targetScopeOrg: action.target_scope_org ?? null,
            includeRevoked: Boolean(action.include_revoked),
            expectedUid,
          });
          if (sessionStale()) {
            await sendVerifyResult(409, { error: 'cloud_session_changed' });
            return;
          }
          const httpStatus = Number.isInteger(res?.http_status) ? res.http_status : 502;
          const bodyJson = typeof res?.body_json === 'string' && res.body_json.trim()
            ? res.body_json
            : JSON.stringify({ error: 'Malformed kernel portal_verify_catalog response.' });
          await sendVerifyResult(httpStatus, bodyJson);
        } catch (err) {
          await sendVerifyResult(502, { error: String(err?.message ?? err ?? 'Catalog verification failed.') });
        }
        return;
      }
      if (action.action === 'publish_catalog_ddi') {
        if (!allowRemoteCloud) {
          await sendOutcome({ status: 'error', errno: 'EACCES', detail: 'Permission denied (cloud access required to publish catalog DDIs).' });
          return;
        }
        if (typeof onPublishCatalogDdi !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Catalog DDI dual-sign publish is unavailable.' });
          return;
        }
        try {
          if (!(await checkLiveCloudAccess())) {
            await sendOutcome({ status: 'error', errno: 'EACCES', detail: 'Cloud access is no longer active.' });
            return;
          }
          const result = await onPublishCatalogDdi(action, {
            portalRequest: request_id,
            loginEpoch: beforeEpoch,
            getLoginEpoch: () => loginChangeEpoch,
            sessionStale,
            checkCloudAccess: checkLiveCloudAccess,
          });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Published signed catalog item.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'approve_dek_request') {
        if (typeof onApproveDekRequest !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Volume DEK request approval is unavailable.' });
          return;
        }
        try {
          const result = await onApproveDekRequest(action, { portalRequest: request_id, sessionStale });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Volume key access approved.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'rotate_volume_dek') {
        if (typeof onRotateVolumeDek !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'Volume DEK rotation is unavailable.' });
          return;
        }
        try {
          const result = await onRotateVolumeDek(action, { portalRequest: request_id, sessionStale });
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'action_done',
            notice: result?.notice ?? 'Volume encryption key rotated.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'switch_local_user') {
        try {
          window.dispatchEvent(new CustomEvent('os:switch-account'));
          await sendOutcome({ status: 'action_done', notice: null });
        } catch (err) {
          await sendOutcome({ status: 'error', errno: normalizeErrno(err?.errno), detail: String(err?.message ?? err) });
        }
        return;
      }
      if (action.action === 'open_mounts') {
        void openMounts(action.tab || 'mounted');
        await sendOutcome({ status: 'action_done', notice: null });
        return;
      }
      if (action.action === 'create_sa_key') {
        if (typeof onCreateSaKey !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'PQC Service Account key generation is unavailable.' });
          return;
        }
        try {
          // Codex H1: Generate keypair purely locally and return ONLY public material so
          // `/usr/bin/settings` registers via its scoped `/dev/cloud-ctl` handle.
          const getLoginEpoch = () => loginChangeEpoch;
          const result = await onCreateSaKey(action, { loginEpoch: beforeEpoch, getLoginEpoch, sessionStale });
          if (sessionStale()) {
            if (result?.key_request_id && typeof onFinalizeSaKey === 'function') {
              await onFinalizeSaKey(
                { key_request_id: result.key_request_id, committed: false, kid: String(result?.kid || '') },
                { loginEpoch: beforeEpoch, getLoginEpoch, sessionStale },
              ).catch(() => {});
            }
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          await sendOutcome({
            status: 'sa_key_generated',
            key_request_id: String(result?.key_request_id || ''),
            kid: String(result?.kid || ''),
            public_jwk_json: String(result?.public_jwk_json || ''),
            kem_public_key_b64: String(result?.kem_public_key_b64 || ''),
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'finalize_sa_key') {
        if (typeof onFinalizeSaKey !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'PQC Service Account key finalization is unavailable.' });
          return;
        }
        try {
          const outcome = await onFinalizeSaKey(action, {
            loginEpoch: beforeEpoch,
            getLoginEpoch: () => loginChangeEpoch,
            sessionStale,
          });
          await sendOutcome(outcome ?? { status: 'action_done', notice: null });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      if (action.action === 'vault_action') {
        if (typeof onVaultAction !== 'function') {
          await sendOutcome({ status: 'error', errno: 'ENOSYS', detail: 'PQC vault custody actions are unavailable.' });
          return;
        }
        try {
          const result = await onVaultAction(action);
          if (sessionStale()) {
            await sendOutcome({ status: 'canceled', errno: 'ECANCELED' });
            return;
          }
          const { local, cloud } = await gatherAccountPortalState(null, { cloudAccess: allowRemoteCloud });
          await sendOutcome({
            status: 'state',
            local,
            cloud,
            notice: result?.notice ?? 'Vault custody updated.',
          });
        } catch (err) {
          await sendOutcome({
            status: 'error',
            errno: normalizeErrno(err?.errno),
            detail: String(err?.message ?? err?.detail ?? err),
          });
        }
        return;
      }
      await sendOutcome({ status: 'error', errno: 'EOPNOTSUPP', detail: 'Unsupported account portal action.' });
      return;
    }

    if (portalKind === 'desktop') {
      const sendOutcome = outcome => sendResponse({ portal: 'desktop', outcome });
      if (!action || typeof action.action !== 'string') {
        await sendOutcome({ status: 'error', errno: 'EINVAL', detail: 'Invalid desktop portal request.' });
        return;
      }
      if (action.action === 'get_preferences') {
        const prefs = readHostPreferences();
        await sendOutcome({ status: 'preferences', ...prefs });
        return;
      }
      if (action.action === 'apply_preferences') {
        const prefs = applyHostPreferences(action.theme, action.dock_autohide, 'portal');
        await sendOutcome({ status: 'preferences', ...prefs });
        return;
      }
      if (action.action === 'set_fullscreen') {
        try {
          if (action.active) {
            const target = document.querySelector('.desktop') || document.documentElement;
            if (typeof target?.requestFullscreen === 'function' && !document.fullscreenElement) {
              await target.requestFullscreen();
            }
          } else if (document.fullscreenElement && typeof document.exitFullscreen === 'function') {
            await document.exitFullscreen();
          }
          const prefs = readHostPreferences();
          await sendOutcome({ status: 'preferences', ...prefs });
        } catch (err) {
          await sendOutcome({ status: 'error', errno: 'EACCES', detail: String(err?.message ?? err) });
        }
        return;
      }
      await sendOutcome({ status: 'error', errno: 'EOPNOTSUPP', detail: 'Unsupported desktop portal action.' });
      return;
    }
  }

  async function openFilesDir(path) {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return null;
    if (!initialTerminalMapped) preferredBootFocusApp = 'files';
    if (!nativeAppToSurface.has('files') && isAppLaunchPending('files')) {
      await waitForNativeSurface('files', 5000);
    }
    const res = !nativeAppToSurface.has('files')
      ? await startTrackedAppLaunch('files', () => port.request('gui_files_open_dir', { path }))
      : await port.request('gui_files_open_dir', { path }).catch(err => {
          console.warn('openFilesDir failed:', err);
          return null;
        });
    const nativeId = nativeAppToSurface.get('files') ?? await waitForNativeSurface('files', 4000);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
    }
    return res;
  }

  function refreshFiles() {
    if (!supported || !desktopActive || !port || !nativeAppToSurface.has('files')) return;
    if (filesRefreshInFlight) {
      filesRefreshPending = true;
      return;
    }
    filesRefreshInFlight = true;
    void (async () => {
      try {
        do {
          filesRefreshPending = false;
          if (!desktopActive || !nativeAppToSurface.has('files')) break;
          await port.request('gui_files_refresh').catch(() => {});
        } while (filesRefreshPending);
      } finally {
        filesRefreshInFlight = false;
      }
    })();
  }

  async function triggerFilesUpload() {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return;
    let nativeId = nativeAppToSurface.get('files');
    if (nativeId == null) {
      await launchFiles();
      nativeId = await waitForNativeSurface('files', 5000);
    }
    if (nativeId == null) return;
    await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
    focusNativeSurface(nativeId);
    await sendHostInput({
      op: 'pointer_down',
      surface_id: nativeId,
      hit_region: 'content',
      x: 0,
      y: 0,
      pointer_id: 0,
      button: 0,
      timestamp_ms: Date.now(),
    }).catch(() => {});
    await sendHostInput({
      op: 'pointer_up',
      surface_id: nativeId,
      pointer_id: 0,
      button: 0,
      x: 0,
      y: 0,
      canceled: false,
    }).catch(() => {});
    await port.request('gui_files_trigger_upload').catch(() => {});
  }

  function cancelHostPick(requestId) {
    const chooserCancel = pendingPickChoosers.get(requestId);
    if (chooserCancel) {
      pendingPickChoosers.delete(requestId);
      chooserCancel();
    }
    const controller = activePickControllers.get(requestId);
    if (controller) {
      controller.abort();
    }
  }

  async function handleHostPick(cmd) {
    if (!port || !desktopActive) return;
    const { request_id, surface_id, owner_pid, multiple, cloud_dest } = cmd;
    const files = await new Promise(resolve => {
      const input = document.createElement('input');
      input.type = 'file';
      input.multiple = Boolean(multiple);
      let settled = false;
      const done = list => {
        if (settled) return;
        settled = true;
        pendingPickChoosers.delete(request_id);
        input.onchange = input.oncancel = null;
        resolve(list);
      };
      pendingPickChoosers.set(request_id, () => done(null));
      input.onchange = () => done([...(input.files || [])]);
      input.oncancel = () => done([]);
      input.click();
    });
    if (files === null) return;
    if (!files.length) {
      await port.request('gui_picker_result', { request_id, surface_id, file: null }).catch(() => {});
      return;
    }
    if (cloud_dest) {
      const allowed = await port.request('gui_verify_cloud_upload', {
        surface_id,
        owner_pid: owner_pid ?? 0,
        dest: cloud_dest,
      }).catch(() => false);
      if (!allowed) {
        const lines = files.map(f => `✕ ${f.name}: Permission denied`);
        await port.request('gui_upload_progress', {
          request_id,
          surface_id,
          text: lines.join('\n'),
          done: true,
          error: 'Permission denied',
        }).catch(() => {});
        return;
      }
      const controller = new AbortController();
      activePickControllers.set(request_id, controller);
      const results = [];
      const rust = window.osUploads;
      const sendProgress = (text, done = false, error = null) =>
        port.request('gui_upload_progress', {
          request_id,
          surface_id,
          text,
          done,
          ...(error ? { error } : {}),
        }).catch(() => {});
      try {
        await sendProgress('↑ starting', false);
        for (const file of files) {
          if (controller.signal.aborted) {
            results.push(`✕ ${file.name}: Upload cancelled`);
            continue;
          }
          try {
            if (rust?.maxFile && file.size > rust.maxFile) {
              throw new Error(`Exceeds the ${rust.maxFile / 1e9} GB limit`);
            }
            let warning = null;
            if (/\.(mp4|m4v|mov|m4a)$/i.test(file.name)) {
              await sendProgress(`↑ ${file.name} · checking faststart`, false);
              warning = await faststartWarning(file);
            }
            const flagged = warning ? ' · ⚠ not faststart' : '';
            const base = cloud_dest === '/' ? '' : cloud_dest.replace(/\/$/, '');
            const destination = `${base}/${file.name}`;
            const done = await uploadFile(file, destination, {
              signal: controller.signal,
              progress: state => {
                void sendProgress(`↑ ${file.name} · ${state}${flagged}`, false);
                if (!state.startsWith('hashing')) {
                  window.dispatchEvent(new CustomEvent('os:changed', { detail: null }));
                }
              },
            });
            results.push(`✓ ${file.name}${done.resumed ? ' (resumed)' : ''}`);
            if (warning) results.push(`  ⚠ ${warning}`);
          } catch (error) {
            results.push(`✕ ${file.name}: ${error instanceof Cancelled ? 'Upload cancelled' : error.message}`);
          }
        }
      } finally {
        activePickControllers.delete(request_id);
        await sendProgress(results.join('\n'), true);
        window.dispatchEvent(new CustomEvent('os:changed', { detail: null }));
      }
      return;
    }
    await port.request('gui_picker_result', { request_id, surface_id, files }).catch(() => {});
  }

  async function showApp(appId) {
    if (!desktopActive) await waitDesktopReady();
    if (!supported || !desktopActive || !port) return;
    const normalizedAppId = appId === 'present-app' ? 'present' : appId;
    if (!initialTerminalMapped || !initialFilesMapped) preferredBootFocusApp = normalizedAppId;
    const nativeId = nativeAppToSurface.get(normalizedAppId);
    if (nativeId != null) {
      await sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } }).catch(() => {});
      await sendHostInput({ op: 'focus_request', surface_id: nativeId }).catch(() => {});
      focusNativeSurface(nativeId);
      return;
    }
    if (normalizedAppId === 'terminal') await launchTerminal();
    else if (normalizedAppId === 'files') await launchFiles();
    else if (normalizedAppId === 'mounts') await openMounts('mounted');
    else if (normalizedAppId === 'settings') await openSettings('accounts');
    else if (normalizedAppId === 'sysmon') await openSysmon('overview');
    else if (normalizedAppId === 'editor') await openEditor();
    else if (normalizedAppId === 'present') await openPresent();
    else if (normalizedAppId === 'manual') await openManual(null);
  }

  function handleDisplayCmd(cmd) {
    if (cmd.op === 'seat_reset') {
      const wasActive = desktopActive;
      desktopActive = false;
      sessionEpoch++;
      nativeAppToSurface.clear();
      nativeSurfaceToApp.clear();
      clearAllPendingAppLaunches();
      savedHandles.clear();
      savedHandlesOwner = null;
      initialTerminalMapped = false;
      initialFilesMapped = false;
      preferredBootFocusApp = null;
      for (const cancel of pendingPickChoosers.values()) cancel();
      pendingPickChoosers.clear();
      for (const ctrl of activePickControllers.values()) ctrl.abort();
      activePickControllers.clear();
      focusedSurface = null;
      focusedApp = null;
      mediaBroker.resetAll();
      setModalInert(false);
      if (greeterSurfaces.size > 0) {
        greeterSurfaces.clear();
        callbacks.onGreeterModal?.(false);
      }
      adapter?.display(cmd);
      if (wasActive && !restartingGraphical && !powerActionInFlight && !systemPoweredOff) {
        callbacks.onGraphicalEnded?.(true);
      }
      return;
    }
    if (cmd.op === 'shell_state') {
      callbacks.onShellState?.(withEditorLauncherItem(cmd.state));
      return;
    }
    if (cmd.op === 'launch_app') {
      const id = cmd.app_id;
      if (id === 'manual') {
        void openManual(null);
      } else if (id === 'upload') {
        void triggerFilesUpload();
      } else if (id === 'mounts') {
        void openMounts('mounted');
      } else if (id === 'settings') {
        void openSettings('accounts');
      } else if (id === 'sysmon') {
        void openSysmon('overview');
      } else if (id === 'editor') {
        void openEditor();
      } else if (id === 'present') {
        void openPresent();
      } else if (id === 'terminal' || id === 'files') {
        void showApp(id);
      }
      return;
    }
    if (cmd.op === 'layout_ready') {
      if (layoutReadyResolve) {
        const resolve = layoutReadyResolve;
        layoutReadyResolve = null;
        resolve();
      }
      return;
    }
    if (cmd.op === 'map') {
      if (cmd.role === 'greeter' || cmd.role === 'lock') {
        greeterSurfaces.add(cmd.surface_id);
        setModalInert(true);
        callbacks.onGreeterModal?.(true);
        return;
      }
      // The page already renders the desktop shell's wallpaper and dock.
      if (!cmd.document && (cmd.role === 'background' || cmd.role === 'panel') && cmd.app_id === `desktop-${cmd.role}`) return;
      if (cmd.app_id) {
        clearPendingAppLaunch(cmd.app_id);
        clearOptimisticLaunch(cmd.app_id);
        bootPendingApps.delete(cmd.app_id);
        nativeAppToSurface.set(cmd.app_id, cmd.surface_id);
        nativeSurfaceToApp.set(cmd.surface_id, cmd.app_id);
        emitLoadingState();
      }
      void adapter?.display(cmd);
      if ((cmd.app_id === 'terminal' && !initialTerminalMapped) || (cmd.app_id === 'files' && !initialFilesMapped)) {
        if (cmd.app_id === 'terminal') initialTerminalMapped = true;
        if (cmd.app_id === 'files') initialFilesMapped = true;
        const keepApp = preferredBootFocusApp;
        if (initialTerminalMapped && initialFilesMapped) preferredBootFocusApp = null;
        if (keepApp && keepApp !== cmd.app_id) {
          const keepId = nativeAppToSurface.get(keepApp);
          if (keepId != null) {
            void sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: keepId } });
            void sendHostInput({ op: 'focus_request', surface_id: keepId });
            focusNativeSurface(keepId);
          }
        }
      }
      return;
    }
    if (cmd.op === 'unmap') {
      if (greeterSurfaces.delete(cmd.surface_id)) {
        const stillModal = greeterSurfaces.size > 0;
        setModalInert(stillModal);
        callbacks.onGreeterModal?.(stillModal);
        return;
      }
      mediaBroker.cleanupSurface(cmd.surface_id);
      const nativeApp = nativeSurfaceToApp.get(cmd.surface_id);
      if (nativeApp) {
        nativeSurfaceToApp.delete(cmd.surface_id);
        if (nativeAppToSurface.get(nativeApp) === cmd.surface_id) {
          nativeAppToSurface.delete(nativeApp);
          for (const [sid, aid] of nativeSurfaceToApp) {
            if (aid === nativeApp) {
              nativeAppToSurface.set(nativeApp, sid);
              break;
            }
          }
        }
      }
      void adapter?.display(cmd);
      return;
    }
    if (cmd.op === 'focus') {
      focusedSurface = cmd.surface_id ?? null;
      const isModal = Boolean(cmd.modal) || greeterSurfaces.size > 0;
      setModalInert(isModal);
      const nextApp = !isModal && focusedSurface != null
        ? (nativeSurfaceToApp.get(focusedSurface) ?? null)
        : null;
      focusedApp = nextApp;
      callbacks.onFocus?.(nextApp);
      void adapter?.display(cmd);
      return;
    }
    if (cmd.op === 'update_surface_chrome') {
      if (nativeSurfaceToApp.get(cmd.surface_id) === 'files') {
        const title = cmd.chrome?.title || '';
        if (title.startsWith('Files — ')) {
          try { sessionStorage.setItem(FILES_SAVED_KEY, title.slice('Files — '.length)); } catch {}
        }
      }
      void adapter?.display(cmd);
      return;
    }
    void adapter?.display(cmd);
  }

  function installDomListeners() {
    if (listenersInstalled) return;
    listenersInstalled = true;

    const ro = new ResizeObserver(() => {
      if (!supported) applyStaticFallback();
      else sendViewport();
    });
    if (areaEl) ro.observe(areaEl);
    window.addEventListener('resize', () => {
      if (!supported) applyStaticFallback();
      else sendViewport();
    });

    // External OS file drag-and-drop onto Files (ignores drops targeting Terminal).
    let dropDepth = 0;
    const isTerminalDropTarget = target =>
      target instanceof Element && Boolean(target.closest('.surface[data-app-id="terminal"]'));
    window.addEventListener('dragenter', e => {
      if (!e.dataTransfer?.types?.includes('Files')) return;
      if (isTerminalDropTarget(e.target)) return;
      e.preventDefault();
      dropDepth++;
      const dz = $('dropzone');
      if (dz) dz.hidden = false;
    }, true);
    window.addEventListener('dragover', e => {
      if (!e.dataTransfer?.types?.includes('Files')) return;
      if (isTerminalDropTarget(e.target)) return;
      e.preventDefault();
    }, true);
    window.addEventListener('dragleave', () => {
      if (--dropDepth <= 0) {
        dropDepth = 0;
        const dz = $('dropzone');
        if (dz) dz.hidden = true;
      }
    }, true);
    window.addEventListener('drop', e => {
      e.preventDefault();
      dropDepth = 0;
      const dz = $('dropzone');
      if (dz) dz.hidden = true;
      if (isTerminalDropTarget(e.target)) return;
      const items = [...(e.dataTransfer?.items || [])];
      const files = items.length
        ? items
            .filter(item => item.kind === 'file' && !item.webkitGetAsEntry?.()?.isDirectory)
            .map(item => item.getAsFile())
            .filter(Boolean)
        : [...(e.dataTransfer?.files || [])];
      if (!files.length || !desktopActive || !port) return;
      const filesSurfaceId = nativeAppToSurface.get('files');
      if (filesSurfaceId == null) return;
      void port.request('gui_external_drop', { surface_id: filesSurfaceId, files }).catch(err => {
        console.warn('external drop failed:', err);
      });
    }, true);

    window.addEventListener('os-open-directory', e => {
      const path = e?.detail;
      if (typeof path === 'string' && path) void openFilesDir(path);
    });
    for (const evName of ['os:mounts-changed', 'os:changed', 'os:cloud-changed', 'os-remote']) {
      window.addEventListener(evName, () => refreshFiles());
    }
    for (const evName of ['os:mounts-changed', 'os:cloud-changed']) {
      window.addEventListener(evName, () => refreshMounts(false));
    }
    for (const evName of ['os:cloud-changed', 'os:changed']) {
      window.addEventListener(evName, () => refreshSettings());
    }
    window.addEventListener('os:preferences-changed', e => {
      const detail = e?.detail;
      if (!detail || detail.source !== 'chrome') return;
      const theme = detail.theme === 'dark' ? 'dark' : 'light';
      const dock_autohide = Boolean(detail.dock_autohide);
      if (supported && desktopActive && port) {
        void port.request('gui_user_settings_write', { theme, dock_autohide }).catch(() => {});
      }
      syncSettingsPreferences({ theme, dock_autohide });
    });
    document.addEventListener('fullscreenchange', () => {
      syncSettingsPreferences(readHostPreferences());
    });
    window.addEventListener('os:login-changed', () => {
      // Codex H1: Never allow a displayed SA private key or recovery secret dialog to survive
      // a local UID switch (whether triggered by greeter switch, rebind, or cross-window sync).
      dismissOneTimeSecretDialogs();
      try { onLoginChanged?.(); } catch {}
      loginChangeEpoch++;
      savedHandles.clear();
      savedHandlesOwner = null;
      refreshMounts(true);
      refreshSettings();
      void loadUserSettingsFromDisk();
    });
    window.addEventListener('os:cloud-changed', () => {
      refreshMounts(false);
      refreshSettings();
    });
  }

  async function bootDesktopSession(restart) {
    if (!window.crossOriginIsolated) {
      supported = false;
      applyStaticFallback();
      return { supported: false };
    }
    const seq = ++bootSeq;
    let activeEpoch = ++sessionEpoch;
    if (restart) restartingGraphical = true;
    clearAllPendingAppLaunches();
    bootPendingApps.add('files');
    bootPendingApps.add('terminal');
    try {
      supported = true;
      const res = await port.request(restart ? 'gui_restart_desktop' : 'gui_start_desktop');
      if (restart && seq === bootSeq) restartingGraphical = false;
      if (res?.supported === false) {
        supported = false;
        applyStaticFallback();
        return res;
      }
      if (seq !== bootSeq) return res;
      // Capture a fresh epoch AFTER `gui_restart_desktop` resolves so the `seat_reset` emitted
      // while tearing down the previous compositor does NOT abort the replacement seat (#128).
      activeEpoch = ++sessionEpoch;
      desktopActive = true;
      hadGraphicalSession = true;
      callbacks.onGraphicalEnded?.(false);
      sendViewport();
      void loadUserSettingsFromDisk();

      const layoutReady = new Promise(resolve => {
        layoutReadyResolve = resolve;
        setTimeout(resolve, 1500);
      });
      await sendHostInput({
        op: 'seat_layout_init',
        seat_id: SEAT_ID,
      }).catch(() => {});
      await layoutReady;
      if (seq !== bootSeq || activeEpoch !== sessionEpoch || !desktopActive) return res;

      // Spawn ordinary `/usr/bin/files` and `/usr/bin/terminal` GUI processes concurrently.
      // Default initial boot focus to `terminal` (or `preview` if `?speaker=` popup).
      const speakerDeck = new URLSearchParams(location.search).get('speaker');
      preferredBootFocusApp ??= speakerDeck ? 'preview' : 'terminal';
      let savedFilesDir = null;
      try { savedFilesDir = sessionStorage.getItem(FILES_SAVED_KEY); } catch {}
      bootPendingApps.delete('files');
      bootPendingApps.delete('terminal');
      const initialLaunches = [];
      if (!nativeAppToSurface.has('files')) {
        initialLaunches.push(launchFiles(savedFilesDir ? ['--dir', savedFilesDir] : []));
      }
      if (!nativeAppToSurface.has('terminal')) {
        initialLaunches.push(launchTerminal());
      }
      if (initialLaunches.length) {
        await Promise.all(initialLaunches);
      }
      if (seq !== bootSeq || activeEpoch !== sessionEpoch || !desktopActive) return res;
      if (speakerDeck) {
        document.title = 'Speaker view · ' + speakerDeck.split('/').pop();
        void openSpeaker(speakerDeck).catch(err => console.warn('speaker popup launch failed:', err));
      }
      return res;
    } finally {
      if (restart && seq === bootSeq) restartingGraphical = false;
      if (seq === bootSeq && activeEpoch === sessionEpoch) bootPendingApps.clear();
    }
  }

  const api = {
    start(cbs = {}) {
      callbacks = cbs;
      areaEl = document.querySelector('.desktop-area');
      installDomListeners();
      if (started) return;
      started = true;
      if (!window.crossOriginIsolated) {
        supported = false;
        applyStaticFallback();
        desktopReadyResolve?.();
        return;
      }
      port = kernelPort();
      if (areaEl && !adapter) {
        adapter = new HostPresentationAdapter(areaEl, {
          input: event => {
            if (event.op === 'host_focus' && (!adapter || adapter.surfaces.size === 0)) {
              return;
            }
            return sendHostInput(event);
          },
          canvas: (surface_id, generation, canvas, backend, decoration) =>
            port.request('gui_pixel_canvas', { surface_id, generation, canvas, backend, decoration }, [canvas]),
          port: (surface_id, p) => port.request('gui_surface_port', { surface_id, port: p }, [p]),
          revoke: surface_id => port.request('gui_revoke_port', { surface_id }),
          pick: cmd => void handleHostPick(cmd),
          cancelPick: requestId => cancelHostPick(requestId),
          portal: cmd => void handleHostPortal(cmd),
          exportFile: cmd => {
            if (!cmd?.data || typeof cmd.filename !== 'string') return;
            let bytes;
            if (cmd.data instanceof Uint8Array) bytes = cmd.data;
            else if (typeof cmd.data === 'string') {
              const bin = atob(cmd.data);
              bytes = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            } else {
              bytes = new Uint8Array(cmd.data);
            }
            const url = URL.createObjectURL(new Blob([bytes], { type: cmd.mime || 'application/octet-stream' }));
            const a = document.createElement('a');
            a.href = url;
            a.download = cmd.filename;
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          },
          fullscreenResult: (surfaceId, active, error) => {
            if (!port || !desktopActive) return;
            void port.request('gui_fullscreen_result', {
              surface_id: surfaceId,
              active: Boolean(active),
              ...(error ? { error: String(error) } : {}),
            }).catch(() => {});
          },
          resolveGameUrl: entry => gameUrlResolver(entry),
          mediaControl: cmd => void mediaBroker.handleMediaControl(cmd),
          sessionEvents: cmd => mediaBroker.handleSessionEventsCmd(cmd),
          clipboard: item => {
            let bytes;
            if (item?.data instanceof Uint8Array) bytes = item.data;
            else if (typeof item?.data === 'string') {
              const bin = atob(item.data);
              bytes = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            } else {
              bytes = new Uint8Array(item?.data ?? []);
            }
            return navigator.clipboard?.writeText?.(new TextDecoder().decode(bytes));
          },
          error: () => {},
        });
      }
      const isTransientBootControlError = err => {
        const errno = err?.errno;
        if (
          errno === 'ECONNRESET'
          || errno === 'ENOENT'
          || errno === 'ECONNREFUSED'
          || errno === 'EAGAIN'
          || errno === 'EPIPE'
        ) {
          return true;
        }
        const msg = String(err?.detail ?? err?.message ?? '');
        return /Connection reset by peer|No such file or directory|Connection refused|Resource temporarily unavailable|Broken pipe/i.test(msg);
      };
      const restartGraphicalAfterSoftReboot = async () => {
        const deadline = Date.now() + 12_000;
        let delayMs = 50;
        for (let attempt = 0; ; attempt++) {
          const seqBefore = bootSeq;
          try {
            return await api.restartGraphical();
          } catch (err) {
            const superseded = bootSeq !== seqBefore + 1;
            if (
              superseded
              || systemPoweredOff
              || powerActionInFlight
              || !isTransientBootControlError(err)
              || Date.now() >= deadline
            ) {
              console.warn('desktop-shell soft-reboot restart failed:', err);
              return { supported: false };
            }
            console.warn(
              `desktop-shell soft-reboot restart transient ${err?.errno || 'error'} (attempt ${attempt + 1}), retrying:`,
              err,
            );
            const waitMs = Math.min(delayMs, Math.max(0, deadline - Date.now()));
            if (waitMs > 0) {
              await new Promise(r => setTimeout(r, waitMs));
            }
            if (bootSeq !== seqBefore + 1 || systemPoweredOff || powerActionInFlight || Date.now() >= deadline) {
              console.warn('desktop-shell soft-reboot restart failed:', err);
              return { supported: false };
            }
            delayMs = Math.min(delayMs * 2, 500);
          }
        }
      };
      port.on('gui-display', handleDisplayCmd);
      port.on('system-reboot', info => {
        powerActionInFlight = false;
        desktopActive = false;
        hadGraphicalSession = false;
        reloadPageForReboot(Boolean(info?.bootMenu));
      });
      port.on('system-soft-reboot', info => {
        powerActionInFlight = false;
        window.dispatchEvent(new CustomEvent('os:soft-reboot', { detail: info ?? {} }));
        if ((desktopActive || hadGraphicalSession) && supported && !systemPoweredOff) {
          void restartGraphicalAfterSoftReboot();
        }
      });
      port.on('system-poweroff', () => {
        powerActionInFlight = false;
        systemPoweredOff = true;
        desktopActive = false;
        hadGraphicalSession = false;
        dismissOneTimeSecretDialogs();
        callbacks.onGraphicalEnded?.(false);
        callbacks.onSystemPoweroff?.(true);
      });
      port.on('gui-loading', info => {
        kernelLoadingItems = Array.isArray(info?.items) ? info.items : [];
        emitLoadingState();
      });
      port.on('cli-loading', info => {
        const label = info?.active && typeof info?.label === 'string' ? info.label : '';
        window.dispatchEvent(new CustomEvent('os:cli-loading', { detail: label }));
      });
      port.on('gui-session-rebind', info => {
        if (!supported || !desktopActive) return;
        const uidChanged = Boolean(info?.uidChanged);
        const hadFiles = info?.hadFiles !== false;
        const hadTerminal = Boolean(info?.hadTerminal);
        void (async () => {
          if (uidChanged) {
            // Codex H1: Immediately dismiss any displayed one-time SA private key dialog and purge
            // pending host SA keys BEFORE refreshing Settings or relaunching the new UID's apps!
            dismissOneTimeSecretDialogs();
            try { onLoginChanged?.(); } catch {}
            try { sessionStorage.removeItem(FILES_SAVED_KEY); } catch {}
            // `gui_greeter_switch_user` / `login_refresh` has already rotated the kernel login
            // session before emitting `gui-session-rebind`; notify page UI listeners without
            // firing a duplicate concurrent `login_refresh` mid-relaunch.
            window.dispatchEvent(new CustomEvent('os:login-changed', { detail: { skipKernelRefresh: true } }));
            // Relaunch `terminal` before `files` when both were active so `terminal` maps first
            // and cannot arrive asynchronously after `files` is ready and steal keyboard focus
            // while the user is typing in `files`.
            if (hadTerminal) {
              const prevTermId = nativeAppToSurface.get('terminal');
              await launchTerminal([], null, { force: true });
              if (hadFiles) {
                const deadline = Date.now() + 4000;
                while (Date.now() < deadline) {
                  const curTermId = nativeAppToSurface.get('terminal');
                  if (curTermId != null && curTermId !== prevTermId) break;
                  await new Promise(r => setTimeout(r, 25));
                }
              }
            }
            if (hadFiles) {
              await launchFiles([], null, { force: true });
            }
          }
        })().catch(err => {
          console.warn('gui-session-rebind failed:', err);
        });
      });
      const bootInitialWithRetry = async () => {
        let deadline = null;
        let delayMs = 50;
        for (let attempt = 0; ; attempt++) {
          const seqBefore = bootSeq;
          try {
            return await bootDesktopSession(false);
          } catch (err) {
            const superseded = bootSeq !== seqBefore + 1;
            if (
              superseded
              || systemPoweredOff
              || powerActionInFlight
              || !isTransientBootControlError(err)
            ) {
              throw err;
            }
            // Start the 12s post-boot transient retry window on the first transient failure so
            // long Stage 0 pauses / Cloud sign-ins never burn the post-boot retry budget.
            if (deadline === null) {
              deadline = Date.now() + 12_000;
            }
            if (Date.now() >= deadline) {
              throw err;
            }
            console.warn(
              `desktop-shell startup transient ${err?.errno || 'error'} (attempt ${attempt + 1}), retrying:`,
              err,
            );
            const waitMs = Math.min(delayMs, Math.max(0, deadline - Date.now()));
            if (waitMs > 0) {
              await new Promise(r => setTimeout(r, waitMs));
            }
            if (bootSeq !== seqBefore + 1 || systemPoweredOff || powerActionInFlight) {
              return { supported: false };
            }
            // Phase 4 R6 (R5-L11): Re-check deadline AFTER sleeping so we never launch an extra
            // full `bootDesktopSession(false)` attempt once the retry budget has elapsed.
            if (Date.now() >= deadline) {
              throw err;
            }
            delayMs = Math.min(delayMs * 2, 500);
          }
        }
      };
      // Phase 4 R6 (R5-L10): Only clear `bootPromise` / resolve `desktopReadyResolve` when this
      // promise is still the current `bootPromise` (never clobbering a newer `restartGraphical()`).
      let initialBootPromise = null;
      initialBootPromise = bootInitialWithRetry().catch(err => {
        console.warn('desktop-shell startup failed:', err);
      }).finally(() => {
        if (bootPromise === initialBootPromise) {
          bootPromise = null;
          desktopReadyResolve?.();
        }
      });
      bootPromise = initialBootPromise;
    },
    show(appId) { void showApp(appId); },
    shellInput(action) {
      const act = action?.action;
      const appId = action?.app_id;
      if (
        (act === 'toggle_app' || act === 'launch') &&
        appId &&
        !nativeAppToSurface.has(appId) &&
        isAppLaunchPending(appId)
      ) {
        if (!initialTerminalMapped || !initialFilesMapped) {
          preferredBootFocusApp = appId;
        }
        if (desktopActive && act === 'launch') {
          void sendHostInput({ op: 'shell_input', action: { action: 'close_launcher' } });
        }
        return;
      }
      if (
        (act === 'toggle_app' || act === 'launch') &&
        appId &&
        !nativeAppToSurface.has(appId === 'manual' ? 'preview' : appId)
      ) {
        markOptimisticLaunch(appId);
      }
      const send = () => {
        if (!supported || !desktopActive) return;
        void sendHostInput({ op: 'shell_input', action });
      };
      if (!desktopActive && bootPromise) void bootPromise.then(send);
      else send();
    },
    async restartGraphical() {
      let restartPromise = null;
      restartPromise = bootDesktopSession(true).finally(() => {
        if (bootPromise === restartPromise) {
          bootPromise = null;
          desktopReadyResolve?.();
        }
      });
      bootPromise = restartPromise;
      return restartPromise;
    },
    async rebootSystem(openBootMenu = false) {
      const activePort = port ?? kernelPort();
      if (!activePort) {
        throw new Error('Kernel connection is unavailable for ordered reboot.');
      }
      port = activePort;
      powerActionInFlight = true;
      try {
        const res = await activePort.request('system_power_action', {
          action: 'reboot',
          bootMenu: Boolean(openBootMenu),
        });
        if (!res?.ok || res?.clean === false) {
          throw new Error(res?.detail || 'Ordered reboot did not complete cleanly.');
        }
        desktopActive = false;
        hadGraphicalSession = false;
        reloadPageForReboot(Boolean(openBootMenu || res?.bootMenu));
      } catch (err) {
        powerActionInFlight = false;
        throw err;
      }
    },
    async poweroffSystem() {
      powerActionInFlight = true;
      try {
        const activePort = port ?? (window.crossOriginIsolated ? kernelPort() : null);
        if (activePort) {
          port = activePort;
          const res = await activePort.request('system_power_action', { action: 'poweroff' });
          if (res && (!res.ok || res.clean === false)) {
            throw new Error(res.detail || 'Ordered poweroff did not complete cleanly.');
          }
        }
        systemPoweredOff = true;
        desktopActive = false;
        hadGraphicalSession = false;
        dismissOneTimeSecretDialogs();
        callbacks.onGraphicalEnded?.(false);
        callbacks.onSystemPoweroff?.(true);
      } finally {
        powerActionInFlight = false;
      }
    },
    async greeterStatus() {
      if (!port) return { username: 'root', uid: 0, has_password: false, accounts: [] };
      return port.request('gui_greeter_status');
    },
    async startGreeter() {
      if (!port) return;
      return port.request('gui_greeter_start');
    },
    async stopGreeter(password = '') {
      if (!port) return;
      return port.request('gui_greeter_stop', {
        password: typeof password === 'string' ? password : '',
      });
    },
    async switchLocalUser(username, password = '') {
      if (!port) return;
      return port.request('gui_greeter_switch_user', {
        username: String(username ?? ''),
        password: typeof password === 'string' ? password : '',
      });
    },
    focusApp(appId) {
      if (!supported || !desktopActive) return;
      const normalizedAppId = appId === 'present-app' ? 'present' : appId;
      const nativeId = nativeAppToSurface.get(normalizedAppId);
      if (nativeId != null) {
        void sendHostInput({ op: 'focus_request', surface_id: nativeId });
        focusNativeSurface(nativeId);
      }
    },
    async openTerminalTab(argv = [], cwd = null) {
      if (!desktopActive) await waitDesktopReady();
      if (!supported || !desktopActive || !port) return null;
      if (!nativeAppToSurface.has('terminal') && isAppLaunchPending('terminal')) {
        await waitForNativeSurface('terminal', 5000);
      }
      const payload = {
        argv: Array.isArray(argv) ? argv : [],
        cwd: typeof cwd === 'string' && cwd ? cwd : null,
      };
      const res = !nativeAppToSurface.has('terminal')
        ? await startTrackedAppLaunch('terminal', () => port.request('gui_terminal_open_tab', payload))
        : await port.request('gui_terminal_open_tab', payload).catch(err => {
            console.warn('openTerminalTab failed:', err);
            return null;
          });
      const nativeId = nativeAppToSurface.get('terminal') ?? await waitForNativeSurface('terminal', 5000);
      if (nativeId != null) {
        void sendHostInput({ op: 'shell_input', action: { action: 'focus', surface_id: nativeId } });
        focusNativeSurface(nativeId);
      }
      return res;
    },
    openFilesDir(path) { return openFilesDir(path); },
    refreshFiles() { refreshFiles(); },
    openMounts(pane = 'mounted') { return openMounts(pane); },
    refreshMounts() { refreshMounts(); },
    openSettings(section = 'accounts') { return openSettings(section); },
    refreshSettings() { refreshSettings(); },
    openSysmon(tab = 'overview') { return openSysmon(tab); },
    refreshSysmon() { refreshSysmon(); },
    openEditor(path = null) { return openEditor(path); },
    openPreview(path) { return openPreview(path); },
    openManual(command = null) { return openManual(command); },
    openSpeaker(path) { return openSpeaker(path); },
    openPresent() { return openPresent(); },
    presentFile(path, room = null, access = null) { return presentFile(path, room, access); },
    joinPresentation(room) { return joinPresentation(room); },
    stopPresenting(room) { return stopPresenting(room); },
    closePresent() { return closePresent(); },
    closePreview() { return closePreview(); },
    setGameResolver(fn) { gameUrlResolver = typeof fn === 'function' ? fn : () => null; },
    mediaBroker,
  };

  window.osDesktop = api;
  return api;
}
