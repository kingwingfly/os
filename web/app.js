import { verifyRelease, refreshOnlineTrustRoot } from './release.js';
import { installSelectMenus } from './select-menu.js';
import { inspectFaststart } from './faststart.mjs';
import { uploadFile, Cancelled } from './upload.mjs';
import { exec, closeConsole, grantConsole, revokeConsole, attachConsole, loginSession, configureSeatSharing, configureLoginServices, startLoginServices, signalLoginServices, endLoginSession, restartLoginSession, rebootMachine, machineInit, seatStatus, setSeatActive, bootStatus, bootMenuInspect, closeCleanRoot, cloudStatus, cloudSignInKernel, cloudSignOutKernel, revokeCloudTokensOnly, attachCloudSysroot, overlayDebugState } from './kernel/page.js';
import { kernelCall, kernelPort } from './kernel/protocol.js';
import { installConsoleSharing } from './console-sharing.js';
import { executionSupport } from './kernel/capabilities.js';
import { installLocalFiles } from './local-files.js';
import { shareMount, attachShared, sharedMounts, revokeMount, mountTransports, sharingDialog, mountLocal, localMountList, unmountLocal, activatePrivate, localMounts } from './mount-api.js';
import { installDesktopCompatBridge } from './gui/compat-bridge.js';

installLocalFiles();

const changed = (reason = null) => window.dispatchEvent(new CustomEvent('os:changed', { detail: reason }));

const desktopBridge = installDesktopCompatBridge({
  onSessionEnded: () => { void identityChanged('ended'); },
  onChanged: () => changed(),
  onCloudSignIn: (username, password, scope) => cloudSignIn(username, password, scope),
  onCloudSignOut: () => cloudSignOut(),
});

const DEFAULT_CONFIG = {
  branding: {
    name: 'OS',
    subtitle: '',
    heading: 'Your OS, in the browser.',
    description: 'A browser OS with processes, a filesystem, local accounts, and applications.',
  },
  games: {},
};
let configuration = DEFAULT_CONFIG;

function resolveRegisteredGameUrl(entry) {
  if (typeof entry !== 'string' || !entry) return null;
  const games = configuration?.games;
  if (!games || !Object.hasOwn(games, entry)) return null;
  const url = games[entry];
  if (typeof url !== 'string' || !/^\/content\/[a-zA-Z0-9._/-]+\.html$/.test(url) || url.split('/').includes('..')) {
    return null;
  }
  return url;
}
desktopBridge.setGameResolver(resolveRegisteredGameUrl);

export const ready = Promise.all([
  verifyRelease().catch(() => {}),
  fetch('/os-config.json').then(r => (r.ok ? r.json() : DEFAULT_CONFIG)).catch(() => DEFAULT_CONFIG),
]).then(([, loaded]) => {
  configuration = loaded && loaded.branding ? loaded : DEFAULT_CONFIG;
  document.title = configuration.branding.name + configuration.branding.subtitle;
  const desc = document.querySelector('meta[name="description"]');
  if (desc) desc.content = configuration.branding.description;
  // Ratchet online publisher trust asynchronously AFTER boot (Stage 0 stays 0-network).
  void refreshOnlineTrustRoot().catch(() => {});
});

const $ = id => document.getElementById(id);

async function api(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    let error;
    try { error = (await response.json()).error; } catch {}
    const failure = new Error(error || `Request failed (${response.status})`);
    failure.status = response.status;
    throw failure;
  }
  return response;
}

// Explicit Cloud / Cluster Sign-In (`#57` L3d): authenticates against `/api/cloud-auth/login`,
// mints scoped `ServiceAuth v2` credentials, mounts optional `/mnt/cloud` and remote devices,
// and connects `/api/events` WebSocket via `mediaBroker`. NEVER mutates local `/etc/passwd`!
let cloudSignedIn = false;
let pendingCloudLogout = false;

async function flushPendingCloudSignOut() {
  let revStatus = null;
  try {
    revStatus = await kernelCall('flush_pending_cloud_revocations');
  } catch { /* retry later when online */ }
  if (pendingCloudLogout) {
    try {
      const res = await fetch('/api/cloud-auth/logout', { method: 'POST' });
      if (res.ok) pendingCloudLogout = false;
    } catch { /* stay pending until acknowledged */ }
  }
  return {
    ...(revStatus ?? {}),
    remote_signed_out: !pendingCloudLogout && Boolean(revStatus?.remote_revoked ?? true),
    pending_logout: pendingCloudLogout,
  };
}

window.addEventListener('online', () => {
  if (pendingCloudLogout) void flushPendingCloudSignOut();
});

async function cloudSignIn(username, password, scope) {
  if (pendingCloudLogout) {
    await flushPendingCloudSignOut().catch(() => {});
  }
  const response = await api('/api/cloud-auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const payload = await response.json();
  if (typeof payload?.uid !== 'number' || !Number.isInteger(payload.uid) || payload.uid < 0) {
    throw new Error('Cloud login response omitted authenticated numeric uid.');
  }
  const status = await cloudSignInKernel({
    cloudUser: payload.username ?? payload.user ?? username,
    cloudUid: payload.uid,
    cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
    cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
    scope: scope ?? { cloud_fs: true, devices: ['archive', 'media', 'snd'], containers: true, relay: false },
  });
  pendingCloudLogout = false;
  cloudSignedIn = !!status?.signed_in;
  desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
  changed();
  return status;
}

async function cloudSignOut() {
  cloudSignedIn = false;
  desktopBridge.mediaBroker.setCloudSignedIn(false);
  const status = await cloudSignOutKernel();
  pendingCloudLogout = true;
  try {
    const res = await fetch('/api/cloud-auth/logout', { method: 'POST' });
    if (res.ok) pendingCloudLogout = false;
  } catch { /* remain pending until retried online */ }
  const combined = {
    ...status,
    remote_signed_out: !pendingCloudLogout && Boolean(status?.remote_revoked ?? true),
    pending_logout: pendingCloudLogout,
  };
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: combined }));
  changed();
  return combined;
}

async function attachPendingCloudFromGreeter() {
  let raw = null;
  try {
    raw = sessionStorage.getItem('os-cloud-pending-attach');
    if (raw) sessionStorage.removeItem('os-cloud-pending-attach');
  } catch {
    return;
  }
  if (!raw) return;
  let pending;
  try { pending = JSON.parse(raw); } catch { return; }
  if (!pending || typeof pending.cloudUid !== 'number' || !Number.isInteger(pending.cloudUid) || pending.cloudUid < 0) {
    return;
  }
  const defaultScope = {
    cloud_fs: true,
    devices: ['archive', 'media', 'snd'],
    containers: true,
    relay: false,
    volumes: false,
    volume_ids: [],
    volumes_ro: false,
  };
  const status = await cloudSignInKernel({
    cloudUser: String(pending.cloudUser || 'root'),
    cloudUid: pending.cloudUid,
    cloudGid: typeof pending.cloudGid === 'number' && Number.isInteger(pending.cloudGid) ? pending.cloudGid : pending.cloudUid,
    cloudGroups: Array.isArray(pending.cloudGroups) ? pending.cloudGroups : [],
    scope: pending.scope && typeof pending.scope === 'object' ? pending.scope : defaultScope,
  });
  pendingCloudLogout = false;
  cloudSignedIn = !!status?.signed_in;
  desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
  changed();
}

const CLOUD_BOOT_STORAGE_KEY = 'os-cloud-boot';

function readCloudBootPref() {
  try {
    const raw = localStorage.getItem(CLOUD_BOOT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.sysroot_id !== 'string') return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeCloudBootPref(pref) {
  try {
    if (!pref) {
      localStorage.removeItem(CLOUD_BOOT_STORAGE_KEY);
    } else {
      localStorage.setItem(CLOUD_BOOT_STORAGE_KEY, JSON.stringify(pref));
    }
  } catch { /* ignore private storage errors */ }
}

function showCloudBootFallbackModal(pref, reason) {
  const existing = document.querySelector('[data-cloud-boot-fallback]');
  if (existing) existing.remove();
  const backdrop = document.createElement('div');
  backdrop.dataset.cloudBootFallback = '1';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-label', 'Cloud Boot Fallback');
  backdrop.style.cssText = 'position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;justify-content:center;background:rgba(15,23,42,0.58);backdrop-filter:blur(4px);font-family:system-ui,-apple-system,sans-serif;';
  const card = document.createElement('div');
  card.style.cssText = 'width:min(440px,92vw);background:#fff;color:#0f172a;border-radius:14px;padding:22px 24px;box-shadow:0 24px 60px rgba(15,23,42,0.35);display:flex;flex-direction:column;gap:14px;';
  const title = document.createElement('h2');
  title.style.cssText = 'margin:0;font-size:17px;font-weight:650;';
  title.textContent = 'Pinned Cloud Sysroot Unavailable';
  const desc = document.createElement('p');
  desc.style.cssText = 'margin:0;font-size:13.5px;line-height:1.5;color:#334155;';
  desc.textContent = `Could not attach pinned cloud sysroot "${pref.org_slug}/${pref.namespace_slug}/${pref.sysroot_slug}" (${reason}). Your local OS is ready offline.`;
  const actions = document.createElement('div');
  actions.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;margin-top:4px;';

  const mkBtn = (label, primary, datasetKey) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = label;
    b.dataset[datasetKey] = '1';
    b.style.cssText = primary
      ? 'padding:8px 14px;border-radius:8px;border:none;background:#2563eb;color:#fff;font-size:13px;font-weight:600;cursor:pointer;'
      : 'padding:8px 12px;border-radius:8px;border:1px solid #cbd5e1;background:#f8fafc;color:#0f172a;font-size:13px;font-weight:500;cursor:pointer;';
    return b;
  };
  const btnUnpin = mkBtn('Unpin default boot', false, 'cloudBootUnpin');
  const btnLocal = mkBtn('Continue with Local OS', false, 'cloudBootLocal');
  const btnSignIn = mkBtn('Sign in & retry', true, 'cloudBootRetry');

  btnUnpin.addEventListener('click', () => {
    writeCloudBootPref({ ...pref, pin_default: false });
    backdrop.remove();
  });
  btnLocal.addEventListener('click', () => {
    backdrop.remove();
  });
  btnSignIn.addEventListener('click', () => {
    backdrop.remove();
    void desktopBridge.openSettings('accounts');
    const onCloud = () => {
      window.removeEventListener('os:cloud-changed', onCloud);
      void attemptPinnedCloudBoot();
    };
    window.addEventListener('os:cloud-changed', onCloud);
  });

  actions.append(btnUnpin, btnLocal, btnSignIn);
  card.append(title, desc, actions);
  backdrop.append(card);
  document.body.append(backdrop);
}

async function attemptPinnedCloudBoot() {
  const pref = readCloudBootPref();
  if (!pref || !pref.pin_default) return;
  try {
    const res = await fetch('/api/cloud/context');
    if (!res.ok) {
      showCloudBootFallbackModal(pref, `server returned HTTP ${res.status}`);
      return;
    }
    const ctx = await res.json();
    if (!ctx?.signed_in) {
      showCloudBootFallbackModal(pref, 'cloud session expired or signed out');
      return;
    }
    const sr = Array.isArray(ctx.sysroots)
      ? ctx.sysroots.find(s => s.id === pref.sysroot_id)
      : null;
    if (!sr) {
      showCloudBootFallbackModal(pref, 'sysroot not found or access denied');
      return;
    }
    const currentCloud = await cloudStatus().catch(() => null);
    if (!currentCloud?.signed_in) {
      const wantVolumes = sr.backing === 'cowfs' || sr.backing === 'oci';
      const status = await cloudSignInKernel({
        cloudUser: ctx.username,
        cloudUid: ctx.uid,
        cloudGid: ctx.uid,
        cloudGroups: [],
        scope: {
          cloud_fs: true,
          devices: ['archive', 'media', 'snd'],
          containers: true,
          relay: false,
          volumes: wantVolumes,
          volume_ids: [],
          volumes_ro: Boolean(pref.read_only),
        },
      });
      cloudSignedIn = !!status?.signed_in;
      desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
      window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
    }
    await attachCloudSysroot({
      sysroot_id: sr.id,
      org_slug: sr.org_slug,
      namespace_slug: sr.namespace_slug,
      slug: sr.slug,
      backing: sr.backing,
      tenant: sr.tenant ?? null,
      volume_id: sr.volume_id ?? null,
      read_only: Boolean(pref.read_only),
      mountpoint: null,
    });
    changed();
  } catch (err) {
    showCloudBootFallbackModal(pref, err?.message || 'cloud unreachable');
  }
}

export function started() {
  window.dispatchEvent(new Event('os:desktop-ready'));
  installSelectMenus();
  installConsoleSharing();
  const support = executionSupport();
  if (!support.supported) {
    const notice = document.createElement('aside'); notice.className = 'execution-notice';
    notice.setAttribute('role', 'status'); notice.textContent = support.reason;
    document.querySelector('.topbar')?.after(notice);
  }
  void loginSession().catch(() => {});
  void machineInit().catch(() => {});
  void seatStatus().catch(() => {});
  void attachPendingCloudFromGreeter().then(() => attemptPinnedCloudBoot()).catch(() => {});
}

const windows = 'BroadcastChannel' in window ? new BroadcastChannel('os-session') : null;
if (windows) windows.onmessage = () => void identityChanged('window');
async function identityChanged(reason = null) {
  window.dispatchEvent(new Event('os:login-changed'));
  desktopBridge.mediaBroker.reconnectIfCloudSignedIn();
  if (!reason) windows?.postMessage('changed');
  // A private preview must not survive switching to a less privileged account.
  await desktopBridge.closePreview();
  changed(reason);
}

let uploading = null;
async function uploadFiles(files, path, progress) {
  if (!files.length) return [];
  if (uploading) throw new Error('An upload is already going on in this page; wait for it, or cancel it');
  const controller = uploading = new AbortController();
  const results = [];
  try {
    const rust = window.osUploads;
    for (const file of files) {
      if (controller.signal.aborted) { results.push(`✕ ${file.name}: Upload cancelled`); continue; }
      try {
        if (file.size > rust.maxFile) throw new Error(`Exceeds the ${rust.maxFile / 1e9} GB limit`);
        let warning = null;
        if (/\.(mp4|m4v|mov|m4a)$/i.test(file.name)) {
          progress(`↑ ${file.name} · checking faststart`);
          warning = await faststartWarning(file);
        }
        const flagged = warning ? ' · ⚠ not faststart' : '';
        const destination = (path === '/' ? '' : path.replace(/\/$/, '')) + '/' + file.name;
        const done = await uploadFile(file, destination, {
          signal: controller.signal,
          progress: state => { progress(`↑ ${file.name} · ${state}${flagged}`); if (!state.startsWith('hashing')) changed(); },
        });
        results.push(`✓ ${file.name}${done.resumed ? ' (resumed)' : ''}`);
        if (warning) results.push(`  ⚠ ${warning}`);
      } catch (error) { results.push(`✕ ${file.name}: ${error instanceof Cancelled ? 'Upload cancelled' : error.message}`); }
    }
    return results;
  } finally { uploading = null; changed(); }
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

function cancelUploads() { if (!uploading) return false; uploading.abort(); return true; }

const chooser = Object.assign(document.createElement('input'), { type: 'file', multiple: true });
let choosing = null;
function cancelChoosing() { if (!choosing) return false; choosing([]); return true; }
function chooseFiles() {
  choosing?.([]);
  return new Promise(resolve => {
    choosing = files => { choosing = null; chooser.onchange = chooser.oncancel = null; resolve(files); };
    chooser.value = '';
    chooser.onchange = () => choosing?.([...chooser.files]);
    chooser.oncancel = () => choosing?.([]);
    chooser.click();
  });
}

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || document.fullscreenElement) return;
  const dialog = document.querySelector('dialog[open]:modal');
  if (!dialog) return;
  event.preventDefault();
  if (dialog.dispatchEvent(new Event('cancel', { cancelable: true }))) dialog.close();
});

if (window.visualViewport) {
  const viewport = window.visualViewport;
  let tallest = 0, width = 0;
  const fit = () => {
    const root = document.documentElement;
    if (viewport.width !== width) { width = viewport.width; tallest = 0; }
    tallest = Math.max(tallest, viewport.height);
    root.style.setProperty('--app-height', `${viewport.height}px`);
    root.style.setProperty('--app-top', `${viewport.offsetTop}px`);
    root.classList.toggle('keyboard', viewport.height < tallest * 0.8);
    if (document.activeElement?.classList.contains('command-input')) document.activeElement.scrollIntoView({ block: 'nearest' });
  };
  viewport.addEventListener('resize', fit); viewport.addEventListener('scroll', fit); fit();
}

const activeDesktopCancels = new Map();
function isSafeAbsPath(value) {
  return typeof value === 'string' && value.length > 0 && value.startsWith('/') && !value.includes('\0');
}
function sanitizeDeviceName(raw, prefix) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.startsWith(prefix + '/') ? raw.slice(prefix.length + 1) : raw;
  if (!trimmed || trimmed === '.' || trimmed === '..' || /[/\\\0]/.test(trimmed)) return null;
  return trimmed;
}

function installDesktopActionBridge() {
  const port = kernelPort();
  const reply = (id, payload) => port.request('gui_desktop_action_reply', { id, reply: payload }).catch(() => {});
  port.on('desktop-action-cancel', ({ id }) => {
    const cancel = activeDesktopCancels.get(id);
    if (cancel) cancel();
  });
  port.on('desktop-action', async ({ id, req }) => {
    try {
      if (!req || typeof req.op !== 'string') {
        await reply(id, { done: true, status: 2, stderr: 'invalid desktop action\n' });
        return;
      }
      if (req.op === 'open' && typeof req.path === 'string' && req.path.startsWith('/dev/snd/')) {
        const safeName = sanitizeDeviceName(req.path, '/dev/snd');
        if (!safeName) {
          await reply(id, { done: true, status: 2, stderr: 'open: invalid sound device\n' });
          return;
        }
        await desktopBridge.mediaBroker.listenStandalone(`/dev/snd/${safeName}`);
        await reply(id, { done: true, status: 0 });
        return;
      }
      if (req.op === 'stream') {
        if (req.path != null && !isSafeAbsPath(req.path)) {
          await reply(id, { done: true, status: 2, stderr: 'stream: invalid path\n' });
          return;
        }
        let safeName = null;
        if (req.name != null) {
          safeName = sanitizeDeviceName(req.name, '/dev/snd');
          if (!safeName) {
            await reply(id, { done: true, status: 2, stderr: `stream: invalid device name: ${String(req.name)}\n` });
            return;
          }
        }
        activeDesktopCancels.set(id, () => { desktopBridge.mediaBroker.stopRecording(); });
        const saved = await desktopBridge.mediaBroker.recordSound(req.path ?? null, safeName, req.acl ?? null, text => {
          void reply(id, { done: false, progress: text });
        });
        activeDesktopCancels.delete(id);
        const sec = Math.floor(saved.seconds ?? 0);
        const clk = `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
        const note = saved.note || '';
        const summary = req.path
          ? `✓ ${req.path} · ${clk}${note}\n`
          : `✓ ${saved.device || ''} · ${clk}${note}\n`;
        await reply(id, { done: true, status: 0, stdout: summary });
        return;
      }
      if (req.op === 'focus_app') {
        if (!['terminal', 'mounts', 'files'].includes(req.app_id)) {
          await reply(id, { done: true, status: 2, stderr: 'focus_app: unsupported app\n' });
          return;
        }
        window.osDesktop?.show?.(req.app_id);
        await reply(id, { done: true, status: 0 });
        return;
      }
      if (req.op === 'open_dir') {
        if (!isSafeAbsPath(req.path)) {
          await reply(id, { done: true, status: 2, stderr: 'open_dir: invalid path\n' });
          return;
        }
        await window.osDesktop?.openFilesDir?.(req.path);
        await reply(id, { done: true, status: 0 });
        return;
      }
      if (req.op === 'open_terminal_tab') {
        const argv = Array.isArray(req.argv)
          ? req.argv.filter(s => typeof s === 'string' && !s.includes('\0'))
          : [];
        const cwd = isSafeAbsPath(req.cwd) ? req.cwd : null;
        await window.osDesktop?.openTerminalTab?.(argv, cwd);
        await reply(id, { done: true, status: 0 });
        return;
      }
      if (req.op === 'upload') {
        const targetDir = req.dir ?? '/';
        if (!isSafeAbsPath(targetDir)) {
          await reply(id, { done: true, status: 2, stderr: 'upload: invalid directory\n' });
          return;
        }
        activeDesktopCancels.set(id, () => { cancelChoosing(); cancelUploads(); });
        const files = await chooseFiles();
        if (!files.length) {
          activeDesktopCancels.delete(id);
          await reply(id, { done: true, status: 0 });
          return;
        }
        const results = await uploadFiles(files, targetDir, text => {
          void reply(id, { done: false, progress: text });
        });
        activeDesktopCancels.delete(id);
        const failed = results.some(line => line.startsWith('✕'));
        await reply(id, { done: true, status: failed ? 1 : 0, stdout: results.join('\n') + '\n' });
        return;
      }
      await reply(id, { done: true, status: 127, stderr: `unsupported desktop action: ${req.op}\n` });
    } catch (err) {
      activeDesktopCancels.delete(id);
      await reply(id, { done: true, status: 1, stderr: `${err?.message || err}\n` });
    }
  });
}
installDesktopActionBridge();

async function open(path) {
  if (typeof path === 'string' && path.startsWith('/dev/snd/')) {
    return desktopBridge.mediaBroker.listenStandalone(path);
  }
  return desktopBridge.openPreview(path);
}

window.os = {
  bootStatus,
  bootMenuInspect,
  closeCleanRoot,
  cloudSignIn,
  cloudSignOut,
  cloudStatus,
  revokeCloudTokensOnly,
  overlayDebugState,
  shareMount,
  attachShared,
  sharedMounts,
  revokeMount,
  mountTransports,
  sharingDialog,
  mountLocal,
  localMountList,
  unmountLocal,
  activatePrivate,
  localMounts,
  openSettings: (section = 'accounts') => desktopBridge.openSettings(section),
  loginSession,
  configureSeatSharing,
  configureLoginServices,
  startLoginServices,
  signalLoginServices,
  endLoginSession,
  restartLoginSession,
  rebootMachine,
  machineInit,
  seatStatus,
  setSeatActive,
  config: () => configuration.branding,
  exec,
  closeConsole,
  grantConsole,
  revokeConsole,
  attachConsole,
  open,
  presentFile: (path, name) => desktopBridge.presentFile(path, name ?? null),
  stopPresenting: name => desktopBridge.stopPresenting(name),
  recordSound: (path, name, acl, told) => desktopBridge.mediaBroker.recordSound(path, name, acl, told),
  stopRecording: () => desktopBridge.mediaBroker.stopRecording(),
  chooseFiles,
  cancelChoosing,
  uploadFiles,
  cancelUploads,
  uploading: () => uploading !== null,
  focusInput: () => { restoreTerminalFocus(); },
};

function restoreTerminalFocus() {
  requestAnimationFrame(() => {
    if (document.querySelector('dialog[open]:modal') || document.activeElement?.closest?.('dialog[open]')) return;
    window.osDesktop?.focusApp?.('terminal');
  });
}
$('console-share')?.addEventListener('close', () => { restoreTerminalFocus(); });
