import { verifyRelease, refreshOnlineTrustRoot, decodeBase64UrlStrict } from './release.js';
import { installSelectMenus } from './select-menu.js';
import { inspectFaststart } from './faststart.mjs';
import { uploadFile, Cancelled } from './upload.mjs';
import { exec, closeConsole, grantConsole, revokeConsole, attachConsole, loginSession, configureSeatSharing, configureLoginServices, startLoginServices, signalLoginServices, endLoginSession, restartLoginSession, rebootMachine, machineInit, seatStatus, setSeatActive, bootStatus, bootMenuInspect, closeCleanRoot, cloudStatus, cloudSignInKernel, cloudSignOutKernel, revokeCloudTokensOnly, attachCloudSysroot, overlayDebugState } from './kernel/page.js';
import { kernelCall, kernelPort, vaultStatus, vaultLock } from './kernel/protocol.js';
import {
  pqcCloudStatus,
  pqcCloudLogin,
  pqcCloudRegister,
  pqcBootstrapRoot,
  pqcEnrollVault,
  pqcUnlockVault,
  pqcLockVault,
  pqcWipeVaultOnLogout,
  pqcRecoverPassword,
  pqcChangePassword,
  pqcRotateIdentity,
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  restoreVaultOnReload,
  setStrictVolatileMode,
  isStrictVolatileMode,
} from './pqc-auth-client.js';
import { installConsoleSharing } from './console-sharing.js';
import { executionSupport } from './kernel/capabilities.js';
import { installLocalFiles } from './local-files.js';
import { shareMount, attachShared, sharedMounts, revokeMount, mountTransports, sharingDialog, mountLocal, localMountList, unmountLocal, activatePrivate, localMounts } from './mount-api.js';
import { installDesktopCompatBridge } from './gui/compat-bridge.js';
import { installStage0BootMenu } from './stage0-menu.js';

installLocalFiles();
installStage0BootMenu();

const changed = (reason = null) => window.dispatchEvent(new CustomEvent('os:changed', { detail: reason }));

const desktopBridge = installDesktopCompatBridge({
  onSessionEnded: () => { void identityChanged('ended'); },
  onChanged: () => changed(),
  onCloudSignIn: (username, password, scope) => cloudSignIn(username, password, scope),
  onCloudSignOut: () => cloudSignOut(),
  onCreateSaKey: action => handleCreateSaKey(action),
  onVaultAction: action => handleVaultAction(action),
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
  verifyRelease(),
  fetch('/os-config.json').then(r => (r.ok ? r.json() : DEFAULT_CONFIG)).catch(() => DEFAULT_CONFIG),
]).then(([, loaded]) => {
  installDesktopActionBridge();
  configuration = loaded && loaded.branding ? loaded : DEFAULT_CONFIG;
  document.title = configuration.branding.name + configuration.branding.subtitle;
  const desc = document.querySelector('meta[name="description"]');
  if (desc) desc.content = configuration.branding.description;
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

function validateExplicitCloudScope(scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope) || Object.getPrototypeOf(scope) !== Object.prototype) {
    throw new TypeError('Explicit Cloud scope object is required.');
  }
  if (scope.volumes === true && (!Array.isArray(scope.volume_ids) || scope.volume_ids.length === 0)) {
    throw new TypeError('Cloud volume access requires explicit volume_ids.');
  }
  if ((scope.registry_pull === true || scope.registry_push === true) && (!Array.isArray(scope.registry_repos) || scope.registry_repos.length === 0)) {
    throw new TypeError('Cloud registry access requires explicit registry_repos.');
  }
  return scope;
}

function showOneTimeSecretDialog({ kind, title, subtitle, secretText, filename }) {
  if (typeof document === 'undefined' || !document.body) return;
  document.querySelector('[data-pqc-secret-modal]')?.remove();
  const overlay = document.createElement('dialog');
  overlay.dataset.pqcSecretModal = kind;
  overlay.setAttribute('aria-label', title);
  overlay.style.cssText = 'position:fixed;inset:auto 20px 20px auto;z-index:2147483000;max-width:560px;width:calc(100vw - 40px);padding:16px 18px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 16px 40px rgba(0,0,0,0.45);font-family:system-ui,sans-serif;';
  const heading = document.createElement('h3');
  heading.textContent = title;
  heading.style.cssText = 'margin:0 0 6px;font-size:15px;';
  const desc = document.createElement('p');
  desc.textContent = subtitle;
  desc.style.cssText = 'margin:0 0 10px;font-size:12px;color:#b8c0cc;';
  const pre = document.createElement('pre');
  pre.dataset.pqcSecretValue = '1';
  pre.textContent = secretText;
  pre.style.cssText = 'margin:0 0 12px;padding:10px;max-height:220px;overflow:auto;background:#0e1014;color:#e5e7eb;border-radius:6px;font-size:11px;white-space:pre-wrap;word-break:break-all;';
  const bar = document.createElement('div');
  bar.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;';
  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.dataset.pqcSecretCopy = '1';
  copyBtn.textContent = 'Copy';
  copyBtn.onclick = () => {
    void navigator.clipboard?.writeText?.(secretText).then(() => { copyBtn.textContent = 'Copied'; }).catch(() => {});
  };
  const dlBtn = document.createElement('button');
  dlBtn.type = 'button';
  dlBtn.dataset.pqcSecretDownload = '1';
  dlBtn.textContent = 'Download';
  dlBtn.onclick = () => {
    const blob = new Blob([secretText + '\n'], { type: filename.endsWith('.json') ? 'application/json' : 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.dataset.pqcSecretClose = '1';
  closeBtn.textContent = 'I Saved This — Dismiss';
  closeBtn.onclick = () => {
    pre.textContent = '';
    overlay.remove();
  };
  bar.append(copyBtn, dlBtn, closeBtn);
  overlay.append(heading, desc, pre, bar);
  document.body.appendChild(overlay);
  overlay.show();
}

async function handleCreateSaKey(action) {
  const orgSlug = String(action?.org_slug || '').trim();
  const saId = String(action?.sa_id || '').trim();
  if (!orgSlug || !saId) throw new Error('Organization and service account slug are required.');
  const kp = await pqcGenerateSaKeypair();
  const reqBody = {
    public_jwk: kp.public_jwk,
    kem_public_key_b64: kp.kem_public_key_b64,
    ...(action?.label ? { label: String(action.label) } : {}),
    ...(action?.expires_at != null ? { expires_at: Number(action.expires_at) } : {}),
  };
  const resp = await api(
    `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/service-accounts/${encodeURIComponent(saId)}/keys`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    },
  );
  const created = await resp.json().catch(() => ({}));
  const clientSecretDoc = JSON.stringify({
    org_slug: orgSlug,
    service_account: saId,
    kid: kp.kid,
    private_jwk: kp.private_jwk,
    kem_public_key_b64: kp.kem_public_key_b64,
    kem_seed_b64: kp.kem_seed_b64,
  }, null, 2);
  showOneTimeSecretDialog({
    kind: 'sa-key',
    title: `Service Account PQC Key (${saId})`,
    subtitle: 'Generated locally in your browser (ML-DSA-87 + ML-KEM-1024). Only public keys were uploaded. Save this private key bundle now — it will not be shown again.',
    secretText: clientSecretDoc,
    filename: `${orgSlug}-${saId}-${kp.kid.slice(0, 12)}.pqc-sa-key.json`,
  });
  return {
    key: created?.key ?? { kid: kp.kid },
    notice: `Created ML-DSA-87 + ML-KEM-1024 key ${kp.kid.slice(0, 16)}… for ${saId} (save private key from dialog).`,
  };
}

async function handleVaultAction(action) {
  const op = String(action?.op || '').trim();
  const port = kernelPort();
  const origin = location.origin;
  if (op === 'lock') {
    await pqcLockVault({ origin, kernelPort: port, clearServerShare: true });
    return { notice: 'Vault locked and secret bundle zeroized from kernel memory.' };
  }
  if (op === 'set_strict_volatile') {
    const res = await setStrictVolatileMode(Boolean(action?.enabled), { origin });
    return {
      notice: res.strict_volatile
        ? 'Strict volatile-only mode enabled (server unlock share cleared & IDB wiped).'
        : 'Reload split-share custody enabled (applies on next vault unlock).',
    };
  }
  if (op === 'unlock') {
    await pqcUnlockVault(action?.username, action?.password, { origin, kernelPort: port });
    return { notice: 'Vault unlocked in dedicated kernel Worker memory.' };
  }
  if (op === 'enroll_vault') {
    const enrolled = await pqcEnrollVault(null, action?.password, { origin, kernelPort: port });
    if (enrolled?.recovery_key_display) {
      showOneTimeSecretDialog({
        kind: 'recovery-key',
        title: 'Save Your Account Recovery Key',
        subtitle: 'Your zero-knowledge PQC vault is now enrolled. Store this 256-bit recovery key offline — it is shown only once and is required to recover your vault if you forget your passphrase.',
        secretText: enrolled.recovery_key_display,
        filename: `os-recovery-key-${enrolled.user_id || 'account'}.txt`,
      });
    }
    return { notice: 'Vault enrolled (ML-KEM-1024 + ML-DSA-87). Save the Recovery Key shown in the dialog.' };
  }
  if (op === 'change_password') {
    await pqcChangePassword(action?.username, action?.password, action?.new_password, { origin, kernelPort: port });
    return { notice: 'Cloud password updated and user secret bundle re-wrapped.' };
  }
  if (op === 'recover') {
    await pqcRecoverPassword(action?.username, action?.recovery_key, action?.new_password, { origin, kernelPort: port });
    return { notice: 'Account recovered with new password. Sign in with your new password.' };
  }
  if (op === 'rotate_identity') {
    const res = await pqcRotateIdentity(action?.username, action?.password, action?.recovery_key, { origin, kernelPort: port });
    return { notice: `Identity keys rotated to key version ${res.new_key_version}.` };
  }
  throw new Error(`Unsupported vault action: ${op}`);
}

async function cloudSignIn(username, password, scope) {
  const checkedScope = validateExplicitCloudScope(scope);
  if (pendingCloudLogout) {
    await flushPendingCloudSignOut().catch(() => {});
  }
  const statusBefore = username === 'root'
    ? await pqcCloudStatus({ origin: location.origin }).catch(() => null)
    : null;
  const payload = (username === 'root' && statusBefore?.root_bootstrapped === false)
    ? await pqcBootstrapRoot(password, { origin: location.origin, kernelPort: kernelPort() })
    : await pqcCloudLogin(username, password, {
        origin: location.origin,
        kernelPort: kernelPort(),
        autoBootstrapRoot: false,
      });
  if (typeof payload?.uid !== 'number' || !Number.isInteger(payload.uid) || payload.uid < 0) {
    throw new Error('Cloud login response omitted authenticated numeric uid.');
  }
  if (payload?.bootstrapped && payload?.recovery_key_display) {
    window.dispatchEvent(new CustomEvent('os:pqc-recovery-key', {
      detail: { user_id: payload.user_id, recovery_key_display: payload.recovery_key_display },
    }));
  }
  const status = await cloudSignInKernel({
    cloudUser: payload.username ?? payload.user ?? username,
    cloudUid: payload.uid,
    cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
    cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
    scope: checkedScope,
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
  await pqcWipeVaultOnLogout({ origin: location.origin, kernelPort: kernelPort() }).catch(() => {});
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
  let checkedScope;
  try {
    checkedScope = validateExplicitCloudScope(pending.scope);
  } catch (err) {
    console.warn('Ignoring greeter Cloud handoff with missing or invalid scope:', err);
    return;
  }
  const status = await cloudSignInKernel({
    cloudUser: String(pending.cloudUser || 'root'),
    cloudUid: pending.cloudUid,
    cloudGid: typeof pending.cloudGid === 'number' && Number.isInteger(pending.cloudGid) ? pending.cloudGid : pending.cloudUid,
    cloudGroups: Array.isArray(pending.cloudGroups) ? pending.cloudGroups : [],
    scope: checkedScope,
  });
  pendingCloudLogout = false;
  cloudSignedIn = !!status?.signed_in;
  desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
  changed();
}

// Legacy `localStorage['os-cloud-boot']` auto-attach modal removed in #128:
// Cloud root boot is now genuinely managed via `/boot/loader/entries/*.conf` on the independent
// `/boot` ESP (`os-esp-boot-v1`) and the interactive Stage 0 Boot Menu (`web/stage0-menu.js`).
async function syncBootedCloudStatus() {
  try {
    const st = await cloudStatus();
    if (st?.signed_in) {
      cloudSignedIn = true;
      desktopBridge.mediaBroker.setCloudSignedIn(true);
      window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: st }));
    }
    // Attempt silent split-share reload vault unlock into dedicated kernel Worker if session is active.
    const authSt = await pqcCloudStatus({ origin: location.origin }).catch(() => null);
    if (authSt?.signed_in && authSt.keyless !== true) {
      await restoreVaultOnReload({ origin: location.origin, kernelPort: kernelPort() }).catch(() => {});
    }
  } catch { /* ignore */ }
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
  void attachPendingCloudFromGreeter().then(() => syncBootedCloudStatus()).catch(() => {});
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

async function syncOnlineTrustRootToKernel(port = kernelPort()) {
  const profileRoot = await refreshOnlineTrustRoot();
  if (profileRoot?.rawTrustB64) {
    const trustJson = new TextDecoder('utf-8', { fatal: true }).decode(
      decodeBase64UrlStrict(profileRoot.rawTrustB64),
    );
    await port.request('set_trust', { trustJson });
    if (typeof BroadcastChannel === 'function') {
      try {
        const ch = new BroadcastChannel('os-trust-sync');
        ch.postMessage({
          type: 'trust-updated',
          epoch: profileRoot.trust?.epoch ?? null,
          rawTrustB64: profileRoot.rawTrustB64,
        });
        ch.close();
      } catch { /* best-effort cross-tab broadcast */ }
    }
  }
  return profileRoot;
}

function installDesktopActionBridge() {
  const port = kernelPort();
  let trustRefreshed = false;
  port.on('boot-healthy', () => {
    if (trustRefreshed) return;
    trustRefreshed = true;
    // Ratchet online publisher trust strictly AFTER acknowledged Stage 2 PID 1 health
    // (Stage 0 and Stage 1 remain 0-network when locally installed) and propagate the
    // updated trust anchor immediately into the running kernel for live OCI pulls/mounts (H3/F4).
    void syncOnlineTrustRootToKernel(port).catch(err => {
      console.warn('Post-boot online trust root refresh failed:', err);
    });
  });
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
  refreshTrustRoot: () => syncOnlineTrustRootToKernel(),
  cloudSignIn,
  cloudSignOut,
  cloudStatus,
  pqcCloudLogin: (u, p, opts = {}) => pqcCloudLogin(u, p, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcCloudRegister: (u, p, opts = {}) => pqcCloudRegister(u, p, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcBootstrapRoot: (s, opts = {}) => pqcBootstrapRoot(s, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcEnrollVault: (uid, pw, opts = {}) => pqcEnrollVault(uid, pw, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcUnlockVault: (u, pw, opts = {}) => pqcUnlockVault(u, pw, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcLockVault: (opts = {}) => pqcLockVault({ origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcRecoverPassword: (u, rk, np, opts = {}) => pqcRecoverPassword(u, rk, np, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcChangePassword: (u, op, np, opts = {}) => pqcChangePassword(u, op, np, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcRotateIdentity: (u, pw, rk, opts = {}) => pqcRotateIdentity(u, pw, rk, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  restoreVaultOnReload: (opts = {}) => restoreVaultOnReload({ origin: location.origin, kernelPort: kernelPort(), ...opts }),
  setStrictVolatileMode: (enabled, opts = {}) => setStrictVolatileMode(enabled, { origin: location.origin, ...opts }),
  isStrictVolatileMode,
  vaultStatus,
  vaultLock,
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
