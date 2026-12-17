import { verifyRelease, refreshOnlineTrustRoot, decodeBase64UrlStrict } from './release.js';
import { installSelectMenus } from './select-menu.js';
import { inspectFaststart } from './faststart.mjs';
import { uploadFile, Cancelled } from './upload.mjs';
import { exec, closeConsole, grantConsole, revokeConsole, attachConsole, loginSession, configureSeatSharing, configureLoginServices, startLoginServices, signalLoginServices, endLoginSession, restartLoginSession, rebootMachine, machineInit, seatStatus, setSeatActive, bootStatus, bootMenuInspect, closeCleanRoot, cloudStatus, cloudSignInKernel, cloudSignOutKernel, revokeCloudTokensOnly, attachCloudSysroot, overlayDebugState, installDefaultMountSasConfirm, dismissMountSasDialogs } from './kernel/page.js';
import { kernelCall, kernelPort, vaultStatus, vaultLock } from './kernel/protocol.js';
import {
  CLOUD_USERNAME_RE,
  pqcCloudStatus,
  pqcCloudLogin,
  pqcCloudRegister,
  pqcBootstrapRoot,
  pqcSudo,
  pqcEnrollVault,
  pqcUnlockVault,
  pqcLockVault,
  pqcWipeVaultOnLogout,
  pqcRecoverPassword,
  pqcChangePassword,
  pqcRotateIdentity,
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  pqcVerifyRecoveryKeyDryRun,
  formatRecoveryKeyDisplay,
  isReservedCloudUsername,
  getRecoveryKeyVerifiedAt,
  markRecoveryKeyVerified,
  clearRecoveryKeyVerified,
  restoreVaultOnReload,
  setStrictVolatileMode,
  isStrictVolatileMode,
  handleVaultSessionInvalidatedEvent,
} from './pqc-auth-client.js';
import {
  normalizePersistentVolumeUuid,
  saveCloudSessionBinding,
  clearCloudSessionBinding,
  clearCloudSessionBindingsMatchingCloudIdentity,
  clearAllCloudSessionBindings,
  restorePersistedCloudSession,
  validateExplicitCloudScope,
  clearPendingCloudHandoff,
  renderCloudAttachBanner,
  clearCloudAttachBanner,
  attachPendingCloudHandoff,
} from './cloud-session-binding.js';
import { promptRootBootstrapCredentials, showOneTimeSecretDialog, dismissOneTimeSecretDialogs } from './pqc-bootstrap-modal.js';
import { installConsoleSharing } from './console-sharing.js';
import { executionSupport } from './kernel/capabilities.js';
import { installLocalFiles } from './local-files.js';
import { shareMount, attachShared, sharedMounts, revokeMount, mountTransports, sharingDialog, mountLocal, localMountList, unmountLocal, activatePrivate, localMounts } from './mount-api.js';
import { installDesktopCompatBridge } from './gui/compat-bridge.js';
import { installStage0BootMenu } from './stage0-menu.js';
import './gui/tooltip.js';

installLocalFiles();
installStage0BootMenu();
installDefaultMountSasConfirm();

const changed = (reason = null) => window.dispatchEvent(new CustomEvent('os:changed', { detail: reason }));

const desktopBridge = installDesktopCompatBridge({
  onSessionEnded: () => { void identityChanged('ended'); },
  onChanged: () => changed(),
  onCloudSignIn: (username, password, scope) => cloudSignIn(username, password, scope),
  onCloudRegister: (username, password, scope) => cloudRegister(username, password, scope),
  onCloudSignOut: opts => cloudSignOut(opts),
  onCloudSudo: action => handleCloudSudo(action),
  onCreateSaKey: (action, ctx) => handleCreateSaKey(action, ctx),
  onFinalizeSaKey: (action, ctx) => handleFinalizeSaKey(action, ctx),
  onGeneratePublisherKey: (action, ctx) => handleGeneratePublisherKey(action, ctx),
  onRewrapPublisherKey: (action, ctx) => handleRewrapPublisherKey(action, ctx),
  onPublishCatalogDdi: (action, ctx) => handlePublishCatalogDdi(action, ctx),
  onApproveDekRequest: (action, ctx) => handleApproveDekRequest(action, ctx),
  onRotateVolumeDek: (action, ctx) => handleRotateVolumeDek(action, ctx),
  onVaultAction: action => handleVaultAction(action),
  onLoginChanged: () => {
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
  },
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
let pendingCloudLogoutUid = null;

async function flushPendingCloudSignOut() {
  let revStatus = null;
  try {
    revStatus = await kernelCall('flush_pending_cloud_revocations');
  } catch { /* retry later when online */ }
  if (pendingCloudLogout) {
    if (!Number.isInteger(pendingCloudLogoutUid) || pendingCloudLogoutUid < 0) {
      pendingCloudLogout = false;
      pendingCloudLogoutUid = null;
    } else {
      try {
        const res = await fetch('/api/cloud-auth/logout', {
          method: 'POST',
          headers: { 'X-OS-Expected-Uid': String(pendingCloudLogoutUid) },
        });
        if (res.ok || res.status === 409) {
          pendingCloudLogout = false;
          pendingCloudLogoutUid = null;
        }
      } catch { /* stay pending until acknowledged */ }
    }
  }
  return {
    ...(revStatus ?? {}),
    remote_signed_out: !pendingCloudLogout && Boolean(revStatus?.remote_revoked ?? true),
    pending_logout: pendingCloudLogout,
  };
}

window.addEventListener('online', () => {
  if (pendingCloudLogout) {
    void flushPendingCloudSignOut();
  } else if (!cloudSignedIn) {
    void syncBootedCloudStatus();
  }
});

async function currentPersistentVolumeUuid() {
  try {
    const status = await bootStatus();
    return normalizePersistentVolumeUuid(status?.mounted_root?.volume_uuid);
  } catch {
    return null;
  }
}

async function persistCurrentCloudBinding({
  localUid,
  cloudUser,
  cloudUid,
  cloudGid,
  cloudGroups,
  userId = null,
  scope,
}) {
  if (isStrictVolatileMode()) {
    clearAllCloudSessionBindings(window.localStorage);
    return false;
  }
  const volumeUuid = await currentPersistentVolumeUuid();
  if (!volumeUuid || typeof localUid !== 'number' || !Number.isInteger(localUid) || localUid < 0) {
    return false;
  }
  return saveCloudSessionBinding({
    origin: location.origin,
    volumeUuid,
    localUid,
    cloudUser,
    cloudUid,
    cloudGid,
    cloudGroups,
    userId,
    scope,
  }, window.localStorage);
}

async function clearCurrentCloudBinding(localUid) {
  if (typeof localUid !== 'number' || !Number.isInteger(localUid) || localUid < 0) return false;
  const volumeUuid = await currentPersistentVolumeUuid();
  if (!volumeUuid) return false;
  return clearCloudSessionBinding({ volumeUuid, localUid }, window.localStorage);
}

// Codex H1: Locally generated Service Account private keys held transiently on the host page
// strictly bound to `(initiatingUserId, initiatingCloudUid, initiatingCloudUser, initiatingLoginEpoch, key_request_id)`.
// NEVER transmitted to the server or Settings process; displayed ONLY after `/dev/cloud-ctl`
// registration succeeds AND the initiating account still matches; discarded/zeroed immediately on
// failure, account switch, sign-out, poweroff, or TTL expiry.
const pendingSaKeys = new Map();
const PENDING_SA_KEY_TTL_MS = 60 * 1000;

function zeroizeStashedSaKey(entry) {
  if (!entry) return;
  if (entry.timer != null) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
  if (entry.private_jwk && typeof entry.private_jwk === 'object') {
    entry.private_jwk.priv = '';
    entry.private_jwk = null;
  }
  entry.kem_seed_b64 = '';
}

let saKeyPurgeEpoch = 0;

function purgeAllPendingSaKeys({ closeDisplayedSecrets = true } = {}) {
  saKeyPurgeEpoch += 1;
  for (const entry of pendingSaKeys.values()) {
    zeroizeStashedSaKey(entry);
  }
  pendingSaKeys.clear();
  if (closeDisplayedSecrets) {
    // Codex H1: Never let a displayed one-time SA or offline CI publisher key dialog survive
    // account switch, lock, logout, or poweroff (revokes pending blob URLs & clears DOM text).
    dismissOneTimeSecretDialogs({ kinds: ['sa-key', 'publisher-key'] });
  }
}

async function handleCreateSaKey(action, ctx = {}) {
  const startPurgeEpoch = saKeyPurgeEpoch;
  const orgSlug = String(action?.org_slug || '').trim();
  const saId = String(action?.sa_id || '').trim();
  if (!orgSlug || !saId) throw new Error('Organization and service account slug are required.');

  const [kernelCloud, authStatus] = await Promise.all([
    cloudStatus().catch(() => null),
    pqcCloudStatus({ origin: location.origin }).catch(() => null),
  ]);
  if (!kernelCloud?.signed_in || !authStatus?.signed_in) {
    throw new Error('Sign in to Cloud before creating a Service Account key.');
  }
  if (
    typeof authStatus.uid === 'number'
    && typeof kernelCloud.cloud_uid === 'number'
    && authStatus.uid !== kernelCloud.cloud_uid
  ) {
    throw new Error('Cloud account changed; refresh Settings and try again.');
  }

  // Generate ML-DSA-87 + ML-KEM-1024 keypair purely locally (ZERO network fetch here!).
  const kp = await pqcGenerateSaKeypair();
  const keyRequestId = globalThis.crypto?.randomUUID?.()
    ?? `sak-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const entry = {
    key_request_id: keyRequestId,
    org_slug: orgSlug,
    sa_id: saId,
    kid: kp.kid,
    private_jwk: kp.private_jwk,
    kem_public_key_b64: kp.kem_public_key_b64,
    kem_seed_b64: kp.kem_seed_b64,
    initiatingUserId: typeof authStatus.user_id === 'string' ? authStatus.user_id : null,
    initiatingCloudUid: typeof kernelCloud.cloud_uid === 'number' ? kernelCloud.cloud_uid : authStatus.uid,
    initiatingCloudUser: String(kernelCloud.cloud_user || authStatus.cloud_user || ''),
    initiatingLocalUid: typeof kernelCloud.local_uid === 'number' ? kernelCloud.local_uid : null,
    initiatingLoginEpoch: typeof (typeof ctx.getLoginEpoch === 'function' ? ctx.getLoginEpoch() : ctx.loginEpoch) === 'number'
      ? (typeof ctx.getLoginEpoch === 'function' ? ctx.getLoginEpoch() : ctx.loginEpoch)
      : null,
    timer: null,
  };
  if (saKeyPurgeEpoch !== startPurgeEpoch) {
    zeroizeStashedSaKey(entry);
    throw Object.assign(
      new Error('Vault locked or session changed while generating Service Account key.'),
      { errno: 'ECANCELED' },
    );
  }
  entry.timer = setTimeout(() => {
    const cur = pendingSaKeys.get(keyRequestId);
    if (cur === entry) {
      pendingSaKeys.delete(keyRequestId);
      zeroizeStashedSaKey(entry);
    }
  }, PENDING_SA_KEY_TTL_MS);
  pendingSaKeys.set(keyRequestId, entry);

  // Return ONLY public key material back to Settings so `bin/settings.rs` submits registration
  // through its scoped `/dev/cloud-ctl` path (preserving read-only & org restrictions!).
  return {
    key_request_id: keyRequestId,
    kid: kp.kid,
    public_jwk_json: JSON.stringify(kp.public_jwk),
    kem_public_key_b64: kp.kem_public_key_b64,
  };
}

async function handleFinalizeSaKey(action, ctx = {}) {
  const keyRequestId = String(action?.key_request_id || '').trim();
  const stashed = pendingSaKeys.get(keyRequestId) ?? null;

  if (!action?.committed) {
    if (stashed) {
      pendingSaKeys.delete(keyRequestId);
      zeroizeStashedSaKey(stashed);
    }
    return {
      status: 'error',
      errno: 'EACCES',
      detail: String(action?.error || 'Service account key registration failed.'),
    };
  }
  if (!stashed || stashed.kid !== action?.kid || stashed.finalizing) {
    if (stashed && !stashed.finalizing) {
      pendingSaKeys.delete(keyRequestId);
      zeroizeStashedSaKey(stashed);
    }
    return {
      status: 'error',
      errno: 'ESTALE',
      detail: 'Pending Service Account key expired or mismatched; private key was discarded.',
    };
  }
  // Codex H1: Keep `stashed` INSIDE the purgeable `pendingSaKeys` map across the async status
  // awaits (guarded against duplicate calls by `stashed.finalizing`), so a vault lock / sign-out
  // during the awaits purges & zeroizes it and prevents the private-key dialog from rendering!
  stashed.finalizing = true;

  try {
    const readLoginEpoch = () => (
      typeof ctx.getLoginEpoch === 'function' ? ctx.getLoginEpoch() : ctx.loginEpoch
    );
    if (typeof ctx.sessionStale === 'function' && ctx.sessionStale()) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }
    if (stashed.initiatingLoginEpoch !== null && readLoginEpoch() !== stashed.initiatingLoginEpoch) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }

    // Re-verify initiating account STILL matches both kernel cloud state and browser auth state.
    const [kernelCloud, authStatus] = await Promise.all([
      cloudStatus().catch(() => null),
      pqcCloudStatus({ origin: location.origin }).catch(() => null),
    ]);
    // Codex H1: Re-check that `stashed` is STILL present in `pendingSaKeys` (was NOT purged by a
    // vault lock, logout, or TTL timeout during the status awaits!), AND re-check BOTH
    // `sessionStale()` AND live `loginEpoch` immediately BEFORE removing it and showing the dialog!
    if (pendingSaKeys.get(keyRequestId) !== stashed) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }
    if (typeof ctx.sessionStale === 'function' && ctx.sessionStale()) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }
    if (stashed.initiatingLoginEpoch !== null && readLoginEpoch() !== stashed.initiatingLoginEpoch) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }
    const sameKernel = Boolean(
      kernelCloud?.signed_in
      && kernelCloud.cloud_uid === stashed.initiatingCloudUid
      && String(kernelCloud.cloud_user || '') === stashed.initiatingCloudUser
      && (stashed.initiatingLocalUid === null || kernelCloud.local_uid === stashed.initiatingLocalUid),
    );
    const sameAuth = Boolean(
      authStatus?.signed_in
      && authStatus.uid === stashed.initiatingCloudUid
      && (stashed.initiatingUserId === null || authStatus.user_id === stashed.initiatingUserId),
    );
    if (!sameKernel || !sameAuth) {
      return { status: 'canceled', errno: 'ECANCELED' };
    }

    pendingSaKeys.delete(keyRequestId);
    const clientSecretDoc = JSON.stringify({
      org_slug: stashed.org_slug,
      service_account: stashed.sa_id,
      kid: stashed.kid,
      private_jwk: stashed.private_jwk,
      kem_public_key_b64: stashed.kem_public_key_b64,
      kem_seed_b64: stashed.kem_seed_b64,
    }, null, 2);
    void showOneTimeSecretDialog({
      kind: 'sa-key',
      title: `Service Account Key (${stashed.sa_id})`,
      subtitle: 'Generated locally — only the public key was uploaded. Save this private key now; it will not be shown again.',
      badgeLabel: 'PQC',
      badgeTooltip: 'ML-DSA-87 + ML-KEM-1024 generated locally; only public keys uploaded via /dev/cloud-ctl',
      secretText: clientSecretDoc,
      filename: `${stashed.org_slug}-${stashed.sa_id}-${stashed.kid.slice(0, 12)}.pqc-sa-key.json`,
      requireAck: false,
    });
    return {
      status: 'action_done',
      notice: `Created PQC key ${stashed.kid.slice(0, 12)}… for ${stashed.sa_id} — save it from the dialog.`,
    };
  } finally {
    if (pendingSaKeys.get(keyRequestId) === stashed) {
      pendingSaKeys.delete(keyRequestId);
    }
    zeroizeStashedSaKey(stashed);
  }
}

async function handleSessionRotated({ detachOnly = false, expectedUserId = null, response = null } = {}) {
  let st;
  try {
    st = await cloudStatus();
  } catch (err) {
    // Codex M4: If reading kernel cloudStatus() fails, DO NOT silently skip detach & report
    // refreshed credentials! Detach defensively and throw!
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    cloudSignedIn = false;
    desktopBridge.mediaBroker.setCloudSignedIn(false);
    const detached = await cloudSignOutKernel().catch(() => ({ signed_in: false }));
    window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: detached }));
    changed();
    throw err;
  }
  if (!st?.signed_in) return;
  if (detachOnly) {
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    cloudSignedIn = false;
    desktopBridge.mediaBroker.setCloudSignedIn(false);
    const detached = await cloudSignOutKernel().catch(() => ({ signed_in: false }));
    window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: detached }));
    changed();
    return;
  }
  try {
    // Codex M4: Verify the cookie holder's `user_id` matches the rotation response's `user_id`
    // AND the attached kernel's cloud account before re-attaching credentials (detach & fail on mismatch!).
    const targetUserId = (typeof response?.user_id === 'string' && response.user_id.trim())
      || (typeof expectedUserId === 'string' && expectedUserId.trim())
      || null;
    if (!targetUserId) {
      throw new Error('Rotation response omitted authoritative user_id.');
    }
    const authSt = await pqcCloudStatus({ origin: location.origin });
    if (!authSt?.signed_in || typeof authSt.uid !== 'number' || typeof authSt.user_id !== 'string' || !authSt.user_id.trim()) {
      throw new Error('Session unavailable after rotation.');
    }
    if (authSt.user_id.trim() !== targetUserId) {
      throw new Error(`Rotated cookie holder (${authSt.user_id}) does not match rotation response user_id (${targetUserId}).`);
    }
    if (typeof st.cloud_uid === 'number' && authSt.uid !== st.cloud_uid) {
      throw new Error(`Rotated cookie uid (${authSt.uid}) does not match attached kernel uid (${st.cloud_uid}).`);
    }
    if (typeof st.cloud_user === 'string' && st.cloud_user && typeof authSt.cloud_user === 'string' && authSt.cloud_user !== st.cloud_user) {
      throw new Error(`Rotated cookie user (${authSt.cloud_user}) does not match attached kernel user (${st.cloud_user}).`);
    }
    const refreshed = await cloudSignInKernel({
      cloudUser: authSt.cloud_user ?? st.cloud_user ?? 'user',
      cloudUid: authSt.uid,
      cloudGid: typeof authSt.gid === 'number' ? authSt.gid : authSt.uid,
      cloudGroups: Array.isArray(authSt.groups) ? authSt.groups : [],
      scope: st.scope,
    });
    if (refreshed?.signed_in) {
      await persistCurrentCloudBinding({
        localUid: refreshed.local_uid,
        cloudUser: authSt.cloud_user ?? st.cloud_user ?? 'user',
        cloudUid: authSt.uid,
        cloudGid: typeof authSt.gid === 'number' ? authSt.gid : authSt.uid,
        cloudGroups: Array.isArray(authSt.groups) ? authSt.groups : [],
        userId: authSt.user_id ?? targetUserId,
        scope: st.scope,
      });
    }
    cloudSignedIn = Boolean(refreshed?.signed_in);
    desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
    desktopBridge.mediaBroker.reconnectIfCloudSignedIn();
    window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: refreshed }));
    changed();
  } catch (err) {
    // Codex M4: Detach revoked/mismatched kernel credentials AND fail closed!
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    cloudSignedIn = false;
    desktopBridge.mediaBroker.setCloudSignedIn(false);
    const detached = await cloudSignOutKernel().catch(() => ({ signed_in: false }));
    window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: detached }));
    changed();
    throw err;
  }
}

async function handleCloudSudo(action) {
  const password = String(action?.password || '');
  if (!password) throw new Error('Enter your Cloud password for step-up re-authentication.');
  const res = await pqcSudo(password, { origin: location.origin, kernelPort: kernelPort() });
  const until = typeof res?.sudo_until === 'number'
    ? ` until ${new Date(res.sudo_until * 1000).toLocaleTimeString()}`
    : '';
  return { notice: `Cloud step-up sudo verified${until}.` };
}

function normalizePublisherKeySlug(rawLabel) {
  const base = String(rawLabel || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/, '');
  if (base) return base;
  const rand = (globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}`).replace(/[^a-z0-9]/g, '').slice(0, 8);
  return `pub-${rand || 'key'}`;
}

function makePublisherKeyId() {
  const raw = (globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`)
    .replace(/[^a-zA-Z0-9]/g, '')
    .slice(0, 24);
  return `pk-${raw}`;
}

async function fetchSameOriginJson(path, options = {}) {
  const resp = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...options,
    headers: {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
  });
  let body = {};
  try { body = await resp.json(); } catch { body = {}; }
  if (!resp.ok) {
    const err = new Error(body?.error || `Request failed (HTTP ${resp.status})`);
    err.status = resp.status;
    err.errno = resp.status === 401 || resp.status === 403 ? 'EACCES'
      : resp.status === 404 ? 'ENOENT'
      : resp.status === 409 || resp.status === 412 ? 'ESTALE'
      : 'EIO';
    throw err;
  }
  return body;
}

function portalVaultReq(type, args, ctx = {}) {
  const reqArgs = Number.isInteger(ctx?.portalRequest)
    ? { ...args, __portalRequest: ctx.portalRequest }
    : args;
  return kernelPort().request(type, reqArgs);
}

async function handleGeneratePublisherKey(action, ctx = {}) {
  const startPurgeEpoch = saKeyPurgeEpoch;
  const orgSlug = String(action?.org_slug || '').trim();
  const custodyMode = action?.custody_mode === 'offline_ci' ? 'offline_ci' : 'wrapped';
  const slug = normalizePublisherKeySlug(action?.label);
  if (!orgSlug) throw new Error('Organization slug is required.');

  const vaultPurged = () => saKeyPurgeEpoch !== startPurgeEpoch;
  if (ctx.sessionStale?.() || vaultPurged()) {
    throw Object.assign(new Error('Session or vault lock state changed while preparing publisher key.'), { errno: 'ECANCELED' });
  }

  // B1 invariant: wrapped AND offline_ci publisher keys are generated AND registered strictly
  // inside the isolated vault Worker using authoritative org owner keys (NEVER page-supplied
  // recipients, and NEVER returning raw signed envelopes to page JS). When dispatched via an
  // AccountPortal request, omit page-generated `slug`/`publisherKeyId` so the Worker derives
  // both canonically from its stored single-use portal authorization grant.
  const viaPortal = Number.isInteger(ctx?.portalRequest);
  const publisherKeyId = viaPortal ? '' : makePublisherKeyId();
  const rpcRes = await portalVaultReq('vault_generate_publisher_key', viaPortal
    ? { orgSlug, custodyMode }
    : { orgSlug, slug, publisherKeyId, custodyMode }, ctx);
  let offlineBundleB64 = custodyMode === 'offline_ci' ? String(rpcRes?.offline_bundle_b64 || '') : '';
  if (rpcRes && 'offline_bundle_b64' in rpcRes) rpcRes.offline_bundle_b64 = '';
  try {
    const createdKey = rpcRes?.publisher_key || {};
    const finalId = String(createdKey.id || publisherKeyId);
    const finalSlug = String(createdKey.slug || slug);
    const ownerId = String(createdKey.owner_id || `org:${orgSlug}`);
    const dsaKid = String(createdKey.dsa_kid_hex || rpcRes.dsa_kid_hex || '');
    const slhKid = String(createdKey.slh_kid_hex || rpcRes.slh_kid_hex || '');
    const recipientCount = Number(rpcRes?.recipient_count) || 0;

    const canRevealSecret = custodyMode === 'offline_ci'
      && Boolean(offlineBundleB64)
      && !rpcRes?.bundle_suppressed
      && !ctx.sessionStale?.()
      && !vaultPurged();
    if (canRevealSecret) {
      const secretDoc = JSON.stringify({
        version: 1,
        custody_mode: 'offline_ci',
        publisher_key_id: finalId,
        org_slug: orgSlug,
        owner_id: ownerId,
        slug: finalSlug,
        key_version: 1,
        ml_dsa_87_pk_b64: rpcRes.ml_dsa_87_pk_b64,
        dsa_kid_hex: dsaKid,
        slh_dsa_sha2_256s_pk_b64: rpcRes.slh_dsa_sha2_256s_pk_b64,
        slh_kid_hex: slhKid,
        offline_bundle_b64: offlineBundleB64,
      }, null, 2);
      void showOneTimeSecretDialog({
        kind: 'publisher-key',
        title: `Offline CI Publisher Key (${orgSlug}/${finalSlug})`,
        subtitle: 'Dual-signed publisher key generated in your local vault. Only public keys were uploaded. Download now — it will not be shown again.',
        badgeLabel: 'Dual-Signed',
        badgeTooltip: 'ML-DSA-87 + SLH-DSA-SHA2-256s 128-byte seed bundle',
        secretText: secretDoc,
        filename: `${orgSlug}-${finalSlug}-${dsaKid.slice(0, 12)}.pqc-publisher-key.json`,
        requireAck: false,
      });
    }
    return {
      notice: custodyMode === 'offline_ci'
        ? (canRevealSecret
            ? `Registered Offline CI publisher key "${finalSlug}" (${dsaKid.slice(0, 12)}…) — save private bundle from dialog.`
            : `Registered Offline CI publisher key "${finalSlug}" (${dsaKid.slice(0, 12)}…), but private bundle display was suppressed because the vault locked or session changed; rotate or revoke this key.`)
        : `Created encrypted publisher key "${finalSlug}" (${dsaKid.slice(0, 12)}…) for ${recipientCount} owner(s).`,
    };
  } finally {
    offlineBundleB64 = '';
  }
}

async function handleRewrapPublisherKey(action, ctx = {}) {
  const startPurgeEpoch = saKeyPurgeEpoch;
  const vaultPurged = () => saKeyPurgeEpoch !== startPurgeEpoch;
  const orgSlug = String(action?.org_slug || '').trim();
  const publisherKeyId = String(action?.publisher_key_id || '').trim();
  if (!orgSlug || !publisherKeyId) throw new Error('Organization and publisher key ID are required.');

  const listData = Number.isInteger(ctx?.portalRequest)
    ? await (async () => {
        const res = await kernelPort().request('portal_cloud_api', {
          portalRequest: ctx.portalRequest,
          method: 'GET',
          path: `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`,
        });
        let parsed = {};
        try { parsed = JSON.parse(res?.body_json || '{}'); } catch { parsed = {}; }
        if (!res || res.http_status < 200 || res.http_status >= 300) {
          const err = new Error(parsed?.error || `Request failed (HTTP ${res?.http_status ?? 502})`);
          err.status = res?.http_status ?? 502;
          err.errno = res?.http_status === 401 || res?.http_status === 403 ? 'EACCES'
            : res?.http_status === 404 ? 'ENOENT'
            : res?.http_status === 409 || res?.http_status === 412 ? 'ESTALE'
            : 'EIO';
          throw err;
        }
        return parsed;
      })()
    : await fetchSameOriginJson(`/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`);
  const keys = Array.isArray(listData?.publisher_keys) ? listData.publisher_keys : [];
  const target = keys.find(k => k?.id === publisherKeyId);
  if (!target) throw new Error('Publisher key not found in this organization.');
  if (target.status === 'revoked' || target.revoked_at) {
    throw new Error('Cannot rotate a revoked publisher key.');
  }
  const ownerId = String(target.owner_id || `org:${orgSlug}`);
  const newKeyVersion = (Number(target.key_version) || 1) + 1;

  if (target.custody_mode === 'offline_ci') {
    if (ctx.sessionStale?.() || vaultPurged()) {
      throw Object.assign(new Error('Session or vault lock state changed while rotating publisher key.'), { errno: 'ECANCELED' });
    }
    const rpcRes = await portalVaultReq('vault_generate_publisher_key', {
      orgSlug,
      publisherKeyId: target.id,
      custodyMode: 'offline_ci',
      rotate: true,
    }, ctx);
    let offlineBundleB64 = String(rpcRes?.offline_bundle_b64 || '');
    if (rpcRes && 'offline_bundle_b64' in rpcRes) rpcRes.offline_bundle_b64 = '';
    try {
      const committedVer = Number(rpcRes?.key_version) || newKeyVersion;
      const canRevealSecret = Boolean(offlineBundleB64)
        && !rpcRes?.bundle_suppressed
        && !ctx.sessionStale?.()
        && !vaultPurged();
      if (canRevealSecret) {
        const dsaKid = String(rpcRes.dsa_kid_hex || '');
        const secretDoc = JSON.stringify({
          version: 1,
          custody_mode: 'offline_ci',
          publisher_key_id: target.id,
          org_slug: orgSlug,
          owner_id: String(rpcRes?.publisher_key?.owner_id || ownerId),
          slug: rpcRes?.publisher_key?.slug || target.slug || target.id,
          key_version: committedVer,
          ml_dsa_87_pk_b64: rpcRes.ml_dsa_87_pk_b64,
          dsa_kid_hex: dsaKid,
          slh_dsa_sha2_256s_pk_b64: rpcRes.slh_dsa_sha2_256s_pk_b64,
          slh_kid_hex: rpcRes.slh_kid_hex,
          offline_bundle_b64: offlineBundleB64,
        }, null, 2);
        void showOneTimeSecretDialog({
          kind: 'publisher-key',
          title: `Rotated Offline CI Publisher Key (${orgSlug}/${target.slug || target.id} v${committedVer})`,
          subtitle: 'New dual-signed publisher key generated. Replace the previous exported CI key — this bundle is shown only once.',
          badgeLabel: 'Dual-Signed',
          badgeTooltip: 'ML-DSA-87 + SLH-DSA-SHA2-256s 128-byte seed bundle',
          secretText: secretDoc,
          filename: `${orgSlug}-${target.slug || target.id}-v${committedVer}-${dsaKid.slice(0, 12)}.pqc-publisher-key.json`,
          requireAck: false,
        });
      }
      return {
        notice: canRevealSecret
          ? `Rotated Offline CI publisher key "${target.slug || target.id}" to v${committedVer} — save new bundle from dialog.`
          : `Rotated Offline CI publisher key "${target.slug || target.id}" to v${committedVer}, but private bundle display was suppressed because the vault locked or session changed; rotate or revoke this key.`,
      };
    } finally {
      offlineBundleB64 = '';
    }
  }

  // Wrapped custody: vault Worker fetches authoritative publisher key, active owners, and granter
  // keys directly, generates fresh dual keys when `rotation_required` is set, and commits `/rotate`
  // inside the Worker without ever returning wrapped envelopes to page JS.
  const rpcRes = await portalVaultReq('vault_rewrap_publisher_key', {
    orgSlug,
    publisherKeyId: target.id,
  }, ctx);
  const count = Number(rpcRes?.recipient_count) || 0;
  const ver = Number(rpcRes?.key_version) || newKeyVersion;
  const label = rpcRes?.slug || target.slug || target.id;
  return {
    notice: rpcRes?.replaced_pubkeys
      ? `Rotated publisher key "${label}" to fresh dual keys (v${ver}) for ${count} owner(s).`
      : `Re-wrapped publisher key "${label}" to v${ver} for ${count} owner(s).`,
  };
}

async function handlePublishCatalogDdi(action, ctx = {}) {
  const startPurgeEpoch = saKeyPurgeEpoch;
  if (ctx.sessionStale?.() || saKeyPurgeEpoch !== startPurgeEpoch) {
    throw Object.assign(new Error('Session or vault lock state changed before dual-signing catalog DDI.'), { errno: 'ECANCELED' });
  }
  const orgSlug = String(action?.org_slug || '').trim();
  const publisherKeyId = String(action?.publisher_key_id || '').trim();
  const scope = String(action?.scope || '').trim();
  const kind = String(action?.kind || '').trim();
  const slug = String(action?.slug || '').trim();
  const version = String(action?.version || '').trim();
  const rootDigestSha384 = String(action?.root_digest_sha384 || '').trim().toLowerCase();
  if (!orgSlug || !publisherKeyId || !scope || !kind || !slug || !version || !rootDigestSha384) {
    throw Object.assign(new Error('Missing required catalog DDI publish fields.'), { errno: 'EINVAL' });
  }
  // Dual-sign canonical CatalogDdiManifestV4 and POST /api/cloud/catalog strictly inside the
  // isolated vault Worker using the single-use bound `portalVaultGrants` token (never exposing
  // private keys, seeds, or wrapped publisher key envelopes to page JS).
  const rpcRes = await portalVaultReq('vault_sign_publisher_dual', {
    orgSlug,
    publisherKeyId,
    scope,
    kind,
    slug,
    version,
    rootDigestSha384,
    ...(action.tenant ? { tenant: String(action.tenant).trim() } : {}),
    ...(action.volume_id ? { volumeId: String(action.volume_id).trim() } : {}),
    ...(action.oci_ref ? { ociRef: String(action.oci_ref).trim() } : {}),
    ...(action.delegation_id ? { delegationId: String(action.delegation_id).trim() } : {}),
    ...(action.description ? { description: String(action.description).trim() } : {}),
    ...(action.architecture ? { architecture: String(action.architecture).trim() } : {}),
    ...(typeof action.size_bytes === 'number' ? { sizeBytes: action.size_bytes } : {}),
  }, ctx);
  const itemId = rpcRes?.item?.id || `ddi:${scope === 'official_public' ? 'official_public' : orgSlug}:${slug}:${version}`;
  return {
    item: rpcRes?.item ?? null,
    notice: `Published signed image "${itemId}" (${kind} · ${scope}).`,
  };
}

async function handleApproveDekRequest(action, ctx = {}) {
  const volumeId = String(action?.volume_id || '').trim();
  const requestId = String(action?.request_id || '').trim();
  const reqTenant = typeof action?.tenant === 'string' && action.tenant.trim() ? action.tenant.trim() : null;
  const expectedKid = typeof action?.requester_kem_kid_hex === 'string' && action.requester_kem_kid_hex.trim()
    ? action.requester_kem_kid_hex.trim().toLowerCase()
    : null;
  if (!volumeId || !requestId) throw new Error('Volume ID and request ID are required.');

  // Authoritative pending request fetch, wrap generation, and `/approve` commit happen strictly
  // inside the isolated vault Worker (no raw `DekWrapV2` ever enters page JS).
  const rpcRes = await portalVaultReq('vault_approve_dek_request', {
    ...(reqTenant ? { tenant: reqTenant } : {}),
    volumeId,
    requestId,
    ...(expectedKid ? { expectedRequesterKemKidHex: expectedKid } : {}),
  }, ctx);
  const who = rpcRes?.requester_username ? ` for ${rpcRes.requester_username}` : '';
  return {
    notice: `Approved encryption key access${who} on ${volumeId}.`,
  };
}

async function handleRotateVolumeDek(action, ctx = {}) {
  const volumeId = String(action?.volume_id || '').trim();
  const reqTenant = typeof action?.tenant === 'string' && action.tenant.trim() ? action.tenant.trim() : null;
  if (!volumeId) throw new Error('Volume ID is required.');

  // Authoritative members-keys fetch, strict historical `get_dek_wraps` keyring read, DEK
  // rotation, and `attach_rw` / `rotate_key_epoch` / `detach_rw` commit happen strictly inside
  // the isolated vault Worker (no raw wrapped keys or `COWK` v2 keyring ever enter page JS).
  const rpcRes = await portalVaultReq('vault_rotate_volume_dek', {
    ...(reqTenant ? { tenant: reqTenant } : {}),
    volumeId,
  }, ctx);
  const count = Number(rpcRes?.recipient_count) || 0;
  const newKeyEpoch = rpcRes?.new_key_epoch ?? rpcRes?.newKeyEpoch ?? '?';
  return {
    notice: `Rotated encryption key for ${volumeId} (${count} approved holder${count === 1 ? '' : 's'}).`,
  };
}

async function handleVaultAction(action) {
  const op = String(action?.op || '').trim();
  const port = kernelPort();
  const origin = location.origin;
  if (op === 'lock') {
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    const lockRes = await pqcLockVault({ origin, kernelPort: port, clearServerShare: true });
    if (!lockRes.workerErased) {
      throw new Error(lockRes.workerError || 'Failed to erase vault bundle from kernel Worker memory.');
    }
    return { notice: 'Vault locked and keys cleared.' };
  }
  if (op === 'set_strict_volatile') {
    const res = await setStrictVolatileMode(Boolean(action?.enabled), { origin, kernelPort: port });
    if (res.strict_volatile) {
      clearAllCloudSessionBindings(window.localStorage);
      // Codex H6: Never display a success notice if server unlock-share deletion,
      // local IndexedDB wipe, or Worker acknowledgement failed!
      if (res.serverCleared === false) {
        throw new Error(
          `Strict volatile-only mode enabled, but deleting the server unlock share failed (${res.serverError || 'request failed'}). Retry or lock vault once online.`,
        );
      }
      if (res.localCleared === false || res.idbCleared === false) {
        throw new Error(
          `Strict volatile-only mode enabled, but wiping local IndexedDB failed (${res.localError || res.idbError || 'IndexedDB wipe failed'}). Clear site data or retry.`,
        );
      }
      if (res.workerAck === false) {
        throw new Error(
          `Strict volatile-only mode enabled, but the dedicated kernel Worker did not acknowledge (${res.workerError || 'no worker ack'}).`,
        );
      }
    }
    return {
      notice: res.strict_volatile
        ? 'Memory-only vault mode enabled.'
        : 'Auto-unlock across reloads enabled (applies on next unlock).',
    };
  }
  if (op === 'unlock') {
    const res = await pqcUnlockVault(action?.username, action?.password, { origin, kernelPort: port });
    if (!res?.unlocked || !res?.workerAck) {
      throw new Error('Vault unlock was not acknowledged by the dedicated kernel Worker.');
    }
    return { notice: 'Vault unlocked.' };
  }
  if (op === 'enroll_vault') {
    // Codex H3: NEVER pass `null`! Bind enrollment explicitly to the displayed & attached kernel
    // cloud account matched against authenticated `/api/cloud-auth/status`.
    const [kernelCloud, authSt] = await Promise.all([
      cloudStatus().catch(() => null),
      pqcCloudStatus({ origin }),
    ]);
    if (!kernelCloud?.signed_in || typeof kernelCloud.cloud_uid !== 'number' || !kernelCloud.cloud_user) {
      throw new Error('Sign in to Cloud before enrolling a vault passphrase.');
    }
    if (!authSt?.signed_in || typeof authSt.user_id !== 'string' || !authSt.user_id.trim()) {
      throw new Error('Authenticated Cloud session status is unavailable.');
    }
    if (typeof action?.username === 'string' && action.username.trim() && action.username.trim() !== kernelCloud.cloud_user) {
      throw new Error('Displayed Cloud account does not match attached kernel account; refresh Settings and try again.');
    }
    if (typeof action?.user_id === 'string' && action.user_id.trim() && action.user_id.trim() !== authSt.user_id.trim()) {
      throw new Error('Displayed Cloud user_id does not match current authenticated session; refresh Settings and try again.');
    }
    if (authSt.uid !== kernelCloud.cloud_uid || authSt.cloud_user !== kernelCloud.cloud_user) {
      throw new Error('Browser Cloud session no longer matches the attached kernel account; refresh Settings and try again.');
    }
    const expectedUserId = authSt.user_id.trim();
    const enrolled = await pqcEnrollVault(expectedUserId, action?.password, {
      origin,
      kernelPort: port,
      expectedUserId,
      expectedUsername: kernelCloud.cloud_user,
      expectedUid: kernelCloud.cloud_uid,
    });
    if (enrolled?.recovery_key_display) {
      await showOneTimeSecretDialog({
        kind: 'recovery-key',
        title: 'Save Your Account Recovery Key',
        subtitle: 'Your encrypted vault is ready. Save this one-time recovery key offline — it will not be shown again.',
        badgeLabel: 'PQC',
        badgeTooltip: 'Encrypted on this device · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM',
        secretText: formatRecoveryKeyDisplay(enrolled.recovery_key_display),
        filename: `os-recovery-key-${enrolled.user_id || 'account'}.txt`,
        username: kernelCloud.cloud_user,
        userId: enrolled.user_id || expectedUserId,
        keyVersion: enrolled.key_version ?? 1,
        requireAck: true,
      });
    }
    return { notice: 'Vault ready. Recovery key acknowledged.' };
  }
  if (op === 'verify_recovery_key') {
    const res = await pqcVerifyRecoveryKeyDryRun(action?.recovery_key, {
      origin,
      storage: window.localStorage,
    });
    if (!res.valid) {
      if (res.reason === 'invalid_format') {
        throw new Error('Invalid recovery key format. Enter the 8 hyphenated hex groups or 43-character base64url key.');
      }
      throw new Error('Recovery key does not match your enrolled account recovery key.');
    }
    return {
      notice: `Recovery key verified locally for key version v${res.key_version ?? 1} (never sent to server).`,
      verified: true,
      user_id: res.user_id,
      key_version: res.key_version,
      verified_at: res.verified_at,
    };
  }
  if (op === 'change_password') {
    await pqcChangePassword(action?.username, action?.password, action?.new_password, {
      origin,
      kernelPort: port,
      onSessionRotated: handleSessionRotated,
    });
    return { notice: 'Cloud password updated and session refreshed.' };
  }
  if (op === 'recover') {
    await pqcRecoverPassword(action?.username, action?.recovery_key, action?.new_password, {
      origin,
      kernelPort: port,
      onSessionRotated: handleSessionRotated,
    });
    return { notice: 'Account recovered with new password and previous sessions revoked. Sign in with your new password.' };
  }
  if (op === 'rotate_identity') {
    const priorStatus = await pqcCloudStatus({ origin }).catch(() => null);
    const res = await pqcRotateIdentity(action?.username, action?.password, action?.recovery_key, {
      origin,
      kernelPort: port,
      onSessionRotated: handleSessionRotated,
    });
    const uid = (typeof res?.user_id === 'string' && res.user_id) || priorStatus?.user_id || null;
    const oldVer = Number(priorStatus?.key_version);
    if (uid && Number.isInteger(oldVer) && oldVer >= 1) {
      clearRecoveryKeyVerified(uid, oldVer, window.localStorage);
    }
    const newVer = Number(res?.new_key_version ?? res?.key_version);
    const displayKey = typeof res?.recovery_key_display === 'string' && res.recovery_key_display
      ? formatRecoveryKeyDisplay(res.recovery_key_display)
      : (typeof action?.recovery_key === 'string' && action.recovery_key.trim()
        ? formatRecoveryKeyDisplay(action.recovery_key)
        : '');
    if (displayKey) {
      await showOneTimeSecretDialog({
        kind: 'recovery-key',
        title: typeof res?.recovery_key_display === 'string' && res.recovery_key_display
          ? 'Save & Verify Your New Recovery Key'
          : `Confirm Your Recovery Key (Key Version v${newVer || ''})`,
        subtitle: typeof res?.recovery_key_display === 'string' && res.recovery_key_display
          ? 'Your recovery key has been rotated. Save this new key offline and verify two groups below.'
          : 'Your identity keys were rotated and re-wrapped under this recovery key. Save an offline copy and verify two groups below.',
        badgeLabel: 'PQC',
        badgeTooltip: 'Post-quantum identity keys · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM',
        secretText: displayKey,
        filename: `os-recovery-key-${uid || 'account'}-v${newVer || 'rotated'}.txt`,
        username: action?.username || priorStatus?.cloud_user || null,
        userId: uid,
        keyVersion: Number.isInteger(newVer) && newVer >= 1 ? newVer : null,
        requireAck: true,
        requireSpotCheck: true,
      });
      if (uid && Number.isInteger(newVer) && newVer >= 1) {
        markRecoveryKeyVerified(uid, newVer, window.localStorage);
      }
    }
    return { notice: `Identity keys rotated (version ${res.new_key_version}), recovery key verified, and session refreshed.` };
  }
  throw new Error(`Unsupported vault action: ${op}`);
}

async function cloudSignIn(username, password, scope, extraOpts = {}) {
  const checkedScope = validateExplicitCloudScope(scope);
  clearPendingCloudHandoff(window.sessionStorage);
  clearCloudAttachBanner();
  purgeAllPendingSaKeys();
  if (pendingCloudLogout) {
    await flushPendingCloudSignOut().catch(() => {});
  }
  const port = kernelPort();
  // Codex H5 + Bootstrap user-switch guard: Sample BOTH Worker `lockEpoch` and attached kernel
  // `local_uid` at the VERY START of `cloudSignIn` (BEFORE any status/bootstrap awaits), so a
  // sibling lock or local desktop switch during `pqcCloudStatus` or `pqcBootstrapRoot` prevents
  // stale custody install and prevents attaching cloud credentials onto the next local desktop!
  const [vaultBefore, kernelBefore] = await Promise.all([
    port?.request?.('vault_status', {}).catch(() => null),
    cloudStatus().catch(() => null),
  ]);
  const startLockEpoch = typeof vaultBefore?.lockEpoch === 'number' ? vaultBefore.lockEpoch : null;
  if (port && startLockEpoch === null) {
    throw new Error('Vault status unavailable before Cloud sign-in; aborted to preserve lock-epoch fencing.');
  }
  const startLocalUid = typeof kernelBefore?.local_uid === 'number' ? kernelBefore.local_uid : null;

  const statusBefore = username === 'root'
    ? await pqcCloudStatus({ origin: location.origin }).catch(() => null)
    : null;
  let payload;
  if (username === 'root' && statusBefore?.root_bootstrapped === false) {
    // Codex B2 & M3: Collect an independent new root passphrase separate from the deployment
    // bootstrap secret, then require explicit user acknowledgement of the one-time Recovery Key.
    let bootstrapSecret = typeof extraOpts?.bootstrapSecret === 'string' ? extraOpts.bootstrapSecret : '';
    let rootPassword = typeof extraOpts?.rootPassword === 'string' ? extraOpts.rootPassword : '';
    if (bootstrapSecret && !rootPassword && password && password !== bootstrapSecret) {
      rootPassword = password;
    }
    if (!bootstrapSecret || !rootPassword || bootstrapSecret === rootPassword) {
      const creds = await promptRootBootstrapCredentials({
        initialBootstrapSecret: bootstrapSecret || password || '',
      });
      bootstrapSecret = creds.bootstrapSecret;
      rootPassword = creds.rootPassword;
    }
    let recoveryModalShown = false;
    const presentRootRecoveryKey = async ({ user_id, recovery_key_display }) => {
      if (recoveryModalShown || !recovery_key_display) return;
      recoveryModalShown = true;
      window.dispatchEvent(new CustomEvent('os:pqc-recovery-key', {
        detail: { user_id, recovery_key_display },
      }));
      if (extraOpts?.skipRecoveryModal !== true) {
        await showOneTimeSecretDialog({
          kind: 'recovery-key',
          title: 'Save Your One-Time Root Recovery Key',
          subtitle: 'Root account ready. Save this one-time recovery key offline — it will not be shown again.',
          badgeLabel: 'PQC',
          badgeTooltip: '256-bit post-quantum recovery key (ML-KEM-1024 + ML-DSA-87). Deployment bootstrap secret is now disabled.',
          secretText: recovery_key_display,
          filename: `os-root-recovery-key-${user_id || 'root'}.txt`,
          username: 'root',
          userId: user_id || 'u-root-0000000000000000000000000000',
          keyVersion: 1,
          requireAck: true,
        });
      }
    };
    payload = await pqcBootstrapRoot(bootstrapSecret, rootPassword, {
      origin: location.origin,
      kernelPort: port,
      ...(startLockEpoch !== null ? { startLockEpoch } : {}),
      onRecoveryKeyCommitted: presentRootRecoveryKey,
    });
    if (payload?.recovery_key_display && !recoveryModalShown) {
      await presentRootRecoveryKey({
        user_id: payload.user_id,
        recovery_key_display: payload.recovery_key_display,
      });
    }
  } else {
    payload = await pqcCloudLogin(username, password, {
      origin: location.origin,
      kernelPort: port,
      ...(startLockEpoch !== null ? { startLockEpoch } : {}),
      checkBootstrap: false,
    });
  }
  // Codex New High (Bootstrap user-switch guard): NEVER attach cloud credentials onto the kernel
  // if a local desktop switch or vault lock interrupted bootstrap/login!
  if (payload?.switchedOrLocked === true || payload?.recovery_key_suppressed === true) {
    throw Object.assign(
      new Error('Local session changed or vault locked during Cloud sign-in; aborted kernel credential attachment.'),
      { errno: 'ECANCELED' },
    );
  }
  if (startLocalUid !== null) {
    const kernelNow = await cloudStatus().catch(() => null);
    if (typeof kernelNow?.local_uid !== 'number' || kernelNow.local_uid !== startLocalUid) {
      throw Object.assign(
        new Error('Local user changed or became unavailable during Cloud sign-in; aborted kernel credential attachment.'),
        { errno: 'ECANCELED' },
      );
    }
  }
  if (typeof payload?.uid !== 'number' || !Number.isInteger(payload.uid) || payload.uid < 0) {
    throw new Error('Cloud login response omitted authenticated numeric uid.');
  }
  const status = await cloudSignInKernel({
    cloudUser: payload.username ?? payload.user ?? username,
    cloudUid: payload.uid,
    cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
    cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
    scope: checkedScope,
  });
  if (status?.signed_in) {
    await persistCurrentCloudBinding({
      localUid: status.local_uid,
      cloudUser: payload.username ?? payload.user ?? username,
      cloudUid: payload.uid,
      cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
      cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
      userId: payload.user_id ?? null,
      scope: checkedScope,
    });
  }
  pendingCloudLogout = false;
  pendingCloudLogoutUid = null;
  cloudSignedIn = !!status?.signed_in;
  desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
  changed();
  return status;
}

async function cloudRegister(username, password, scope, extraOpts = {}) {
  const checkedScope = validateExplicitCloudScope(scope);
  const cleanUser = typeof username === 'string' ? username.trim() : '';
  if (!cleanUser) {
    throw new Error('Cloud username is required.');
  }
  if (isReservedCloudUsername(cleanUser)) {
    throw new Error('That username is reserved and cannot be registered.');
  }
  if (!CLOUD_USERNAME_RE.test(cleanUser)) {
    throw new Error('Username must start with a lowercase letter and use up to 32 lowercase letters, digits, underscores, or hyphens.');
  }
  if (typeof password !== 'string' || !password) {
    throw new Error('Cloud passphrase is required.');
  }
  purgeAllPendingSaKeys();
  if (pendingCloudLogout) {
    await flushPendingCloudSignOut().catch(() => {});
  }
  const port = kernelPort();
  // Preserve the exact same lock-epoch & local_uid fencing guards as `cloudSignIn` (Codex H5).
  const [vaultBefore, kernelBefore] = await Promise.all([
    port?.request?.('vault_status', {}).catch(() => null),
    cloudStatus().catch(() => null),
  ]);
  const startLockEpoch = typeof vaultBefore?.lockEpoch === 'number' ? vaultBefore.lockEpoch : null;
  if (port && startLockEpoch === null) {
    throw new Error('Vault status unavailable before Cloud registration; aborted to preserve lock-epoch fencing.');
  }
  const startLocalUid = typeof kernelBefore?.local_uid === 'number' ? kernelBefore.local_uid : null;

  let recoveryModalShown = false;
  const presentRecoveryKey = async ({ user_id, recovery_key_display, body }) => {
    if (recoveryModalShown || !recovery_key_display) return;
    recoveryModalShown = true;
    const displayKey = formatRecoveryKeyDisplay(recovery_key_display);
    const keyVer = Number.isInteger(Number(body?.key_version)) && Number(body?.key_version) >= 1
      ? Number(body.key_version)
      : 1;
    window.dispatchEvent(new CustomEvent('os:pqc-recovery-key', {
      detail: { user_id, key_version: keyVer, recovery_key_display: displayKey },
    }));
    if (extraOpts?.skipRecoveryModal !== true) {
      await showOneTimeSecretDialog({
        kind: 'recovery-key',
        title: 'Save & Verify Your One-Time Recovery Key',
        subtitle: 'Account created. Copy or download this recovery key offline and verify two groups below — it will not be shown again.',
        badgeLabel: 'PQC',
        badgeTooltip: 'Encrypted on this device · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM',
        secretText: displayKey,
        filename: `os-recovery-key-${user_id || cleanUser}.txt`,
        username: body?.username ?? cleanUser,
        userId: user_id,
        keyVersion: keyVer,
        requireAck: true,
        requireSpotCheck: true,
      });
      markRecoveryKeyVerified(user_id, keyVer, window.localStorage);
    }
  };

  const payload = await pqcCloudRegister(cleanUser, password, {
    origin: location.origin,
    kernelPort: port,
    ...(startLockEpoch !== null ? { startLockEpoch } : {}),
    ...(extraOpts?.createHome !== undefined ? { createHome: Boolean(extraOpts.createHome) } : {}),
    onRecoveryKeyCommitted: presentRecoveryKey,
  });

  if (payload?.switchedOrLocked === true || payload?.recovery_key_suppressed === true) {
    throw Object.assign(
      new Error('Local session changed or vault locked during Cloud registration; aborted kernel credential attachment.'),
      { errno: 'ECANCELED' },
    );
  }
  if (payload?.recovery_key_display && !recoveryModalShown) {
    await presentRecoveryKey({
      user_id: payload.user_id,
      recovery_key_display: payload.recovery_key_display,
      body: payload,
    });
  }
  if (startLocalUid !== null) {
    const kernelNow = await cloudStatus().catch(() => null);
    if (typeof kernelNow?.local_uid !== 'number' || kernelNow.local_uid !== startLocalUid) {
      throw Object.assign(
        new Error('Local user changed or became unavailable during Cloud registration; aborted kernel credential attachment.'),
        { errno: 'ECANCELED' },
      );
    }
  }
  if (typeof payload?.uid !== 'number' || !Number.isInteger(payload.uid) || payload.uid < 0) {
    throw new Error('Cloud registration response omitted authenticated numeric uid.');
  }
  const status = await cloudSignInKernel({
    cloudUser: payload.username ?? payload.user ?? cleanUser,
    cloudUid: payload.uid,
    cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
    cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
    scope: checkedScope,
  });
  if (status?.signed_in) {
    await persistCurrentCloudBinding({
      localUid: status.local_uid,
      cloudUser: payload.username ?? payload.user ?? cleanUser,
      cloudUid: payload.uid,
      cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : payload.uid,
      cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
      userId: payload.user_id ?? null,
      scope: checkedScope,
    });
  }
  pendingCloudLogout = false;
  pendingCloudLogoutUid = null;
  cloudSignedIn = !!status?.signed_in;
  desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
  changed();
  return status;
}

async function cloudSignOut({ remoteLogout = true, checkRemoteLogout = null } = {}) {
  clearPendingCloudHandoff(window.sessionStorage);
  clearCloudAttachBanner();
  purgeAllPendingSaKeys();
  dismissOneTimeSecretDialogs();
  dismissMountSasDialogs();
  // R4 H8 & H9 / R5 H6: Re-check live portal `cloudAccess` + cloud-session generation immediately
  // before every ambient-cookie mutation (`DELETE /api/cloud-auth/unlock-share` and
  // `POST /api/cloud-auth/logout`), and bind both immediate calls and `pendingCloudLogout` retries
  // to the initiating session's `cloud_uid` via `X-OS-Expected-Uid`.
  const canRunRemote = async (expectedSessionGen = null) => {
    if (!remoteLogout) return false;
    if (typeof checkRemoteLogout !== 'function') return true;
    try { return Boolean(await checkRemoteLogout(expectedSessionGen)); } catch { return false; }
  };
  const beforeStatus = await cloudStatus().catch(() => null);
  const expectedUid = (beforeStatus?.signed_in && Number.isInteger(beforeStatus?.cloud_uid) && beforeStatus.cloud_uid >= 0)
    ? beforeStatus.cloud_uid
    : null;
  // R6 M4: Require a captured `expectedUid` before issuing or queuing ambient-cookie remote
  // logout / unlock-share deletion so a detached kernel or failed status lookup can never clear
  // another account's browser session.
  let allowRemote = expectedUid !== null && await canRunRemote();
  await clearCurrentCloudBinding(beforeStatus?.local_uid);
  if (allowRemote && expectedUid !== null) {
    clearCloudSessionBindingsMatchingCloudIdentity({ cloudUid: expectedUid }, window.localStorage);
  }
  cloudSignedIn = false;
  desktopBridge.mediaBroker.setCloudSignedIn(false);
  const lockRes = await pqcWipeVaultOnLogout({
    origin: location.origin,
    kernelPort: kernelPort(),
    clearServerShare: allowRemote,
    shouldClearServerShare: () => (expectedUid !== null ? canRunRemote() : false),
    expectedUid,
  }).catch(err => ({
    workerErased: false,
    workerError: String(err?.message ?? err),
  }));
  // Re-check live portal cloudAccess right before ending the local kernel session, then re-verify
  // post-teardown against the exact `cloud_session_gen` stamped by this sign-out call right before
  // `POST /api/cloud-auth/logout`.
  allowRemote = allowRemote && await canRunRemote();
  const status = await cloudSignOutKernel();
  allowRemote = allowRemote
    && Number.isInteger(status?.cloud_session_gen)
    && await canRunRemote(status.cloud_session_gen);
  if (allowRemote && expectedUid !== null) {
    pendingCloudLogout = true;
    pendingCloudLogoutUid = expectedUid;
    try {
      const res = await fetch('/api/cloud-auth/logout', {
        method: 'POST',
        headers: { 'X-OS-Expected-Uid': String(expectedUid) },
      });
      if (res.ok || res.status === 409) {
        pendingCloudLogout = false;
        pendingCloudLogoutUid = null;
      }
    } catch { /* remain pending until retried online */ }
  }
  const combined = {
    ...status,
    remote_signed_out: allowRemote && !pendingCloudLogout && Boolean(status?.remote_revoked ?? true),
    pending_logout: pendingCloudLogout,
    ...(!allowRemote ? { local_only: true } : {}),
    vault_worker_erased: Boolean(lockRes?.workerErased),
  };
  window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: combined }));
  changed();
  return combined;
}

async function currentHandoffIdentity() {
  const [st, volumeUuid, vaultSt] = await Promise.all([
    cloudStatus().catch(() => null),
    currentPersistentVolumeUuid().catch(() => null),
    kernelPort()?.request('vault_status', {}).catch(() => null),
  ]);
  return {
    localUid: typeof st?.local_uid === 'number' && Number.isInteger(st.local_uid) ? st.local_uid : null,
    volumeUuid,
    lockEpoch: typeof vaultSt?.lockEpoch === 'number' && Number.isInteger(vaultSt.lockEpoch) ? vaultSt.lockEpoch : null,
  };
}

async function attachPendingCloudFromGreeter({ syncAfterAttach = true } = {}) {
  const res = await attachPendingCloudHandoff({
    storage: window.sessionStorage,
    validateScope: validateExplicitCloudScope,
    getIdentity: currentHandoffIdentity,
    attachCloudKernel: cloudSignInKernel,
    onIdentityMismatch: () => {
      clearCloudAttachBanner();
    },
    onConnecting: pending => {
      const user = String(pending?.cloudUser || 'Cloud');
      renderCloudAttachBanner({
        state: 'connecting',
        message: `Connecting Cloud account (${user})…`,
      });
    },
    onSuccess: async (pending, status, checkedScope) => {
      clearCloudAttachBanner();
      await persistCurrentCloudBinding({
        localUid: status.local_uid,
        cloudUser: String(pending.cloudUser || 'root'),
        cloudUid: pending.cloudUid,
        cloudGid: typeof pending.cloudGid === 'number' && Number.isInteger(pending.cloudGid) ? pending.cloudGid : pending.cloudUid,
        cloudGroups: Array.isArray(pending.cloudGroups) ? pending.cloudGroups : [],
        userId: typeof pending.userId === 'string' ? pending.userId : null,
        scope: checkedScope,
      });
      pendingCloudLogout = false;
      pendingCloudLogoutUid = null;
      cloudSignedIn = !!status?.signed_in;
      desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
      window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: status }));
      changed();
    },
    onError: (err, { retryable, attached, pending, dismiss } = {}) => {
      console.warn('Greeter Cloud handoff failed:', err);
      const userSuffix = pending?.cloudUser ? ` (${pending.cloudUser})` : '';
      const detail = err?.message || String(err || 'Unknown error');
      const prefix = attached
        ? `Cloud account${userSuffix} attached, but finishing sync failed`
        : `Could not attach Cloud account${userSuffix}`;
      renderCloudAttachBanner({
        state: 'error',
        message: `${prefix}: ${detail} Your local desktop is still ready.`,
        onRetry: retryable ? () => attachPendingCloudFromGreeter({ syncAfterAttach: true }) : null,
        onOpenSettings: () => {
          dismiss?.();
          clearCloudAttachBanner();
          return desktopBridge.openSettings('accounts');
        },
        onDismiss: () => { dismiss?.(); },
      });
    },
  });
  if (syncAfterAttach && (!res?.handled || res.attached)) {
    await syncBootedCloudStatus();
  }
  return res;
}

// Legacy `localStorage['os-cloud-boot']` auto-attach modal removed in #128:
// Cloud root boot is now genuinely managed via `/boot/loader/entries/*.conf` on the independent
// `/boot` ESP (`os-esp-boot-v1`) and the interactive Stage 0 Boot Menu (`web/stage0-menu.js`).
// Local-root reboots/reloads preserve an explicitly opted-in, per-(origin, volume_uuid, local_uid)
// non-secret Cloud session binding (#156), strictly verified against live `/api/cloud-auth/status`
// before attaching kernel credentials and restoring the split-key PQC vault (Codex H7).
let syncBootedCloudInFlight = null;
async function syncBootedCloudStatus() {
  if (syncBootedCloudInFlight) return syncBootedCloudInFlight;
  const run = (async () => {
    try {
      const st = await cloudStatus();
      if (!st?.signed_in) {
        const volumeUuid = await currentPersistentVolumeUuid();
        const port = kernelPort();
        const restored = await restorePersistedCloudSession({
          origin: location.origin,
          volumeUuid,
          currentCloudStatus: st,
          storage: window.localStorage,
          isStrictVolatile: () => isStrictVolatileMode(),
          validateScope: validateExplicitCloudScope,
          getVaultStatus: port ? () => port.request('vault_status', {}) : null,
          getCloudStatus: cloudStatus,
          fetchCloudAuthStatus: ({ origin }) => pqcCloudStatus({ origin }),
          attachCloudKernel: cloudSignInKernel,
          restoreVault: opts => restoreVaultOnReload({ ...opts, kernelPort: port }),
        });
        if (restored?.restored && restored.status?.signed_in) {
          pendingCloudLogout = false;
          pendingCloudLogoutUid = null;
          cloudSignedIn = true;
          desktopBridge.mediaBroker.setCloudSignedIn(true);
          window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: restored.status }));
          changed();
        }
        return;
      }
      cloudSignedIn = true;
      desktopBridge.mediaBroker.setCloudSignedIn(true);
      window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: st }));

      // Codex H7: Gate reload vault restore strictly on an explicitly attached, matching kernel cloud identity.
      const authSt = await pqcCloudStatus({ origin: location.origin }).catch(() => null);
      const matchesAttachedKernel = Boolean(
        authSt?.signed_in === true
        && authSt.keyless !== true
        && typeof authSt.user_id === 'string' && authSt.user_id.length > 0
        && typeof authSt.uid === 'number' && authSt.uid === st.cloud_uid
        && typeof authSt.cloud_user === 'string' && authSt.cloud_user === st.cloud_user,
      );
      if (matchesAttachedKernel) {
        const vaultRes = await restoreVaultOnReload({
          origin: location.origin,
          kernelPort: kernelPort(),
          expectedUserId: authSt.user_id,
          expectedCloudUser: st.cloud_user,
          expectedUid: st.cloud_uid,
        }).catch(() => null);
        if (vaultRes?.unlocked) {
          window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: st }));
          changed();
        }
      }
    } catch { /* ignore */ }
  })();
  syncBootedCloudInFlight = run.finally(() => {
    if (syncBootedCloudInFlight === run) syncBootedCloudInFlight = null;
  });
  return syncBootedCloudInFlight;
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
  void attachPendingCloudFromGreeter({ syncAfterAttach: true })
    .catch(err => {
      console.warn('Cloud session sync failed:', err);
    });
}

const windows = 'BroadcastChannel' in window ? new BroadcastChannel('os-session') : null;
if (windows) windows.onmessage = () => void identityChanged('window');
async function identityChanged(reason = null) {
  // Codex H1 + Additional High 3: Immediately purge pending SA keys, close/clear ANY displayed
  // one-time secret dialogs from the DOM, invalidate any pending Greeter Cloud handoff, and wipe
  // Worker vault custody BEFORE switching/refreshing!
  clearPendingCloudHandoff(window.sessionStorage);
  clearCloudAttachBanner();
  purgeAllPendingSaKeys();
  dismissOneTimeSecretDialogs();
  dismissMountSasDialogs();
  await pqcLockVault({
    origin: location.origin,
    kernelPort: kernelPort(),
    clearServerShare: false,
  }).catch(() => {});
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
  port.on('system-poweroff', () => {
    // Codex H1 + H5: Ensure normal PID 1 poweroff closes displayed secret dialogs and wipes Worker custody.
    clearPendingCloudHandoff(window.sessionStorage);
    clearCloudAttachBanner();
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    dismissMountSasDialogs();
    void pqcLockVault({ origin: location.origin, kernelPort: port, clearServerShare: false }).catch(() => {});
  });
  port.on('vault-session-invalidated', info => {
    clearPendingCloudHandoff(window.sessionStorage);
    clearCloudAttachBanner();
    if (info?.reason === 'logout' || info?.type === 'vault-logout' || info?.reason === 'session_replaced' || info?.type === 'vault-session-replaced') {
      clearCloudSessionBindingsMatchingCloudIdentity(
        {
          cloudUid: typeof info?.uid === 'number' ? info.uid : null,
          userId: info?.user_id ?? info?.userId ?? null,
        },
        window.localStorage,
      );
    }
    // Codex New High 1 + H1 + M4 + Additional High 3: Sibling tab locked, rotated, replaced, or
    // logged out the Cloud session -> close displayed secret dialogs, purge pending SA keys,
    // update page state, and detach local kernel credentials WITHOUT rebroadcasting `vault-logout`!
    void handleVaultSessionInvalidatedEvent(info, {
      purgeAllPendingSaKeys,
      dismissOneTimeSecretDialogs,
      setCloudSignedIn: val => {
        cloudSignedIn = Boolean(val);
        desktopBridge.mediaBroker.setCloudSignedIn(cloudSignedIn);
      },
      cloudStatus,
      cloudSignOutKernel,
      dispatchCloudChanged: detached => {
        window.dispatchEvent(new CustomEvent('os:cloud-changed', { detail: detached }));
      },
      onChanged: () => changed(),
    });
  });
  // Codex H1: Also listen directly on `BroadcastChannel('os-vault-sync')` on the page thread so
  // any sibling `vault-locked` / `vault-logout` / `vault-session-rotated` / `vault-session-replaced`
  // synchronously purges `pendingSaKeys` and dismisses secret dialogs immediately!
  if (typeof BroadcastChannel === 'function') {
    try {
      const pageVaultSync = new BroadcastChannel('os-vault-sync');
      pageVaultSync.onmessage = event => {
        const t = event?.data?.type;
        if (
          t === 'vault-locked'
          || t === 'vault-logout'
          || t === 'vault-session-rotated'
          || t === 'vault-session-replaced'
        ) {
          if (t === 'vault-logout' || t === 'vault-session-replaced') {
            clearCloudSessionBindingsMatchingCloudIdentity(
              {
                cloudUid: typeof event?.data?.uid === 'number' ? event.data.uid : null,
                userId: event?.data?.user_id ?? event?.data?.userId ?? null,
              },
              window.localStorage,
            );
          }
          purgeAllPendingSaKeys();
          dismissOneTimeSecretDialogs();
        }
      };
    } catch { /* BroadcastChannel unavailable */ }
  }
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
        const normalizedAppId = req.app_id === 'present-app' ? 'present' : req.app_id;
        if (!['terminal', 'files', 'mounts', 'editor', 'preview', 'settings', 'present', 'sysmon'].includes(normalizedAppId)) {
          await reply(id, { done: true, status: 2, stderr: 'focus_app: unsupported app\n' });
          return;
        }
        window.osDesktop?.show?.(normalizedAppId);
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
  cloudRegister,
  cloudSignOut,
  cloudStatus,
  pqcCloudLogin: (u, p, opts = {}) => pqcCloudLogin(u, p, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcCloudRegister: (u, p, opts = {}) => pqcCloudRegister(u, p, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcVerifyRecoveryKeyDryRun: (rk, opts = {}) => pqcVerifyRecoveryKeyDryRun(rk, { origin: location.origin, storage: window.localStorage, ...opts }),
  isReservedCloudUsername,
  getRecoveryKeyVerifiedAt: (uid, ver) => getRecoveryKeyVerifiedAt(uid, ver, window.localStorage),
  markRecoveryKeyVerified: (uid, ver) => markRecoveryKeyVerified(uid, ver, window.localStorage),
  clearRecoveryKeyVerified: (uid, ver) => clearRecoveryKeyVerified(uid, ver, window.localStorage),
  pqcBootstrapRoot: (bs, rp, opts = {}) => pqcBootstrapRoot(bs, rp, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcSudo: (pw, opts = {}) => pqcSudo(pw, { origin: location.origin, ...opts }),
  pqcEnrollVault: (uid, pw, opts = {}) => pqcEnrollVault(uid, pw, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcUnlockVault: (u, pw, opts = {}) => pqcUnlockVault(u, pw, { origin: location.origin, kernelPort: kernelPort(), ...opts }),
  pqcLockVault: (opts = {}) => {
    purgeAllPendingSaKeys();
    dismissOneTimeSecretDialogs();
    dismissMountSasDialogs();
    return pqcLockVault({ origin: location.origin, kernelPort: kernelPort(), ...opts });
  },
  pqcRecoverPassword: (u, rk, np, opts = {}) => pqcRecoverPassword(u, rk, np, { origin: location.origin, kernelPort: kernelPort(), onSessionRotated: handleSessionRotated, ...opts }),
  pqcChangePassword: (u, op, np, opts = {}) => pqcChangePassword(u, op, np, { origin: location.origin, kernelPort: kernelPort(), onSessionRotated: handleSessionRotated, ...opts }),
  pqcRotateIdentity: (u, pw, rk, opts = {}) => pqcRotateIdentity(u, pw, rk, { origin: location.origin, kernelPort: kernelPort(), onSessionRotated: handleSessionRotated, ...opts }),
  pqcGenerateSaKeypair,
  pqcSignSaJwt,
  vaultGeneratePublisherKey: args => kernelPort().request('vault_generate_publisher_key', args),
  vaultRewrapPublisherKey: args => kernelPort().request('vault_rewrap_publisher_key', args),
  vaultSignPublisherDual: args => kernelPort().request('vault_sign_publisher_dual', args),
  vaultApproveDekRequest: args => kernelPort().request('vault_approve_dek_request', args),
  vaultRotateVolumeDek: args => kernelPort().request('vault_rotate_volume_dek', args),
  restoreVaultOnReload: (opts = {}) => restoreVaultOnReload({ origin: location.origin, kernelPort: kernelPort(), ...opts }),
  setStrictVolatileMode: async (enabled, opts = {}) => {
    const res = await setStrictVolatileMode(enabled, { origin: location.origin, kernelPort: kernelPort(), ...opts });
    if (res?.strict_volatile) {
      clearPendingCloudHandoff(window.sessionStorage);
      clearCloudAttachBanner();
      clearAllCloudSessionBindings(window.localStorage);
    }
    return res;
  },
  isStrictVolatileMode,
  vaultStatus,
  vaultLock,
  revokeCloudTokensOnly,
  overlayDebugState,
  varlink: {
    configureHost: (opts = {}) => kernelCall('varlink_configure_host', opts === null ? { clear: true } : opts),
    callRemotePqcTunnel: (opts = {}) => kernelCall('varlink_remote_pqc_call', opts),
    localCall: (interfaceName, method, parameters = {}) =>
      kernelCall('varlink_local_call', { interfaceName, method, parameters }),
    openapi: async (interfaceName = null) => {
      const q = typeof interfaceName === 'string' && interfaceName.trim()
        ? `?interface=${encodeURIComponent(interfaceName.trim())}`
        : '';
      const res = await fetch(`/api/varlink/openapi${q}`, {
        credentials: 'omit',
        redirect: 'error',
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        throw new Error(`GET /api/varlink/openapi failed (HTTP ${res.status}): ${txt}`);
      }
      return await res.json();
    },
  },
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
  openSysmon: (tab = 'overview') => desktopBridge.openSysmon(tab),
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
