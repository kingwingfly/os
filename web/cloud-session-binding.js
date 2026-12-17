// Per-(origin, volume_uuid, local_uid) non-secret Cloud session binding for surviving
// local-root reboots and browser reloads (#156).
//
// Security invariants:
// - Stores ZERO secrets (no passwords, tokens, session cookies, or vault key material).
// - Strictly scoped to `(origin, persistent volume_uuid, local_uid)` so a Cloud session
//   attached to one local account never leaks to another local account (Codex H7), and
//   cryptographic factory reset (new `volume_uuid`) never restores prior bindings.
// - Disabled and wiped immediately whenever Strict Volatile Mode is active (Codex H6).
// - Cleared immediately on explicit Cloud sign-out, remote logout/session replacement,
//   or server session expiry/mismatch.

export const CLOUD_SESSION_BINDING_KEY = 'os-cloud-session-binding-v1';
export const PENDING_CLOUD_ATTACH_KEY = 'os-cloud-pending-attach';
const MAX_BINDINGS = 16;

export function validateExplicitCloudScope(scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope) || Object.getPrototypeOf(scope) !== Object.prototype) {
    throw new TypeError('Explicit Cloud scope object is required.');
  }
  const hasVolumeIds = scope.volume_ids !== undefined;
  if (hasVolumeIds && !Array.isArray(scope.volume_ids)) {
    throw new TypeError('Cloud volume_ids must be an array of strings.');
  }
  const normalizedVolumeIds = hasVolumeIds
    ? scope.volume_ids.map(v => {
        if (typeof v !== 'string') throw new TypeError('Cloud volume_ids entries must be strings.');
        return v.trim();
      }).filter(Boolean)
    : [];
  if (scope.volumes !== true && normalizedVolumeIds.length > 0) {
    throw new TypeError('Cloud volume_ids require Cloud volume access to be enabled.');
  }
  if (scope.ro_volume_ids !== undefined) {
    if (!Array.isArray(scope.ro_volume_ids) || !scope.ro_volume_ids.every(v => typeof v === 'string')) {
      throw new TypeError('Cloud ro_volume_ids must be an array of strings.');
    }
  }
  if (
    (scope.registry_pull === true || scope.registry_push === true)
    && (!Array.isArray(scope.registry_repos) || scope.registry_repos.filter(r => typeof r === 'string' && r.trim()).length === 0)
  ) {
    throw new TypeError('Cloud registry access requires explicit registry_repos.');
  }
  if (scope.volumes === true) {
    const unchanged = Array.isArray(scope.volume_ids)
      && scope.volume_ids.length === normalizedVolumeIds.length
      && scope.volume_ids.every((v, i) => v === normalizedVolumeIds[i]);
    return unchanged ? scope : { ...scope, volume_ids: normalizedVolumeIds };
  }
  return scope;
}

export function clearPendingCloudHandoff(storage = globalThis.sessionStorage) {
  if (!storage || typeof storage.removeItem !== 'function') return false;
  try {
    storage.removeItem(PENDING_CLOUD_ATTACH_KEY);
    return true;
  } catch {
    return false;
  }
}

export function clearCloudAttachBanner(doc = globalThis.document) {
  try {
    doc?.querySelector?.('[data-cloud-attach-banner]')?.remove();
  } catch { /* ignore */ }
}

export function renderCloudAttachBanner({
  doc = globalThis.document,
  state = 'info',
  message = '',
  onRetry = null,
  onOpenSettings = null,
  onDismiss = null,
} = {}) {
  if (!doc || !doc.body) return null;
  clearCloudAttachBanner(doc);
  const banner = doc.createElement('aside');
  banner.className = `cloud-attach-banner cloud-attach-banner-${state}`;
  banner.dataset.cloudAttachBanner = state;
  banner.setAttribute('role', state === 'error' ? 'alert' : 'status');

  const text = doc.createElement('span');
  text.className = 'cloud-attach-banner-text';
  text.textContent = message;
  banner.append(text);

  const actions = doc.createElement('div');
  actions.className = 'cloud-attach-banner-actions';
  if (typeof onRetry === 'function') {
    const retryBtn = doc.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'cloud-attach-btn cloud-attach-btn-primary';
    retryBtn.dataset.cloudAttachRetry = '1';
    retryBtn.textContent = 'Retry';
    retryBtn.addEventListener('click', () => { void onRetry(); });
    actions.append(retryBtn);
  }
  if (typeof onOpenSettings === 'function') {
    const settingsBtn = doc.createElement('button');
    settingsBtn.type = 'button';
    settingsBtn.className = 'cloud-attach-btn';
    settingsBtn.dataset.cloudAttachSettings = '1';
    settingsBtn.textContent = 'Open Settings';
    settingsBtn.addEventListener('click', () => { void onOpenSettings(); });
    actions.append(settingsBtn);
  }
  if (typeof onDismiss === 'function') {
    const dismissBtn = doc.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'cloud-attach-btn';
    dismissBtn.dataset.cloudAttachDismiss = '1';
    dismissBtn.textContent = 'Dismiss';
    dismissBtn.addEventListener('click', () => {
      onDismiss();
      clearCloudAttachBanner(doc);
    });
    actions.append(dismissBtn);
  }
  if (actions.childNodes.length > 0) banner.append(actions);

  const topbar = doc.querySelector('.topbar');
  if (topbar?.parentNode) topbar.after(banner);
  else doc.body.prepend(banner);
  return banner;
}

export function renderBootErrorCard(root, {
  doc = globalThis.document,
  title = 'System could not start',
  message = 'Retry or open the Boot & Recovery Menu to inspect your system.',
  error = null,
  includeDesktopLink = true,
  onRetry = () => globalThis.location?.reload?.(),
} = {}) {
  if (!root || !doc) return null;
  root.replaceChildren();
  const card = doc.createElement('section');
  card.className = 'boot-error-card';
  card.setAttribute('role', 'alert');

  const h1 = doc.createElement('h1');
  h1.textContent = title;
  const msg = doc.createElement('p');
  msg.textContent = message;

  const actions = doc.createElement('div');
  actions.className = 'boot-error-actions';
  const retryBtn = doc.createElement('button');
  retryBtn.type = 'button';
  retryBtn.className = 'primary';
  retryBtn.textContent = 'Retry';
  retryBtn.addEventListener('click', () => { onRetry?.(); });
  actions.append(retryBtn);
  if (includeDesktopLink) {
    const desktopLink = doc.createElement('a');
    desktopLink.className = 'boot-error-link';
    desktopLink.href = '/';
    desktopLink.textContent = 'Open Desktop';
    actions.append(desktopLink);
  }
  const recoveryLink = doc.createElement('a');
  recoveryLink.className = 'boot-error-link';
  recoveryLink.href = '/?boot_menu=1&recovery=1';
  recoveryLink.textContent = 'Open Boot & Recovery Menu';
  actions.append(recoveryLink);
  card.append(h1, msg, actions);

  const detailText = error?.message || (error ? String(error) : '');
  if (detailText) {
    const details = doc.createElement('details');
    details.className = 'boot-error-details';
    const summary = doc.createElement('summary');
    summary.textContent = 'Technical details';
    const pre = doc.createElement('pre');
    pre.textContent = detailText;
    details.append(summary, pre);
    card.append(details);
  }
  root.append(card);
  return card;
}

function normalizeIdentitySnapshot(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const localUid = typeof raw.localUid === 'number' && Number.isInteger(raw.localUid) && raw.localUid >= 0
    ? raw.localUid
    : null;
  const volumeUuid = normalizePersistentVolumeUuid(raw.volumeUuid);
  const lockEpoch = typeof raw.lockEpoch === 'number' && Number.isInteger(raw.lockEpoch) && raw.lockEpoch >= 0
    ? raw.lockEpoch
    : null;
  return { localUid, volumeUuid, lockEpoch };
}

function pendingIdentityMismatchReason(pending, current) {
  if (!current) return null;
  const boundUid = typeof pending?.localUid === 'number' && Number.isInteger(pending.localUid) && pending.localUid >= 0
    ? pending.localUid
    : null;
  if (boundUid !== null && current.localUid !== null && boundUid !== current.localUid) {
    return 'local_user_changed';
  }
  const boundVol = normalizePersistentVolumeUuid(pending?.volumeUuid);
  if (boundVol && current.volumeUuid && boundVol !== current.volumeUuid) {
    return 'volume_changed';
  }
  const boundEpoch = typeof pending?.lockEpoch === 'number' && Number.isInteger(pending.lockEpoch) && pending.lockEpoch >= 0
    ? pending.lockEpoch
    : null;
  if (boundEpoch !== null && current.lockEpoch !== null && boundEpoch !== current.lockEpoch) {
    return 'vault_locked';
  }
  return null;
}

export async function attachPendingCloudHandoff({
  storage = globalThis.sessionStorage,
  validateScope = validateExplicitCloudScope,
  getIdentity = null,
  attachCloudKernel,
  onConnecting = null,
  onSuccess = null,
  onError = null,
  onIdentityMismatch = null,
} = {}) {
  let raw = null;
  try {
    raw = storage?.getItem?.(PENDING_CLOUD_ATTACH_KEY) ?? null;
  } catch {
    return { handled: false, attached: false };
  }
  if (!raw) return { handled: false, attached: false };

  const clearPending = () => {
    clearPendingCloudHandoff(storage);
  };

  let pending;
  try {
    pending = JSON.parse(raw);
  } catch {
    clearPending();
    const err = new Error('Saved Cloud sign-in handoff was malformed. Sign in again from Settings.');
    onError?.(err, { retryable: false, attached: false, dismiss: clearPending });
    return { handled: true, attached: false, error: err };
  }
  if (!pending || typeof pending.cloudUid !== 'number' || !Number.isInteger(pending.cloudUid) || pending.cloudUid < 0) {
    clearPending();
    const err = new Error('Saved Cloud sign-in handoff had an invalid account ID. Sign in again from Settings.');
    onError?.(err, { retryable: false, attached: false, dismiss: clearPending });
    return { handled: true, attached: false, error: err };
  }

  const currentIdentity = typeof getIdentity === 'function'
    ? normalizeIdentitySnapshot(await Promise.resolve().then(() => getIdentity()).catch(() => null))
    : null;
  const mismatch = pendingIdentityMismatchReason(pending, currentIdentity);
  if (mismatch) {
    clearPending();
    onIdentityMismatch?.(mismatch, pending);
    return { handled: false, attached: false, reason: mismatch };
  }

  let checkedScope;
  try {
    checkedScope = validateScope(pending.scope);
  } catch (err) {
    clearPending();
    onError?.(err, { retryable: false, attached: false, pending, dismiss: clearPending });
    return { handled: true, attached: false, pending, error: err };
  }

  // Bind the pending record to the initiating local identity before attempting/retaining for retry,
  // so a local account switch, factory reset, or vault lock can NEVER reuse another user's handoff.
  const stampedPending = {
    ...pending,
    ...(currentIdentity?.localUid !== null && currentIdentity?.localUid !== undefined && pending.localUid == null
      ? { localUid: currentIdentity.localUid }
      : {}),
    ...(currentIdentity?.volumeUuid && !pending.volumeUuid
      ? { volumeUuid: currentIdentity.volumeUuid }
      : {}),
    ...(currentIdentity?.lockEpoch !== null && currentIdentity?.lockEpoch !== undefined && pending.lockEpoch == null
      ? { lockEpoch: currentIdentity.lockEpoch }
      : {}),
  };

  onConnecting?.(stampedPending);
  let status;
  try {
    status = await attachCloudKernel({
      cloudUser: String(stampedPending.cloudUser || 'root'),
      cloudUid: stampedPending.cloudUid,
      cloudGid: typeof stampedPending.cloudGid === 'number' && Number.isInteger(stampedPending.cloudGid)
        ? stampedPending.cloudGid
        : stampedPending.cloudUid,
      cloudGroups: Array.isArray(stampedPending.cloudGroups) ? stampedPending.cloudGroups : [],
      scope: checkedScope,
    });
    if (!status?.signed_in) {
      throw new Error('Cloud credentials could not be attached to this session.');
    }
  } catch (err) {
    try {
      storage?.setItem?.(PENDING_CLOUD_ATTACH_KEY, JSON.stringify(stampedPending));
    } catch { /* ignore storage restrictions */ }
    onError?.(err, { retryable: true, attached: false, pending: stampedPending, dismiss: clearPending });
    return { handled: true, attached: false, pending: stampedPending, error: err };
  }

  // Kernel attachment succeeded; remove pending handoff immediately so it cannot replay.
  clearPending();
  try {
    await onSuccess?.(stampedPending, status, checkedScope);
  } catch (postErr) {
    // Kernel is already attached and pending storage is cleared; report non-retryable post-attach error.
    onError?.(postErr, { retryable: false, attached: true, pending: stampedPending, status, dismiss: clearPending });
    return { handled: true, attached: true, pending: stampedPending, status, scope: checkedScope, error: postErr };
  }
  return { handled: true, attached: true, pending: stampedPending, status, scope: checkedScope };
}

export function normalizePersistentVolumeUuid(volumeUuid) {
  if (typeof volumeUuid !== 'string') return null;
  const trimmed = volumeUuid.trim();
  if (
    !trimmed
    || trimmed.toLowerCase() === 'ephemeral'
    || trimmed.length > 128
    || /[\s\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

export function cloudSessionBindingSlotKey(volumeUuid, localUid) {
  const uuid = normalizePersistentVolumeUuid(volumeUuid);
  if (!uuid) return null;
  if (typeof localUid !== 'number' || !Number.isInteger(localUid) || localUid < 0) return null;
  return `${uuid}:${localUid}`;
}

function normalizeOrigin(origin) {
  if (typeof origin !== 'string') return null;
  const trimmed = origin.trim().replace(/\/+$/, '');
  if (!trimmed || trimmed === 'null' || !/^https?:\/\/[^/\s]+$/i.test(trimmed)) return null;
  return trimmed;
}

function clonePlainScope(scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope) || Object.getPrototypeOf(scope) !== Object.prototype) {
    return null;
  }
  try {
    const cloned = JSON.parse(JSON.stringify(scope));
    if (!cloned || typeof cloned !== 'object' || Array.isArray(cloned)) return null;
    return cloned;
  } catch {
    return null;
  }
}

function readAllBindings(storage) {
  if (!storage || typeof storage.getItem !== 'function') return {};
  try {
    const raw = storage.getItem(CLOUD_SESSION_BINDING_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed;
  } catch {
    return {};
  }
}

function writeAllBindings(storage, map) {
  if (!storage || typeof storage.setItem !== 'function') return false;
  try {
    const keys = Object.keys(map);
    if (keys.length === 0) {
      if (typeof storage.removeItem === 'function') {
        storage.removeItem(CLOUD_SESSION_BINDING_KEY);
      } else {
        storage.setItem(CLOUD_SESSION_BINDING_KEY, '{}');
      }
      return true;
    }
    if (keys.length > MAX_BINDINGS) {
      keys.sort((a, b) => Number(map[a]?.updated_at || 0) - Number(map[b]?.updated_at || 0));
      for (const dropKey of keys.slice(0, keys.length - MAX_BINDINGS)) {
        delete map[dropKey];
      }
    }
    storage.setItem(CLOUD_SESSION_BINDING_KEY, JSON.stringify(map));
    return true;
  } catch {
    return false;
  }
}

function sanitizeBindingRecord(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.v !== 1) return null;
  const origin = normalizeOrigin(raw.origin);
  const volumeUuid = normalizePersistentVolumeUuid(raw.volume_uuid);
  const localUid = typeof raw.local_uid === 'number' && Number.isInteger(raw.local_uid) && raw.local_uid >= 0
    ? raw.local_uid
    : null;
  const cloudUser = typeof raw.cloud_user === 'string' ? raw.cloud_user.trim() : '';
  const cloudUid = typeof raw.cloud_uid === 'number' && Number.isInteger(raw.cloud_uid) && raw.cloud_uid >= 0
    ? raw.cloud_uid
    : null;
  const cloudGid = typeof raw.cloud_gid === 'number' && Number.isInteger(raw.cloud_gid) && raw.cloud_gid >= 0
    ? raw.cloud_gid
    : cloudUid;
  const cloudGroups = Array.isArray(raw.cloud_groups)
    ? raw.cloud_groups.filter(g => typeof g === 'number' && Number.isInteger(g) && g >= 0)
    : (cloudGid !== null ? [cloudGid] : []);
  const userId = typeof raw.user_id === 'string' && raw.user_id.trim() && raw.user_id.trim().toLowerCase() !== 'guest'
    ? raw.user_id.trim()
    : null;
  const scope = clonePlainScope(raw.scope);
  if (
    !origin
    || !volumeUuid
    || localUid === null
    || !cloudUser
    || cloudUser.toLowerCase() === 'guest'
    || cloudUid === null
    || !scope
  ) {
    return null;
  }
  return {
    v: 1,
    origin,
    volume_uuid: volumeUuid,
    local_uid: localUid,
    cloud_user: cloudUser,
    cloud_uid: cloudUid,
    cloud_gid: cloudGid,
    cloud_groups: cloudGroups,
    ...(userId ? { user_id: userId } : {}),
    scope,
    updated_at: typeof raw.updated_at === 'number' && Number.isFinite(raw.updated_at)
      ? raw.updated_at
      : Date.now(),
  };
}

export function saveCloudSessionBinding(entry, storage = globalThis.localStorage) {
  if (!entry || typeof entry !== 'object') return false;
  const record = sanitizeBindingRecord({
    v: 1,
    origin: entry.origin,
    volume_uuid: entry.volumeUuid ?? entry.volume_uuid,
    local_uid: entry.localUid ?? entry.local_uid,
    cloud_user: entry.cloudUser ?? entry.cloud_user,
    cloud_uid: entry.cloudUid ?? entry.cloud_uid,
    cloud_gid: entry.cloudGid ?? entry.cloud_gid,
    cloud_groups: entry.cloudGroups ?? entry.cloud_groups,
    user_id: entry.userId ?? entry.user_id,
    scope: entry.scope,
    updated_at: Date.now(),
  });
  if (!record) return false;
  const slotKey = cloudSessionBindingSlotKey(record.volume_uuid, record.local_uid);
  if (!slotKey) return false;
  const all = readAllBindings(storage);
  all[slotKey] = record;
  return writeAllBindings(storage, all);
}

export function loadCloudSessionBinding({ origin, volumeUuid, localUid }, storage = globalThis.localStorage) {
  const expectedOrigin = normalizeOrigin(origin);
  const slotKey = cloudSessionBindingSlotKey(volumeUuid, localUid);
  if (!expectedOrigin || !slotKey) return null;
  const all = readAllBindings(storage);
  const record = sanitizeBindingRecord(all[slotKey]);
  if (!record) return null;
  if (
    record.origin !== expectedOrigin
    || record.volume_uuid !== normalizePersistentVolumeUuid(volumeUuid)
    || record.local_uid !== localUid
  ) {
    return null;
  }
  return record;
}

export function clearCloudSessionBinding({ volumeUuid, localUid }, storage = globalThis.localStorage) {
  const slotKey = cloudSessionBindingSlotKey(volumeUuid, localUid);
  if (!slotKey) return false;
  const all = readAllBindings(storage);
  if (!Object.prototype.hasOwnProperty.call(all, slotKey)) return true;
  delete all[slotKey];
  return writeAllBindings(storage, all);
}

export function clearCloudSessionBindingsMatchingCloudIdentity(
  { cloudUid = null, userId = null } = {},
  storage = globalThis.localStorage,
) {
  const wantUid = typeof cloudUid === 'number' && Number.isInteger(cloudUid) && cloudUid >= 0 ? cloudUid : null;
  const wantUserId = typeof userId === 'string' && userId.trim() ? userId.trim() : null;
  if (wantUid === null && !wantUserId) return false;
  const all = readAllBindings(storage);
  let changed = false;
  for (const [key, value] of Object.entries(all)) {
    const matchesUid = wantUid !== null && value?.cloud_uid === wantUid;
    const matchesUserId = wantUserId !== null && value?.user_id === wantUserId;
    if (matchesUid || matchesUserId) {
      delete all[key];
      changed = true;
    }
  }
  return changed ? writeAllBindings(storage, all) : true;
}

export function clearAllCloudSessionBindings(storage = globalThis.localStorage) {
  if (!storage) return false;
  try {
    if (typeof storage.removeItem === 'function') {
      storage.removeItem(CLOUD_SESSION_BINDING_KEY);
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Restore a persisted per-(origin, volume_uuid, local_uid) Cloud session on local-root boot/reboot
 * when the browser still holds a matching live `os_session` cookie and Strict Volatile Mode is off.
 *
 * Returns `{ restored, alreadySignedIn?, reason?, status?, authStatus?, vault? }`.
 */
export async function restorePersistedCloudSession({
  origin,
  volumeUuid,
  currentCloudStatus,
  storage = globalThis.localStorage,
  online = typeof navigator === 'undefined' ? true : navigator.onLine !== false,
  isStrictVolatile = () => false,
  validateScope = scope => scope,
  getVaultStatus = null,
  getCloudStatus = null,
  fetchCloudAuthStatus,
  attachCloudKernel,
  restoreVault = null,
}) {
  if (isStrictVolatile()) {
    clearAllCloudSessionBindings(storage);
    return { restored: false, reason: 'strict_volatile' };
  }
  if (currentCloudStatus?.signed_in === true) {
    return { restored: false, alreadySignedIn: true, status: currentCloudStatus };
  }
  const localUid = typeof currentCloudStatus?.local_uid === 'number'
    && Number.isInteger(currentCloudStatus.local_uid)
    && currentCloudStatus.local_uid >= 0
    ? currentCloudStatus.local_uid
    : null;
  const cleanUuid = normalizePersistentVolumeUuid(volumeUuid);
  if (!cleanUuid || localUid === null) {
    return { restored: false, reason: 'non_persistent_or_unknown_local_user' };
  }
  const binding = loadCloudSessionBinding({ origin, volumeUuid: cleanUuid, localUid }, storage);
  if (!binding) {
    return { restored: false, reason: 'no_binding' };
  }
  if (!online) {
    return { restored: false, reason: 'offline', binding };
  }

  let startLockEpoch = null;
  if (typeof getVaultStatus === 'function') {
    const vaultBefore = await getVaultStatus().catch(() => null);
    if (typeof vaultBefore?.lockEpoch !== 'number') {
      return { restored: false, reason: 'vault_status_unavailable' };
    }
    startLockEpoch = vaultBefore.lockEpoch;
  }

  let authSt;
  try {
    authSt = await fetchCloudAuthStatus({ origin });
  } catch (err) {
    // Only clear binding on authoritative auth rejection; keep it when offline/unreachable.
    if (err?.status === 401 || err?.status === 403) {
      clearCloudSessionBinding({ volumeUuid: cleanUuid, localUid }, storage);
      return { restored: false, reason: 'session_rejected' };
    }
    return { restored: false, reason: 'network_error', binding };
  }

  const authUser = typeof (authSt?.cloud_user ?? authSt?.username) === 'string'
    ? String(authSt.cloud_user ?? authSt.username).trim()
    : '';
  const authUid = typeof authSt?.uid === 'number' && Number.isInteger(authSt.uid) && authSt.uid >= 0
    ? authSt.uid
    : null;
  const authUserId = typeof authSt?.user_id === 'string' ? authSt.user_id.trim() : '';

  const identityMatches = Boolean(
    authSt?.signed_in === true
    && authUid !== null
    && authUid === binding.cloud_uid
    && authUser === binding.cloud_user
    && (!binding.user_id || !authUserId || authUserId === binding.user_id),
  );
  if (!identityMatches) {
    clearCloudSessionBinding({ volumeUuid: cleanUuid, localUid }, storage);
    return { restored: false, reason: 'session_expired_or_mismatch' };
  }

  if (isStrictVolatile()) {
    clearAllCloudSessionBindings(storage);
    return { restored: false, reason: 'strict_volatile' };
  }
  if (typeof getVaultStatus === 'function') {
    const vaultNow = await getVaultStatus().catch(() => null);
    if (typeof vaultNow?.lockEpoch !== 'number' || vaultNow.lockEpoch !== startLockEpoch) {
      return { restored: false, reason: 'vault_locked_mid_restore' };
    }
  }
  if (typeof getCloudStatus === 'function') {
    const kernelNow = await getCloudStatus().catch(() => null);
    if (typeof kernelNow?.local_uid !== 'number' || kernelNow.local_uid !== localUid) {
      return { restored: false, reason: 'local_user_changed' };
    }
    if (kernelNow.signed_in === true) {
      return { restored: false, alreadySignedIn: true, status: kernelNow };
    }
  }

  let checkedScope;
  try {
    checkedScope = validateScope(binding.scope);
  } catch {
    clearCloudSessionBinding({ volumeUuid: cleanUuid, localUid }, storage);
    return { restored: false, reason: 'invalid_scope' };
  }

  const attached = await attachCloudKernel({
    cloudUser: authUser,
    cloudUid: authUid,
    cloudGid: typeof authSt.gid === 'number' && Number.isInteger(authSt.gid)
      ? authSt.gid
      : (binding.cloud_gid ?? authUid),
    cloudGroups: Array.isArray(authSt.groups) ? authSt.groups : binding.cloud_groups,
    scope: checkedScope,
  });
  if (!attached?.signed_in) {
    return { restored: false, reason: 'kernel_attach_failed', status: attached };
  }

  // Refresh stored user_id / groups if the server populated them.
  if (!isStrictVolatile()) {
    saveCloudSessionBinding({
      origin,
      volumeUuid: cleanUuid,
      localUid,
      cloudUser: authUser,
      cloudUid: authUid,
      cloudGid: typeof authSt.gid === 'number' && Number.isInteger(authSt.gid)
        ? authSt.gid
        : (binding.cloud_gid ?? authUid),
      cloudGroups: Array.isArray(authSt.groups) ? authSt.groups : binding.cloud_groups,
      userId: authUserId || binding.user_id || null,
      scope: checkedScope,
    }, storage);
  }

  let vault = null;
  if (
    typeof restoreVault === 'function'
    && authSt.keyless !== true
    && authUserId
    && authUserId.toLowerCase() !== 'guest'
  ) {
    vault = await restoreVault({
      origin,
      expectedUserId: authUserId,
      expectedCloudUser: authUser,
      expectedUid: authUid,
    }).catch(() => null);
  }

  return {
    restored: true,
    status: attached,
    authStatus: authSt,
    vault,
  };
}
