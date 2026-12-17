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
const MAX_BINDINGS = 16;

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
