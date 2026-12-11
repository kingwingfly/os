// Persisted local Boot Profile store (`os-boot-profile-v1`, Contract §1, §2.1, §2.15; #56 L3c).
//
// Zero network requests: stores the browser profile's Stage 0 -> Stage 1 boot configuration
// in IndexedDB (`{ durability: "strict" }`), injected read-only (`0444`) into Stage 1 initramfs
// at `/run/os/boot-profile.json`.

import { openStrictWriteTransaction } from './fs-store.js';

export const BOOT_PROFILE_DB_NAME = 'os-boot-profile-v1';
export const BOOT_PROFILE_DB_VERSION = 1;
export const BOOT_PROFILE_STORE = 'profile';
export const BOOT_PROFILE_KEY = 'default';
export const BOOT_PROFILE_VERSION = 1;

const HEX96 = /^[a-f0-9]{96}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const VALID_WRITER_MODES = new Set(['fork_on_busy', 'exclusive']);
const POSIX_ACCOUNT_RE = /^[a-z][a-z0-9_-]{0,31}$/;
// Must match `abi::homed::HOMED_RESERVED_NAMES` & `HOMED_RESERVED_PREFIXES` (`crates/abi/src/homed.rs`).
const HOMED_RESERVED_NAMES = new Set([
  'root',
  'nobody',
  'exportd',
  'wheel',
  'nogroup',
  'guest',
  'admin',
  'administrator',
  'system',
  'sysadmin',
  'operator',
  'official',
  'support',
  'security',
  'daemon',
  'bin',
  'sys',
  'sync',
  'mail',
  'www-data',
  'sshd',
]);
const HOMED_RESERVED_PREFIXES = ['root-', 'guest-', 'systemd-'];

/**
 * Returns `true` when `name` is a valid non-reserved POSIX `homed` username
 * (`[a-z][a-z0-9_-]{0,31}`), matching `abi::homed::valid_homed_username`.
 */
export function isValidHomedUsername(name) {
  if (typeof name !== 'string' || !POSIX_ACCOUNT_RE.test(name)) return false;
  if (HOMED_RESERVED_NAMES.has(name)) return false;
  return !HOMED_RESERVED_PREFIXES.some(prefix => name.startsWith(prefix));
}

/**
 * Returns `true` when `name` is accepted as `BootProfile.default_user`:
 * `'root'` (local bootstrap) or any valid non-reserved POSIX `homed` username.
 */
export function isValidDefaultUser(name) {
  return name === 'root' || isValidHomedUsername(name);
}

/**
 * Returns the default standalone offline boot profile:
 * local `os-cowfs` root volume (`volume_uuid: null` until first boot mints & persists one),
 * `fork_on_busy` second-tab O(1) persistent fork mode, and passwordless local `root` bootstrap.
 */
export function defaultBootProfile() {
  return {
    version: BOOT_PROFILE_VERSION,
    root: {
      cow_fs: {
        volume_uuid: null,
        writer_mode: 'fork_on_busy',
      },
    },
    default_user: 'root',
    generation: null,
    recovery: false,
  };
}

/**
 * Extract a newly provisioned `cow_fs` root transition (`{ volumeUuid, writerMode }`) returned
 * by Stage 1 when `previousProfile` had no persisted `cow_fs.volume_uuid` — including when a
 * locked writable `UUID=auto` UKI converts an `ephemeral`, `snapshot`, or `cloud_opt_in` profile
 * into `cow_fs` (Phase 3 R4-H19). Returns `null` on failure/recovery stages or unchanged roots.
 */
export function provisionedCowfsTransition(previousProfile, bootStatus) {
  if (!bootStatus || typeof bootStatus !== 'object') return null;
  if (bootStatus.stage === 'stage1_recovery' || bootStatus.stage === 'stage0_menu') return null;
  if (previousProfile?.root?.cow_fs?.volume_uuid) return null;
  const returned = bootStatus.boot_profile?.root?.cow_fs;
  if (!returned || typeof returned !== 'object') return null;
  const volumeUuid = typeof returned.volume_uuid === 'string' && returned.volume_uuid.trim()
    ? returned.volume_uuid
    : null;
  if (!volumeUuid || volumeUuid.includes('\0') || volumeUuid.includes('/')) return null;
  const writerMode = VALID_WRITER_MODES.has(returned.writer_mode)
    ? returned.writer_mode
    : 'fork_on_busy';
  return { volumeUuid, writerMode };
}

/**
 * Validate and normalize a BootProfile matching `crates/client-kernel/src/boot_stage.rs`.
 */
export function validateBootProfile(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Boot profile must be an object.');
  }
  const version = input.version ?? BOOT_PROFILE_VERSION;
  if (version !== BOOT_PROFILE_VERSION) {
    throw Object.assign(new Error(`Unsupported boot profile version: ${version}`), { errno: 'EPROTONOSUPPORT' });
  }
  const rawRoot = input.root;
  let root;
  if (rawRoot === 'ephemeral') {
    root = 'ephemeral';
  } else if (!rawRoot || typeof rawRoot !== 'object' || Array.isArray(rawRoot)) {
    throw new Error('Boot profile missing root specification.');
  } else if ('cow_fs' in rawRoot) {
    const spec = rawRoot.cow_fs;
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error('Invalid cow_fs root specification.');
    }
    const volumeUuid = spec.volume_uuid ?? null;
    if (volumeUuid !== null && (typeof volumeUuid !== 'string' || !volumeUuid.trim() || volumeUuid.includes('\0') || volumeUuid.includes('/'))) {
      throw new Error('Invalid cow_fs volume_uuid.');
    }
    const writerMode = spec.writer_mode ?? 'fork_on_busy';
    if (!VALID_WRITER_MODES.has(writerMode)) {
      throw new Error(`Invalid cow_fs writer_mode: ${writerMode}`);
    }
    root = {
      cow_fs: {
        volume_uuid: volumeUuid,
        writer_mode: writerMode,
      },
    };
  } else if ('snapshot' in rawRoot) {
    const spec = rawRoot.snapshot;
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error('Invalid snapshot root specification.');
    }
    const volumeUuid = spec.volume_uuid;
    const snapshot = spec.snapshot;
    if (typeof volumeUuid !== 'string' || !volumeUuid.trim() || volumeUuid.length > 128 || volumeUuid.includes('\0') || volumeUuid.includes('/')) {
      throw new Error('Invalid snapshot root volume_uuid.');
    }
    if (typeof snapshot !== 'string' || !snapshot.trim() || snapshot.length > 128 || snapshot.includes('\0') || snapshot.includes('/')) {
      throw new Error('Invalid snapshot root snapshot name.');
    }
    root = {
      snapshot: {
        volume_uuid: volumeUuid,
        snapshot,
      },
    };
  } else if ('ephemeral' in rawRoot) {
    const spec = rawRoot.ephemeral;
    if (spec !== null && spec !== true && (typeof spec !== 'object' || Array.isArray(spec))) {
      throw new Error('Invalid ephemeral root specification.');
    }
    root = 'ephemeral';
  } else if ('cloud_opt_in' in rawRoot) {
    const spec = rawRoot.cloud_opt_in;
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error('Invalid cloud_opt_in root specification.');
    }
    const subpath = spec.subpath ?? null;
    if (subpath !== null && (typeof subpath !== 'string' || subpath.includes('\0'))) {
      throw new Error('Invalid cloud_opt_in subpath.');
    }
    root = { cloud_opt_in: { subpath } };
  } else {
    throw new Error('Unknown boot profile root kind.');
  }

  const defaultUser = input.default_user ?? 'root';
  if (!isValidDefaultUser(defaultUser)) {
    throw new Error(`Invalid default_user: ${defaultUser}`);
  }
  const generation = input.generation ?? null;
  if (generation !== null) {
    if (typeof generation === 'string' && HEX64.test(generation)) {
      throw Object.assign(
        new Error('Legacy pre-PQC pinned generation (SHA-256) detected in boot profile. Reset legacy profile in Stage 0 recovery.'),
        { errno: 'EPROTONOSUPPORT', legacyProfile: true, legacyReason: 'legacy_pinned_generation' },
      );
    }
    if (typeof generation !== 'string' || !HEX96.test(generation)) {
      throw new Error('Invalid pinned Release v3 generation digest.');
    }
  }
  const recovery = Boolean(input.recovery);

  return {
    version: BOOT_PROFILE_VERSION,
    root,
    default_user: defaultUser,
    generation,
    recovery,
  };
}

function storedBootProfile(raw) {
  if (raw === undefined) return defaultBootProfile();
  if (raw?.version !== BOOT_PROFILE_VERSION) {
    throw Object.assign(new Error(`Unsupported boot profile version: ${raw?.version}`), { errno: 'EPROTONOSUPPORT' });
  }
  return validateBootProfile(raw);
}

function openProfileDb(idbFactory, dbName) {
  if (!idbFactory || typeof idbFactory.open !== 'function') {
    throw new Error('IndexedDB is unavailable for boot profile storage.');
  }
  return new Promise((resolve, reject) => {
    const req = idbFactory.open(dbName, BOOT_PROFILE_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(BOOT_PROFILE_STORE)) {
        db.createObjectStore(BOOT_PROFILE_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open boot profile IndexedDB.'));
    req.onblocked = () => reject(new Error('Boot profile IndexedDB open blocked.'));
  });
}

/**
 * Creates a zero-network persisted Boot Profile store backed by `os-boot-profile-v1` IndexedDB.
 *
 * @param {object} [options]
 * @param {string} [options.dbName] Override IndexedDB database name (default `'os-boot-profile-v1'`)
 * @param {IDBFactory} [options.idb] Override `indexedDB` (for Node.js unit tests)
 */
export function createBootProfileStore(options = {}) {
  const dbName = options.dbName ?? BOOT_PROFILE_DB_NAME;
  const idbFactory = options.idb ?? globalThis.indexedDB;

  async function load() {
    const db = await openProfileDb(idbFactory, dbName);
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(BOOT_PROFILE_STORE, 'readonly');
        const req = tx.objectStore(BOOT_PROFILE_STORE).get(BOOT_PROFILE_KEY);
        req.onsuccess = () => {
          try {
            resolve(storedBootProfile(req.result));
          } catch (err) {
            reject(err);
            try { tx.abort(); } catch {}
          }
        };
        req.onerror = () => reject(req.error ?? new Error('Failed to read boot profile.'));
      });
    } finally {
      db.close();
    }
  }

  async function save(profile) {
    const normalized = validateBootProfile(profile);
    return update(() => normalized);
  }

  async function update(mutator) {
    const db = await openProfileDb(idbFactory, dbName);
    try {
      let next;
      await new Promise((resolve, reject) => {
        const tx = openStrictWriteTransaction(db, BOOT_PROFILE_STORE);
        const store = tx.objectStore(BOOT_PROFILE_STORE);
        const getReq = store.get(BOOT_PROFILE_KEY);
        getReq.onsuccess = () => {
          try {
            const current = storedBootProfile(getReq.result);
            next = validateBootProfile(mutator(structuredClone(current)));
            store.put(next, BOOT_PROFILE_KEY);
          } catch (err) {
            reject(err);
            try { tx.abort(); } catch {}
          }
        };
        getReq.onerror = () => reject(getReq.error ?? new Error('Failed to read boot profile for update.'));
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to update boot profile.'));
        tx.onabort = () => reject(tx.error ?? new Error('Boot profile update aborted.'));
      });
      return next;
    } finally {
      db.close();
    }
  }

  async function setVolumeUuid(volumeUuid) {
    return update(profile => {
      if (!profile.root || typeof profile.root !== 'object' || !profile.root.cow_fs) {
        profile.root = { cow_fs: { volume_uuid: volumeUuid, writer_mode: 'fork_on_busy' } };
      } else {
        profile.root.cow_fs.volume_uuid = volumeUuid;
      }
      return profile;
    });
  }

  /**
   * Atomically claim the initial default `cow_fs.volume_uuid` when unset (compare-and-set
   * serialized across tabs via Web Locks + strict IDB transaction, Codex Finding #11).
   * Returns `{ won: true, volumeUuid: candidateUuid, profile }` if this caller installed the
   * profile UUID, or `{ won: false, volumeUuid: existingUuid, profile }` if another tab won first.
   */
  async function claimVolumeUuid(candidateUuid, { locked = false, writerMode } = {}) {
    if (typeof candidateUuid !== 'string' || !candidateUuid.trim() || candidateUuid.includes('\0') || candidateUuid.includes('/')) {
      throw new Error('Invalid candidate volume_uuid.');
    }
    const hasWriterMode = writerMode !== undefined && writerMode !== null;
    if (hasWriterMode && !VALID_WRITER_MODES.has(writerMode)) {
      throw new Error(`Invalid cow_fs writer_mode: ${writerMode}`);
    }
    const runCas = async () => {
      const db = await openProfileDb(idbFactory, dbName);
      try {
        let won = false;
        let resolvedUuid = candidateUuid;
        let resolvedProfile = null;
        await new Promise((resolve, reject) => {
          const tx = openStrictWriteTransaction(db, BOOT_PROFILE_STORE);
          const store = tx.objectStore(BOOT_PROFILE_STORE);
          const getReq = store.get(BOOT_PROFILE_KEY);
          getReq.onsuccess = () => {
            try {
              const current = storedBootProfile(getReq.result);
              const existing = current.root?.cow_fs?.volume_uuid ?? null;
              if (existing) {
                won = existing === candidateUuid;
                resolvedUuid = existing;
                resolvedProfile = current;
                return;
              }
              const next = structuredClone(current);
              if (!next.root || typeof next.root !== 'object' || !next.root.cow_fs) {
                next.root = {
                  cow_fs: {
                    volume_uuid: candidateUuid,
                    writer_mode: hasWriterMode ? writerMode : 'fork_on_busy',
                  },
                };
              } else {
                next.root.cow_fs.volume_uuid = candidateUuid;
                if (hasWriterMode) {
                  next.root.cow_fs.writer_mode = writerMode;
                }
              }
              resolvedProfile = validateBootProfile(next);
              resolvedUuid = candidateUuid;
              won = true;
              store.put(resolvedProfile, BOOT_PROFILE_KEY);
            } catch (err) {
              reject(err);
              try { tx.abort(); } catch {}
            }
          };
          getReq.onerror = () => reject(getReq.error ?? new Error('Failed to read boot profile for claim.'));
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error ?? new Error('Failed to claim boot profile volume UUID.'));
          tx.onabort = () => reject(tx.error ?? new Error('Boot profile volume UUID claim aborted.'));
        });
        return { won, volumeUuid: resolvedUuid, profile: resolvedProfile };
      } finally {
        db.close();
      }
    };
    if (locked) return runCas();
    const locksApi = options.locks ?? globalThis.navigator?.locks;
    if (locksApi && typeof locksApi.request === 'function') {
      return locksApi.request(`os-boot-profile-provision:${dbName}`, { mode: 'exclusive' }, runCas);
    }
    return runCas();
  }

  /**
   * Run a first-boot provisioning callback serialized across concurrent tabs on this profile
   * (Codex Finding #11) so only one tab formats & persists the initial default root UUID.
   */
  async function withProvisionLock(fn) {
    const locksApi = options.locks ?? globalThis.navigator?.locks;
    if (locksApi && typeof locksApi.request === 'function') {
      return locksApi.request(`os-boot-profile-provision:${dbName}`, { mode: 'exclusive' }, fn);
    }
    return fn();
  }

  async function setWriterMode(writerMode) {
    return update(profile => {
      if (!profile.root.cow_fs) {
        profile.root = { cow_fs: { volume_uuid: null, writer_mode: writerMode } };
      } else {
        profile.root.cow_fs.writer_mode = writerMode;
      }
      return profile;
    });
  }

  async function setDefaultUser(defaultUser) {
    return update(profile => {
      profile.default_user = defaultUser;
      return profile;
    });
  }

  async function setGeneration(generation) {
    return update(profile => {
      profile.generation = generation;
      return profile;
    });
  }

  async function setRecovery(recovery) {
    return update(profile => {
      profile.recovery = Boolean(recovery);
      return profile;
    });
  }

  async function resetLegacyGeneration() {
    const db = await openProfileDb(idbFactory, dbName);
    try {
      let next;
      await new Promise((resolve, reject) => {
        const tx = openStrictWriteTransaction(db, BOOT_PROFILE_STORE);
        const store = tx.objectStore(BOOT_PROFILE_STORE);
        const getReq = store.get(BOOT_PROFILE_KEY);
        getReq.onsuccess = () => {
          try {
            const raw = getReq.result;
            if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
              const candidate = structuredClone(raw);
              candidate.version = BOOT_PROFILE_VERSION;
              candidate.generation = null;
              candidate.recovery = false;
              try {
                next = validateBootProfile(candidate);
              } catch {
                next = defaultBootProfile();
              }
            } else {
              next = defaultBootProfile();
            }
            store.put(next, BOOT_PROFILE_KEY);
          } catch (err) {
            reject(err);
            try { tx.abort(); } catch {}
          }
        };
        getReq.onerror = () => reject(getReq.error ?? new Error('Failed to read boot profile for legacy reset.'));
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to reset legacy boot profile.'));
        tx.onabort = () => reject(tx.error ?? new Error('Legacy boot profile reset aborted.'));
      });
      return next;
    } finally {
      db.close();
    }
  }

  async function reset() {
    const db = await openProfileDb(idbFactory, dbName);
    try {
      const fresh = defaultBootProfile();
      await new Promise((resolve, reject) => {
        const tx = openStrictWriteTransaction(db, BOOT_PROFILE_STORE);
        tx.objectStore(BOOT_PROFILE_STORE).put(fresh, BOOT_PROFILE_KEY);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('Failed to reset boot profile.'));
        tx.onabort = () => reject(tx.error ?? new Error('Boot profile reset aborted.'));
      });
      return fresh;
    } finally {
      db.close();
    }
  }

  return {
    dbName,
    load,
    save,
    update,
    setVolumeUuid,
    claimVolumeUuid,
    withProvisionLock,
    setWriterMode,
    setDefaultUser,
    setGeneration,
    setRecovery,
    resetLegacyGeneration,
    reset,
  };
}
