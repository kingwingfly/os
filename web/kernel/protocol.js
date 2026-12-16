import { asset, entryPath, releaseId } from '../release.js';
import {
  canonicalizeBootEntryOverride,
  isValidBareBlsEntryId,
  isValidBlsSourceSegment,
  parseCanonicalBootRoot,
  validateExplicitBootOverride,
} from './boot-target.js';
// The page's side of the client kernel's HostAdapter v2 protocol: one envelope, versioned, with
// an id for each request and one reply. Version mismatches return `EPROTONOSUPPORT` and surface
// an `os:protocol-mismatch` event without auto-reloading (docs/architecture/contract.md §2.10).
export const VERSION = 2;

let connection;
const portHooks = new Set();
let earlyBootMenuHotkey = false;
if (typeof globalThis.addEventListener === 'function') {
  const captureEarlyBootKey = e => {
    if (e.key === ' ' || e.code === 'Space' || e.key === 'Escape') {
      earlyBootMenuHotkey = true;
    }
  };
  globalThis.addEventListener('keydown', captureEarlyBootKey, { capture: true });
  globalThis.addEventListener('os:desktop-ready', () => {
    globalThis.removeEventListener('keydown', captureEarlyBootKey, { capture: true });
  }, { once: true });
}
export function onKernelPort(fn) {
  portHooks.add(fn);
  if (connection) {
    try { fn(connection); } catch { /* ignore hook failure */ }
  }
  return () => portHooks.delete(fn);
}

// This tab, as the kernel knows it (local instance label; never shared cross-tab).
export const tab = globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random()}`;
const holding = globalThis.navigator?.locks
  ? new Promise(held => {
    globalThis.navigator.locks.request(`tw-tab-${tab}`, () => { held(); return new Promise(() => {}); }).catch(() => held());
  })
  : Promise.resolve();

function emitProtocolMismatch(detail) {
  if (typeof globalThis.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
    globalThis.dispatchEvent(new CustomEvent('os:protocol-mismatch', { detail }));
  }
  // Surface a reload option without ever auto-reloading (docs/architecture/contract.md §2.10).
  if (typeof document !== 'undefined' && document.body && !document.querySelector('.protocol-mismatch-notice')) {
    const notice = document.createElement('aside');
    notice.className = 'protocol-mismatch-notice';
    notice.setAttribute('role', 'alert');
    const text = document.createElement('span');
    const boundary = detail?.boundary ?? 'protocol';
    const message = detail?.detail ?? 'Protocol version mismatch (EPROTONOSUPPORT). Local processes remain running; reload when ready.';
    text.textContent = `${boundary}: ${message} `;
    const reload = document.createElement('button');
    reload.type = 'button';
    reload.textContent = 'Reload';
    reload.addEventListener('click', () => globalThis.location?.reload());
    notice.append(text, reload);
    if (releaseId !== 'legacy' && globalThis.location) {
      const switchDefault = document.createElement('a');
      switchDefault.className = 'protocol-mismatch-default';
      const defaultPath = entryPath(globalThis.location.pathname) || '/';
      switchDefault.href = `${defaultPath}${globalThis.location.search}${globalThis.location.hash}`;
      switchDefault.textContent = ' Switch to default release';
      notice.append(' ', switchDefault);
    }
    (document.querySelector('.topbar') ?? document.body).after?.(notice);
    if (!notice.isConnected) document.body.prepend(notice);
  }
}

// Match parse_local_or_qualified_bls_id in crates/abi/src/boot.rs (R5-H21):
// bare `<name>.conf` canonicalizes strictly to `local:<name>.conf`, while
// `cloud:<tenant>/<volume_id>/<name>.conf` preserves distinct Cloud ESP origin.
export function canonicalizeBootEntryId(raw) {
  if (typeof raw !== 'string' || !raw || raw.length > 392 || /[\x00-\x1f\x7f\\]/.test(raw) || raw.includes('..')) return null;
  if (raw.startsWith('local:')) {
    const bare = raw.slice(6);
    return isValidBareBlsEntryId(bare) ? `local:${bare}` : null;
  }
  if (raw.startsWith('cloud:')) {
    const parts = raw.slice(6).split('/');
    if (parts.length !== 3) return null;
    const [tenant, vol, bare] = parts;
    return isValidBlsSourceSegment(tenant) && isValidBlsSourceSegment(vol) && isValidBareBlsEntryId(bare)
      ? `cloud:${tenant}/${vol}/${bare}` : null;
  }
  if (raw.includes(':')) return null;
  return isValidBareBlsEntryId(raw) ? `local:${raw}` : null;
}

// Phase 3 R4-H24 + R5-H21: Merge URL query parameters and one-shot `sessionStorage['os-boot-override']`
// while preserving provenance (`cmdlineFromUrl`, `bootEntryFromUrl`, `storedCmdlineOverride`),
// comparing canonical qualified BLS entry identities (`os-app.conf` === `local:os-app.conf`,
// distinct from `cloud:...`), preserving Cloud ESP source identity, and surfacing malformed
// explicit selections as typed `bootOverrideError` objects instead of silently dropping pins
// or falling back to unattended defaults.
export function readBootOverride({
  search = '',
  pathname = '/',
  sessionStorage = null,
  hotkey = false,
} = {}) {
  const qs = new URLSearchParams(search);
  const qEntryValues = qs.getAll('boot_entry');
  const hasQEntryParam = qEntryValues.length > 0;
  const qEntry = hasQEntryParam ? qEntryValues[0].trim() : null;
  const qCmdlineValues = qs.getAll('cmdline');
  const hasQCmdlineParam = qCmdlineValues.length > 0;
  const qCmdline = hasQCmdlineParam ? qCmdlineValues[0].trim() : null;
  const qBootMenu = qs.get('boot_menu') === '1' || qs.get('boot_menu') === 'true';
  let stored = null;
  let storedParseError = null;
  let sessionOpenMenu = false;
  let rawStored = null;
  try {
    rawStored = sessionStorage?.getItem('os-boot-override') ?? null;
    if (rawStored) {
      sessionStorage.removeItem('os-boot-override');
    }
    if (sessionStorage?.getItem('os-open-boot-menu') === '1') {
      sessionStorage.removeItem('os-open-boot-menu');
      sessionOpenMenu = true;
    }
  } catch { /* ignore storage errors */ }
  if (rawStored) {
    try {
      const parsed = JSON.parse(rawStored);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        stored = parsed;
      } else {
        storedParseError = {
          kind: 'not_bootable',
          errno: 'EINVAL',
          message: 'Invalid stored boot override payload.',
          detail: 'os-boot-override must be a JSON object.',
        };
      }
    } catch {
      storedParseError = {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Malformed stored boot override payload.',
        detail: 'os-boot-override contains invalid JSON.',
      };
    }
  }
  let bootOverrideError = null;
  let canonicalQEntry = null;
  if (hasQEntryParam) {
    const canonicalized = qEntryValues.map(v => canonicalizeBootEntryId(v.trim()));
    if (!canonicalized[0] || canonicalized.some(c => !c)) {
      const bad = qEntryValues.find((_v, idx) => !canonicalized[idx])?.trim() ?? '';
      bootOverrideError = {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Invalid Stage 0 boot entry identifier.',
        detail: bad ? `Invalid boot_entry query parameter '${bad}'.` : 'Empty boot_entry query parameter.',
        ...(bad ? { entry_id: bad } : {}),
      };
    } else if (new Set(canonicalized).size > 1) {
      bootOverrideError = {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Conflicting boot_entry query parameters.',
        detail: qEntryValues.map(v => v.trim()).join(', '),
        entry_id: canonicalized[0],
      };
    } else {
      canonicalQEntry = canonicalized[0];
    }
  }
  const hasStoredBootEntry = stored !== null
    && stored.bootEntry !== undefined
    && stored.bootEntry !== null
    && stored.bootEntry !== '';
  const storedBootEntry = typeof stored?.bootEntry === 'string' && stored.bootEntry.trim()
    ? stored.bootEntry.trim()
    : null;
  const canonicalStoredBootEntry = storedBootEntry ? canonicalizeBootEntryId(storedBootEntry) : null;
  const storedOverrideInfo = canonicalizeBootEntryOverride(stored?.bootEntryOverride);
  // Phase 3 R6-H17: When `stored.bootEntry` is absent on a preset-only stored selection,
  // derive canonical identity from validated `stored.bootEntryOverride` (`source` + `id`,
  // requiring any `qualified_id` to agree) before deciding whether `?boot_entry=` replaces it.
  const canonicalStoredEntry = hasStoredBootEntry
    ? canonicalStoredBootEntry
    : (storedOverrideInfo.valid ? storedOverrideInfo.canonical : null);
  const rawStoredOv = stored?.bootEntryOverride;
  const invalidOverrideMatchesQEntry = Boolean(
    canonicalQEntry
    && !hasStoredBootEntry
    && storedOverrideInfo.present
    && !storedOverrideInfo.valid
    && rawStoredOv
    && typeof rawStoredOv === 'object'
    && !Array.isArray(rawStoredOv)
    && (
      (typeof rawStoredOv.qualified_id === 'string' && canonicalizeBootEntryId(rawStoredOv.qualified_id.trim()) === canonicalQEntry)
      || (rawStoredOv.source?.kind === 'cloud' && typeof rawStoredOv.id === 'string'
        && canonicalizeBootEntryId(`cloud:${rawStoredOv.source.tenant}/${rawStoredOv.source.volume_id}/${rawStoredOv.id.trim()}`) === canonicalQEntry)
      || (rawStoredOv.source?.kind !== 'cloud' && typeof rawStoredOv.id === 'string'
        && canonicalizeBootEntryId(rawStoredOv.id.trim()) === canonicalQEntry)
    ),
  );
  const storedHasEntryMeta = Boolean(
    storedOverrideInfo.present
    || (stored?.cloudVolumeId !== undefined && stored?.cloudVolumeId !== null && stored?.cloudVolumeId !== '')
    || (stored?.cloudTenant !== undefined && stored?.cloudTenant !== null && stored?.cloudTenant !== '')
    || (stored?.cloudEspTenant !== undefined && stored?.cloudEspTenant !== null && stored?.cloudEspTenant !== '')
    || (stored?.cloudEspVolumeId !== undefined && stored?.cloudEspVolumeId !== null && stored?.cloudEspVolumeId !== '')
    || (stored?.cloudEspExpectedPublicRoot !== undefined && stored?.cloudEspExpectedPublicRoot !== null && stored?.cloudEspExpectedPublicRoot !== '')
    || (stored?.cloudImageRef !== undefined && stored?.cloudImageRef !== null)
    || (stored?.cloudCatalogId !== undefined && stored?.cloudCatalogId !== null && stored?.cloudCatalogId !== ''),
  );
  // If a URL `boot_entry` query param supersedes the stored target (comparing canonical
  // source-qualified identities so `os-app.conf` === `local:os-app.conf` while keeping
  // `cloud:...` strictly distinct) or is malformed, drop the stored target's entry-bound
  // override, cmdline, and Cloud pin metadata.
  const urlReplacedEntry = Boolean(
    hasQEntryParam && !invalidOverrideMatchesQEntry && (
      !canonicalQEntry
      || (canonicalStoredEntry && canonicalQEntry !== canonicalStoredEntry)
      || (!canonicalStoredEntry && (hasStoredBootEntry || storedHasEntryMeta))
    ),
  );
  let effectiveStored = urlReplacedEntry ? null : stored;
  if (!hasQEntryParam && !bootOverrideError) {
    if (storedParseError) {
      bootOverrideError = storedParseError;
      effectiveStored = null;
    } else if (hasStoredBootEntry && !canonicalStoredEntry) {
      bootOverrideError = {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Invalid stored boot entry identifier.',
        detail: storedBootEntry
          ? `Invalid stored Stage 0 boot entry identifier '${storedBootEntry}'.`
          : 'Malformed stored bootEntry field.',
        ...(storedBootEntry ? { entry_id: storedBootEntry } : {}),
      };
      effectiveStored = null;
    }
  }
  const bootEntry = hasQEntryParam ? canonicalQEntry : canonicalStoredBootEntry;
  const bootEntryFromUrl = Boolean(hasQEntryParam && canonicalQEntry);
  const rawStoredCmdline = effectiveStored?.cmdlineOverride;
  const hasRawStoredCmdline = rawStoredCmdline !== undefined && rawStoredCmdline !== null;
  const storedCmdline = typeof rawStoredCmdline === 'string' && rawStoredCmdline.trim()
    ? rawStoredCmdline.trim()
    : null;
  let validQCmdline = null;
  if (hasQCmdlineParam) {
    const trimmedList = qCmdlineValues.map(v => v.trim());
    if (trimmedList.some(v => !v)) {
      bootOverrideError ??= {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Empty cmdline query parameter.',
        detail: 'cmdline query parameter must be non-empty.',
        ...(bootEntry ? { entry_id: bootEntry } : {}),
      };
    } else if (new Set(trimmedList).size > 1) {
      bootOverrideError ??= {
        kind: 'not_bootable',
        errno: 'EINVAL',
        message: 'Conflicting cmdline query parameters.',
        detail: trimmedList.join(' | '),
        ...(bootEntry ? { entry_id: bootEntry } : {}),
      };
    } else {
      validQCmdline = qCmdline;
      const parsedQRoot = parseCanonicalBootRoot(validQCmdline);
      if (parsedQRoot.hasRoot && !parsedQRoot.valid) {
        bootOverrideError ??= {
          kind: 'not_bootable',
          errno: 'EINVAL',
          message: parsedQRoot.error,
          detail: validQCmdline,
          root_spec: parsedQRoot.root,
          ...(bootEntry ? { entry_id: bootEntry } : {}),
        };
      }
    }
  }
  // Phase 3 R6-M28: Reject non-string stored `cmdlineOverride` even when a URL `?cmdline=` is present
  // instead of silently coercing it to absent.
  if (!bootOverrideError && validQCmdline && hasRawStoredCmdline && typeof rawStoredCmdline !== 'string') {
    const errEntry = bootEntry ?? (storedOverrideInfo.valid ? storedOverrideInfo.canonical : null);
    bootOverrideError = {
      kind: 'not_bootable',
      errno: 'EINVAL',
      message: 'Invalid kernel command-line override.',
      detail: 'cmdlineOverride must be a string.',
      ...(errEntry ? { entry_id: errEntry } : {}),
    };
  }
  const cmdlineFromUrl = Boolean(validQCmdline);
  const cmdlineOverride = validQCmdline || storedCmdline;
  const bootEntryOverride = effectiveStored?.bootEntryOverride !== undefined && effectiveStored?.bootEntryOverride !== null
    ? effectiveStored.bootEntryOverride
    : null;
  const cloudVolumeId = typeof effectiveStored?.cloudVolumeId === 'string' && effectiveStored.cloudVolumeId
    ? effectiveStored.cloudVolumeId
    : null;
  const cloudTenant = typeof effectiveStored?.cloudTenant === 'string' && effectiveStored.cloudTenant
    ? effectiveStored.cloudTenant
    : null;
  const cloudEspTenant = typeof effectiveStored?.cloudEspTenant === 'string' && effectiveStored.cloudEspTenant.trim()
    ? effectiveStored.cloudEspTenant.trim()
    : null;
  const cloudEspVolumeId = typeof effectiveStored?.cloudEspVolumeId === 'string' && effectiveStored.cloudEspVolumeId.trim()
    ? effectiveStored.cloudEspVolumeId.trim()
    : null;
  const rawEspPin = effectiveStored?.cloudEspExpectedPublicRoot;
  const trimmedEspPin = typeof rawEspPin === 'string' ? rawEspPin.trim().toLowerCase() : '';
  const hasRawEspPin = rawEspPin !== undefined && rawEspPin !== null && rawEspPin !== '';
  const cloudEspExpectedPublicRoot = trimmedEspPin && /^[a-f0-9]{96}$/.test(trimmedEspPin)
    ? trimmedEspPin
    : null;
  const rawCloudImageRef = effectiveStored?.cloudImageRef;
  const hasRawCloudImageRef = rawCloudImageRef !== undefined && rawCloudImageRef !== null;
  const cloudImageRef = typeof rawCloudImageRef === 'string' && rawCloudImageRef.trim()
    ? rawCloudImageRef.trim()
    : null;
  const cloudCatalogId = typeof effectiveStored?.cloudCatalogId === 'string' && effectiveStored.cloudCatalogId
    ? effectiveStored.cloudCatalogId
    : null;
  if (!bootOverrideError) {
    bootOverrideError = validateExplicitBootOverride({
      ...(bootEntry ? { bootEntry } : {}),
      ...(bootEntryOverride !== null ? { bootEntryOverride } : {}),
      ...(validQCmdline ? { cmdlineOverride: validQCmdline } : (hasRawStoredCmdline ? { cmdlineOverride: rawStoredCmdline } : {})),
      ...(effectiveStored?.cloudEspTenant !== undefined && effectiveStored?.cloudEspTenant !== null && effectiveStored?.cloudEspTenant !== ''
        ? { cloudEspTenant: effectiveStored.cloudEspTenant }
        : {}),
      ...(effectiveStored?.cloudEspVolumeId !== undefined && effectiveStored?.cloudEspVolumeId !== null && effectiveStored?.cloudEspVolumeId !== ''
        ? { cloudEspVolumeId: effectiveStored.cloudEspVolumeId }
        : {}),
      ...(hasRawEspPin ? { cloudEspExpectedPublicRoot: rawEspPin } : {}),
      ...(hasRawCloudImageRef ? { cloudImageRef: rawCloudImageRef } : {}),
    });
  }
  const safeBootEntryOverride = bootEntryOverride && typeof bootEntryOverride === 'object' && !Array.isArray(bootEntryOverride)
    ? bootEntryOverride
    : null;
  const path = entryPath(pathname || '/');
  const supportsStage0Menu = path === '' || path === '/' || path === '/index.html';
  const forceBootMenu = Boolean(qBootMenu || sessionOpenMenu || (supportsStage0Menu && hotkey));
  if (!(bootEntry || safeBootEntryOverride || cmdlineOverride || bootOverrideError || forceBootMenu || supportsStage0Menu)) {
    return null;
  }
  return {
    ...(bootEntry ? { bootEntry } : {}),
    ...(bootEntryFromUrl ? { bootEntryFromUrl: true } : {}),
    ...(safeBootEntryOverride ? { bootEntryOverride: safeBootEntryOverride } : {}),
    ...(cmdlineOverride ? { cmdlineOverride } : {}),
    ...(cmdlineFromUrl ? { cmdlineFromUrl: true } : {}),
    ...(cmdlineFromUrl && storedCmdline ? { storedCmdlineOverride: storedCmdline } : {}),
    ...(cloudVolumeId ? { cloudVolumeId } : {}),
    ...(cloudTenant ? { cloudTenant } : {}),
    ...(cloudEspTenant ? { cloudEspTenant } : {}),
    ...(cloudEspVolumeId ? { cloudEspVolumeId } : {}),
    ...(cloudEspExpectedPublicRoot ? { cloudEspExpectedPublicRoot } : {}),
    ...(cloudImageRef ? { cloudImageRef } : {}),
    ...(cloudCatalogId ? { cloudCatalogId } : {}),
    ...(bootOverrideError ? { bootOverrideError } : {}),
    ...(forceBootMenu ? { forceBootMenu: true } : {}),
    ...(supportsStage0Menu ? { supportsStage0Menu: true } : {}),
  };
}

// The page's port to its dedicated client-kernel Worker.
const CLIENT_KERNEL_WORKER_V = typeof __OS_CLIENT_KERNEL_WORKER_V__ === 'string' && __OS_CLIENT_KERNEL_WORKER_V__
  ? `?v=${__OS_CLIENT_KERNEL_WORKER_V__}` : '';
export function kernelPort() {
  if (connection) return connection;
  const worker = new Worker(asset('/client-kernel.js') + CLIENT_KERNEL_WORKER_V);
  const port = worker;
  const pending = new Map();
  const listeners = new Map();
  let next = 0;
  // A kernel whose script failed to load or run answers nothing: what waits fails (EIO) rather
  // than hang the command that asked, and the next call starts the worker again.
  worker.onerror = event => {
    if (connection?.port === port) connection = undefined;
    const error = Object.assign(new Error(event?.message || 'the client kernel failed'), { errno: 'EIO' });
    for (const waiting of pending.values()) waiting.reject(error);
    pending.clear();
  };
  port.onmessage = ({ data }) => {
    if (data?.v !== VERSION) {
      if (data?.err?.errno === 'EPROTONOSUPPORT') {
        emitProtocolMismatch({ boundary: 'host-adapter', ...data.err });
        if (data.id != null) {
          const waiting = pending.get(data.id);
          if (waiting) {
            pending.delete(data.id);
            waiting.reject(Object.assign(new Error(data.err.detail ?? data.err.errno), data.err));
          }
        }
      }
      return;
    }
    if (data.id != null) {
      const waiting = pending.get(data.id);
      if (!waiting) return;
      pending.delete(data.id);
      if (data.err) {
        if (data.err.errno === 'EPROTONOSUPPORT') {
          emitProtocolMismatch({ boundary: 'host-adapter', ...data.err });
        }
        waiting.reject(Object.assign(new Error(data.err.detail ?? data.err.errno), data.err));
      } else waiting.resolve(data.ok);
      return;
    }
    if (data.type === 'event') {
      if (data.event === 'protocol-mismatch') emitProtocolMismatch(data.value);
      for (const listener of listeners.get(data.event) ?? []) listener(data.value);
      for (const listener of listeners.get('*') ?? []) listener(data);
    }
  };
  let pendingBootOverride = null;
  if (typeof globalThis.location !== 'undefined') {
    // Phase 3 R5-M25: Isolate throwing `globalThis.sessionStorage` getters so URL-only boot
    // controls (`?boot_menu=1`, `boot_entry`, `cmdline`, early hotkey) still work when storage
    // is blocked (e.g. strict iframe/privacy settings).
    let storage = null;
    try {
      storage = globalThis.sessionStorage ?? null;
    } catch {
      storage = null;
    }
    try {
      pendingBootOverride = readBootOverride({
        search: globalThis.location.search,
        pathname: globalThis.location.pathname || '/',
        sessionStorage: storage,
        hotkey: earlyBootMenuHotkey,
      });
    } catch { /* ignore */ }
  }
  // Each request says which tab asks, once the tab holds its lock.
  const request = (type, args = {}, transfer = []) => holding.then(() => new Promise((resolve, reject) => {
    const id = ++next;
    pending.set(id, { resolve, reject });
    const bootOverride = pendingBootOverride;
    pendingBootOverride = null;
    try { port.postMessage({ v: VERSION, id, type, args, tab, ...(bootOverride ? { bootOverride } : {}) }, transfer); }
    catch (error) { pending.delete(id); reject(error); }
  }));
  const hello = (versions = [VERSION], boundary = 'host-adapter') => holding.then(() => new Promise((resolve, reject) => {
    const id = ++next;
    pending.set(id, { resolve, reject });
    try { port.postMessage({ v: VERSION, id, type: 'hello', boundary, versions, tab }); }
    catch (error) { pending.delete(id); reject(error); }
  }));
  const on = (event, listener) => {
    if (!listeners.has(event)) listeners.set(event, new Set());
    listeners.get(event).add(listener);
    return () => listeners.get(event).delete(listener);
  };
  connection = { request, hello, on, port };
  for (const hook of portHooks) {
    try { hook(connection); } catch { /* ignore hook failure */ }
  }
  return connection;
}

export async function hostAdapterHello(versions = [VERSION], boundary = 'host-adapter') {
  return kernelPort().hello(versions, boundary);
}

// One call, its value: an error the kernel refused with is thrown with its errno.
export async function kernelCall(type, args, transfer) {
  return kernelPort().request(type, args, transfer);
}

// Vault custody RPCs: the 96-byte UserSecretBundle is generated, unwrapped, verified, and
// reload-wrapped strictly inside the dedicated client-kernel Worker (`web/kernel/vault-host.js`).
// Plaintext vault seeds NEVER cross to or from the main page (Codex H4).
export async function vaultStatus(port = kernelPort()) {
  return port.request('vault_status', {});
}

export async function vaultLock(port = kernelPort()) {
  return port.request('vault_lock', {});
}
