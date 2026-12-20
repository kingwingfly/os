import {
  bootCloudScope,
  bootVolumeOptions,
  findBootSysroot,
  isBootOverrideRootReplaced,
  matchesBootScope,
  mergeCloudEspBootScope,
  parseBootCmdline,
  parseCloudQualifiedBootEntryId,
  validateExplicitBootOverride,
  validStage0Scope,
} from '../boot-target.js';
import {
  asset as releaseAsset,
  authenticateOnlineReleaseV3,
  decodeBase64UrlStrict,
  isLegacyProfileError,
  loadPqcVerify,
  releaseId,
  verifyReleaseArtifactsAgainstTrust,
} from '../../release.js';
import { parseStrictJsonText, sha384Hex } from '../release-core.js';
import {
  dispatchStage0MultiKernel,
  entryQualifiedId as stage0EntryQualifiedId,
  fallbackAfterStage1BootFailure,
  isBootStateEntryBlessed,
} from '../stage0-dispatch.js';
import { createBootProfileStore, provisionedCowfsTransition } from '../boot-profile.js';
import { createCowfsStore } from '../cowfs-store.js';
import { createKernelRemoteSyncHandler, createVaultHost } from '../vault-host.js';
import { readKernelBootStatus } from '../stage1-boot.js';

export function initBoot(kernelCtx) {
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
kernelCtx.cloudEspEpoch = 0;
// Phase 3 R3 H14: Track every kernel `cloud_sign_in` sequence & intent so a stale
// `stage0_load_cloud_esp` sign-in rolls back its own transient session without tearing
// down a newer legitimate sign-in.
kernelCtx.kernelCloudSignInSeq = 0;
kernelCtx.lastKernelCloudSignInUid = null;
kernelCtx.lastKernelCloudSignInScope = null;
// Track whether the latest kernel Cloud sign-in was an automatic/narrow Stage 0 boot or
// Cloud-ESP probe scope so falling back to a purely local OS boot never traps the user
// in a locked-down read-only Stage 0 Cloud session.
kernelCtx.stage0TransientBootSignInSeq = 0;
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
  kernelCtx.cloudEspEpoch += 1;
  stage0CloudEsps.clear();
  if (kernelCtx.stage0PausedState) {
    kernelCtx.stage0PausedState = { ...kernelCtx.stage0PausedState, cloudEntries: [] };
  }
  return kernelCtx.cloudEspEpoch;
}
const handleRemoteVaultSync = createKernelRemoteSyncHandler({
  getCloudStatus: () => (kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null),
  serially: kernelCtx.serially,
  driveCloudOnlineTarget: kernelCtx.driveCloudOnlineTarget,
  cloudSignOut: () => {
    kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: true });
    return kernelCtx.kernel?.cloud_sign_out?.();
  },
  notifyPage: value => {
    kernelCtx.broadcast({
      v: kernelCtx.VERSION,
      type: 'event',
      event: 'vault-session-invalidated',
      value,
    });
  },
});
function clearKernelVolumeKeyMaterial() {
  try { kernelCtx.kernel?.clear_volume_key_material?.(); } catch {}
  try { globalThis.wasm_bindgen?.clear_volume_key_material?.(); } catch {}
}
async function unlockKernelSameIdentityVolumeMounts() {
  try {
    if (typeof kernelCtx.kernel?.unlock_same_identity_mounts === 'function') {
      return await kernelCtx.kernel.unlock_same_identity_mounts();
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
    try { return kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null; } catch { return null; }
  },
  getCloudAuthHeaders: async ({ kind, pid, expectedUid, volumeId, forceRefresh }) => {
    if (!kernelCtx.kernel || typeof kernelCtx.kernel.cloud_mint_portal_auth !== 'function') {
      throw Object.assign(new Error('Kernel portal auth bridge is unavailable.'), { errno: 'ENOSYS' });
    }
    const raw = await kernelCtx.kernel.cloud_mint_portal_auth(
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
      release: minted.ephemeral && typeof kernelCtx.kernel?.cloud_release_portal_token === 'function'
        ? async () => {
            try { await kernelCtx.kernel.cloud_release_portal_token(minted.token); } catch {}
          }
        : undefined,
    };
  },
  onVaultLocked: () => {
    // Wave E: Synchronously drop & zeroize cached remote volume DEKs and keyrings in client-kernel
    // whenever the vault locks, logs out, switches users, rotates identity, or powers off.
    clearKernelVolumeKeyMaterial();
    clearStage0CloudEsps();
    kernelCtx.stage1CrypttabBroker.cancelAll('vault_locked');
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
function stage0CloudStatus() {
  try { return JSON.parse(kernelCtx.kernel.cloud_status()); } catch { return null; }
}
function waitForStage0Choice(state) {
  kernelCtx.currentBootStage = 'stage0_menu';
  kernelCtx.stage0BootInFlight = false;
  kernelCtx.stage0PausedState = {
    ...state,
    cloudEntries: getCachedCloudEspEntries(),
    cloudSignedIn: stage0CloudStatus()?.signed_in === true,
  };
  const choice = new Promise((resolve, reject) => { kernelCtx.stage0SelectionWait = { resolve, reject }; });
  kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'stage0-menu', value: kernelCtx.stage0PausedState });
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
      kernelCtx.kernelCloudSignInSeq += 1;
      kernelCtx.stage0TransientBootSignInSeq = kernelCtx.kernelCloudSignInSeq;
      kernelCtx.lastKernelCloudSignInUid = nextUid;
      kernelCtx.lastKernelCloudSignInScope = scope;
      await kernelCtx.kernel.cloud_sign_in(
        nextUser,
        nextUid,
        Number(ctx.gid ?? ctx.uid),
        JSON.stringify(Array.isArray(ctx.groups) ? ctx.groups : []),
        JSON.stringify(scope),
      );
    } catch (err) {
      return { failure: { kind: 'cloud_auth_required', message: `Cloud sign-in failed: ${kernelCtx.failure(err).detail}` } };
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
  if (!kernelCtx.kernel) {
    trustSyncPending = true;
    return null;
  }
  if (trustSyncInFlight) {
    trustSyncPending = true;
    return trustSyncInFlight;
  }
  const failClosedKernelTrust = () => {
    if (kernelCtx.kernel && typeof kernelCtx.kernel.clear_trust === 'function') {
      kernelCtx.kernel.clear_trust();
    } else if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
      kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
    }
    if (kernelCtx.bootOptsCached) {
      kernelCtx.bootOptsCached = {
        ...kernelCtx.bootOptsCached,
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
        const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
        kernelCtx.offlineInstaller ??= createOfflineInstaller();
        const st = await kernelCtx.offlineInstaller.getState();
        if (!st?.trustRoot?.rawTrustB64) {
          failClosedKernelTrust();
          latestSyncedTrustJson = null;
          continue;
        }
        const committedTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
          decodeBase64UrlStrict(st.trustRoot.rawTrustB64),
        );
        if (kernelCtx.kernel && typeof kernelCtx.kernel.set_trust === 'function') {
          kernelCtx.kernel.set_trust(committedTrustJson);
        }
        if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
          kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
        }
        if (kernelCtx.bootOptsCached) {
          kernelCtx.bootOptsCached = {
            ...kernelCtx.bootOptsCached,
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
            if (trustSyncPending && kernelCtx.kernel) {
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
      if (kernelCtx.kernel) {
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
  const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
  kernelCtx.offlineInstaller ??= createOfflineInstaller();
  const targetReleaseId = kernelCtx.bootedOfflineReleaseId ?? (releaseId !== 'legacy' ? releaseId : null);
  const decodeRawTrust = rawB64 => new TextDecoder('utf-8', { fatal: true }).decode(
    decodeBase64UrlStrict(rawB64),
  );

  for (let attempt = 0; attempt < 3; attempt += 1) {
    const st = await kernelCtx.offlineInstaller.getState();

    if (targetReleaseId && st?.generations?.[targetReleaseId]) {
      const beforeRawB64 = st?.trustRoot?.rawTrustB64 ?? null;
      const verified = await kernelCtx.offlineInstaller.verifyInstalledOffline(targetReleaseId, {
        verifyAllBlobs: false,
        verifyCache: false,
      });
      // B3/H1: Re-read committed IDB trust head AFTER async verification so we NEVER overwrite
      // a newer committed IDB trust head/floor with an older trust!
      const afterSt = await kernelCtx.offlineInstaller.getState();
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
      kernelCtx.bootOptsCached = {
        ...(kernelCtx.bootOptsCached ?? {}),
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
        kernelCtx.bootOptsCached.initramfs = verified.imagesRaw?.[1] ?? JSON.stringify(verified.images.initramfs);
        kernelCtx.bootOptsCached.executeStage1Init = true;
      }
      if (verified.images?.root_template) {
        kernelCtx.bootOptsCached.rootTemplate = verified.imagesRaw?.[2] ?? JSON.stringify(verified.images.root_template);
      }
      if (verified.images?.base) {
        kernelCtx.bootOptsCached.baseImage = verified.imagesRaw?.[3] ?? JSON.stringify(verified.images.base);
        kernelCtx.bootOptsCached.extensionImages = verified.imagesRaw
          ? verified.imagesRaw.slice(4)
          : [...(verified.images.sysext ?? []), ...(verified.images.confext ?? [])].map(img => JSON.stringify(img));
      }
      if (kernelCtx.kernel && typeof kernelCtx.kernel.set_trust === 'function') {
        kernelCtx.kernel.set_trust(verified.trustText);
      }
      if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
        kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
      }
      return;
    }

    if (st?.trustRoot?.rawTrustB64) {
      const beforeRawB64 = st.trustRoot.rawTrustB64;
      const latestTrustText = decodeRawTrust(beforeRawB64);
      if (targetReleaseId && kernelCtx.bootOptsCached?.releaseJson && kernelCtx.bootOptsCached?.releaseSig) {
        const verified = await verifyReleaseArtifactsAgainstTrust({
          releaseId: targetReleaseId,
          releaseText: kernelCtx.bootOptsCached.releaseJson,
          releaseSigText: kernelCtx.bootOptsCached.releaseSig,
          kernelText: kernelCtx.bootOptsCached.kernelJson ?? null,
          kernelSigText: kernelCtx.bootOptsCached.kernelSig ?? null,
          initramfsDescText: kernelCtx.bootOptsCached.initramfsDescJson ?? null,
          initramfsSigText: kernelCtx.bootOptsCached.initramfsSig ?? null,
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
        const afterSt = await kernelCtx.offlineInstaller.getState();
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
        kernelCtx.bootOptsCached = {
          ...(kernelCtx.bootOptsCached ?? {}),
          trustJson: latestTrustText,
          allowUnsignedKernel: false,
        };
        if (kernelCtx.kernel && typeof kernelCtx.kernel.set_trust === 'function') {
          kernelCtx.kernel.set_trust(latestTrustText);
        }
        if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
          kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
        }
        return;
      }
      // Anchored trust root exists in IDB, so unsigned legacy/dev reboot is strictly disallowed!
      if (kernelCtx.bootOptsCached) {
        kernelCtx.bootOptsCached.trustJson = latestTrustText;
        kernelCtx.bootOptsCached.allowUnsignedKernel = false;
      }
      if (kernelCtx.kernel && typeof kernelCtx.kernel.set_trust === 'function') {
        kernelCtx.kernel.set_trust(latestTrustText);
      }
      if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
        kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
      }
      throw new Error('Cannot reboot unverified release when an anchored publisher trust root is present.');
    }

    return;
  }

  throw new Error('Committed publisher trust root changed concurrently during reboot verification.');
}
function boot(bootOverride = null) {
  if (kernelCtx.starting) return kernelCtx.starting;
  if (bootOverride && kernelCtx.queuedBootOverride && typeof bootOverride === 'object' && typeof kernelCtx.queuedBootOverride === 'object') {
    const overwroteCmdline = Object.prototype.hasOwnProperty.call(bootOverride, 'cmdlineOverride');
    bootOverride = {
      ...kernelCtx.queuedBootOverride,
      ...bootOverride,
      ...(overwroteCmdline && bootOverride.cmdlineFromUrl !== true
        ? { cmdlineFromUrl: false, storedCmdlineOverride: undefined }
        : {}),
      forceBootMenu: Boolean(kernelCtx.queuedBootOverride.forceBootMenu || bootOverride.forceBootMenu),
    };
  } else {
    bootOverride = bootOverride ?? kernelCtx.queuedBootOverride;
  }
  kernelCtx.queuedBootOverride = null;
  kernelCtx.pendingRebootBootMenu = false;
  let pendingChoice = null;
  kernelCtx.currentBootStage = 'stage0';
  kernelCtx.lastBootRes = null;
  kernelCtx.stage0CachedProfile = null;
  kernelCtx.starting = Promise.resolve().then(async () => {
    // H3: Subscribe to cross-tab trust-rotation broadcasts BEFORE reading trust or initializing
    // `wasm_bindgen` so no concurrent revocation broadcast during cold boot can be missed!
    ensureTrustSyncSubscription();
    const bootOpts = { ...(kernelCtx.buildAssetSizesOption() ?? {}) };
    const testStores = bootOverride?.testStores ?? self.__osTestStores;
    const hasTestStores = Boolean(testStores?.bootProfileStore && testStores?.cowfsStore);
    const hasIdb = typeof indexedDB !== 'undefined';
    kernelCtx.bootProfileStore = hasTestStores ? testStores.bootProfileStore : createBootProfileStore();
    kernelCtx.cowfsStore = hasTestStores ? testStores.cowfsStore : createCowfsStore();

    // Resolve and cryptographically authenticate any installed Release v3 BEFORE
    // instantiating `client_kernel_bg.wasm` (WEB-R2-P1-01).
    let profile = null;
    let profileLoadErr = null;
    let legacyProfileErr = null;
    let verifiedWasmBytes = null;
    let resolvedOffline = null;
    let hasAnchoredTrustOrInstall = false;
    kernelCtx.bootedOfflineReleaseId = null;
    kernelCtx.bootedOfflinePinned = false;
    kernelCtx.bootHealthMarked = false;
    kernelCtx.stage1SwitchRootVerified = false;
    kernelCtx.stage1HandoffWait = null;
    if (hasIdb || hasTestStores) {
      try {
        profile = await kernelCtx.bootProfileStore.load();
        kernelCtx.stage0CachedProfile = profile;
      } catch (err) {
        if (isLegacyProfileError(err)) {
          legacyProfileErr = err;
          profile = null;
        } else if (kernelCtx.failure(err).errno === 'EPROTONOSUPPORT') {
          throw err;
        } else {
          profileLoadErr = err;
        }
      }
      if (hasIdb && !legacyProfileErr) {
        try {
          const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
          kernelCtx.offlineInstaller ??= createOfflineInstaller();
          const st = await kernelCtx.offlineInstaller.getState();
          hasAnchoredTrustOrInstall = Boolean(
            st && (st.trustRoot || st.active || st.previous || Object.keys(st.generations ?? {}).length > 0),
          );
          if (st && (st.active || st.previous || st.generations?.[profile?.generation ?? releaseId])) {
            // W1: Skip redundant 228 MiB full-cache SHA-384 sweep on Stage 0 boot; Stage 0
            // directly verifies `client_kernel_bg.wasm` and `pqc_verify_bg.wasm` below and
            // `/offline-sw.js` verifies every other cached boot asset on serve.
            let resolved = await kernelCtx.offlineInstaller.resolveInstalledForBoot({
              generation: profile?.generation ?? (releaseId !== 'legacy' ? releaseId : null),
              trackActiveBoot: !profile?.generation,
              verifyAllBlobs: false,
              verifyCache: false,
            });
            kernelCtx.bootedOfflineReleaseId = resolved.releaseId;
            if (releaseId !== 'legacy' && resolved.releaseId !== releaseId) {
              throw new Error(`Verified /usr generation ${resolved.releaseId} differs from kernel release ${releaseId}.`);
            }
            kernelCtx.bootedOfflinePinned = Boolean(resolved.pinnedGeneration);
            resolvedOffline = resolved;
            const [rawKernelBytes, rawPqcBytes] = await Promise.all([
              kernelCtx.offlineInstaller.readVerifiedBootAsset(resolved, resolved.release.loader.client_kernel_wasm),
              kernelCtx.offlineInstaller.readVerifiedBootAsset(resolved, resolved.release.loader.pqc_verify_wasm),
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
              const postReadState = await kernelCtx.offlineInstaller.getState();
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
              resolved = await kernelCtx.offlineInstaller.verifyInstalledOffline(resolved.releaseId, {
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
            kernelCtx.bootedOfflineReleaseId = null;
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
      kernelCtx.stage0ReadyResolve();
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
      if (!profile && kernelCtx.stage0CachedProfile) profile = kernelCtx.stage0CachedProfile;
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
        const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
        kernelCtx.offlineInstaller ??= createOfflineInstaller();
        const postDownloadState = await kernelCtx.offlineInstaller.getState();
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

    let bundledWasmSha384 = null;
    if (verifiedWasmBytes) {
      bundledWasmSha384 = await sha384Hex(verifiedWasmBytes);
      kernelCtx.bundledKernelWasmBytes = verifiedWasmBytes;
      await wasm_bindgen({ module_or_path: verifiedWasmBytes });
    } else if (releaseId === 'legacy') {
      await wasm_bindgen(kernelCtx.asset('/client_kernel_bg.wasm') + kernelCtx.CLIENT_KERNEL_WASM_V);
    } else {
      throw new Error('Refusing to instantiate unverified client_kernel_bg.wasm for Release v3 boot.');
    }
    const attachKernelInstance = async (targetKernel, targetBindgen, activeSecurityOpts) => {
      if (targetBindgen) {
        self.wasm_bindgen = targetBindgen;
        kernelCtx.activeWasmBindgen = targetBindgen;
      }
      kernelCtx.kernel = targetKernel;
      self.kernel = targetKernel;
      await kernelCtx.hydrateKernelBootAndSecurityState(targetKernel);
      if (activeSecurityOpts?.trustJson && typeof targetKernel.set_trust === 'function') {
        targetKernel.set_trust(activeSecurityOpts.trustJson);
      } else if (activeSecurityOpts?.allowUnsignedKernel && typeof targetKernel.set_allow_unsigned_oci_dev === 'function') {
        targetKernel.set_allow_unsigned_oci_dev(true);
      }
      if (typeof targetKernel.set_cgroup_effect_handler === 'function') {
        targetKernel.set_cgroup_effect_handler(payload => {
          try {
            const effects = JSON.parse(payload);
            if (typeof kernelCtx.guiExecutor?.applyCgroupEffects === 'function') {
              kernelCtx.guiExecutor.applyCgroupEffects(effects);
            } else if (typeof globalThis.onKernelCgroupEffects === 'function') {
              globalThis.onKernelCgroupEffects(effects);
            } else {
              void import(kernelCtx.asset('/executor-host.js'))
                .then(exec => exec?.applyCgroupEffects?.(effects))
                .catch(() => {});
            }
            if (effects?.signals?.length) kernelCtx.scheduleKillReconcile();
          } catch { /* ignore malformed effect payload */ }
        });
      }
    };
    kernelCtx.activeKernelWasmSha384 = bundledWasmSha384 ?? kernelCtx.CLIENT_KERNEL_WASM_SHA384 ?? null;
    kernelCtx.activeKernelGlueSha384 = kernelCtx.CLIENT_KERNEL_JS_SHA384 ?? null;
    await attachKernelInstance(new wasm_bindgen.Kernel('', kernelCtx.kernelId), wasm_bindgen, bootOpts);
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
    const ensureBundledKernelJsBytes = async () => {
      if (kernelCtx.bundledKernelJsBytes) return kernelCtx.bundledKernelJsBytes;
      if (typeof fetch !== 'function') return null;
      const jsUrl = releaseAsset('/client_kernel.js') + (kernelCtx.CLIENT_KERNEL_JS_V ?? '');
      const res = await fetch(jsUrl, { cache: 'no-store' });
      if (!res.ok) return null;
      const bytes = new Uint8Array(await res.arrayBuffer());
      const actualSha = await sha384Hex(bytes);
      if (kernelCtx.CLIENT_KERNEL_JS_SHA384 && actualSha !== kernelCtx.CLIENT_KERNEL_JS_SHA384) {
        throw new Error('Bundled client_kernel.js SHA-384 mismatch against Stage 0 pin.');
      }
      kernelCtx.bundledKernelJsBytes = bytes;
      if (!kernelCtx.activeKernelGlueSha384) kernelCtx.activeKernelGlueSha384 = actualSha;
      return bytes;
    };
    const ensureBundledKernelWasmBytes = async () => {
      if (kernelCtx.bundledKernelWasmBytes) return kernelCtx.bundledKernelWasmBytes;
      if (typeof fetch !== 'function') return null;
      const wasmUrl = kernelCtx.asset('/client_kernel_bg.wasm') + (kernelCtx.CLIENT_KERNEL_WASM_V ?? '');
      const res = await fetch(wasmUrl, { cache: 'no-store' });
      if (!res.ok) return null;
      const bytes = new Uint8Array(await res.arrayBuffer());
      const actualSha = await sha384Hex(bytes);
      if (kernelCtx.CLIENT_KERNEL_WASM_SHA384 && actualSha !== kernelCtx.CLIENT_KERNEL_WASM_SHA384) {
        throw new Error('Bundled client_kernel_bg.wasm SHA-384 mismatch against Stage 0 pin.');
      }
      kernelCtx.bundledKernelWasmBytes = bytes;
      if (!kernelCtx.activeKernelWasmSha384) kernelCtx.activeKernelWasmSha384 = actualSha;
      return bytes;
    };
    const readCurrentBootAndSecurityState = async () => {
      let bootState = null;
      let securityState = null;
      try {
        if (typeof kernelCtx.kernel?.get_boot_state_json === 'function') {
          bootState = JSON.parse(kernelCtx.kernel.get_boot_state_json());
        } else if (typeof kernelCtx.bootProfileStore?.loadBootState === 'function') {
          bootState = await kernelCtx.bootProfileStore.loadBootState();
        }
      } catch {}
      try {
        if (typeof kernelCtx.kernel?.get_security_state_json === 'function') {
          securityState = JSON.parse(kernelCtx.kernel.get_security_state_json());
        } else if (typeof kernelCtx.bootProfileStore?.loadSecurityState === 'function') {
          securityState = await kernelCtx.bootProfileStore.loadSecurityState();
        }
      } catch {}
      return { bootState, securityState };
    };
    const readCurrentCommittedTrustAndSecurity = async () => {
      const { bootState, securityState } = await readCurrentBootAndSecurityState();
      let trustJson = typeof kernelCtx.bootOptsCached?.trustJson === 'string' && kernelCtx.bootOptsCached.trustJson
        ? kernelCtx.bootOptsCached.trustJson
        : null;
      if (typeof indexedDB !== 'undefined' && (trustSyncPending || trustJson || hasAnchoredTrustOrInstall)) {
        try {
          const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
          kernelCtx.offlineInstaller ??= createOfflineInstaller();
          const st = await kernelCtx.offlineInstaller.getState();
          if (st?.trustRoot?.rawTrustB64) {
            const committed = new TextDecoder('utf-8', { fatal: true }).decode(
              decodeBase64UrlStrict(st.trustRoot.rawTrustB64),
            );
            trustJson = committed;
            if (kernelCtx.bootOptsCached) {
              kernelCtx.bootOptsCached = {
                ...kernelCtx.bootOptsCached,
                trustJson: committed,
                allowUnsignedKernel: false,
              };
            }
            if (typeof kernelCtx.kernel?.set_trust === 'function') {
              try { kernelCtx.kernel.set_trust(committed); } catch {}
            }
          } else if (hasAnchoredTrustOrInstall || trustSyncPending) {
            // Committed trust head disappeared: fail closed!
            trustJson = null;
            if (kernelCtx.bootOptsCached) {
              kernelCtx.bootOptsCached = {
                ...kernelCtx.bootOptsCached,
                trustJson: undefined,
                allowUnsignedKernel: false,
              };
            }
            if (typeof kernelCtx.kernel?.clear_trust === 'function') {
              try { kernelCtx.kernel.clear_trust(); } catch {}
            }
          }
        } catch {
          // On IDB reread failure while anchored, fail closed.
          trustJson = null;
          if (kernelCtx.bootOptsCached) {
            kernelCtx.bootOptsCached = {
              ...kernelCtx.bootOptsCached,
              trustJson: undefined,
              allowUnsignedKernel: false,
            };
          }
        }
      }
      const parsedTrust = trustJson ? parseStrictJsonText(trustJson, 'os.trust v4') : null;
      const parsedRelease = typeof kernelCtx.bootOptsCached?.releaseJson === 'string' && kernelCtx.bootOptsCached.releaseJson
        ? parseStrictJsonText(kernelCtx.bootOptsCached.releaseJson, 'os.release v4')
        : null;
      const allowUnsignedDev = !parsedTrust
        && !parsedRelease
        && !hasAnchoredTrustOrInstall
        && kernelCtx.bootOptsCached?.allowUnsignedKernel === true
        && releaseId === 'legacy'
        && isLoopbackHost();
      return {
        bootState,
        securityState,
        securityStateJson: JSON.stringify(securityState ?? null),
        trustJson,
        parsedTrust,
        parsedRelease,
        allowUnsignedDev,
      };
    };
    const makeTrustRecheckCallback = (initialTrustJson, initialSecurityStateJson) => {
      let seenTrustJson = initialTrustJson;
      let seenSecJson = initialSecurityStateJson;
      return async () => {
        const fresh = await readCurrentCommittedTrustAndSecurity();
        const changed = fresh.trustJson !== seenTrustJson || fresh.securityStateJson !== seenSecJson;
        if (!changed) return { changed: false };
        seenTrustJson = fresh.trustJson;
        seenSecJson = fresh.securityStateJson;
        const freshPqc = fresh.parsedTrust ? await loadPqcVerify() : null;
        return {
          changed: true,
          trust: fresh.parsedTrust,
          securityState: fresh.securityState,
          pqc: freshPqc,
          allowUnsignedDev: fresh.allowUnsignedDev,
        };
      };
    };
    const closeRootCleanlyForFallback = async () => {
      if (typeof kernelCtx.kernel?.close_clean_root !== 'function') return { closed: true };
      try {
        const raw = await kernelCtx.kernel.close_clean_root();
        const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (parsed && parsed.closed === false) {
          return {
            closed: false,
            detail: parsed.error || parsed.detail || 'Failed to flush and release root volume before fallback.',
          };
        }
        return { closed: true };
      } catch (err) {
        const f = kernelCtx.failure(err);
        return { closed: false, detail: f.detail || String(err?.message ?? err) };
      }
    };
    const buildFallbackAttemptOpts = async ({
      fbRes,
      cloudEspTenant = null,
      cloudEspVolumeId = null,
      cloudEspExpectedPublicRoot = null,
    }) => {
      const fbCmdline = Array.isArray(fbRes.entry?.options)
        ? fbRes.entry.options.join(' ')
        : String(fbRes.entry?.options ?? '');
      const fbTarget = parseBootCmdline(fbCmdline);
      const fbCloudMeta = await prepareCloudForCmdline(fbCmdline, null, { cloudEspVolumeId });
      if (
        !fbCloudMeta?.failure
        && !fbTarget.backing
        && !cloudEspVolumeId
        && kernelCtx.stage0TransientBootSignInSeq !== 0
        && kernelCtx.stage0TransientBootSignInSeq === kernelCtx.kernelCloudSignInSeq
      ) {
        kernelCtx.stage0TransientBootSignInSeq = 0;
        clearKernelVolumeKeyMaterial();
        clearStage0CloudEsps();
        try {
          if (typeof kernelCtx.kernel?.cloud_sign_out === 'function') {
            await kernelCtx.kernel.cloud_sign_out();
          } else if (typeof kernelCtx.kernel?.cloud_revoke_tokens_only === 'function') {
            await kernelCtx.kernel.cloud_revoke_tokens_only();
          }
        } catch {}
      }
      const fbAttemptOpts = {
        ...(kernelCtx.bootOptsCached ?? {}),
        bootEntry: fbRes.qualifiedId,
        dispatchedKernelSha384: fbRes.verified.wasmSha384,
        ...(fbRes.fallbackFrom ? { stage0FallbackFrom: fbRes.fallbackFrom } : {}),
        ...(fbRes.fallbackReason ? { stage0FallbackReason: fbRes.fallbackReason } : {}),
        ...(fbCloudMeta?.cloudVolumeId ? { cloudVolumeId: fbCloudMeta.cloudVolumeId } : {}),
        ...(fbCloudMeta?.cloudTenant ? { cloudTenant: fbCloudMeta.cloudTenant } : {}),
        ...(cloudEspTenant ? { cloudEspTenant } : {}),
        ...(cloudEspVolumeId ? { cloudEspVolumeId } : {}),
        ...(cloudEspExpectedPublicRoot ? { cloudEspExpectedPublicRoot } : {}),
        ...(fbCloudMeta?.cloudImageRef ? { cloudImageRef: fbCloudMeta.cloudImageRef } : {}),
        ...(fbCloudMeta?.cloudCatalogId ? { cloudCatalogId: fbCloudMeta.cloudCatalogId } : {}),
      };
      return {
        attemptOpts: fbAttemptOpts,
        failure: fbCloudMeta?.failure ?? null,
        target: fbTarget,
        cmdline: fbCmdline,
      };
    };
    kernelCtx.dispatchKernelForReboot = async prof => {
      const baseOpts = { ...(kernelCtx.bootOptsCached ?? {}) };
      if (
        !kernelCtx.cowfsStore
        || typeof kernelCtx.kernel?.stage0_inspect !== 'function'
        || typeof kernelCtx.kernel?.stage0_read_esp_kernel_bundle !== 'function'
      ) {
        if (typeof kernelCtx.activeKernelWasmSha384 === 'string' && kernelCtx.activeKernelWasmSha384) {
          baseOpts.dispatchedKernelSha384 = kernelCtx.activeKernelWasmSha384;
        }
        return { ok: true, attemptOpts: baseOpts };
      }
      const inspectRaw = await kernelCtx.kernel.stage0_inspect(
        kernelCtx.cowfsStore,
        prof ? JSON.stringify(prof) : undefined,
        Object.keys(baseOpts).length > 0 ? JSON.stringify(baseOpts) : undefined,
      );
      await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
      const rbEspInfo = JSON.parse(inspectRaw);
      const rbSelected = rbEspInfo?.selected ?? null;
      if (!rbSelected) {
        if (typeof kernelCtx.activeKernelWasmSha384 === 'string' && kernelCtx.activeKernelWasmSha384) {
          baseOpts.dispatchedKernelSha384 = kernelCtx.activeKernelWasmSha384;
        }
        return { ok: true, attemptOpts: baseOpts };
      }
      const trustSnap = await readCurrentCommittedTrustAndSecurity();
      const pqcMod = trustSnap.parsedTrust ? await loadPqcVerify() : null;
      const bundledWasm = await ensureBundledKernelWasmBytes().catch(() => null);
      const bundledJs = await ensureBundledKernelJsBytes().catch(() => null);
      const rbDispatch = await dispatchStage0MultiKernel({
        selectedEntry: rbSelected,
        allEntries: Array.isArray(rbEspInfo?.entries) ? rbEspInfo.entries : [],
        explicitSelection: Boolean(rbEspInfo?.oneshot_used),
        bootState: trustSnap.bootState,
        securityState: trustSnap.securityState,
        trust: trustSnap.parsedTrust,
        release: trustSnap.parsedRelease,
        pqc: pqcMod,
        readKernelBundle: async (_cand, linuxPath) => await kernelCtx.kernel.stage0_read_esp_kernel_bundle(
          kernelCtx.cowfsStore,
          linuxPath,
          undefined,
        ),
        bundledWasmBytes: bundledWasm,
        bundledJsBytes: bundledJs,
        bundledWasmPinSha384: kernelCtx.CLIENT_KERNEL_WASM_SHA384,
        bundledJsPinSha384: kernelCtx.CLIENT_KERNEL_JS_SHA384,
        allowUnsignedDev: trustSnap.allowUnsignedDev,
        readStagedAsset: readStagedReleaseAsset,
        currentActive: {
          kernel: kernelCtx.kernel,
          wasmBindgen: kernelCtx.activeWasmBindgen,
          wasmSha384: kernelCtx.activeKernelWasmSha384,
          glueSha384: kernelCtx.activeKernelGlueSha384,
        },
        kernelId: kernelCtx.kernelId,
        persistBootState: async nextState => {
          const rawJson = JSON.stringify(nextState);
          await kernelCtx.persistBootStateJson(rawJson);
          if (typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
            try { kernelCtx.kernel.set_boot_state_json(rawJson); } catch {}
          }
        },
        recheckTrustBeforeActivate: makeTrustRecheckCallback(trustSnap.trustJson, trustSnap.securityStateJson),
      });
      if (!rbDispatch.ok) {
        const err = rbDispatch.error ?? new Error('Warm reboot kernel dispatch failed.');
        err.errno = rbDispatch.errno || err.errno || 'EACCES';
        throw err;
      }
      if (!rbDispatch.instance.reused) {
        await attachKernelInstance(
          rbDispatch.instance.kernel,
          rbDispatch.instance.wasmBindgen,
          kernelCtx.bootOptsCached ?? {},
        );
        kernelCtx.activeKernelWasmSha384 = rbDispatch.verified.wasmSha384;
        kernelCtx.activeKernelGlueSha384 = rbDispatch.verified.jsGlueSha384 ?? null;
        if (rbDispatch.bootState && typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
          try { kernelCtx.kernel.set_boot_state_json(JSON.stringify(rbDispatch.bootState)); } catch {}
        }
        await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
      }
      kernelCtx.activeDispatchedKernel = {
        qualifiedId: rbDispatch.qualifiedId,
        entryId: rbDispatch.entry?.id ?? null,
        linuxPath: rbDispatch.verified.linuxPath,
        wasmPath: rbDispatch.verified.descriptor.wasm_path,
        wasmSha384: rbDispatch.verified.wasmSha384,
        releaseSeq: rbDispatch.verified.releaseSeq,
        fallbackUsed: rbDispatch.fallbackUsed,
        fallbackFrom: rbDispatch.fallbackFrom,
      };
      const attemptOpts = {
        ...(kernelCtx.bootOptsCached ?? {}),
        dispatchedKernelSha384: rbDispatch.verified.wasmSha384,
        ...(rbDispatch.fallbackUsed ? {
          bootEntry: rbDispatch.qualifiedId,
          ...(rbDispatch.fallbackFrom ? { stage0FallbackFrom: rbDispatch.fallbackFrom } : {}),
          ...(rbDispatch.fallbackReason ? { stage0FallbackReason: rbDispatch.fallbackReason } : {}),
        } : {}),
      };
      return { ok: true, attemptOpts, dispatchRes: rbDispatch };
    };
    const readStagedReleaseAsset = async (targetRelId, assetPath) => {
      if (!kernelCtx.offlineInstaller || typeof kernelCtx.offlineInstaller.verifyInstalledOffline !== 'function') {
        return null;
      }
      const verifiedRel = await kernelCtx.offlineInstaller.verifyInstalledOffline(targetRelId, {
        verifyAllBlobs: false,
        verifyCache: false,
      });
      return new Uint8Array(await kernelCtx.offlineInstaller.readVerifiedBootAsset(verifiedRel, assetPath));
    };
    if (!self.kernelRequest) {
      self.kernelRequest = async (type, args) => {
        const run = () => kernelCtx.dispatch({ type, args }, kernelCtx.kernelId, '', true);
        return await (kernelCtx.isConcurrentCall(type) ? run() : kernelCtx.serially(run)).catch(error => {
          const refused = kernelCtx.failure(error);
          throw Object.assign(new Error(refused.detail ?? refused.errno), refused);
        });
      };
    }
    kernelCtx.stage0ReadyResolve();
    let bootRes = null;
    let lastDispatchCtx = null;
    let runBootFn = null;
    try {
      if (profileLoadErr) throw profileLoadErr;
      if (!hasIdb && !hasTestStores) {
        if (testStores?.allowEphemeralTestMode !== true) {
          throw Object.assign(new Error('IndexedDB is unavailable. Refusing ephemeral boot fallback.'), { errno: 'ENOTSUP' });
        }
        kernelCtx.currentBootStage = 'stage1';
        kernelCtx.stage0BootInFlight = true;
        kernelCtx.bootOptsCached = Object.keys(bootOpts).length > 0 ? bootOpts : null;
        if (kernelCtx.bootOptsCached) await kernelCtx.kernel.boot_vfs(JSON.stringify(kernelCtx.bootOptsCached));
        kernelCtx.currentBootStage = 'stage2';
      } else {
        kernelCtx.bootOptsCached = Object.keys(bootOpts).length > 0 ? { ...bootOpts } : null;

        // Stage 0: inspect the independent local `/boot` ESP (`os-esp-boot-v1`) BEFORE touching
        // any root volume (#128). 0 network RPCs offline!
        const cachedOptsJson = kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined;
        let espInfo = null;
        let stage0InspectErr = null;
        try {
          espInfo = JSON.parse(await kernelCtx.kernel.stage0_inspect(
            kernelCtx.cowfsStore,
            profile ? JSON.stringify(profile) : undefined,
            cachedOptsJson,
          ));
          await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
        } catch (err) {
          stage0InspectErr = err;
          espInfo = null;
        }

        const runBoot = async (currentProfile, attemptOpts) => {
          const optsJson = Object.keys(attemptOpts).length > 0 ? JSON.stringify(attemptOpts) : undefined;
          const raw = await kernelCtx.kernel.boot_cowfs_root(
            kernelCtx.cowfsStore,
            currentProfile ? JSON.stringify(currentProfile) : undefined,
            optsJson,
          );
          await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
          return JSON.parse(raw);
        };
        runBootFn = runBoot;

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
          if (!profile && kernelCtx.stage0CachedProfile) profile = kernelCtx.stage0CachedProfile;
        } else if (shouldPauseFirst && (espInfo || forceMenu)) {
          pendingChoice = await waitForStage0Choice({
            paused: true,
            esp: espInfo,
            failure: initialOverrideFailure ?? (espInfo ? null : {
              kind: 'stage0_inspect_failed',
              message: 'Failed to inspect /boot ESP entries.',
              detail: stage0InspectErr ? (kernelCtx.failure(stage0InspectErr).detail || String(stage0InspectErr?.message ?? stage0InspectErr)) : '',
            }),
            ...(typeof bootOverride?.cmdlineOverride === 'string' ? { cmdlineOverride: bootOverride.cmdlineOverride } : {}),
            timeout: espInfo?.loader?.timeout ?? { seconds: 0 },
            forced: forceMenu,
          });
        }

        let needsVfsResetBeforeRetry = false;
        for (;;) {
          if (kernelCtx.stage0CachedProfile) profile = kernelCtx.stage0CachedProfile;
          if (needsVfsResetBeforeRetry) {
            needsVfsResetBeforeRetry = false;
            await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
          }
          kernelCtx.currentBootStage = 'stage1';
          kernelCtx.stage0BootInFlight = true;
          kernelCtx.stage0PausedState = null;
          const effectiveOverride = pendingChoice ?? bootOverride ?? {};
          if (pendingChoice) {
            await refreshAuthenticatedBootTrustForReboot();
          }
          if (pendingChoice && !pendingChoice.bootEntryOverride && typeof pendingChoice.cmdlineOverride !== 'string') {
            // The loader default, one-shot, or ESP entry may have changed while the menu was open.
            try {
              espInfo = JSON.parse(await kernelCtx.kernel.stage0_inspect(
                kernelCtx.cowfsStore,
                profile ? JSON.stringify(profile) : undefined,
                kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined,
              ));
              await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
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
          let cachedCloudEsp = cloudEspTenant && cloudEspVolumeId
            ? stage0CloudEsps.get(`${cloudEspTenant}/${cloudEspVolumeId}`) ?? null
            : null;
          const cloudMeta = overrideFailure
            ? { failure: overrideFailure }
            : await prepareCloudForCmdline(
                cmdline,
                replacedRoot ? null : effectiveOverride,
                { cloudEspVolumeId },
              );
          // P2 #13: On a fresh worker with a URL/stored Cloud ESP boot entry, inspect and cache
          // the requested Cloud ESP BEFORE kernel dispatch so we never fall back to local `espInfo.selected`.
          const rawEspRootPre = typeof effectiveOverride.cloudEspExpectedPublicRoot === 'string'
            ? effectiveOverride.cloudEspExpectedPublicRoot.trim().toLowerCase()
            : (cachedCloudEsp?.expectedPublicRoot ?? null);
          const cloudEspExpectedPublicRootPre = rawEspRootPre && /^[a-f0-9]{96}$/.test(rawEspRootPre) ? rawEspRootPre : null;
          let cloudEspInspectFailure = null;
          if (
            !overrideFailure
            && !cloudMeta.failure
            && cloudEspTenant
            && cloudEspVolumeId
            && !cachedCloudEsp
            && typeof kernelCtx.kernel?.stage0_inspect_cloud_esp === 'function'
          ) {
            try {
              const cloudInspectRaw = await kernelCtx.kernel.stage0_inspect_cloud_esp(
                JSON.stringify({
                  tenant: cloudEspTenant,
                  volumeId: cloudEspVolumeId,
                  ...(cloudEspExpectedPublicRootPre ? { expectedPublicRoot: cloudEspExpectedPublicRootPre } : {}),
                }),
                kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined,
              );
              const parsedCloudEsp = JSON.parse(cloudInspectRaw);
              cachedCloudEsp = {
                tenant: cloudEspTenant,
                volumeId: cloudEspVolumeId,
                expectedPublicRoot: cloudEspExpectedPublicRootPre,
                entries: Array.isArray(parsedCloudEsp?.entries) ? parsedCloudEsp.entries : [],
                extra_sidecars: parsedCloudEsp?.extra_sidecars ?? {},
                kernel_meta: parsedCloudEsp?.kernel_meta ?? {},
              };
              stage0CloudEsps.set(`${cloudEspTenant}/${cloudEspVolumeId}`, cachedCloudEsp);
            } catch (err) {
              const f = kernelCtx.failure(err);
              cloudEspInspectFailure = {
                kind: 'cloud_esp_failed',
                errno: f.errno || 'EIO',
                message: `Failed to inspect Cloud /boot ESP (${cloudEspTenant}/${cloudEspVolumeId}).`,
                detail: f.detail || String(err?.message ?? err),
              };
            }
          }
          // If the user fell back from a failed Cloud boot/ESP attempt to a purely local OS
          // entry, sign out any leftover narrow Stage 0 transient Cloud scope so the booted
          // local desktop is not trapped in a read-only (`volumes_ro`/`sysroot_ro`) session.
          if (
            !overrideFailure
            && !target.backing
            && !cloudEspVolumeId
            && kernelCtx.stage0TransientBootSignInSeq !== 0
            && kernelCtx.stage0TransientBootSignInSeq === kernelCtx.kernelCloudSignInSeq
          ) {
            kernelCtx.stage0TransientBootSignInSeq = 0;
            clearKernelVolumeKeyMaterial();
            clearStage0CloudEsps();
            try {
              if (typeof kernelCtx.kernel?.cloud_sign_out === 'function') {
                await kernelCtx.kernel.cloud_sign_out();
              } else if (typeof kernelCtx.kernel?.cloud_revoke_tokens_only === 'function') {
                await kernelCtx.kernel.cloud_revoke_tokens_only();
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
            ...(kernelCtx.bootOptsCached ?? {}),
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

          // Track 4A: Stage 0 Dynamic Multi-Kernel Dispatch — resolve, dual-PQC verify, enforce
          // security-state anti-rollback + exact SHA-384 + ABI compatibility, and dynamically
          // instantiate the selected entry's verified kernel WASM binary BEFORE Stage 1.
          let stage0DispatchFailure = cloudEspInspectFailure;
          lastDispatchCtx = null;
          let selectedBlsEntry = null;
          if (effectiveOverride.bootEntryOverride) {
            selectedBlsEntry = effectiveOverride.bootEntryOverride;
          } else if (cloudEspTenant && cloudEspVolumeId) {
            const cloudEntries = Array.isArray(cachedCloudEsp?.entries) ? cachedCloudEsp.entries : [];
            const want = typeof effectiveOverride.bootEntry === 'string' ? effectiveOverride.bootEntry.trim() : '';
            selectedBlsEntry = want
              ? (cloudEntries.find(e => stage0EntryQualifiedId(e) === want || e.id === want) ?? null)
              : (cloudEntries[0] ?? null);
            if (!stage0DispatchFailure && !cloudMeta.failure && !selectedBlsEntry) {
              stage0DispatchFailure = {
                kind: 'not_bootable',
                errno: 'ENOENT',
                message: `Cloud ESP entry '${want || '(default)'}' not found in ${cloudEspTenant}/${cloudEspVolumeId}.`,
                detail: `Requested Cloud boot entry was not present in inspected Cloud /boot ESP.`,
                entry_id: want || undefined,
                root_spec: target.root,
              };
            }
          } else {
            selectedBlsEntry = findEntryForQualifiedOrBareId(espInfo, effectiveOverride.bootEntry)
              ?? espInfo?.selected
              ?? null;
          }
          // P1 #4: Automatic menu countdown expiry passes `pendingChoice` with no `bootEntry`,
          // `bootEntryOverride`, or `cmdlineOverride` (and `autoBoot: true`); keep it eligible for
          // automatic tries-based fallback instead of misclassifying it as an explicit override!
          const isMenuAutoBoot = Boolean(
            pendingChoice
            && !pendingChoice.bootEntry
            && !pendingChoice.bootEntryOverride
            && typeof pendingChoice.cmdlineOverride !== 'string',
          );
          const explicitEntrySelection = Boolean(
            (pendingChoice && !isMenuAutoBoot)
            || effectiveOverride.bootEntry
            || effectiveOverride.bootEntryOverride
            || espInfo?.oneshot_used,
          );
          let effectiveTarget = target;
          let effectiveAttemptOpts = attemptOpts;
          if (
            !cloudMeta.failure
            && !stage0DispatchFailure
            && selectedBlsEntry
            && typeof kernelCtx.kernel?.stage0_read_esp_kernel_bundle === 'function'
          ) {
            const trustSnap = await readCurrentCommittedTrustAndSecurity();
            const pqcMod = trustSnap.parsedTrust ? await loadPqcVerify() : null;
            const allSourceEntries = cloudEspTenant && cloudEspVolumeId
              ? (cachedCloudEsp?.entries ?? getCachedCloudEspEntries())
              : (Array.isArray(espInfo?.entries) ? espInfo.entries : []);
            const cloudEspOptsJson = cloudEspTenant && cloudEspVolumeId
              ? JSON.stringify({
                  tenant: cloudEspTenant,
                  volumeId: cloudEspVolumeId,
                  ...(cloudEspExpectedPublicRoot ? { expectedPublicRoot: cloudEspExpectedPublicRoot } : {}),
                })
              : undefined;
            const bundledWasm = await ensureBundledKernelWasmBytes().catch(() => null);
            const bundledJs = await ensureBundledKernelJsBytes().catch(() => null);
            const dispatchRes = await dispatchStage0MultiKernel({
              selectedEntry: selectedBlsEntry,
              allEntries: allSourceEntries,
              explicitSelection: explicitEntrySelection,
              bootState: trustSnap.bootState,
              securityState: trustSnap.securityState,
              trust: trustSnap.parsedTrust,
              release: trustSnap.parsedRelease,
              pqc: pqcMod,
              readKernelBundle: async (_cand, linuxPath) => await kernelCtx.kernel.stage0_read_esp_kernel_bundle(
                kernelCtx.cowfsStore,
                linuxPath,
                cloudEspOptsJson,
              ),
              bundledWasmBytes: bundledWasm,
              bundledJsBytes: bundledJs,
              bundledWasmPinSha384: kernelCtx.CLIENT_KERNEL_WASM_SHA384,
              bundledJsPinSha384: kernelCtx.CLIENT_KERNEL_JS_SHA384,
              allowUnsignedDev: trustSnap.allowUnsignedDev,
              readStagedAsset: readStagedReleaseAsset,
              currentActive: {
                kernel: kernelCtx.kernel,
                wasmBindgen: kernelCtx.activeWasmBindgen,
                wasmSha384: kernelCtx.activeKernelWasmSha384,
                glueSha384: kernelCtx.activeKernelGlueSha384,
              },
              kernelId: kernelCtx.kernelId,
              persistBootState: async nextState => {
                const rawJson = JSON.stringify(nextState);
                await kernelCtx.persistBootStateJson(rawJson);
                if (typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                  try { kernelCtx.kernel.set_boot_state_json(rawJson); } catch {}
                }
              },
              recheckTrustBeforeActivate: makeTrustRecheckCallback(trustSnap.trustJson, trustSnap.securityStateJson),
            });
            if (!dispatchRes.ok) {
              stage0DispatchFailure = {
                kind: dispatchRes.failureKind || 'kernel_verify_failed',
                errno: dispatchRes.errno || 'EACCES',
                message: dispatchRes.error?.message || 'Stage 0 kernel verification failed.',
                detail: `${dispatchRes.qualifiedId}: ${dispatchRes.error?.message || 'verification failed'}`,
                entry_id: dispatchRes.qualifiedId,
                root_spec: target.root,
              };
            } else {
              if (!dispatchRes.instance.reused) {
                await attachKernelInstance(
                  dispatchRes.instance.kernel,
                  dispatchRes.instance.wasmBindgen,
                  kernelCtx.bootOptsCached ?? {},
                );
                kernelCtx.activeKernelWasmSha384 = dispatchRes.verified.wasmSha384;
                kernelCtx.activeKernelGlueSha384 = dispatchRes.verified.jsGlueSha384 ?? null;
                if (dispatchRes.bootState && typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                  try { kernelCtx.kernel.set_boot_state_json(JSON.stringify(dispatchRes.bootState)); } catch {}
                }
                if (!dispatchRes.fallbackUsed && (target.backing || cloudEspVolumeId)) {
                  const reauth = await prepareCloudForCmdline(
                    cmdline,
                    replacedRoot ? null : effectiveOverride,
                    { cloudEspVolumeId },
                  );
                  if (reauth?.failure) {
                    stage0DispatchFailure = {
                      ...reauth.failure,
                      entry_id: dispatchRes.qualifiedId,
                      root_spec: target.root,
                    };
                  }
                }
              }
              if (!stage0DispatchFailure) {
                if (dispatchRes.fallbackUsed) {
                  // P2 #14: Rebuild root target, Cloud auth, and attempt options strictly from
                  // the fallback entry so stale primary Cloud hints never leak onto a fallback UKI.
                  const rebuilt = await buildFallbackAttemptOpts({
                    fbRes: dispatchRes,
                    cloudEspTenant,
                    cloudEspVolumeId,
                    cloudEspExpectedPublicRoot,
                  });
                  if (rebuilt.failure) {
                    stage0DispatchFailure = {
                      ...rebuilt.failure,
                      entry_id: dispatchRes.qualifiedId,
                      root_spec: rebuilt.target.root,
                    };
                  } else {
                    effectiveAttemptOpts = rebuilt.attemptOpts;
                    effectiveTarget = rebuilt.target;
                  }
                } else {
                  effectiveAttemptOpts.dispatchedKernelSha384 = dispatchRes.verified.wasmSha384;
                }
              }
              if (!stage0DispatchFailure) {
                kernelCtx.activeDispatchedKernel = {
                  qualifiedId: dispatchRes.qualifiedId,
                  entryId: dispatchRes.entry?.id ?? null,
                  linuxPath: dispatchRes.verified.linuxPath,
                  wasmPath: dispatchRes.verified.descriptor.wasm_path,
                  wasmSha384: dispatchRes.verified.wasmSha384,
                  releaseSeq: dispatchRes.verified.releaseSeq,
                  fallbackUsed: dispatchRes.fallbackUsed,
                  fallbackFrom: dispatchRes.fallbackFrom,
                };
                lastDispatchCtx = {
                  entry: dispatchRes.entry,
                  allEntries: allSourceEntries,
                  explicitSelection: explicitEntrySelection,
                  fallbackUsed: dispatchRes.fallbackUsed,
                  cloudEspOptsJson,
                  cloudEspTenant,
                  cloudEspVolumeId,
                  cloudEspExpectedPublicRoot,
                  bundledWasm,
                  bundledJs,
                };
              }
            }
          }

          // Phase 3 R4-H19: Gate provisioning lock on the absence of a persisted `cow_fs.volume_uuid`
          // (not on `profile.root.cow_fs` already existing) so locked writable `UUID=auto` UKI boots
          // that convert `ephemeral`, `snapshot`, or `cloud_opt_in` profiles persist `{ cow_fs: { volume_uuid, writer_mode } }`.
          const needsFirstUuid = !profile?.root?.cow_fs?.volume_uuid;
          if (cloudMeta.failure || stage0DispatchFailure) {
            const failObj = stage0DispatchFailure ?? cloudMeta.failure;
            bootRes = {
              stage: 'stage0_menu',
              stage1_failure: {
                ...failObj,
                root_spec: failObj.root_spec ?? effectiveTarget.root,
                entry_id: failObj.entry_id
                  ?? effectiveOverride.bootEntryOverride?.qualified_id
                  ?? effectiveOverride.bootEntryOverride?.id
                  ?? effectiveOverride.bootEntry
                  ?? espInfo?.selected?.qualified_id
                  ?? espInfo?.selected?.id,
              },
            };
          } else if (needsFirstUuid && !effectiveTarget.backing) {
            bootRes = await kernelCtx.bootProfileStore.withProvisionLock(async () => {
              const freshProfile = await kernelCtx.bootProfileStore.load();
              const res = await runBoot(freshProfile, effectiveAttemptOpts);
              const transition = provisionedCowfsTransition(freshProfile, res);
              if (transition) {
                const claim = await kernelCtx.bootProfileStore.claimVolumeUuid(transition.volumeUuid, {
                  locked: true,
                  writerMode: transition.writerMode,
                });
                if (claim.profile) {
                  profile = claim.profile;
                  kernelCtx.stage0CachedProfile = claim.profile;
                }
                if (!claim.won && claim.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
                  // Another tab won first-boot provisioning: close our unexposed volume & reopen winner.
                  await kernelCtx.kernel.close_clean_root().catch(() => {});
                  const optsJson = Object.keys(effectiveAttemptOpts).length > 0 ? JSON.stringify(effectiveAttemptOpts) : undefined;
                  await kernelCtx.kernel.boot_vfs(optsJson);
                  return runBoot(claim.profile, effectiveAttemptOpts);
                }
              }
              return res;
            });
          } else {
            bootRes = await runBoot(profile, effectiveAttemptOpts);
          }

          // Track 4A: Automatic Stage 1 pre-blessing fallback — if an unblessed non-fallback A/B
          // kernel fails Stage 1 (either `stage1_recovery` or post-selection `stage0_menu` with
          // `stage1_failure` before blessing) and a blessed same-source fallback exists, cleanly
          // close the failed root, recheck committed trust, rebuild fallback root options,
          // dynamically dispatch the blessed fallback kernel, and boot it cleanly once.
          const legacyEtcResetRequired = bootRes?.stage === 'stage1_recovery' && isAmutableLegacyEtcRecovery(bootRes);
          const eligibleStage1MenuFailure = bootRes?.stage === 'stage0_menu'
            && Boolean(bootRes?.stage1_failure)
            && !cloudMeta.failure
            && !stage0DispatchFailure
            && !['cloud_auth_required', 'legacy_profile', 'legacy_etc_reset_required'].includes(bootRes.stage1_failure.kind);
          const eligibleStage1Failure = (bootRes?.stage === 'stage1_recovery' && !legacyEtcResetRequired)
            || eligibleStage1MenuFailure;
          if (
            eligibleStage1Failure
            && lastDispatchCtx
            && !lastDispatchCtx.fallbackUsed
            && !lastDispatchCtx.explicitSelection
          ) {
            const freshSnap = await readCurrentCommittedTrustAndSecurity();
            const failedQid = stage0EntryQualifiedId(lastDispatchCtx.entry);
            if (!isBootStateEntryBlessed(freshSnap.bootState, failedQid)) {
              const closeRes = await closeRootCleanlyForFallback();
              if (!closeRes.closed) {
                bootRes = {
                  stage: 'stage1_recovery',
                  recovery: {
                    reason: { kind: 'close_failed', detail: closeRes.detail },
                    message: `Refused automatic fallback because failed root volume could not close cleanly: ${closeRes.detail}`,
                    available_snapshots: [],
                  },
                };
              } else {
                const alreadyDecremented = freshSnap.bootState?.active_attempt?.qualified_id === failedQid;
                const pqcMod = freshSnap.parsedTrust ? await loadPqcVerify() : null;
                const fbRes = await fallbackAfterStage1BootFailure({
                  failedEntry: lastDispatchCtx.entry,
                  allEntries: lastDispatchCtx.allEntries,
                  reason: bootRes?.recovery?.message || bootRes?.stage1_failure?.message || 'Stage 1 boot failed before blessing',
                  bootState: freshSnap.bootState,
                  alreadyDecremented,
                  securityState: freshSnap.securityState,
                  trust: freshSnap.parsedTrust,
                  release: freshSnap.parsedRelease,
                  pqc: pqcMod,
                  readKernelBundle: async (_cand, linuxPath) => await kernelCtx.kernel.stage0_read_esp_kernel_bundle(
                    kernelCtx.cowfsStore,
                    linuxPath,
                    lastDispatchCtx.cloudEspOptsJson,
                  ),
                  bundledWasmBytes: lastDispatchCtx.bundledWasm,
                  bundledJsBytes: lastDispatchCtx.bundledJs,
                  bundledWasmPinSha384: kernelCtx.CLIENT_KERNEL_WASM_SHA384,
                  bundledJsPinSha384: kernelCtx.CLIENT_KERNEL_JS_SHA384,
                  allowUnsignedDev: freshSnap.allowUnsignedDev,
                  readStagedAsset: readStagedReleaseAsset,
                  currentActive: {
                    kernel: kernelCtx.kernel,
                    wasmBindgen: kernelCtx.activeWasmBindgen,
                    wasmSha384: kernelCtx.activeKernelWasmSha384,
                    glueSha384: kernelCtx.activeKernelGlueSha384,
                  },
                  kernelId: kernelCtx.kernelId,
                  persistBootState: async nextState => {
                    const rawJson = JSON.stringify(nextState);
                    await kernelCtx.persistBootStateJson(rawJson);
                    if (typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                      try { kernelCtx.kernel.set_boot_state_json(rawJson); } catch {}
                    }
                  },
                  recheckTrustBeforeActivate: makeTrustRecheckCallback(freshSnap.trustJson, freshSnap.securityStateJson),
                });
                if (fbRes.ok) {
                  if (!fbRes.instance.reused) {
                    await attachKernelInstance(
                      fbRes.instance.kernel,
                      fbRes.instance.wasmBindgen,
                      kernelCtx.bootOptsCached ?? {},
                    );
                    kernelCtx.activeKernelWasmSha384 = fbRes.verified.wasmSha384;
                    kernelCtx.activeKernelGlueSha384 = fbRes.verified.jsGlueSha384 ?? null;
                  } else {
                    await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
                  }
                  if (fbRes.bootState && typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                    try { kernelCtx.kernel.set_boot_state_json(JSON.stringify(fbRes.bootState)); } catch {}
                  }
                  const rebuilt = await buildFallbackAttemptOpts({
                    fbRes,
                    cloudEspTenant: lastDispatchCtx.cloudEspTenant,
                    cloudEspVolumeId: lastDispatchCtx.cloudEspVolumeId,
                    cloudEspExpectedPublicRoot: lastDispatchCtx.cloudEspExpectedPublicRoot,
                  });
                  if (rebuilt.failure) {
                    bootRes = {
                      stage: 'stage0_menu',
                      stage1_failure: {
                        ...rebuilt.failure,
                        entry_id: fbRes.qualifiedId,
                        root_spec: rebuilt.target.root,
                      },
                    };
                  } else {
                    kernelCtx.activeDispatchedKernel = {
                      qualifiedId: fbRes.qualifiedId,
                      entryId: fbRes.entry?.id ?? null,
                      linuxPath: fbRes.verified.linuxPath,
                      wasmPath: fbRes.verified.descriptor.wasm_path,
                      wasmSha384: fbRes.verified.wasmSha384,
                      releaseSeq: fbRes.verified.releaseSeq,
                      fallbackUsed: true,
                      fallbackFrom: fbRes.fallbackFrom,
                    };
                    lastDispatchCtx = { ...lastDispatchCtx, entry: fbRes.entry, fallbackUsed: true };
                    bootRes = await runBoot(profile, rebuilt.attemptOpts);
                  }
                }
              }
            }
          }

          kernelCtx.lastBootRes = bootRes;
          const legacyEtcResetFinal = bootRes?.stage === 'stage1_recovery' && isAmutableLegacyEtcRecovery(bootRes);
          if (bootRes?.stage === 'stage0_menu' || legacyEtcResetFinal) {
            let stage0Failure = bootRes.stage1_failure ?? null;
            if (legacyEtcResetFinal) {
              // Keep the kernel in `stage1_recovery` while paused in Stage 0 so
              // `stage0_reset_legacy_root` -> `kernel.boot_reset_root_volume(uuid)` is permitted.
              needsVfsResetBeforeRetry = true;
              stage0Failure = buildAmutableLegacyEtcFailure(bootRes.recovery, profile);
            } else {
              await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
            }
            try {
              espInfo = JSON.parse(await kernelCtx.kernel.stage0_inspect(
                kernelCtx.cowfsStore,
                profile ? JSON.stringify(profile) : undefined,
                kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined,
              ));
              await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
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
      const e = kernelCtx.failure(err);
      kernelCtx.stage0SelectionWait?.reject(err);
      kernelCtx.stage0SelectionWait = null;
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
    kernelCtx.lastBootRes = bootRes;
    let value = JSON.parse(await kernelCtx.kernel.init());
    let pid1AlreadyLaunched = false;
    if (bootRes?.stage === 'stage1') {
      // Signed Release v2 desktop boot: execute real packaged Stage 1 `/init` (`early_init.wasm`)
      // -> `/bin/switch_root` -> Stage 2 `/usr/bin/init` before establishing login sessions or
      // reporting `stage2` (WEB-R3-P1-02).
      kernelCtx.currentBootStage = 'stage1';
      const handoff = await kernelCtx.launchStage1InitAndWaitSwitchRoot(30_000);
      if (handoff.ok && kernelCtx.currentBootStage === 'stage2') {
        pid1AlreadyLaunched = true;
        bootRes = handoff.boot ?? readKernelBootStatus(kernelCtx.kernel) ?? { ...bootRes, stage: 'stage2' };
        kernelCtx.lastBootRes = bootRes;
      } else {
        let recoveredViaFallback = false;
        let closeFallbackError = null;
        if (
          runBootFn
          && lastDispatchCtx
          && !lastDispatchCtx.fallbackUsed
          && !lastDispatchCtx.explicitSelection
        ) {
          const freshSnap = await readCurrentCommittedTrustAndSecurity();
          const failedQid = stage0EntryQualifiedId(lastDispatchCtx.entry);
          if (!isBootStateEntryBlessed(freshSnap.bootState, failedQid)) {
            const closeRes = await closeRootCleanlyForFallback();
            if (!closeRes.closed) {
              closeFallbackError = `Refused automatic fallback because failed root volume could not close cleanly: ${closeRes.detail}`;
            } else {
              const pqcMod = freshSnap.parsedTrust ? await loadPqcVerify() : null;
              const fbRes = await fallbackAfterStage1BootFailure({
                failedEntry: lastDispatchCtx.entry,
                allEntries: lastDispatchCtx.allEntries,
                reason: handoff.error || 'Stage 1 /init failed before switch_root.',
                bootState: freshSnap.bootState,
                alreadyDecremented: true,
                securityState: freshSnap.securityState,
                trust: freshSnap.parsedTrust,
                release: freshSnap.parsedRelease,
                pqc: pqcMod,
                readKernelBundle: async (_cand, linuxPath) => await kernelCtx.kernel.stage0_read_esp_kernel_bundle(
                  kernelCtx.cowfsStore,
                  linuxPath,
                  lastDispatchCtx.cloudEspOptsJson,
                ),
                bundledWasmBytes: lastDispatchCtx.bundledWasm,
                bundledJsBytes: lastDispatchCtx.bundledJs,
                bundledWasmPinSha384: kernelCtx.CLIENT_KERNEL_WASM_SHA384,
                bundledJsPinSha384: kernelCtx.CLIENT_KERNEL_JS_SHA384,
                allowUnsignedDev: freshSnap.allowUnsignedDev,
                readStagedAsset: readStagedReleaseAsset,
                currentActive: {
                  kernel: kernelCtx.kernel,
                  wasmBindgen: kernelCtx.activeWasmBindgen,
                  wasmSha384: kernelCtx.activeKernelWasmSha384,
                  glueSha384: kernelCtx.activeKernelGlueSha384,
                },
                kernelId: kernelCtx.kernelId,
                persistBootState: async nextState => {
                  const rawJson = JSON.stringify(nextState);
                  await kernelCtx.persistBootStateJson(rawJson);
                  if (typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                    try { kernelCtx.kernel.set_boot_state_json(rawJson); } catch {}
                  }
                },
                recheckTrustBeforeActivate: makeTrustRecheckCallback(freshSnap.trustJson, freshSnap.securityStateJson),
              });
              if (fbRes.ok) {
                if (!fbRes.instance.reused) {
                  await attachKernelInstance(
                    fbRes.instance.kernel,
                    fbRes.instance.wasmBindgen,
                    kernelCtx.bootOptsCached ?? {},
                  );
                  kernelCtx.activeKernelWasmSha384 = fbRes.verified.wasmSha384;
                  kernelCtx.activeKernelGlueSha384 = fbRes.verified.jsGlueSha384 ?? null;
                } else {
                  await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
                }
                if (fbRes.bootState && typeof kernelCtx.kernel?.set_boot_state_json === 'function') {
                  try { kernelCtx.kernel.set_boot_state_json(JSON.stringify(fbRes.bootState)); } catch {}
                }
                const rebuilt = await buildFallbackAttemptOpts({
                  fbRes,
                  cloudEspTenant: lastDispatchCtx.cloudEspTenant,
                  cloudEspVolumeId: lastDispatchCtx.cloudEspVolumeId,
                  cloudEspExpectedPublicRoot: lastDispatchCtx.cloudEspExpectedPublicRoot,
                });
                if (!rebuilt.failure) {
                  kernelCtx.activeDispatchedKernel = {
                    qualifiedId: fbRes.qualifiedId,
                    entryId: fbRes.entry?.id ?? null,
                    linuxPath: fbRes.verified.linuxPath,
                    wasmPath: fbRes.verified.descriptor.wasm_path,
                    wasmSha384: fbRes.verified.wasmSha384,
                    releaseSeq: fbRes.verified.releaseSeq,
                    fallbackUsed: true,
                    fallbackFrom: fbRes.fallbackFrom,
                  };
                  lastDispatchCtx = { ...lastDispatchCtx, entry: fbRes.entry, fallbackUsed: true };
                  bootRes = await runBootFn(profile, rebuilt.attemptOpts);
                  kernelCtx.lastBootRes = bootRes;
                  value = JSON.parse(await kernelCtx.kernel.init());
                  if (bootRes?.stage === 'stage1') {
                    kernelCtx.currentBootStage = 'stage1';
                    const fbHandoff = await kernelCtx.launchStage1InitAndWaitSwitchRoot(30_000);
                    if (fbHandoff.ok && kernelCtx.currentBootStage === 'stage2') {
                      pid1AlreadyLaunched = true;
                      bootRes = fbHandoff.boot ?? readKernelBootStatus(kernelCtx.kernel) ?? { ...bootRes, stage: 'stage2' };
                      kernelCtx.lastBootRes = bootRes;
                      recoveredViaFallback = true;
                    }
                  } else if (bootRes?.stage === 'stage2') {
                    recoveredViaFallback = true;
                  }
                }
              }
            }
          }
        }
        if (!recoveredViaFallback) {
          kernelCtx.currentBootStage = closeFallbackError
            ? 'stage1_recovery'
            : (handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery');
          if (kernelCtx.currentBootStage === 'stage1_recovery') {
            bootRes = {
              ...(bootRes ?? {}),
              stage: 'stage1_recovery',
              recovery: {
                reason: {
                  kind: closeFallbackError ? 'close_failed' : 'stage1_init_failed',
                  detail: closeFallbackError || handoff.error || 'Stage 1 /init failed before switch_root.',
                },
                message: closeFallbackError || handoff.error || 'Stage 1 /init failed before switch_root.',
                available_snapshots: [],
              },
            };
            kernelCtx.lastBootRes = bootRes;
          }
          await kernelCtx.abortUnhealthyOfflineBoot();
        }
      }
    } else if (bootRes?.stage === 'stage1_recovery') {
      kernelCtx.currentBootStage = bootRes.stage;
      kernelCtx.stage0BootInFlight = false;
      pendingChoice?.onAttemptResult({ ok: false, stage: 'stage1_recovery', boot: bootRes, recovery: bootRes.recovery });
      pendingChoice = null;
      await kernelCtx.abortUnhealthyOfflineBoot();
    }
    await kernelCtx.restoreSeatPolicyForAccount();
    const { LoginCoordinator } = await import(kernelCtx.asset('/login-session.js'));
    const proof = kernelCtx.randomHex32();
    let lastLogin;
    kernelCtx.login = new LoginCoordinator({ host: kernelCtx.kernelId, proof,
      changed: value => {
        for (const pick of kernelCtx.guiPicks.values()) if (pick.session !== kernelCtx.guiSession()) kernelCtx.retirePick(pick, true);
        const id = value.session?.id;
        if (id && id !== lastLogin) {
          const previous = lastLogin;
          lastLogin = id;
          if (previous) void import(kernelCtx.asset('/executor-host.js')).then(async executor => {
            await kernelCtx.awaitLoginRefresh();
            if (lastLogin !== previous) return executor.endWorkspace(previous);
          }).catch(() => {});
        }
        kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'login', value: { ...value, services: null } });
      },
      call: async action => {
        try {
          return JSON.parse(await kernelCtx.kernel.login_session_action(JSON.stringify(action), kernelCtx.kernelId));
        } catch (error) {
          throw kernelCtx.failure(error);
        }
      },
    });
    await kernelCtx.login.tick();
    kernelCtx.currentBootStage = bootRes?.stage ?? (kernelCtx.currentBootStage === 'stage1' ? 'stage1' : 'stage2');
    kernelCtx.stage0BootInFlight = false;
    pendingChoice?.onAttemptResult({
      ok: kernelCtx.currentBootStage === 'stage2',
      stage: kernelCtx.currentBootStage,
      boot: bootRes,
      ...(kernelCtx.activeDispatchedKernel ? { activeKernel: kernelCtx.activeDispatchedKernel } : {}),
      ...(bootRes?.recovery ? { recovery: bootRes.recovery } : {}),
    });
    pendingChoice = null;
    if (kernelCtx.currentBootStage === 'stage2' && !pid1AlreadyLaunched) {
      void kernelCtx.launchLocalInit();
    } else if (kernelCtx.currentBootStage !== 'stage2') {
      if (kernelCtx.localInitState !== 'unavailable') kernelCtx.localInitState = 'recovery';
      kernelCtx.localInitError = bootRes?.recovery?.message ?? kernelCtx.localInitError;
      kernelCtx.broadcastInitStatus();
    }
    if (bootRes) kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'stage0-booted', value: bootRes });
    kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'started', value });
    return value;
  }).catch(async error => {
    kernelCtx.stage0ReadyReject(error);
    kernelCtx.stage0SelectionWait?.reject(error);
    kernelCtx.stage0SelectionWait = null;
    kernelCtx.stage0PausedState = null;
    kernelCtx.stage0BootInFlight = false;
    pendingChoice?.onAttemptResult({ ok: false, error });
    try {
      await kernelCtx.abortUnhealthyOfflineBoot();
    } finally {
      kernelCtx.kernel = undefined;
      kernelCtx.starting = undefined;
      kernelCtx.stage0Ready = kernelCtx.newStage0Ready();
    }
    throw error;
  });
  return kernelCtx.starting;
}

Object.assign(kernelCtx, {
  stage0CloudEsps,
  getCachedCloudEspEntries,
  clearStage0CloudEsps,
  clearKernelVolumeKeyMaterial,
  vaultHost,
  zeroizeVaultCustody,
  stage0CloudStatus,
  isLoopbackHost,
  mergeAuthenticatedBootOpts,
  refreshAuthenticatedBootTrustForReboot,
  boot,
  prepareCloudForCmdline,
});
}
