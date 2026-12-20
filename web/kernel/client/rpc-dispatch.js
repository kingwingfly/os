import {
  decodeBase64UrlStrict,
  loadPqcVerify,
  parseStrictJsonText,
  releaseId,
  verifyTrustRotationV3,
} from '../../release.js';
import { createCowfsStore } from '../cowfs-store.js';
import {
  buildCatalogDdiV4Transcript,
  CATALOG_DDI_V4_DOMAIN,
  encodeFields,
  executeKernelCloudSignOut,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  SLH_DSA_SHA2_256S_PK_BYTES,
  SLH_DSA_SHA2_256S_SIG_BYTES,
} from '../vault-host.js';
import { isStage2AfterSwitchRoot, readKernelBootStatus } from '../stage1-boot.js';

export function initRpcDispatch(kernelCtx) {
function broadcast(message) {
  for (const port of kernelCtx.ports) port.postMessage(message);
}
// execve of a pipeline's stages locally inside this instance's LocalProcessTable.
async function execs(args, seat, host) {
  const stages = (args.stages ?? []).map(stage => ({
    path: stage.path,
    local: stage.local,
    runtime: stage.runtime,
    parentPid: stage.parentPid,
    sessionId: stage.sessionId,
    serviceGrant: stage.serviceGrant,
    guiSystemImage: stage.guiSystemImage,
    ...(stage.remote !== undefined ? { remote: stage.remote } : {}),
    argv: stage.argv ?? [],
    env: stage.env ?? [],
    cwd: stage.cwd ?? '/',
    cgroup: stage.cgroup ?? '',
  }));
  const results = JSON.parse(await kernelCtx.kernel.execs(JSON.stringify(stages), !!args.sudo, seat ?? '', host));
  if (Array.isArray(results) && results.some(r => r?.ok?.pid != null && kernelCtx.kernel.is_service_image(r.ok.pid, 'kubelet'))) {
    await kernelCtx.ensureKubeletHostIfNeeded();
  }
  if (Array.isArray(results) && results.some(r => r?.ok?.pid != null && kernelCtx.kernel.is_service_image(r.ok.pid, 'netd'))) {
    await kernelCtx.ensureNetdHostIfNeeded();
  }
  return results;
}
// execve of one image: a pipeline of one stage.
async function exec(args, seat, host) {
  const [result] = await execs({ stages: [args], sudo: args.sudo }, seat, host);
  if (result.err) throw result.err;
  return result.ok;
}
function failure(error) {
  if (typeof error === 'string') {
    try { return JSON.parse(error); } catch { /* not our envelope */ }
  }
  // Structured cloning an Error keeps its message, but drops errno and detail. The
  // protocol carries a plain record so loader failures survive the worker boundary.
  if (error && typeof error === 'object' && error.errno) {
    return { errno: error.errno, detail: error.detail ?? error.message ?? error.errno,
      ...(error.execCommitted ? { execCommitted: true } : {}) };
  }
  return { errno: 'EIO', detail: String(error?.message ?? error) };
}
async function dispatch(message, host, tab, internal = false) {
  const { type, args = {} } = message;
  if (!internal && ['vfs_open_read', 'vfs_read_stream_chunk', 'vfs_close_read_stream'].includes(type)) {
    const executor = await import(kernelCtx.asset('/executor-host.js'));
    const { id } = await executor.currentWorkspace();
    return dispatch({ type, args: { ...args, sessionId: id } }, host, tab, true);
  }
  if (!internal && (type.startsWith('proc_') || type.startsWith('kfd_') ||
      ['sys_mount', 'sys_umount2', 'session_begin', 'session_end', 'set_active_session'].includes(type))) throw { errno: 'EPERM' };
  switch (type) {
    case 'init': return kernelCtx.boot();
    case 'version': return kernelCtx.kernel.version();
    case 'instance_id': return kernelCtx.kernel.instance_id();
    case 'namespace': return kernelCtx.kernel.namespace();
    case 'workspace_credentials': return JSON.parse(kernelCtx.kernel.workspace_credentials());
    case 'sync_account': {
      // Phase 4 R7 (R6-M24): Guard account mutation against in-flight machine reboot /
      // root lifecycle transitions so `machine_init_action(reboot)` never fails EPERM post-close.
      if (kernelCtx.machineRebootInFlight || kernelCtx.pendingPowerAction || kernelCtx.rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      let prevUid = null;
      try { prevUid = JSON.parse(kernelCtx.kernel.workspace_credentials())?.uid ?? null; } catch {}
      const value = JSON.parse(kernelCtx.kernel.sync_account(typeof args === 'string' ? args : JSON.stringify(args)));
      if (prevUid !== null && typeof value?.uid === 'number' && value.uid !== prevUid) {
        kernelCtx.resetPinnedVarlinkHost();
        kernelCtx.clearKernelVolumeKeyMaterial();
        kernelCtx.clearStage0CloudEsps();
      }
      await kernelCtx.restoreSeatPolicyForAccount();
      return value;
    }
    case 'machine_init_action': {
      const action = args.action ?? args;
      if (action?.op === 'reboot') {
        // Phase 4 R6 (R5-M20): Serialize direct `machine_init_action` reboot against in-flight
        // `machine_reboot`, `system_power_action`, and root lifecycle transitions so a direct
        // reboot can never advance `state.boot` out from under `machine_reboot`.
        if (kernelCtx.machineRebootInFlight || kernelCtx.pendingPowerAction || kernelCtx.rootLifecycleInFlight > 0) {
          throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
        }
        kernelCtx.machineRebootInFlight = true;
        try {
          await kernelCtx.refreshAuthenticatedBootTrustForReboot();
          return JSON.parse(await kernelCtx.kernel.machine_init_action(JSON.stringify(action), host));
        } finally {
          kernelCtx.machineRebootInFlight = false;
        }
      }
      return JSON.parse(await kernelCtx.kernel.machine_init_action(JSON.stringify(action), host));
    }
    case 'login_session_action': {
      const action = args.action ?? args;
      const value = JSON.parse(await kernelCtx.kernel.login_session_action(JSON.stringify(action), host));
      if (action?.op === 'seat_policy' && typeof value?.uid === 'number' && value?.seat_policy) {
        await kernelCtx.writeSeatPolicy(value.uid, value.seat_policy.sharing, value.seat_policy.revision);
      }
      return value;
    }
    case 'boot_status': {
      await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
      const status = JSON.parse(kernelCtx.kernel.boot_status());
      const base = kernelCtx.currentBootStage === 'stage1_recovery' ? { ...status, ...kernelCtx.lastBootRes } : status;
      return {
        ...base,
        ...(kernelCtx.currentBootStage !== 'stage2' ? { stage: kernelCtx.currentBootStage } : {}),
        init_state: kernelCtx.localInitState,
        boot_healthy: kernelCtx.bootHealthMarked,
        worker_instance_id: kernelCtx.kernelId,
        workerInstanceId: kernelCtx.kernelId,
      };
    }
    case 'boot_menu_inspect': return JSON.parse(await kernelCtx.kernel.boot_menu_inspect());
    case 'set_trust': {
      // H3 / F4: Propagate post-boot dual-signed trust rotation into the running kernel
      // (authorizing against committed IndexedDB trust head when available).
      let trustJson = typeof args?.trustJson === 'string' && args.trustJson ? args.trustJson : null;
      if (typeof indexedDB !== 'undefined') {
        const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
        kernelCtx.offlineInstaller ??= createOfflineInstaller();
        const st = await kernelCtx.offlineInstaller.getState();
        if (st?.trustRoot?.rawTrustB64) {
          const committedTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
            decodeBase64UrlStrict(st.trustRoot.rawTrustB64),
          );
          if (trustJson && trustJson !== committedTrustJson) {
            throw { errno: 'EPERM', detail: 'set_trust rejected: trustJson does not match committed IndexedDB trust head.' };
          }
          trustJson = committedTrustJson;
        } else if (kernelCtx.bootOptsCached?.trustJson) {
          throw { errno: 'EPERM', detail: 'set_trust rejected: no committed IndexedDB trust head to authorize trust replacement.' };
        }
      }
      if (!trustJson) {
        throw { errno: 'EINVAL', detail: 'set_trust requires non-empty trustJson.' };
      }
      if (typeof kernelCtx.kernel.set_trust === 'function') {
        kernelCtx.kernel.set_trust(trustJson);
      }
      if (typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
        kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
      }
      kernelCtx.bootOptsCached = {
        ...(kernelCtx.bootOptsCached ?? {}),
        trustJson,
        allowUnsignedKernel: false,
      };
      return { ok: true };
    }
    case 'boot_cowfs_root': {
      if (kernelCtx.machineRebootInFlight || kernelCtx.pendingPowerAction || kernelCtx.rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or power transition is in progress.' };
      }
      kernelCtx.rootLifecycleInFlight++;
      try {
        await kernelCtx.refreshAuthenticatedBootTrustForReboot();
        const store = args.store ?? kernelCtx.cowfsStore ?? createCowfsStore();
        const callerOpts = args.opts != null
          ? (typeof args.opts === 'string' ? JSON.parse(args.opts) : args.opts)
          : {};
        const mergedOpts = kernelCtx.mergeAuthenticatedBootOpts(callerOpts, kernelCtx.bootOptsCached);
        if (typeof kernelCtx.activeKernelWasmSha384 === 'string' && kernelCtx.activeKernelWasmSha384) {
          mergedOpts.dispatchedKernelSha384 = kernelCtx.activeKernelWasmSha384;
        }
        const optsJson = Object.keys(mergedOpts).length > 0 ? JSON.stringify(mergedOpts) : undefined;
        const raw = await kernelCtx.kernel.boot_cowfs_root(
          store,
          args.profile != null ? (typeof args.profile === 'string' ? args.profile : JSON.stringify(args.profile)) : undefined,
          optsJson,
        );
        kernelCtx.lastBootRes = JSON.parse(raw);
        kernelCtx.currentBootStage = kernelCtx.lastBootRes.stage;
        if (kernelCtx.currentBootStage === 'stage1_recovery') await kernelCtx.abortUnhealthyOfflineBoot();
        return kernelCtx.lastBootRes;
      } finally {
        kernelCtx.rootLifecycleInFlight--;
      }
    }
    case 'close_clean_root': {
      if (kernelCtx.machineRebootInFlight || kernelCtx.pendingPowerAction || kernelCtx.rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or power transition is in progress.' };
      }
      kernelCtx.rootLifecycleInFlight++;
      try {
        return JSON.parse(await kernelCtx.kernel.close_clean_root());
      } finally {
        kernelCtx.rootLifecycleInFlight--;
      }
    }
    case 'system_power_action': {
      const action = args.action === 'poweroff' ? 'poweroff' : args.action === 'reboot' ? 'reboot' : null;
      if (!action) throw { errno: 'EINVAL', detail: 'expected action reboot or poweroff' };
      const bootMenu = action === 'reboot' && Boolean(args.bootMenu);
      if (kernelCtx.pendingPowerAction) {
        if (kernelCtx.pendingPowerAction.timedOut) {
          throw { errno: 'EBUSY', detail: `PID 1 ${kernelCtx.pendingPowerAction.action} teardown is still in progress after timeout` };
        }
        if (kernelCtx.pendingPowerAction.action !== action) {
          throw { errno: 'EBUSY', detail: `a system ${kernelCtx.pendingPowerAction.action} is already in progress` };
        }
        if (bootMenu) {
          kernelCtx.pendingPowerAction.bootMenu = true;
          kernelCtx.pendingRebootBootMenu = true;
        }
        return kernelCtx.pendingPowerAction.promise;
      }
      if (kernelCtx.machineRebootInFlight || kernelCtx.rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      // Phase 4 R6 (R5-M12) + R7 (R6-M25, R6-L8, R6-M26): Claim `pendingPowerAction` and
      // `rootLifecycleInFlight` synchronously BEFORE any `await`, never create a floating
      // rejected `.finally()` promise, and keep lifecycle guards held on timeout while PID 1
      // teardown is still active.
      if (bootMenu) kernelCtx.pendingRebootBootMenu = true;
      else if (action === 'poweroff') kernelCtx.pendingRebootBootMenu = false;
      let resolveWait, rejectWait, timer = null;
      const done = new Promise((res, rej) => { resolveWait = res; rejectWait = rej; });
      const tracked = new Promise((res, rej) => {
        done.then(
          val => { if (timer) clearTimeout(timer); res(val); },
          err => { if (timer) clearTimeout(timer); rej(err); },
        );
      });
      tracked.catch(() => {});
      let releasedLifecycle = false;
      const releaseLifecycle = () => {
        if (releasedLifecycle) return;
        releasedLifecycle = true;
        kernelCtx.rootLifecycleInFlight--;
      };
      const powerEntry = {
        action,
        bootMenu,
        timedOut: false,
        initPromise: null,
        resolve: resolveWait,
        reject: rejectWait,
        releaseLifecycle,
        promise: tracked,
      };
      kernelCtx.pendingPowerAction = powerEntry;
      kernelCtx.rootLifecycleInFlight++;
      try {
        kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
        if (kernelCtx.localInitState === 'starting') {
          const startDeadline = Date.now() + 4000;
          while (kernelCtx.localInitState === 'starting' && Date.now() < startDeadline) {
            await new Promise(r => setTimeout(r, 25));
          }
        }
        if (kernelCtx.pendingPowerAction !== powerEntry) {
          try {
            return await tracked;
          } finally {
            releaseLifecycle();
          }
        }
        if (kernelCtx.localInitState === 'starting' && (kernelCtx.localInitJob || kernelCtx.localInitRunning || kernelCtx.localInitPromise)) {
          throw { errno: 'EBUSY', detail: 'PID 1 is still starting; cannot close root storage while /init is active.' };
        }
        if (kernelCtx.localInitState === 'running' && kernelCtx.localInitJob) {
          powerEntry.initPromise = kernelCtx.localInitPromise;
          timer = setTimeout(() => {
            if (kernelCtx.pendingPowerAction === powerEntry) {
              const pid1Active = Boolean(kernelCtx.localInitRunning || kernelCtx.localInitJob || kernelCtx.localInitPromise);
              if (pid1Active) {
                powerEntry.timedOut = true;
              } else {
                kernelCtx.pendingPowerAction = null;
                kernelCtx.pendingRebootBootMenu = false;
                releaseLifecycle();
              }
              rejectWait({ errno: 'ETIMEDOUT', detail: `timed out waiting for PID 1 ${action}` });
            }
          }, kernelCtx.POWER_ACTION_TIMEOUT_MS);
          let rpcAcceptedAndExited = false;
          try {
            const rpcRes = await kernelCtx.kernel.system_power_control_rpc(action, kernelCtx.guiExecutor.mountSocketOp);
            if (rpcRes && rpcRes.status === 'error') {
              throw {
                errno: rpcRes.errno || 'EIO',
                detail: rpcRes.message || `PID 1 rejected ${action}`,
              };
            }
            kernelCtx.scheduleKillReconcile();
          } catch (err) {
            const e = failure(err);
            if (e.errno === 'ECONNRESET' || e.errno === 'EPIPE') {
              // PID 1 may have accepted the request and exited immediately before draining its reply.
              await new Promise(r => setTimeout(r, 50));
              if (kernelCtx.pendingPowerAction !== powerEntry || !kernelCtx.localInitRunning || kernelCtx.localInitState === 'stopped') {
                rpcAcceptedAndExited = true;
              }
            }
            if (!rpcAcceptedAndExited) {
              if (timer) clearTimeout(timer);
              if (kernelCtx.pendingPowerAction === powerEntry) kernelCtx.pendingPowerAction = null;
              kernelCtx.pendingRebootBootMenu = false;
              rejectWait(err);
              releaseLifecycle();
              throw err;
            }
          }
          try {
            return await tracked;
          } finally {
            if (!powerEntry.timedOut || (!kernelCtx.localInitRunning && !kernelCtx.localInitJob && !kernelCtx.localInitPromise)) {
              if (kernelCtx.pendingPowerAction === powerEntry) kernelCtx.pendingPowerAction = null;
              releaseLifecycle();
            }
          }
        }
        // Fallback when PID 1 is not running (e.g., Stage 0 / recovery / already stopped): flush & close root directly.
        const closed = JSON.parse(await kernelCtx.kernel.close_clean_root());
        if (closed?.clean === false || closed?.shutdown?.clean === false) {
          kernelCtx.pendingRebootBootMenu = false;
          const err = { errno: 'EIO', detail: 'Root volume did not close cleanly.' };
          if (kernelCtx.pendingPowerAction === powerEntry) kernelCtx.pendingPowerAction = null;
          rejectWait(err);
          releaseLifecycle();
          throw err;
        }
        const effectiveBootMenu = action === 'reboot' && Boolean(powerEntry.bootMenu || closed?.reboot_menu || kernelCtx.pendingRebootBootMenu);
        kernelCtx.pendingRebootBootMenu = false;
        kernelCtx.desktopActive = false;
        kernelCtx.activeDesktopShell = null;
        kernelCtx.stopLingeringGuiJobs();
        if (action === 'poweroff') {
          kernelCtx.resetPinnedVarlinkHost();
          kernelCtx.zeroizeVaultCustody({ broadcastType: 'vault-locked' });
          broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'system-poweroff', value: { clean: true } });
        } else {
          kernelCtx.resetPinnedVarlinkHost();
          kernelCtx.clearKernelVolumeKeyMaterial();
        }
        kernelCtx.stage1CrypttabBroker.cancelAll('power_action');
        kernelCtx.clearStage0CloudEsps();
        const result = { ok: true, action, bootMenu: effectiveBootMenu, clean: true, closed };
        if (kernelCtx.pendingPowerAction === powerEntry) kernelCtx.pendingPowerAction = null;
        resolveWait(result);
        releaseLifecycle();
        return result;
      } catch (err) {
        if (timer) clearTimeout(timer);
        const keepLockedForActivePid1 = Boolean(
          powerEntry.timedOut && (kernelCtx.localInitRunning || kernelCtx.localInitJob || kernelCtx.localInitPromise),
        );
        if (!keepLockedForActivePid1) {
          if (kernelCtx.pendingPowerAction === powerEntry) kernelCtx.pendingPowerAction = null;
          kernelCtx.pendingRebootBootMenu = false;
          rejectWait(err);
          releaseLifecycle();
        }
        throw err;
      }
    }
    case 'flush_root': return JSON.parse(await kernelCtx.kernel.flush_root());
    case 'flush_pending_cloud_revocations': return JSON.parse(await kernelCtx.kernel.flush_pending_cloud_revocations());
    case 'cloud_status': return JSON.parse(kernelCtx.kernel.cloud_status());
    case 'cloud_sign_in': {
      const prevCloud = kernelCtx.stage0CloudStatus();
      const nextCloudUser = String(args.cloudUser ?? '');
      const nextCloudUid = Number(args.cloudUid ?? 0);
      if (
        prevCloud?.signed_in === true
        && (prevCloud.cloud_uid !== nextCloudUid || prevCloud.cloud_user !== nextCloudUser)
      ) {
        kernelCtx.clearKernelVolumeKeyMaterial();
      }
      // Phase 2 R8 (#1094) hardening: unconditionally bump/reset portal cloud session state before
      // awaiting `kernel.cloud_sign_in` to close the narrow same-UID concurrent sign-out race.
      kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
      kernelCtx.kernelCloudSignInSeq += 1;
      kernelCtx.lastKernelCloudSignInUid = nextCloudUid;
      kernelCtx.lastKernelCloudSignInScope = null;
      const res = JSON.parse(await kernelCtx.kernel.cloud_sign_in(
        nextCloudUser,
        nextCloudUid,
        Number(args.cloudGid ?? 0),
        JSON.stringify(args.cloudGroups ?? []),
        args.scope != null ? (typeof args.scope === 'string' ? args.scope : JSON.stringify(args.scope)) : undefined,
      ));
      kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
      // Codex Finding #27: drive `cloud-online.target` / scoped `cloud.mount` + `devattach@*` through PID 1.
      if (res?.signed_in) {
        await kernelCtx.driveCloudOnlineTarget('start', res.scope ?? null);
      }
      return res;
    }
    case 'cloud_sign_out': {
      // H17 + B1 + R5 H6: Capture any currently authorized `cloud_sign_out` account portal before
      // bumping `cloud_session_gen`, so `POST /api/cloud-auth/logout` can confirm live authorization
      // right before `kernel.cloud_sign_out()` and verify no newer sign-in/switch occurred.
      let eligibleSignOutPortals = [];
      for (const p of kernelCtx.guiPortals.values()) {
        if (
          p.kind === 'account'
          && p.action?.action === 'cloud_sign_out'
          && kernelCtx.livePortalCloudAccess(p, { requireSameSessionGen: true })
        ) {
          eligibleSignOutPortals.push(p);
        }
      }
      kernelCtx.stage1CrypttabBroker.cancelAll('cloud_sign_out');
      kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: true });
      const signOutSessionGen = kernelCtx.portalCloudMint.getSessionGen();
      // Zeroize any unlocked PQC secret bundle immediately on cloud logout and notify sibling tabs (H5),
      // EXCEPT when invoked for a remote BroadcastChannel invalidation (Codex New High 1: no feedback loop).
      // R6 H3 (#1081) + R7 H3 (#1087/#1088): Skip teardown stages if a newer sign-in already bumped
      // `portalCloudMint`'s generation; otherwise re-verify `binding.cloudAccess` right before
      // `kernel.cloud_sign_out()`, advance `portalCloudMint` once on completion, and stamp
      // `selfSignOutGen` to that exact post-`invalidate()` generation.
      let invalidated = false;
      let ranKernelSignOut = false;
      try {
        const res = await executeKernelCloudSignOut({
          args,
          zeroizeVaultCustody: kernelCtx.zeroizeVaultCustody,
          getCloudStatus: () => (kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null),
          driveCloudOnlineTarget: async (action) => {
            if (kernelCtx.portalCloudMint.getSessionGen() !== signOutSessionGen) return;
            return await kernelCtx.driveCloudOnlineTarget(action);
          },
          cloudSignOut: async () => {
            if (kernelCtx.portalCloudMint.getSessionGen() !== signOutSessionGen) {
              eligibleSignOutPortals = [];
              return kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null;
            }
            eligibleSignOutPortals = eligibleSignOutPortals.filter(
              p => kernelCtx.livePortalCloudAccess(p, { requireSameSessionGen: false }),
            );
            ranKernelSignOut = true;
            return JSON.parse(await kernelCtx.kernel.cloud_sign_out());
          },
        });
        const unchanged = kernelCtx.portalCloudMint.getSessionGen() === signOutSessionGen;
        const postGen = (unchanged || ranKernelSignOut) ? kernelCtx.portalCloudMint.invalidate() : null;
        invalidated = true;
        if (unchanged && ranKernelSignOut) {
          for (const p of eligibleSignOutPortals) {
            p.selfSignOutGen = postGen;
          }
        }
        return {
          ...(res && typeof res === 'object' ? res : {}),
          cloud_session_gen: unchanged && ranKernelSignOut ? postGen : null,
        };
      } finally {
        if (!invalidated) kernelCtx.portalCloudMint.invalidate();
      }
    }
    case 'revoke_cloud_tokens_only': {
      kernelCtx.stage1CrypttabBroker.cancelAll('cloud_tokens_revoked');
      kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: true });
      kernelCtx.zeroizeVaultCustody({ broadcastType: 'vault-logout' });
      try {
        return JSON.parse(await kernelCtx.kernel.revoke_cloud_tokens_only());
      } finally {
        kernelCtx.portalCloudMint.invalidate();
      }
    }
    case 'portal_cloud_api': {
      // B2 & B3: Dispatch AccountPortal Cloud API requests strictly inside the kernel Worker
      // using the live surface PID's scoped `X-Process-Token` + `X-OS-Instance` and atomic
      // `X-OS-Expected-Uid` binding (never leaking raw process tokens to page JS or falling back
      // to uncredentialed browser-cookie scope).
      const reqId = args?.portalRequest;
      const portal = Number.isInteger(reqId) ? kernelCtx.guiPortals.get(reqId) : null;
      if (!portal || portal.kind !== 'account' || !portal.cloudAccess || !kernelCtx.currentPortal(portal)) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Permission denied.' }) };
      }
      const method = typeof args?.method === 'string' ? args.method : '';
      const path = typeof args?.path === 'string' ? args.path : '';
      const bodyJson = args?.bodyJson === undefined || args?.bodyJson === null ? null : args.bodyJson;
      const expectedUid = args?.expectedUid === undefined || args?.expectedUid === null ? null : args.expectedUid;
      const pAct = portal.action;
      const matchesCloudApi = pAct?.action === 'cloud_api'
        && pAct.method === method
        && pAct.path === path
        && (pAct.body_json ?? null) === bodyJson
        && (pAct.expected_uid ?? null) === expectedUid;
      const matchesRewrapList = pAct?.action === 'rewrap_publisher_key'
        && method === 'GET'
        && bodyJson === null
        && expectedUid === null
        && typeof pAct.org_slug === 'string'
        && pAct.org_slug.length > 0
        && path === `/api/cloud/orgs/${encodeURIComponent(pAct.org_slug.trim())}/publisher-keys`;
      if (!matchesCloudApi && !matchesRewrapList) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Portal request mismatch.' }) };
      }
      const MAX_PATH_BYTES = 1024;
      const MAX_REQ_BYTES = 256 * 1024;
      const MAX_RESP_BYTES = 512 * 1024;
      const enc = new TextEncoder();
      const qIdx = path.indexOf('?');
      const pathname = qIdx >= 0 ? path.slice(0, qIdx) : path;
      const isVolumePortalPath = pathname === '/api/volumes/members-keys'
        || /^\/api\/volumes\/[A-Za-z0-9._-]{1,128}\/dek-requests(?:\/[A-Za-z0-9._-]{1,128}(?:\/(?:approve|deny))?)?$/.test(pathname);
      const pathOk = typeof path === 'string'
        && path.startsWith('/')
        && enc.encode(path).length <= MAX_PATH_BYTES
        && !/[\x00-\x20\x7f\\#]/.test(path)
        && !pathname.includes('..')
        && !pathname.includes('//')
        && !/%(2e|2f|5c|00)/i.test(pathname)
        && (
          pathname === '/api/cloud'
          || pathname.startsWith('/api/cloud/')
          || isVolumePortalPath
        );
      // Phase 3 R3-H19 + R4-H11: `/api/volumes/*` portal routes require unstripped
      // `ServiceMintKind::Volumes`. `/api/cloud/*` (including sysroot `DELETE`/`PATCH` and
      // `PUT .../posix`) stays on `cloud_control` to match `/dev/cloud-ctl` (`#1180`/`#1189`):
      // eligible desktop sessions strip only `volumes`/`volume_ids` while keeping standalone
      // `ro_volume_ids` intact across `RemoteScope::attenuate`/`contains` and Worker
      // `sysroot_forced_ro`/`require_iam`, blocking RO ESP mutations without breaking create+delete
      // of scratch sysroots outside `volume_ids` or triggering single-PID token displacement.
      const mintKind = isVolumePortalPath ? 'volumes' : 'cloud_control';
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || !pathOk) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid Cloud API method or path.' }) };
      }
      if (method === 'GET' && bodyJson !== null) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'GET requests cannot carry a body.' }) };
      }
      if (bodyJson !== null && (typeof bodyJson !== 'string' || bodyJson.includes('\0') || enc.encode(bodyJson).length > MAX_REQ_BYTES)) {
        return { http_status: 413, body_json: JSON.stringify({ error: 'Cloud API request body is invalid or exceeds limit.' }) };
      }
      if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid expected_uid on Cloud API request.' }) };
      }
      const readBounded = async response => {
        if (response?.body && typeof response.body.getReader === 'function') {
          const reader = response.body.getReader();
          const chunks = [];
          let total = 0;
          try {
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength) {
                total += value.byteLength;
                if (total > MAX_RESP_BYTES) {
                  await reader.cancel().catch(() => {});
                  return { tooLarge: true, text: '' };
                }
                chunks.push(value);
              }
            }
          } finally {
            try { reader.releaseLock(); } catch {}
          }
          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            merged.set(c, off);
            off += c.byteLength;
          }
          return { tooLarge: false, text: new TextDecoder().decode(merged) };
        }
        const raw = await response.text();
        if (enc.encode(raw).length > MAX_RESP_BYTES) {
          return { tooLarge: true, text: '' };
        }
        return { tooLarge: false, text: raw };
      };
      try {
        const startCloudGen = kernelCtx.portalCloudMint.getSessionGen();
        const portalCloudStillValid = () => (
          kernelCtx.currentPortal(portal)
          && Boolean(portal.cloudAccess)
          && portal.cloudSessionGen === startCloudGen
          && kernelCtx.portalCloudMint.getSessionGen() === startCloudGen
        );
        let failedToken = null;
        for (let attempt = 0; attempt < 2; attempt++) {
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          const minted = await kernelCtx.coalescePortalCloudMint(
            portal.pid >>> 0,
            expectedUid,
            attempt > 0,
            failedToken,
            startCloudGen,
            mintKind,
          );
          // H17: Re-verify live portal, cloudAccess, and session generation AFTER awaiting mint
          // and immediately BEFORE dispatching `fetch`.
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          if (!minted || minted.ok !== true) {
            const st = Number.isInteger(minted?.status) ? minted.status : 403;
            return {
              http_status: st,
              body_json: JSON.stringify({ error: minted?.error || 'Permission denied.' }),
            };
          }
          const beforeUid = Number.isInteger(minted.uid) ? minted.uid : null;
          const reqHeaders = {
            Accept: 'application/json',
            'X-Process-Token': minted.token,
            'X-OS-Instance': minted.instance_id,
          };
          if (expectedUid !== null) {
            reqHeaders['X-OS-Expected-Uid'] = String(expectedUid);
          }
          const fetchOpts = {
            method,
            credentials: 'same-origin',
            redirect: 'error',
            cache: 'no-store',
            headers: reqHeaders,
          };
          if (bodyJson !== null) {
            reqHeaders['Content-Type'] = 'application/json';
            fetchOpts.body = bodyJson;
          }
          const resp = await fetch(path, fetchOpts);
          if (!portalCloudStillValid()) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          if (resp.status >= 300 && resp.status < 400) {
            return { http_status: 502, body_json: JSON.stringify({ error: 'Upstream Cloud API redirect rejected.' }) };
          }
          const read = await readBounded(resp);
          if (read.tooLarge) {
            return { http_status: 502, body_json: JSON.stringify({ error: 'Upstream response exceeded Cloud API portal limit.' }) };
          }
          let afterCloud = null;
          try { afterCloud = JSON.parse(kernelCtx.kernel.cloud_status()); } catch {}
          const afterUid = afterCloud?.signed_in && typeof afterCloud.cloud_uid === 'number'
            ? afterCloud.cloud_uid
            : null;
          if (
            !portalCloudStillValid()
            || (expectedUid !== null && afterUid !== expectedUid)
            || (expectedUid === null && beforeUid !== null && afterUid !== beforeUid)
          ) {
            return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
          }
          const trimmed = read.text.trim();
          let outBody = trimmed ? read.text : '{}';
          let httpStatus = resp.status;
          let parsedErr = null;
          try {
            const p = JSON.parse(outBody);
            if (typeof p?.error === 'string') parsedErr = p.error;
          } catch {
            if (httpStatus >= 200 && httpStatus < 300) {
              httpStatus = 502;
              outBody = JSON.stringify({ error: 'Upstream Cloud API returned malformed JSON.' });
            } else {
              outBody = JSON.stringify({ error: read.text.slice(0, 512) || `HTTP ${httpStatus}` });
            }
          }
          if (
            attempt === 0
            && httpStatus === 401
            && parsedErr
            && /policy epoch is stale|invalid or expired service credential/i.test(parsedErr)
          ) {
            failedToken = minted.token;
            continue;
          }
          return { http_status: httpStatus, body_json: outBody };
        }
        return { http_status: 401, body_json: JSON.stringify({ error: 'Service credential policy epoch is stale.' }) };
      } catch (err) {
        return { http_status: 502, body_json: JSON.stringify({ error: String(err?.message ?? err ?? 'Cloud API request failed.') }) };
      }
    }
    case 'portal_verify_catalog': {
      // Phase 3 (#134): Fetch catalog items + independent trust anchors (`/api/cloud/trust/publisher-pins`
      // and `/api/cloud/trust/delegations`) strictly inside the Worker using the live portal's scoped
      // `X-Process-Token` + `X-OS-Instance` + `X-OS-Expected-Uid` (`redirect: 'error'`), then verify
      // BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` via lazy compile-time-pinned `dist/pqc_verify_bg.wasm`.
      // Never trusts raw pubkeys embedded in catalog metadata!
      const reqId = args?.portalRequest;
      const portal = Number.isInteger(reqId) ? kernelCtx.guiPortals.get(reqId) : null;
      if (!portal || portal.kind !== 'account' || !portal.cloudAccess || !kernelCtx.currentPortal(portal)) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Permission denied.' }) };
      }
      const pAct = portal.action;
      const scope = args?.scope === undefined || args?.scope === null || args?.scope === '' ? null : String(args.scope);
      const kind = args?.kind === undefined || args?.kind === null || args?.kind === '' ? null : String(args.kind);
      const org = args?.org === undefined || args?.org === null || args?.org === '' ? null : String(args.org);
      const targetScopeOrg = args?.targetScopeOrg === undefined || args?.targetScopeOrg === null || args?.targetScopeOrg === ''
        ? null
        : String(args.targetScopeOrg);
      const includeRevoked = Boolean(args?.includeRevoked);
      const expectedUid = args?.expectedUid === undefined || args?.expectedUid === null ? null : args.expectedUid;
      if (
        pAct?.action !== 'verify_catalog'
        || (pAct.scope ?? null) !== scope
        || (pAct.kind ?? null) !== kind
        || (pAct.org ?? null) !== org
        || (pAct.target_scope_org ?? null) !== targetScopeOrg
        || Boolean(pAct.include_revoked) !== includeRevoked
        || (pAct.expected_uid ?? null) !== expectedUid
      ) {
        return { http_status: 403, body_json: JSON.stringify({ error: 'Portal request mismatch.' }) };
      }
      if (scope !== null && !['official_public', 'private', 'org'].includes(scope)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid catalog scope filter.' }) };
      }
      if (kind !== null && !['rootfs', 'boot', 'sysext', 'confext', 'home'].includes(kind)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid DDI kind filter.' }) };
      }
      if (org !== null && (!/^[A-Za-z0-9._-]{1,64}$/.test(org) || org === '.' || org === '..')) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid organization slug filter.' }) };
      }
      if (targetScopeOrg !== null && (!/^[A-Za-z0-9._-]{1,64}$/.test(targetScopeOrg) || targetScopeOrg === '.' || targetScopeOrg === '..')) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid target_scope_org slug.' }) };
      }
      if (expectedUid !== null && (!Number.isInteger(expectedUid) || expectedUid < 0 || expectedUid > 0xffffffff)) {
        return { http_status: 400, body_json: JSON.stringify({ error: 'Invalid expected_uid.' }) };
      }
      const startCloudGen = kernelCtx.portalCloudMint.getSessionGen();
      const portalCloudStillValid = () => (
        kernelCtx.currentPortal(portal)
        && Boolean(portal.cloudAccess)
        && portal.cloudSessionGen === startCloudGen
        && kernelCtx.portalCloudMint.getSessionGen() === startCloudGen
      );
      const enc = new TextEncoder();
      const readTextMax = async (response, maxBytes) => {
        if (response?.body && typeof response.body.getReader === 'function') {
          const reader = response.body.getReader();
          const chunks = [];
          let total = 0;
          try {
            for (;;) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength) {
                total += value.byteLength;
                if (total > maxBytes) {
                  await reader.cancel().catch(() => {});
                  return { tooLarge: true, text: '' };
                }
                chunks.push(value);
              }
            }
          } finally {
            try { reader.releaseLock(); } catch {}
          }
          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
          return { tooLarge: false, text: new TextDecoder().decode(merged) };
        }
        const raw = await response.text();
        if (enc.encode(raw).length > maxBytes) return { tooLarge: true, text: '' };
        return { tooLarge: false, text: raw };
      };
      const scopedGet = async (urlPath, maxBytes = 2 * 1024 * 1024) => {
        let failedToken = null;
        for (let attempt = 0; attempt < 2; attempt++) {
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          const minted = await kernelCtx.coalescePortalCloudMint(portal.pid >>> 0, expectedUid, attempt > 0, failedToken, startCloudGen);
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          if (!minted || minted.ok !== true) {
            return { status: Number.isInteger(minted?.status) ? minted.status : 403, data: { error: minted?.error || 'Permission denied.' } };
          }
          const headers = {
            Accept: 'application/json',
            'X-Process-Token': minted.token,
            'X-OS-Instance': minted.instance_id,
            ...(expectedUid !== null ? { 'X-OS-Expected-Uid': String(expectedUid) } : {}),
          };
          const resp = await fetch(urlPath, { method: 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store', headers });
          if (!portalCloudStillValid()) return { status: 409, data: { error: 'cloud_session_changed' } };
          if (resp.status >= 300 && resp.status < 400) return { status: 502, data: { error: 'Upstream redirect rejected.' } };
          const bodyRead = await readTextMax(resp, maxBytes);
          if (bodyRead.tooLarge) return { status: 502, data: { error: 'Upstream catalog response exceeded Worker limit.' } };
          let parsed = {};
          try { parsed = bodyRead.text.trim() ? JSON.parse(bodyRead.text) : {}; } catch {
            return { status: resp.ok ? 502 : resp.status, data: { error: resp.ok ? 'Malformed JSON from server.' : `HTTP ${resp.status}` } };
          }
          if (attempt === 0 && resp.status === 401 && typeof parsed?.error === 'string' && /policy epoch is stale|invalid or expired service credential/i.test(parsed.error)) {
            failedToken = minted.token;
            continue;
          }
          return { status: resp.status, data: parsed };
        }
        return { status: 401, data: { error: 'Service credential policy epoch is stale.' } };
      };
      const ctEqStr = (a, b) => {
        if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
        return diff === 0;
      };
      const hexFromBytes = bytes => {
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
        return s;
      };
      const u32Be = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; };
      const u64Be = n => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), false); return b; };
      const HEX96_RE = /^[a-f0-9]{96}$/;
      const ALLOWED_MANIFEST_KEYS = new Set([
        'schema_version', 'publisher', 'scope', 'kind', 'slug', 'version',
        'publisher_key_id', 'key_epoch', 'root_digest_sha384', 'encryption_mode',
        'oci_ref', 'volume_id', 'tenant', 'description', 'architecture', 'size_bytes', 'created_at',
      ]);
      const ALLOWED_DEL_KEYS = new Set([
        'version', 'delegation_id', 'scope', 'publisher', 'publisher_key_id', 'key_epoch',
        'ml_dsa_87_pk_b64', 'dsa_kid_hex', 'slh_dsa_sha2_256s_pk_b64', 'slh_kid_hex',
        'not_before', 'expires_at', 'revocation_seq',
      ]);
      try {
        const qs = new URLSearchParams();
        if (scope) qs.set('scope', scope);
        if (kind) qs.set('kind', kind);
        if (org) qs.set('org', org);
        if (includeRevoked) qs.set('include_revoked', '1');
        const catPath = qs.toString() ? `/api/cloud/catalog?${qs.toString()}` : '/api/cloud/catalog';
        const catRes = await scopedGet(catPath, 24 * 1024 * 1024);
        if (catRes.status < 200 || catRes.status >= 300) {
          return { http_status: catRes.status, body_json: JSON.stringify(catRes.data) };
        }
        const rawItems = Array.isArray(catRes.data?.items) ? catRes.data.items : [];
        const VALID_SCOPES = new Set(['official_public', 'private', 'org']);
        const VALID_KINDS = new Set(['rootfs', 'boot', 'sysext', 'confext', 'home']);
        const ORG_SEG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
        const parseOptLocator = v => {
          if (v === undefined || v === null) return { ok: true, value: null };
          if (typeof v !== 'string' || v.length === 0) return { ok: false, value: null };
          return { ok: true, value: v };
        };
        const canonicalIdForManifest = m => {
          if (!m || typeof m !== 'object' || typeof m.slug !== 'string' || !m.slug || typeof m.version !== 'string' || !m.version) {
            return null;
          }
          if (m.scope === 'official_public') {
            return m.publisher === 'root' ? `ddi:official_public:${m.slug}:${m.version}` : null;
          }
          if ((m.scope === 'private' || m.scope === 'org') && typeof m.publisher === 'string' && m.publisher.startsWith('org:')) {
            const seg = m.publisher.slice(4);
            return ORG_SEG_RE.test(seg) ? `ddi:${seg}:${m.slug}:${m.version}` : null;
          }
          return null;
        };

        // Phase 3 R2 H14: Keep publisher pins strictly partitioned by `scope_org_id` — NEVER
        // pool personal pins and arbitrary organization pins together into one flat array!
        const pinsByScopeOrg = new Map();
        const pinFetchErrors = new Map();
        const uniquePinIds = new Set();
        const storeScopedPins = (expectedScopeOrgId, res) => {
          if (res.status < 200 || res.status >= 300) {
            if (expectedScopeOrgId) {
              pinFetchErrors.set(
                expectedScopeOrgId,
                `Failed to load publisher pins for '${expectedScopeOrgId}' (HTTP ${res.status}).`,
              );
            }
            return;
          }
          const respScope = typeof res.data?.scope_org_id === 'string' && res.data.scope_org_id.startsWith('org:')
            ? res.data.scope_org_id
            : null;
          if (expectedScopeOrgId && respScope && respScope !== expectedScopeOrgId) {
            pinFetchErrors.set(
              expectedScopeOrgId,
              `Server returned publisher pins for unexpected scope_org_id '${respScope}'.`,
            );
            return;
          }
          const scopeKey = expectedScopeOrgId || respScope;
          if (!scopeKey) return;
          const bucket = pinsByScopeOrg.get(scopeKey) ?? [];
          const seenInBucket = new Set(bucket.map(p => p.id));
          if (Array.isArray(res.data?.pins)) {
            for (const p of res.data.pins) {
              if (
                p && typeof p === 'object'
                && p.revoked_at == null
                && p.scope_org_id === scopeKey
                && typeof p.subject_org_id === 'string'
                && typeof p.publisher_key_id === 'string'
                && !seenInBucket.has(p.id)
              ) {
                seenInBucket.add(p.id);
                uniquePinIds.add(`${scopeKey}:${p.id}`);
                bucket.push(p);
              }
            }
          }
          pinsByScopeOrg.set(scopeKey, bucket);
        };

        let needDelegations = scope === 'official_public';
        let needPersonalPins = false;
        const orgSlugsToFetch = new Set();
        // Phase 3 R3 H15: When caller provides explicit consuming workspace `targetScopeOrg`,
        // fetch and enforce pins strictly for `org:<targetScopeOrg>` (independent of browse filter `org`).
        if (targetScopeOrg !== null) {
          orgSlugsToFetch.add(targetScopeOrg);
        } else if (org !== null) {
          orgSlugsToFetch.add(org);
        } else {
          for (const it of rawItems) {
            if (it?.scope === 'official_public') {
              needDelegations = true;
            } else if (it?.scope === 'private') {
              needPersonalPins = true;
              if (typeof it.publisher_org_id === 'string' && it.publisher_org_id.startsWith('org:')) {
                const s = it.publisher_org_id.slice(4);
                if (ORG_SEG_RE.test(s)) orgSlugsToFetch.add(s);
              }
            } else if (it?.scope === 'org' && typeof it.publisher_org_id === 'string' && it.publisher_org_id.startsWith('org:')) {
              const s = it.publisher_org_id.slice(4);
              if (ORG_SEG_RE.test(s) && !s.startsWith('personal-')) orgSlugsToFetch.add(s);
            }
          }
          if (rawItems.length === 0) needPersonalPins = true;
        }
        for (const it of rawItems) {
          if (it?.scope === 'official_public') needDelegations = true;
        }
        if (needPersonalPins) {
          try {
            const personalPinsRes = await scopedGet('/api/cloud/trust/publisher-pins');
            if (personalPinsRes.status === 409) return { http_status: 409, body_json: JSON.stringify(personalPinsRes.data) };
            storeScopedPins(null, personalPinsRes);
          } catch { /* fail closed: missing personal pin bucket leaves private items unpinned */ }
        }
        for (const s of orgSlugsToFetch) {
          const scopeKey = `org:${s}`;
          if (pinsByScopeOrg.has(scopeKey)) continue;
          try {
            const oPins = await scopedGet(`/api/cloud/trust/publisher-pins?scope_org=${encodeURIComponent(s)}`);
            if (oPins.status === 409) return { http_status: 409, body_json: JSON.stringify(oPins.data) };
            storeScopedPins(scopeKey, oPins);
          } catch (err) {
            pinFetchErrors.set(scopeKey, `Failed to load publisher pins for '${scopeKey}': ${String(err?.message ?? err)}`);
          }
        }

        // Phase 3 R2 H16 + R3 H17: Fail closed on ANY non-2xx (including 503) / network / parse /
        // malformed active trust snapshot from `/api/cloud/trust/delegations` (require non-null
        // `anchor_trust_sha384`, `pinned_trust_sha384`, `trust_sha384`, `trust_epoch`, `revoked_keys`,
        // `min_delegation_revocation_seq`, `revoked_delegations`, `rotations`, `delegations`).
        let delData = null;
        let delFetchErr = null;
        if (needDelegations || rawItems.length === 0) {
          try {
            const dRes = await scopedGet('/api/cloud/trust/delegations');
            if (dRes.status === 409) return { http_status: 409, body_json: JSON.stringify(dRes.data) };
            if (dRes.status >= 200 && dRes.status < 300) {
              const dd = dRes.data;
              const isValidRotationEntry = r => Boolean(
                r && typeof r === 'object' && !Array.isArray(r)
                && typeof r.payload_b64 === 'string' && r.payload_b64.length > 0
                && r.signature && typeof r.signature === 'object' && !Array.isArray(r.signature),
              );
              if (
                !dd || typeof dd !== 'object' || Array.isArray(dd)
                || typeof dd.anchor_trust_sha384 !== 'string' || !HEX96_RE.test(dd.anchor_trust_sha384)
                || typeof dd.pinned_trust_sha384 !== 'string' || !HEX96_RE.test(dd.pinned_trust_sha384)
                || typeof dd.trust_sha384 !== 'string' || !HEX96_RE.test(dd.trust_sha384)
                || !Number.isSafeInteger(dd.trust_epoch) || dd.trust_epoch < 1
                || !Array.isArray(dd.revoked_keys)
                || !dd.revoked_keys.every(k => typeof k === 'string' && HEX96_RE.test(k))
                || !Number.isSafeInteger(dd.min_delegation_revocation_seq) || dd.min_delegation_revocation_seq < 0
                || !Array.isArray(dd.revoked_delegations)
                || !dd.revoked_delegations.every(id => typeof id === 'string' && id.length > 0 && id.length <= 128)
                || !Array.isArray(dd.rotations) || !dd.rotations.every(isValidRotationEntry)
                || !Array.isArray(dd.delegations)
              ) {
                delFetchErr = 'Malformed /api/cloud/trust/delegations active trust snapshot.';
              } else {
                delData = dd;
              }
            } else {
              delFetchErr = `Failed to load cold-root delegation revocation state (HTTP ${dRes.status}${dRes.data?.error ? `: ${dRes.data.error}` : ''}).`;
            }
          } catch (err) {
            delFetchErr = `Failed to load cold-root delegation revocation state: ${String(err?.message ?? err)}`;
          }
        }
        // Anchor official_public strictly to the Worker's own locally authenticated trustJson!
        const localTrustJson = typeof kernelCtx.bootOptsCached?.trustJson === 'string' && kernelCtx.bootOptsCached.trustJson ? kernelCtx.bootOptsCached.trustJson : null;
        const localTrustBytes = localTrustJson ? enc.encode(localTrustJson) : null;
        let localTrustSha = null;
        let localTrust = null;
        if (localTrustBytes) {
          localTrustSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', localTrustBytes)));
          try {
            const parsedTrust = parseStrictJsonText(localTrustJson, 'os.trust');
            if (
              parsedTrust?.format === 'os.trust'
              && parsedTrust?.version === 4
              && Number.isSafeInteger(parsedTrust?.epoch)
              && parsedTrust.epoch >= 1
            ) {
              localTrust = parsedTrust;
            }
          } catch { localTrust = null; }
        }
        let pqc = null;
        let pqcErr = null;
        if (rawItems.length > 0) {
          try { pqc = await loadPqcVerify(); } catch (err) { pqcErr = String(err?.message ?? err); }
        }
        if (!portalCloudStillValid()) {
          return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
        }
        // Phase 3 R3 H17: Resolve authenticated active trust bundle once per call by verifying
        // `trust_sha384` / `trust_epoch` continuity from `localTrustBytes` (stepping strictly via
        // dual-signed `os.trust.rotation.v3` entries when the server has rotated ahead).
        let effectiveTrust = null;
        let effectiveTrustSha = null;
        let activeTrustErr = null;
        const acceptedRowTrustShas = new Set();
        if (needDelegations && localTrust && localTrustSha && delData && pqc) {
          try {
            const dec = new TextDecoder('utf-8', { fatal: true });
            const parsedRots = [];
            for (let i = 0; i < delData.rotations.length; i++) {
              const r = delData.rotations[i];
              const rotBytes = decodeBase64UrlStrict(r.payload_b64);
              const payload = parseStrictJsonText(dec.decode(rotBytes), 'os.trust.rotation v3');
              if (
                !payload || typeof payload !== 'object' || Array.isArray(payload)
                || payload.format !== 'os.trust.rotation' || payload.version !== 3
                || !Number.isSafeInteger(payload.epoch) || payload.epoch < 2
                || typeof payload.previous_trust_sha384 !== 'string' || !HEX96_RE.test(payload.previous_trust_sha384)
                || typeof payload.trust_b64 !== 'string' || !payload.trust_b64
              ) {
                throw new Error('Malformed os.trust.rotation v3 step in delegations snapshot.');
              }
              const nextBytes = decodeBase64UrlStrict(payload.trust_b64);
              const nextSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', nextBytes)));
              if (i > 0) {
                const prev = parsedRots[i - 1];
                if (payload.epoch !== prev.payload.epoch + 1 || !ctEqStr(payload.previous_trust_sha384, prev.nextSha)) {
                  throw new Error('Discontinuous trust rotation chain in delegations snapshot.');
                }
              }
              parsedRots.push({ rotBytes, signature: r.signature, payload, nextSha });
            }
            if (ctEqStr(localTrustSha, delData.trust_sha384)) {
              if (localTrust.epoch !== delData.trust_epoch) {
                activeTrustErr = 'Server trust_epoch disagrees with local authenticated trust bundle.';
              } else if (parsedRots.length === 0 && !ctEqStr(delData.trust_sha384, delData.pinned_trust_sha384)) {
                activeTrustErr = 'Server pinned_trust_sha384 disagrees with unrotated active trust_sha384.';
              } else if (
                parsedRots.length > 0
                && (!ctEqStr(parsedRots[parsedRots.length - 1].nextSha, delData.trust_sha384)
                  || parsedRots[parsedRots.length - 1].payload.epoch !== delData.trust_epoch)
              ) {
                activeTrustErr = 'Server trust rotation chain tip disagrees with active trust_sha384.';
              } else {
                effectiveTrust = localTrust;
                effectiveTrustSha = localTrustSha;
                acceptedRowTrustShas.add(effectiveTrustSha);
                acceptedRowTrustShas.add(delData.anchor_trust_sha384);
                acceptedRowTrustShas.add(delData.pinned_trust_sha384);
                for (const pr of parsedRots) acceptedRowTrustShas.add(pr.nextSha);
              }
            } else if (delData.trust_epoch <= localTrust.epoch) {
              activeTrustErr = 'Server active trust_sha384/trust_epoch lags behind or diverges from local authenticated trust bundle.';
            } else if (parsedRots.length === 0) {
              activeTrustErr = 'Server active trust_sha384 advanced without a verified os.trust.rotation.v3 chain.';
            } else {
              let startIdx = -1;
              if (
                ctEqStr(parsedRots[0].payload.previous_trust_sha384, localTrustSha)
                && parsedRots[0].payload.epoch === localTrust.epoch + 1
              ) {
                startIdx = 0;
              } else {
                for (let i = 0; i < parsedRots.length; i++) {
                  if (parsedRots[i].payload.epoch === localTrust.epoch && ctEqStr(parsedRots[i].nextSha, localTrustSha)) {
                    startIdx = i + 1;
                    break;
                  }
                }
              }
              if (startIdx < 0 || startIdx >= parsedRots.length) {
                activeTrustErr = 'Server trust rotation chain does not connect to local authenticated trust bundle.';
              } else {
                let curBytes = localTrustBytes;
                let curTrust = localTrust;
                let curSha = localTrustSha;
                acceptedRowTrustShas.add(curSha);
                for (let i = startIdx; i < parsedRots.length; i++) {
                  const step = await verifyTrustRotationV3(
                    curBytes,
                    curTrust,
                    parsedRots[i].rotBytes,
                    parsedRots[i].signature,
                    pqc,
                    self.crypto,
                  );
                  curBytes = step.rawTrustBytes;
                  curTrust = step.trust;
                  curSha = hexFromBytes(new Uint8Array(await self.crypto.subtle.digest('SHA-384', curBytes)));
                  acceptedRowTrustShas.add(curSha);
                }
                if (!ctEqStr(curSha, delData.trust_sha384) || curTrust.epoch !== delData.trust_epoch) {
                  activeTrustErr = 'Verified trust rotation chain tip disagrees with server trust_sha384/trust_epoch.';
                } else {
                  effectiveTrust = curTrust;
                  effectiveTrustSha = curSha;
                  acceptedRowTrustShas.add(delData.anchor_trust_sha384);
                  acceptedRowTrustShas.add(delData.pinned_trust_sha384);
                }
              }
            }
          } catch (err) {
            activeTrustErr = `Active trust rotation verification failed: ${String(err?.message ?? err)}`;
          }
        }
        const nowSec = Math.floor(Date.now() / 1000);
        // Phase 3 R2 H15/H16 + R3 H16/H17: Verify inner signed ColdRootDelegationV4 fields strictly
        // against outer remote row metadata (when present), inner signed manifest, required non-empty
        // `expectedDelegationId` (no wildcard!), and active rotated `revoked_keys`.
        const verifyDel = (signed, trustObj, { manifest: targetManifest, expectedDelegationId, outerRow = null }) => {
          if (!delData) {
            return { ok: false, reason: delFetchErr || 'Cold-root delegation revocation state unavailable.' };
          }
          if (typeof expectedDelegationId !== 'string' || !expectedDelegationId || expectedDelegationId.length > 128) {
            return { ok: false, reason: 'official_public catalog item requires an explicit non-empty delegation_id.' };
          }
          if (!signed || typeof signed !== 'object' || Array.isArray(signed) || Object.keys(signed).length !== 2 || !signed.delegation || !signed.signature) {
            return { ok: false, reason: 'Malformed ColdRootDelegationV4 envelope.' };
          }
          const d = signed.delegation;
          const sig = signed.signature;
          if (!d || typeof d !== 'object' || Array.isArray(d)) {
            return { ok: false, reason: 'Malformed ColdRootDelegationV4 payload.' };
          }
          const dKeys = Object.keys(d);
          if (dKeys.length !== ALLOWED_DEL_KEYS.size || dKeys.some(k => !ALLOWED_DEL_KEYS.has(k))) {
            return { ok: false, reason: 'Missing or unknown ColdRootDelegationV4 field.' };
          }
          if (d.version !== 4 || d.scope !== 'official_public' || d.publisher !== 'root') {
            return { ok: false, reason: 'Delegation not scoped to v4 official_public root.' };
          }
          if (
            typeof d.delegation_id !== 'string' || !d.delegation_id || d.delegation_id.length > 128
            || typeof d.publisher_key_id !== 'string' || !d.publisher_key_id || d.publisher_key_id.length > 128
            || !Number.isInteger(d.key_epoch) || d.key_epoch < 1 || d.key_epoch > 0xffffffff
            || typeof d.dsa_kid_hex !== 'string' || !HEX96_RE.test(d.dsa_kid_hex)
            || typeof d.slh_kid_hex !== 'string' || !HEX96_RE.test(d.slh_kid_hex)
          ) {
            return { ok: false, reason: 'Invalid inner ColdRootDelegationV4 identity fields.' };
          }
          if (outerRow) {
            if (
              outerRow.delegation_id !== d.delegation_id
              || outerRow.scope !== d.scope
              || outerRow.publisher !== d.publisher
              || outerRow.publisher_key_id !== d.publisher_key_id
              || !Number.isInteger(outerRow.key_epoch) || outerRow.key_epoch !== d.key_epoch
              || outerRow.dsa_kid_hex !== d.dsa_kid_hex
              || outerRow.slh_kid_hex !== d.slh_kid_hex
              || (outerRow.ml_dsa_87_pk_b64 !== undefined && outerRow.ml_dsa_87_pk_b64 !== d.ml_dsa_87_pk_b64)
              || (outerRow.slh_dsa_sha2_256s_pk_b64 !== undefined && outerRow.slh_dsa_sha2_256s_pk_b64 !== d.slh_dsa_sha2_256s_pk_b64)
              || (outerRow.not_before !== undefined && outerRow.not_before !== d.not_before)
              || (outerRow.expires_at !== undefined && outerRow.expires_at !== d.expires_at)
              || (outerRow.revocation_seq !== undefined && outerRow.revocation_seq !== d.revocation_seq)
            ) {
              return { ok: false, reason: 'Remote delegation outer row metadata does not match inner signed ColdRootDelegationV4.' };
            }
          }
          if (
            d.scope !== targetManifest.scope
            || d.publisher !== targetManifest.publisher
            || d.publisher_key_id !== targetManifest.publisher_key_id
            || d.key_epoch !== targetManifest.key_epoch
            || d.delegation_id !== expectedDelegationId
          ) {
            return { ok: false, reason: 'Inner signed ColdRootDelegationV4 does not match manifest publisher_key_id, key_epoch, or delegation_id.' };
          }
          if (!Number.isSafeInteger(d.not_before) || !Number.isSafeInteger(d.expires_at) || d.not_before >= d.expires_at || nowSec < d.not_before || nowSec >= d.expires_at) {
            return { ok: false, reason: 'Cold-root delegation is expired or not yet valid.' };
          }
          const localFloor = localTrust?.min_delegation_revocation_seq === undefined ? 0 : localTrust.min_delegation_revocation_seq;
          const trustFloor = trustObj?.min_delegation_revocation_seq === undefined ? 0 : trustObj.min_delegation_revocation_seq;
          if (!Number.isSafeInteger(localFloor) || localFloor < 0 || !Number.isSafeInteger(trustFloor) || trustFloor < 0) {
            return { ok: false, reason: 'Invalid trust bundle min_delegation_revocation_seq.' };
          }
          const floor = Math.max(delData.min_delegation_revocation_seq, localFloor, trustFloor);
          if (!Number.isSafeInteger(d.revocation_seq) || d.revocation_seq < floor) {
            return { ok: false, reason: 'Cold-root delegation revocation_seq below minimum floor.' };
          }
          const revDels = new Set([
            ...delData.revoked_delegations,
            ...(Array.isArray(localTrust?.revoked_delegations) ? localTrust.revoked_delegations : []),
            ...(Array.isArray(trustObj?.revoked_delegations) ? trustObj.revoked_delegations : []),
          ]);
          if (revDels.has(d.delegation_id)) return { ok: false, reason: 'Cold-root delegation revoked.' };
          const revKids = new Set([
            ...(Array.isArray(localTrust?.revoked) ? localTrust.revoked : []),
            ...(Array.isArray(trustObj?.revoked) ? trustObj.revoked : []),
            ...delData.revoked_keys,
          ]);
          if (revKids.has(d.dsa_kid_hex) || revKids.has(d.slh_kid_hex)) return { ok: false, reason: 'Delegate key revoked in active trust snapshot.' };
          let delDsaPk, delSlhPk, rootDsaPk, rootSlhPk, rootDsaSig, rootSlhSig;
          try {
            delDsaPk = decodeBase64UrlStrict(d.ml_dsa_87_pk_b64, ML_DSA_87_PK_BYTES);
            delSlhPk = decodeBase64UrlStrict(d.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PK_BYTES);
            if (pqc.key_id_hex('ml-dsa-87', delDsaPk) !== d.dsa_kid_hex || pqc.key_id_hex('slh-dsa-sha2-256s', delSlhPk) !== d.slh_kid_hex) {
              return { ok: false, reason: 'Delegate KID mismatch.' };
            }
            if (sig.version !== 4 || sig.domain !== 'os.delegation.v4' || sig.mldsa?.alg !== 'ml-dsa-87' || sig.slh?.alg !== 'slh-dsa-sha2-256s' || sig.mldsa?.format !== 'os.signature' || sig.slh?.format !== 'os.signature' || sig.mldsa?.version !== 4 || sig.slh?.version !== 4) {
              return { ok: false, reason: 'Invalid DualSignatureV4 on delegation.' };
            }
            if (revKids.has(sig.mldsa.key) || revKids.has(sig.slh.key)) return { ok: false, reason: 'Cold-root signer revoked.' };
            const rD = trustObj?.root_mldsa_keys?.[sig.mldsa.key];
            const rS = trustObj?.root_slh_keys?.[sig.slh.key];
            if (!rD || !rS) return { ok: false, reason: 'Cold-root signer not in pinned trust bundle.' };
            rootDsaPk = decodeBase64UrlStrict(rD.public_key, ML_DSA_87_PK_BYTES);
            rootSlhPk = decodeBase64UrlStrict(rS.public_key, SLH_DSA_SHA2_256S_PK_BYTES);
            if (pqc.key_id_hex('ml-dsa-87', rootDsaPk) !== sig.mldsa.key || pqc.key_id_hex('slh-dsa-sha2-256s', rootSlhPk) !== sig.slh.key) {
              return { ok: false, reason: 'Cold-root signer KID mismatch.' };
            }
            rootDsaSig = decodeBase64UrlStrict(sig.mldsa.signature, ML_DSA_87_SIG_BYTES);
            rootSlhSig = decodeBase64UrlStrict(sig.slh.signature, SLH_DSA_SHA2_256S_SIG_BYTES);
          } catch {
            return { ok: false, reason: 'Invalid cold-root delegation key or signature encoding.' };
          }
          const dt = encodeFields([
            'os.delegation.v4', '4', d.delegation_id, d.scope, d.publisher, d.publisher_key_id,
            u32Be(d.key_epoch), d.dsa_kid_hex, d.slh_kid_hex,
            u64Be(d.not_before), u64Be(d.expires_at), u64Be(d.revocation_seq),
            delDsaPk, delSlhPk,
          ]);
          if (!pqc.verify_ml_dsa_87('os.delegation.v4', dt, rootDsaPk, rootDsaSig) || !pqc.verify_slh_dsa_sha2_256s('os.delegation.v4', dt, rootSlhPk, rootSlhSig)) {
            return { ok: false, reason: 'Cold-root delegation dual signature verification failed.' };
          }
          return {
            ok: true,
            delegationId: d.delegation_id,
            publisherKeyId: d.publisher_key_id,
            keyEpoch: d.key_epoch,
            delDsaPk,
            delSlhPk,
            dsaKidHex: d.dsa_kid_hex,
            slhKidHex: d.slh_kid_hex,
          };
        };

        const verifiedItems = [];
        for (const item of rawItems) {
          let manifest = null;
          let manifestBound = false;
          let canonicalId = null;
          let boundTenant = null;
          let boundVolumeId = null;
          let boundOciRef = null;
          let boundEnc = null;
          let computedManifestShaHex = null;
          let verification;
          const makeInvalid = reason => ({ status: 'invalid', badge: 'Invalid Signature / Tampered', reason, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' });
          const makeUnpinned = reason => ({ status: 'unpinned', badge: 'Unpinned', reason, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' });
          try {
            if (!VALID_SCOPES.has(item?.scope)) {
              verification = makeInvalid('Forbidden catalog scope (3rd-party public images disabled).');
            } else if (!VALID_KINDS.has(item?.kind)) {
              verification = makeInvalid('Invalid catalog DDI kind.');
            } else if (typeof item?.manifest_json !== 'string' || !item.manifest_json) {
              verification = makeInvalid('Missing canonical manifest_json.');
            } else {
              manifest = parseStrictJsonText(item.manifest_json, 'CatalogDdiManifestV4');
              const badKey = !manifest || typeof manifest !== 'object' || Array.isArray(manifest) || Object.keys(manifest).some(k => !ALLOWED_MANIFEST_KEYS.has(k));
              // Phase 3 R2 H13: Cross-check EVERY outer row field (id, publisher, publisher_org_id,
              // scope, kind, slug, version, publisher_key_id, key_epoch, root_digest_sha384,
              // encryption_mode, tenant, volume_id, oci_ref) strictly against inner signed manifest!
              canonicalId = badKey ? null : canonicalIdForManifest(manifest);
              const expPubOrgId = !badKey
                ? (manifest.scope === 'official_public' ? 'official:root' : manifest.publisher)
                : null;
              const expEnc = !badKey
                ? (manifest.scope === 'official_public' ? 'public_unencrypted' : 'encrypted')
                : null;
              const mTenant = parseOptLocator(manifest?.tenant);
              const iTenant = parseOptLocator(item?.tenant);
              const mVol = parseOptLocator(manifest?.volume_id);
              const iVol = parseOptLocator(item?.volume_id);
              const mOci = parseOptLocator(manifest?.oci_ref);
              const iOci = parseOptLocator(item?.oci_ref);
              const outerDelId = parseOptLocator(item?.delegation_id);
              const validOuterBindings = !badKey
                && manifest.schema_version === 4
                && VALID_SCOPES.has(manifest.scope)
                && VALID_KINDS.has(manifest.kind)
                && canonicalId !== null
                && item.id === canonicalId
                && item.publisher === manifest.publisher
                && item.publisher_org_id === expPubOrgId
                && item.scope === manifest.scope
                && item.kind === manifest.kind
                && item.slug === manifest.slug
                && item.version === manifest.version
                && typeof manifest.publisher_key_id === 'string' && manifest.publisher_key_id.length > 0
                && item.publisher_key_id === manifest.publisher_key_id
                && Number.isInteger(manifest.key_epoch) && manifest.key_epoch >= 1 && manifest.key_epoch <= 0xffffffff
                && Number.isInteger(item.key_epoch) && item.key_epoch === manifest.key_epoch
                && typeof manifest.root_digest_sha384 === 'string' && HEX96_RE.test(manifest.root_digest_sha384)
                && item.root_digest_sha384 === manifest.root_digest_sha384
                && item.encryption_mode === expEnc
                && (manifest.encryption_mode === undefined || manifest.encryption_mode === expEnc)
                && mTenant.ok && iTenant.ok && mTenant.value === iTenant.value
                && mVol.ok && iVol.ok && mVol.value === iVol.value
                && Boolean(mTenant.value) === Boolean(mVol.value)
                && mOci.ok && iOci.ok && mOci.value === iOci.value
                && outerDelId.ok
                && (manifest.scope === 'official_public'
                  ? (outerDelId.value !== null && outerDelId.value.length <= 128)
                  : outerDelId.value === null);
              if (!validOuterBindings) {
                verification = makeInvalid('Outer catalog row metadata does not match inner signed CatalogDdiManifestV4 bindings.');
              } else {
                manifestBound = true;
                boundTenant = mTenant.value;
                boundVolumeId = mVol.value;
                boundOciRef = mOci.value;
                boundEnc = manifest.encryption_mode ?? expEnc;
                const mldsaSig = decodeBase64UrlStrict(item.mldsa_sig_b64, ML_DSA_87_SIG_BYTES);
                const slhSig = decodeBase64UrlStrict(item.slh_sig_b64, SLH_DSA_SHA2_256S_SIG_BYTES);
                const mShaRaw = new Uint8Array(await self.crypto.subtle.digest('SHA-384', enc.encode(item.manifest_json)));
                computedManifestShaHex = hexFromBytes(mShaRaw);
                if (typeof item.manifest_sha384 === 'string' && item.manifest_sha384 && !ctEqStr(computedManifestShaHex, item.manifest_sha384)) {
                  verification = makeInvalid('manifest_sha384 does not match SHA-384(manifest_json).');
                } else if (!pqc) {
                  verification = makeUnpinned(`Dual-sig verifier unavailable: ${pqcErr || 'not loaded'}`);
                } else {
                  const transcript = buildCatalogDdiV4Transcript(manifest, mShaRaw);
                  if (manifest.scope === 'official_public') {
                    if (!localTrust || !localTrustSha) {
                      verification = makeUnpinned('No locally authenticated OS_IMAGE_TRUST_SHA384 v4 trust bundle loaded.');
                    } else if (!delData) {
                      // Phase 3 R2 H16 + R3 H17: Never fall back to embedded delegations without a verified active trust snapshot!
                      verification = makeUnpinned(delFetchErr || 'Cold-root delegation revocation lookup failed.');
                    } else if (activeTrustErr || !effectiveTrust) {
                      verification = makeInvalid(activeTrustErr || 'Failed to authenticate active cold-root trust snapshot.');
                    } else {
                      const expectedDelegationId = outerDelId.value;
                      const cands = [];
                      for (const row of delData.delegations) {
                        if (!row || typeof row !== 'object' || row.revoked_at != null) continue;
                        if (
                          typeof row.trust_sha384 === 'string'
                          && (!HEX96_RE.test(row.trust_sha384)
                            || ![...acceptedRowTrustShas].some(s => ctEqStr(row.trust_sha384, s)))
                        ) {
                          continue;
                        }
                        const outerMatch = (
                          row.delegation_id === expectedDelegationId
                          && row.publisher_key_id === manifest.publisher_key_id
                          && row.key_epoch === manifest.key_epoch
                        );
                        let parsedRowDel = null;
                        let parseFailed = false;
                        if (typeof row.delegation_json === 'string' && row.delegation_json) {
                          try {
                            parsedRowDel = parseStrictJsonText(row.delegation_json, 'ColdRootDelegationV4');
                          } catch {
                            parseFailed = true;
                          }
                        } else {
                          parseFailed = true;
                        }
                        const innerD = parsedRowDel?.delegation;
                        const innerMatch = Boolean(
                          innerD && typeof innerD === 'object'
                          && innerD.delegation_id === expectedDelegationId
                          && innerD.publisher_key_id === manifest.publisher_key_id
                          && innerD.key_epoch === manifest.key_epoch,
                        );
                        if (!outerMatch && !innerMatch) continue;
                        if (parseFailed) {
                          cands.push({ invalidReason: 'Malformed remote delegation_json.' });
                        } else {
                          cands.push({ signed: parsedRowDel, outerRow: row });
                        }
                      }
                      for (const signed of (Array.isArray(effectiveTrust.delegations) ? effectiveTrust.delegations : [])) {
                        const d = signed?.delegation;
                        if (!d || typeof d !== 'object') continue;
                        if (d.delegation_id !== expectedDelegationId) continue;
                        if (d.publisher_key_id !== manifest.publisher_key_id || d.key_epoch !== manifest.key_epoch) continue;
                        cands.push({ signed, outerRow: null });
                      }
                      if (cands.length === 0) {
                        verification = makeUnpinned('No active cold-root delegation found in independent trust store.');
                      } else {
                        let okDel = null;
                        let lastErr = 'Cold-root delegation verification failed.';
                        for (const c of cands) {
                          if (c.invalidReason) { lastErr = c.invalidReason; continue; }
                          const chk = verifyDel(c.signed, effectiveTrust, {
                            manifest,
                            expectedDelegationId,
                            outerRow: c.outerRow,
                          });
                          if (!chk.ok) { lastErr = chk.reason; continue; }
                          if (pqc.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, chk.delDsaPk, mldsaSig) && pqc.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, chk.delSlhPk, slhSig)) {
                            okDel = chk; break;
                          }
                          lastErr = 'Dual signature failed against verified cold-root delegate key.';
                        }
                        verification = okDel
                          ? { status: 'verified', badge: 'Verified (Pinned Dual-Sig)', reason: `Verified via cold-root delegation ${okDel.delegationId}.`, delegation_id: okDel.delegationId, dsa_kid_hex: okDel.dsaKidHex, slh_kid_hex: okDel.slhKidHex, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' }
                          : makeInvalid(lastErr);
                      }
                    }
                  } else {
                    // Phase 3 R2 H14 + R3 H15: Match strictly against the consuming destination
                    // workspace `targetScopeOrg` (falling back to browse filter `org` or `manifest.publisher`)
                    // AND `subject_org_id === manifest.publisher` — never cross-org or pooled pins!
                    const effectiveScopeSlug = targetScopeOrg ?? org;
                    const targetScopeOrgId = effectiveScopeSlug !== null ? `org:${effectiveScopeSlug}` : manifest.publisher;
                    if (pinFetchErrors.has(targetScopeOrgId)) {
                      verification = { ...makeUnpinned(pinFetchErrors.get(targetScopeOrgId)), scope_org_id: targetScopeOrgId };
                    } else {
                      const scopedPins = pinsByScopeOrg.get(targetScopeOrgId) ?? [];
                      const matchedPins = scopedPins.filter(
                        p => p.scope_org_id === targetScopeOrgId
                          && p.subject_org_id === manifest.publisher
                          && p.publisher_key_id === manifest.publisher_key_id,
                      );
                      if (matchedPins.length === 0) {
                        verification = {
                          ...makeUnpinned(`Publisher key '${manifest.publisher_key_id}' is not pinned in trust scope '${targetScopeOrgId}'.`),
                          scope_org_id: targetScopeOrgId,
                        };
                      } else {
                        let okPin = null;
                        let lastErr = 'Dual ML-DSA-87 + SLH-DSA-SHA2-256s signature failed against pinned publisher key.';
                        for (const pin of matchedPins) {
                          let dPk, sPk;
                          try {
                            dPk = decodeBase64UrlStrict(pin.ml_dsa_87_pk_b64, ML_DSA_87_PK_BYTES);
                            sPk = decodeBase64UrlStrict(pin.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PK_BYTES);
                          } catch { lastErr = 'Pinned publisher key bytes are malformed.'; continue; }
                          const dKid = pqc.key_id_hex('ml-dsa-87', dPk);
                          const sKid = pqc.key_id_hex('slh-dsa-sha2-256s', sPk);
                          if (dKid !== pin.dsa_kid_hex || sKid !== pin.slh_kid_hex) { lastErr = 'Pinned publisher key KID mismatch.'; continue; }
                          const dOk = Boolean(pqc.verify_ml_dsa_87(CATALOG_DDI_V4_DOMAIN, transcript, dPk, mldsaSig));
                          const sOk = Boolean(pqc.verify_slh_dsa_sha2_256s(CATALOG_DDI_V4_DOMAIN, transcript, sPk, slhSig));
                          if (dOk && sOk) { okPin = { id: pin.id, scopeOrgId: targetScopeOrgId, dKid, sKid }; break; }
                          lastErr = !dOk && !sOk ? 'Both ML-DSA-87 and SLH-DSA-SHA2-256s failed against pin.' : (!dOk ? 'ML-DSA-87 signature failed against pin.' : 'SLH-DSA-SHA2-256s signature failed against pin.');
                        }
                        verification = okPin
                          ? { status: 'verified', badge: 'Verified (Pinned Dual-Sig)', reason: `Verified against independent pin ${okPin.id} (${okPin.scopeOrgId}).`, pin_id: okPin.id, scope_org_id: okPin.scopeOrgId, dsa_kid_hex: okPin.dKid, slh_kid_hex: okPin.sKid, algorithm: 'ml-dsa-87+slh-dsa-sha2-256s' }
                          : { ...makeInvalid(lastErr), scope_org_id: targetScopeOrgId };
                      }
                    }
                  }
                }
              }
            }
          } catch (err) {
            verification = makeInvalid(String(err?.message ?? 'Malformed manifest or signature.'));
          }
          if (item?.revoked === true || item?.revoked_at != null) {
            verification = { ...verification, signature_status: verification.status, status: 'revoked', badge: 'Revoked', reason: `Revoked (${verification.badge}).` };
          }
          // Phase 3 R2 H13: Emit EXCLUSIVELY the verified inner signed manifest fields for
          // bound/verified rows — never echo unverified outer row id, publisher, tenant, volume_id, or oci_ref!
          if (manifestBound && manifest) {
            const verifiedPubOrgId = manifest.scope === 'official_public' ? 'official:root' : manifest.publisher;
            const isSigVerified = verification.status === 'verified' || verification.signature_status === 'verified';
            verifiedItems.push({
              id: canonicalId,
              slug: manifest.slug,
              version: manifest.version,
              kind: manifest.kind,
              scope: manifest.scope,
              publisher: manifest.publisher,
              publisher_org_id: verifiedPubOrgId,
              publisher_key_id: manifest.publisher_key_id,
              key_epoch: manifest.key_epoch,
              tenant: boundTenant,
              volume_id: boundVolumeId,
              oci_ref: boundOciRef,
              root_digest_sha384: manifest.root_digest_sha384,
              manifest_sha384: computedManifestShaHex ?? '',
              delegation_id: isSigVerified ? (verification.delegation_id ?? null) : null,
              encryption_mode: boundEnc,
              description: typeof manifest.description === 'string' ? manifest.description : null,
              architecture: typeof manifest.architecture === 'string' ? manifest.architecture : null,
              size_bytes: Number.isSafeInteger(manifest.size_bytes) ? manifest.size_bytes : null,
              created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
              created_at: Number.isSafeInteger(manifest.created_at)
                ? manifest.created_at
                : (Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null),
              revoked_at: item?.revoked_at ?? null,
              revoked: Boolean(item?.revoked || item?.revoked_at != null),
              verification,
            });
          } else {
            verifiedItems.push({
              id: String(item?.id ?? ''),
              slug: String(item?.slug ?? ''),
              version: String(item?.version ?? ''),
              kind: String(item?.kind ?? ''),
              scope: String(item?.scope ?? ''),
              publisher: String(item?.publisher ?? ''),
              publisher_org_id: String(item?.publisher_org_id ?? ''),
              publisher_key_id: String(item?.publisher_key_id ?? ''),
              key_epoch: Number.isInteger(item?.key_epoch) ? item.key_epoch : 0,
              tenant: null,
              volume_id: null,
              oci_ref: null,
              root_digest_sha384: String(item?.root_digest_sha384 ?? ''),
              manifest_sha384: '',
              delegation_id: null,
              encryption_mode: String(item?.encryption_mode ?? ''),
              description: typeof manifest?.description === 'string' ? manifest.description : null,
              architecture: typeof manifest?.architecture === 'string' ? manifest.architecture : null,
              size_bytes: Number.isSafeInteger(manifest?.size_bytes) ? manifest.size_bytes : null,
              created_by: Number.isInteger(item?.created_by) ? item.created_by : null,
              created_at: Number.isFinite(Number(item?.created_at)) ? Number(item.created_at) : null,
              revoked_at: item?.revoked_at ?? null,
              revoked: Boolean(item?.revoked || item?.revoked_at != null),
              verification,
            });
          }
        }
        if (!portalCloudStillValid()) {
          return { http_status: 409, body_json: JSON.stringify({ error: 'cloud_session_changed' }) };
        }
        return {
          http_status: 200,
          body_json: JSON.stringify({
            items: verifiedItems,
            pins_count: uniquePinIds.size,
            target_scope_org: targetScopeOrg,
            trust_scope_org_id: (targetScopeOrg ?? org) !== null ? `org:${targetScopeOrg ?? org}` : null,
            local_trust_sha384: localTrustSha,
            effective_trust_sha384: effectiveTrustSha ?? localTrustSha,
            pinned_trust_sha384: delData?.pinned_trust_sha384 ?? null,
            trust_sha384: delData?.trust_sha384 ?? null,
            trust_epoch: delData?.trust_epoch ?? null,
            min_delegation_revocation_seq: delData ? delData.min_delegation_revocation_seq : null,
            delegations_error: delFetchErr ?? activeTrustErr,
            verified_at: nowSec,
          }),
        };
      } catch (err) {
        return { http_status: 502, body_json: JSON.stringify({ error: String(err?.message ?? err ?? 'Catalog verification failed.') }) };
      }
    }
    case 'attach_cloud_sysroot': {
      const payload = typeof args === 'string' ? args : JSON.stringify(args ?? {});
      return JSON.parse(await kernelCtx.kernel.attach_cloud_sysroot(payload));
    }
    case 'machine_init_status': return kernelCtx.currentInitStatus();
    case 'machine_init_leave': {
      await kernelCtx.abortUnhealthyOfflineBoot();
      kernelCtx.localInitAbort = true;
      kernelCtx.localInitRunId++;
      // Host loss terminates the PID 1 Worker abruptly (SIGKILL), NEVER triggering
      // clean Poweroff / `umount2("/usr")` teardown of the live OS root.
      kernelCtx.localInitJob?.signal(9);
      kernelCtx.localInitJob = null;
      const prev = kernelCtx.localInitPromise;
      await kernelCtx.releaseLocalInitOwner();
      if (prev) await Promise.race([prev.catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
      kernelCtx.localInitRunning = false;
      kernelCtx.localInitState = 'stopped';
      kernelCtx.broadcastInitStatus();
      return null;
    }
    case 'machine_init_resume': {
      kernelCtx.localInitAbort = false;
      kernelCtx.localInitRunning = false;
      kernelCtx.localInitFailures = 0;
      kernelCtx.localInitError = '';
      void kernelCtx.launchLocalInit();
      return kernelCtx.currentInitStatus();
    }
    case 'machine_reboot': {
      // Codex Finding #21: authorize UID 0 + active boot identity BEFORE mutating abort flags,
      // advancing run ID, or signalling PID 1 so rejected requests have ZERO side effects!
      const requestedBoot = String(args.boot ?? '');
      kernelCtx.kernel.authorize_machine_reboot(requestedBoot);
      if (kernelCtx.machineRebootInFlight || kernelCtx.pendingPowerAction || kernelCtx.rootLifecycleInFlight > 0) {
        throw { errno: 'EBUSY', detail: 'Machine reboot or root lifecycle transition is already in progress.' };
      }
      kernelCtx.machineRebootInFlight = true;
      try {
        // H1: Re-check latest committed IDB trust root & min_release_seq floor before rebooting!
        await kernelCtx.refreshAuthenticatedBootTrustForReboot();
        kernelCtx.localInitAbort = true;
        kernelCtx.localInitRunId++;
        // Prefer ordered PID 1 teardown (`SIGTERM`) with short grace before `SIGKILL`.
        if (kernelCtx.localInitJob) {
          const job = kernelCtx.localInitJob;
          kernelCtx.localInitJob = null;
          job.signal(15);
          const prevWait = kernelCtx.localInitPromise;
          if (prevWait) {
            await Promise.race([prevWait.catch(() => {}), new Promise(r => setTimeout(r, 1000))]);
          }
          job.signal(9);
        }
        kernelCtx.localInitOwner = null;
        const prev = kernelCtx.localInitPromise;
        if (prev) await Promise.race([prev.catch(() => {}), new Promise(r => setTimeout(r, 1500))]);
        kernelCtx.localInitPromise = null;
        // Phase 4 R6 (R5-H9) + R7 (R6-H5): Signal & drain ALL live user processes
        // (including children spawned by shutdown traps) BEFORE `close_clean_root()`,
        // escalate survivors to SIGKILL + bounded reap after 1000ms grace, and fail closed
        // (`EBUSY`) WITHOUT calling `close_clean_root()` if any writer PID survives!
        const preExecutor = await import(kernelCtx.asset('/executor-host.js'));
        const readLiveUserPids = () => {
          if (typeof kernelCtx.kernel.live_user_pids !== 'function') return [];
          const parsed = JSON.parse(kernelCtx.kernel.live_user_pids());
          return Array.isArray(parsed) ? parsed : [];
        };
        if (typeof kernelCtx.kernel.machine_drain_for_reboot === 'function') {
          const drained = JSON.parse(kernelCtx.kernel.machine_drain_for_reboot(requestedBoot));
          const signalledPids = new Set(Array.isArray(drained?.pids) ? drained.pids : []);
          await preExecutor.reconcile().catch(() => {});
          let alive = readLiveUserPids();
          const drainDeadline = Date.now() + 1000;
          while (alive.length > 0 && Date.now() < drainDeadline) {
            if (alive.some(p => !signalledPids.has(p))) {
              const extra = JSON.parse(kernelCtx.kernel.machine_drain_for_reboot(requestedBoot));
              for (const p of (Array.isArray(extra?.pids) ? extra.pids : [])) {
                signalledPids.add(p);
              }
              await preExecutor.reconcile().catch(() => {});
              alive = readLiveUserPids();
              if (alive.length === 0) break;
            }
            const remaining = drainDeadline - Date.now();
            if (remaining <= 0) break;
            await new Promise(r => setTimeout(r, Math.min(25, remaining)));
            await preExecutor.reconcile().catch(() => {});
            alive = readLiveUserPids();
          }
          if (alive.length > 0) {
            const killDeadline = Date.now() + 500;
            const killedPids = new Set();
            if (typeof kernelCtx.kernel.machine_force_kill_for_reboot === 'function') {
              while (alive.length > 0) {
                if (killedPids.size === 0 || alive.some(p => !killedPids.has(p))) {
                  const killed = JSON.parse(kernelCtx.kernel.machine_force_kill_for_reboot(requestedBoot));
                  for (const p of (Array.isArray(killed?.pids) ? killed.pids : [])) {
                    killedPids.add(p);
                  }
                }
                await preExecutor.reconcile().catch(() => {});
                alive = readLiveUserPids();
                if (alive.length === 0) break;
                const remaining = killDeadline - Date.now();
                if (remaining <= 0) break;
                await new Promise(r => setTimeout(r, Math.min(25, remaining)));
              }
            }
            if (alive.length > 0) {
              kernelCtx.localInitError = `reboot blocked: ${alive.length} live user process(es) survived SIGKILL (${alive.join(', ')})`;
              kernelCtx.localInitState = 'failed';
              kernelCtx.broadcastInitStatus();
              throw { errno: 'EBUSY', detail: kernelCtx.localInitError };
            }
          }
        }
        // Phase 4 R3 (E2E #15) + R4 (R3-H14) + R5 (R4-M19): Flush/close the prior root durably
        // and fail closed on any close rejection or unclean shutdown marker BEFORE rotating
        // boot/login identity via `machine_init_action({ op: 'reboot' })`, clearing keys, or
        // remounting so transient close failures preserve retry authorization with `args.boot`.
        let closed = null;
        try {
          closed = JSON.parse(await kernelCtx.kernel.close_clean_root());
        } catch (closeErr) {
          kernelCtx.localInitError = `clean root close failed: ${closeErr?.message ?? String(closeErr)}`;
          kernelCtx.localInitState = 'failed';
          kernelCtx.broadcastInitStatus();
          throw { errno: failure(closeErr).errno, detail: kernelCtx.localInitError };
        }
        if (closed?.closed === false || closed?.clean === false || closed?.shutdown?.clean === false) {
          kernelCtx.localInitError = 'PID 1 reported unclean shutdown / unmount failure';
          kernelCtx.localInitState = 'failed';
          kernelCtx.broadcastInitStatus();
          throw { errno: 'EIO', detail: kernelCtx.localInitError };
        }
        // Rotate boot/session identity and revoke tokens AFTER `close_clean_root()` succeeds.
        const value = JSON.parse(await kernelCtx.kernel.machine_init_action(
          JSON.stringify({ op: 'reboot', boot: requestedBoot }),
          kernelCtx.kernelId,
        ));
        kernelCtx.localInitView = value;
        await preExecutor.reconcile().catch(() => {});
        kernelCtx.resetPinnedVarlinkHost();
        kernelCtx.clearKernelVolumeKeyMaterial();
        kernelCtx.clearStage0CloudEsps();
        kernelCtx.desktopActive = false;
        kernelCtx.activeDesktopShell = null;
        kernelCtx.stopLingeringGuiJobs();
        const { executor, rbBootRes } = await kernelCtx.remountRootForReboot();
        kernelCtx.lastBootRes = rbBootRes;
        kernelCtx.currentBootStage = rbBootRes?.stage ?? 'stage1_recovery';
        if (kernelCtx.currentBootStage !== 'stage2' && kernelCtx.currentBootStage !== 'stage1') {
          await kernelCtx.abortUnhealthyOfflineBoot();
          kernelCtx.localInitState = kernelCtx.currentBootStage === 'stage1_recovery' ? 'recovery' : 'stopped';
          kernelCtx.localInitError = rbBootRes?.recovery?.message ?? rbBootRes?.stage1_failure?.message ?? 'Reboot did not reach Stage 2.';
          kernelCtx.broadcastInitStatus();
          broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'stage0-booted', value: rbBootRes });
          throw { errno: 'EIO', detail: kernelCtx.localInitError };
        }
        void executor.reconcile().catch(() => {});
        kernelCtx.localInitAbort = false;
        kernelCtx.localInitRunning = false;
        kernelCtx.localInitFailures = 0;
        kernelCtx.localInitError = '';
        if (kernelCtx.currentBootStage === 'stage1') {
          const handoff = await kernelCtx.launchStage1InitAndWaitSwitchRoot(30_000);
          if (!handoff.ok || kernelCtx.currentBootStage !== 'stage2') {
            await kernelCtx.abortUnhealthyOfflineBoot();
            kernelCtx.currentBootStage = handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery';
            kernelCtx.localInitError = handoff.error || 'Reboot Stage 1 /init failed before switch_root.';
            kernelCtx.localInitState = kernelCtx.currentBootStage === 'stage1' ? 'unavailable' : 'recovery';
            kernelCtx.broadcastInitStatus();
            throw { errno: 'EIO', detail: kernelCtx.localInitError };
          }
          kernelCtx.lastBootRes = handoff.boot ?? readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
          await kernelCtx.login.reset();
        } else {
          await kernelCtx.login.reset();
          void kernelCtx.launchLocalInit();
        }
        return value;
      } finally {
        kernelCtx.machineRebootInFlight = false;
      }
    }
    case 'machine_inspect': return JSON.parse(await kernelCtx.kernel.machine_init_action(JSON.stringify({ op: 'inspect' }), kernelCtx.kernelId));
    case 'login_lifecycle': {
      if (!['end', 'restart', 'inspect'].includes(args.op)) throw { errno: 'EINVAL' };
      const value = await kernelCtx.login.call({ op: args.op, ...(args.op === 'inspect' ? {} : { session: args.session }) });
      if (args.op !== 'inspect') {
        const executor = await import(kernelCtx.asset('/executor-host.js'));
        void executor.reconcile().catch(() => {});
        await executor.endWorkspace(args.session);
        await kernelCtx.login.reset();
      }
      return value;
    }
    case 'login_status': {
      if (kernelCtx.login.view?.shutdown && !kernelCtx.login.view.shutdown.complete) {
        try {
          const fresh = JSON.parse(await kernelCtx.kernel.login_session_action(JSON.stringify({ op: 'inspect' }), kernelCtx.kernelId));
          if (fresh?.id === kernelCtx.login.view.id) kernelCtx.login.view = fresh;
        } catch { /* keep cached view */ }
      }
      const value = kernelCtx.login.current();
      return { ...value, services: null };
    }
    case 'login_configure': return kernelCtx.login.control('configure', { file: args.file }, args.expected);
    case 'login_seat_policy': {
      const value = await kernelCtx.login.call({ op: 'seat_policy', session: args.session, expected: args.expected, sharing: args.sharing });
      if (typeof value?.uid === 'number' && value?.seat_policy) {
        await kernelCtx.writeSeatPolicy(value.uid, value.seat_policy.sharing, value.seat_policy.revision);
      }
      await kernelCtx.login.tick();
      const executor = await import(kernelCtx.asset('/executor-host.js'));
      executor.setSharingPolicy(() => kernelCtx.login.current());
      return value;
    }
    case 'login_refresh': {
      const runRefresh = async () => {
        // Phase 4 R6 (R5-M19): Include `Boolean(activeDesktopShell)` in `hadDesktop` so a
        // partially started desktop shell (e.g. parallel startup where compositor failed) is
        // always torn down before `login.reset()`.
        const hadActiveDesktop = Boolean(
          kernelCtx.desktopActive
          || (kernelCtx.desktopActionsSrv && !kernelCtx.desktopActionsSrv.closed)
          || kernelCtx.desktopActionsStarting,
        );
        const hadDesktop = Boolean(hadActiveDesktop || kernelCtx.activeDesktopShell);
        const prevState = kernelCtx.login?.current()?.session ?? null;
        const prevUid = prevState?.uid ?? kernelCtx.activeDesktopShell?.uid ?? null;
        const prevGid = prevState?.gid
          ?? (kernelCtx.desktopActionsSrv?.uid === prevUid ? kernelCtx.desktopActionsSrv.gid : null)
          ?? (kernelCtx.activeDesktopShell?.uid === prevUid ? kernelCtx.activeDesktopShell.gid : null)
          ?? null;
        const prevSid = prevState?.id ?? kernelCtx.activeDesktopShell?.sid ?? null;
        const prevHelperPid = kernelCtx.desktopActionsSrv?.uid === prevUid
          ? kernelCtx.desktopActionsSrv.pid
          : (kernelCtx.activeDesktopShell?.uid === prevUid ? kernelCtx.activeDesktopShell.helperPid : null);
        const prevSession = kernelCtx.guiSession();
        kernelCtx.guiActivation = null;
        // Phase 4 R2 H11 + R3 R2-H15 + R4 R3-H11 + R5 R4-H10 + R6 R5-M19: On non-greeter
        // `login_refresh` (e.g. terminal `login` or `os:login-changed`), fail closed if
        // `gui_local_lock_status` errors before `login.reset()` tears down `prevHelperPid`,
        // and stop any active outgoing (or orphaned partially-started) desktop shell BEFORE
        // rotating sessions.
        if (kernelCtx.pendingWorkspaceShellStop) {
          await kernelCtx.pendingWorkspaceShellStop;
        }
        let stoppedOutgoingShell = false;
        if (hadDesktop && !args?.skipDesktopShellSync && kernelCtx.activeDesktopShell && typeof kernelCtx.kernel?.gui_local_lock_status === 'function') {
          let resolveTeardown;
          const teardownDone = new Promise(resolve => { resolveTeardown = resolve; });
          kernelCtx.loginRefreshTeardownPromise = teardownDone;
          try {
            const curLock = await kernelCtx.kernel.gui_local_lock_status();
            if (typeof curLock?.uid !== 'number') {
              throw { errno: 'EIO', detail: 'failed to determine current local account before login_refresh' };
            }
            if (curLock.uid !== kernelCtx.activeDesktopShell.uid || (!hadActiveDesktop && kernelCtx.desktopStarting == null)) {
              const executor = kernelCtx.guiExecutor ?? await import(kernelCtx.asset('/executor-host.js'));
              kernelCtx.guiExecutor = executor;
              const stopTarget = kernelCtx.activeDesktopShell.uid === prevUid
                ? {
                    uid: prevUid,
                    gid: prevGid ?? kernelCtx.activeDesktopShell.gid ?? null,
                    sid: prevSid || kernelCtx.activeDesktopShell.sid || null,
                    helperPid: prevHelperPid ?? kernelCtx.activeDesktopShell.helperPid ?? null,
                  }
                : kernelCtx.activeDesktopShell;
              await kernelCtx.stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
              kernelCtx.activeDesktopShell = null;
              stoppedOutgoingShell = true;
            }
          } finally {
            if (kernelCtx.loginRefreshTeardownPromise === teardownDone) kernelCtx.loginRefreshTeardownPromise = null;
            resolveTeardown();
          }
        }
        // Tear down the prior UID's `/run/user/<old_uid>/desktop-actions.sock` immediately before
        // switching sessions so surviving processes from the prior UID can never invoke desktop
        // actions under the new account.
        kernelCtx.closeDesktopActionsServer();
        await kernelCtx.restoreSeatPolicyForAccount();
        const res = await kernelCtx.login.reset();
        const postResetSession = kernelCtx.guiSession();
        for (const portal of [...kernelCtx.guiPortals.values()]) {
          if (portal.session !== postResetSession) {
            kernelCtx.retirePortal(portal, true, true);
          }
        }
        const nextState = res?.session ?? kernelCtx.login?.current()?.session ?? null;
        const nextUid = nextState?.uid ?? null;
        const uidChanged = prevUid !== null && nextUid !== null && prevUid !== nextUid;
        const sameLiveLogin = !uidChanged
          && postResetSession
          && prevState?.id && nextState?.id === prevState.id
          && prevState?.generation === nextState?.generation;
        if (sameLiveLogin) {
          for (const entry of kernelCtx.guiJobs.values()) {
            if (entry.session === prevSession) entry.session = postResetSession;
          }
        } else {
          kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
        }
        let hadFiles = false;
        let hadTerminal = false;
        if (uidChanged) {
          const killPrograms = args?.relaunchTerminal
            ? ['files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app', 'terminal']
            : ['files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app'];
          const priorEntries = [];
          const stopping = [];
          for (const entry of kernelCtx.guiJobs.values()) {
            if (entry.session === prevSession && killPrograms.includes(entry.program)) {
              if (entry.program === 'files') hadFiles = true;
              if (entry.program === 'terminal') hadTerminal = true;
              priorEntries.push(entry);
              try { entry.job.signal(15); } catch {}
              if (entry.done) stopping.push(entry.done);
            }
          }
          if (stopping.length) {
            await Promise.race([
              Promise.allSettled(stopping),
              new Promise(r => setTimeout(r, 1500)),
            ]);
            const survivors = [];
            for (const entry of priorEntries) {
              if ([...kernelCtx.guiJobs.values()].includes(entry)) {
                try { entry.job.signal(9); } catch {}
                if (entry.done) survivors.push(entry.done);
              }
            }
            if (survivors.length) {
              await Promise.race([
                Promise.allSettled(survivors),
                new Promise(r => setTimeout(r, 300)),
              ]);
            }
          }
        }
        const needsDesktopShellSync = hadDesktop
          && !args?.skipDesktopShellSync
          && (
            stoppedOutgoingShell
            || (kernelCtx.activeDesktopShell && (kernelCtx.activeDesktopShell.uid !== nextUid || (!hadActiveDesktop && kernelCtx.desktopStarting == null)))
          );
        if ((uidChanged || needsDesktopShellSync) && nextState?.id) {
          const executor = kernelCtx.guiExecutor ?? await import(kernelCtx.asset('/executor-host.js'));
          kernelCtx.guiExecutor = executor;
          if (hadDesktop && !args?.skipDesktopShellSync) {
            if (
              !stoppedOutgoingShell
              && kernelCtx.activeDesktopShell
              && (kernelCtx.activeDesktopShell.uid !== nextUid || (!hadActiveDesktop && kernelCtx.desktopStarting == null))
            ) {
              const stopTarget = kernelCtx.activeDesktopShell.uid === prevUid
                ? {
                    uid: prevUid,
                    gid: prevGid ?? kernelCtx.activeDesktopShell.gid ?? null,
                    sid: prevSid || kernelCtx.activeDesktopShell.sid || null,
                    helperPid: prevHelperPid ?? kernelCtx.activeDesktopShell.helperPid ?? null,
                  }
                : kernelCtx.activeDesktopShell;
              await kernelCtx.stopDesktopShellForOwner(stopTarget, executor.mountSocketOp);
              kernelCtx.activeDesktopShell = null;
              stoppedOutgoingShell = true;
            }
            if (hadActiveDesktop) {
              if (nextUid !== 0) {
                let nextSid = nextState.id;
                let nextGid = nextState?.gid ?? null;
                if (!args?.skipSessionRebind) {
                  const nextWs = await executor.currentWorkspace({ skipLoginRefreshWait: true }).catch(() => null);
                  if (nextWs) await executor.syncMountSession?.(nextWs).catch(() => {});
                  if (nextWs?.id) nextSid = nextWs.id;
                  if (typeof nextWs?.identity?.gid === 'number') nextGid = nextWs.identity.gid;
                }
                await kernelCtx.kernel.ensure_user_session_rpc(nextSid, executor.mountSocketOp);
                await kernelCtx.startAndWaitDesktopShell({
                  uid: nextUid,
                  gid: nextGid,
                  sid: nextSid,
                  startUnit: 'graphical.target',
                  context: 'start user graphical.target on login_refresh',
                  mountSocketOp: executor.mountSocketOp,
                });
              } else {
                await kernelCtx.startAndWaitDesktopShell({
                  uid: 0,
                  gid: 0,
                  sid: nextState.id,
                  startUnit: 'desktop-shell-root.service',
                  context: 'start desktop-shell-root.service on login_refresh',
                  mountSocketOp: executor.mountSocketOp,
                });
              }
            } else if (nextUid !== 0) {
              await kernelCtx.kernel.ensure_user_session_rpc(nextState.id, executor.mountSocketOp).catch(err => {
                console.warn('ensure_user_session_rpc failed on non-desktop login_refresh:', err);
              });
            }
          } else if (nextUid !== 0 && !args?.skipDesktopShellSync) {
            await kernelCtx.kernel.ensure_user_session_rpc(nextState.id, executor.mountSocketOp).catch(err => {
              console.warn('ensure_user_session_rpc failed on non-desktop login_refresh:', err);
            });
          }
        }
        if (hadDesktop && kernelCtx.desktopActive && kernelCtx.desktopStarting == null) {
          const rebindSession = kernelCtx.guiSession();
          const rebindEpoch = kernelCtx.seatEpoch;
          const doRebind = async (inRefresh = false) => {
            if (!kernelCtx.desktopActive || kernelCtx.seatEpoch !== rebindEpoch || !rebindSession || kernelCtx.guiSession() !== rebindSession) return;
            await kernelCtx.ensureSessionDesktopActions(rebindSession, { skipLoginRefreshWait: inRefresh });
            if (kernelCtx.desktopActive && kernelCtx.seatEpoch === rebindEpoch && kernelCtx.guiSession() === rebindSession) {
              broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-session-rebind', value: { uidChanged, hadFiles, hadTerminal } });
            }
          };
          if (args?.deferSessionRebind) {
            kernelCtx.pendingDeferredSessionRebind = () => doRebind(false);
          } else if (args?.skipSessionRebind) {
            void doRebind(false).catch(() => {});
          } else {
            await doRebind(true).catch(() => {});
          }
        }
        return res;
      };
      if (args?.skipSessionRebind && kernelCtx.loginRefreshActive) {
        return await runRefresh();
      }
      kernelCtx.loginRefreshPending += 1;
      const queued = kernelCtx.loginRefreshTail.then(async () => {
        kernelCtx.loginRefreshActive = true;
        try {
          return await runRefresh();
        } finally {
          kernelCtx.loginRefreshActive = false;
          kernelCtx.loginRefreshPending = Math.max(0, kernelCtx.loginRefreshPending - 1);
        }
      });
      kernelCtx.loginRefreshTail = queued.catch(() => {});
      return await queued;
    }
    case 'login_leave': await kernelCtx.login.stop(); return null;
    case 'login_service_check': kernelCtx.login.capture(args.expected); return null;
    case 'login_service_attach': {
      const ticket = kernelCtx.login.capture(args.expected);
      const view = JSON.parse(await kernelCtx.kernel.login_attach(args.pid, JSON.stringify(ticket.member), BigInt(ticket.generation), args.launch ? JSON.stringify(args.launch) : undefined, host));
      return kernelCtx.login.checked(ticket, view);
    }
    case 'login_service_signal': return kernelCtx.login.control('signal', { pid: args.pid, signal: args.signal }, args.expected);
    case 'reserve_memory': kernelCtx.kernel.reserve_memory(args.pid, BigInt(args.bytes ?? 0), host); return null;
    case 'getcreds_proc': return JSON.parse(await kernelCtx.kernel.getcreds_proc(args.pid, host));
    case 'set_proc_cred': return JSON.parse(await kernelCtx.kernel.set_proc_cred(args.pid, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []), args.remote != null ? JSON.stringify(args.remote) : undefined, host));
    case 'attach_remote_device': return JSON.parse(await kernelCtx.kernel.attach_remote_device(args.driver, args.pid ?? undefined, host));
    case 'detach_remote_device': kernelCtx.kernel.detach_remote_device(args.driver); return null;
    case 'service_auth_hello': return JSON.parse(await kernelCtx.kernel.service_auth_hello(args.versions ? JSON.stringify(args.versions) : undefined));
    case 'service_auth_attach': return JSON.parse(await kernelCtx.kernel.service_auth_attach());
    case 'mint_remote_cred': return JSON.parse(await kernelCtx.kernel.mint_remote_cred(args.pid, args.scope ? JSON.stringify(args.scope) : undefined, !!args.sudo, host));
    case 'detach_instance': {
      // Phase 2 R8 (#1094) hardening: reset portal cloud session state on instance detach.
      kernelCtx.stage1CrypttabBroker.cancelAll('detach_instance');
      kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: true });
      return JSON.parse(await kernelCtx.kernel.detach_instance());
    }
    case 'exec':
      if (args.serviceGrant && !internal) throw { errno: 'EPERM' };
      return exec(args, tab, host);
    case 'execs':
      if (!internal && args.stages?.some(stage => stage.serviceGrant)) throw { errno: 'EPERM' };
      return execs(args, tab, host);
    // A process's own execve: its image replaced, its pid, credentials and descriptors kept.
    case 'reexec': {
      const image = JSON.parse(await kernelCtx.kernel.reexec(args.pid, JSON.stringify(args.local ?? null), args.path, JSON.stringify(args.argv ?? []), JSON.stringify(args.env ?? []), args.cwd ?? '/', tab ?? '', host));
      if (args.pid === 1 && kernelCtx.currentBootStage === 'stage1' && isStage2AfterSwitchRoot(kernelCtx.kernel, args.pid)) {
        kernelCtx.stage1SwitchRootVerified = true;
        kernelCtx.currentBootStage = 'stage2';
        kernelCtx.lastBootRes = readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
        if (kernelCtx.localInitRunning && kernelCtx.localInitState !== 'running') {
          kernelCtx.localInitState = 'running';
          kernelCtx.broadcastInitStatus();
          void kernelCtx.waitForPid1BootHealthyAndMark(kernelCtx.localInitRunId);
        }
        kernelCtx.settleStage1Handoff(kernelCtx.localInitRunId, { ok: true, stage: 'stage2', boot: kernelCtx.lastBootRes });
      } else if (args.pid === 1 && kernelCtx.currentBootStage === 'stage2') {
        const softInfo = kernelCtx.takePendingSoftRebootEvent();
        if (softInfo) {
          kernelCtx.bootHealthMarked = false;
          kernelCtx.bootHealthEpoch += 1;
          kernelCtx.lastBootRes = readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
          const prevSessionIds = kernelCtx.collectActiveSessionIds();
          kernelCtx.desktopActive = false;
          kernelCtx.activeDesktopShell = null;
          kernelCtx.guiActivation = null;
          kernelCtx.stopLingeringGuiJobs(9);
          kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
          const runId = kernelCtx.localInitRunId;
          let resolveSoftReboot;
          const cutoverPromise = new Promise(resolve => { resolveSoftReboot = resolve; });
          kernelCtx.softRebootCutoverPromise = cutoverPromise;
          // Run post-cutover worker reconciliation, PID 1 Stage 2 readiness wait, and session
          // re-establishment right after `reexec` returns so `serially` unlocks and PID 1
          // immediately loads the new `/usr/bin/init` image on the SAME Web Worker.
          setTimeout(() => {
            void kernelCtx.finalizeSoftRebootCutover(softInfo, {
              runId,
              prevSessionIds,
              relaunchPid1: false,
              releaseCutoverGate: () => {
                if (kernelCtx.softRebootCutoverPromise === cutoverPromise) kernelCtx.softRebootCutoverPromise = null;
                resolveSoftReboot();
              },
            }).catch(err => {
              console.warn('Stage 2 soft-reboot cutover finalization failed:', err);
            }).finally(() => {
              if (kernelCtx.softRebootCutoverPromise === cutoverPromise) kernelCtx.softRebootCutoverPromise = null;
              resolveSoftReboot();
            });
          }, 0);
        }
      }
      if (kernelCtx.kernel.is_service_image(args.pid, 'mountd')) {
        const executor = await import(kernelCtx.asset('/executor-host.js'));
        await executor.ensureMountHost();
      }
      if (kernelCtx.kernel.is_service_image(args.pid, 'kubelet')) {
        await kernelCtx.ensureKubeletHostIfNeeded();
      }
      if (kernelCtx.kernel.is_service_image(args.pid, 'netd')) {
        await kernelCtx.ensureNetdHostIfNeeded();
      }
      return image;
    }
    case 'fork': return JSON.parse(await kernelCtx.kernel.fork(args.pid, host, args.emptyMemory === true));
    case 'session': return JSON.parse(await kernelCtx.kernel.session(JSON.stringify(args.pids), host));
    case 'boot_init': return JSON.parse(await kernelCtx.kernel.boot_init(JSON.stringify(args.owner), args.token, host));
    case 'process_call': return JSON.parse(await kernelCtx.kernel.process_call(args.pid, JSON.stringify(args.call), host));
    case 'exit': return JSON.parse(await kernelCtx.kernel.exit(args.pid, args.status ?? 0, args.signal ?? undefined, host));
    case 'wait': return JSON.parse(await kernelCtx.kernel.wait(args.pid, host));
    // wait4 of a process for its children (`pid`, or any).
    case 'waitchild': return JSON.parse(await kernelCtx.kernel.waitchild(args.ppid, args.pid ?? undefined, host));
    // kill(2): as the page's account, or `from` a process this port runs, as that process.
    case 'kill': return JSON.parse(await kernelCtx.kernel.kill(args.pid, args.signal ?? undefined, args.from ?? undefined, host));
    case 'poll': return JSON.parse(await kernelCtx.kernel.poll(JSON.stringify(args.pids ?? [])));
    case 'tty_fds': return kernelCtx.kernel.terminal(args.pid, args.tty, JSON.stringify(args.fds), host);
    case 'sync': return JSON.parse(await kernelCtx.kernel.sync(host, JSON.stringify(args?.acknowledged ?? {})));
    case 'getpid': return JSON.parse(await kernelCtx.kernel.getpid(args.pid));
    case 'cgroup_create': return JSON.parse(await kernelCtx.kernel.cgroup_create(args.path));
    case 'cgroup_set': return JSON.parse(await kernelCtx.kernel.cgroup_set(args.path, args.key, args.value));
    case 'cgroup_attach': return JSON.parse(await kernelCtx.kernel.cgroup_attach(args.pid, args.path));
    case 'cgroup_remove': return JSON.parse(await kernelCtx.kernel.cgroup_remove(args.path));
    case 'cgroup_stat': return JSON.parse(await kernelCtx.kernel.cgroup_stat(args.path));
    case 'cgroup_list': return JSON.parse(await kernelCtx.kernel.cgroup_list(args.path ?? '/'));
    case 'ack_freeze': await kernelCtx.kernel.ack_freeze(args.pid, BigInt(args.freeze_gen ?? 0), !!args.parked); return null;
    case 'request_cpu_slice': return JSON.parse(kernelCtx.kernel.request_cpu_slice(args.pid, BigInt(args.quantum_usec ?? 4000)));
    case 'account_cpu_execution': kernelCtx.kernel.account_cpu_execution(args.pid, BigInt(args.user_usec ?? 0), BigInt(args.system_usec ?? 0), BigInt(args.reserved_slice_usec ?? 0)); return null;
    case 'cloud_renew': await kernelCtx.kernel.cloud_renew(); return null;
    case 'boot_vfs': {
      // B2: Check committed IDB trust/install state LIVE both BEFORE and AFTER async host resets
      // so unauthorized callers fail fast without tearing down hosts, and another tab anchoring
      // trust during the async resets can never slip caller `args.opts` into `kernel.boot_vfs`.
      const inspectLiveBootVfsGate = async () => {
        let hasCommittedTrustOrInstall = false;
        if (typeof indexedDB !== 'undefined') {
          const { createOfflineInstaller } = await import(kernelCtx.asset('/offline-installer.js'));
          kernelCtx.offlineInstaller ??= createOfflineInstaller();
          const liveState = await kernelCtx.offlineInstaller.getState();
          hasCommittedTrustOrInstall = Boolean(
            liveState && (
              liveState.trustRoot
              || liveState.active
              || liveState.previous
              || Object.keys(liveState.generations ?? {}).length > 0
            ),
          );
          if (hasCommittedTrustOrInstall) {
            if (liveState?.trustRoot?.rawTrustB64) {
              const liveTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(
                decodeBase64UrlStrict(liveState.trustRoot.rawTrustB64),
              );
              if (kernelCtx.kernel && typeof kernelCtx.kernel.set_trust === 'function') {
                kernelCtx.kernel.set_trust(liveTrustJson);
              }
              if (kernelCtx.kernel && typeof kernelCtx.kernel.set_allow_unsigned_oci_dev === 'function') {
                kernelCtx.kernel.set_allow_unsigned_oci_dev(false);
              }
              if (kernelCtx.bootOptsCached) {
                kernelCtx.bootOptsCached = {
                  ...kernelCtx.bootOptsCached,
                  trustJson: liveTrustJson,
                  allowUnsignedKernel: false,
                };
              }
            } else if (kernelCtx.bootOptsCached) {
              kernelCtx.bootOptsCached = { ...kernelCtx.bootOptsCached, allowUnsignedKernel: false };
            }
          }
        }
        const isLegacyUnanchoredDev = releaseId === 'legacy'
          && !hasCommittedTrustOrInstall
          && !kernelCtx.bootOptsCached?.trustJson
          && kernelCtx.bootOptsCached?.allowUnsignedKernel === true
          && kernelCtx.isLoopbackHost();
        if (!isLegacyUnanchoredDev && args.opts != null) {
          throw { errno: 'EPERM', detail: 'boot_vfs options are forbidden on authenticated or non-loopback boots.' };
        }
        return isLegacyUnanchoredDev;
      };

      const preResetDev = await inspectLiveBootVfsGate();
      if (!preResetDev) {
        await kernelCtx.refreshAuthenticatedBootTrustForReboot();
      }
      await kernelCtx.resetKubeletHostIfLoaded();
      await kernelCtx.resetNetdHostIfLoaded();
      await kernelCtx.resetWsHostIfLoaded();
      await (await import(kernelCtx.asset('/executor-host.js'))).resetMountHost();
      // Re-verify immediately before forwarding to `kernel.boot_vfs` (post-reset TOCTOU closure).
      const isLegacyUnanchoredDev = await inspectLiveBootVfsGate();
      if (!isLegacyUnanchoredDev) {
        await kernelCtx.refreshAuthenticatedBootTrustForReboot();
      }
      const bootVfsOptsJson = isLegacyUnanchoredDev
        ? (args.opts != null ? (typeof args.opts === 'string' ? args.opts : JSON.stringify(args.opts)) : undefined)
        : (kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
      await kernelCtx.kernel.boot_vfs(bootVfsOptsJson);
      return null;
    }
    case 'session_begin': {
      const res = await kernelCtx.kernel.session_begin(args.sessionId, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []));
      kernelCtx.sessionBeginSeq += 1;
      return res;
    }
    case 'set_active_session': kernelCtx.kernel.set_active_session(args.sessionId ?? undefined); return null;
    case 'session_end': await kernelCtx.kernel.session_end(args.sessionId); return null;
    case 'list_mounts': return await kernelCtx.kernel.list_mounts(args.sessionId ?? '');
    case 'vfs_sys': return JSON.parse(await kernelCtx.kernel.vfs_sys(args.sessionId ?? '', typeof args.batch === 'string' ? args.batch : JSON.stringify(args.batch), args.fdEpoch));
    case 'vfs_open_read': return await kernelCtx.kernel.vfs_open_read(
      args.sessionId ?? '',
      args.path,
      args.rangeStart != null ? BigInt(args.rangeStart) : undefined,
      args.rangeEnd != null ? BigInt(args.rangeEnd) : undefined,
      !!args.headOnly,
      !!args.sudo,
    );
    case 'vfs_read_stream_chunk': return await kernelCtx.kernel.vfs_read_stream_chunk(args.sessionId, args.streamId, args.maxBytes ?? undefined);
    case 'vfs_close_read_stream': await kernelCtx.kernel.vfs_close_read_stream(args.sessionId, args.streamId); return null;
    case 'vfs_pwrite_chunk': {
      const r = await kernelCtx.kernel.vfs_pwrite_chunk(
        args.sessionId ?? '',
        args.fd,
        BigInt(args.offset ?? 0),
        args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data),
        args.chunkIndex != null ? BigInt(args.chunkIndex) : undefined,
      );
      return typeof r === 'number' ? r : (r?.written ?? 0);
    }
    case 'proc_spawn_init': {
      const opts = typeof args.opts === 'string' ? JSON.parse(args.opts) : args.opts;
      if (!internal && opts.serviceGrant != null) throw { errno: 'EPERM' };
      return await kernelCtx.kernel.proc_spawn_init(JSON.stringify(opts));
    }
    case 'proc_authorize_service_grant': return kernelCtx.kernel.proc_authorize_service_grant(args.pid);
    case 'proc_apply_service_grant':
      if (!internal) throw { errno: 'EPERM' };
      return await kernelCtx.kernel.proc_apply_service_grant(args.pid, args.parentPid, typeof args.grant === 'string' ? args.grant : JSON.stringify(args.grant));
    case 'proc_fork': return kernelCtx.kernel.proc_fork(args.parentPid, args.childPid, args.cloneFlags ?? 0);
    case 'proc_exec_preserve': await kernelCtx.kernel.proc_exec_preserve(args.pid); return null;
    case 'proc_set_creds': kernelCtx.kernel.proc_set_creds(args.pid, args.uid, args.gid, new Uint32Array(args.groups ?? []), args.token ?? undefined, args.cloudAccess !== false); return null;
    case 'proc_set_umask': return kernelCtx.kernel.proc_set_umask(args.pid, args.umask);
    case 'proc_close_server_fds': await kernelCtx.kernel.proc_close_server_fds(args.pid); return null;
    case 'proc_exit': await kernelCtx.kernel.proc_exit(args.pid); return null;
    case 'sys_chdir': await kernelCtx.kernel.sys_chdir(args.pid, args.path); return null;
    case 'sys_fchdir': await kernelCtx.kernel.sys_fchdir(args.pid, args.kfd); return null;
    case 'sys_chroot': await kernelCtx.kernel.sys_chroot(args.pid, args.path); return null;
    case 'sys_getcwd': return await kernelCtx.kernel.sys_getcwd(args.pid);
    case 'sys_mount': await kernelCtx.kernel.sys_mount(args.pid, args.source ?? undefined, args.target, args.fstype ?? undefined, BigInt(args.flags ?? 0), args.data ?? undefined); return null;
    case 'sys_umount2': await kernelCtx.kernel.sys_umount2(args.pid, args.target, args.flags ?? 0); return null;
    case 'sys_statfs': return await kernelCtx.kernel.sys_statfs(args.pid, args.dirfd ?? 0x7ffffffe, args.path);
    case 'sys_fstatfs': return await kernelCtx.kernel.sys_fstatfs(args.pid, args.kfd);
    case 'sys_unshare': kernelCtx.kernel.sys_unshare(args.pid, args.flags ?? 0); return null;
    case 'sys_setns': kernelCtx.kernel.sys_setns(args.pid, args.kfd, args.nstype ?? 0); return null;
    case 'proc_openat': return await kernelCtx.kernel.proc_openat(args.pid, args.dirfd, args.path, args.oflags ?? 0, args.mode ?? 0, !!args.cloexec);
    case 'proc_statat': return await kernelCtx.kernel.proc_statat(args.pid, args.dirfd, args.path, args.follow !== false);
    case 'proc_accessat': await kernelCtx.kernel.proc_accessat(args.pid, args.dirfd, args.path, args.amode ?? 0, args.follow !== false); return null;
    case 'proc_mkdirat': await kernelCtx.kernel.proc_mkdirat(args.pid, args.dirfd, args.path, args.mode ?? 0o777); return null;
    case 'proc_mknodat': await kernelCtx.kernel.proc_mknodat(args.pid, args.dirfd, args.path, args.mode, args.rdev ?? undefined); return null;
    case 'proc_unlinkat': await kernelCtx.kernel.proc_unlinkat(args.pid, args.dirfd, args.path, !!args.removedir); return null;
    case 'proc_renameat': await kernelCtx.kernel.proc_renameat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, args.flags ?? 0); return null;
    case 'proc_linkat': await kernelCtx.kernel.proc_linkat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, !!args.follow); return null;
    case 'proc_symlinkat': await kernelCtx.kernel.proc_symlinkat(args.pid, args.target, args.newdirfd, args.linkpath); return null;
    case 'proc_readlinkat': return await kernelCtx.kernel.proc_readlinkat(args.pid, args.dirfd, args.path);
    case 'proc_utimensat': {
      const encodeTime = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
      await kernelCtx.kernel.proc_utimensat(args.pid, args.dirfd, args.path, encodeTime(args.atime), encodeTime(args.mtime), args.follow !== false);
      return null;
    }
    case 'proc_sys': {
      const batchStr = typeof args.batch === 'string' ? args.batch : JSON.stringify(args.batch);
      const res = JSON.parse(await kernelCtx.kernel.proc_sys(args.pid, batchStr));
      if (batchStr.includes('"kill"') || kernelCtx.pendingSoftRebootEvent) {
        kernelCtx.scheduleKillReconcile();
      }
      return res;
    }
    case 'kfd_read': return await kernelCtx.kernel.kfd_read(args.pid, args.kfd, args.len);
    case 'kfd_write': return await kernelCtx.kernel.kfd_write(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data));
    case 'kfd_pread': return await kernelCtx.kernel.kfd_pread(args.pid, args.kfd, args.len, BigInt(args.offset ?? 0));
    case 'kfd_pwrite': return await kernelCtx.kernel.kfd_pwrite(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data), BigInt(args.offset ?? 0));
    case 'kfd_seek': return (await kernelCtx.kernel.kfd_seek(args.pid, args.kfd, BigInt(args.offset ?? 0), args.whence ?? 0)).toString();
    case 'kfd_readdir': return await kernelCtx.kernel.kfd_readdir(args.pid, args.kfd);
    case 'kfd_fstat': return await kernelCtx.kernel.kfd_fstat(args.pid, args.kfd);
    case 'kfd_ftruncate': await kernelCtx.kernel.kfd_ftruncate(args.pid, args.kfd, BigInt(args.size ?? 0)); return null;
    case 'kfd_futimens': {
      const encodeTime = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
      await kernelCtx.kernel.kfd_futimens(args.pid, args.kfd, encodeTime(args.atime), encodeTime(args.mtime));
      return null;
    }
    case 'kfd_fsync': await kernelCtx.kernel.kfd_fsync(args.pid, args.kfd, !!args.dataOnly); return null;
    case 'kfd_set_append': kernelCtx.kernel.kfd_set_append(args.pid, args.kfd, !!args.append); return null;
    case 'kfd_is_append': return kernelCtx.kernel.kfd_is_append(args.pid, args.kfd);
    case 'kfd_lock': await kernelCtx.kernel.kfd_lock(args.pid, args.kfd, args.family, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined, !!args.wait); return null;
    case 'kfd_cancel': kernelCtx.kernel.kfd_cancel(args.pid, args.kfd); return null;
    case 'kfd_unlock': await kernelCtx.kernel.kfd_unlock(args.pid, args.kfd, args.family, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined); return null;
    case 'kfd_test_lock': return await kernelCtx.kernel.kfd_test_lock(args.pid, args.kfd, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined);
    case 'kfd_dup': return kernelCtx.kernel.kfd_dup(args.pid, args.kfd);
    case 'kfd_dup2': return await kernelCtx.kernel.kfd_dup2(args.pid, args.oldKfd, args.newKfd);
    case 'kfd_set_cloexec': kernelCtx.kernel.kfd_set_cloexec(args.pid, args.kfd, !!args.cloexec); return null;
    case 'kfd_is_cloexec': return kernelCtx.kernel.kfd_is_cloexec(args.pid, args.kfd);
    case 'kfd_close': await kernelCtx.kernel.kfd_close(args.pid, args.kfd); return null;
    case 'thread_spawn': return kernelCtx.kernel.thread_spawn(args.tgid, args.clearChildTid ?? undefined, args.initialMask ?? 0);
    case 'thread_exit': return kernelCtx.kernel.thread_exit(args.tgid, args.tid);
    case 'exit_group': return kernelCtx.kernel.exit_group(args.tgid, args.callerTid, args.code ?? 0, args.signal ?? undefined);
    case 'tgkill': return kernelCtx.kernel.tgkill(args.callerTgid, args.targetTgid, args.targetTid, args.signal);
    case 'addr_space': return kernelCtx.kernel.addr_space(args.pid);
    case 'anon_poll': return kernelCtx.kernel.anon_poll(args.pid, args.kfd);
    case 'uring_ring_meta': return kernelCtx.kernel.uring_ring_meta(args.pid, args.ringKfd);
    case 'uring_enter': return await kernelCtx.kernel.uring_enter(args.pid, args.ringKfd, typeof args.req === 'string' ? args.req : JSON.stringify(args.req));
    case 'pty_register': kernelCtx.kernel.pty_register(args.index, args.uid ?? 0, args.gid ?? 0, args.mode ?? 0o600); return null;
    case 'pty_close': return kernelCtx.kernel.pty_close(args.index);
    case 'proc_resolve_exec': return await kernelCtx.kernel.proc_resolve_exec(args.pid, args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.pathEnv ?? undefined, !!args.searchPath);
    case 'session_resolve_exec': return await kernelCtx.kernel.session_resolve_exec(args.sessionId ?? '', args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.cwd ?? '/', args.pathEnv ?? undefined, !!args.searchPath, !!args.sudo);
    case 'release_exec_ticket': kernelCtx.kernel.release_exec_ticket(args.ticket); return null;
    case 'take_local_exec_bytes': return kernelCtx.kernel.take_local_exec_bytes(args.ticket ?? args.digest, args.checkOnly);
    case 'varlink_local_call': {
      const [mod, executor] = await Promise.all([
        kernelCtx.ensureVarlinkBridgeLoaded(),
        import(kernelCtx.asset('/executor-host.js')),
      ]);
      const { socketInterface, qualifiedMethod } = mod.resolveQualifiedCall(args.interfaceName, args.method);
      const activeUid = kernelCtx.login?.current?.()?.session?.uid ?? JSON.parse(kernelCtx.kernel.boot_status())?.account?.uid ?? 0;
      if (activeUid !== 0 && !kernelCtx.VARLINK_LOCAL_ANY_UID_METHODS.has(qualifiedMethod)) {
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason: `localCall requires uid 0 for '${qualifiedMethod}' (active uid=${activeUid})` },
          reason: `localCall requires uid 0 for '${qualifiedMethod}' (active uid=${activeUid})`,
        };
      }
      return await mod.localVarlinkSocketCall({
        socketOp: sockArgs => executor.mountSocketOp({ pid: 1, args: sockArgs }),
        interfaceName: socketInterface,
        method: qualifiedMethod,
        parameters: args.parameters ?? {},
        timeoutMs: args.timeoutMs ?? 15000,
      });
    }
    case 'varlink_configure_host': {
      const mod = await kernelCtx.ensureVarlinkBridgeLoaded();
      const activeUid = kernelCtx.login?.current?.()?.session?.uid ?? JSON.parse(kernelCtx.kernel.boot_status())?.account?.uid ?? 0;
      if (activeUid !== 0) {
        const reason = `configureHost requires uid 0 (active uid=${activeUid})`;
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason },
          reason,
        };
      }
      if (args == null || args.clear === true || args.hostOrgId === null) {
        kernelCtx.resetPinnedVarlinkHost();
        return { ok: true, configured: false, hostOrgId: null, hostId: null };
      }
      const orgId = kernelCtx.normalizeVarlinkHostOrgId(args.hostOrgId);
      if (!orgId) {
        throw { errno: 'EINVAL', detail: 'Varlink configureHost requires a valid hostOrgId (org:<slug>).' };
      }
      const hostId = args.hostId === undefined ? 'browser-local' : kernelCtx.normalizeVarlinkHostId(args.hostId);
      if (!hostId) {
        throw { errno: 'EINVAL', detail: 'Varlink configureHost requires a valid non-empty hostId.' };
      }
      try {
        const cloud = kernelCtx.kernel ? JSON.parse(kernelCtx.kernel.cloud_status()) : null;
        const sessionOrgId = cloud?.signed_in === true
          ? kernelCtx.normalizeVarlinkHostOrgId(cloud?.scope?.org_id)
          : null;
        if (sessionOrgId && sessionOrgId !== orgId) {
          const reason = `hostOrgId '${orgId}' conflicts with active host Cloud session org '${sessionOrgId}'`;
          return {
            ok: false,
            error: mod.ERR_PERMISSION_DENIED,
            parameters: { reason },
            reason,
          };
        }
      } catch {}
      kernelCtx.pinnedVarlinkHost = Object.freeze({ orgId, hostId });
      return {
        ok: true,
        configured: true,
        hostOrgId: kernelCtx.pinnedVarlinkHost.orgId,
        hostId: kernelCtx.pinnedVarlinkHost.hostId,
      };
    }
    case 'varlink_remote_pqc_call': {
      const [mod, executor] = await Promise.all([
        kernelCtx.ensureVarlinkBridgeLoaded(),
        import(kernelCtx.asset('/executor-host.js')),
      ]);
      const authorizeUrl = kernelCtx.validateSameOriginAuthorizeUrl(args.authorizeUrl);
      const pinnedHost = kernelCtx.resolvePinnedVarlinkHost();
      if (!pinnedHost) {
        const reason = 'Varlink responder host identity (hostOrgId/hostId) is not configured on this host (fail-closed)';
        return {
          ok: false,
          error: mod.ERR_PERMISSION_DENIED,
          parameters: { reason },
          reason,
          authz: { allowed: false, error: mod.ERR_PERMISSION_DENIED, reason },
        };
      }
      // B1 invariant: NEVER trust caller-supplied `args.hostOrgId`, `args.hostId`, or
      // `args.resourceId` on the responder side. Pass ONLY the host-pinned identity into
      // `BrowserVarlinkTunnelResponder`.
      return await mod.callRemotePqcTunnel({
        interfaceName: args.interfaceName ?? null,
        method: args.method,
        parameters: args.parameters ?? {},
        bearerJwt: args.bearerJwt,
        orgId: args.orgId,
        hostOrgId: pinnedHost.orgId,
        targetHost: args.targetHost ?? null,
        hostId: pinnedHost.hostId,
        authorizeUrl,
        channelId: args.channelId,
        timeoutMs: args.timeoutMs ?? 15000,
        socketOp: sockArgs => executor.mountSocketOp({ pid: 1, args: sockArgs }),
      });
    }
    default: throw { errno: 'ENOSYS', detail: `no client-kernel call ${type}` };
  }
}

Object.assign(kernelCtx, {
  broadcast,
  failure,
  dispatch,
});
}
